//! systemd-resolved, run as the system's resolver with the settings of
//! `DNS.Resolved` while `Manage` is on, and put back as it was once it is
//! off.
//!
//! The daemon's sandbox keeps it from changing the system: the changes are
//! made by `sentryd --apply-dns` (the `sentryd-dns.service` unit, which the
//! daemon starts), from the daemon's configuration file:
//! - a drop-in, /etc/systemd/resolved.conf.d/50-sentry.conf: `DNS=` (with
//!   `Domains=~.`, so that the network's servers are not asked instead),
//!   `DNSOverTLS=` and `DNSSEC=`;
//! - systemd-resolved enabled and started, restarted when the drop-in
//!   changes;
//! - /etc/resolv.conf, a link to its stub's (NetworkManager, reloaded, then
//!   hands it the network's settings);
//! - what /etc/resolv.conf was, and whether systemd-resolved was enabled,
//!   kept in /etc/sentryd/dns-state.json to put them back.

use crate::config::ResolvedOptions;
use serde::{Deserialize, Serialize};
use std::io::ErrorKind;
use std::net::IpAddr;
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};

/// The unit that runs `sentryd --apply-dns`.
pub const UNIT: &str = "sentryd-dns.service";
const RESOLVED: &str = "systemd-resolved.service";
const NETWORK_MANAGER: &str = "NetworkManager.service";
const DROP_IN: &str = "etc/systemd/resolved.conf.d/50-sentry.conf";
const RESOLV_CONF: &str = "etc/resolv.conf";
/// Where /etc/resolv.conf links to (as systemd's own link does).
const STUB_LINK: &str = "../run/systemd/resolve/stub-resolv.conf";
const STATE: &str = "etc/sentryd/dns-state.json";

/// What was there before the daemon managed systemd-resolved.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
struct State {
    resolv_conf: Original,
    resolved_enabled: bool,
}

/// What /etc/resolv.conf was.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
enum Original {
    Missing,
    Link(PathBuf),
    File(String),
}

/// Runs `systemctl`: whether it succeeded, and what it wrote.
pub trait Systemctl {
    fn run(&mut self, args: &[&str]) -> (bool, String);
}

/// The system's.
pub struct SystemSystemctl;

impl Systemctl for SystemSystemctl {
    fn run(&mut self, args: &[&str]) -> (bool, String) {
        match std::process::Command::new("systemctl").args(args).output() {
            Ok(out) => {
                let mut said = String::from_utf8_lossy(&out.stdout).into_owned();
                said.push_str(&String::from_utf8_lossy(&out.stderr));
                (out.status.success(), said.trim().to_string())
            }
            Err(e) => (false, format!("systemctl: {e}")),
        }
    }
}

const DOT_MODES: &[&str] = &["", "no", "opportunistic", "yes"];
const DNSSEC_MODES: &[&str] = &["", "no", "allow-downgrade", "yes"];

/// Whether `s` is a server as resolved.conf takes them:
/// `address[:port][%interface][#name]`, an IPv6 address with a port in
/// brackets.
pub fn valid_server(s: &str) -> bool {
    let (rest, name) = s.split_once('#').map_or((s, None), |(r, n)| (r, Some(n)));
    let name_ok = name.is_none_or(|n| super::text_name(n) == Some(n));
    let (addr, iface) = rest.split_once('%').map_or((rest, None), |(a, i)| (a, Some(i)));
    let iface_ok = iface.is_none_or(|i| {
        !i.is_empty() && i.len() < 16 && i.chars().all(|c| c.is_ascii_alphanumeric() || "-_.".contains(c))
    });
    let port_ok = |p: &str| p.parse::<u16>().is_ok_and(|p| p > 0);
    let addr_ok = if let Some(v6) = addr.strip_prefix('[') {
        match v6.split_once(']') {
            Some((ip, "")) => ip.parse::<std::net::Ipv6Addr>().is_ok(),
            Some((ip, port)) => ip.parse::<std::net::Ipv6Addr>().is_ok() && port.strip_prefix(':').is_some_and(port_ok),
            None => false,
        }
    } else if addr.parse::<IpAddr>().is_ok() {
        true
    } else {
        addr.split_once(':')
            .is_some_and(|(ip, port)| ip.parse::<std::net::Ipv4Addr>().is_ok() && port_ok(port))
    };
    name_ok && iface_ok && addr_ok
}

/// The drop-in for `o`, or what is wrong with it.
pub fn drop_in(o: &ResolvedOptions) -> Result<String, String> {
    if let Some(bad) = o.servers.iter().find(|s| !valid_server(s)) {
        return Err(format!(
            "DNS.Resolved.Servers: {bad:?} is not address[:port][%interface][#name]"
        ));
    }
    if !DOT_MODES.contains(&o.dns_over_tls.as_str()) {
        return Err(format!(
            "DNS.Resolved.DNSOverTLS: {:?} is not no, opportunistic or yes",
            o.dns_over_tls
        ));
    }
    if !DNSSEC_MODES.contains(&o.dnssec.as_str()) {
        return Err(format!(
            "DNS.Resolved.DNSSEC: {:?} is not no, allow-downgrade or yes",
            o.dnssec
        ));
    }
    let mut text =
        String::from("# Written by sentryd, from DNS.Resolved in its configuration: change it there.\n[Resolve]\n");
    if !o.servers.is_empty() {
        text.push_str(&format!("DNS={}\n", o.servers.join(" ")));
        // the default route: the network's servers are not asked instead
        text.push_str("Domains=~.\n");
    }
    if !o.dns_over_tls.is_empty() {
        text.push_str(&format!("DNSOverTLS={}\n", o.dns_over_tls));
    }
    if !o.dnssec.is_empty() {
        text.push_str(&format!("DNSSEC={}\n", o.dnssec));
    }
    Ok(text)
}

fn io(path: &Path, e: std::io::Error) -> String {
    format!("{}: {e}", path.display())
}

fn read_state(path: &Path) -> Result<Option<State>, String> {
    match std::fs::read_to_string(path) {
        Ok(text) => serde_json::from_str(&text)
            .map(Some)
            .map_err(|e| format!("{}: {e}", path.display())),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
        Err(e) => Err(io(path, e)),
    }
}

/// Writes `text` to `path` in one step, unless it holds it; whether it
/// changed.
fn write(path: &Path, text: &str) -> Result<bool, String> {
    if std::fs::read_to_string(path).is_ok_and(|t| t == text) {
        return Ok(false);
    }
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir).map_err(|e| io(dir, e))?;
    }
    let tmp = path.with_extension("sentry-new");
    std::fs::write(&tmp, text).map_err(|e| io(&tmp, e))?;
    std::fs::rename(&tmp, path).map_err(|e| io(path, e))?;
    Ok(true)
}

/// Replaces `path` with a link to `target`, in one step.
fn link(path: &Path, target: &Path) -> Result<(), String> {
    let tmp = path.with_extension("sentry-new");
    let _ = std::fs::remove_file(&tmp);
    symlink(target, &tmp).map_err(|e| io(&tmp, e))?;
    std::fs::rename(&tmp, path).map_err(|e| io(path, e))
}

fn original(path: &Path) -> Result<Original, String> {
    match std::fs::read_link(path) {
        Ok(target) => return Ok(Original::Link(target)),
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(Original::Missing),
        Err(_) => {}
    }
    std::fs::read_to_string(path)
        .map(Original::File)
        .map_err(|e| io(path, e))
}

fn is_stub_link(path: &Path) -> bool {
    std::fs::read_link(path).is_ok_and(|t| t == Path::new(STUB_LINK))
}

fn must(sc: &mut dyn Systemctl, args: &[&str]) -> Result<(), String> {
    match sc.run(args) {
        (true, _) => Ok(()),
        (false, said) => Err(format!("systemctl {}: {said}", args.join(" "))),
    }
}

/// Brings the system under `root` in line with `o`. What it did, or why it
/// stopped.
pub fn apply(o: &ResolvedOptions, root: &Path, sc: &mut dyn Systemctl) -> Result<Vec<String>, String> {
    let (state_path, drop_in_path, resolv) = (root.join(STATE), root.join(DROP_IN), root.join(RESOLV_CONF));
    let mut done = Vec::new();
    if !o.manage {
        return match read_state(&state_path)? {
            Some(state) => put_back(state, &state_path, &drop_in_path, &resolv, sc),
            None => Ok(done),
        };
    }
    // a wrong setting changes nothing
    let conf = drop_in(o)?;
    let enabled = match sc.run(&["is-enabled", RESOLVED]) {
        (_, s) if s == "masked" => return Err(format!("{RESOLVED} is masked: unmask it first")),
        (true, _) => true,
        (false, s) if s == "disabled" => false,
        (false, s) => {
            return Err(format!(
                "is systemd-resolved installed? systemctl is-enabled {RESOLVED}: {s}"
            ))
        }
    };
    if read_state(&state_path)?.is_none() {
        let state = State {
            resolv_conf: original(&resolv)?,
            resolved_enabled: enabled,
        };
        let text = serde_json::to_string_pretty(&state).map_err(|e| e.to_string())? + "\n";
        write(&state_path, &text)?;
    }
    let changed = write(&drop_in_path, &conf)?;
    if changed {
        done.push(format!("wrote /{DROP_IN}"));
    }
    if !enabled {
        must(sc, &["enable", RESOLVED])?;
        done.push(format!("enabled {RESOLVED}"));
    }
    if !sc.run(&["is-active", "--quiet", RESOLVED]).0 {
        must(sc, &["start", RESOLVED])?;
        done.push(format!("started {RESOLVED}"));
    } else if changed {
        must(sc, &["restart", RESOLVED])?;
        done.push(format!("restarted {RESOLVED}"));
    }
    if !is_stub_link(&resolv) {
        link(&resolv, Path::new(STUB_LINK))?;
        done.push(format!("/{RESOLV_CONF} links to {STUB_LINK}"));
        // (it hands systemd-resolved the network's settings once it sees it)
        sc.run(&["try-reload-or-restart", NETWORK_MANAGER]);
    }
    Ok(done)
}

/// Puts back what was there before.
fn put_back(
    state: State,
    state_path: &Path,
    drop_in_path: &Path,
    resolv: &Path,
    sc: &mut dyn Systemctl,
) -> Result<Vec<String>, String> {
    let mut done = Vec::new();
    match std::fs::remove_file(drop_in_path) {
        Ok(()) => done.push(format!("removed /{DROP_IN}")),
        Err(e) if e.kind() == ErrorKind::NotFound => {}
        Err(e) => return Err(io(drop_in_path, e)),
    }
    // (someone else may have changed it since: theirs)
    if is_stub_link(resolv) && state.resolv_conf != Original::Link(STUB_LINK.into()) {
        match &state.resolv_conf {
            Original::Missing => std::fs::remove_file(resolv).map_err(|e| io(resolv, e))?,
            Original::Link(target) => link(resolv, target)?,
            Original::File(text) => {
                std::fs::remove_file(resolv).map_err(|e| io(resolv, e))?;
                write(resolv, text)?;
            }
        }
        done.push(format!("/{RESOLV_CONF} is back"));
    }
    if state.resolved_enabled {
        must(sc, &["try-restart", RESOLVED])?;
        done.push(format!("restarted {RESOLVED}"));
    } else {
        must(sc, &["disable", "--now", RESOLVED])?;
        done.push(format!("stopped and disabled {RESOLVED}"));
    }
    sc.run(&["try-reload-or-restart", NETWORK_MANAGER]);
    std::fs::remove_file(state_path).map_err(|e| io(state_path, e))?;
    Ok(done)
}

/// Whether there is something to do for `o`: managing, or something to put
/// back.
pub fn needed(o: &ResolvedOptions) -> bool {
    o.manage || Path::new("/").join(STATE).exists()
}

/// Has the system brought in line with `o`, from `config_file`: by
/// sentryd-dns.service (outside the daemon's sandbox) if it is installed
/// and reads that file (the default one), here otherwise. What happened.
pub fn sync(config_file: &str, o: &ResolvedOptions) -> Result<String, String> {
    if config_file == crate::config::DEFAULT_CONFIG_FILE {
        match SystemSystemctl.run(&["start", UNIT]) {
            (true, _) => return Ok(format!("applied by {UNIT} (journalctl -u {UNIT})")),
            (false, said) if !said.contains("not found") => {
                return Err(format!("{UNIT} failed: {said} (journalctl -u {UNIT})"))
            }
            _ => {}
        }
    }
    let done = apply(o, Path::new("/"), &mut SystemSystemctl)?;
    Ok(if done.is_empty() {
        "nothing to change".to_string()
    } else {
        done.join(", ")
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Records the calls; systemd-resolved is installed, `enabled`, and
    /// active once started.
    struct Fake {
        calls: Vec<String>,
        enabled: bool,
        active: bool,
    }

    impl Systemctl for Fake {
        fn run(&mut self, args: &[&str]) -> (bool, String) {
            let call = args.join(" ");
            self.calls.push(call.clone());
            match args {
                ["is-enabled", _] => (self.enabled, if self.enabled { "enabled" } else { "disabled" }.into()),
                ["is-active", ..] => (self.active, String::new()),
                ["enable", _] => {
                    self.enabled = true;
                    (true, String::new())
                }
                ["start", _] => {
                    self.active = true;
                    (true, String::new())
                }
                _ => (true, String::new()),
            }
        }
    }

    fn opts(servers: &[&str], dot: &str, dnssec: &str) -> ResolvedOptions {
        ResolvedOptions {
            manage: true,
            servers: servers.iter().map(|s| s.to_string()).collect(),
            dns_over_tls: dot.into(),
            dnssec: dnssec.into(),
        }
    }

    #[test]
    fn servers() {
        for ok in [
            "9.9.9.9",
            "9.9.9.9#dns.quad9.net",
            "1.1.1.1:853#cloudflare-dns.com",
            "2620:fe::fe",
            "[2620:fe::fe]:853#dns.quad9.net",
            "fe80::1%eth0",
            "192.168.1.1%wlp2s0",
        ] {
            assert!(valid_server(ok), "{ok}");
        }
        for bad in [
            "",
            "dns.quad9.net",
            "9.9.9.9:0",
            "9.9.9.9:99999",
            "[2620:fe::fe",
            "2620:fe::fe]:53",
            "9.9.9.9#",
            "9.9.9.9#a b",
            "9.9.9.9 1.1.1.1",
            "9.9.9.9\nDNSSEC=no",
            "1.1.1.1%eth0;x",
            "1.1.1.1%",
        ] {
            assert!(!valid_server(bad), "{bad:?}");
        }
    }

    #[test]
    fn drop_ins() {
        assert_eq!(
            drop_in(&opts(
                &["9.9.9.9#dns.quad9.net", "2620:fe::fe#dns.quad9.net"],
                "yes",
                "allow-downgrade"
            ))
            .unwrap(),
            "# Written by sentryd, from DNS.Resolved in its configuration: change it there.\n[Resolve]\n\
             DNS=9.9.9.9#dns.quad9.net 2620:fe::fe#dns.quad9.net\nDomains=~.\nDNSOverTLS=yes\nDNSSEC=allow-downgrade\n"
        );
        assert!(drop_in(&opts(&[], "", "")).unwrap().ends_with("[Resolve]\n"));
        assert!(drop_in(&opts(&[], "opportunistic", ""))
            .unwrap()
            .ends_with("[Resolve]\nDNSOverTLS=opportunistic\n"));
        assert!(drop_in(&opts(&["x"], "", "")).is_err());
        assert!(drop_in(&opts(&[], "maybe", "")).is_err());
        assert!(drop_in(&opts(&[], "", "true")).is_err());
    }

    #[test]
    fn manages_then_puts_back() {
        let root = tempfile::tempdir().unwrap();
        let root = root.path();
        std::fs::create_dir_all(root.join("etc/sentryd")).unwrap();
        std::fs::write(root.join(RESOLV_CONF), "nameserver 192.168.1.1\n").unwrap();
        let mut sc = Fake {
            calls: Vec::new(),
            enabled: false,
            active: false,
        };

        let o = opts(&["9.9.9.9#dns.quad9.net"], "yes", "");
        let done = apply(&o, root, &mut sc).unwrap();
        assert_eq!(done.len(), 4, "{done:?}");
        assert_eq!(
            sc.calls,
            [
                "is-enabled systemd-resolved.service",
                "enable systemd-resolved.service",
                "is-active --quiet systemd-resolved.service",
                "start systemd-resolved.service",
                "try-reload-or-restart NetworkManager.service"
            ]
        );
        assert!(std::fs::read_to_string(root.join(DROP_IN))
            .unwrap()
            .contains("DNSOverTLS=yes\n"));
        assert_eq!(
            std::fs::read_link(root.join(RESOLV_CONF)).unwrap(),
            Path::new(STUB_LINK)
        );

        // again: nothing changes
        sc.calls.clear();
        assert!(apply(&o, root, &mut sc).unwrap().is_empty());
        assert_eq!(sc.calls.len(), 2, "{:?}", sc.calls);
        // a new setting: restarted
        sc.calls.clear();
        let o2 = opts(&["9.9.9.9#dns.quad9.net"], "opportunistic", "");
        assert_eq!(apply(&o2, root, &mut sc).unwrap().len(), 2);
        assert_eq!(sc.calls.last().unwrap(), "restart systemd-resolved.service");
        // a wrong one changes nothing
        assert!(apply(&opts(&["nope"], "", ""), root, &mut sc).is_err());
        assert!(std::fs::read_to_string(root.join(DROP_IN))
            .unwrap()
            .contains("opportunistic"));

        // off: all back as it was, systemd-resolved disabled again
        sc.calls.clear();
        let off = ResolvedOptions::default();
        let done = apply(&off, root, &mut sc).unwrap();
        assert_eq!(done.len(), 3, "{done:?}");
        assert!(!root.join(DROP_IN).exists());
        assert!(!root.join(STATE).exists());
        assert_eq!(
            std::fs::read_to_string(root.join(RESOLV_CONF)).unwrap(),
            "nameserver 192.168.1.1\n"
        );
        assert_eq!(sc.calls[0], "disable --now systemd-resolved.service");
        // nothing more to put back
        sc.calls.clear();
        assert!(apply(&off, root, &mut sc).unwrap().is_empty());
        assert!(sc.calls.is_empty());
    }

    #[test]
    fn puts_back_a_link_and_leaves_what_someone_else_changed() {
        let root = tempfile::tempdir().unwrap();
        let root = root.path();
        std::fs::create_dir_all(root.join("etc/sentryd")).unwrap();
        symlink("/run/NetworkManager/resolv.conf", root.join(RESOLV_CONF)).unwrap();
        let mut sc = Fake {
            calls: Vec::new(),
            enabled: true,
            active: true,
        };
        apply(&opts(&[], "", "yes"), root, &mut sc).unwrap();
        assert!(is_stub_link(&root.join(RESOLV_CONF)));
        apply(&ResolvedOptions::default(), root, &mut sc).unwrap();
        assert_eq!(
            std::fs::read_link(root.join(RESOLV_CONF)).unwrap(),
            Path::new("/run/NetworkManager/resolv.conf")
        );
        assert!(sc.calls.contains(&"try-restart systemd-resolved.service".to_string()));

        // changed by someone else in between: left as it is
        apply(&opts(&[], "", "yes"), root, &mut sc).unwrap();
        std::fs::remove_file(root.join(RESOLV_CONF)).unwrap();
        std::fs::write(root.join(RESOLV_CONF), "nameserver 10.0.0.1\n").unwrap();
        apply(&ResolvedOptions::default(), root, &mut sc).unwrap();
        assert_eq!(
            std::fs::read_to_string(root.join(RESOLV_CONF)).unwrap(),
            "nameserver 10.0.0.1\n"
        );
    }

    #[test]
    fn needs_systemd_resolved() {
        struct Missing;
        impl Systemctl for Missing {
            fn run(&mut self, _: &[&str]) -> (bool, String) {
                (
                    false,
                    "Failed to get unit file state for systemd-resolved.service: No such file or directory".into(),
                )
            }
        }
        let root = tempfile::tempdir().unwrap();
        let e = apply(&opts(&[], "", ""), root.path(), &mut Missing).unwrap_err();
        assert!(e.starts_with("is systemd-resolved installed?"), "{e}");
        assert!(!root.path().join(STATE).exists());
    }
}
