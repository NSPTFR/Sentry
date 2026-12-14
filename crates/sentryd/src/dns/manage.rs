//! systemd-resolved, run as the system's resolver with the settings of
//! `DNS.Resolved` while `Manage` is on, and put back as it was once it is
//! off.
//!
//! The daemon's sandbox keeps it from changing the system: the changes are
//! made by `sentryd --apply-dns` (the `sentryd-dns.service` unit, which the
//! daemon starts), from the daemon's configuration file:
//! - a drop-in, /etc/systemd/resolved.conf.d/50-sentry.conf, with every
//!   setting of resolved.conf that `DNS.Resolved` sets (`DNS=`, with
//!   `Domains=~.` so that the network's servers are not asked too, unless
//!   told otherwise); a list replaces those of resolved.conf, it is not
//!   added to them; with `DNS.Redirect`, a listener on [::1]:53 too, for
//!   the queries over IPv6 the firewall sends it;
//! - systemd-resolved enabled and started, restarted when the drop-in
//!   changes;
//! - /etc/resolv.conf, a link to its stub's (NetworkManager, reloaded, then
//!   hands it the network's settings), or with the stub off to the one that
//!   lists the servers themselves;
//! - what /etc/resolv.conf was, and whether systemd-resolved was enabled,
//!   kept in /etc/sentryd/dns-state.json to put them back.

use crate::config::ResolvedOptions;
use crate::dns::redirect::STUB6_LISTENER;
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
/// Where it links to with the stub off: the servers themselves.
const SERVERS_LINK: &str = "../run/systemd/resolve/resolv.conf";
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

const YES_NO: &[&str] = &["yes", "no"];
const YES_RESOLVE_NO: &[&str] = &["yes", "resolve", "no"];

/// The record types systemd-resolved knows (`resolvectl --type=help`,
/// systemd 259).
const RECORD_TYPES: &str = "A NS MD MF CNAME SOA MB MG MR NULL WKS PTR HINFO MINFO MX TXT RP AFSDB X25 ISDN RT \
    NSAP NSAP-PTR SIG KEY PX GPOS AAAA LOC NXT EID NIMLOC SRV ATMA NAPTR KX CERT A6 DNAME SINK OPT APL DS SSHFP \
    IPSECKEY RRSIG NSEC DNSKEY DHCID NSEC3 NSEC3PARAM TLSA SMIMEA HIP NINFO RKEY TALINK CDS CDNSKEY OPENPGPKEY CSYNC \
    ZONEMD SVCB HTTPS SPF UINFO UID GID UNSPEC NID L32 L64 LP EUI48 EUI64 TKEY TSIG IXFR AXFR MAILB MAILA ANY URI CAA \
    AVC DOA AMTRELAY RESINFO TA DLV";

fn port_ok(p: &str) -> bool {
    p.parse::<u16>().is_ok_and(|p| p > 0)
}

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

/// Whether `s` is a domain as `Domains=` takes them: a name, or `~` and a
/// name or `.` (all of them).
pub fn valid_domain(s: &str) -> bool {
    let (route_only, name) = s.strip_prefix('~').map_or((false, s), |n| (true, n));
    if name == "." {
        return route_only;
    }
    let name = name.strip_suffix('.').unwrap_or(name);
    let label = |l: &str| {
        !l.is_empty() && l.len() <= 63 && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    };
    name.len() <= 253 && name.split('.').all(label)
}

/// Whether `s` is an address the stub can listen on, as
/// `DNSStubListenerExtra=` takes them: `[udp:|tcp:]address[:port]`, an IPv6
/// address with a port in brackets.
pub fn valid_listener(s: &str) -> bool {
    let addr = s.strip_prefix("udp:").or_else(|| s.strip_prefix("tcp:")).unwrap_or(s);
    if let Some(v6) = addr.strip_prefix('[') {
        return v6
            .split_once("]:")
            .is_some_and(|(ip, port)| ip.parse::<std::net::Ipv6Addr>().is_ok() && port_ok(port));
    }
    addr.parse::<IpAddr>().is_ok()
        || addr
            .split_once(':')
            .is_some_and(|(ip, port)| ip.parse::<std::net::Ipv4Addr>().is_ok() && port_ok(port))
}

/// "a, b or c"
fn either(values: &[&str]) -> String {
    match values {
        [rest @ .., last] if !rest.is_empty() => format!("{} or {last}", rest.join(", ")),
        _ => values.join(""),
    }
}

/// The settings that take one of a few values, in resolved.conf's order:
/// their name (in resolved.conf and `DNS.Resolved`), value and choices.
fn choices(o: &ResolvedOptions) -> [(&'static str, &str, &'static [&'static str]); 9] {
    [
        ("LLMNR", &o.llmnr, YES_RESOLVE_NO),
        ("MulticastDNS", &o.multicast_dns, YES_RESOLVE_NO),
        ("DNSSEC", &o.dnssec, &["yes", "allow-downgrade", "no"]),
        ("DNSOverTLS", &o.dns_over_tls, &["yes", "opportunistic", "no"]),
        ("Cache", &o.cache, &["yes", "no-negative", "no"]),
        ("CacheFromLocalhost", &o.cache_from_localhost, YES_NO),
        ("DNSStubListener", &o.stub_listener, &["yes", "udp", "tcp", "no"]),
        ("ReadEtcHosts", &o.read_etc_hosts, YES_NO),
        ("ResolveUnicastSingleLabel", &o.resolve_unicast_single_label, YES_NO),
    ]
}

/// The first of `values` that `ok` refuses, as an error.
fn check(key: &str, values: &[String], ok: impl Fn(&str) -> bool, what: &str) -> Result<(), String> {
    match values.iter().find(|v| !ok(v)) {
        Some(bad) => Err(format!("DNS.Resolved.{key}: {bad:?} is not {what}")),
        None => Ok(()),
    }
}

/// Writes a list setting: emptied first, so that it replaces the one of
/// resolved.conf instead of adding to it.
fn push_list(text: &mut String, key: &str, values: &[String]) {
    text.push_str(&format!("{key}=\n"));
    if !values.is_empty() {
        text.push_str(&format!("{key}={}\n", values.join(" ")));
    }
}

/// The drop-in for `o`, or what is wrong with it. With `stub6`,
/// systemd-resolved listens on [::1]:53 too (`dns::redirect::STUB6`).
pub fn drop_in(o: &ResolvedOptions, stub6: bool) -> Result<String, String> {
    const SERVER: &str = "address[:port][%interface][#name]";
    check("Servers", &o.servers, valid_server, SERVER)?;
    check(
        "FallbackServers",
        o.fallback_servers.as_deref().unwrap_or_default(),
        valid_server,
        SERVER,
    )?;
    check("Domains", &o.domains, valid_domain, "a domain, ~domain or ~.")?;
    check(
        "DNSStubListenerExtra",
        &o.stub_listener_extra,
        valid_listener,
        "[udp:|tcp:]address[:port]",
    )?;
    check(
        "RefuseRecordTypes",
        &o.refuse_record_types,
        |t| RECORD_TYPES.split_whitespace().any(|known| known == t),
        "a record type (A, AAAA, TXT...)",
    )?;
    for (key, value, allowed) in choices(o) {
        if !value.is_empty() && !allowed.contains(&value) {
            return Err(format!("DNS.Resolved.{key}: {value:?} is not {}", either(allowed)));
        }
    }

    let mut text =
        String::from("# Written by sentryd, from DNS.Resolved in its configuration: change it there.\n[Resolve]\n");
    if !o.servers.is_empty() {
        push_list(&mut text, "DNS", &o.servers);
    }
    if let Some(fallback) = &o.fallback_servers {
        push_list(&mut text, "FallbackDNS", fallback);
    }
    // the default route: the network's servers are not asked too (added to
    // the domains of resolved.conf, unless there are others here)
    let default_route = o.servers_only && !o.servers.is_empty() && !o.domains.iter().any(|d| d == "~.");
    if !o.domains.is_empty() {
        let mut domains = o.domains.clone();
        if default_route {
            domains.push("~.".into());
        }
        push_list(&mut text, "Domains", &domains);
    } else if default_route {
        text.push_str("Domains=~.\n");
    }
    for (key, value, _) in choices(o) {
        if !value.is_empty() {
            text.push_str(&format!("{key}={value}\n"));
        }
        if key == "DNSStubListener" {
            if !o.stub_listener_extra.is_empty() {
                // (one address each)
                text.push_str("DNSStubListenerExtra=\n");
                for extra in &o.stub_listener_extra {
                    text.push_str(&format!("DNSStubListenerExtra={extra}\n"));
                }
            }
            // (added to those of resolved.conf if there are none here)
            let stub6_set = o
                .stub_listener_extra
                .iter()
                .any(|e| ["::1", STUB6_LISTENER].contains(&e.as_str()));
            if stub6 && !stub6_set {
                text.push_str(&format!("DNSStubListenerExtra={STUB6_LISTENER}\n"));
            }
        }
    }
    if o.stale_retention_sec > 0 {
        text.push_str(&format!("StaleRetentionSec={}\n", o.stale_retention_sec));
    }
    if !o.refuse_record_types.is_empty() {
        push_list(&mut text, "RefuseRecordTypes", &o.refuse_record_types);
    }
    Ok(text)
}

/// Where /etc/resolv.conf links to with `o`.
fn resolv_target(o: &ResolvedOptions) -> &'static str {
    if o.stub_listener == "no" {
        SERVERS_LINK
    } else {
        STUB_LINK
    }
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

/// Whether `path` links to `target`.
fn links_to(path: &Path, target: &str) -> bool {
    std::fs::read_link(path).is_ok_and(|t| t == Path::new(target))
}

fn must(sc: &mut dyn Systemctl, args: &[&str]) -> Result<(), String> {
    match sc.run(args) {
        (true, _) => Ok(()),
        (false, said) => Err(format!("systemctl {}: {said}", args.join(" "))),
    }
}

/// Brings the system under `root` in line with `o` (and `stub6`, see
/// [`drop_in`]). What it did, or why it stopped.
pub fn apply(o: &ResolvedOptions, stub6: bool, root: &Path, sc: &mut dyn Systemctl) -> Result<Vec<String>, String> {
    let (state_path, drop_in_path, resolv) = (root.join(STATE), root.join(DROP_IN), root.join(RESOLV_CONF));
    let mut done = Vec::new();
    if !o.manage {
        return match read_state(&state_path)? {
            Some(state) => put_back(state, &state_path, &drop_in_path, &resolv, sc),
            None => Ok(done),
        };
    }
    // a wrong setting changes nothing
    let conf = drop_in(o, stub6)?;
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
    let target = resolv_target(o);
    if !links_to(&resolv, target) {
        link(&resolv, Path::new(target))?;
        done.push(format!("/{RESOLV_CONF} links to {target}"));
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
    let ours = [STUB_LINK, SERVERS_LINK].into_iter().find(|t| links_to(resolv, t));
    if ours.is_some_and(|t| state.resolv_conf != Original::Link(t.into())) {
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

/// Has the system brought in line with `o` and `stub6` ([`apply`]), from
/// `config_file`: by sentryd-dns.service (outside the daemon's sandbox) if
/// it is installed and reads that file (the default one), here otherwise.
/// What happened.
pub fn sync(config_file: &str, o: &ResolvedOptions, stub6: bool) -> Result<String, String> {
    if config_file == crate::config::DEFAULT_CONFIG_FILE {
        match SystemSystemctl.run(&["start", UNIT]) {
            (true, _) => return Ok(format!("applied by {UNIT} (journalctl -u {UNIT})")),
            (false, said) if !said.contains("not found") => {
                return Err(format!("{UNIT} failed: {said} (journalctl -u {UNIT})"))
            }
            _ => {}
        }
    }
    let done = apply(o, stub6, Path::new("/"), &mut SystemSystemctl)?;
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
            servers: strings(servers),
            dns_over_tls: dot.into(),
            dnssec: dnssec.into(),
            ..Default::default()
        }
    }

    fn strings(list: &[&str]) -> Vec<String> {
        list.iter().map(|s| s.to_string()).collect()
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
    fn domains_and_listeners() {
        for ok in [
            "lan",
            "~.",
            "~corp.example.",
            "home.arpa",
            "_tcp.example",
            "~xn--caf-dma.test",
        ] {
            assert!(valid_domain(ok), "{ok}");
        }
        for bad in [
            "",
            ".",
            "~",
            "a..b",
            "a b",
            "a\nDNS=1.1.1.1",
            "café.test",
            &"a".repeat(64),
        ] {
            assert!(!valid_domain(bad), "{bad:?}");
        }
        for ok in [
            "192.168.10.10",
            "2001:db8:0:f102::10",
            "192.168.10.11:9953",
            "[2001:db8:0:f102::11]:9953",
            "tcp:192.168.10.12",
            "udp:2001:db8:0:f102::12",
            "tcp:192.168.10.13:9953",
            "udp:[2001:db8:0:f102::13]:9953",
        ] {
            assert!(valid_listener(ok), "{ok}");
        }
        for bad in [
            "",
            "udp:",
            "sctp:1.2.3.4",
            "1.2.3.4:0",
            "[::1]",
            "[::1]:",
            "::1:53x",
            "1.2.3.4 5.6.7.8",
        ] {
            assert!(!valid_listener(bad), "{bad:?}");
        }
    }

    /// With DNS.Redirect, it listens on [::1]:53 too, for the queries over
    /// IPv6: added to the listeners of resolved.conf, or to those set here.
    #[test]
    fn listens_on_ipv6_for_the_redirect() {
        const HEAD: &str =
            "# Written by sentryd, from DNS.Resolved in its configuration: change it there.\n[Resolve]\n";
        assert_eq!(
            drop_in(&opts(&[], "", ""), true).unwrap(),
            format!("{HEAD}DNSStubListenerExtra=[::1]:53\n")
        );
        let mut o = opts(&[], "", "");
        o.stub_listener = "yes".into();
        o.stub_listener_extra = vec!["192.168.1.2".into()];
        assert_eq!(
            drop_in(&o, true).unwrap(),
            format!(
                "{HEAD}DNSStubListener=yes\nDNSStubListenerExtra=\nDNSStubListenerExtra=192.168.1.2\n\
                 DNSStubListenerExtra=[::1]:53\n"
            )
        );
        for already in ["::1", "[::1]:53"] {
            o.stub_listener_extra = vec![already.into()];
            assert_eq!(
                drop_in(&o, true).unwrap(),
                format!("{HEAD}DNSStubListener=yes\nDNSStubListenerExtra=\nDNSStubListenerExtra={already}\n")
            );
        }
        o.stub_listener_extra = vec!["udp:[::1]:53".into()];
        assert!(drop_in(&o, true).unwrap().ends_with("DNSStubListenerExtra=[::1]:53\n"));
    }

    #[test]
    fn drop_ins() {
        const HEAD: &str =
            "# Written by sentryd, from DNS.Resolved in its configuration: change it there.\n[Resolve]\n";
        assert_eq!(
            drop_in(
                &opts(
                    &["9.9.9.9#dns.quad9.net", "2620:fe::fe#dns.quad9.net"],
                    "yes",
                    "allow-downgrade"
                ),
                false
            )
            .unwrap(),
            format!(
                "{HEAD}DNS=\nDNS=9.9.9.9#dns.quad9.net 2620:fe::fe#dns.quad9.net\nDomains=~.\n\
                 DNSSEC=allow-downgrade\nDNSOverTLS=yes\n"
            )
        );
        assert_eq!(drop_in(&opts(&[], "", ""), false).unwrap(), HEAD);
        assert_eq!(
            drop_in(&opts(&[], "opportunistic", ""), false).unwrap(),
            format!("{HEAD}DNSOverTLS=opportunistic\n")
        );
        assert!(drop_in(&opts(&["x"], "", ""), false).is_err());
        assert!(drop_in(&opts(&[], "maybe", ""), false).is_err());
        assert!(drop_in(&opts(&[], "", "true"), false).is_err());

        // all of them
        let all = ResolvedOptions {
            servers_only: false,
            fallback_servers: Some(strings(&["1.1.1.1#cloudflare-dns.com"])),
            domains: strings(&["lan", "~corp.example"]),
            llmnr: "resolve".into(),
            multicast_dns: "no".into(),
            cache: "no-negative".into(),
            cache_from_localhost: "yes".into(),
            stub_listener: "udp".into(),
            stub_listener_extra: strings(&["192.168.1.2", "tcp:[fd00::2]:5353"]),
            read_etc_hosts: "no".into(),
            resolve_unicast_single_label: "yes".into(),
            stale_retention_sec: 3600,
            refuse_record_types: strings(&["AAAA", "TXT"]),
            ..opts(&["9.9.9.9"], "opportunistic", "no")
        };
        assert_eq!(
            drop_in(&all, false).unwrap(),
            format!(
                "{HEAD}DNS=\nDNS=9.9.9.9\nFallbackDNS=\nFallbackDNS=1.1.1.1#cloudflare-dns.com\n\
                 Domains=\nDomains=lan ~corp.example\nLLMNR=resolve\nMulticastDNS=no\nDNSSEC=no\n\
                 DNSOverTLS=opportunistic\nCache=no-negative\nCacheFromLocalhost=yes\nDNSStubListener=udp\n\
                 DNSStubListenerExtra=\nDNSStubListenerExtra=192.168.1.2\nDNSStubListenerExtra=tcp:[fd00::2]:5353\n\
                 ReadEtcHosts=no\nResolveUnicastSingleLabel=yes\nStaleRetentionSec=3600\n\
                 RefuseRecordTypes=\nRefuseRecordTypes=AAAA TXT\n"
            )
        );
        // no fallback servers at all; ~. not twice
        let with_domains = ResolvedOptions {
            domains: strings(&["lan"]),
            ..opts(&["9.9.9.9"], "", "")
        };
        assert_eq!(
            drop_in(&with_domains, false).unwrap(),
            format!("{HEAD}DNS=\nDNS=9.9.9.9\nDomains=\nDomains=lan ~.\n")
        );
        let none = ResolvedOptions {
            fallback_servers: Some(Vec::new()),
            domains: strings(&["~."]),
            ..opts(&["9.9.9.9"], "", "")
        };
        assert_eq!(
            drop_in(&none, false).unwrap(),
            format!("{HEAD}DNS=\nDNS=9.9.9.9\nFallbackDNS=\nDomains=\nDomains=~.\n")
        );

        for (bad, key) in [
            (
                ResolvedOptions {
                    fallback_servers: Some(strings(&["dns.quad9.net"])),
                    ..all.clone()
                },
                "FallbackServers",
            ),
            (
                ResolvedOptions {
                    domains: strings(&["a b"]),
                    ..all.clone()
                },
                "Domains",
            ),
            (
                ResolvedOptions {
                    llmnr: "maybe".into(),
                    ..all.clone()
                },
                "LLMNR",
            ),
            (
                ResolvedOptions {
                    multicast_dns: "true".into(),
                    ..all.clone()
                },
                "MulticastDNS",
            ),
            (
                ResolvedOptions {
                    cache: "resolve".into(),
                    ..all.clone()
                },
                "Cache",
            ),
            (
                ResolvedOptions {
                    cache_from_localhost: "1".into(),
                    ..all.clone()
                },
                "CacheFromLocalhost",
            ),
            (
                ResolvedOptions {
                    stub_listener: "both".into(),
                    ..all.clone()
                },
                "DNSStubListener",
            ),
            (
                ResolvedOptions {
                    stub_listener_extra: strings(&["eth0"]),
                    ..all.clone()
                },
                "DNSStubListenerExtra",
            ),
            (
                ResolvedOptions {
                    read_etc_hosts: "No".into(),
                    ..all.clone()
                },
                "ReadEtcHosts",
            ),
            (
                ResolvedOptions {
                    resolve_unicast_single_label: "on".into(),
                    ..all.clone()
                },
                "ResolveUnicastSingleLabel",
            ),
            (
                ResolvedOptions {
                    refuse_record_types: strings(&["aaaa"]),
                    ..all.clone()
                },
                "RefuseRecordTypes",
            ),
        ] {
            let e = drop_in(&bad, false).unwrap_err();
            assert!(e.starts_with(&format!("DNS.Resolved.{key}: ")), "{e}");
        }
        assert_eq!(
            drop_in(
                &ResolvedOptions {
                    cache: "x".into(),
                    ..all
                },
                false
            )
            .unwrap_err(),
            "DNS.Resolved.Cache: \"x\" is not yes, no-negative or no"
        );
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
        let done = apply(&o, false, root, &mut sc).unwrap();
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
        assert!(apply(&o, false, root, &mut sc).unwrap().is_empty());
        assert_eq!(sc.calls.len(), 2, "{:?}", sc.calls);
        // a new setting: restarted
        sc.calls.clear();
        let o2 = opts(&["9.9.9.9#dns.quad9.net"], "opportunistic", "");
        assert_eq!(apply(&o2, false, root, &mut sc).unwrap().len(), 2);
        assert_eq!(sc.calls.last().unwrap(), "restart systemd-resolved.service");
        // a wrong one changes nothing
        assert!(apply(&opts(&["nope"], "", ""), false, root, &mut sc).is_err());
        assert!(std::fs::read_to_string(root.join(DROP_IN))
            .unwrap()
            .contains("opportunistic"));

        // off: all back as it was, systemd-resolved disabled again
        sc.calls.clear();
        let off = ResolvedOptions::default();
        let done = apply(&off, false, root, &mut sc).unwrap();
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
        assert!(apply(&off, false, root, &mut sc).unwrap().is_empty());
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
        apply(&opts(&[], "", "yes"), false, root, &mut sc).unwrap();
        assert!(links_to(&root.join(RESOLV_CONF), STUB_LINK));
        apply(&ResolvedOptions::default(), false, root, &mut sc).unwrap();
        assert_eq!(
            std::fs::read_link(root.join(RESOLV_CONF)).unwrap(),
            Path::new("/run/NetworkManager/resolv.conf")
        );
        assert!(sc.calls.contains(&"try-restart systemd-resolved.service".to_string()));

        // changed by someone else in between: left as it is
        apply(&opts(&[], "", "yes"), false, root, &mut sc).unwrap();
        std::fs::remove_file(root.join(RESOLV_CONF)).unwrap();
        std::fs::write(root.join(RESOLV_CONF), "nameserver 10.0.0.1\n").unwrap();
        apply(&ResolvedOptions::default(), false, root, &mut sc).unwrap();
        assert_eq!(
            std::fs::read_to_string(root.join(RESOLV_CONF)).unwrap(),
            "nameserver 10.0.0.1\n"
        );
    }

    #[test]
    fn without_the_stub_lists_the_servers() {
        let root = tempfile::tempdir().unwrap();
        let root = root.path();
        std::fs::create_dir_all(root.join("etc/sentryd")).unwrap();
        symlink(STUB_LINK, root.join(RESOLV_CONF)).unwrap();
        let mut sc = Fake {
            calls: Vec::new(),
            enabled: true,
            active: true,
        };
        let off = ResolvedOptions {
            stub_listener: "no".into(),
            ..opts(&["9.9.9.9"], "", "")
        };
        let done = apply(&off, false, root, &mut sc).unwrap();
        assert!(
            done.contains(&format!("/{RESOLV_CONF} links to {SERVERS_LINK}")),
            "{done:?}"
        );
        assert!(links_to(&root.join(RESOLV_CONF), SERVERS_LINK));
        // on again: the stub
        apply(&opts(&["9.9.9.9"], "", ""), false, root, &mut sc).unwrap();
        assert!(links_to(&root.join(RESOLV_CONF), STUB_LINK));
        // off, then no longer managed: as it was (the stub's)
        apply(&off, false, root, &mut sc).unwrap();
        apply(&ResolvedOptions::default(), false, root, &mut sc).unwrap();
        assert!(links_to(&root.join(RESOLV_CONF), STUB_LINK));
        assert!(!root.join(STATE).exists());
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
        let e = apply(&opts(&[], "", ""), false, root.path(), &mut Missing).unwrap_err();
        assert!(e.starts_with("is systemd-resolved installed?"), "{e}");
        assert!(!root.path().join(STATE).exists());
    }
}
