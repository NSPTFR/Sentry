//! System firewall (port of `daemon/firewall`): adds the rules sending new
//! connections and DNS responses to the NFQUEUE, the user's system rules
//! (`system-fw.json`), keeps them loaded and removes them on exit.
//!
//! nftables is driven through `nft -f -`, iptables through iptables and
//! ip6tables; every rule carries a comment (`sentry-key-interception` or
//! `sentry-key-system`) so the ones we added can be told apart.

pub mod config;
pub mod exprs;
pub mod iptables;
pub mod nftables;

use crate::core;
use crate::dns::redirect::Redirect;
use config::SystemConfig;
use notify::{EventKind, RecursiveMode, Watcher};
use parking_lot::Mutex;
use sentry_proto::protocol as pb;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc;
use std::time::Duration;

pub const DEFAULT_CONFIG_FILE: &str = "/etc/sentryd/system-fw.json";
pub const INTERCEPTION_KEY: &str = "sentry-key-interception";
pub const SYSTEM_KEY: &str = "sentry-key-system";
/// The rules of `DNS.Redirect` (`dns::redirect`).
pub const DNS_KEY: &str = "sentry-key-dns";

const DEFAULT_CHECK_INTERVAL: Duration = Duration::from_secs(10);

enum Backend {
    Nft(nftables::Nft),
    Ipt(iptables::Ipt),
}

impl Backend {
    /// Uses the requested firewall, falling back to the other one if its
    /// binary is missing.
    fn new(fw_type: &str, queue_num: u16, bypass: bool) -> anyhow::Result<Backend> {
        let want_ipt = fw_type == iptables::NAME;
        if !want_ipt && !fw_type.is_empty() && fw_type != nftables::NAME {
            crate::warning!("Unknown firewall type {}, using nftables", fw_type);
        }
        let nft = || core::which("nft").map(|b| Backend::Nft(nftables::Nft::new(b, queue_num, bypass)));
        let ipt = || core::which("iptables").map(|b| Backend::Ipt(iptables::Ipt::new(b, queue_num, bypass)));
        let fw = if want_ipt {
            ipt().or_else(|| {
                crate::warning!("iptables not available, trying nftables");
                nft()
            })
        } else {
            nft().or_else(|| {
                crate::warning!("nftables not available, trying iptables");
                ipt()
            })
        };
        fw.ok_or_else(|| anyhow::anyhow!("firewall error: neither iptables nor nftables are available or usable"))
    }

    fn name(&self) -> &'static str {
        match self {
            Backend::Nft(_) => nftables::NAME,
            Backend::Ipt(_) => iptables::NAME,
        }
    }

    /// Brings the rules in line with the configuration. Returns the errors of
    /// the system rules that couldn't be added; fails if the interception
    /// rules couldn't be added.
    fn apply(&mut self, cfg: &SystemConfig, intercept: bool) -> anyhow::Result<Vec<String>> {
        let redirect = *DNS_REDIRECT.lock();
        match self {
            Backend::Nft(n) => {
                let plan = |queue| {
                    let mut plan = nftables::Plan::new(Some(cfg), queue);
                    if let Some(r) = redirect {
                        plan.add_dns_redirect(r);
                    }
                    plan
                };
                let queue = intercept.then_some((n.queue_num, n.bypass));
                let res = n.apply(plan(queue));
                if res.is_err() && intercept {
                    // without interception, the system rules may still be added
                    match n.apply(plan(None)) {
                        Ok(errors) => errors.iter().for_each(|e| crate::warning!("{}", e)),
                        Err(e) => crate::error!("Error adding the system firewall rules: {}", e),
                    }
                }
                res
            }
            Backend::Ipt(i) => i.apply(cfg, intercept, redirect),
        }
    }

    /// Like `apply`, but adding every rule again.
    fn reload(&mut self, cfg: &SystemConfig, intercept: bool) -> anyhow::Result<Vec<String>> {
        match self {
            Backend::Ipt(i) => i.reload(cfg, intercept, *DNS_REDIRECT.lock()),
            Backend::Nft(_) => self.apply(cfg, intercept),
        }
    }

    fn clear(&mut self) {
        match self {
            Backend::Nft(n) => n.clear(),
            Backend::Ipt(i) => i.clear(),
        }
    }

    fn interception_loaded(&self) -> bool {
        match self {
            Backend::Nft(n) => n.interception_loaded(),
            Backend::Ipt(i) => i.interception_loaded(),
        }
    }
}

struct State {
    backend: Backend,
    path: String,
    config: SystemConfig,
    /// Content of the configuration file last loaded or saved.
    raw: String,
    interval: Duration,
    /// Identifies this initialization, for the background threads.
    gen: u64,
    running: bool,
    intercepting: bool,
    /// Dropping it stops the rules checker.
    checker: Option<mpsc::Sender<()>>,
    watcher: Option<notify::RecommendedWatcher>,
}

static STATE: Mutex<Option<State>> = Mutex::new(None);
static GEN: AtomicU64 = AtomicU64::new(0);
/// How the DNS queries are redirected to systemd-resolved, if they are.
static DNS_REDIRECT: Mutex<Option<Redirect>> = Mutex::new(None);

impl State {
    fn apply(&mut self) -> anyhow::Result<Vec<String>> {
        let errors = self.backend.apply(&self.config, self.intercepting)?;
        for e in &errors {
            crate::warning!("{}", e);
        }
        Ok(errors)
    }

    fn enable_interception(&mut self) -> anyhow::Result<()> {
        self.intercepting = true;
        let res = self.apply();
        self.start_checker();
        res?;
        flush_conntrack();
        Ok(())
    }

    fn disable_interception(&mut self) -> anyhow::Result<()> {
        self.checker = None;
        self.intercepting = false;
        self.apply().map(|_| ())
    }

    fn shutdown(&mut self) {
        if !self.running {
            return;
        }
        self.checker = None;
        self.watcher = None;
        self.running = false;
        self.intercepting = false;
        self.backend.clear();
    }

    /// Checks periodically that the interception rules are still loaded (another
    /// tool may have flushed them), adding them again if needed.
    fn start_checker(&mut self) {
        self.checker = None;
        if self.interval.is_zero() {
            crate::info!("Fw rules checker disabled ...");
            return;
        }
        let (tx, rx) = mpsc::channel::<()>();
        let (gen, interval) = (self.gen, self.interval);
        crate::info!("Starting new fw checker every {:?} ...", interval);
        let spawned = std::thread::Builder::new().name("fw-checker".into()).spawn(move || {
            while let Err(mpsc::RecvTimeoutError::Timeout) = rx.recv_timeout(interval) {
                let mut guard = STATE.lock();
                let Some(st) = guard.as_mut().filter(|s| s.gen == gen && s.running && s.intercepting) else {
                    break;
                };
                if st.backend.interception_loaded() {
                    continue;
                }
                crate::important!("{} firewall rules changed, reloading", st.backend.name());
                match st.backend.reload(&st.config, true) {
                    Ok(errors) => {
                        errors.iter().for_each(|e| crate::warning!("{}", e));
                        flush_conntrack();
                    }
                    Err(e) => crate::error!("Error adding the interception rules: {}", e),
                }
            }
            crate::debug!("exit checking firewall rules");
        });
        match spawned {
            Ok(_) => self.checker = Some(tx),
            Err(e) => crate::error!("Could not start the fw rules checker: {}", e),
        }
    }

    /// Reloads the system rules when the configuration file changes.
    fn watch(&mut self) {
        let path = Path::new(&self.path);
        let (Some(dir), Some(name)) = (path.parent(), path.file_name()) else {
            return;
        };
        let (name, gen) = (name.to_owned(), self.gen);
        let handler = move |res: notify::Result<notify::Event>| {
            let Ok(ev) = res else { return };
            if matches!(ev.kind, EventKind::Access(_)) || !ev.paths.iter().any(|p| p.file_name() == Some(&name)) {
                return;
            }
            reload_config(gen);
        };
        let watched = notify::recommended_watcher(handler).and_then(|mut w| {
            w.watch(
                if dir.as_os_str().is_empty() {
                    Path::new(".")
                } else {
                    dir
                },
                RecursiveMode::NonRecursive,
            )?;
            Ok(w)
        });
        match watched {
            Ok(w) => self.watcher = Some(w),
            Err(e) => crate::error!("Could not watch firewall configuration: {}", e),
        }
    }
}

fn flush_conntrack() {
    // already established connections must go through the queue again
    if let Err(e) = crate::netlink::flush_conntrack() {
        crate::error!("error flushing conntrack: {}", e);
    }
}

fn reload_config(gen: u64) {
    let mut guard = STATE.lock();
    let Some(st) = guard.as_mut().filter(|s| s.gen == gen && s.running) else {
        return;
    };
    let Ok(raw) = std::fs::read_to_string(&st.path) else {
        return;
    };
    if raw == st.raw {
        return;
    }
    match SystemConfig::parse(&raw) {
        Ok(cfg) => {
            crate::important!("firewall configuration changed, reloading");
            st.raw = raw;
            st.config = cfg;
            if let Err(e) = st.apply() {
                crate::error!("Error reloading the firewall rules: {}", e);
            }
        }
        // the file may be being written, or the user will fix it
        Err(e) => crate::error!("Error parsing firewall configuration {}: {}", st.path, e),
    }
}

/// Initializes the firewall: removes stale rules, adds the system and
/// interception rules and starts monitoring them.
/// `fw_type`: "nftables" | "iptables" ("" => nftables; falls back to the other
/// one if the binary is missing).
pub fn init(
    fw_type: &str,
    config_path: &str,
    monitor_interval: &str,
    bypass_queue: bool,
    queue_num: u16,
) -> anyhow::Result<()> {
    let mut guard = STATE.lock();
    if let Some(st) = guard.as_mut() {
        st.shutdown();
    }
    let backend = Backend::new(fw_type, queue_num, bypass_queue)?;
    if fw_type.is_empty() || config_path.is_empty() {
        crate::error!(
            "Firewall error: the default configuration seems to be outdated (default-config.json). \
             Get the latest configuration from github."
        );
    }
    let path = if config_path.is_empty() {
        DEFAULT_CONFIG_FILE
    } else {
        config_path
    };
    let interval = core::parse_duration(monitor_interval).unwrap_or_else(|| {
        let fallback = DEFAULT_CHECK_INTERVAL;
        crate::warning!(
            "Invalid rules checker interval {:?} (falling back to {:?})",
            monitor_interval,
            fallback
        );
        DEFAULT_CHECK_INTERVAL
    });
    let (config, raw) = SystemConfig::load(path).unwrap_or_else(|e| {
        crate::error!("{}", e);
        Default::default()
    });

    let mut st = State {
        backend,
        path: path.to_string(),
        config,
        raw,
        interval,
        gen: GEN.fetch_add(1, Ordering::Relaxed) + 1,
        running: true,
        intercepting: false,
        checker: None,
        watcher: None,
    };
    // the daemon may have exited unexpectedly, leaving rules behind
    st.backend.clear();
    if let Err(e) = st.enable_interception() {
        crate::error!("Error while enabling interception: {}", e);
    }
    st.watch();
    crate::info!("Using {} firewall", st.backend.name());
    *guard = Some(st);
    Ok(())
}

/// Stops the firewall and initializes it again.
pub fn reload(
    fw_type: &str,
    config_path: &str,
    monitor_interval: &str,
    bypass_queue: bool,
    queue_num: u16,
) -> anyhow::Result<()> {
    stop();
    init(fw_type, config_path, monitor_interval, bypass_queue, queue_num)
}

/// Removes the interception and system rules, and stops monitoring them.
pub fn stop() {
    if let Some(st) = STATE.lock().as_mut() {
        st.shutdown();
    }
}

pub fn is_running() -> bool {
    STATE.lock().as_ref().is_some_and(|s| s.running)
}

/// "nftables" or "iptables", once initialized.
pub fn name() -> Option<String> {
    STATE.lock().as_ref().map(|s| s.backend.name().to_string())
}

pub fn enable_interception() -> anyhow::Result<()> {
    let mut guard = STATE.lock();
    let st = guard
        .as_mut()
        .filter(|s| s.running)
        .ok_or_else(|| anyhow::anyhow!("firewall not initialized when trying to enable interception"))?;
    st.enable_interception()
}

pub fn disable_interception() -> anyhow::Result<()> {
    let mut guard = STATE.lock();
    let st = guard
        .as_mut()
        .ok_or_else(|| anyhow::anyhow!("firewall not initialized when trying to disable interception"))?;
    if !st.running {
        return Ok(());
    }
    st.disable_interception()
}

/// Redirects the DNS queries of all but systemd-resolved to it
/// (`dns::redirect`), or none: the rules change at once if the firewall
/// runs, else when it starts.
pub fn set_dns_redirect(redirect: Option<Redirect>) -> anyhow::Result<()> {
    if std::mem::replace(&mut *DNS_REDIRECT.lock(), redirect) == redirect {
        return Ok(());
    }
    match STATE.lock().as_mut().filter(|s| s.running) {
        Some(st) => st.apply().map(|_| ()),
        None => Ok(()),
    }
}

/// The system firewall configuration, as sent to the GUI.
pub fn serialize() -> anyhow::Result<pb::SysFirewall> {
    let guard = STATE.lock();
    let st = guard
        .as_ref()
        .ok_or_else(|| anyhow::anyhow!("firewall not initialized"))?;
    Ok(pb::SysFirewall::from(&st.config))
}

/// Saves the configuration received from the GUI and applies it. Returns the
/// errors of the rules that couldn't be added, joined.
pub fn save_configuration(sysfw: &pb::SysFirewall) -> anyhow::Result<()> {
    let mut guard = STATE.lock();
    let st = guard
        .as_mut()
        .ok_or_else(|| anyhow::anyhow!("firewall not initialized"))?;
    let mut cfg = SystemConfig::from(sysfw);
    cfg.ensure_uuids();
    let raw = cfg.to_json()?;
    config::write(&st.path, &raw)?;
    // the watcher will see the same content and skip it
    st.raw = raw;
    st.config = cfg;
    if !st.running {
        return Ok(());
    }
    let errors = st.apply()?;
    if !errors.is_empty() {
        anyhow::bail!("{}", errors.join(", "));
    }
    Ok(())
}
