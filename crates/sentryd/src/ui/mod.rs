//! gRPC client towards the GUI (port of `daemon/ui`). The daemon is the
//! gRPC *client*: it connects to the UI server, pings it with statistics,
//! asks it what to do with unknown connections and listens for
//! notifications (rule / config / firewall changes, tasks).

mod alerts;
mod notifications;
pub mod transport;
pub mod trust;

use crate::config::{self, Config};
use crate::conman::Connection;
use crate::loggers::LoggerManager;
use crate::rule::{Loader, Rule, ALLOW, DENY, ONCE};
use crate::statistics::Statistics;
use crate::tasks::{self, TaskManager};
use crate::{firewall, netlink, procmon};
use notify::Watcher;
use parking_lot::{Mutex, RwLock};
use sentry_proto::protocol as pb;
use sentry_proto::protocol::ui_client::UiClient;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Weak};
use std::time::Duration;
use tokio::sync::mpsc;
use tonic::transport::Channel;

pub use alerts::{new_alert, AlertData};

const MAX_QUEUED_ALERTS: usize = 1024;
/// `"Firewall": "none"` leaves the system firewall alone: the NFQUEUE rules
/// must then be set up by the administrator.
pub const FIREWALL_NONE: &str = "none";
const ASK_TIMEOUT: Duration = Duration::from_secs(120);

struct Defaults {
    /// Applied when the GUI is not connected (from the daemon config).
    disconnected_action: String,
    disconnected_duration: String,
    /// Applied when the GUI is connected but busy (from the GUI config).
    connected_action: String,
}

/// Where the GUI is, and who may be it: read at once, so that a GUI is never
/// dialled with the settings of another address.
#[derive(Debug, Clone, Default)]
struct Link {
    address: String,
    auth: config::ServerAuth,
    allowed_uids: Vec<u32>,
}

/// What is set once, at start, over the configuration's values.
#[derive(Debug, Clone, Default)]
pub struct StartOptions {
    /// The queue the daemon listens on: the firewall rules send the packets
    /// there, whatever FwOptions.QueueNum becomes.
    pub queue_num: u16,
    /// The command line's system firewall file, if any.
    pub fw_config_file: String,
    /// The command line's rules directory, if any.
    pub rules_path: String,
}

pub struct Client {
    me: Weak<Client>,
    rt: tokio::runtime::Handle,
    config_file: String,
    start: StartOptions,
    config: RwLock<Config>,
    link: RwLock<Link>,
    rules: Arc<Loader>,
    stats: Arc<Statistics>,
    loggers: Arc<LoggerManager>,
    pub tasks: Arc<TaskManager>,
    grpc: RwLock<Option<UiClient<Channel>>>,
    connected: AtomicBool,
    is_asking: AtomicBool,
    defaults: RwLock<Defaults>,
    alerts_tx: mpsc::Sender<pb::Alert>,
    connected_tx: tokio::sync::watch::Sender<bool>,
    /// Bumped on every connection and disconnection: what belongs to an
    /// older one (a notification loop, an answer, a connection made with
    /// the GUI's previous settings) is dropped.
    generation: Mutex<u64>,
    shutdown: tokio::sync::watch::Sender<bool>,
    config_watcher: Mutex<Option<notify::RecommendedWatcher>>,
    polling: AtomicBool,
    /// The configuration file the GUI holds (newlines removed, as sent in
    /// Subscribe): a reload of the same text does not subscribe again.
    last_config: Mutex<String>,
}

/// The GUI is being asked about a connection while this lives.
pub struct Asking<'a>(&'a Client);

impl Drop for Asking<'_> {
    fn drop(&mut self) {
        self.0.is_asking.store(false, Ordering::Release);
    }
}

impl Client {
    /// Creates the client and applies the on-disk configuration (which also
    /// initializes the firewall), like upstream's `ui.NewClient`.
    pub fn new(
        rt: tokio::runtime::Handle,
        socket_path: &str,
        start: StartOptions,
        config_file: &str,
        stats: Arc<Statistics>,
        rules: Arc<Loader>,
        loggers: Arc<LoggerManager>,
    ) -> Arc<Client> {
        let (alerts_tx, alerts_rx) = mpsc::channel(MAX_QUEUED_ALERTS);
        let (connected_tx, _) = tokio::sync::watch::channel(false);
        let (shutdown, _) = tokio::sync::watch::channel(false);
        let mut cfg = Config::default();
        cfg.rules.path = rules.path();
        let c = Arc::new_cyclic(|me| Client {
            me: me.clone(),
            rt: rt.clone(),
            config_file: if config_file.is_empty() {
                config::DEFAULT_CONFIG_FILE.into()
            } else {
                config_file.into()
            },
            start,
            config: RwLock::new(cfg),
            link: RwLock::new(Link::default()),
            rules,
            stats,
            loggers,
            tasks: {
                let _g = rt.enter();
                TaskManager::new()
            },
            grpc: RwLock::new(None),
            connected: AtomicBool::new(false),
            is_asking: AtomicBool::new(false),
            defaults: RwLock::new(Defaults {
                disconnected_action: ALLOW.into(),
                disconnected_duration: ONCE.into(),
                connected_action: DENY.into(),
            }),
            alerts_tx,
            connected_tx,
            generation: Mutex::new(0),
            shutdown,
            config_watcher: Mutex::new(None),
            polling: AtomicBool::new(false),
            last_config: Mutex::new(String::new()),
        });
        rt.spawn(alerts::dispatcher(c.clone(), alerts_rx));
        c.load_disk_configuration(false);
        if !socket_path.is_empty() {
            c.link.write().address = socket_path.to_string();
        }
        rt.spawn(forward_disk_tasks(c.clone()));
        let tasks_path = c.config.read().tasks.config_path.clone();
        let _rt = rt.enter();
        if let Err(e) = c.tasks.load_task_file(&tasks_path) {
            crate::warning!("error loading tasks file {}: {}", tasks_path, e);
        }
        c
    }

    fn arc(&self) -> Arc<Client> {
        self.me.upgrade().expect("client alive")
    }

    pub fn config(&self) -> Config {
        self.config.read().clone()
    }

    pub fn intercept_unknown(&self) -> bool {
        self.config.read().intercept_unknown
    }

    pub fn connected(&self) -> bool {
        self.connected.load(Ordering::Relaxed)
    }

    pub fn default_action(&self) -> String {
        let d = self.defaults.read();
        if self.connected() {
            d.connected_action.clone()
        } else {
            d.disconnected_action.clone()
        }
    }

    pub fn default_duration(&self) -> String {
        self.defaults.read().disconnected_duration.clone()
    }

    pub fn is_asking(&self) -> bool {
        self.is_asking.load(Ordering::Relaxed)
    }

    /// Marks the client as busy asking, until the returned guard is
    /// dropped (even by a panic: otherwise the GUI would never be asked
    /// again); None if it already was.
    pub fn try_start_asking(&self) -> Option<Asking<'_>> {
        self.is_asking
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Relaxed)
            .ok()
            .map(|_| Asking(self))
    }

    /// Starts the background connection poller.
    pub fn connect(&self) {
        if self.polling.swap(true, Ordering::SeqCst) {
            return;
        }
        self.rt.spawn(self.arc().poller());
    }

    pub fn close(&self) {
        let _ = self.shutdown.send(true);
        self.tasks.stop_all();
    }

    async fn poller(self: Arc<Self>) {
        let mut shutdown = self.shutdown.subscribe();
        crate::debug!("UI service poller started for socket {}", self.link.read().address);
        // The last refusal of an untrusted GUI, logged once.
        let mut refused: Option<String> = None;
        loop {
            if *shutdown.borrow() {
                break;
            }
            // (before the settings: a change made after is seen when the
            // connection is made)
            let generation = self.current_generation();
            let link = self.link.read().clone();
            if link.address.is_empty() {
                crate::error!("client.Server address not set, exiting");
                break;
            }
            if !self.connected() {
                let trust = trust::Trust::new(&link.allowed_uids);
                match transport::connect(&link.address, &link.auth, &trust).await {
                    Ok(ch) => {
                        refused = None;
                        let client = UiClient::new(ch).accept_compressed(tonic::codec::CompressionEncoding::Gzip);
                        if self.ping_with(client.clone()).await.is_ok() {
                            self.on_connected(generation, client, &link.address);
                        }
                    }
                    Err(e) => match transport::untrusted(&e).map(|u| u.to_string()) {
                        Some(why) if refused.as_deref() != Some(why.as_str()) => {
                            crate::warning!("{}", why);
                            refused = Some(why);
                        }
                        Some(_) => {}
                        None => {
                            refused = None;
                            crate::debug!("Error while connecting to UI service: {}", e)
                        }
                    },
                }
            } else if let Err(e) = self.ping().await {
                crate::debug!("Error while pinging UI service: {}", e);
                if self.connected() {
                    crate::error!("Connection to the UI service lost.");
                }
                self.disconnect();
            }
            tokio::select! {
                _ = tokio::time::sleep(Duration::from_secs(1)) => {}
                _ = shutdown.changed() => {}
            }
        }
        self.polling.store(false, Ordering::SeqCst);
        crate::info!("uiClient exit");
    }

    /// The GUI dialled at `generation` answered: it is now the GUI, unless
    /// its settings changed since (it was dialled with the previous ones:
    /// it may be another address's, or no longer trusted).
    fn on_connected(&self, generation: u64, client: UiClient<Channel>, address: &str) {
        let mut g = self.generation.lock();
        if *g != generation {
            crate::debug!(
                "The GUI's settings changed while connecting to {}: connecting again",
                address
            );
            return;
        }
        *g += 1;
        *self.grpc.write() = Some(client);
        self.connected.store(true, Ordering::SeqCst);
        let _ = self.connected_tx.send(true);
        crate::info!("Connected to the UI service on {}", address);
        self.rt.spawn(self.arc().subscribe(*g));
    }

    fn disconnect(&self) {
        {
            let mut g = self.generation.lock();
            *g += 1;
            *self.grpc.write() = None;
            if self.connected.swap(false, Ordering::SeqCst) {
                let _ = self.connected_tx.send(false);
            }
        }
        self.tasks.stop_temp_tasks();
    }

    fn grpc(&self) -> Option<UiClient<Channel>> {
        self.grpc.read().clone()
    }

    async fn ping(&self) -> anyhow::Result<()> {
        let client = self.grpc().ok_or_else(|| anyhow::anyhow!("service is not connected"))?;
        self.ping_with(client).await
    }

    async fn ping_with(&self, mut client: UiClient<Channel>) -> anyhow::Result<()> {
        let id = crate::core::unix_nanos();
        let req = pb::PingRequest {
            id,
            stats: Some(self.stats.serialize()),
        };
        let mut req = tonic::Request::new(req);
        req.set_timeout(Duration::from_secs(1));
        let pong = tokio::time::timeout(Duration::from_secs(2), client.ping(req)).await??;
        if pong.get_ref().id != id {
            anyhow::bail!("Expected pong with id 0x{:x}, got 0x{:x}", id, pong.get_ref().id);
        }
        Ok(())
    }

    /// Asks the user what to do with `con` (blocking the calling thread).
    /// None if the GUI is disconnected before it answers (it may no longer
    /// be trusted).
    pub fn ask(&self, con: &Connection) -> Option<Rule> {
        let generation = self.current_generation();
        let mut client = self.grpc()?;
        let req = con.serialize();
        let res = self.rt.block_on(async move {
            let mut r = tonic::Request::new(req);
            r.set_timeout(ASK_TIMEOUT);
            tokio::time::timeout(ASK_TIMEOUT, client.ask_rule(r)).await
        });
        match res {
            Ok(Ok(_)) if self.current_generation() != generation => {
                crate::warning!("The GUI was disconnected before it answered, answer ignored: {}", con);
                None
            }
            Ok(Ok(reply)) => match Rule::deserialize(reply.get_ref()) {
                Ok(r) => Some(r),
                Err(e) => {
                    crate::warning!("Invalid rule received: {}", e);
                    None
                }
            },
            Ok(Err(e)) => {
                crate::warning!("Error while asking for rule: {} - {}", e, con);
                None
            }
            Err(_) => {
                crate::warning!("Timeout while asking for rule: {}", con);
                None
            }
        }
    }

    pub fn post_alert(
        &self,
        atype: pb::alert::Type,
        what: pb::alert::What,
        action: pb::alert::Action,
        prio: pb::alert::Priority,
        data: AlertData,
    ) {
        let alert = new_alert(atype, what, action, prio, data);
        if self.alerts_tx.try_send(alert).is_err() {
            crate::debug!("PostAlert() queue full, dropping alert");
        }
    }

    pub fn send_info_alert(&self, msg: &str) {
        self.post_alert(
            pb::alert::Type::Info,
            pb::alert::What::Generic,
            pb::alert::Action::ShowAlert,
            pb::alert::Priority::Low,
            AlertData::Text(msg.into()),
        );
    }

    pub fn send_warning_alert(&self, msg: &str) {
        self.post_alert(
            pb::alert::Type::Warning,
            pb::alert::What::Generic,
            pb::alert::Action::ShowAlert,
            pb::alert::Priority::Medium,
            AlertData::Text(msg.into()),
        );
    }

    pub fn send_error_alert(&self, msg: &str) {
        self.post_alert(
            pb::alert::Type::Error,
            pb::alert::What::Generic,
            pb::alert::Action::ShowAlert,
            pb::alert::Priority::High,
            AlertData::Text(msg.into()),
        );
    }

    fn client_config(&self) -> pb::ClientConfig {
        let raw = std::fs::read_to_string(&self.config_file).unwrap_or_default();
        let sysfw = match firewall::serialize() {
            Ok(fw) => Some(fw),
            Err(e) => {
                crate::warning!("firewall.Serialize() error: {}", e);
                None
            }
        };
        let config = raw.replace('\n', "");
        *self.last_config.lock() = config.clone();
        pb::ClientConfig {
            id: 0,
            name: crate::core::hostname(),
            version: crate::core::kernel_version(),
            is_firewall_running: firewall::is_running(),
            config,
            log_level: crate::log::get_log_level().max(0) as u32,
            rules: self.rules.get_all().iter().map(|r| r.serialize()).collect(),
            system_firewall: sysfw,
        }
    }

    // ---- configuration -------------------------------------------------

    fn load_disk_configuration(&self, reload: bool) {
        match Config::load(&self.config_file) {
            Ok((cfg, raw)) => {
                if let Err(e) = self.apply_configuration(reload, cfg) {
                    crate::error!("[client] error loading config file: {}", e);
                    self.send_warning_alert(&e);
                }
                // The GUI edits its copy of the file: keep it current, but
                // only when the text changed (not for the GUI's own changes,
                // nor for the second event of a save, e.g. its chmod), as a
                // GUI may re-add the node on every Subscribe.
                if reload && self.note_config_sent(&raw) {
                    self.resubscribe();
                }
            }
            Err(e) => crate::warning!(
                "[config] Error loading configuration from disk {}: {}",
                self.config_file,
                e
            ),
        }
        if !reload {
            self.watch_config_file();
        }
    }

    /// Records `raw` as the configuration the GUI holds; false if it
    /// already held this text.
    fn note_config_sent(&self, raw: &str) -> bool {
        let text = raw.replace('\n', "");
        let mut last = self.last_config.lock();
        if *last == text {
            return false;
        }
        *last = text;
        true
    }

    fn watch_config_file(&self) {
        let me = self.me.clone();
        let file = std::path::PathBuf::from(&self.config_file);
        let watched = file.clone();
        let handler = move |res: notify::Result<notify::Event>| {
            let Ok(ev) = res else { return };
            if !ev.paths.iter().any(|p| p.file_name() == watched.file_name()) {
                return;
            }
            if matches!(ev.kind, notify::EventKind::Modify(_) | notify::EventKind::Create(_)) {
                if let Some(c) = me.upgrade() {
                    crate::info!("[config] configuration file changed, reloading");
                    c.load_disk_configuration(true);
                }
            }
        };
        let dir = file.parent().map(|p| p.to_path_buf()).unwrap_or_else(|| ".".into());
        match notify::recommended_watcher(handler) {
            Ok(mut w) => match w.watch(&dir, notify::RecursiveMode::NonRecursive) {
                Ok(()) => *self.config_watcher.lock() = Some(w),
                Err(e) => crate::error!("[config] Could not watch path: {}", e),
            },
            Err(e) => crate::error!("[config] Could not watch path: {}", e),
        }
    }

    /// Brings systemd-resolved in line with `dns` (`dns::manage`), from a
    /// thread: one change at a time, in order.
    fn sync_resolved(&self, dns: crate::config::DnsOptions) {
        static ONE_AT_A_TIME: Mutex<()> = Mutex::new(());
        let (me, config_file) = (self.arc(), self.config_file.clone());
        let spawned = std::thread::Builder::new().name("dns-resolved".into()).spawn(move || {
            let _one = ONE_AT_A_TIME.lock();
            match crate::dns::manage::sync(&config_file, &dns.resolved, dns.redirect_ipv6()) {
                Ok(done) => crate::important!("DNS.Resolved: {}", done),
                Err(e) => {
                    let msg = format!("DNS.Resolved: {e}");
                    crate::warning!("{}", msg);
                    me.send_warning_alert(&msg);
                }
            }
        });
        if let Err(e) = spawned {
            crate::error!("DNS.Resolved: unable to start a thread: {}", e);
        }
    }

    /// How `cfg` redirects the DNS queries to systemd-resolved, if it does
    /// and can. Says it, or why not, if `changed`.
    fn dns_redirect(&self, cfg: &Config, changed: bool) -> Option<crate::dns::redirect::Redirect> {
        let why_not = if !cfg.dns.redirect {
            if changed {
                crate::important!("DNS queries are not redirected to systemd-resolved");
            }
            return None;
        } else if cfg.firewall == FIREWALL_NONE {
            "the firewall is off (Firewall: none)"
        } else if cfg.dns.resolved.stub_off() {
            "systemd-resolved's stub is off (DNS.Resolved.DNSStubListener: no)"
        } else {
            match crate::rule::operator::lookup_uid(crate::dns::redirect::RESOLVED_USER) {
                Some(uid) => {
                    let ipv6 = cfg.dns.redirect_ipv6();
                    if changed {
                        crate::important!(
                            "DNS queries are redirected to systemd-resolved (DNS.Redirect){}",
                            if ipv6 {
                                ", those to IPv6 servers too"
                            } else {
                                "; those to IPv6 servers are refused: it listens on [::1]:53 for them when the daemon runs it (DNS.Resolved.Manage)"
                            }
                        );
                    }
                    return Some(crate::dns::redirect::Redirect {
                        resolved_uid: uid,
                        ipv6,
                    });
                }
                None => "no systemd-resolve user (is systemd-resolved installed?)",
            }
        };
        if changed {
            let msg = format!("DNS.Redirect: {why_not}; the DNS queries are not redirected");
            crate::warning!("{}", msg);
            self.send_warning_alert(&msg);
        }
        None
    }

    /// Applies a new configuration, reloading only what changed.
    pub fn apply_configuration(&self, reload: bool, new: Config) -> Result<(), String> {
        // May run on watcher threads: tasks need the runtime in scope.
        let _rt = self.rt.enter();
        let old = self.config.read().clone();
        let mut err = None;

        if let Some(level) = new.log_level {
            crate::log::set_log_level(level);
        }
        crate::log::set_log_utc(new.log_utc);
        crate::log::set_log_micro(new.log_micro);
        if !new.server.log_file.is_empty() && new.server.log_file != old.server.log_file {
            crate::debug!("[config] using config.server.logfile: {}", new.server.log_file);
            if let Err(e) = crate::log::open_file(&new.server.log_file) {
                crate::error!("Error opening log file {}: {}", new.server.log_file, e);
            }
        }
        if new.server.loggers != old.server.loggers || !reload {
            self.loggers.stop();
            self.loggers.load(&new.server.loggers);
        }
        if new.stats != old.stats || !reload {
            self.stats.set_limits(&new.stats);
        }

        // (the GUI is checked again: its certificate, or the user it runs as)
        let auth_changed = new.server.authentication != old.server.authentication
            || new.server.allowed_uids != old.server.allowed_uids;
        if new.server.address.is_empty() {
            self.link.write().address.clear();
        } else if new.server.address != old.server.address || auth_changed {
            let link = Link {
                address: new.server.address.clone(),
                auth: new.server.authentication.clone(),
                allowed_uids: new.server.allowed_uids.clone(),
            };
            let was_empty = std::mem::replace(&mut *self.link.write(), link).address.is_empty();
            if reload {
                self.disconnect();
                if was_empty {
                    self.connect();
                }
            }
        }

        {
            let mut d = self.defaults.write();
            if !new.default_action.is_empty() {
                d.disconnected_action = new.default_action.clone();
            }
            if !new.default_duration.is_empty() {
                d.disconnected_duration = new.default_duration.clone();
            }
        }

        self.rules.enable_checksums(new.rules.enable_checksums);
        // The command line's directory, or the configuration's, or the
        // default one. A reload replaces every rule, the GUI's temporary
        // ones too: only when the directory changes.
        let rules_path = [&self.start.rules_path, &new.rules.path]
            .into_iter()
            .find(|p| !p.is_empty())
            .map_or(crate::rule::DEFAULT_PATH, |p| p.as_str());
        let same_rules_path = crate::core::expand_path(rules_path).is_ok_and(|p| p == self.rules.path());
        if !reload || !same_rules_path {
            if let Err(e) = self.rules.reload(rules_path) {
                crate::error!("[config] error loading rules from {}: {}", rules_path, e);
            }
        }

        // The configuration keeps the method as written, also when it falls
        // back to "proc", so an unchanged method is not a reload. A method
        // that is unsupported or cannot be loaded is a warning, not an
        // error: the rest of the configuration is applied and saved.
        let reload_proc = !reload || new.proc_monitor_method != old.proc_monitor_method;
        if reload_proc {
            if let Err(e) = procmon::set_monitor_method(&new.proc_monitor_method) {
                crate::warning!("{}", e);
                self.send_warning_alert(&e);
            }
        }

        // DNS.Resolved: changed by a unit outside the sandbox, which takes
        // its time
        // (with DNS.Redirect, it listens on [::1]:53 too)
        let resolved_changed =
            new.dns.resolved != old.dns.resolved || new.dns.redirect_ipv6() != old.dns.redirect_ipv6();
        if (!reload || resolved_changed) && crate::dns::manage::needed(&new.dns.resolved) {
            self.sync_resolved(new.dns.clone());
        }

        // DNS.Redirect: set before the firewall (re)starts, which applies it
        let redirect_changed = !reload
            || (new.dns.redirect, new.dns.resolved.stub_off(), new.dns.redirect_ipv6())
                != (old.dns.redirect, old.dns.resolved.stub_off(), old.dns.redirect_ipv6());
        let redirect = self.dns_redirect(&new, redirect_changed);
        crate::dns::redirect::set(redirect);
        if let Err(e) = firewall::set_dns_redirect(redirect) {
            crate::error!("[config] DNS.Redirect: {}", e);
            err = Some(format!("firewall error: {e}"));
        }

        let old_fw = if old.firewall.is_empty() {
            "iptables"
        } else {
            old.firewall.as_str()
        };
        // The rules send the packets to the queue the daemon listens on, not
        // to a QueueNum changed since (no one would read them: with
        // QueueBypass, all would pass).
        let fw_options = |c: &Config| {
            let mut o = c.fw_options.clone();
            o.queue_num = self.start.queue_num;
            if !self.start.fw_config_file.is_empty() {
                o.config_path = self.start.fw_config_file.clone();
            }
            o
        };
        let queue_num = new.fw_options.queue_num;
        if reload && queue_num != old.fw_options.queue_num && queue_num != self.start.queue_num {
            let msg = format!(
                "FwOptions.QueueNum is now {}: the daemon listens on queue {} until it restarts",
                queue_num, self.start.queue_num
            );
            crate::warning!("{}", msg);
            self.send_warning_alert(&msg);
        }
        let new_fw = fw_options(&new);
        let fw_disabled = new.firewall == FIREWALL_NONE;
        let reload_fw =
            !fw_disabled && (!firewall::is_running() || old_fw != new.firewall || new_fw != fw_options(&old));
        if fw_disabled && firewall::is_running() {
            firewall::stop();
        }
        if reload_fw {
            crate::debug!("[config] reloading config.firewall");
            if let Err(e) = firewall::reload(
                &new.firewall,
                &new_fw.config_path,
                &new_fw.monitor_interval,
                new_fw.queue_bypass,
                new_fw.queue_num,
            ) {
                crate::error!("[config] firewall reload error: {}", e);
                err = Some(format!("firewall error: {e}"));
            }
        }
        if (reload_proc || reload_fw) && new.internal.flush_conns_on_start {
            crate::debug!("[config] flushing established connections");
            netlink::flush_connections();
        }

        if reload && new.tasks.config_path != old.tasks.config_path {
            if let Err(e) = self.tasks.load_task_file(&new.tasks.config_path) {
                crate::debug!("[config] config.TasksOptions reload error: {}", e);
            }
        }

        *self.config.write() = new;
        err.map_or(Ok(()), Err)
    }
}

/// Results of the tasks loaded from the tasks file are shown as alerts.
async fn forward_disk_tasks(c: Arc<Client>) {
    let mut rx = c.tasks.subscribe_disk_tasks();
    loop {
        match rx.recv().await {
            Ok((name, tasks::TaskOutput::Data(d))) => {
                crate::debug!("[tasks] {}: {}", name, d);
                c.send_info_alert(&d);
            }
            Ok((name, tasks::TaskOutput::Error(e))) => c.send_error_alert(&format!("{name}: {e}")),
            Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
            Err(_) => break,
        }
    }
}
