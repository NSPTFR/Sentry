//! The core object and the command API used by the UI layer.

use crate::bus::{self, Bus};
use crate::db::{self, Db, Filter};
use crate::firewall;
use crate::nodes::{now, Nodes};
use crate::prompt::Prompts;
use crate::rulebuilder::{self, Answer};
use crate::settings::Settings;
use parking_lot::{Mutex, RwLock};
use sentry_proto::protocol as pb;
use serde_json::{json, Value};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{mpsc, oneshot};

/// How long to wait for a daemon to acknowledge a notification.
pub const REPLY_TIMEOUT: Duration = Duration::from_secs(10);
/// How long to wait for an error reply to TASK_STOP (none on success).
const TASK_STOP_WAIT: Duration = Duration::from_secs(3);
/// How long a stopped server may wait for its connections to close.
const SERVER_GRACE: Duration = Duration::from_millis(300);
/// How often a server that could not listen tries again.
const SERVER_RETRY: Duration = Duration::from_secs(5);
/// How many messages of the daemons wait at most to be stored (see
/// [`Stored`]). Beyond, the database has not kept up for minutes: they are
/// dropped rather than kept in memory without end.
const STORE_QUEUE: usize = 256;

/// What the daemons send to be stored, and what to publish once it is.
///
/// One task stores them, in the order they came, on a blocking thread: the
/// workers that answer the daemons never wait for the database, whatever
/// keeps it busy (a purge, an export, a slow disk). A ping answered after
/// a second makes the daemon take the GUI for gone.
enum Stored {
    /// The new events of a ping.
    Events { node: String, events: Vec<pb::Event> },
    /// An alert, its text, and the payload of its "alerts" event.
    Alert {
        node: String,
        alert: Box<pb::Alert>,
        body: String,
        notice: Value,
    },
}

#[derive(Debug, Clone, Default, serde::Serialize)]
pub struct ServerState {
    pub address: String,
    pub listening: bool,
    pub error: String,
    /// The error is that another program (or user) holds the address.
    pub busy: bool,
}

pub struct Core {
    me: std::sync::Weak<Core>,
    pub settings: Arc<RwLock<Settings>>,
    settings_path: PathBuf,
    pub bus: Bus,
    pub nodes: Nodes,
    pub prompts: Prompts,
    db: RwLock<Arc<Db>>,
    rt: tokio::runtime::Handle,
    server: RwLock<ServerState>,
    /// Stops the running server; its task ends once the socket is released.
    server_stop: Mutex<Option<(oneshot::Sender<()>, tokio::task::JoinHandle<()>)>>,
    tokens: AtomicU64,
    seen_events: Mutex<std::collections::HashMap<String, std::collections::HashSet<i64>>>,
    /// To the task that stores what the daemons send.
    store: mpsc::Sender<Stored>,
    version_warned: std::sync::atomic::AtomicBool,
    /// Address given on the command line: used instead of the settings'
    /// one, and never saved.
    address_override: RwLock<Option<String>>,
    /// The database file in use ("" in memory) and why the configured one
    /// could not be opened.
    db_state: RwLock<(String, String)>,
    /// Network names of the addresses (optional database).
    asn: crate::asn::Lookup,
    /// What the pages remember (`state.get` / `state.set`).
    ui_state: crate::uistate::UiState,
}

type CallResult = Result<Value, String>;

/// Bus topic: the server can't listen (`{address, error}`), published when
/// the error changes (it retries meanwhile).
pub const TOPIC_SERVER_ERROR: &str = "server-error";

/// Whether query `source` with `params` reads only memory (cheap). The
/// others read the database, which can take long: the GUI must not query
/// them on its thread. Rules sorted by last match read their hits from the
/// database.
pub fn is_memory_source(source: &str, params: &Value) -> bool {
    matches!(source, "nodes" | "firewall")
        || (source == "rules" && params.get("sort").and_then(Value::as_str) != Some("lastHit"))
}

fn arg_str<'a>(args: &'a Value, key: &str) -> Result<&'a str, String> {
    args.get(key)
        .and_then(Value::as_str)
        .ok_or_else(|| format!("missing argument \"{key}\""))
}

fn err(e: impl std::fmt::Display) -> String {
    e.to_string()
}

/// Creates (or truncates) an export file, mode 0600 when it is created:
/// exports hold command lines, which can hold secrets.
fn create_export(path: &std::path::Path) -> Result<std::fs::File, String> {
    use std::os::unix::fs::OpenOptionsExt;
    std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(path)
        .map_err(|e| format!("unable to write {}: {e}", path.display()))
}

/// The file `rules.export` writes rule `name` to, in the folder of its
/// node: `name.json`, like upstream (the name as is when it holds ".json").
/// None when that is not the name of a file of that folder: rule names
/// come from the nodes, and one like `../x` or `/home/me/.bashrc` must not
/// choose where the GUI writes.
fn rule_file_name(name: &str) -> Option<String> {
    let file = if name.contains(".json") {
        name.to_string()
    } else {
        format!("{name}.json")
    };
    // (with its ".json", it is never "." or "..")
    let plain = !name.is_empty() && !file.contains(['/', '\0']);
    // NAME_MAX: a longer name could not be created anyway
    (plain && file.len() <= 255).then_some(file)
}

/// `alerts.export`: writes the alerts (every stored one without `ids`) to
/// `path` as CSV, mode 0600 when the file is created.
fn export_alerts(db: &Db, path: &std::path::Path, ids: Option<&[i64]>) -> Result<Value, String> {
    use std::io::Write;
    let rows = match ids {
        Some(ids) => db.alerts_by_id(ids),
        None => db.alerts(&Filter {
            limit: Some(100_000),
            ..Default::default()
        }),
    }
    .map_err(err)?;
    let fail = |e: std::io::Error| format!("unable to write {}: {e}", path.display());
    let mut f = create_export(path)?;
    f.write_all(db::alerts_csv(&rows).as_bytes()).map_err(fail)?;
    Ok(json!({"exported": rows.len(), "path": path}))
}

impl Core {
    /// Creates the core; `start()` launches the gRPC server.
    pub fn new(settings: Settings, settings_path: PathBuf, rt: tokio::runtime::Handle) -> anyhow::Result<Arc<Core>> {
        let (db, db_state) = match Db::open(&settings.db.file) {
            Ok(db) => (db, (settings.db.file.clone(), String::new())),
            Err(e) => {
                let msg = format!("unable to open the database {}: {e}", settings.db.file);
                eprintln!("{msg}; using memory");
                (Db::open("")?, (String::new(), msg))
            }
        };
        let settings = Arc::new(RwLock::new(settings));
        let bus = Bus::new();
        let nodes = Nodes::new(bus.clone());
        let asn = crate::asn::Lookup::new(crate::asn::default_dirs(settings_path.parent()));
        let ui_state = crate::uistate::UiState::new(&settings_path);
        let (store, mut stored) = mpsc::channel(STORE_QUEUE);
        let core = Arc::new_cyclic(|me| Core {
            me: me.clone(),
            prompts: Prompts::new(settings.clone(), bus.clone(), nodes.clone()),
            nodes,
            settings,
            settings_path,
            bus,
            db: RwLock::new(Arc::new(db)),
            rt,
            server: RwLock::new(ServerState::default()),
            server_stop: Mutex::new(None),
            tokens: AtomicU64::new(1),
            seen_events: Mutex::new(Default::default()),
            store,
            version_warned: Default::default(),
            address_override: RwLock::new(None),
            db_state: RwLock::new(db_state),
            asn,
            ui_state,
        });
        // Ends with the core (its sender), which it does not keep alive.
        let me = Arc::downgrade(&core);
        core.rt.spawn(async move {
            while let Some(what) = stored.recv().await {
                let Some(core) = me.upgrade() else { break };
                // (a panic in there loses that write, not the task)
                let _ = tokio::task::spawn_blocking(move || core.store_now(what)).await;
            }
        });
        Ok(core)
    }

    /// Queues `what` to be stored; never waits.
    fn store(&self, what: Stored) {
        if let Err(e) = self.store.try_send(what) {
            match e.into_inner() {
                Stored::Events { node, events } => {
                    eprintln!(
                        "the database is too slow: {} events of {node} are not stored",
                        events.len()
                    )
                }
                Stored::Alert { node, .. } => eprintln!("the database is too slow: an alert of {node} is not stored"),
            }
        }
    }

    /// Stores `what` in the database in use now (it changes with the
    /// settings) and tells the views. On a blocking thread.
    fn store_now(&self, what: Stored) {
        match what {
            Stored::Events { node, events } => match self.db().insert_events(&node, &events) {
                Ok(n) => self.bus.publish(bus::TOPIC_EVENTS, json!({"node": node, "count": n})),
                Err(e) => eprintln!("error storing events: {e}"),
            },
            Stored::Alert {
                node,
                alert,
                body,
                notice,
            } => {
                if let Err(e) = self.db().insert_alert(&node, &alert, &body) {
                    eprintln!("error storing alert: {e}");
                }
                self.bus.publish(bus::TOPIC_ALERTS, notice);
            }
        }
    }

    /// Listens on `addr` instead of the configured address (e.g. from
    /// `--socket`), without saving it. Call before `start()`.
    pub fn set_address_override(&self, addr: Option<String>) {
        *self.address_override.write() = addr.filter(|a| !a.trim().is_empty());
    }

    /// The address the server listens on: the override, or the settings'.
    pub fn listen_address(&self) -> String {
        let addr = self.address_override.read().clone();
        addr.unwrap_or_else(|| self.settings.read().server.address.clone())
            .trim()
            .to_string()
    }

    pub fn runtime(&self) -> &tokio::runtime::Handle {
        &self.rt
    }

    fn db(&self) -> Arc<Db> {
        self.db.read().clone()
    }

    pub fn server_state(&self) -> ServerState {
        self.server.read().clone()
    }

    pub(crate) fn set_listening(&self, addr: &str, listening: bool) {
        {
            let mut s = self.server.write();
            s.address = addr.to_string();
            s.listening = listening;
            if listening {
                s.error.clear();
                s.busy = false;
            }
        }
        self.bus.publish(bus::TOPIC_STATUS, json!({"listening": listening}));
    }

    /// Starts the gRPC server and the maintenance loop.
    pub fn start(self: &Arc<Self>) {
        self.start_server();
        let me = Arc::downgrade(self);
        self.rt.spawn(async move {
            let mut tick = tokio::time::interval(Duration::from_secs(2));
            let mut purge_at: u32 = 0;
            let mut purge: Option<tokio::task::JoinHandle<()>> = None;
            loop {
                tick.tick().await;
                let Some(core) = me.upgrade() else { break };
                let (timeout, max_days, max_rows) = {
                    let s = core.settings.read();
                    (s.server.node_timeout_secs as i64, s.db.max_days, s.db.max_rows)
                };
                core.nodes.expire(timeout.max(2));
                purge_at += 1;
                // On a blocking thread (deleting many rows takes a while,
                // and this worker answers daemons too), one at a time.
                if purge_at.is_multiple_of(30) && purge.as_ref().is_none_or(|p| p.is_finished()) {
                    let db = core.db();
                    purge = Some(tokio::task::spawn_blocking(move || {
                        if let Err(e) = db.purge(max_days, max_rows) {
                            eprintln!("database purge error: {e}");
                        }
                    }));
                }
            }
        });
    }

    /// (Re)starts the gRPC server. When it can't listen, the error is
    /// reported (status `error`, a "server-error" event when it changes)
    /// and the server tries again every few seconds, e.g. until another
    /// GUI holding the socket quits.
    fn start_server(self: &Arc<Self>) {
        let (tx, mut rx) = oneshot::channel::<()>();
        let mut slot = self.server_stop.lock();
        let previous = slot.take();
        let core = self.clone();
        let task = self.rt.spawn(async move {
            // Wait for a previous server to release its socket.
            if let Some((stop, task)) = previous {
                let _ = stop.send(());
                let _ = task.await;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
            let mut last_error = String::new();
            loop {
                let addr = core.listen_address();
                let (graceful_tx, graceful_rx) = oneshot::channel::<()>();
                let serve = crate::server::serve(core.clone(), async {
                    let _ = graceful_rx.await;
                });
                tokio::pin!(serve);
                let res = tokio::select! {
                    res = &mut serve => res,
                    _ = &mut rx => {
                        // A graceful shutdown waits for the daemons' streams
                        // to end, which they don't: bound it, then drop the
                        // server (and its listener). Open connections finish
                        // on their own.
                        let _ = graceful_tx.send(());
                        let _ = tokio::time::timeout(SERVER_GRACE, &mut serve).await;
                        return;
                    }
                };
                // Nobody asked it to stop: whatever the server ended with,
                // nothing listens any more. Reported and started again,
                // like a server that could not start.
                let e = res
                    .err()
                    .unwrap_or_else(|| anyhow::anyhow!("the server stopped by itself"));
                let msg = format!("unable to listen on {addr}: {e}");
                let busy = e.chain().any(|c| {
                    c.downcast_ref::<std::io::Error>()
                        .is_some_and(|io| io.kind() == std::io::ErrorKind::AddrInUse)
                });
                {
                    let mut s = core.server.write();
                    s.address = addr.clone();
                    s.listening = false;
                    s.error = msg.clone();
                    s.busy = busy;
                }
                if msg != last_error {
                    eprintln!("{msg}");
                    core.bus.publish(bus::TOPIC_STATUS, json!({"listening": false}));
                    core.bus
                        .publish(TOPIC_SERVER_ERROR, json!({"address": addr, "error": msg, "busy": busy}));
                    last_error = msg;
                }
                tokio::select! {
                    _ = tokio::time::sleep(SERVER_RETRY) => {}
                    _ = &mut rx => return,
                }
            }
        });
        *slot = Some((tx, task));
    }

    pub fn stop(&self) {
        if let Some((tx, _)) = self.server_stop.lock().take() {
            let _ = tx.send(());
        }
    }

    // ---- daemon events (called by the gRPC service) ----------------------

    pub(crate) fn on_ping(&self, addr: &str, stats: Option<pb::Statistics>) {
        // Pings before Subscribe are ignored, like upstream.
        if self.nodes.get(addr).is_none() {
            return;
        }
        self.nodes.ping(addr, stats.as_ref());
        let Some(s) = stats else { return };
        self.check_version(&s.daemon_version);
        if s.events.is_empty() {
            return;
        }
        // Some daemons resend a window of recent events: skip those already
        // stored by the previous ping.
        let fresh: Vec<pb::Event> = {
            let mut seen = self.seen_events.lock();
            let prev = seen.entry(addr.to_string()).or_default();
            let fresh = s
                .events
                .iter()
                .filter(|e| !prev.contains(&e.unixnano))
                .cloned()
                .collect();
            *prev = s.events.iter().map(|e| e.unixnano).collect();
            fresh
        };
        if fresh.is_empty() {
            return;
        }
        self.store(Stored::Events {
            node: addr.to_string(),
            events: fresh,
        });
    }

    /// Warns once when a daemon's major.minor differs from ours.
    fn check_version(&self, daemon: &str) {
        let mm = |v: &str| {
            let p: Vec<&str> = v.split('.').collect();
            (p.len() == 3).then(|| (p[0].to_string(), p[1].to_string()))
        };
        if let (Some(d), Some(ours)) = (mm(daemon), mm(env!("CARGO_PKG_VERSION"))) {
            if d != ours && !self.version_warned.swap(true, Ordering::Relaxed) {
                self.bus.publish(
                    "warning",
                    json!({"title": "Version mismatch", "body": format!(
                        "You are running version {daemon} of the daemon, while the UI is at version {}; they might not be fully compatible.",
                        env!("CARGO_PKG_VERSION"))}),
                );
            }
        }
    }

    pub(crate) fn on_subscribe(&self, addr: &str, cfg: pb::ClientConfig) -> pb::ClientConfig {
        let new_remote = !crate::nodes::is_local(addr) && self.nodes.get(addr).is_none_or(|n| !n.online);
        self.nodes.subscribe(addr, &cfg);
        if new_remote {
            self.bus
                .publish("node-connected", json!({"node": addr, "name": cfg.name}));
        }
        // Re-apply a persisted "paused" state to a single daemon.
        let (persist, enabled) = {
            let s = self.settings.read();
            (s.ui.persist_interception, s.ui.interception_enabled)
        };
        if persist && !enabled && cfg.is_firewall_running && self.nodes.online_count() <= 1 {
            let n = self.nodes.clone();
            let addr = addr.to_string();
            self.rt.spawn(async move {
                // The notifications stream opens right after Subscribe.
                for _ in 0..50 {
                    if n.is_connected(&addr) {
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
                let ntf = pb::Notification {
                    r#type: pb::Action::DisableInterception as i32,
                    ..Default::default()
                };
                if n.request(&addr, ntf, REPLY_TIMEOUT).await.is_ok() {
                    n.update(&addr, |node| node.firewall_running = false);
                }
            });
        }
        // The daemon applies our DefaultAction while we're connected but
        // can't answer (e.g. another prompt is pending). Only allow/deny.
        let mut reply = cfg.clone();
        if let Ok(mut config) = serde_json::from_str::<Value>(&cfg.config) {
            if let Some(obj) = config.as_object_mut() {
                let allow = self.settings.read().prompt.default_action == "allow";
                obj.insert("DefaultAction".into(), json!(if allow { "allow" } else { "deny" }));
                reply.config = config.to_string();
            }
        }
        reply
    }

    pub(crate) fn on_alert(&self, addr: &str, a: pb::Alert) {
        let text = match &a.data {
            Some(pb::alert::Data::Text(t)) => t.clone(),
            Some(pb::alert::Data::Conn(c)) => format!(
                "{} -> {}:{}",
                c.process_path,
                if c.dst_host.is_empty() { &c.dst_ip } else { &c.dst_host },
                c.dst_port
            ),
            Some(pb::alert::Data::Proc(_)) | None => String::new(),
            Some(pb::alert::Data::Rule(r)) => format!("rule {}", r.name),
            Some(pb::alert::Data::Fwrule(r)) => format!("firewall rule {}", r.description),
        };
        let proc_path = match &a.data {
            Some(pb::alert::Data::Proc(p)) => p.path.clone(),
            _ => String::new(),
        };
        let kernel = a.what == pb::alert::What::KernelEvent as i32;
        let mut body = if kernel {
            format!("{text}\n{proc_path}").trim().to_string()
        } else {
            text
        };
        if !crate::nodes::is_local(addr) {
            body = format!("node: {addr}\n\n{body}");
        }
        if a.action == pb::alert::Action::None as i32 {
            return;
        }
        let title = match pb::alert::Type::try_from(a.r#type) {
            Ok(pb::alert::Type::Error) => "Error",
            Ok(pb::alert::Type::Warning) => "Warning",
            _ => "Info",
        };
        let notice = json!({
            "node": addr, "type": a.r#type, "priority": a.priority, "what": a.what, "action": a.action,
            "title": title, "body": body,
            "show": a.action == pb::alert::Action::ShowAlert as i32,
        });
        self.store(Stored::Alert {
            node: addr.to_string(),
            alert: Box::new(a),
            body,
            notice,
        });
    }

    // ---- queries for list views -------------------------------------------

    /// Rows for a list view. `source` is one of: events, alerts, nodes,
    /// rules, firewall, prompts, or an aggregate (hosts, apps, addresses,
    /// ports, users, protocols, rules-hits).
    pub fn query(&self, source: &str, params: &Value) -> Result<Vec<Value>, String> {
        let mut filter: Filter = serde_json::from_value(params.clone()).unwrap_or_default();
        match source {
            "events" => self.db().events(&filter).map_err(err),
            "alerts" => self.db().alerts(&filter).map_err(err),
            "nodes" => Ok(self.nodes.list().iter().map(|n| n.to_json()).collect()),
            "rules" => self.rules_rows(&filter, params),
            "counters" => self.counter_rows(&mut filter, params),
            "firewall" => {
                let addr = filter.node.ok_or("missing node")?;
                let n = self.nodes.get(&addr).ok_or("unknown node")?;
                Ok(n.firewall.as_ref().map(firewall::rows).unwrap_or_default())
            }
            other if db::AGGREGATES.iter().any(|(n, _)| *n == other) => {
                self.match_user_names(other, &mut filter);
                let mut rows = self.db().aggregate(other, &filter).map_err(err)?;
                if other == "addresses" {
                    if let Some(asn) = self.asn_db() {
                        for r in &mut rows {
                            if let Some(name) = r["what"].as_str().and_then(|ip| asn.name(ip)) {
                                r["asn"] = json!(name);
                            }
                        }
                    }
                }
                Ok(rows)
            }
            other => Err(format!("unknown source {other}")),
        }
    }

    /// Rows of the "counters" source: the daemons' own counters of every
    /// connection (`by_host`... of their statistics, summed over the nodes),
    /// for the statistics view `view`: `[{what, hits}]`, most hit first.
    fn counter_rows(&self, filter: &mut Filter, params: &Value) -> Result<Vec<Value>, String> {
        type Counters = std::collections::HashMap<String, u64>;
        let view = params.get("view").and_then(Value::as_str).unwrap_or("hosts");
        let pick: fn(&pb::Statistics) -> &Counters = match view {
            "hosts" => |s| &s.by_host,
            "apps" => |s| &s.by_executable,
            "addresses" => |s| &s.by_address,
            "ports" => |s| &s.by_port,
            "users" => |s| &s.by_uid,
            "protocols" => |s| &s.by_proto,
            other => return Err(format!("the daemons don't count {other}")),
        };
        self.match_user_names(view, filter);
        let text = filter.text.as_deref().unwrap_or("").trim().to_lowercase();
        let mut sums: std::collections::BTreeMap<String, u64> = Default::default();
        for n in self.nodes.list() {
            if filter.node.as_deref().is_some_and(|f| !f.is_empty() && f != n.addr) {
                continue;
            }
            for (what, hits) in n.stats.as_ref().map(pick).into_iter().flatten() {
                *sums.entry(what.clone()).or_default() += hits;
            }
        }
        let mut rows: Vec<(String, u64)> = sums
            .into_iter()
            .filter(|(what, _)| {
                text.is_empty()
                    || what.to_lowercase().contains(&text)
                    || what.parse().is_ok_and(|uid: u32| filter.uids.contains(&uid))
            })
            .collect();
        // most hit first, then by name (the map's order)
        rows.sort_by_key(|(_, hits)| std::cmp::Reverse(*hits));
        rows.truncate(filter.limit.unwrap_or(500).clamp(1, 100_000) as usize);
        let asn = if view == "addresses" { self.asn_db() } else { None };
        Ok(rows
            .into_iter()
            .map(|(what, hits)| {
                let mut r = json!({"what": what, "hits": hits});
                if let Some(name) = asn.as_ref().and_then(|a| a.name(&what)) {
                    r["asn"] = json!(name);
                }
                r
            })
            .collect())
    }

    /// Whether the uids of the events matching `f` are this host's: their
    /// node (or every node) is local.
    fn local_users(&self, f: &Filter) -> bool {
        match f.node.as_deref().filter(|n| !n.is_empty()) {
            Some(n) => crate::nodes::is_local(n),
            None => {
                let addrs = self.nodes.addrs();
                !addrs.is_empty() && addrs.iter().all(|a| crate::nodes::is_local(a))
            }
        }
    }

    /// The users aggregate also matches user names, when they are known.
    fn match_user_names(&self, source: &str, f: &mut Filter) {
        let text = f.text.as_deref().unwrap_or("").trim().to_lowercase();
        if source == "users" && !text.is_empty() && self.local_users(f) {
            f.uids = crate::users::list()
                .into_iter()
                .filter(|(name, _)| name.to_lowercase().contains(&text))
                .map(|(_, uid)| uid)
                .collect();
        }
    }

    /// The network names database, once loaded (the first call starts
    /// loading it; the views showing addresses refresh when it is ready).
    fn asn_db(&self) -> Option<Arc<crate::asn::AsnDb>> {
        let bus = self.bus.clone();
        self.asn.get(move || bus.publish(bus::TOPIC_EVENTS, Value::Null))
    }

    /// Rows of the "rules" source: `{node, text, sort}` (see
    /// docs/gui-architecture.md), node by node.
    fn rules_rows(&self, filter: &Filter, params: &Value) -> Result<Vec<Value>, String> {
        let text = filter.text.clone().unwrap_or_default().to_lowercase();
        let sort = params.get("sort").and_then(Value::as_str).unwrap_or("name");
        if !["name", "created", "action", "duration", "lastHit"].contains(&sort) {
            return Err(format!("unknown sort \"{sort}\""));
        }
        let nodes = match &filter.node {
            Some(n) if !n.is_empty() => vec![n.clone()],
            _ => self.nodes.addrs(),
        };
        let mut out = Vec::new();
        for addr in nodes {
            let Some(n) = self.nodes.get(&addr) else { continue };
            let addr_lc = addr.to_lowercase();
            let mut rules: Vec<&pb::Rule> = n
                .rules
                .values()
                .filter(|r| text.is_empty() || addr_lc.contains(&text) || rulebuilder::search_text(r).contains(&text))
                .collect();
            // name order (the BTreeMap's) is the daemons' evaluation order
            let hits: std::collections::HashMap<String, (i64, i64)> = if sort == "lastHit" {
                let f = Filter {
                    node: Some(addr.clone()),
                    limit: Some(100_000),
                    ..Default::default()
                };
                self.db()
                    .aggregate("rules-hits", &f)
                    .map_err(err)?
                    .into_iter()
                    .map(|h| {
                        let what = h["what"].as_str().unwrap_or("").to_string();
                        (what, (h["hits"].as_i64().unwrap_or(0), h["last"].as_i64().unwrap_or(0)))
                    })
                    .collect()
            } else {
                Default::default()
            };
            match sort {
                "created" => rules.sort_by_key(|r| std::cmp::Reverse(r.created)),
                "action" => rules.sort_by(|a, b| a.action.cmp(&b.action)),
                "duration" => rules.sort_by_key(|r| rulebuilder::duration_rank(&r.duration)),
                // most recently matched first, never matched last
                "lastHit" => rules.sort_by(|a, b| {
                    let last = |r: &pb::Rule| hits.get(&r.name).map_or(0, |h| h.1);
                    last(b).cmp(&last(a))
                }),
                _ => {}
            }
            for r in rules {
                let mut j = rulebuilder::rule_to_json(r);
                j["node"] = json!(addr);
                j["summary"] = json!(rulebuilder::describe(r));
                if sort == "lastHit" {
                    let (count, last) = hits.get(&r.name).copied().unwrap_or_default();
                    j["hits"] = json!(count);
                    j["lastHit"] = json!(last);
                }
                out.push(j);
            }
        }
        Ok(out)
    }

    // ---- commands ----------------------------------------------------------

    /// Runs `f` on the runtime; its result is published on the bus as
    /// `{"token", "ok", "result"|"error"}` (topic "result"). Returns
    /// `{"pending": token}`, which `Api.request` waits for (the GUI bridge
    /// uses it for its own async commands).
    pub fn spawn_job<F>(&self, f: F) -> Value
    where
        F: std::future::Future<Output = Result<Value, String>> + Send + 'static,
    {
        let token = self.tokens.fetch_add(1, Ordering::Relaxed);
        let bus = self.bus.clone();
        self.rt.spawn(async move {
            let payload = match f.await {
                Ok(v) => json!({"token": token, "ok": true, "result": v}),
                Err(e) => json!({"token": token, "ok": false, "error": e}),
            };
            bus.publish("result", payload);
        });
        json!({"pending": token})
    }

    /// Sends a notification to each node and collects their replies,
    /// running `on_ok` for each node that accepted it: what the core knows
    /// of a node only changes once its daemon did.
    fn notify_nodes_with<F>(&self, nodes: Vec<String>, ntf: pb::Notification, on_ok: F) -> Value
    where
        F: Fn(&str) + Send + 'static,
    {
        let n = self.nodes.clone();
        self.spawn_job(async move {
            let mut errors = Vec::new();
            for addr in &nodes {
                match n.request(addr, ntf.clone(), REPLY_TIMEOUT).await {
                    Ok(r) if r.code == pb::NotificationReplyCode::Error as i32 => {
                        errors.push(format!("{addr}: {}", r.data))
                    }
                    Ok(_) => on_ok(addr),
                    Err(e) => errors.push(format!("{addr}: {e}")),
                }
            }
            if errors.is_empty() {
                Ok(json!({"nodes": nodes}))
            } else {
                Err(errors.join("\n"))
            }
        })
    }

    fn target_nodes(&self, args: &Value) -> Result<Vec<String>, String> {
        if args.get("all").and_then(Value::as_bool).unwrap_or(false) {
            let all: Vec<String> = self
                .nodes
                .list()
                .into_iter()
                .filter(|n| n.online)
                .map(|n| n.addr)
                .collect();
            if all.is_empty() {
                return Err("no node is connected".into());
            }
            return Ok(all);
        }
        Ok(vec![arg_str(args, "node")?.to_string()])
    }

    pub fn call(&self, method: &str, args: Value) -> CallResult {
        // The GUI calls from the Qt thread: commands may spawn tasks (e.g.
        // the expiry timer of a temporary rule answering a prompt).
        let _rt = self.rt.enter();
        match method {
            // Rows of a memory source at once; a database source is read
            // on a blocking thread (async job).
            "query" => {
                let source = arg_str(&args, "source")?.to_string();
                let params = args.get("params").cloned().unwrap_or(Value::Null);
                if is_memory_source(&source, &params) {
                    return self.query(&source, &params).map(Value::Array);
                }
                let me = self.me.upgrade().ok_or("shutting down")?;
                Ok(self.spawn_job(async move {
                    tokio::task::spawn_blocking(move || me.query(&source, &params).map(Value::Array))
                        .await
                        .map_err(err)?
                }))
            }
            "status" => {
                let s = self.server_state();
                let nodes = self.nodes.list();
                let sum =
                    |f: fn(&pb::Statistics) -> u64| nodes.iter().filter_map(|n| n.stats.as_ref()).map(f).sum::<u64>();
                let (db_file, db_error) = self.db_state.read().clone();
                Ok(json!({
                    "address": s.address,
                    "listening": s.listening,
                    "error": s.error,
                    "serverBusy": !s.listening && s.busy,
                    "dbFile": db_file,
                    "dbError": db_error,
                    "nodes": nodes.len(),
                    "onlineNodes": nodes.iter().filter(|n| n.online).count(),
                    "pendingPrompts": self.prompts.pending(),
                    "connections": sum(|s| s.connections),
                    "dropped": sum(|s| s.dropped),
                    "accepted": sum(|s| s.accepted),
                    "ruleHits": sum(|s| s.rule_hits),
                    "ruleMisses": sum(|s| s.rule_misses),
                    "storedEvents": self.db().count("connections"),
                    "rules": nodes.iter().map(|n| n.rules.len()).sum::<usize>(),
                }))
            }
            "settings.get" => serde_json::to_value(&*self.settings.read()).map_err(err),
            "settings.set" => {
                let new: Settings = serde_json::from_value(args).map_err(err)?;
                let old = self.settings.read().clone();
                // Open a new database first: if it fails, nothing changes.
                // (Also retried when the configured one could not be opened.)
                let new_db = if new.db.file != old.db.file || !self.db_state.read().1.is_empty() {
                    let db = Db::open(&new.db.file)
                        .map_err(|e| format!("unable to open the database {}: {e}", new.db.file))?;
                    Some(db)
                } else {
                    None
                };
                new.save(&self.settings_path).map_err(err)?;
                *self.settings.write() = new.clone();
                if let Some(db) = new_db {
                    *self.db.write() = Arc::new(db);
                    *self.db_state.write() = (new.db.file.clone(), String::new());
                    self.bus.publish(bus::TOPIC_EVENTS, Value::Null);
                    self.bus.publish(bus::TOPIC_ALERTS, Value::Null);
                }
                // The node timeout is read live; with an address override,
                // the configured address is not used.
                let (mut a, b) = (new.server.clone(), &old.server);
                if self.address_override.read().is_some() {
                    a.address = b.address.clone();
                }
                if a.listener_changed(b) {
                    if let Some(me) = self.me.upgrade() {
                        me.start_server();
                    }
                }
                self.bus.publish(bus::TOPIC_SETTINGS, Value::Null);
                Ok(Value::Null)
            }
            "settings.validate" => {
                let s: Settings = serde_json::from_value(args).map_err(err)?;
                Ok(validate_settings(&s))
            }
            "settings.addressPresets" => Ok(json!(crate::settings::socket_presets())),
            "prompt.current" => Ok(self.prompts.current().unwrap_or(Value::Null)),
            "prompt.pause" => {
                self.prompts.pause(
                    args.get("id")
                        .and_then(Value::as_u64)
                        .ok_or("missing argument \"id\"")?,
                );
                Ok(Value::Null)
            }
            "prompt.preview" | "prompt.answer" => {
                let id = args
                    .get("id")
                    .and_then(Value::as_u64)
                    .ok_or("missing argument \"id\"")?;
                let ans: Answer = serde_json::from_value(args).map_err(err)?;
                if method == "prompt.preview" {
                    let r = self.prompts.preview(id, &ans).ok_or("prompt not pending")?;
                    let summary = crate::prompt::display_safe(&rulebuilder::describe(&r));
                    return Ok(json!({"rule": rulebuilder::rule_to_json(&r), "summary": summary}));
                }
                let r = self.prompts.answer(id, &ans).map_err(err)?;
                Ok(rulebuilder::rule_to_json(&r))
            }
            "node.get" => {
                let n = self.nodes.get(arg_str(&args, "node")?).ok_or("unknown node")?;
                Ok(n.to_json())
            }
            "rules.save" => {
                let rule = rulebuilder::rule_from_json(args.get("rule").ok_or("missing argument \"rule\"")?)?;
                rulebuilder::validate(&rule)?;
                let nodes = self.target_nodes(&args)?;
                let old_name = args.get("oldName").and_then(Value::as_str).unwrap_or("").to_string();
                let n = self.nodes.clone();
                let bus = self.bus.clone();
                Ok(self.spawn_job(async move {
                    let mut errors = Vec::new();
                    for addr in &nodes {
                        if let Err(e) = n.change_rule(addr, &rule).await {
                            errors.push(format!("{addr}: {e}"));
                            continue;
                        }
                        // Renamed: remove the old rule once the new one exists.
                        if !old_name.is_empty() && old_name != rule.name {
                            let del = pb::Notification {
                                r#type: pb::Action::DeleteRule as i32,
                                rules: vec![pb::Rule {
                                    name: old_name.clone(),
                                    operator: Some(Default::default()),
                                    ..Default::default()
                                }],
                                ..Default::default()
                            };
                            match n.request(addr, del, REPLY_TIMEOUT).await {
                                Ok(r) if r.code == pb::NotificationReplyCode::Error as i32 => {
                                    errors.push(format!("{addr}: {}", r.data))
                                }
                                Ok(_) => n.update(addr, |node| {
                                    node.rules.remove(&old_name);
                                }),
                                Err(e) => errors.push(format!("{addr}: {e}")),
                            }
                        }
                        bus.publish(bus::TOPIC_RULES, json!({"node": addr}));
                    }
                    if errors.is_empty() {
                        Ok(json!({"name": rule.name}))
                    } else {
                        Err(errors.join("\n"))
                    }
                }))
            }
            "rules.delete" | "rules.enable" => {
                let addr = arg_str(&args, "node")?.to_string();
                let name = arg_str(&args, "name")?.to_string();
                let node = self.nodes.get(&addr).ok_or("unknown node")?;
                let mut rule = node.rules.get(&name).cloned().unwrap_or(pb::Rule {
                    name: name.clone(),
                    ..Default::default()
                });
                let action = if method == "rules.delete" {
                    rule = pb::Rule {
                        name: name.clone(),
                        operator: Some(Default::default()),
                        ..Default::default()
                    };
                    pb::Action::DeleteRule
                } else if args.get("enabled").and_then(Value::as_bool).unwrap_or(true) {
                    rule.enabled = true;
                    pb::Action::EnableRule
                } else {
                    rule.enabled = false;
                    pb::Action::DisableRule
                };
                let n = self.nodes.clone();
                let bus = self.bus.clone();
                Ok(self.spawn_job(async move {
                    let ntf = pb::Notification {
                        r#type: action as i32,
                        rules: vec![rule.clone()],
                        ..Default::default()
                    };
                    let r = n.request(&addr, ntf, REPLY_TIMEOUT).await.map_err(err)?;
                    if r.code == pb::NotificationReplyCode::Error as i32 {
                        return Err(r.data);
                    }
                    if action != pb::Action::DeleteRule {
                        n.schedule_expiry(&addr, &rule);
                    }
                    n.update(&addr, |node| {
                        if action == pb::Action::DeleteRule {
                            node.rules.remove(&name);
                        } else {
                            node.rules.insert(name.clone(), rule);
                        }
                    });
                    bus.publish(bus::TOPIC_RULES, json!({"node": addr}));
                    Ok(Value::Null)
                }))
            }
            "node.setConfig" => {
                let nodes = self.target_nodes(&args)?;
                let cfg = args.get("config").ok_or("missing argument \"config\"")?;
                let parsed: Value = match cfg.as_str() {
                    Some(s) => serde_json::from_str(s).map_err(|e| format!("invalid configuration: {e}"))?,
                    None => cfg.clone(),
                };
                let data = pretty4(&parsed);
                let ntf = pb::Notification {
                    r#type: pb::Action::ChangeConfig as i32,
                    data: data.clone(),
                    ..Default::default()
                };
                // The node's configuration changes once its daemon accepted
                // it: a refused one is not shown (or edited) as the node's.
                let n = self.nodes.clone();
                let bus = self.bus.clone();
                Ok(self.notify_nodes_with(nodes, ntf, move |addr| {
                    n.update(addr, |node| {
                        node.config = parsed.clone();
                        node.config_raw = data.clone();
                        // the daemons apply the new level at once
                        if let Some(level) = parsed.get("LogLevel").and_then(Value::as_u64) {
                            node.log_level = level as u32;
                        }
                    });
                    bus.publish(bus::TOPIC_NODES, Value::Null);
                }))
            }
            "node.interception" => {
                let nodes = self.target_nodes(&args)?;
                let enable = args
                    .get("enable")
                    .and_then(Value::as_bool)
                    .ok_or("missing argument \"enable\"")?;
                let action = if enable {
                    pb::Action::EnableInterception
                } else {
                    pb::Action::DisableInterception
                };
                // Like upstream, only a pause of every node is remembered
                // (tray, Events page), not a single node's switch.
                let online: Vec<String> = self
                    .nodes
                    .list()
                    .into_iter()
                    .filter(|n| n.online)
                    .map(|n| n.addr)
                    .collect();
                let global = args.get("all").and_then(Value::as_bool).unwrap_or(false)
                    || (!online.is_empty() && online.iter().all(|a| nodes.contains(a)));
                // The nodes show the new state once their daemon applied
                // it. The remembered state follows the nodes': a pause once
                // every online node is paused (never if one refused), a
                // resume as soon as one daemon applied it.
                let n = self.nodes.clone();
                let bus = self.bus.clone();
                let settings = self.settings.clone();
                let path = self.settings_path.clone();
                let ntf = pb::Notification {
                    r#type: action as i32,
                    ..Default::default()
                };
                Ok(self.notify_nodes_with(nodes, ntf, move |addr| {
                    n.update(addr, |node| node.firewall_running = enable);
                    if global {
                        let list = n.list();
                        let mut online = list.iter().filter(|x| x.online).peekable();
                        let all_paused = online.peek().is_some() && online.all(|x| !x.firewall_running);
                        let mut s = settings.write();
                        if s.ui.persist_interception && s.ui.interception_enabled == all_paused {
                            s.ui.interception_enabled = !all_paused;
                            match s.save(&path) {
                                // pages showing the settings stay current
                                Ok(()) => bus.publish(bus::TOPIC_SETTINGS, Value::Null),
                                Err(e) => bus.publish(
                                    "warning",
                                    json!({"title": "Settings not saved", "body": format!(
                                        "The interception state could not be saved to {}: {e}",
                                        path.display())}),
                                ),
                            }
                        }
                    }
                    bus.publish(bus::TOPIC_NODES, Value::Null);
                }))
            }
            "node.forget" => {
                // {node}: removes an offline node from the list
                let addr = arg_str(&args, "node")?;
                self.nodes.forget(addr)?;
                self.seen_events.lock().remove(addr);
                Ok(Value::Null)
            }
            "firewall.setEnabled" => {
                // Daemons don't handle ENABLE/DISABLE_FIREWALL: like upstream,
                // send the whole configuration with Enabled changed. When
                // disabling with a drop policy, first restore accept so the
                // host isn't left blocked.
                let addr = arg_str(&args, "node")?.to_string();
                let enable = args
                    .get("enable")
                    .and_then(Value::as_bool)
                    .ok_or("missing argument \"enable\"")?;
                let fw = self
                    .nodes
                    .get(&addr)
                    .and_then(|n| n.firewall)
                    .ok_or("this node has no firewall configuration")?;
                let mut steps = Vec::new();
                if enable {
                    steps.push(fw.clone());
                } else if firewall::has_drop_policy(&fw) {
                    steps.push(firewall::with_accept_policies(&fw));
                }
                let mut last = if enable {
                    fw.clone()
                } else {
                    steps.last().cloned().unwrap_or_else(|| fw.clone())
                };
                last.enabled = enable;
                steps.push(last);
                // The node's firewall is the last configuration its daemon
                // accepted: a refused (or unanswered) step leaves what the
                // daemon has, also when an earlier step went through.
                let n = self.nodes.clone();
                let bus = self.bus.clone();
                Ok(self.spawn_job(async move {
                    for fw in steps {
                        let ntf = pb::Notification {
                            r#type: pb::Action::ReloadFwRules as i32,
                            sys_firewall: Some(fw.clone()),
                            ..Default::default()
                        };
                        let r = n.request(&addr, ntf, REPLY_TIMEOUT).await.map_err(err)?;
                        if r.code == pb::NotificationReplyCode::Error as i32 {
                            return Err(r.data);
                        }
                        n.update(&addr, |node| node.firewall = Some(fw));
                        bus.publish(bus::TOPIC_FIREWALL, json!({"node": addr}));
                        bus.publish(bus::TOPIC_NODES, Value::Null);
                    }
                    Ok(Value::Null)
                }))
            }
            "firewall.save" => {
                let nodes = self.target_nodes(&args)?;
                let fw = firewall::from_json(args.get("firewall").ok_or("missing argument \"firewall\"")?)?;
                let ntf = pb::Notification {
                    r#type: pb::Action::ReloadFwRules as i32,
                    sys_firewall: Some(fw.clone()),
                    ..Default::default()
                };
                // Recorded for the nodes whose daemon accepted it, like
                // node.setConfig: a refused configuration is not the node's.
                let n = self.nodes.clone();
                let bus = self.bus.clone();
                Ok(self.notify_nodes_with(nodes, ntf, move |addr| {
                    n.update(addr, |node| node.firewall = Some(fw.clone()));
                    bus.publish(bus::TOPIC_FIREWALL, json!({"node": addr}));
                }))
            }
            "firewall.get" => {
                let n = self.nodes.get(arg_str(&args, "node")?).ok_or("unknown node")?;
                Ok(n.firewall.as_ref().map(firewall::to_json).unwrap_or(Value::Null))
            }
            // Suggestions of the firewall rule editor: this host's services,
            // and its interfaces when the node runs here.
            "firewall.services" => Ok(json!(firewall::services())),
            "firewall.interfaces" => {
                let node = arg_str(&args, "node")?;
                Ok(json!(if crate::nodes::is_local(node) {
                    firewall::interfaces()
                } else {
                    Vec::new()
                }))
            }
            "task.start" => {
                let addr = arg_str(&args, "node")?.to_string();
                let name = arg_str(&args, "name")?.to_string();
                let data = args.get("data").cloned().unwrap_or(json!({}));
                let task_id = format!("{name}@{addr}#{}", self.tokens.fetch_add(1, Ordering::Relaxed));
                let ntf = pb::Notification {
                    r#type: pb::Action::TaskStart as i32,
                    data: json!({"name": name, "data": data}).to_string(),
                    ..Default::default()
                };
                self.nodes.start_task(&addr, &task_id, ntf).map_err(err)?;
                Ok(json!({"task": task_id}))
            }
            "task.stop" => {
                let task = arg_str(&args, "task")?.to_string();
                let addr = arg_str(&args, "node")?.to_string();
                let name = arg_str(&args, "name")?.to_string();
                let data = args.get("data").cloned().unwrap_or(json!({}));
                self.nodes.stop_task_tracking(&task);
                if !self.nodes.is_connected(&addr) {
                    // Gone: its tasks can't report to us anymore.
                    return Ok(Value::Null);
                }
                let ntf = pb::Notification {
                    r#type: pb::Action::TaskStop as i32,
                    data: json!({"name": name, "data": data}).to_string(),
                    ..Default::default()
                };
                // No reply in time means stopped too (a daemon may reply
                // to TASK_STOP only on error).
                let n = self.nodes.clone();
                Ok(self.spawn_job(async move {
                    match n.request(&addr, ntf, TASK_STOP_WAIT).await {
                        Ok(r) if r.code == pb::NotificationReplyCode::Error as i32 => Err(r.data),
                        _ => Ok(Value::Null),
                    }
                }))
            }
            "rules.validate" => {
                // {rule}: checks a rule like rules.save does (RE2 regexps,
                // networks, ranges) without sending it, for inline form errors.
                let res = rulebuilder::rule_from_json(args.get("rule").ok_or("missing argument \"rule\"")?)
                    .and_then(|r| rulebuilder::validate(&r));
                Ok(match res {
                    Ok(()) => json!({"valid": true}),
                    Err(e) => json!({"valid": false, "error": e}),
                })
            }
            "rules.get" => {
                let n = self.nodes.get(arg_str(&args, "node")?).ok_or("unknown node")?;
                let r = n.rules.get(arg_str(&args, "name")?).ok_or("unknown rule")?;
                Ok(rulebuilder::rule_to_json(r))
            }
            "rules.exists" => {
                // {node, name}: whether the node has that rule (no error).
                let name = arg_str(&args, "name")?;
                Ok(json!(self
                    .nodes
                    .get(arg_str(&args, "node")?)
                    .is_some_and(|n| n.rules.contains_key(name))))
            }
            "rules.duplicate" => {
                // {node, names: [] | name}: copies named <base>-duplicated-N,
                // unique among the node's rules and the copies being sent.
                // A rule that can't be copied doesn't stop the others: the
                // result lists the copies made ("names") and the "errors";
                // it is an error only when nothing was copied.
                let addr = arg_str(&args, "node")?.to_string();
                let n = self.nodes.get(&addr).ok_or("unknown node")?;
                let names: Vec<String> = match args.get("names") {
                    Some(v) => serde_json::from_value(v.clone()).map_err(err)?,
                    None => vec![arg_str(&args, "name")?.to_string()],
                };
                if names.is_empty() {
                    return Err("missing argument \"names\"".into());
                }
                let mut copies = Vec::new();
                let mut errors = Vec::new();
                for name in &names {
                    match n.rules.get(name) {
                        None => errors.push(format!("unknown rule {name}")),
                        Some(r) => match rulebuilder::validate(r) {
                            Ok(()) => copies.push(r.clone()),
                            Err(e) => errors.push(format!("{name}: {e}")),
                        },
                    }
                }
                if copies.is_empty() {
                    return Err(errors.join("\n"));
                }
                let mut taken = Vec::new();
                for r in &mut copies {
                    let base = r.name.split("-duplicated-").next().unwrap_or(&r.name).to_string();
                    let Some(name) = self
                        .nodes
                        .reserve_name(&addr, (0..100).map(|i| format!("{base}-duplicated-{i}")))
                    else {
                        self.nodes.release_names(&addr, &taken);
                        return Err(format!("{}: too many duplicates", r.name));
                    };
                    taken.push(name.clone());
                    r.name = name;
                }
                let n = self.nodes.clone();
                let bus = self.bus.clone();
                Ok(self.spawn_job(async move {
                    let mut done = Vec::new();
                    let mut errors = errors;
                    for r in &copies {
                        match n.change_rule(&addr, r).await {
                            Ok(()) => done.push(r.name.clone()),
                            Err(e) => errors.push(format!("{}: {e}", r.name)),
                        }
                    }
                    n.release_names(&addr, &taken);
                    if !done.is_empty() {
                        bus.publish(bus::TOPIC_RULES, json!({"node": addr}));
                    }
                    if done.is_empty() {
                        Err(errors.join("\n"))
                    } else {
                        Ok(json!({"name": done[0], "names": done, "errors": errors}))
                    }
                }))
            }
            "rules.exportText" => {
                let n = self.nodes.get(arg_str(&args, "node")?).ok_or("unknown node")?;
                let names: Vec<String> =
                    serde_json::from_value(args.get("names").cloned().unwrap_or(json!([]))).map_err(err)?;
                Ok(json!(names
                    .iter()
                    .filter_map(|name| n.rules.get(name))
                    .map(|r| format!("\n{}", rulebuilder::rule_to_export_json(r)))
                    .collect::<String>()))
            }
            "rules.export" => {
                // {dir, node?, names?}: one subdirectory per node, like
                // upstream. Returns {exported, dir, skipped}: `skipped` are
                // the rules whose name cannot be a file name.
                let dir = std::path::PathBuf::from(arg_str(&args, "dir")?);
                let names: Option<Vec<String>> = args.get("names").and_then(|v| serde_json::from_value(v.clone()).ok());
                let nodes = match args.get("node").and_then(Value::as_str) {
                    Some(n) => vec![n.to_string()],
                    None => self
                        .nodes
                        .list()
                        .into_iter()
                        .filter(|n| n.online)
                        .map(|n| n.addr)
                        .collect(),
                };
                let mut count = 0;
                let mut skipped = Vec::new();
                for addr in nodes {
                    let Some(node) = self.nodes.get(&addr) else { continue };
                    let sub = dir.join(rulebuilder::slugify(&addr));
                    // rules tell which programs and hosts are allowed
                    std::os::unix::fs::DirBuilderExt::mode(std::fs::DirBuilder::new().recursive(true), 0o700)
                        .create(&sub)
                        .map_err(err)?;
                    for r in node.rules.values() {
                        if names.as_ref().is_some_and(|ns| !ns.contains(&r.name)) {
                            continue;
                        }
                        let Some(file) = rule_file_name(&r.name) else {
                            skipped.push(r.name.clone());
                            continue;
                        };
                        std::fs::write(sub.join(file), rulebuilder::rule_to_export_json(r)).map_err(err)?;
                        count += 1;
                    }
                }
                Ok(json!({"exported": count, "dir": dir, "skipped": skipped}))
            }
            "rules.import" => {
                // {dir, node? | all}: the rule files (*.json) of `dir`.
                let dir = std::path::PathBuf::from(arg_str(&args, "dir")?);
                let rules = import_rules(&dir)?;
                let nodes = if args.get("node").is_some() {
                    self.target_nodes(&args)?
                } else {
                    self.target_nodes(&json!({"all": true}))?
                };
                let n = self.nodes.clone();
                let bus = self.bus.clone();
                Ok(self.spawn_job(async move {
                    // One CHANGE_RULE per node; if the daemon refuses some
                    // rules, each is sent again alone, so that the list holds
                    // exactly the ones it accepted.
                    let mut errors = Vec::new();
                    for addr in &nodes {
                        match n.change_rules(addr, &rules).await {
                            Ok(()) => {}
                            Err(crate::nodes::ChangeError::Refused(_)) => {
                                for r in &rules {
                                    match n.change_rule(addr, r).await {
                                        Ok(()) => {}
                                        Err(e @ crate::nodes::ChangeError::Refused(_)) => {
                                            errors.push(format!("{addr}: {}: {e}", r.name))
                                        }
                                        Err(e) => {
                                            errors.push(format!("{addr}: {e}"));
                                            break;
                                        }
                                    }
                                }
                            }
                            Err(e) => {
                                errors.push(format!("{addr}: {e}"));
                                continue;
                            }
                        }
                        bus.publish(bus::TOPIC_RULES, json!({"node": addr}));
                    }
                    if errors.is_empty() {
                        Ok(json!({"nodes": nodes, "rules": rules.len()}))
                    } else {
                        Err(errors.join("\n"))
                    }
                }))
            }
            "alerts.delete" => {
                let ids: Vec<i64> =
                    serde_json::from_value(args.get("ids").cloned().unwrap_or(json!([]))).map_err(err)?;
                self.db().delete_alerts(&ids).map_err(err)?;
                self.bus.publish(bus::TOPIC_ALERTS, Value::Null);
                Ok(Value::Null)
            }
            "alerts.export" => {
                // {path, ids?}: the alerts with these ids (every stored one
                // without), as CSV, in a file readable by this user only.
                let path = PathBuf::from(arg_str(&args, "path")?);
                if !path.is_absolute() {
                    return Err("the export file path must be absolute".into());
                }
                let ids: Option<Vec<i64>> = match args.get("ids") {
                    None | Some(Value::Null) => None,
                    Some(v) => Some(serde_json::from_value(v.clone()).map_err(err)?),
                };
                let db = self.db();
                Ok(self.spawn_job(async move {
                    tokio::task::spawn_blocking(move || export_alerts(&db, &path, ids.as_deref()))
                        .await
                        .map_err(err)?
                }))
            }
            "events.clear" => {
                // async, like every statement that walks the events table:
                // on the caller's (GUI) thread it would freeze the window.
                let db = self.db();
                let bus = self.bus.clone();
                Ok(self.spawn_job(async move {
                    tokio::task::spawn_blocking(move || {
                        db.clear("connections").map_err(err)?;
                        bus.publish(bus::TOPIC_EVENTS, Value::Null);
                        Ok(Value::Null)
                    })
                    .await
                    .map_err(err)?
                }))
            }
            "events.summary" => {
                // {events query params}: async; {count, oldest, newest} of
                // the matching events
                let f: Filter = serde_json::from_value(args).map_err(err)?;
                let db = self.db();
                Ok(self.spawn_job(async move {
                    tokio::task::spawn_blocking(move || db.summary(&f).map_err(err))
                        .await
                        .map_err(err)?
                }))
            }
            "events.oldest" => {
                // {node?}: async; unixnano of the oldest stored event. Read on
                // a blocking thread: with a node (no index on it) SQLite may
                // walk the whole table.
                let node = args.get("node").and_then(Value::as_str).map(str::to_string);
                let db = self.db();
                Ok(self.spawn_job(async move {
                    tokio::task::spawn_blocking(move || db.oldest(node.as_deref()).map(|t| json!(t)).map_err(err))
                        .await
                        .map_err(err)?
                }))
            }
            "events.delete" => {
                // {events query params}: async; deletes the matching events
                // (on a blocking thread: there may be many).
                let f: Filter = serde_json::from_value(args).map_err(err)?;
                let db = self.db();
                let bus = self.bus.clone();
                Ok(self.spawn_job(async move {
                    tokio::task::spawn_blocking(move || {
                        let deleted = db.delete_events(&f).map_err(err)?;
                        bus.publish(bus::TOPIC_EVENTS, Value::Null);
                        Ok(json!({"deleted": deleted}))
                    })
                    .await
                    .map_err(err)?
                }))
            }
            "events.export" => {
                // {path, source?, query params}: every matching row (no
                // limit) of "events" or an aggregate, as CSV
                let path = PathBuf::from(arg_str(&args, "path")?);
                let source = args
                    .get("source")
                    .and_then(Value::as_str)
                    .unwrap_or("events")
                    .to_string();
                if source != "events" && !db::AGGREGATES.iter().any(|(n, _)| *n == source) {
                    return Err(format!("unknown source {source}"));
                }
                let mut f: Filter = serde_json::from_value(args.clone()).map_err(err)?;
                self.match_user_names(&source, &mut f);
                let asn = if source == "addresses" { self.asn_db() } else { None };
                let local_users = source == "users" && self.local_users(&f);
                let db = self.db();
                Ok(self.spawn_job(async move {
                    tokio::task::spawn_blocking(move || {
                        let user = |uid: &str| {
                            let name = uid.parse().map(crate::users::name).unwrap_or_default();
                            if name == uid {
                                String::new()
                            } else {
                                name
                            }
                        };
                        let network = |ip: &str| asn.as_ref().and_then(|a| a.name(ip)).unwrap_or_default();
                        let extra: Option<db::ExtraColumn> = if local_users {
                            Some(("user", &user))
                        } else if source == "addresses" {
                            Some(("network", &network))
                        } else {
                            None
                        };
                        let mut out = std::io::BufWriter::new(create_export(&path)?);
                        let rows = db.export_csv(&source, &f, &mut out, extra).map_err(err)?;
                        std::io::Write::flush(&mut out).map_err(err)?;
                        Ok(json!({"rows": rows, "path": path}))
                    })
                    .await
                    .map_err(err)?
                }))
            }
            "state.get" => Ok(self.ui_state.get()),
            "state.set" => {
                // {key, value}: remembered for the next visit and run (null forgets)
                let key = arg_str(&args, "key")?;
                self.ui_state
                    .set(key, args.get("value").cloned().unwrap_or(Value::Null))
                    .map(|_| Value::Null)
                    .map_err(err)
            }
            "alerts.clear" => self
                .db()
                .clear("alerts")
                .map(|_| {
                    self.bus.publish(bus::TOPIC_ALERTS, Value::Null);
                    Value::Null
                })
                .map_err(err),
            "rules.fromEvent" => {
                // {event: events row, action?, duration?, target?, ...answer}:
                // the rule answering that connection's prompt would create
                // (same targets, operators and names), plus the choices.
                let ev = args.get("event").ok_or("missing argument \"event\"")?;
                let text = |k: &str| ev.get(k).and_then(Value::as_str).unwrap_or("").to_string();
                let num = |k: &str| {
                    ev.get(k)
                        .and_then(|v| v.as_u64().or_else(|| v.as_str().and_then(|s| s.trim().parse().ok())))
                        .and_then(|n| u32::try_from(n).ok())
                        .unwrap_or(0)
                };
                let cmdline = text("process_args");
                let c = pb::Connection {
                    protocol: text("protocol"),
                    src_ip: text("src_ip"),
                    src_port: num("src_port"),
                    dst_ip: text("dst_ip"),
                    dst_host: text("dst_host"),
                    dst_port: num("dst_port"),
                    user_id: num("uid"),
                    process_id: num("pid"),
                    process_path: text("process"),
                    process_cwd: text("process_cwd"),
                    // the stored command line as is: the daemons match
                    // process.command against the arguments joined by spaces
                    process_args: if cmdline.is_empty() {
                        Vec::new()
                    } else {
                        vec![cmdline.clone()]
                    },
                    ..Default::default()
                };
                let mut ans: Answer = serde_json::from_value(args.clone()).map_err(err)?;
                let prompt = self.settings.read().prompt.clone();
                if ans.action.is_empty() {
                    ans.action = prompt.default_action.clone();
                }
                if ans.duration.is_empty() {
                    ans.duration = "always".into();
                }
                if ans.target.is_empty() {
                    ans.target = rulebuilder::default_target(&prompt.default_target, &c);
                }
                let ip_targets = rulebuilder::ip_targets(&c);
                if ans.dst_ip_target.is_empty() {
                    ans.dst_ip_target = ip_targets.first().map(|t| t.key.clone()).unwrap_or_default();
                }
                // the choices the rule really uses (a port-less event has no
                // port condition...), so the dialog shows what it builds
                let ans = rulebuilder::normalize(&ans, &c);
                let existing = self.nodes.get(&text("node")).map(|n| n.rules).unwrap_or_default();
                let rule = rulebuilder::build(&c, &ans, &existing);
                Ok(json!({
                    "rule": rulebuilder::rule_to_json(&rule),
                    "summary": rulebuilder::describe(&rule),
                    "answer": ans,
                    "targets": rulebuilder::targets(&c),
                    "ipTargets": ip_targets,
                    "protocols": rulebuilder::offered_protocols(&c),
                }))
            }
            "users.name" => {
                // {uid}: the user name on this host, or null when unknown.
                let uid = args
                    .get("uid")
                    .and_then(|v| v.as_u64().or_else(|| v.as_str().and_then(|s| s.trim().parse().ok())))
                    .and_then(|n| u32::try_from(n).ok())
                    .ok_or("missing argument \"uid\"")?;
                let name = crate::users::name(uid);
                Ok(if name == uid.to_string() {
                    Value::Null
                } else {
                    json!(name)
                })
            }
            "users.list" => {
                // The users of this host: [{name, uid}], by uid.
                Ok(json!(crate::users::list()
                    .into_iter()
                    .map(|(name, uid)| json!({"name": name, "uid": uid}))
                    .collect::<Vec<_>>()))
            }
            "net.interfaces" => {
                // The network interfaces of this host: [{name, addresses}].
                Ok(json!(crate::nodes::interfaces()
                    .into_iter()
                    .map(|(name, addrs)| json!({
                        "name": name,
                        "addresses": addrs.iter().map(|a| a.to_string()).collect::<Vec<_>>(),
                    }))
                    .collect::<Vec<_>>()))
            }
            "fs.isDir" => Ok(json!(std::path::Path::new(arg_str(&args, "path")?).is_dir())),
            "now" => Ok(json!(now())),
            other => Err(format!("unknown method {other}")),
        }
    }
}

/// Longest unix socket path (`sun_path` holds 108 bytes with the NUL).
const MAX_SOCKET_PATH: usize = 107;
/// Message size limits offered for `server.maxMessageMiB`.
const MESSAGE_SIZES: [u32; 4] = [4, 8, 16, 32];

/// Checks settings before they are applied. Returns `settings` (completed
/// with the defaults: `{}` gives the default settings), `errors` and
/// `warnings` (messages keyed by field, e.g. "server.address") and
/// `missedPrompt` (`{title, body}`: the missed-prompt notification for a
/// sample connection).
fn validate_settings(s: &Settings) -> Value {
    use std::os::unix::fs::PermissionsExt;
    use std::path::Path;
    let mut errors = serde_json::Map::new();
    let mut warnings = serde_json::Map::new();
    let mut error = |k: &str, m: String| {
        errors.entry(k).or_insert(Value::String(m));
    };
    let io_text = |e: std::io::Error| match e.kind() {
        std::io::ErrorKind::NotFound => "file not found".to_string(),
        std::io::ErrorKind::PermissionDenied => "permission denied".to_string(),
        _ => e.to_string(),
    };

    let mut unix = false;
    let listen = crate::server::parse_address(s.server.address.trim());
    match &listen {
        Ok(crate::server::Listen::Unix(path)) => {
            use std::os::unix::fs::FileTypeExt;
            unix = true;
            let p = Path::new(path);
            if !p.is_absolute() {
                error("server.address", "the socket path must be absolute".into());
            } else if path.len() > MAX_SOCKET_PATH {
                error(
                    "server.address",
                    format!(
                        "the socket path is too long ({} bytes, {MAX_SOCKET_PATH} at most)",
                        path.len()
                    ),
                );
            } else if let Some(dir) = p.parent().filter(|d| !d.is_dir()) {
                error("server.address", format!("directory {} does not exist", dir.display()));
            } else if let Ok(m) = std::fs::symlink_metadata(p) {
                if m.is_dir() {
                    error("server.address", "this is a directory".into());
                } else if !m.file_type().is_socket() {
                    error(
                        "server.address",
                        "a file with this name already exists (it is not a socket)".into(),
                    );
                }
            }
        }
        Ok(crate::server::Listen::Abstract(name)) => {
            unix = true;
            if name.is_empty() {
                error("server.address", "the socket name is empty".into());
            } else if name.len() > MAX_SOCKET_PATH - 1 {
                error(
                    "server.address",
                    format!(
                        "the socket name is too long ({} bytes, {} at most)",
                        name.len(),
                        MAX_SOCKET_PATH - 1
                    ),
                );
            }
        }
        Ok(crate::server::Listen::Tcp(_) | crate::server::Listen::Host(_)) => {}
        Err(e) => {
            error("server.address", e.to_string());
        }
    }
    let mutual = s.server.auth_type == "tls-mutual";
    match s.server.auth_type.as_str() {
        "" | "simple" => {}
        "tls-simple" | "tls-mutual" => {
            // TLS applies to unix sockets too, as upstream.
            if unix {
                warnings.insert(
                    "server.authType".into(),
                    "Daemons must use the same encryption on this socket, or they cannot connect.".into(),
                );
            }
            let files = [
                ("server.serverCert", &s.server.server_cert, true, false),
                ("server.serverKey", &s.server.server_key, true, true),
                ("server.caCert", &s.server.ca_cert, mutual, false),
            ];
            for (key, path, needed, secret) in files {
                if !needed {
                    continue;
                }
                if path.trim().is_empty() {
                    error(key, "required for TLS".into());
                    continue;
                }
                match std::fs::metadata(path) {
                    Err(e) => {
                        error(key, io_text(e));
                    }
                    Ok(m) if !m.is_file() => {
                        error(key, "not a file".into());
                    }
                    Ok(m) => {
                        if let Err(e) = std::fs::File::open(path) {
                            error(key, io_text(e));
                        } else if secret && m.permissions().mode() & 0o077 != 0 {
                            warnings.insert(
                                key.into(),
                                format!(
                                    "other users can read it (mode {:04o}): it should be 0600",
                                    m.permissions().mode() & 0o7777
                                )
                                .into(),
                            );
                        }
                    }
                }
            }
        }
        other => {
            error("server.authType", format!("unknown authentication type \"{other}\""));
        }
    }
    // Whoever reaches a TCP address can connect: only Mutual TLS
    // authenticates daemons. That is other computers, and on a loopback
    // address every user of this one (a unix socket only accepts root and
    // this user), whose daemon would be taken for the local one.
    let tcp = matches!(
        listen,
        Ok(crate::server::Listen::Tcp(_) | crate::server::Listen::Host(_))
    );
    if tcp && !mutual {
        let text = if listen.as_ref().is_ok_and(crate::server::is_loopback) {
            "Any user of this computer can connect as its daemon on this address. Use a unix socket, or Mutual TLS to authenticate daemons."
        } else if s.server.auth_type == "tls-simple" {
            "Any computer that can reach this address can connect as a daemon. Use Mutual TLS to authenticate daemons."
        } else {
            "Any computer that can reach this address can connect as a daemon, unencrypted. Use Mutual TLS to authenticate daemons."
        };
        warnings.entry("server.authType").or_insert(text.into());
    }
    if !MESSAGE_SIZES.contains(&s.server.max_message_mib) {
        error(
            "server.maxMessageMiB",
            format!("invalid size {} MiB: choose 4, 8, 16 or 32", s.server.max_message_mib),
        );
    }

    let db = s.db.file.trim();
    if !db.is_empty() {
        let p = Path::new(db);
        let writable = |p: &Path| {
            std::ffi::CString::new(p.as_os_str().as_encoded_bytes())
                // SAFETY: a valid C string; access() only reads it.
                .is_ok_and(|c| unsafe { libc::access(c.as_ptr(), libc::W_OK) } == 0)
        };
        match p.parent() {
            _ if !p.is_absolute() => {
                error("db.file", "the database path must be absolute".into());
            }
            _ if p.is_dir() => {
                error("db.file", "this is a directory".into());
            }
            Some(dir) if !dir.is_dir() => {
                // Created when applied (private), if possible.
                match dir.ancestors().find(|a| a.exists()) {
                    Some(a) if !a.is_dir() => {
                        error("db.file", format!("{} is not a directory", a.display()));
                    }
                    Some(a) if !writable(a) => {
                        error("db.file", format!("directory {} is not writable", a.display()));
                    }
                    _ => {
                        warnings.insert(
                            "db.file".into(),
                            format!("directory {} does not exist: it will be created", dir.display()).into(),
                        );
                    }
                }
            }
            Some(dir) => match std::fs::metadata(p) {
                Ok(m) if !m.is_file() => {
                    error("db.file", "not a file".into());
                }
                Ok(m) => {
                    let mut header = [0u8; 16];
                    let read = std::fs::File::open(p).and_then(|mut f| {
                        use std::io::Read;
                        f.read_exact(&mut header)
                    });
                    if m.len() > 0 && (read.is_err() || &header != b"SQLite format 3\0") {
                        error("db.file", "this file is not a SQLite database".into());
                    } else if !writable(p) || !writable(dir) {
                        error("db.file", "permission denied".into());
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    if !writable(dir) {
                        error("db.file", format!("directory {} is not writable", dir.display()));
                    }
                }
                Err(e) => {
                    error("db.file", io_text(e));
                }
            },
            None => {}
        }
    }

    let p = &s.prompt;
    if !rulebuilder::ACTIONS.contains(&p.default_action.as_str()) {
        error(
            "prompt.defaultAction",
            format!("invalid action \"{}\"", p.default_action),
        );
    }
    if !rulebuilder::DURATIONS.contains(&p.default_duration.as_str()) {
        error(
            "prompt.defaultDuration",
            format!("invalid duration \"{}\"", p.default_duration),
        );
    }
    if !rulebuilder::DEFAULT_TARGETS.contains(&p.default_target.as_str()) {
        error(
            "prompt.defaultTarget",
            format!("invalid target \"{}\"", p.default_target),
        );
    }
    if !["center", "top-right", "bottom-right", "top-left", "bottom-left"].contains(&p.position.as_str()) {
        error("prompt.position", format!("invalid position \"{}\"", p.position));
    }

    let conn = pb::Connection {
        protocol: "tcp".into(),
        src_ip: "192.168.1.20".into(),
        src_port: 43512,
        dst_ip: "198.51.100.7".into(),
        dst_host: "kde.org".into(),
        dst_port: 443,
        user_id: 1000,
        process_id: 4242,
        process_path: "/usr/bin/curl".into(),
        process_cwd: "/home/user".into(),
        process_args: vec!["curl".into(), "https://kde.org".into()],
        ..Default::default()
    };
    let rule = pb::Rule {
        action: p.default_action.clone(),
        ..Default::default()
    };
    let body = crate::prompt::missed_prompt_text(
        &s.ui.missed_prompt_template,
        "ipv4:192.168.1.20",
        false,
        "laptop",
        &conn,
        &rule,
    );
    json!({
        "settings": s,
        "errors": errors,
        "warnings": warnings,
        "missedPrompt": {"title": conn.process_path, "body": body},
    })
}

/// The rules of the rule files (`*.json`, like the daemons) of `dir`, or
/// of its only subfolder holding some: Export All writes one subfolder
/// per node.
fn import_rules(dir: &std::path::Path) -> Result<Vec<pb::Rule>, String> {
    let entries = |d: &std::path::Path| -> Result<Vec<std::path::PathBuf>, String> {
        let mut v: Vec<_> = std::fs::read_dir(d)
            .map_err(|e| format!("{}: {e}", d.display()))?
            .flatten()
            .map(|e| e.path())
            .collect();
        v.sort();
        Ok(v)
    };
    let json_files = |d: &std::path::Path| -> Result<Vec<std::path::PathBuf>, String> {
        Ok(entries(d)?
            .into_iter()
            .filter(|p| p.is_file() && p.extension().is_some_and(|x| x == "json"))
            .collect())
    };
    let mut files = json_files(dir)?;
    if files.is_empty() {
        let subs: Vec<std::path::PathBuf> = entries(dir)?
            .into_iter()
            .filter(|p| p.is_dir() && json_files(p).is_ok_and(|f| !f.is_empty()))
            .collect();
        match subs.as_slice() {
            [] => return Err(format!("no rule files (*.json) in {}", dir.display())),
            [only] => files = json_files(only)?,
            _ => {
                let names: Vec<String> = subs
                    .iter()
                    .filter_map(|p| p.file_name())
                    .map(|n| n.to_string_lossy().into_owned())
                    .collect();
                return Err(format!(
                    "{} holds the rules of several nodes: choose one of its folders ({})",
                    dir.display(),
                    names.join(", ")
                ));
            }
        }
    }
    files
        .iter()
        .map(|p| {
            let raw = std::fs::read_to_string(p).map_err(|e| format!("{}: {e}", p.display()))?;
            let v: Value = serde_json::from_str(&raw).map_err(|e| format!("{}: {e}", p.display()))?;
            let r = rulebuilder::rule_from_json(&v).map_err(|e| format!("{}: {e}", p.display()))?;
            rulebuilder::validate(&r).map_err(|e| format!("{}: {e}", p.display()))?;
            Ok(r)
        })
        .collect()
}

/// JSON with 4-space indentation, as upstream sends daemon configs.
fn pretty4(v: &Value) -> String {
    use serde::Serialize;
    let mut buf = Vec::new();
    let fmt = serde_json::ser::PrettyFormatter::with_indent(b"    ");
    let mut ser = serde_json::Serializer::with_formatter(&mut buf, fmt);
    if v.serialize(&mut ser).is_err() {
        return v.to_string();
    }
    String::from_utf8(buf).unwrap_or_else(|_| v.to_string())
}
