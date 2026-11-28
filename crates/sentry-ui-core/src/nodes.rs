//! State of every connected daemon ("node") and the notification channel
//! towards it.

use crate::bus::{self, Bus};
use parking_lot::RwLock;
use sentry_proto::protocol as pb;
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use tokio::sync::{mpsc, oneshot};
use tonic::Status;

pub type NotificationTx = mpsc::Sender<Result<pb::Notification, Status>>;

/// Key used for daemons connected through a unix socket.
pub const LOCAL_ADDR: &str = "unix:/local";

/// Notification ids must be above 10000 for OpenSnitch daemons to reply to
/// tasks.
pub const MIN_NOTIFICATION_ID: u64 = 10_001;

#[derive(Debug, Clone, Default)]
pub struct Node {
    pub addr: String,
    pub name: String,
    /// Kernel version reported by the daemon.
    pub version: String,
    pub daemon_version: String,
    pub config_raw: String,
    pub config: Value,
    pub log_level: u32,
    pub firewall_running: bool,
    pub firewall: Option<pb::SysFirewall>,
    pub rules: BTreeMap<String, pb::Rule>,
    pub stats: Option<pb::Statistics>,
    pub online: bool,
    pub last_seen: i64,
    pub subscribed_at: i64,
}

impl Node {
    pub fn to_json(&self) -> Value {
        let s = self.stats.as_ref();
        json!({
            "addr": self.addr,
            "local": is_local(&self.addr),
            "name": self.name,
            "version": self.version,
            "daemonVersion": self.daemon_version,
            "online": self.online,
            "lastSeen": self.last_seen,
            "logLevel": self.log_level,
            "interception": self.firewall_running,
            "firewallEnabled": self.firewall.as_ref().is_some_and(|f| f.enabled),
            "firewallVersion": self.firewall.as_ref().map_or(0, |f| f.version),
            "firewallType": self.config.get("Firewall").and_then(Value::as_str).unwrap_or(""),
            "rules": self.rules.len(),
            "uptime": s.map_or(0, |s| s.uptime),
            "connections": s.map_or(0, |s| s.connections),
            "dropped": s.map_or(0, |s| s.dropped),
            "accepted": s.map_or(0, |s| s.accepted),
            "ignored": s.map_or(0, |s| s.ignored),
            "dnsResponses": s.map_or(0, |s| s.dns_responses),
            "ruleHits": s.map_or(0, |s| s.rule_hits),
            "ruleMisses": s.map_or(0, |s| s.rule_misses),
            "config": self.config,
        })
    }
}

/// What to do with the replies to a notification.
enum Pending {
    /// One reply expected, delivered to the waiter.
    Once(oneshot::Sender<pb::NotificationReply>),
    /// A task streaming results until stopped.
    Task { task_id: String },
}

struct Registry {
    nodes: BTreeMap<String, Node>,
    notifiers: HashMap<String, NotificationTx>,
    pending: HashMap<u64, (String, i32, Pending)>,
    /// The expiry timer in force for each temporary rule, by (node, rule
    /// name): the latest one scheduled.
    expiry: HashMap<(String, String), u64>,
    expiry_seq: u64,
    /// Rule names taken by copies being sent, by (node, rule name).
    reserved: HashSet<(String, String)>,
}

/// Why a rule change was not applied.
#[derive(Debug, Clone, PartialEq)]
pub enum ChangeError {
    /// The daemon refused it (its reply's message).
    Refused(String),
    /// No reply: the node is not connected, went away or timed out.
    Link(String),
}

impl std::fmt::Display for ChangeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ChangeError::Refused(e) | ChangeError::Link(e) => f.write_str(e),
        }
    }
}

#[derive(Clone)]
pub struct Nodes {
    inner: Arc<RwLock<Registry>>,
    bus: Bus,
    next_id: Arc<AtomicU64>,
}

/// Normalizes a peer address into a node key: `unix:/local`, `ipv4:1.2.3.4`
/// or `ipv6:[::1]` (the source port changes on every reconnection).
pub fn node_key(remote: Option<std::net::SocketAddr>) -> String {
    match remote {
        None => LOCAL_ADDR.to_string(),
        Some(std::net::SocketAddr::V4(a)) => format!("ipv4:{}", a.ip()),
        Some(std::net::SocketAddr::V6(a)) => match a.ip().to_ipv4_mapped() {
            Some(v4) => format!("ipv4:{v4}"),
            None => format!("ipv6:[{}]", a.ip()),
        },
    }
}

/// Whether node `key` is a daemon on this host (upstream
/// `_is_local_request`): a unix socket, or a TCP peer whose address is a
/// loopback address or one of this host's interface addresses.
pub fn is_local(key: &str) -> bool {
    if key.starts_with("unix") {
        return true;
    }
    let addr = match key.split_once(':') {
        Some(("ipv4", a)) => a,
        Some(("ipv6", a)) => a.trim_start_matches('[').trim_end_matches(']'),
        _ => return false,
    };
    let Ok(ip) = addr.parse::<std::net::IpAddr>() else {
        return false;
    };
    ip.is_loopback() || local_addresses().contains(&ip)
}

/// This host's interface addresses, read again at most every 10 seconds.
fn local_addresses() -> Vec<std::net::IpAddr> {
    type Cache = (Option<std::time::Instant>, Vec<std::net::IpAddr>);
    static CACHE: std::sync::LazyLock<parking_lot::Mutex<Cache>> = std::sync::LazyLock::new(Default::default);
    let mut c = CACHE.lock();
    if c.0.is_none_or(|t| t.elapsed() > std::time::Duration::from_secs(10)) {
        *c = (Some(std::time::Instant::now()), interface_addresses());
    }
    c.1.clone()
}

fn interface_addresses() -> Vec<std::net::IpAddr> {
    interfaces().into_iter().flat_map(|(_, addrs)| addrs).collect()
}

/// This host's network interfaces and their addresses, in the system's
/// order (interfaces without an address included).
pub fn interfaces() -> Vec<(String, Vec<std::net::IpAddr>)> {
    let mut out: Vec<(String, Vec<std::net::IpAddr>)> = Vec::new();
    let mut ifap: *mut libc::ifaddrs = std::ptr::null_mut();
    // SAFETY: getifaddrs fills a linked list that is only read while
    // walking it, each address according to its family, then freed once.
    unsafe {
        if libc::getifaddrs(&mut ifap) != 0 {
            return out;
        }
        let mut p = ifap;
        while !p.is_null() {
            let name = if (*p).ifa_name.is_null() {
                String::new()
            } else {
                std::ffi::CStr::from_ptr((*p).ifa_name).to_string_lossy().into_owned()
            };
            let sa = (*p).ifa_addr;
            let addr: Option<std::net::IpAddr> = if sa.is_null() {
                None
            } else {
                match i32::from((*sa).sa_family) {
                    libc::AF_INET => {
                        let sin = &*(sa as *const libc::sockaddr_in);
                        Some(std::net::Ipv4Addr::from(u32::from_be(sin.sin_addr.s_addr)).into())
                    }
                    libc::AF_INET6 => {
                        let sin6 = &*(sa as *const libc::sockaddr_in6);
                        Some(std::net::Ipv6Addr::from(sin6.sin6_addr.s6_addr).into())
                    }
                    _ => None,
                }
            };
            let i = match out.iter().position(|(n, _)| *n == name) {
                Some(i) => i,
                None => {
                    out.push((name, Vec::new()));
                    out.len() - 1
                }
            };
            if let Some(a) = addr {
                if !out[i].1.contains(&a) {
                    out[i].1.push(a);
                }
            }
            p = (*p).ifa_next;
        }
        libc::freeifaddrs(ifap);
    }
    out
}

pub fn now() -> i64 {
    chrono::Utc::now().timestamp()
}

/// How long the temporary rule `rule`, as a daemon lists it at `now`, still
/// lasts: what is left of its duration since it was created. The whole
/// duration when that time is over or unknown (no creation time, clocks
/// that differ): the daemon restarted the rule's timer since (it does when
/// the rule is changed or enabled), and never keeps it longer than that.
/// None for a rule that does not expire (disabled, permanent, until
/// restart).
fn time_left(rule: &pb::Rule, now: i64) -> Option<std::time::Duration> {
    if !rule.enabled {
        return None;
    }
    let total = crate::rulebuilder::go_duration(&rule.duration)?;
    let age = std::time::Duration::from_secs(now.saturating_sub(rule.created).max(0) as u64);
    Some(total.checked_sub(age).filter(|left| !left.is_zero()).unwrap_or(total))
}

impl Nodes {
    pub fn new(bus: Bus) -> Nodes {
        Nodes {
            inner: Arc::new(RwLock::new(Registry {
                nodes: BTreeMap::new(),
                notifiers: HashMap::new(),
                pending: HashMap::new(),
                expiry: HashMap::new(),
                expiry_seq: 0,
                reserved: HashSet::new(),
            })),
            bus,
            // OpenSnitch daemons post the results of tasks whose id is not
            // above 10000 as alerts; a microsecond timestamp (like upstream)
            // also keeps ids unique across restarts, as tasks can outlive us.
            next_id: Arc::new(AtomicU64::new(
                (chrono::Utc::now().timestamp_micros() as u64).max(MIN_NOTIFICATION_ID),
            )),
        }
    }

    fn changed(&self) {
        self.bus.publish(bus::TOPIC_NODES, Value::Null);
    }

    pub fn get(&self, addr: &str) -> Option<Node> {
        self.inner.read().nodes.get(addr).cloned()
    }

    pub fn list(&self) -> Vec<Node> {
        self.inner.read().nodes.values().cloned().collect()
    }

    pub fn addrs(&self) -> Vec<String> {
        self.inner.read().nodes.keys().cloned().collect()
    }

    pub fn online_count(&self) -> usize {
        self.inner.read().nodes.values().filter(|n| n.online).count()
    }

    /// Records a Subscribe(): the node's identity, config, rules and firewall.
    /// Its temporary rules leave the list when they expire, like the ones
    /// the daemon accepts later (see [`Nodes::schedule_expiry`]): needs a
    /// tokio runtime when it lists some.
    pub fn subscribe(&self, addr: &str, cfg: &pb::ClientConfig) {
        let t = now();
        let expiring: Vec<(&pb::Rule, std::time::Duration)> = {
            let mut guard = self.inner.write();
            let r = &mut *guard;
            let n = r.nodes.entry(addr.to_string()).or_default();
            // A temporary rule that already has its timer keeps it (the
            // daemon only reconnected): it was started when the daemon
            // accepted the rule, which says more than the rule's age.
            let mut timed = HashSet::new();
            let mut expiring = Vec::new();
            for rule in &cfg.rules {
                let Some(left) = time_left(rule, t) else { continue };
                let known = r.expiry.contains_key(&(addr.to_string(), rule.name.clone()))
                    && n.rules
                        .get(&rule.name)
                        .is_some_and(|old| old.enabled && old.duration == rule.duration);
                if known {
                    timed.insert(rule.name.as_str());
                } else {
                    expiring.push((rule, left));
                }
            }
            n.addr = addr.to_string();
            n.name = cfg.name.clone();
            n.version = cfg.version.clone();
            n.config_raw = cfg.config.clone();
            n.config = serde_json::from_str(&cfg.config).unwrap_or(Value::Null);
            n.log_level = cfg.log_level;
            n.firewall_running = cfg.is_firewall_running;
            n.firewall = cfg.system_firewall.clone();
            n.rules = cfg.rules.iter().map(|r| (r.name.clone(), r.clone())).collect();
            n.online = true;
            n.last_seen = t;
            n.subscribed_at = n.last_seen;
            // the timers of rules the daemon no longer lists, or changed
            r.expiry
                .retain(|(a, name), _| a != addr || timed.contains(name.as_str()));
            expiring
        };
        for (rule, left) in expiring {
            self.expire_after(addr, rule, Some(left));
        }
        self.changed();
        self.bus.publish(bus::TOPIC_RULES, json!({"node": addr}));
        self.bus.publish(bus::TOPIC_FIREWALL, json!({"node": addr}));
    }

    /// Records a Ping(): marks the node alive and keeps its counters.
    pub fn ping(&self, addr: &str, stats: Option<&pb::Statistics>) {
        let mut r = self.inner.write();
        let Some(n) = r.nodes.get_mut(addr) else { return };
        let was_online = n.online;
        n.online = true;
        n.last_seen = now();
        if let Some(s) = stats {
            n.daemon_version = s.daemon_version.clone();
            let mut s = s.clone();
            s.events.clear();
            n.stats = Some(s);
        }
        drop(r);
        if !was_online {
            self.changed();
        }
        self.bus.publish(bus::TOPIC_STATS, json!({"node": addr}));
    }

    /// Marks nodes offline when they subscribed but never opened (or
    /// closed) their notifications stream for `timeout_secs`. Liveness is
    /// otherwise tied to the stream: OpenSnitch daemons only ping when they
    /// have new events.
    pub fn expire(&self, timeout_secs: i64) {
        let mut changed = false;
        {
            let mut r = self.inner.write();
            let t = now();
            let streams: std::collections::HashSet<String> = r.notifiers.keys().cloned().collect();
            for n in r.nodes.values_mut() {
                if n.online && !streams.contains(&n.addr) && t - n.last_seen.max(n.subscribed_at) > timeout_secs {
                    n.online = false;
                    changed = true;
                }
            }
        }
        if changed {
            self.changed();
        }
    }

    pub fn set_notifier(&self, addr: &str, tx: Option<NotificationTx>) {
        let mut r = self.inner.write();
        match tx {
            Some(tx) => {
                r.notifiers.insert(addr.to_string(), tx);
                if let Some(n) = r.nodes.get_mut(addr) {
                    n.online = true;
                }
            }
            None => {
                r.notifiers.remove(addr);
                if let Some(n) = r.nodes.get_mut(addr) {
                    n.online = false;
                }
                r.pending.retain(|_, (a, _, _)| a != addr);
            }
        }
        drop(r);
        self.changed();
    }

    /// Forgets the notification stream of `addr` if it is still `tx`;
    /// returns whether it was.
    pub fn drop_notifier(&self, addr: &str, tx: &NotificationTx) -> bool {
        let current = self
            .inner
            .read()
            .notifiers
            .get(addr)
            .is_some_and(|t| t.same_channel(tx));
        if current {
            self.set_notifier(addr, None);
        }
        current
    }

    pub fn is_connected(&self, addr: &str) -> bool {
        self.inner.read().notifiers.contains_key(addr)
    }

    /// Removes an offline node from the list, with its rules and firewall
    /// (its stored events are kept). It comes back if it subscribes again.
    pub fn forget(&self, addr: &str) -> Result<(), String> {
        {
            let mut r = self.inner.write();
            match r.nodes.get(addr) {
                None => return Err(format!("unknown node {addr}")),
                Some(n) if n.online || r.notifiers.contains_key(addr) => {
                    return Err(format!("node {addr} is connected"))
                }
                Some(_) => {}
            }
            r.nodes.remove(addr);
            r.expiry.retain(|(a, _), _| a != addr);
            r.reserved.retain(|(a, _)| a != addr);
        }
        self.changed();
        self.bus.publish(bus::TOPIC_RULES, json!({"node": addr}));
        self.bus.publish(bus::TOPIC_FIREWALL, json!({"node": addr}));
        Ok(())
    }

    pub fn update<F: FnOnce(&mut Node)>(&self, addr: &str, f: F) {
        if let Some(n) = self.inner.write().nodes.get_mut(addr) {
            f(n);
        }
    }

    pub fn next_id(&self) -> u64 {
        self.next_id.fetch_add(1, Ordering::Relaxed)
    }

    /// Sends `rule` to `addr` (CHANGE_RULE). Once the daemon accepted it,
    /// records it in the node's rules and schedules its expiry (see
    /// [`Nodes::schedule_expiry`]). Does not publish the change.
    pub async fn change_rule(&self, addr: &str, rule: &pb::Rule) -> Result<(), ChangeError> {
        self.change_rules(addr, std::slice::from_ref(rule)).await
    }

    /// [`Nodes::change_rule`] for several rules in one CHANGE_RULE, as
    /// upstream imports them. On an error reply none is recorded: the
    /// daemon may have applied some of them.
    pub async fn change_rules(&self, addr: &str, rules: &[pb::Rule]) -> Result<(), ChangeError> {
        let ntf = pb::Notification {
            r#type: pb::Action::ChangeRule as i32,
            rules: rules.to_vec(),
            ..Default::default()
        };
        let r = self
            .request(addr, ntf, crate::api::REPLY_TIMEOUT)
            .await
            .map_err(|e| ChangeError::Link(e.to_string()))?;
        if r.code == pb::NotificationReplyCode::Error as i32 {
            return Err(ChangeError::Refused(r.data));
        }
        self.update(addr, |n| {
            for rule in rules {
                n.rules.insert(rule.name.clone(), rule.clone());
            }
        });
        for rule in rules {
            self.schedule_expiry(addr, rule);
        }
        Ok(())
    }

    /// Drops `rule` from the node's rules once its duration has elapsed,
    /// as the daemon does with temporary rules (nobody is notified). Call
    /// it whenever the daemon applied a rule (saved, enabled, answered):
    /// the latest call for a rule name is the one in force, as in sentryd,
    /// and a rule that is not an enabled temporary rule (e.g. disabled, or
    /// now permanent) cancels a pending expiry. The rule is only dropped if
    /// it still has the same duration. Needs a tokio runtime.
    pub fn schedule_expiry(&self, addr: &str, rule: &pb::Rule) {
        let after = if rule.enabled {
            crate::rulebuilder::go_duration(&rule.duration)
        } else {
            None
        };
        self.expire_after(addr, rule, after);
    }

    fn expire_after(&self, addr: &str, rule: &pb::Rule, after: Option<std::time::Duration>) {
        let key = (addr.to_string(), rule.name.clone());
        let Some(after) = after else {
            self.inner.write().expiry.remove(&key);
            return;
        };
        let token = {
            let mut r = self.inner.write();
            r.expiry_seq += 1;
            let token = r.expiry_seq;
            r.expiry.insert(key.clone(), token);
            token
        };
        let me = self.clone();
        let duration = rule.duration.clone();
        tokio::spawn(async move {
            tokio::time::sleep(after).await;
            let expired = {
                let mut r = me.inner.write();
                if r.expiry.get(&key) != Some(&token) {
                    return;
                }
                r.expiry.remove(&key);
                r.nodes
                    .get_mut(&key.0)
                    .filter(|n| n.rules.get(&key.1).is_some_and(|x| x.duration == duration))
                    .and_then(|n| n.rules.remove(&key.1))
                    .is_some()
            };
            if expired {
                me.bus.publish(bus::TOPIC_RULES, json!({"node": key.0}));
            }
        });
    }

    /// Reserves for node `addr` the first of `candidates` that is neither
    /// one of its rules nor reserved, until [`Nodes::release_names`]: rules
    /// only enter the node's list once the daemon replied.
    pub fn reserve_name(&self, addr: &str, mut candidates: impl Iterator<Item = String>) -> Option<String> {
        let mut r = self.inner.write();
        let Registry { nodes, reserved, .. } = &mut *r;
        let rules = nodes.get(addr).map(|n| &n.rules);
        let name = candidates.find(|c| {
            !rules.is_some_and(|rs| rs.contains_key(c)) && !reserved.contains(&(addr.to_string(), c.clone()))
        })?;
        reserved.insert((addr.to_string(), name.clone()));
        Some(name)
    }

    pub fn release_names(&self, addr: &str, names: &[String]) {
        let mut r = self.inner.write();
        for n in names {
            r.reserved.remove(&(addr.to_string(), n.clone()));
        }
    }

    fn send(&self, addr: &str, ntf: pb::Notification, pending: Pending) -> anyhow::Result<u64> {
        let id = ntf.id;
        let tx = {
            let mut r = self.inner.write();
            let tx = r
                .notifiers
                .get(addr)
                .cloned()
                .ok_or_else(|| anyhow::anyhow!("node {addr} is not connected"))?;
            r.pending.insert(id, (addr.to_string(), ntf.r#type, pending));
            tx
        };
        if tx.try_send(Ok(ntf)).is_err() {
            self.inner.write().pending.remove(&id);
            anyhow::bail!("node {addr}: notification queue full or closed");
        }
        Ok(id)
    }

    /// Sends a notification and waits for the daemon's reply.
    pub async fn request(
        &self,
        addr: &str,
        mut ntf: pb::Notification,
        timeout: std::time::Duration,
    ) -> anyhow::Result<pb::NotificationReply> {
        ntf.id = self.next_id();
        let (tx, rx) = oneshot::channel();
        let id = self.send(addr, ntf, Pending::Once(tx))?;
        match tokio::time::timeout(timeout, rx).await {
            Ok(Ok(r)) => Ok(r),
            Ok(Err(_)) => anyhow::bail!("node {addr} disconnected before replying"),
            Err(_) => {
                self.inner.write().pending.remove(&id);
                anyhow::bail!("timeout waiting for node {addr} to reply")
            }
        }
    }

    /// Sends a TASK_START notification whose replies stream to the bus.
    pub fn start_task(&self, addr: &str, task_id: &str, mut ntf: pb::Notification) -> anyhow::Result<u64> {
        ntf.id = self.next_id();
        self.send(
            addr,
            ntf,
            Pending::Task {
                task_id: task_id.to_string(),
            },
        )
    }

    pub fn stop_task_tracking(&self, task_id: &str) {
        self.inner
            .write()
            .pending
            .retain(|_, (_, _, p)| !matches!(p, Pending::Task { task_id: t } if t == task_id));
    }

    /// Dispatches a reply received on a node's notifications stream. Only
    /// the node a notification was sent to answers it: ids are predictable,
    /// and another node must not confirm (or fail) a change for it.
    pub fn on_reply(&self, addr: &str, reply: pb::NotificationReply) {
        let mut r = self.inner.write();
        let Some((_, action, kind)) = r.pending.get(&reply.id).filter(|(to, _, _)| to == addr) else {
            if reply.id != 0 {
                tracing_debug(&format!("unexpected reply {} from {}", reply.id, addr));
            }
            return;
        };
        let action = *action;
        match kind {
            Pending::Task { task_id } => {
                let task_id = task_id.clone();
                drop(r);
                self.bus.publish(
                    bus::TOPIC_TASK,
                    json!({"task": task_id, "node": addr, "code": reply.code, "data": reply.data}),
                );
            }
            Pending::Once(_) => {
                let Some((_, _, Pending::Once(tx))) = r.pending.remove(&reply.id) else {
                    return;
                };
                drop(r);
                self.bus.publish(
                    bus::TOPIC_REPLY,
                    json!({"node": addr, "id": reply.id, "action": action, "code": reply.code, "data": reply.data}),
                );
                let _ = tx.send(reply);
            }
        }
    }
}

fn tracing_debug(msg: &str) {
    if std::env::var_os("SENTRY_UI_DEBUG").is_some() {
        eprintln!("[sentry-ui] {msg}");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keys() {
        assert_eq!(node_key(None), LOCAL_ADDR);
        assert_eq!(node_key(Some("10.0.0.2:5555".parse().unwrap())), "ipv4:10.0.0.2");
        assert_eq!(
            node_key(Some("[::ffff:10.0.0.2]:5555".parse().unwrap())),
            "ipv4:10.0.0.2"
        );
        assert_eq!(node_key(Some("[fe80::1]:5555".parse().unwrap())), "ipv6:[fe80::1]");
    }

    #[test]
    fn local_nodes() {
        assert!(is_local(LOCAL_ADDR));
        assert!(is_local("unix-abstract:x"));
        assert!(is_local("unix:@opensnitch"));
        assert!(is_local("ipv4:127.0.0.1"));
        assert!(is_local("ipv6:[::1]"));
        // TEST-NET-1 and TEST-NET-3 (RFC 5737): never a local address
        assert!(!is_local("ipv4:192.0.2.1"));
        assert!(!is_local("ipv4:203.0.113.9"));
        assert!(!is_local("ipv4:"));
        assert!(!is_local("tcp:1.2.3.4"));
        assert!(!is_local("ipv4:nonsense"));
        assert!(!is_local(""));
        // an address of one of this host's interfaces
        if let Some(ip) = interface_addresses().into_iter().find(|ip| !ip.is_loopback()) {
            let key = match ip {
                std::net::IpAddr::V4(v4) => format!("ipv4:{v4}"),
                std::net::IpAddr::V6(v6) => format!("ipv6:[{v6}]"),
            };
            assert!(is_local(&key), "{key}");
        }
    }

    #[tokio::test]
    async fn request_reply_roundtrip() {
        let nodes = Nodes::new(Bus::new());
        nodes.subscribe(
            "n1",
            &pb::ClientConfig {
                name: "host".into(),
                config: "{\"DefaultAction\":\"deny\"}".into(),
                ..Default::default()
            },
        );
        let (tx, mut rx) = mpsc::channel(4);
        nodes.set_notifier("n1", Some(tx));
        let n2 = nodes.clone();
        let fut = tokio::spawn(async move {
            n2.request(
                "n1",
                pb::Notification {
                    r#type: pb::Action::ChangeRule as i32,
                    ..Default::default()
                },
                std::time::Duration::from_secs(2),
            )
            .await
        });
        let sent = rx.recv().await.unwrap().unwrap();
        nodes.on_reply(
            "n1",
            pb::NotificationReply {
                id: sent.id,
                code: 0,
                data: "ok".into(),
            },
        );
        let reply = fut.await.unwrap().unwrap();
        assert_eq!(reply.data, "ok");
        assert_eq!(nodes.get("n1").unwrap().config["DefaultAction"], "deny");
        assert!(nodes
            .request("nope", Default::default(), std::time::Duration::from_millis(10))
            .await
            .is_err());
    }

    fn temp_rule(name: &str, duration: &str) -> pb::Rule {
        pb::Rule {
            name: name.into(),
            duration: duration.into(),
            enabled: true,
            ..Default::default()
        }
    }

    /// Temporary rules leave the list when they expire; the latest
    /// schedule of a rule is the one in force.
    #[tokio::test]
    async fn temporary_rules_expire() {
        let nodes = Nodes::new(Bus::new());
        nodes.subscribe("n1", &Default::default());
        let ms = std::time::Duration::from_millis;
        let insert = |r: &pb::Rule| nodes.update("n1", |n| drop(n.rules.insert(r.name.clone(), r.clone())));
        let has = |name: &str| nodes.get("n1").unwrap().rules.contains_key(name);
        let a = temp_rule("a", "5m");
        insert(&a);
        nodes.expire_after("n1", &a, Some(ms(50)));
        // saved again later: the first timer no longer applies
        let b = temp_rule("b", "5m");
        insert(&b);
        nodes.expire_after("n1", &b, Some(ms(50)));
        nodes.expire_after("n1", &b, Some(ms(300)));
        // its duration changed meanwhile: kept
        let c = temp_rule("c", "5m");
        insert(&c);
        nodes.expire_after("n1", &c, Some(ms(50)));
        insert(&temp_rule("c", "always"));
        // disabled (or made permanent): the expiry is cancelled
        let mut d = temp_rule("d", "5m");
        insert(&d);
        nodes.expire_after("n1", &d, Some(ms(50)));
        d.enabled = false;
        nodes.schedule_expiry("n1", &d);
        tokio::time::sleep(ms(150)).await;
        assert!(!has("a"));
        assert!(has("b") && has("c") && has("d"));
        tokio::time::sleep(ms(300)).await;
        assert!(!has("b"));
        // permanent rules are never scheduled
        nodes.schedule_expiry("n1", &temp_rule("e", "always"));
        assert!(nodes.inner.read().expiry.is_empty());
    }

    /// The temporary rules a daemon lists when it subscribes expire too.
    #[tokio::test]
    async fn subscribed_temporary_rules_expire() {
        let nodes = Nodes::new(Bus::new());
        let ms = std::time::Duration::from_millis;
        let has = |name: &str| nodes.get("n1").unwrap().rules.contains_key(name);
        let mut disabled = temp_rule("disabled", "400ms");
        disabled.enabled = false;
        let cfg = pb::ClientConfig {
            rules: vec![
                temp_rule("short", "400ms"),
                temp_rule("long", "1h"),
                temp_rule("permanent", "always"),
                temp_rule("restart", "until restart"),
                disabled,
            ],
            ..Default::default()
        };
        nodes.subscribe("n1", &cfg);
        // The daemon reconnects: a rule keeps the timer it has (a new one
        // would end 400 ms from now).
        tokio::time::sleep(ms(250)).await;
        nodes.subscribe("n1", &cfg);
        tokio::time::sleep(ms(300)).await;
        assert!(!has("short"));
        assert!(has("long") && has("permanent") && has("restart") && has("disabled"));
        // only temporary rules have a timer, and only while they are listed
        assert_eq!(nodes.inner.read().expiry.len(), 1);
        nodes.subscribe("n1", &Default::default());
        assert!(nodes.inner.read().expiry.is_empty());
    }

    #[test]
    fn time_left_of_listed_rules() {
        let secs = std::time::Duration::from_secs;
        let rule = |created: i64| pb::Rule {
            created,
            ..temp_rule("r", "1h")
        };
        assert_eq!(time_left(&rule(10_000), 10_000 + 600), Some(secs(3000)));
        // over, unknown or in the future: the daemon's timer started later
        assert_eq!(time_left(&rule(10_000), 10_000 + 3600), Some(secs(3600)));
        assert_eq!(time_left(&rule(0), 1_800_000_000), Some(secs(3600)));
        assert_eq!(time_left(&rule(20_000), 10_000), Some(secs(3600)));
        let mut off = rule(10_000);
        off.enabled = false;
        assert_eq!(time_left(&off, 10_100), None);
        assert_eq!(time_left(&temp_rule("r", "always"), 10_100), None);
        assert_eq!(time_left(&temp_rule("r", "until restart"), 10_100), None);
    }

    /// Only the node a notification was sent to answers it.
    #[tokio::test]
    async fn replies_of_other_nodes_are_ignored() {
        let nodes = Nodes::new(Bus::new());
        nodes.subscribe("n1", &Default::default());
        nodes.subscribe("n2", &Default::default());
        let (tx, mut rx) = mpsc::channel(4);
        nodes.set_notifier("n1", Some(tx));
        let (tx2, _rx2) = mpsc::channel(4);
        nodes.set_notifier("n2", Some(tx2));
        let n = nodes.clone();
        let mut job = tokio::spawn(async move {
            n.request("n1", Default::default(), std::time::Duration::from_secs(5))
                .await
        });
        let sent = rx.recv().await.unwrap().unwrap();
        let reply = |data: &str| pb::NotificationReply {
            id: sent.id,
            code: pb::NotificationReplyCode::Ok as i32,
            data: data.into(),
        };
        nodes.on_reply("n2", reply("from n2"));
        let waiting = tokio::time::timeout(std::time::Duration::from_millis(200), &mut job).await;
        assert!(waiting.is_err(), "answered by another node: {waiting:?}");
        nodes.on_reply("n1", reply("from n1"));
        assert_eq!(job.await.unwrap().unwrap().data, "from n1");
    }

    #[test]
    fn reserved_names() {
        let nodes = Nodes::new(Bus::new());
        nodes.subscribe(
            "n1",
            &pb::ClientConfig {
                rules: vec![temp_rule("x-0", "always")],
                ..Default::default()
            },
        );
        let names = || (0..3).map(|i| format!("x-{i}"));
        assert_eq!(nodes.reserve_name("n1", names()).as_deref(), Some("x-1"));
        assert_eq!(nodes.reserve_name("n1", names()).as_deref(), Some("x-2"));
        assert_eq!(nodes.reserve_name("n1", names()), None);
        nodes.release_names("n1", &["x-1".into()]);
        assert_eq!(nodes.reserve_name("n1", names()).as_deref(), Some("x-1"));
        // another node has its own names
        assert_eq!(nodes.reserve_name("n2", names()).as_deref(), Some("x-0"));
    }

    #[test]
    fn forget_offline_nodes_only() {
        let nodes = Nodes::new(Bus::new());
        nodes.subscribe(
            "n1",
            &pb::ClientConfig {
                rules: vec![temp_rule("r", "always")],
                ..Default::default()
            },
        );
        let (tx, _rx) = mpsc::channel(1);
        nodes.set_notifier("n1", Some(tx.clone()));
        assert!(nodes.forget("n1").is_err());
        assert!(nodes.forget("nope").is_err());
        nodes.reserve_name("n1", std::iter::once("copy".to_string()));
        nodes.drop_notifier("n1", &tx);
        assert!(!nodes.get("n1").unwrap().online);
        nodes.forget("n1").unwrap();
        assert!(nodes.get("n1").is_none());
        assert!(nodes.inner.read().reserved.is_empty());
        // back when it subscribes again
        nodes.subscribe("n1", &Default::default());
        assert!(nodes.get("n1").unwrap().online);
    }

    #[test]
    fn interfaces_have_names() {
        let ifs = interfaces();
        assert!(ifs.iter().all(|(n, _)| !n.is_empty()));
        assert!(ifs.iter().any(|(_, a)| a.iter().any(|ip| ip.is_loopback())));
    }
}
