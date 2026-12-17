//! Connection statistics sent to the GUI on every ping (port of
//! `daemon/statistics`).

use crate::config::StatsConfig;
use crate::conman::Connection;
use crate::loggers::LoggerManager;
use crate::rule::{Loader, Rule, ALLOW};
use parking_lot::Mutex;
use sentry_proto::protocol as pb;
use std::collections::{HashMap, VecDeque};
use std::sync::Arc;
use std::time::Instant;

#[derive(Default)]
struct Counters {
    dns_responses: u64,
    connections: u64,
    ignored: u64,
    accepted: u64,
    dropped: u64,
    rule_hits: u64,
    rule_misses: u64,
    by_proto: HashMap<String, u64>,
    by_address: HashMap<String, u64>,
    by_host: HashMap<String, u64>,
    by_port: HashMap<String, u64>,
    by_uid: HashMap<String, u64>,
    by_executable: HashMap<String, u64>,
    events: VecDeque<pb::Event>,
    new_events: bool,
}

pub struct Statistics {
    started: Instant,
    rules: Arc<Loader>,
    loggers: Arc<LoggerManager>,
    c: Mutex<Counters>,
    limits: Mutex<(usize, usize)>,
}

/// Increments `key`, evicting the least hit entry when the map is full.
fn inc(m: &mut HashMap<String, u64>, key: &str, max: usize) {
    if let Some(v) = m.get_mut(key) {
        *v += 1;
        return;
    }
    if m.len() >= max {
        if let Some(min) = m.iter().min_by_key(|(_, v)| **v).map(|(k, _)| k.clone()) {
            m.remove(&min);
        }
    }
    m.insert(key.to_string(), 1);
}

/// Adds an event for the GUI, forgetting the oldest beyond `max`.
fn push_event(c: &mut Counters, max: usize, con: pb::Connection, r: &Rule) {
    while c.events.len() >= max {
        c.events.pop_front();
    }
    let now = chrono::Local::now();
    c.events.push_back(pb::Event {
        time: now.format("%Y-%m-%d %H:%M:%S").to_string(),
        connection: Some(con),
        rule: Some(r.serialize()),
        unixnano: now.timestamp_nanos_opt().unwrap_or(0),
    });
    c.new_events = true;
}

impl Statistics {
    pub fn new(rules: Arc<Loader>, loggers: Arc<LoggerManager>) -> Statistics {
        Statistics {
            started: Instant::now(),
            rules,
            loggers,
            c: Mutex::new(Counters::default()),
            limits: Mutex::new((150, 25)),
        }
    }

    pub fn set_limits(&self, cfg: &StatsConfig) {
        let mut l = self.limits.lock();
        if cfg.max_events > 0 {
            l.0 = cfg.max_events;
        }
        if cfg.max_stats > 0 {
            l.1 = cfg.max_stats;
        }
        crate::info!("Stats, max events: {}, max stats: {}", l.0, l.1);
    }

    pub fn on_dns_response(&self) {
        let mut c = self.c.lock();
        c.dns_responses += 1;
        c.accepted += 1;
    }

    pub fn on_ignored(&self) {
        let mut c = self.c.lock();
        c.ignored += 1;
        c.accepted += 1;
    }

    /// Records a connection and the rule that applied to it (`None` if no
    /// rule matched and the default action was used).
    pub fn on_connection_event(&self, con: &Connection, matched: Option<&Rule>) {
        let serialized = con.serialize();
        let (action, rname) = matched.map_or(("<nil>", "<nil>"), |r| (r.action.as_str(), r.name.as_str()));
        self.loggers.log(&serialized, action, rname);

        let (max_events, max_stats) = *self.limits.lock();
        let mut c = self.c.lock();
        c.connections += 1;
        match matched {
            Some(r) => {
                c.rule_hits += 1;
                if r.action == ALLOW {
                    c.accepted += 1;
                } else {
                    c.dropped += 1;
                }
            }
            None => {
                c.rule_misses += 1;
                c.dropped += 1;
            }
        }
        inc(&mut c.by_proto, &con.protocol, max_stats);
        inc(&mut c.by_address, &con.dst_ip.to_string(), max_stats);
        if !con.dst_host.is_empty() {
            inc(&mut c.by_host, &con.dst_host, max_stats);
        }
        inc(&mut c.by_port, &con.dst_port.to_string(), max_stats);
        inc(&mut c.by_uid, &con.user_id.to_string(), max_stats);
        inc(&mut c.by_executable, &con.process.path, max_stats);

        let Some(r) = matched else { return };
        push_event(&mut c, max_events, serialized, r);
    }

    /// Records a name the DNS server blocks (`con`, to that name): an event
    /// of the rule `r`, which the loggers write too, not a connection.
    pub fn on_blocked_name(&self, con: &Connection, r: &Rule) {
        let serialized = con.serialize();
        self.loggers.log(&serialized, &r.action, &r.name);
        let max_events = self.limits.lock().0;
        push_event(&mut self.c.lock(), max_events, serialized, r);
    }

    /// Snapshot for a ping; drains the pending events.
    pub fn serialize(&self) -> pb::Statistics {
        let mut c = self.c.lock();
        let events: Vec<pb::Event> = c.events.drain(..).collect();
        c.new_events = false;
        pb::Statistics {
            daemon_version: crate::core::VERSION.to_string(),
            rules: self.rules.num_rules() as u64,
            uptime: self.started.elapsed().as_secs(),
            dns_responses: c.dns_responses,
            connections: c.connections,
            ignored: c.ignored,
            accepted: c.accepted,
            dropped: c.dropped,
            rule_hits: c.rule_hits,
            rule_misses: c.rule_misses,
            by_proto: c.by_proto.clone(),
            by_address: c.by_address.clone(),
            by_host: c.by_host.clone(),
            by_port: c.by_port.clone(),
            by_uid: c.by_uid.clone(),
            by_executable: c.by_executable.clone(),
            events,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::procmon::Process;
    use crate::rule::{Operator, DENY};

    fn con(port: u16) -> Connection {
        let mut p = Process::empty(1, "x");
        p.path = "/bin/x".into();
        Connection::new(
            "tcp",
            "10.0.0.1".parse().unwrap(),
            1,
            "1.1.1.1".parse().unwrap(),
            port,
            Arc::new(p),
        )
    }

    #[test]
    fn counts_and_drains() {
        let s = Statistics::new(Loader::new(false), Arc::new(LoggerManager::new()));
        s.set_limits(&StatsConfig {
            max_events: 2,
            max_stats: 2,
            workers: 0,
        });
        let allow = Rule::create("a", "", true, false, false, ALLOW, "once", Operator::default());
        let deny = Rule::create("d", "", true, false, false, DENY, "once", Operator::default());
        s.on_connection_event(&con(1), Some(&allow));
        s.on_connection_event(&con(2), Some(&deny));
        s.on_connection_event(&con(3), Some(&allow));
        s.on_connection_event(&con(3), None);
        s.on_dns_response();
        let st = s.serialize();
        assert_eq!((st.connections, st.accepted, st.dropped), (4, 3, 2));
        assert_eq!((st.rule_hits, st.rule_misses, st.dns_responses), (3, 1, 1));
        assert_eq!(st.events.len(), 2);
        assert_eq!(st.by_port.len(), 2);
        assert_eq!(st.by_port.get("3"), Some(&2));
        assert!(s.serialize().events.is_empty());
    }

    /// A blocked name is an event, not a connection.
    #[test]
    fn blocked_names() {
        let s = Statistics::new(Loader::new(false), Arc::new(LoggerManager::new()));
        let mut c = con(0);
        c.protocol = "dns".into();
        c.dst_host = "ads.test".into();
        s.on_blocked_name(&c, &crate::dns::names::BLOCKED);
        let st = s.serialize();
        assert_eq!((st.connections, st.accepted, st.dropped, st.rule_hits), (0, 0, 0, 0));
        assert!(st.by_host.is_empty() && st.by_proto.is_empty());
        let [e] = st.events.as_slice() else {
            panic!("{:?}", st.events)
        };
        let (con, rule) = (e.connection.as_ref().unwrap(), e.rule.as_ref().unwrap());
        assert_eq!((con.protocol.as_str(), con.dst_host.as_str()), ("dns", "ads.test"));
        assert_eq!(
            (rule.name.as_str(), rule.action.as_str()),
            ("dns-blocked-by-server", DENY)
        );
    }
}
