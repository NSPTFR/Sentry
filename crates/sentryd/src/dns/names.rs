//! The names the system's resolvers answered: resolved to addresses, or
//! blocked by the server. A server that filters names (NextDNS, and those
//! that block as it does) answers 0.0.0.0 to the A question of a name it
//! blocks, and :: to its AAAA question: a program that connects anyway
//! goes to this host (the kernel sends a connection to 0.0.0.0 to
//! 127.0.0.1), and no connection to that name is ever seen. The answers
//! are what tell.
//!
//! The GUI's DNS names page shows the names ([`snapshot`], the
//! `dns-monitor` task). A blocked name is also an event, of the built-in
//! rule [`BLOCKED`] ([`take_notices`]): once a minute at most for each
//! name, named after the program that asked when the answer was read on
//! its way to it, after systemd-resolved when it was read from its
//! monitor, which does not say who asked.

use crate::conman::Connection;
use crate::procmon::Process;
use crate::rule::builtin::rule as builtin;
use crate::rule::{self, Rule};
use parking_lot::Mutex;
use serde::Serialize;
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::{Arc, LazyLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// Names kept at most; then the least recently answered quarter goes.
const MAX_NAMES: usize = 1000;
/// Answers about a name this close together count once: those to its A
/// and AAAA questions, and the same answer read from systemd-resolved's
/// monitor and from the packet that brings it to the program.
const SAME_LOOKUP: Duration = Duration::from_secs(1);
/// Addresses kept for a name, at most.
const MAX_ADDRESSES: usize = 8;
/// A blocked name is an event once in this time at most.
const REPORT_EVERY: Duration = Duration::from_secs(60);
/// How long a blocked name waits before it becomes an event: its answer,
/// read from systemd-resolved's monitor, may then be read on its way to
/// the program that asked, which names it.
pub const HOLD: Duration = Duration::from_millis(500);
/// Blocked names waiting to become events, at most.
const MAX_PENDING: usize = 256;

/// What an answer said of the name asked: the addresses it resolved to,
/// through its CNAME chain.
#[derive(Debug, Clone, PartialEq)]
pub struct Outcome {
    pub name: String,
    pub addresses: Vec<IpAddr>,
}

impl Outcome {
    /// Whether the server blocks the name: it gave only 0.0.0.0 or ::.
    pub fn blocked(&self) -> bool {
        !self.addresses.is_empty() && self.addresses.iter().all(IpAddr::is_unspecified)
    }
}

/// Who got an answer.
#[derive(Debug, Clone)]
pub struct Receiver {
    pub process: Arc<Process>,
    pub uid: i64,
    /// The socket's address and port, when the answer was read from a
    /// packet.
    pub at: Option<(IpAddr, u16)>,
    /// The program that asked, rather than systemd-resolved for it.
    pub asker: bool,
}

/// Whether the program `path` is systemd-resolved (/usr/lib/systemd/ on
/// every distribution).
pub fn is_systemd_resolved(path: &str) -> bool {
    std::path::Path::new(path)
        .file_name()
        .is_some_and(|f| f == "systemd-resolved")
}

/// A blocked name, as an event.
#[derive(Debug, Clone)]
pub struct Notice {
    pub name: String,
    /// What the server answered (0.0.0.0, or ::).
    pub address: IpAddr,
    pub receiver: Option<Receiver>,
    since: Instant,
}

impl Notice {
    /// The event's connection: to the name, at the address the server gave.
    pub fn connection(&self) -> Connection {
        let none = || Arc::new(Process::empty(-1, ""));
        let process = self.receiver.as_ref().map_or_else(none, |r| r.process.clone());
        let unspecified = match self.address {
            IpAddr::V4(_) => IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            IpAddr::V6(_) => IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED),
        };
        let (src, sport) = self.receiver.as_ref().and_then(|r| r.at).unwrap_or((unspecified, 0));
        let mut con = Connection::new(PROTOCOL, src, sport, self.address, 0, process);
        con.dst_host = self.name.clone();
        con.user_id = self.receiver.as_ref().map_or(-1, |r| r.uid);
        con
    }
}

/// The protocol of the events of blocked names.
pub const PROTOCOL: &str = "dns";

/// The rule the events of blocked names are given.
pub static BLOCKED: LazyLock<Arc<Rule>> = LazyLock::new(|| {
    builtin(
        "dns-blocked-by-server",
        "The DNS server answered 0.0.0.0 or :: for this name: it blocks it",
        rule::DENY,
    )
});

struct Entry {
    /// As first asked.
    name: String,
    /// The last answer blocked it.
    blocked: bool,
    resolved_count: u64,
    blocked_count: u64,
    /// When it was first and last answered (seconds since the epoch).
    first: u64,
    last: u64,
    seen: Instant,
    /// Of the last answer that resolved it (and those within
    /// [`SAME_LOOKUP`] of it).
    addresses: Vec<IpAddr>,
    /// When it last became an event.
    reported: Option<Instant>,
}

#[derive(Default)]
struct Journal {
    names: HashMap<String, Entry>,
    pending: Vec<Notice>,
}

static JOURNAL: LazyLock<Mutex<Journal>> = LazyLock::new(Mutex::default);

fn unix_now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

/// Records what an answer said, and who got it.
pub fn record(outcome: &Outcome, receiver: Option<Receiver>) {
    record_at(&mut JOURNAL.lock(), outcome, receiver, Instant::now(), unix_now());
}

fn record_at(j: &mut Journal, outcome: &Outcome, receiver: Option<Receiver>, now: Instant, unix: u64) {
    let blocked = outcome.blocked();
    let key = outcome.name.to_ascii_lowercase();
    if j.names.len() >= MAX_NAMES && !j.names.contains_key(&key) {
        evict(&mut j.names);
    }
    let e = j.names.entry(key.clone()).or_insert_with(|| Entry {
        name: outcome.name.clone(),
        blocked,
        resolved_count: 0,
        blocked_count: 0,
        first: unix,
        last: unix,
        seen: now,
        addresses: Vec::new(),
        reported: None,
    });
    let same_lookup = e.blocked == blocked
        && (e.resolved_count + e.blocked_count) > 0
        && now.saturating_duration_since(e.seen) < SAME_LOOKUP;
    if !same_lookup {
        if blocked {
            e.blocked_count += 1;
        } else {
            e.resolved_count += 1;
            e.addresses.clear();
        }
    }
    e.blocked = blocked;
    e.last = unix;
    e.seen = now;
    if !blocked {
        for ip in &outcome.addresses {
            if !ip.is_unspecified() && !e.addresses.contains(ip) && e.addresses.len() < MAX_ADDRESSES {
                e.addresses.push(*ip);
            }
        }
        return;
    }
    // an event, unless one is waiting (the program that asked may name it)
    // or was made lately
    if let Some(n) = j.pending.iter_mut().find(|n| n.name.eq_ignore_ascii_case(&key)) {
        let asker = |r: &Option<Receiver>| r.as_ref().is_some_and(|r| r.asker);
        if receiver.is_some() && (n.receiver.is_none() || (asker(&receiver) && !asker(&n.receiver))) {
            n.receiver = receiver;
        }
        return;
    }
    if e.reported
        .is_some_and(|t| now.saturating_duration_since(t) < REPORT_EVERY)
    {
        return;
    }
    e.reported = Some(now);
    if j.pending.len() >= MAX_PENDING {
        j.pending.remove(0);
    }
    j.pending.push(Notice {
        name: e.name.clone(),
        address: outcome.addresses[0],
        receiver,
        since: now,
    });
}

/// Forgets the least recently answered quarter of `names`.
fn evict(names: &mut HashMap<String, Entry>) {
    let mut seen: Vec<Instant> = names.values().map(|e| e.seen).collect();
    let k = seen.len() / 4;
    let (_, cut, _) = seen.select_nth_unstable(k);
    let cut = *cut;
    names.retain(|_, e| e.seen > cut);
}

/// The blocked names that waited [`HOLD`]: the events to make.
pub fn take_notices() -> Vec<Notice> {
    take_at(&mut JOURNAL.lock(), Instant::now())
}

fn take_at(j: &mut Journal, now: Instant) -> Vec<Notice> {
    let (ready, waiting) = j
        .pending
        .drain(..)
        .partition(|n| now.saturating_duration_since(n.since) >= HOLD);
    j.pending = waiting;
    ready
}

/// A name, as the `dns-monitor` task sends it.
#[derive(Debug, Serialize, PartialEq)]
#[serde(rename_all = "PascalCase")]
pub struct Name {
    pub name: String,
    /// "blocked" or "resolved": what the last answer said.
    pub state: &'static str,
    /// Answers that resolved it, and that blocked it.
    pub resolved: u64,
    pub blocked: u64,
    /// When it was first and last answered (seconds since the epoch).
    pub first: u64,
    pub last: u64,
    pub addresses: Vec<String>,
}

/// The names answered, most recent first, as the `dns-monitor` task sends
/// them.
#[derive(Debug, Serialize)]
#[serde(rename_all = "PascalCase")]
pub struct Snapshot {
    /// Whether the names are also learned from systemd-resolved's monitor
    /// (otherwise, from DNS answers only).
    pub following: bool,
    pub names: Vec<Name>,
}

pub fn snapshot() -> Snapshot {
    Snapshot {
        following: super::resolved::following(),
        names: names(&JOURNAL.lock()),
    }
}

fn names(j: &Journal) -> Vec<Name> {
    let mut entries: Vec<&Entry> = j.names.values().collect();
    entries.sort_by(|a, b| b.seen.cmp(&a.seen).then_with(|| a.name.cmp(&b.name)));
    entries
        .into_iter()
        .map(|e| Name {
            name: e.name.clone(),
            state: if e.blocked { "blocked" } else { "resolved" },
            resolved: e.resolved_count,
            blocked: e.blocked_count,
            first: e.first,
            last: e.last,
            addresses: e.addresses.iter().map(IpAddr::to_string).collect(),
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn outcome(name: &str, addresses: &[&str]) -> Outcome {
        Outcome {
            name: name.to_string(),
            addresses: addresses.iter().map(|a| a.parse().unwrap()).collect(),
        }
    }

    fn receiver(path: &str, asker: bool) -> Receiver {
        let mut p = Process::empty(42, "");
        p.path = path.to_string();
        Receiver {
            process: Arc::new(p),
            uid: 1000,
            at: asker.then(|| ("127.0.0.1".parse().unwrap(), 40000)),
            asker,
        }
    }

    #[test]
    fn blocked_is_only_unspecified_addresses() {
        assert!(outcome("ads.test", &["0.0.0.0"]).blocked());
        assert!(outcome("ads.test", &["::"]).blocked());
        assert!(outcome("ads.test", &["0.0.0.0", "::"]).blocked());
        assert!(!outcome("ok.test", &["192.0.2.1"]).blocked());
        assert!(!outcome("mixed.test", &["0.0.0.0", "192.0.2.1"]).blocked());
        assert!(!outcome("none.test", &[]).blocked());
    }

    #[test]
    fn counts_lookups_not_answers() {
        let mut j = Journal::default();
        let t = Instant::now();
        // A and AAAA, then the same answer from the packet: one lookup
        record_at(&mut j, &outcome("www.test", &["192.0.2.1"]), None, t, 100);
        record_at(
            &mut j,
            &outcome("WWW.test", &["2001:db8::1"]),
            None,
            t + Duration::from_millis(5),
            100,
        );
        record_at(
            &mut j,
            &outcome("www.test", &["192.0.2.1"]),
            None,
            t + Duration::from_millis(9),
            100,
        );
        // a second later, another lookup
        record_at(
            &mut j,
            &outcome("www.test", &["192.0.2.2"]),
            None,
            t + Duration::from_secs(2),
            102,
        );
        let n = names(&j);
        assert_eq!(n.len(), 1);
        assert_eq!(
            n[0],
            Name {
                name: "www.test".to_string(),
                state: "resolved",
                resolved: 2,
                blocked: 0,
                first: 100,
                last: 102,
                addresses: vec!["192.0.2.2".to_string()],
            }
        );
        record_at(
            &mut j,
            &outcome("www.test", &["0.0.0.0"]),
            None,
            t + Duration::from_secs(4),
            104,
        );
        let n = names(&j);
        assert_eq!((n[0].state, n[0].resolved, n[0].blocked), ("blocked", 2, 1));
        // the addresses it last resolved to stay
        assert_eq!(n[0].addresses, ["192.0.2.2"]);
    }

    #[test]
    fn a_blocked_name_is_an_event_once_a_minute() {
        let mut j = Journal::default();
        let t = Instant::now();
        record_at(&mut j, &outcome("ok.test", &["192.0.2.1"]), None, t, 100);
        record_at(&mut j, &outcome("ads.test", &["0.0.0.0"]), None, t, 100);
        record_at(&mut j, &outcome("ads.test", &["::"]), None, t, 100);
        assert!(take_at(&mut j, t + HOLD / 2).is_empty(), "held");
        let ready = take_at(&mut j, t + HOLD);
        assert_eq!(ready.len(), 1);
        assert_eq!(
            (ready[0].name.as_str(), ready[0].address),
            ("ads.test", "0.0.0.0".parse().unwrap())
        );
        assert!(ready[0].receiver.is_none());
        // asked again: counted, not an event before a minute
        record_at(
            &mut j,
            &outcome("ads.test", &["0.0.0.0"]),
            None,
            t + Duration::from_secs(30),
            130,
        );
        assert!(take_at(&mut j, t + Duration::from_secs(31)).is_empty());
        record_at(&mut j, &outcome("ads.test", &["0.0.0.0"]), None, t + REPORT_EVERY, 160);
        assert_eq!(take_at(&mut j, t + REPORT_EVERY + HOLD).len(), 1);
        assert_eq!(names(&j).iter().find(|n| n.name == "ads.test").unwrap().blocked, 3);
    }

    #[test]
    fn the_program_that_asked_names_the_event() {
        let mut j = Journal::default();
        let t = Instant::now();
        // from systemd-resolved's monitor, then on its way to the program
        let resolved = receiver("/usr/lib/systemd/systemd-resolved", false);
        record_at(
            &mut j,
            &outcome("ads.test", &["0.0.0.0"]),
            Some(resolved.clone()),
            t,
            100,
        );
        record_at(
            &mut j,
            &outcome("ads.test", &["0.0.0.0"]),
            Some(receiver("/usr/bin/chromium", true)),
            t,
            100,
        );
        // then systemd-resolved again (the AAAA question): the program stays
        record_at(&mut j, &outcome("ads.test", &["::"]), Some(resolved), t, 100);
        let ready = take_at(&mut j, t + HOLD);
        assert_eq!(ready.len(), 1);
        let con = ready[0].connection();
        assert_eq!(con.process.path, "/usr/bin/chromium");
        assert_eq!((con.protocol.as_str(), con.dst_host.as_str()), (PROTOCOL, "ads.test"));
        assert_eq!((con.dst_ip.to_string(), con.dst_port), ("0.0.0.0".to_string(), 0));
        assert_eq!(
            (con.src_ip.to_string(), con.src_port, con.user_id),
            ("127.0.0.1".to_string(), 40000, 1000)
        );
    }

    #[test]
    fn systemd_resolved() {
        assert!(is_systemd_resolved("/usr/lib/systemd/systemd-resolved"));
        assert!(!is_systemd_resolved("/usr/bin/resolvectl"));
        assert!(!is_systemd_resolved(""));
    }

    #[test]
    fn an_event_without_receiver() {
        let mut j = Journal::default();
        let t = Instant::now();
        record_at(&mut j, &outcome("ads6.test", &["::"]), None, t, 100);
        let con = take_at(&mut j, t + HOLD)[0].connection();
        assert_eq!((con.process.pid, con.process.path.as_str(), con.user_id), (-1, "", -1));
        assert_eq!(
            (con.src_ip.to_string(), con.dst_ip.to_string()),
            ("::".to_string(), "::".to_string())
        );
    }

    #[test]
    fn the_least_recently_answered_go_first() {
        let mut j = Journal::default();
        let t = Instant::now();
        for i in 0..MAX_NAMES {
            let at = t + Duration::from_secs(i as u64);
            record_at(&mut j, &outcome(&format!("n{i}.test"), &["192.0.2.1"]), None, at, 100);
        }
        // n0 answered again: n1... go
        record_at(
            &mut j,
            &outcome("n0.test", &["192.0.2.1"]),
            None,
            t + Duration::from_secs(5000),
            200,
        );
        record_at(
            &mut j,
            &outcome("new.test", &["192.0.2.1"]),
            None,
            t + Duration::from_secs(5001),
            201,
        );
        let n = names(&j);
        assert!(n.len() <= MAX_NAMES - MAX_NAMES / 4 + 1, "{}", n.len());
        assert_eq!(n[0].name, "new.test");
        assert_eq!(n[1].name, "n0.test");
        assert!(!n.iter().any(|x| x.name == "n1.test"));
        assert!(n.iter().any(|x| x.name == format!("n{}.test", MAX_NAMES - 1)));
    }
}
