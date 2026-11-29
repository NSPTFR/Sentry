//! DNS answer tracking: remembers which name an address was given for, so
//! that connections can be matched by `dest.host` (port of `daemon/dns`).
//!
//! Only what the system's resolvers (the nameservers of /etc/resolv.conf)
//! answered this host is believed. The firewall queues only replies in
//! connections this host started, after its filter chains; the daemon
//! checks that the host that really answered (conntrack's, whatever NAT did
//! to the packet: a redirection of every query to a local resolver, say) is
//! one of them. Of an answer, only the addresses its question resolved to
//! (through its CNAME chain) are kept, under the question's name.

use crate::packet::{self, ParsedPacket};
use parking_lot::{Mutex, RwLock};
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, LazyLock};
use std::time::{Duration, Instant, SystemTime};

/// Addresses remembered at most; then the least recently used quarter goes.
const MAX_ENTRIES: usize = 100_000;
/// The longest name (RFC 1035, as text).
const MAX_NAME_LEN: usize = 253;
/// CNAMEs followed from a question, at most.
const MAX_CNAME_CHAIN: usize = 16;

struct Entry {
    name: Arc<str>,
    used: AtomicU64,
}

static NAMES: LazyLock<RwLock<HashMap<IpAddr, Entry>>> = LazyLock::new(|| RwLock::new(HashMap::new()));
static CLOCK: AtomicU64 = AtomicU64::new(0);

fn tick() -> u64 {
    CLOCK.fetch_add(1, Ordering::Relaxed)
}

/// Remembers that `ip` was given for `name`.
fn remember(names: &mut HashMap<IpAddr, Entry>, ip: IpAddr, name: &Arc<str>) {
    if ip.is_loopback() {
        return;
    }
    if names.len() >= MAX_ENTRIES && !names.contains_key(&ip) {
        evict(names);
    }
    let used = AtomicU64::new(tick());
    names.insert(
        ip,
        Entry {
            name: name.clone(),
            used,
        },
    );
    crate::debug!("New DNS record: {} -> {}", ip, name);
}

/// Forgets the least recently used quarter of `names`.
fn evict(names: &mut HashMap<IpAddr, Entry>) {
    let mut used: Vec<u64> = names.values().map(|e| e.used.load(Ordering::Relaxed)).collect();
    let k = used.len() / 4;
    let (_, cut, _) = used.select_nth_unstable(k);
    let cut = *cut;
    names.retain(|_, e| e.used.load(Ordering::Relaxed) > cut);
}

/// The name `ip` was given for, or `or` when unknown.
pub fn host_or(ip: &IpAddr, or: &str) -> String {
    match NAMES.read().get(&ip.to_canonical()) {
        Some(e) => {
            e.used.store(tick(), Ordering::Relaxed);
            e.name.to_string()
        }
        None => or.to_string(),
    }
}

const RESOLV_CONF: &str = "/etc/resolv.conf";

/// The nameservers of /etc/resolv.conf, read again when it changes.
#[derive(Default)]
struct Resolvers {
    checked: Option<Instant>,
    stamp: Option<(SystemTime, u64)>,
    list: Vec<IpAddr>,
}

static RESOLVERS: LazyLock<Mutex<Resolvers>> = LazyLock::new(Mutex::default);

/// Whether `ip` is one of the system's resolvers.
pub fn is_resolver(ip: &IpAddr) -> bool {
    let mut r = RESOLVERS.lock();
    if r.checked.is_none_or(|t| t.elapsed() >= Duration::from_secs(1)) {
        r.checked = Some(Instant::now());
        let stamp = std::fs::metadata(RESOLV_CONF)
            .ok()
            .and_then(|m| Some((m.modified().ok()?, m.len())));
        if stamp.is_none() || stamp != r.stamp {
            r.stamp = stamp;
            r.list = std::fs::read_to_string(RESOLV_CONF)
                .map(|t| nameservers(&t))
                .unwrap_or_default();
            crate::debug!("DNS resolvers of the system: {:?}", r.list);
        }
    }
    r.list.contains(&ip.to_canonical())
}

/// The `nameserver` addresses of a resolv.conf.
fn nameservers(text: &str) -> Vec<IpAddr> {
    text.lines()
        .filter_map(|l| {
            let mut words = l.split_whitespace();
            (words.next()? == "nameserver").then_some(())?;
            // (an IPv6 address may have a %zone)
            let addr = words.next()?.split('%').next()?;
            addr.parse::<IpAddr>().ok().map(|ip| ip.to_canonical())
        })
        .collect()
}

/// Whether `pkt` comes from the DNS port over UDP, which is what the DNS
/// interception rule queues on the way in.
pub fn from_dns_port(pkt: &ParsedPacket) -> bool {
    pkt.proto == packet::IPPROTO_UDP && pkt.src_port == 53
}

/// If `pkt`, queued on its way in, is a DNS response (UDP source port 53,
/// QR bit set), learns from it what it may teach and returns true.
/// `replier` is the host that really sent it, if it answers this host
/// (`netfilter::Conntrack::replier`): only the system's resolvers are
/// believed. Anything else from that port (a query sent from port 53,
/// another protocol) is not a response.
pub fn track_answers(raw: &[u8], pkt: &ParsedPacket, replier: Option<IpAddr>) -> bool {
    track_answers_from(raw, pkt, replier, is_resolver)
}

fn track_answers_from(
    raw: &[u8],
    pkt: &ParsedPacket,
    replier: Option<IpAddr>,
    is_resolver: impl Fn(&IpAddr) -> bool,
) -> bool {
    if !from_dns_port(pkt) {
        return false;
    }
    let Some(msg) = Message::parse(pkt.payload(raw)).filter(|m| m.response) else {
        return false;
    };
    match replier {
        Some(r) if is_resolver(&r) => {
            if r != pkt.src {
                crate::debug!("DNS answer showing {} as its source, sent by {} (NAT)", pkt.src, r);
            }
            learn(&msg, &mut NAMES.write());
        }
        Some(r) => crate::debug!("DNS answer from {}, not a resolver of the system: not used", r),
        None => crate::debug!("DNS answer from {}, to no query of this host: not used", pkt.src),
    }
    true
}

/// Remembers the addresses the question of `msg` resolved to, through its
/// CNAME chain, under the question's name. The other records are not about
/// what was asked: a server answering for its own zone does not get to name
/// the addresses of another one.
fn learn(msg: &Message, names: &mut HashMap<IpAddr, Entry>) {
    let [question] = msg.questions.as_slice() else {
        return;
    };
    let mut chain: Vec<&str> = vec![question];
    let on_chain = |chain: &[&str], n: &str| chain.iter().any(|c| c.eq_ignore_ascii_case(n));
    loop {
        let next = msg.answers.iter().find_map(|a| match &a.data {
            RData::Cname(target) if on_chain(&chain, &a.name) && !on_chain(&chain, target) => Some(target.as_str()),
            _ => None,
        });
        match next {
            Some(target) if chain.len() <= MAX_CNAME_CHAIN => chain.push(target),
            Some(_) => return,
            None => break,
        }
    }
    let name: Arc<str> = Arc::from(question.as_str());
    for a in msg.answers.iter().filter(|a| on_chain(&chain, &a.name)) {
        match a.data {
            RData::A(ip) => remember(names, IpAddr::V4(ip), &name),
            RData::Aaaa(ip) => remember(names, IpAddr::V6(ip).to_canonical(), &name),
            _ => {}
        }
    }
}

/// The name an outgoing DNS query asks for: one question, not a response.
pub fn query_name(raw: &[u8], pkt: &ParsedPacket) -> Option<String> {
    let msg = Message::parse(pkt.payload(raw)).filter(|m| !m.response)?;
    let [question] = <[String; 1]>::try_from(msg.questions).ok()?;
    Some(question)
}

#[derive(Debug, PartialEq)]
pub enum RData {
    A(Ipv4Addr),
    Aaaa(Ipv6Addr),
    Cname(String),
    Other,
}

#[derive(Debug)]
pub struct Answer {
    pub name: String,
    pub data: RData,
}

#[derive(Debug, Default)]
pub struct Message {
    /// The QR bit: a response, not a query.
    pub response: bool,
    pub questions: Vec<String>,
    pub answers: Vec<Answer>,
}

impl Message {
    pub fn parse(buf: &[u8]) -> Option<Message> {
        if buf.len() < 12 {
            return None;
        }
        let qd = u16::from_be_bytes([buf[4], buf[5]]) as usize;
        let an = u16::from_be_bytes([buf[6], buf[7]]) as usize;
        let mut off = 12;
        let mut msg = Message {
            response: buf[2] & 0x80 != 0,
            ..Default::default()
        };
        for _ in 0..qd {
            let (name, next) = read_name(buf, off)?;
            off = next + 4;
            if off > buf.len() {
                return None;
            }
            msg.questions.push(name);
        }
        for _ in 0..an {
            let (name, next) = read_name(buf, off)?;
            let hdr = buf.get(next..next + 10)?;
            let rtype = u16::from_be_bytes([hdr[0], hdr[1]]);
            let rdlen = u16::from_be_bytes([hdr[8], hdr[9]]) as usize;
            let rdoff = next + 10;
            let rdata = buf.get(rdoff..rdoff + rdlen)?;
            let data = match (rtype, rdlen) {
                (1, 4) => RData::A(Ipv4Addr::new(rdata[0], rdata[1], rdata[2], rdata[3])),
                (28, 16) => {
                    let mut o = [0u8; 16];
                    o.copy_from_slice(rdata);
                    RData::Aaaa(Ipv6Addr::from(o))
                }
                (5, _) => RData::Cname(read_name(buf, rdoff)?.0),
                _ => RData::Other,
            };
            msg.answers.push(Answer { name, data });
            off = rdoff + rdlen;
        }
        Some(msg)
    }
}

/// Reads a (possibly compressed) domain name; returns it and the offset
/// right after it in the original position.
fn read_name(buf: &[u8], mut off: usize) -> Option<(String, usize)> {
    let mut labels: Vec<String> = Vec::new();
    let mut end = None;
    let mut jumps = 0;
    loop {
        let len = *buf.get(off)? as usize;
        if len & 0xc0 == 0xc0 {
            let ptr = ((len & 0x3f) << 8) | *buf.get(off + 1)? as usize;
            if end.is_none() {
                end = Some(off + 2);
            }
            jumps += 1;
            if jumps > 32 {
                return None;
            }
            off = ptr;
            continue;
        }
        if len == 0 {
            off += 1;
            break;
        }
        // Printable ASCII and no dot: what is shown and matched is the name
        // the server meant (names in other scripts travel as punycode).
        let label = buf.get(off + 1..off + 1 + len)?;
        if !label.iter().all(|b| b.is_ascii_graphic() && *b != b'.') {
            return None;
        }
        labels.push(String::from_utf8(label.to_vec()).ok()?);
        off += 1 + len;
        if labels.iter().map(|l| l.len() + 1).sum::<usize>() > MAX_NAME_LEN + 1 {
            return None;
        }
    }
    Some((labels.join("."), end.unwrap_or(off)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::packet::tests::udp4;

    fn encode_name(name: &str) -> Vec<u8> {
        let mut v = Vec::new();
        for l in name.split('.') {
            v.push(l.len() as u8);
            v.extend_from_slice(l.as_bytes());
        }
        v.push(0);
        v
    }

    fn response() -> Vec<u8> {
        let mut m = vec![0x12, 0x34, 0x81, 0x80, 0, 1, 0, 2, 0, 0, 0, 0];
        m.extend(encode_name("www.example.org"));
        m.extend_from_slice(&[0, 1, 0, 1]);
        // CNAME www.example.org -> edge.example.net (name via pointer to offset 12)
        m.extend_from_slice(&[0xc0, 12, 0, 5, 0, 1, 0, 0, 0, 60]);
        let target = encode_name("edge.example.net");
        m.extend_from_slice(&(target.len() as u16).to_be_bytes());
        let target_off = m.len();
        m.extend(target);
        // A edge.example.net -> 93.184.216.34
        m.extend_from_slice(&[0xc0, target_off as u8, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 93, 184, 216, 34]);
        m
    }

    #[test]
    fn parses_message() {
        let msg = Message::parse(&response()).unwrap();
        assert_eq!(msg.questions, vec!["www.example.org"]);
        assert_eq!(msg.answers.len(), 2);
        assert_eq!(msg.answers[0].data, RData::Cname("edge.example.net".into()));
        assert_eq!(msg.answers[1].name, "edge.example.net");
        assert_eq!(msg.answers[1].data, RData::A(Ipv4Addr::new(93, 184, 216, 34)));
    }

    const RESOLVER: [u8; 4] = [8, 8, 8, 8];

    fn resolver(ip: &IpAddr) -> bool {
        *ip == IpAddr::from(RESOLVER)
    }

    /// Tracks `msg` as received from `from` port 53, sent by `replier`.
    fn track(msg: &[u8], from: [u8; 4], replier: Option<[u8; 4]>) -> bool {
        let raw = udp4(from, 53, [10, 0, 0, 2], 5555, msg);
        let pkt = crate::packet::parse(&raw).unwrap();
        track_answers_from(&raw, &pkt, replier.map(IpAddr::from), resolver)
    }

    fn known(ip: &str) -> String {
        host_or(&ip.parse().unwrap(), "")
    }

    enum Rd {
        A([u8; 4]),
        Cname(String),
    }

    /// A message without name compression.
    fn message(response: bool, questions: &[&str], answers: &[(&str, Rd)]) -> Vec<u8> {
        let flags: u8 = if response { 0x81 } else { 0x01 };
        let mut m = vec![
            0x12,
            0x34,
            flags,
            0x80,
            0,
            questions.len() as u8,
            0,
            answers.len() as u8,
            0,
            0,
            0,
            0,
        ];
        for q in questions {
            m.extend(encode_name(q));
            m.extend_from_slice(&[0, 1, 0, 1]);
        }
        for (name, data) in answers {
            m.extend(encode_name(name));
            let (rtype, rdata) = match data {
                Rd::A(ip) => (1u16, ip.to_vec()),
                Rd::Cname(target) => (5, encode_name(target)),
            };
            m.extend_from_slice(&rtype.to_be_bytes());
            m.extend_from_slice(&[0, 1, 0, 0, 0, 60]);
            m.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
            m.extend(rdata);
        }
        m
    }

    #[test]
    fn tracks_and_follows_cnames() {
        assert!(track(&response(), RESOLVER, Some(RESOLVER)));
        assert_eq!(known("93.184.216.34"), "www.example.org");
        assert_eq!(host_or(&"9.9.9.9".parse().unwrap(), "x"), "x");
    }

    /// Only the system's resolvers are believed, about queries this host
    /// made; the source the packet shows does not matter (NAT).
    #[test]
    fn only_resolvers_answering_this_host() {
        let answer = |ip| message(true, &["bank.test"], &[("bank.test", Rd::A(ip))]);
        assert!(track(
            &answer([203, 0, 113, 1]),
            [203, 0, 113, 9],
            Some([203, 0, 113, 9])
        ));
        assert_eq!(known("203.0.113.1"), "", "not a resolver");
        assert!(track(&answer([203, 0, 113, 2]), RESOLVER, None));
        assert_eq!(known("203.0.113.2"), "", "no query of this host");
        // a query redirected to the resolver: the answer shows the address asked
        assert!(track(&answer([203, 0, 113, 3]), [1, 1, 1, 1], Some(RESOLVER)));
        assert_eq!(known("203.0.113.3"), "bank.test");
    }

    /// Of an answer, only what its question resolved to.
    #[test]
    fn only_the_question_chain() {
        let msg = message(
            true,
            &["www.shop.test"],
            &[
                ("www.shop.test", Rd::Cname("Edge.CDN.test".into())),
                ("edge.cdn.test", Rd::A([198, 51, 100, 1])),
                ("bank.test", Rd::A([198, 51, 100, 2])),
                ("other.cdn.test", Rd::A([198, 51, 100, 3])),
            ],
        );
        assert!(track(&msg, RESOLVER, Some(RESOLVER)));
        assert_eq!(
            known("198.51.100.1"),
            "www.shop.test",
            "through the CNAME, whatever its case"
        );
        assert_eq!(known("198.51.100.2"), "");
        assert_eq!(known("198.51.100.3"), "");

        // a chain longer than MAX_CNAME_CHAIN is not followed
        let names: Vec<String> = (0..=MAX_CNAME_CHAIN + 1).map(|i| format!("c{i}.loop.test")).collect();
        let mut answers: Vec<(&str, Rd)> = names
            .windows(2)
            .map(|w| (w[0].as_str(), Rd::Cname(w[1].clone())))
            .collect();
        answers.push((names.last().unwrap().as_str(), Rd::A([198, 51, 100, 4])));
        assert!(track(
            &message(true, &[names[0].as_str()], &answers),
            RESOLVER,
            Some(RESOLVER)
        ));
        assert_eq!(known("198.51.100.4"), "");
        // two questions: which one would the addresses be for?
        let two = message(true, &["a.test", "b.test"], &[("a.test", Rd::A([198, 51, 100, 5]))]);
        assert!(track(&two, RESOLVER, Some(RESOLVER)));
        assert_eq!(known("198.51.100.5"), "");
    }

    /// Only responses are tracked: a query (or anything else) sent from
    /// port 53 must not put names on addresses.
    #[test]
    fn queries_are_not_tracked() {
        let mut query = response();
        query[2] &= 0x7f; // QR = 0, same records
        assert!(!Message::parse(&query).unwrap().response);
        let raw = udp4(RESOLVER, 53, [10, 0, 0, 2], 5555, &query);
        let pkt = crate::packet::parse(&raw).unwrap();
        assert!(from_dns_port(&pkt));
        assert!(!track_answers_from(&raw, &pkt, Some(RESOLVER.into()), resolver));
        // a response from another port is not one either
        let raw = udp4(RESOLVER, 5353, [10, 0, 0, 2], 5555, &response());
        let pkt = crate::packet::parse(&raw).unwrap();
        assert!(!from_dns_port(&pkt));
        assert!(!track_answers_from(&raw, &pkt, Some(RESOLVER.into()), resolver));
    }

    #[test]
    fn query_names() {
        let raw = udp4([10, 0, 0, 2], 5555, RESOLVER, 53, &message(false, &["ask.test"], &[]));
        let pkt = crate::packet::parse(&raw).unwrap();
        assert_eq!(query_name(&raw, &pkt).as_deref(), Some("ask.test"));
        for msg in [
            message(true, &["ask.test"], &[]),
            message(false, &["a.test", "b.test"], &[]),
        ] {
            let raw = udp4([10, 0, 0, 2], 5555, RESOLVER, 53, &msg);
            let pkt = crate::packet::parse(&raw).unwrap();
            assert_eq!(query_name(&raw, &pkt), None);
        }
    }

    /// A name is what the server meant: no dot inside a label, printable
    /// ASCII, 253 characters at most.
    #[test]
    fn odd_names_are_refused() {
        let with_label = |label: &[u8]| {
            let mut m = vec![0, 0, 0x01, 0, 0, 1, 0, 0, 0, 0, 0, 0];
            m.push(label.len() as u8);
            m.extend_from_slice(label);
            m.extend_from_slice(&[4, b't', b'e', b's', b't', 0, 0, 1, 0, 1]);
            m
        };
        assert_eq!(Message::parse(&with_label(b"ok")).unwrap().questions, ["ok.test"]);
        assert!(Message::parse(&with_label(b"bank.test")).is_none());
        assert!(Message::parse(&with_label(b"caf\xc3\xa9")).is_none());
        assert!(Message::parse(&with_label(b"a b")).is_none());
        let long = vec!["a".repeat(63); 4].join(".");
        assert!(
            Message::parse(&message(false, &[long.as_str()], &[])).is_none(),
            "{} characters",
            long.len()
        );
        let longest = format!("{}.{}", vec!["a".repeat(63); 3].join("."), "a".repeat(61));
        assert_eq!(longest.len(), MAX_NAME_LEN);
        assert!(Message::parse(&message(false, &[longest.as_str()], &[])).is_some());
    }

    #[test]
    fn least_recently_used_go_first() {
        let mut names = HashMap::new();
        let name: Arc<str> = Arc::from("n.test");
        let ips: Vec<IpAddr> = (0..8u8).map(|i| IpAddr::from([192, 0, 2, i])).collect();
        for ip in &ips {
            remember(&mut names, *ip, &name);
        }
        // the first two are used again
        for ip in &ips[..2] {
            names[ip].used.store(tick(), Ordering::Relaxed);
        }
        evict(&mut names);
        assert_eq!(names.len(), 5, "a quarter, and the cut");
        assert!(ips[..2].iter().all(|ip| names.contains_key(ip)));
        assert!(!names.contains_key(&ips[2]));
        remember(&mut names, "127.0.0.1".parse().unwrap(), &name);
        assert_eq!(names.len(), 5, "loopback addresses are no host's");
    }

    #[test]
    fn resolv_conf() {
        let text = "# generated\nnameserver 127.0.0.53\n  nameserver   fe80::1%eth0  \nnameserver ::ffff:10.0.0.1\n\
                    options edns0 trust-ad\nsearch .\nnameserver bogus\n;nameserver 1.2.3.4\n";
        let expected: Vec<IpAddr> = ["127.0.0.53", "fe80::1", "10.0.0.1"]
            .iter()
            .map(|a| a.parse().unwrap())
            .collect();
        assert_eq!(nameservers(text), expected);
    }

    #[test]
    fn rejects_pointer_loops() {
        let mut m = vec![0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0];
        m.extend_from_slice(&[0xc0, 12]);
        assert!(Message::parse(&m).is_none());
    }
}
