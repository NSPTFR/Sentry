//! DNS answer tracking: remembers which name an address was given for, so
//! that connections can be matched by `dest.host` (port of `daemon/dns`).
//!
//! Only what the system's resolvers (the nameservers of /etc/resolv.conf,
//! and when that is systemd-resolved's stub, the servers it forwards to)
//! answered this host is believed. The firewall queues only replies in
//! connections this host started, after its filter chains; the daemon
//! checks that the host that really answered (conntrack's, whatever NAT did
//! to the packet: a redirection of every query to a local resolver, say) is
//! one of them. Of an answer, only the addresses its question resolved to
//! (through its CNAME chain) are kept, under the question's name.
//!
//! systemd-resolved also tells the daemon what it resolves ([`resolved`]):
//! the programs that ask it through nss-resolve (varlink, no DNS packet)
//! and its answers over DNS over TLS have no packet to learn from.
//!
//! What an answer said of the name asked goes to [`names`]: the names
//! resolved, and those the server blocks (it answers 0.0.0.0 or ::, which
//! name no address: none is remembered).

use crate::packet::{self, ParsedPacket};
use parking_lot::{Mutex, RwLock};
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, LazyLock};
use std::time::{Duration, Instant, SystemTime};

pub mod manage;
pub mod names;
pub mod redirect;
pub mod resolved;
pub mod status;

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

/// Remembers that `ip` was given for `name`. Not 0.0.0.0 nor ::, what a
/// server that blocks a name answers: they are no host's (a connection to
/// them goes to this host's loopback), and each blocked name would take
/// them from the last one.
fn remember(names: &mut HashMap<IpAddr, Entry>, ip: IpAddr, name: &Arc<str>) {
    if ip.is_loopback() || ip.is_unspecified() {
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

/// How long a lookup that finds no name waits for what systemd-resolved
/// already said to be learned, at most.
const CATCH_UP: Duration = Duration::from_millis(20);

fn name_of(ip: &IpAddr) -> Option<String> {
    let names = NAMES.read();
    let e = names.get(&ip.to_canonical())?;
    e.used.store(tick(), Ordering::Relaxed);
    Some(e.name.to_string())
}

/// The name `ip` was given for, or `or` when unknown.
pub fn host_or(ip: &IpAddr, or: &str) -> String {
    if let Some(name) = name_of(ip) {
        return name;
    }
    // systemd-resolved may have answered the program before the daemon
    // read what it said
    if resolved::catch_up(CATCH_UP) {
        if let Some(name) = name_of(ip) {
            return name;
        }
    }
    or.to_string()
}

const RESOLV_CONF: &str = "/etc/resolv.conf";
/// The servers systemd-resolved forwards queries to, which it writes down.
const RESOLVED_UPLINK: &str = "/run/systemd/resolve/resolv.conf";
/// The addresses of systemd-resolved's stubs.
const RESOLVED_STUBS: [IpAddr; 2] = [
    IpAddr::V4(Ipv4Addr::new(127, 0, 0, 53)),
    IpAddr::V4(Ipv4Addr::new(127, 0, 0, 54)),
];

type Stamp = Option<(SystemTime, u64)>;

fn stamp(path: &str) -> Stamp {
    let m = std::fs::metadata(path).ok()?;
    Some((m.modified().ok()?, m.len()))
}

/// The system's resolvers, read again when the files change.
#[derive(Default)]
struct Resolvers {
    checked: Option<Instant>,
    stamps: Option<(Stamp, Stamp)>,
    list: Vec<IpAddr>,
}

static RESOLVERS: LazyLock<Mutex<Resolvers>> = LazyLock::new(Mutex::default);

/// Whether `ip` is one of the system's resolvers (systemd-resolved's stub
/// is, while the queries are redirected to it; [::1] too, while those over
/// IPv6 are).
pub fn is_resolver(ip: &IpAddr) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(v4) if v4 == redirect::STUB && redirect::redirecting() => return true,
        IpAddr::V6(v6) if v6 == redirect::STUB6 && redirect::redirecting_ipv6() => return true,
        _ => {}
    }
    let mut r = RESOLVERS.lock();
    if r.checked.is_none_or(|t| t.elapsed() >= Duration::from_secs(1)) {
        r.checked = Some(Instant::now());
        let stamps = (stamp(RESOLV_CONF), stamp(RESOLVED_UPLINK));
        if stamps.0.is_none() || r.stamps != Some(stamps) {
            r.stamps = Some(stamps);
            let read = |path| std::fs::read_to_string(path).ok();
            r.list = resolvers(read(RESOLV_CONF).as_deref(), || read(RESOLVED_UPLINK));
            crate::debug!("DNS resolvers of the system: {:?}", r.list);
        }
    }
    r.list.contains(&ip.to_canonical())
}

/// The nameservers of the system's resolv.conf, and when systemd-resolved's
/// stub is one, those of `uplink`, the servers it forwards to: the program
/// that asks the stub gets their answers.
fn resolvers(system: Option<&str>, uplink: impl FnOnce() -> Option<String>) -> Vec<IpAddr> {
    let mut list = system.map(nameservers).unwrap_or_default();
    if list.iter().any(|ip| RESOLVED_STUBS.contains(ip)) {
        for ip in uplink().as_deref().map(nameservers).unwrap_or_default() {
            if !list.contains(&ip) {
                list.push(ip);
            }
        }
    }
    list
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

/// What a packet from the DNS port was.
#[derive(Debug, PartialEq)]
pub enum Response {
    /// Not a DNS response.
    No,
    /// One that taught nothing: not from a resolver of the system to this
    /// host, or without addresses for its question.
    Unused,
    /// One, and what it said of its question.
    Learned(names::Outcome),
}

/// If `pkt`, queued on its way in, is a DNS response (UDP source port 53,
/// QR bit set), learns from it what it may teach, and says what it was.
/// `replier` is the host that really sent it, if it answers this host
/// (`netfilter::Conntrack::replier`): only the system's resolvers are
/// believed. Anything else from that port (a query sent from port 53,
/// another protocol) is not a response.
pub fn track_answers(raw: &[u8], pkt: &ParsedPacket, replier: Option<IpAddr>) -> Response {
    track_answers_from(raw, pkt, replier, is_resolver)
}

fn track_answers_from(
    raw: &[u8],
    pkt: &ParsedPacket,
    replier: Option<IpAddr>,
    is_resolver: impl Fn(&IpAddr) -> bool,
) -> Response {
    if !from_dns_port(pkt) {
        return Response::No;
    }
    let Some(msg) = Message::parse(pkt.payload(raw)).filter(|m| m.response) else {
        return Response::No;
    };
    match replier {
        Some(r) if is_resolver(&r) => {
            if r != pkt.src {
                crate::debug!("DNS answer showing {} as its source, sent by {} (NAT)", pkt.src, r);
            }
            if let Some(o) = learn(&msg, &mut NAMES.write()) {
                return Response::Learned(o);
            }
        }
        Some(r) => crate::debug!("DNS answer from {}, not a resolver of the system: not used", r),
        None => crate::debug!("DNS answer from {}, to no query of this host: not used", pkt.src),
    }
    Response::Unused
}

/// Remembers the addresses the question of `msg` resolved to, through its
/// CNAME chain, under the question's name, and returns them (none: no
/// outcome). The other records are not about what was asked: a server
/// answering for its own zone does not get to name the addresses of
/// another one.
fn learn(msg: &Message, names: &mut HashMap<IpAddr, Entry>) -> Option<names::Outcome> {
    let [question] = msg.questions.as_slice() else {
        return None;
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
            Some(_) => return None,
            None => break,
        }
    }
    let name: Arc<str> = Arc::from(question.as_str());
    let mut addresses = Vec::new();
    for a in msg.answers.iter().filter(|a| on_chain(&chain, &a.name)) {
        let ip = match a.data {
            RData::A(ip) => IpAddr::V4(ip),
            RData::Aaaa(ip) => IpAddr::V6(ip).to_canonical(),
            _ => continue,
        };
        remember(names, ip, &name);
        if !addresses.contains(&ip) {
            addresses.push(ip);
        }
    }
    (!addresses.is_empty()).then(|| names::Outcome {
        name: question.clone(),
        addresses,
    })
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

/// A name as systemd-resolved writes it (as text, perhaps with the final
/// dot), if a DNS message could carry it ([`read_name`]): printable ASCII,
/// no dot in a label (nor an escape), 253 characters at most.
fn text_name(text: &str) -> Option<&str> {
    let name = text.strip_suffix('.').unwrap_or(text);
    let label = |l: &str| !l.is_empty() && l.len() <= 63 && l.bytes().all(|b| b.is_ascii_graphic() && b != b'\\');
    (name.len() <= MAX_NAME_LEN && name.split('.').all(label)).then_some(name)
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
    fn tracked(msg: &[u8], from: [u8; 4], replier: Option<[u8; 4]>) -> Response {
        let raw = udp4(from, 53, [10, 0, 0, 2], 5555, msg);
        let pkt = crate::packet::parse(&raw).unwrap();
        track_answers_from(&raw, &pkt, replier.map(IpAddr::from), resolver)
    }

    /// Whether `msg` is a response.
    fn track(msg: &[u8], from: [u8; 4], replier: Option<[u8; 4]>) -> bool {
        tracked(msg, from, replier) != Response::No
    }

    fn known(ip: &str) -> String {
        host_or(&ip.parse().unwrap(), "")
    }

    enum Rd {
        A([u8; 4]),
        Aaaa([u8; 16]),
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
                Rd::Aaaa(ip) => (28, ip.to_vec()),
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
        assert_eq!(
            track_answers_from(&raw, &pkt, Some(RESOLVER.into()), resolver),
            Response::No
        );
        // a response from another port is not one either
        let raw = udp4(RESOLVER, 5353, [10, 0, 0, 2], 5555, &response());
        let pkt = crate::packet::parse(&raw).unwrap();
        assert!(!from_dns_port(&pkt));
        assert_eq!(
            track_answers_from(&raw, &pkt, Some(RESOLVER.into()), resolver),
            Response::No
        );
    }

    /// What an answer says of its question: the addresses, through its
    /// CNAME chain, or that the server blocks the name (0.0.0.0, ::),
    /// whose addresses name nothing.
    #[test]
    fn outcomes() {
        let learned = |r: Response| match r {
            Response::Learned(o) => o,
            other => panic!("not learned: {other:?}"),
        };
        let o = learned(tracked(&response(), RESOLVER, Some(RESOLVER)));
        assert_eq!(o.name, "www.example.org");
        assert_eq!(o.addresses, [IpAddr::from([93, 184, 216, 34])]);
        assert!(!o.blocked());

        for (name, rd) in [("ads.test", Rd::A([0; 4])), ("ads6.test", Rd::Aaaa([0; 16]))] {
            let msg = message(true, &[name], &[(name, rd)]);
            let o = learned(tracked(&msg, RESOLVER, Some(RESOLVER)));
            assert_eq!(o.name, name);
            assert!(o.blocked(), "{name}");
        }
        assert_eq!(known("0.0.0.0"), "");
        assert_eq!(known("::"), "");
        // through a CNAME, under the question's name
        let msg = message(
            true,
            &["track.shop.test"],
            &[
                ("track.shop.test", Rd::Cname("cloaked.tracker.test".into())),
                ("cloaked.tracker.test", Rd::A([0; 4])),
            ],
        );
        let o = learned(tracked(&msg, RESOLVER, Some(RESOLVER)));
        assert_eq!((o.name.as_str(), o.blocked()), ("track.shop.test", true));

        // nothing learned: no address, or not believed
        let empty = message(true, &["none.test"], &[("none.test", Rd::Cname("x.test".into()))]);
        assert_eq!(tracked(&empty, RESOLVER, Some(RESOLVER)), Response::Unused);
        let blocked = message(true, &["ads.test"], &[("ads.test", Rd::A([0; 4]))]);
        assert_eq!(
            tracked(&blocked, [203, 0, 113, 9], Some([203, 0, 113, 9])),
            Response::Unused
        );
        assert_eq!(tracked(&blocked, RESOLVER, None), Response::Unused);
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

    /// With systemd-resolved's stub as the system's resolver, the servers
    /// it forwards to answer too.
    #[test]
    fn resolved_uplink() {
        let ips = |list: &[&str]| list.iter().map(|a| a.parse().unwrap()).collect::<Vec<IpAddr>>();
        let uplink = || Some("nameserver 192.168.1.1\nnameserver 2001:db8::53\nnameserver 127.0.0.53\n".to_string());
        assert_eq!(
            resolvers(Some("nameserver 127.0.0.53\n"), uplink),
            ips(&["127.0.0.53", "192.168.1.1", "2001:db8::53"])
        );
        assert_eq!(
            resolvers(Some("nameserver 127.0.0.54\n"), uplink),
            ips(&["127.0.0.54", "192.168.1.1", "2001:db8::53", "127.0.0.53"])
        );
        assert_eq!(
            resolvers(Some("nameserver 127.0.0.53\n"), || None),
            ips(&["127.0.0.53"])
        );
        // another resolver: its forwarders are its own business
        let not_read = || -> Option<String> { panic!("read") };
        assert_eq!(resolvers(Some("nameserver 10.0.0.1\n"), not_read), ips(&["10.0.0.1"]));
        assert_eq!(resolvers(None, not_read), ips(&[]));
    }

    #[test]
    fn text_names() {
        assert_eq!(text_name("www.example.org."), Some("www.example.org"));
        assert_eq!(text_name("Edge.CDN.test"), Some("Edge.CDN.test"));
        for odd in ["", ".", "a..b", "a\\.b.test", "café.test", "a b.test", &"a".repeat(64)] {
            assert_eq!(text_name(odd), None, "{odd}");
        }
        let longest = format!("{}.{}", vec!["a".repeat(63); 3].join("."), "a".repeat(61));
        assert_eq!(text_name(&longest), Some(longest.as_str()));
        assert_eq!(text_name(&format!("{longest}a")), None);
    }

    #[test]
    fn rejects_pointer_loops() {
        let mut m = vec![0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0];
        m.extend_from_slice(&[0xc0, 12]);
        assert!(Message::parse(&m).is_none());
    }
}
