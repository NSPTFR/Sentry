//! DNS response tracking: remembers which hostname resolved to which IP so
//! that connections can be matched by `dest.host` (port of `daemon/dns`).

use crate::packet::{self, ParsedPacket};
use parking_lot::RwLock;
use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::LazyLock;

/// Upper bound to keep memory in check on long running systems.
const MAX_ENTRIES: usize = 200_000;

static RESPONSES: LazyLock<RwLock<HashMap<String, String>>> = LazyLock::new(|| RwLock::new(HashMap::new()));

/// Records that `resolved` (an IP or a CNAME target) belongs to `hostname`.
pub fn track(resolved: &str, hostname: &str) {
    if resolved.starts_with("127.") || resolved == "::1" || resolved == hostname {
        return;
    }
    let mut m = RESPONSES.write();
    if m.len() >= MAX_ENTRIES && !m.contains_key(resolved) {
        m.clear();
    }
    m.insert(resolved.to_string(), hostname.to_string());
    crate::debug!("New DNS record: {} -> {}", resolved, hostname);
}

pub fn host(resolved: &str) -> Option<String> {
    RESPONSES.read().get(resolved).cloned()
}

/// Returns the hostname `ip` resolved from, following CNAME chains back to
/// the name originally queried, or `or` when unknown.
pub fn host_or(ip: &IpAddr, or: &str) -> String {
    let Some(mut h) = host(&ip.to_string()) else {
        return or.to_string();
    };
    let mut seen = HashSet::new();
    while let Some(orig) = host(&h) {
        if !seen.insert(orig.clone()) {
            break;
        }
        h = orig;
    }
    h
}

/// Whether `pkt` comes from the DNS port over UDP, which is what the DNS
/// interception rule queues on the way in.
pub fn from_dns_port(pkt: &ParsedPacket) -> bool {
    pkt.proto == packet::IPPROTO_UDP && pkt.src_port == 53
}

/// If `pkt` is a DNS response (UDP source port 53, QR bit set), records its
/// answers and returns true. Anything else from that port (a query sent
/// from port 53, another protocol) is not a response.
pub fn track_answers(raw: &[u8], pkt: &ParsedPacket) -> bool {
    if !from_dns_port(pkt) {
        return false;
    }
    let Some(msg) = Message::parse(pkt.payload(raw)).filter(|m| m.response) else {
        return false;
    };
    for ans in msg.answers {
        match ans.data {
            RData::A(ip) => track(&ip.to_string(), &ans.name),
            RData::Aaaa(ip) => track(&ip.to_string(), &ans.name),
            RData::Cname(target) => track(&target, &ans.name),
            RData::Other => {}
        }
    }
    true
}

/// Names queried by an outgoing DNS request.
pub fn questions(raw: &[u8], pkt: &ParsedPacket) -> Vec<String> {
    Message::parse(pkt.payload(raw))
        .map(|m| m.questions)
        .unwrap_or_default()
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
        let label = buf.get(off + 1..off + 1 + len)?;
        labels.push(String::from_utf8_lossy(label).into_owned());
        off += 1 + len;
        if labels.len() > 128 {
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

    #[test]
    fn tracks_and_follows_cnames() {
        let raw = udp4([8, 8, 8, 8], 53, [10, 0, 0, 2], 5555, &response());
        let pkt = crate::packet::parse(&raw).unwrap();
        assert!(track_answers(&raw, &pkt));
        let ip: IpAddr = "93.184.216.34".parse().unwrap();
        assert_eq!(host_or(&ip, ""), "www.example.org");
        assert_eq!(host_or(&"9.9.9.9".parse().unwrap(), "x"), "x");
    }

    /// Only responses are tracked: a query (or anything else) sent from
    /// port 53 must not put names on addresses.
    #[test]
    fn queries_are_not_tracked() {
        let mut query = response();
        query[2] &= 0x7f; // QR = 0, same records
        assert!(!Message::parse(&query).unwrap().response);
        let raw = udp4([8, 8, 4, 4], 53, [10, 0, 0, 2], 5555, &query);
        let pkt = crate::packet::parse(&raw).unwrap();
        assert!(from_dns_port(&pkt));
        assert!(!track_answers(&raw, &pkt));
        // a response from another port is not one either
        let raw = udp4([8, 8, 4, 4], 5353, [10, 0, 0, 2], 5555, &response());
        let pkt = crate::packet::parse(&raw).unwrap();
        assert!(!from_dns_port(&pkt));
        assert!(!track_answers(&raw, &pkt));
    }

    #[test]
    fn rejects_pointer_loops() {
        let mut m = vec![0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0];
        m.extend_from_slice(&[0xc0, 12]);
        assert!(Message::parse(&m).is_none());
    }
}
