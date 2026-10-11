//! Minimal L3/L4 decoder for the packets handed over by NFQUEUE.
//!
//! Only the fields the firewall needs are decoded: addresses, transport
//! protocol, ports and the transport payload (used for DNS parsing).

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

pub const IPPROTO_ICMP: u8 = 1;
pub const IPPROTO_TCP: u8 = 6;
pub const IPPROTO_UDP: u8 = 17;
pub const IPPROTO_ICMPV6: u8 = 58;
pub const IPPROTO_SCTP: u8 = 132;
pub const IPPROTO_UDPLITE: u8 = 136;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedPacket {
    pub version: u8,
    pub src: IpAddr,
    pub dst: IpAddr,
    /// Transport protocol number (after skipping IPv6 extension headers).
    pub proto: u8,
    pub src_port: u16,
    pub dst_port: u16,
    /// Offset of the transport payload within the raw packet, if any.
    payload_off: Option<usize>,
    /// TCP flags, 0 for other protocols.
    pub tcp_flags: u8,
}

impl ParsedPacket {
    pub fn payload<'a>(&self, raw: &'a [u8]) -> &'a [u8] {
        match self.payload_off {
            Some(off) if off <= raw.len() => &raw[off..],
            _ => &[],
        }
    }

    /// Protocol name as used by rules and `/proc/net/*` ("tcp", "udp6", ...).
    pub fn proto_name(&self) -> Option<String> {
        let suffix = if self.version == 6 { "6" } else { "" };
        let base = match self.proto {
            IPPROTO_TCP => "tcp",
            IPPROTO_UDP => "udp",
            IPPROTO_UDPLITE => "udplite",
            IPPROTO_SCTP => "sctp",
            IPPROTO_ICMP => return Some("icmp".into()),
            IPPROTO_ICMPV6 => return Some("icmp6".into()),
            _ => return None,
        };
        Some(format!("{base}{suffix}"))
    }
}

pub fn parse(raw: &[u8]) -> Option<ParsedPacket> {
    let version = raw.first()? >> 4;
    let (src, dst, proto, l4off) = match version {
        4 => {
            if raw.len() < 20 {
                return None;
            }
            let ihl = ((raw[0] & 0x0f) as usize) * 4;
            if ihl < 20 || raw.len() < ihl {
                return None;
            }
            let src = Ipv4Addr::new(raw[12], raw[13], raw[14], raw[15]);
            let dst = Ipv4Addr::new(raw[16], raw[17], raw[18], raw[19]);
            (IpAddr::V4(src), IpAddr::V4(dst), raw[9], ihl)
        }
        6 => {
            if raw.len() < 40 {
                return None;
            }
            let mut s = [0u8; 16];
            let mut d = [0u8; 16];
            s.copy_from_slice(&raw[8..24]);
            d.copy_from_slice(&raw[24..40]);
            let (proto, off) = skip_ipv6_ext(raw, raw[6], 40)?;
            (IpAddr::V6(Ipv6Addr::from(s)), IpAddr::V6(Ipv6Addr::from(d)), proto, off)
        }
        _ => return None,
    };

    let l4 = raw.get(l4off..)?;
    let mut pkt = ParsedPacket {
        version,
        src,
        dst,
        proto,
        src_port: 0,
        dst_port: 0,
        payload_off: None,
        tcp_flags: 0,
    };
    match proto {
        IPPROTO_TCP => {
            if l4.len() < 20 {
                return None;
            }
            pkt.src_port = u16::from_be_bytes([l4[0], l4[1]]);
            pkt.dst_port = u16::from_be_bytes([l4[2], l4[3]]);
            pkt.tcp_flags = l4[13];
            let doff = ((l4[12] >> 4) as usize) * 4;
            pkt.payload_off = Some(l4off + doff.max(20));
        }
        IPPROTO_UDP | IPPROTO_UDPLITE => {
            if l4.len() < 8 {
                return None;
            }
            pkt.src_port = u16::from_be_bytes([l4[0], l4[1]]);
            pkt.dst_port = u16::from_be_bytes([l4[2], l4[3]]);
            pkt.payload_off = Some(l4off + 8);
        }
        IPPROTO_SCTP => {
            if l4.len() < 12 {
                return None;
            }
            pkt.src_port = u16::from_be_bytes([l4[0], l4[1]]);
            pkt.dst_port = u16::from_be_bytes([l4[2], l4[3]]);
        }
        IPPROTO_ICMP | IPPROTO_ICMPV6 => {}
        _ => {}
    }
    Some(pkt)
}

fn skip_ipv6_ext(raw: &[u8], mut next: u8, mut off: usize) -> Option<(u8, usize)> {
    // Hop-by-hop, routing, fragment, destination options, AH.
    for _ in 0..8 {
        match next {
            0 | 43 | 60 => {
                let h = raw.get(off..off + 2)?;
                next = h[0];
                off += (h[1] as usize + 1) * 8;
            }
            44 => {
                next = *raw.get(off)?;
                off += 8;
            }
            51 => {
                let h = raw.get(off..off + 2)?;
                next = h[0];
                off += (h[1] as usize + 2) * 4;
            }
            _ => return Some((next, off)),
        }
    }
    Some((next, off))
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// Builds an IPv4/UDP packet carrying `payload`.
    pub fn udp4(src: [u8; 4], sport: u16, dst: [u8; 4], dport: u16, payload: &[u8]) -> Vec<u8> {
        let total = 20 + 8 + payload.len();
        let mut p = vec![
            0x45,
            0,
            (total >> 8) as u8,
            total as u8,
            0,
            0,
            0,
            0,
            64,
            IPPROTO_UDP,
            0,
            0,
        ];
        p.extend_from_slice(&src);
        p.extend_from_slice(&dst);
        p.extend_from_slice(&sport.to_be_bytes());
        p.extend_from_slice(&dport.to_be_bytes());
        p.extend_from_slice(&((8 + payload.len()) as u16).to_be_bytes());
        p.extend_from_slice(&[0, 0]);
        p.extend_from_slice(payload);
        p
    }

    pub fn tcp4_syn(src: [u8; 4], sport: u16, dst: [u8; 4], dport: u16) -> Vec<u8> {
        let mut p = vec![0x45, 0, 0, 40, 0, 0, 0, 0, 64, IPPROTO_TCP, 0, 0];
        p.extend_from_slice(&src);
        p.extend_from_slice(&dst);
        p.extend_from_slice(&sport.to_be_bytes());
        p.extend_from_slice(&dport.to_be_bytes());
        p.extend_from_slice(&[0, 0, 0, 1, 0, 0, 0, 0, 0x50, 0x02, 0xff, 0xff, 0, 0, 0, 0]);
        p
    }

    #[test]
    fn parses_tcp4() {
        let raw = tcp4_syn([10, 0, 0, 1], 40000, [1, 1, 1, 1], 443);
        let p = parse(&raw).unwrap();
        assert_eq!(p.version, 4);
        assert_eq!(p.src, "10.0.0.1".parse::<IpAddr>().unwrap());
        assert_eq!(p.dst, "1.1.1.1".parse::<IpAddr>().unwrap());
        assert_eq!((p.src_port, p.dst_port), (40000, 443));
        assert_eq!(p.tcp_flags, 0x02);
        assert_eq!(p.proto_name().unwrap(), "tcp");
    }

    #[test]
    fn parses_udp6() {
        let mut raw = vec![0x60, 0, 0, 0, 0, 12, IPPROTO_UDP, 64];
        raw.extend_from_slice(&"fe80::1".parse::<Ipv6Addr>().unwrap().octets());
        raw.extend_from_slice(&"2001:db8::2".parse::<Ipv6Addr>().unwrap().octets());
        raw.extend_from_slice(&[0x13, 0x88, 0, 53, 0, 12, 0, 0, 1, 2, 3, 4]);
        let p = parse(&raw).unwrap();
        assert_eq!(p.proto_name().unwrap(), "udp6");
        assert_eq!(p.dst_port, 53);
        assert_eq!(p.payload(&raw), &[1, 2, 3, 4]);
    }

    #[test]
    fn rejects_garbage() {
        assert!(parse(&[]).is_none());
        assert!(parse(&[0x45, 0, 0]).is_none());
        assert!(parse(&[0x70; 60]).is_none());
    }
}
