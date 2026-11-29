//! `/proc/net/{tcp,udp,...}` parser, the fallback used when netlink can't
//! find a connection's socket (port of `daemon/netstat`).

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    pub proto: String,
    pub src_ip: IpAddr,
    pub src_port: u16,
    pub dst_ip: IpAddr,
    pub dst_port: u16,
    /// The TCP state (as `netlink::sock::TCP_STATES`); for UDP, 1 when
    /// connected, 7 otherwise.
    pub state: u8,
    pub user_id: i64,
    pub inode: i64,
}

fn hex_to_ip(h: &str) -> Option<IpAddr> {
    match h.len() {
        8 => {
            let n = u32::from_str_radix(h, 16).ok()?;
            Some(IpAddr::V4(Ipv4Addr::from(n.to_le_bytes())))
        }
        32 => {
            let mut o = [0u8; 16];
            for i in 0..4 {
                let w = u32::from_str_radix(&h[i * 8..i * 8 + 8], 16).ok()?;
                o[i * 4..i * 4 + 4].copy_from_slice(&w.to_le_bytes());
            }
            Some(IpAddr::V6(Ipv6Addr::from(o)))
        }
        _ => None,
    }
}

fn parse_addr(s: &str) -> Option<(IpAddr, u16)> {
    let (ip, port) = s.split_once(':')?;
    Some((hex_to_ip(ip)?, u16::from_str_radix(port, 16).ok()?))
}

pub fn parse_line(proto: &str, line: &str) -> Option<Entry> {
    let f: Vec<&str> = line.split_whitespace().collect();
    if f.len() < 10 {
        return None;
    }
    let (src_ip, src_port) = parse_addr(f[1])?;
    let (dst_ip, dst_port) = parse_addr(f[2])?;
    Some(Entry {
        proto: proto.to_string(),
        src_ip,
        src_port,
        dst_ip,
        dst_port,
        state: u8::from_str_radix(f[3], 16).ok()?,
        user_id: f[7].parse().ok()?,
        inode: f[9].parse().ok()?,
    })
}

pub fn parse_content(proto: &str, content: &str) -> Vec<Entry> {
    content.lines().skip(1).filter_map(|l| parse_line(proto, l)).collect()
}

pub fn parse(proto: &str) -> std::io::Result<Vec<Entry>> {
    let content = std::fs::read_to_string(format!("/proc/net/{proto}"))?;
    Ok(parse_content(proto, &content))
}

fn find_for_protocol(proto: &str, src: &IpAddr, sport: u16, dst: &IpAddr, dport: u16) -> Option<Entry> {
    match parse(proto) {
        Ok(entries) => entries
            .into_iter()
            .find(|e| same(&e.src_ip, src) && e.src_port == sport && same(&e.dst_ip, dst) && e.dst_port == dport),
        Err(e) => {
            crate::warning!("Error while searching for {} netstat entry: {}", proto, e);
            None
        }
    }
}

fn same(a: &IpAddr, b: &IpAddr) -> bool {
    let canon = |ip: &IpAddr| match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(*ip),
        _ => *ip,
    };
    canon(a) == canon(b)
}

/// Looks the connection up in /proc/net, also trying the IPv6 table for
/// IPv4 connections made through dual-stack sockets.
pub fn find_entry(proto: &str, src: &IpAddr, sport: u16, dst: &IpAddr, dport: u16) -> Option<Entry> {
    if let Some(e) = find_for_protocol(proto, src, sport, dst, dport) {
        return Some(e);
    }
    if crate::core::ipv6_enabled() && !proto.ends_with('6') {
        let other = format!("{proto}6");
        crate::debug!("Searching for {} netstat entry instead of {}", other, proto);
        return find_for_protocol(&other, src, sport, dst, dport);
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    const TCP: &str = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 0100007F:0277 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 23441 1 0000000000000000 100 0 0 10 0
   1: 0F02000A:9C40 01010101:01BB 01 00000000:00000000 02:000A7B2C 00000000  1000        0 98765 2 0000000000000000 20 4 30 10 -1";

    const TCP6: &str = "  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 0000000000000000FFFF00000F02000A:9C41 0000000000000000FFFF000001010101:01BB 01 00000000:00000000 00:00000000 00000000  1000        0 555 1 0000000000000000 20 4 30 10 -1";

    #[test]
    fn parses_ipv4() {
        let e = parse_content("tcp", TCP);
        assert_eq!(e.len(), 2);
        assert_eq!(e[0].src_ip, "127.0.0.1".parse::<IpAddr>().unwrap());
        assert_eq!((e[0].src_port, e[0].state), (631, 10));
        assert_eq!(e[1].src_ip, "10.0.2.15".parse::<IpAddr>().unwrap());
        assert_eq!(e[1].dst_ip, "1.1.1.1".parse::<IpAddr>().unwrap());
        assert_eq!(
            (e[1].src_port, e[1].dst_port, e[1].state, e[1].user_id, e[1].inode),
            (40000, 443, 1, 1000, 98765)
        );
    }

    #[test]
    fn parses_ipv6_mapped() {
        let e = parse_content("tcp6", TCP6);
        assert_eq!(e.len(), 1);
        assert!(same(&e[0].src_ip, &"10.0.2.15".parse().unwrap()));
        assert!(same(&e[0].dst_ip, &"1.1.1.1".parse().unwrap()));
        assert_eq!(e[0].inode, 555);
    }
}
