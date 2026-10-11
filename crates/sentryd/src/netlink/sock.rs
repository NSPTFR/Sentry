//! `NETLINK_INET_DIAG` socket queries.

use super::{Netlink, NLM_F_ACK, NLM_F_DUMP, NLM_F_REQUEST};
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

const NETLINK_INET_DIAG: i32 = 4;
const SOCK_DIAG_BY_FAMILY: u16 = 20;
const SOCK_DESTROY: u16 = 21;
const INET_DIAG_NOCOOKIE: u32 = !0;
const SIZEOF_SOCKET: usize = 72;

pub const TCP_STATES: [&str; 13] = [
    "invalid",
    "established",
    "syn_sent",
    "syn_recv",
    "fin_wait1",
    "fin_wait2",
    "time_wait",
    "close",
    "close_wait",
    "last_ack",
    "listen",
    "closing",
    "new_syn_recv",
];

pub fn tcp_state_name(state: u8) -> &'static str {
    TCP_STATES.get(state as usize).copied().unwrap_or("unknown")
}

/// All TCP states (same mask as upstream).
pub const TCP_ALL: u32 = 0xfff | 0x2001;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Socket {
    pub family: u8,
    pub state: u8,
    pub src_port: u16,
    pub dst_port: u16,
    pub src: IpAddr,
    pub dst: IpAddr,
    pub interface: u32,
    pub cookie: [u32; 2],
    pub uid: u32,
    pub inode: u32,
}

fn sockid(
    src_port: u16,
    dst_port: u16,
    src: Option<IpAddr>,
    dst: Option<IpAddr>,
    iface: u32,
    cookie: [u32; 2],
) -> Vec<u8> {
    let mut b = Vec::with_capacity(48);
    b.extend_from_slice(&src_port.to_be_bytes());
    b.extend_from_slice(&dst_port.to_be_bytes());
    for ip in [src, dst] {
        let mut a = [0u8; 16];
        match ip {
            Some(IpAddr::V4(v4)) => a[..4].copy_from_slice(&v4.octets()),
            Some(IpAddr::V6(v6)) => a.copy_from_slice(&v6.octets()),
            None => {}
        }
        b.extend_from_slice(&a);
    }
    b.extend_from_slice(&iface.to_ne_bytes());
    b.extend_from_slice(&cookie[0].to_ne_bytes());
    b.extend_from_slice(&cookie[1].to_ne_bytes());
    b
}

fn request(family: u8, proto: u8, states: u32, id: &[u8]) -> Vec<u8> {
    let mut b = vec![family, proto, 0, 0];
    b.extend_from_slice(&states.to_ne_bytes());
    b.extend_from_slice(id);
    b
}

fn parse_socket(b: &[u8]) -> Option<Socket> {
    if b.len() < SIZEOF_SOCKET {
        return None;
    }
    let u32n = |o: usize| u32::from_ne_bytes(b[o..o + 4].try_into().unwrap());
    let family = b[0];
    let (src, dst) = if family as i32 == libc::AF_INET6 {
        let mut s = [0u8; 16];
        let mut d = [0u8; 16];
        s.copy_from_slice(&b[8..24]);
        d.copy_from_slice(&b[24..40]);
        (IpAddr::V6(Ipv6Addr::from(s)), IpAddr::V6(Ipv6Addr::from(d)))
    } else {
        (
            IpAddr::V4(Ipv4Addr::new(b[8], b[9], b[10], b[11])),
            IpAddr::V4(Ipv4Addr::new(b[24], b[25], b[26], b[27])),
        )
    };
    Some(Socket {
        family,
        state: b[1],
        src_port: u16::from_be_bytes([b[4], b[5]]),
        dst_port: u16::from_be_bytes([b[6], b[7]]),
        src,
        dst,
        interface: u32n(40),
        cookie: [u32n(44), u32n(48)],
        uid: u32n(64),
        inode: u32n(68),
    })
}

/// Dumps all sockets of the given family / protocol.
pub fn dump(family: u8, proto: u8) -> io::Result<Vec<Socket>> {
    let mut nl = Netlink::open(NETLINK_INET_DIAG)?;
    let id = sockid(0, 0, None, None, 0, [INET_DIAG_NOCOOKIE; 2]);
    let msgs = nl.request(
        SOCK_DIAG_BY_FAMILY,
        NLM_F_REQUEST | NLM_F_DUMP,
        &request(family, proto, TCP_ALL, &id),
    )?;
    Ok(msgs.iter().filter_map(|m| parse_socket(m)).collect())
}

/// Dumps the sockets matching the given source port.
pub fn get(family: u8, proto: u8, src_port: u16) -> io::Result<Vec<Socket>> {
    Ok(dump(family, proto)?
        .into_iter()
        .filter(|s| s.src_port == src_port)
        .collect())
}

pub fn kill(family: u8, proto: u8, s: &Socket) -> io::Result<()> {
    let mut nl = Netlink::open(NETLINK_INET_DIAG)?;
    let id = sockid(s.src_port, s.dst_port, Some(s.src), Some(s.dst), s.interface, s.cookie);
    nl.request(
        SOCK_DESTROY,
        NLM_F_REQUEST | NLM_F_ACK,
        &request(family, proto, TCP_ALL, &id),
    )?;
    Ok(())
}

/// Maps a protocol name ("tcp6", "udplite", ...) to (family, ipproto).
pub fn proto_params(proto: &str) -> (u8, u8) {
    let family = if proto.ends_with('6') {
        libc::AF_INET6
    } else {
        libc::AF_INET
    } as u8;
    let ipproto = if proto.starts_with("udplite") {
        libc::IPPROTO_UDPLITE
    } else if proto.starts_with("udp") {
        libc::IPPROTO_UDP
    } else if proto.starts_with("sctp") {
        libc::IPPROTO_SCTP
    } else if proto.starts_with("icmp") {
        libc::IPPROTO_RAW
    } else {
        libc::IPPROTO_TCP
    } as u8;
    (family, ipproto)
}

fn is_global_unicast(ip: &IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            !(v4.is_unspecified() || v4.is_broadcast() || v4.is_multicast() || v4.is_link_local() || v4.is_loopback())
        }
        IpAddr::V6(v6) => {
            !(v6.is_unspecified() || v6.is_multicast() || v6.is_loopback() || (v6.segments()[0] & 0xffc0) == 0xfe80)
        }
    }
}

fn same_ip(a: &IpAddr, b: &IpAddr) -> bool {
    a == b || to_canonical(a) == to_canonical(b)
}

fn to_canonical(ip: &IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(*ip),
        _ => *ip,
    }
}

/// Finds the uid and candidate socket inodes for an outgoing connection.
pub fn get_socket_info(proto: &str, src: &IpAddr, src_port: u16, dst: &IpAddr, dst_port: u16) -> (i64, Vec<u32>) {
    let (family, ipproto) = proto_params(proto);
    let mut uid: i64 = -1;
    let mut inodes = Vec::new();
    let mut socks = match get(family, ipproto, src_port) {
        Ok(s) => s,
        Err(e) => {
            crate::debug!(
                "netlink socket error: {} - {}:{} -> {}:{}",
                e,
                src_port,
                src,
                dst,
                dst_port
            );
            return (uid, inodes);
        }
    };
    // IPv4 traffic of dual-stack (AF_INET6) sockets is only listed there.
    if socks.is_empty() && family == libc::AF_INET as u8 && crate::core::ipv6_enabled() {
        socks = get(libc::AF_INET6 as u8, ipproto, src_port).unwrap_or_default();
    }
    for s in &socks {
        if s.uid != u32::MAX {
            uid = s.uid as i64;
        }
        if s.src_port == src_port
            && same_ip(&s.src, src)
            && s.dst_port == dst_port
            && (is_global_unicast(&s.dst) || s.dst.is_loopback())
            && same_ip(&s.dst, dst)
        {
            inodes.insert(0, s.inode);
        }
    }
    if inodes.is_empty() {
        for s in &socks {
            if s.dst.is_unspecified() || (s.src_port == src_port && same_ip(&s.src, src) && s.dst_port == dst_port) {
                inodes.insert(0, s.inode);
            }
        }
    }
    (uid, inodes)
}

/// Looks for the socket with the given inode among TCP/UDP v4/v6 sockets.
pub fn get_socket_info_by_inode(inode: u32) -> Option<Socket> {
    for (fam, proto) in [
        (libc::AF_INET, libc::IPPROTO_TCP),
        (libc::AF_INET, libc::IPPROTO_UDP),
        (libc::AF_INET6, libc::IPPROTO_TCP),
        (libc::AF_INET6, libc::IPPROTO_UDP),
    ] {
        if let Ok(list) = dump(fam as u8, proto as u8) {
            if let Some(s) = list.into_iter().find(|s| s.inode == inode) {
                return Some(s);
            }
        }
    }
    None
}

/// Destroys the socket(s) of a connection, used for `reject` verdicts.
pub fn kill_socket(proto: &str, _src: &IpAddr, src_port: u16, _dst: &IpAddr, dst_port: u16) {
    let (family, ipproto) = proto_params(proto);
    if let Ok(list) = get(family, ipproto, src_port) {
        for s in list.iter().filter(|s| s.dst_port == dst_port) {
            if let Err(e) = kill(family, ipproto, s) {
                crate::debug!("Unable to kill socket: {}, {}, {}", src_port, dst_port, e);
            }
        }
    }
}

fn is_private(ip: &IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_private() || v4.is_loopback() || v4.is_link_local(),
        IpAddr::V6(v6) => {
            v6.is_loopback() || (v6.segments()[0] & 0xfe00) == 0xfc00 || (v6.segments()[0] & 0xffc0) == 0xfe80
        }
    }
}

pub fn kill_sockets(family: u8, proto: u8, exclude_local: bool) -> io::Result<()> {
    for s in dump(family, proto)? {
        if exclude_local && (is_private(&s.dst) || s.src.is_unspecified() || s.dst.is_unspecified()) {
            continue;
        }
        if let Err(e) = kill(family, proto, &s) {
            crate::trace!("Unable to kill socket ({:?}): {}", s, e);
        }
    }
    Ok(())
}

pub fn kill_all_sockets() {
    for fam in [libc::AF_INET, libc::AF_INET6] {
        for proto in [libc::IPPROTO_TCP, libc::IPPROTO_UDP, libc::IPPROTO_SCTP] {
            let _ = kill_sockets(fam as u8, proto as u8, true);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_sockid() {
        let src: IpAddr = "10.1.2.3".parse().unwrap();
        let dst: IpAddr = "1.1.1.1".parse().unwrap();
        let mut msg = vec![libc::AF_INET as u8, 1, 0, 0];
        msg.extend(sockid(40000, 443, Some(src), Some(dst), 2, [7, 8]));
        msg.extend_from_slice(&[0; 12]);
        msg.extend_from_slice(&1000u32.to_ne_bytes());
        msg.extend_from_slice(&12345u32.to_ne_bytes());
        let s = parse_socket(&msg).unwrap();
        assert_eq!((s.src, s.dst, s.src_port, s.dst_port), (src, dst, 40000, 443));
        assert_eq!((s.uid, s.inode, s.cookie, s.interface), (1000, 12345, [7, 8], 2));
        assert_eq!(tcp_state_name(s.state), "established");
    }

    #[test]
    fn proto_mapping() {
        assert_eq!(proto_params("tcp"), (libc::AF_INET as u8, libc::IPPROTO_TCP as u8));
        assert_eq!(proto_params("udp6"), (libc::AF_INET6 as u8, libc::IPPROTO_UDP as u8));
        assert_eq!(
            proto_params("udplite6"),
            (libc::AF_INET6 as u8, libc::IPPROTO_UDPLITE as u8)
        );
    }
}
