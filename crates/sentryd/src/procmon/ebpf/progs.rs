//! The kprobes: each one records, before the first packet of a connection
//! is sent, which process the socket belongs to, under the connection's
//! addresses and ports. The record is made by the sending task itself, so
//! it is in the map by the time the packet reaches the queue.
//!
//! - `tcp_connect(sk)`: the SYN is about to be sent; the socket has its
//!   addresses and ports (IPv4 and IPv6).
//! - `udp_sendmsg(sk, msg, len)`: an IPv4 datagram. The destination is the
//!   one of the message (`sendto`) or that of the socket (`connect`); the
//!   source address is unknown until routing, when the socket is not bound
//!   to one (it is recorded as 0.0.0.0).
//! - `udpv6_sendmsg(sk, msg, len)`: the same in IPv6. A datagram to an
//!   IPv4-mapped address goes through `udp_sendmsg`, which records it.

use super::asm::{Asm, Label, Reg, Size, R0, R1, R10, R2, R3, R4, R6, R7, R8};
use super::btf::Btf;

pub const AF_INET: u8 = 2;
pub const AF_INET6: u8 = 10;
const AF_UNSPEC: i32 = 0;
pub const IPPROTO_TCP: u8 = 6;
pub const IPPROTO_UDP: u8 = 17;

/// Helper functions.
const MAP_UPDATE_ELEM: i32 = 2;
pub const PROBE_READ: i32 = 4;
const GET_CURRENT_PID_TGID: i32 = 14;
const GET_CURRENT_UID_GID: i32 = 15;
pub const PROBE_READ_KERNEL: i32 = 113;

/// The map's key: the connection as the kernel sees it.
pub const KEY_SIZE: usize = 44;
pub const K_DADDR: usize = 0;
pub const K_SADDR: usize = 16;
/// Inode of the socket's network namespace (that of /proc/<pid>/ns/net).
pub const K_NETNS: usize = 32;
/// Host byte order.
pub const K_SPORT: usize = 36;
/// Network byte order.
pub const K_DPORT: usize = 38;
pub const K_PROTO: usize = 40;
pub const K_FAMILY: usize = 41;
/// The map's value: tgid (the pid) and uid of the sending task.
pub const VALUE_SIZE: usize = 8;

/// Where the programs keep things on their stack (from the frame pointer).
const KEY: i16 = -48;
const TMP: i16 = -56;
const VALUE: i16 = -64;

/// Offsets of the probed functions' first two arguments in `struct pt_regs`.
#[cfg(target_arch = "x86_64")]
pub const ARGS: Option<[i16; 2]> = Some([112, 104]); // di, si
#[cfg(all(target_arch = "aarch64", target_endian = "little"))]
pub const ARGS: Option<[i16; 2]> = Some([0, 8]); // regs[0], regs[1]
#[cfg(not(any(target_arch = "x86_64", all(target_arch = "aarch64", target_endian = "little"))))]
pub const ARGS: Option<[i16; 2]> = None;

fn k(field: usize) -> i16 {
    KEY + field as i16
}

/// Offsets of the members the programs read, from the kernel's BTF.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Layout {
    /// In `struct sock_common`, the first member of `struct sock`.
    pub family: u32,
    pub daddr: u32,
    pub rcv_saddr: u32,
    pub dport: u32,
    pub num: u32,
    /// `skc_v6_daddr` and `skc_v6_rcv_saddr`: none in a kernel without IPv6.
    pub v6: Option<(u32, u32)>,
    /// `skc_net.net` and, in `struct net`, `ns.inum`: none in a kernel
    /// without network namespaces.
    pub netns: Option<(u32, u32)>,
    /// In `struct msghdr`.
    pub msg_name: u32,
}

impl Layout {
    pub fn from_btf(btf: &Btf) -> Result<Layout, String> {
        let find = |s: &str, path: &[&str], size: u32| btf.field(s, path).filter(|f| f.size == size).map(|f| f.offset);
        let need = |s: &str, path: &[&str], size: u32| {
            find(s, path, size).ok_or_else(|| format!("the kernel has no {s}.{} of {size} bytes", path.join(".")))
        };
        if btf.field("sock", &["__sk_common"]).map(|f| f.offset) != Some(0) {
            return Err("the kernel's struct sock does not start with its sock_common".into());
        }
        let sk = "sock_common";
        let v6 = find(sk, &["skc_v6_daddr"], 16).zip(find(sk, &["skc_v6_rcv_saddr"], 16));
        let netns = find(sk, &["skc_net", "net"], 8).zip(find("net", &["ns", "inum"], 4));
        Ok(Layout {
            family: need(sk, &["skc_family"], 2)?,
            daddr: need(sk, &["skc_daddr"], 4)?,
            rcv_saddr: need(sk, &["skc_rcv_saddr"], 4)?,
            dport: need(sk, &["skc_dport"], 2)?,
            num: need(sk, &["skc_num"], 2)?,
            v6,
            netns,
            msg_name: need("msghdr", &["msg_name"], 8)?,
        })
    }
}

struct Gen {
    a: Asm,
    /// `bpf_probe_read_kernel`, or `bpf_probe_read` before Linux 5.5.
    read_helper: i32,
}

impl Gen {
    fn new(read_helper: i32) -> Gen {
        Gen {
            a: Asm::default(),
            read_helper,
        }
    }

    /// Copies `size` bytes at `src + off` (kernel memory) to the stack at
    /// `dst`, zeroes there when they cannot be read.
    fn read(&mut self, dst: i16, size: i32, src: Reg, off: u32) {
        if src != R3 {
            self.a.mov_reg(R3, src);
        }
        if off != 0 {
            self.a.add(R3, off as i32);
        }
        self.a.mov_reg(R1, R10);
        self.a.add(R1, dst as i32);
        self.a.mov(R2, size);
        self.a.call(self.read_helper);
    }

    fn zero_key(&mut self) {
        for off in (KEY..0).step_by(8) {
            self.a.st(Size::DW, R10, off, 0);
        }
    }

    /// Goes to `not` unless the 16 bytes at `at` are an IPv4-mapped IPv6
    /// address (::ffff:a.b.c.d).
    fn unless_v4_mapped(&mut self, at: i16, not: Label) {
        self.a.ldx(Size::DW, R1, R10, at);
        self.a.jne(R1, 0, not);
        self.a.ldx(Size::W, R1, R10, at + 8);
        self.a.mov32(R2, u32::from_le_bytes([0, 0, 0xff, 0xff]));
        self.a.jne_reg(R1, R2, not);
    }

    /// Completes the key with the network namespace of the socket in R6 and
    /// stores the current task under it.
    fn save(&mut self, l: &Layout, map: i32) {
        if let Some((net, inum)) = l.netns {
            let skip = self.a.label();
            self.read(TMP, 8, R6, net);
            self.a.ldx(Size::DW, R3, R10, TMP);
            self.a.jeq(R3, 0, skip);
            self.read(k(K_NETNS), 4, R3, inum);
            self.a.bind(skip);
        }
        self.a.call(GET_CURRENT_PID_TGID);
        self.a.rsh(R0, 32);
        self.a.stx(Size::W, R10, VALUE, R0);
        self.a.call(GET_CURRENT_UID_GID);
        self.a.stx(Size::W, R10, VALUE + 4, R0);
        self.a.ld_map_fd(R1, map);
        self.a.mov_reg(R2, R10);
        self.a.add(R2, KEY as i32);
        self.a.mov_reg(R3, R10);
        self.a.add(R3, VALUE as i32);
        self.a.mov(R4, 0); // BPF_ANY: a newer connection replaces an older one
        self.a.call(MAP_UPDATE_ELEM);
    }

    fn finish(mut self, out: Label) -> Result<Vec<super::asm::Insn>, String> {
        self.a.bind(out);
        self.a.mov(R0, 0);
        self.a.exit();
        self.a.finish()
    }
}

pub type Program = fn(&Layout, i32, i32, [i16; 2]) -> Result<Vec<super::asm::Insn>, String>;

/// kprobe of `int tcp_connect(struct sock *sk)`.
pub fn tcp_connect(l: &Layout, map: i32, read_helper: i32, args: [i16; 2]) -> Result<Vec<super::asm::Insn>, String> {
    let mut g = Gen::new(read_helper);
    let (out, v4, ports) = (g.a.label(), g.a.label(), g.a.label());
    g.a.ldx(Size::DW, R6, R1, args[0]);
    g.a.jeq(R6, 0, out);
    g.zero_key();
    g.read(TMP, 2, R6, l.family);
    g.a.ldx(Size::H, R7, R10, TMP);
    g.a.jeq(R7, AF_INET.into(), v4);
    match l.v6 {
        Some((daddr6, saddr6)) => {
            let v6 = g.a.label();
            g.a.jne(R7, AF_INET6.into(), out);
            g.read(k(K_DADDR), 16, R6, daddr6);
            // An IPv6 socket connected to an IPv4-mapped address sends IPv4
            // packets, with the addresses of the IPv4 members.
            g.unless_v4_mapped(k(K_DADDR), v6);
            g.a.st(Size::DW, R10, k(K_DADDR), 0);
            g.a.st(Size::DW, R10, k(K_DADDR) + 8, 0);
            g.a.ja(v4);
            g.a.bind(v6);
            g.read(k(K_SADDR), 16, R6, saddr6);
            g.a.st(Size::B, R10, k(K_FAMILY), AF_INET6.into());
            g.a.ja(ports);
        }
        None => g.a.ja(out),
    }
    g.a.bind(v4);
    g.read(k(K_DADDR), 4, R6, l.daddr);
    g.read(k(K_SADDR), 4, R6, l.rcv_saddr);
    g.a.st(Size::B, R10, k(K_FAMILY), AF_INET.into());
    g.a.bind(ports);
    g.read(k(K_SPORT), 2, R6, l.num);
    g.read(k(K_DPORT), 2, R6, l.dport);
    g.a.st(Size::B, R10, k(K_PROTO), IPPROTO_TCP.into());
    g.save(l, map);
    g.finish(out)
}

/// kprobe of `int udp_sendmsg(struct sock *sk, struct msghdr *msg, size_t len)`.
pub fn udp_sendmsg(l: &Layout, map: i32, read_helper: i32, args: [i16; 2]) -> Result<Vec<super::asm::Insn>, String> {
    let mut g = Gen::new(read_helper);
    let (out, connected, common) = (g.a.label(), g.a.label(), g.a.label());
    g.a.ldx(Size::DW, R6, R1, args[0]);
    g.a.ldx(Size::DW, R7, R1, args[1]);
    g.a.jeq(R6, 0, out);
    g.zero_key();
    g.a.jeq(R7, 0, connected);
    g.read(TMP, 8, R7, l.msg_name);
    g.a.ldx(Size::DW, R8, R10, TMP);
    g.a.jeq(R8, 0, connected);
    // struct sockaddr_in: family, port, address (the kernel takes them
    // whatever the family, AF_INET or AF_UNSPEC)
    g.read(k(K_DPORT), 2, R8, 2);
    g.read(k(K_DADDR), 4, R8, 4);
    g.a.ja(common);
    g.a.bind(connected);
    g.read(k(K_DADDR), 4, R6, l.daddr);
    g.read(k(K_DPORT), 2, R6, l.dport);
    g.a.bind(common);
    g.read(k(K_SADDR), 4, R6, l.rcv_saddr);
    // bound by now (inet_sendmsg binds a socket that is not)
    g.read(k(K_SPORT), 2, R6, l.num);
    g.a.st(Size::B, R10, k(K_PROTO), IPPROTO_UDP.into());
    g.a.st(Size::B, R10, k(K_FAMILY), AF_INET.into());
    g.save(l, map);
    g.finish(out)
}

/// kprobe of `int udpv6_sendmsg(struct sock *sk, struct msghdr *msg, size_t len)`.
pub fn udpv6_sendmsg(l: &Layout, map: i32, read_helper: i32, args: [i16; 2]) -> Result<Vec<super::asm::Insn>, String> {
    let (daddr6, saddr6) = l.v6.ok_or("the kernel has no IPv6")?;
    let mut g = Gen::new(read_helper);
    let (out, connected, check, v6) = (g.a.label(), g.a.label(), g.a.label(), g.a.label());
    g.a.ldx(Size::DW, R6, R1, args[0]);
    g.a.ldx(Size::DW, R7, R1, args[1]);
    g.a.jeq(R6, 0, out);
    g.zero_key();
    g.a.jeq(R7, 0, connected);
    g.read(TMP, 8, R7, l.msg_name);
    g.a.ldx(Size::DW, R8, R10, TMP);
    g.a.jeq(R8, 0, connected);
    // struct sockaddr_in6: family, port, flow info, address. AF_INET goes
    // to udp_sendmsg; AF_UNSPEC is the socket's destination.
    g.read(TMP, 2, R8, 0);
    g.a.ldx(Size::H, R1, R10, TMP);
    g.a.jeq(R1, AF_UNSPEC, connected);
    g.a.jne(R1, AF_INET6.into(), out);
    g.read(k(K_DPORT), 2, R8, 2);
    g.read(k(K_DADDR), 16, R8, 8);
    g.a.ja(check);
    g.a.bind(connected);
    g.read(k(K_DADDR), 16, R6, daddr6);
    g.read(k(K_DPORT), 2, R6, l.dport);
    g.a.bind(check);
    g.unless_v4_mapped(k(K_DADDR), v6);
    g.a.ja(out);
    g.a.bind(v6);
    g.read(k(K_SADDR), 16, R6, saddr6);
    g.read(k(K_SPORT), 2, R6, l.num);
    g.a.st(Size::B, R10, k(K_PROTO), IPPROTO_UDP.into());
    g.a.st(Size::B, R10, k(K_FAMILY), AF_INET6.into());
    g.save(l, map);
    g.finish(out)
}
