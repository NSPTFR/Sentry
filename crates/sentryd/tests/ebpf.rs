//! The eBPF process monitor against the running kernel. Loading kprobes
//! needs root (CAP_BPF and CAP_PERFMON), so these tests are ignored unless
//! asked for:
//!   CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUNNER="sudo -E" cargo test -p sentryd --test ebpf -- --ignored

use sentryd::procmon::ebpf::{Monitor, Owner};
use std::net::{IpAddr, SocketAddr, TcpListener, TcpStream, UdpSocket};

const TCP: u8 = 6;
const UDP: u8 = 17;

fn me() -> Owner {
    Owner {
        pid: std::process::id(),
        // SAFETY: getuid(2) cannot fail.
        uid: unsafe { libc::getuid() },
    }
}

/// An address as the packets carry it: IPv4 for an IPv4-mapped one.
fn wire(a: SocketAddr) -> (IpAddr, u16) {
    match a.ip() {
        IpAddr::V6(v6) => (v6.to_ipv4_mapped().map_or(IpAddr::V6(v6), IpAddr::V4), a.port()),
        v4 => (v4, a.port()),
    }
}

fn owner(m: &Monitor, proto: u8, src: SocketAddr, dst: SocketAddr) -> Option<Owner> {
    let ((s, sport), (d, dport)) = (wire(src), wire(dst));
    m.lookup(proto, &s, sport, &d, dport)
}

fn ipv6() -> bool {
    UdpSocket::bind("[::1]:0").is_ok()
}

#[test]
#[ignore = "loads kprobes: needs root"]
fn tcp_connections() {
    let m = Monitor::load().expect("probes loaded");
    let mut targets = vec!["127.0.0.1:0"];
    if ipv6() {
        targets.push("[::1]:0");
    }
    for target in targets {
        let server = TcpListener::bind(target).unwrap();
        let to = server.local_addr().unwrap();
        // from another thread: the pid is the process's, not the thread's
        let c = std::thread::spawn(move || TcpStream::connect(to).unwrap())
            .join()
            .unwrap();
        let from = c.local_addr().unwrap();
        assert_eq!(owner(&m, TCP, from, to), Some(me()), "{from} -> {to}");
        assert_eq!(owner(&m, UDP, from, to), None, "the protocol is part of the key");
        let elsewhere = SocketAddr::new(to.ip(), to.port().wrapping_add(1));
        assert_eq!(owner(&m, TCP, from, elsewhere), None);
    }
    if ipv6() {
        // an IPv6 socket connected to an IPv4-mapped address sends IPv4
        let server = TcpListener::bind("127.0.0.1:0").unwrap();
        let to: SocketAddr = format!("[::ffff:127.0.0.1]:{}", server.local_addr().unwrap().port())
            .parse()
            .unwrap();
        let c = TcpStream::connect(to).unwrap();
        let from = c.local_addr().unwrap();
        assert!(from.is_ipv6());
        assert_eq!(owner(&m, TCP, from, to), Some(me()), "{from} -> {to}");
    }
}

#[test]
#[ignore = "loads kprobes: needs root"]
fn udp_datagrams() {
    let m = Monitor::load().expect("probes loaded");
    let mut cases = vec![("0.0.0.0:0", "127.0.0.1:0", "127.0.0.1")];
    if ipv6() {
        cases.extend([
            ("[::]:0", "[::1]:0", "::1"),
            // an IPv4 destination of a dual-stack socket goes through udp_sendmsg
            ("[::]:0", "127.0.0.1:0", "127.0.0.1"),
        ]);
    }
    for (bind, server, src_ip) in cases {
        let server = UdpSocket::bind(server).unwrap();
        let to = server.local_addr().unwrap();
        // sendto() from a socket bound to no address: the source address is
        // the one the route gives
        let s = UdpSocket::bind(bind).unwrap();
        s.send_to(b"x", to).unwrap();
        let from = SocketAddr::new(src_ip.parse().unwrap(), s.local_addr().unwrap().port());
        assert_eq!(owner(&m, UDP, from, to), Some(me()), "sendto {from} -> {to}");
        // a connected socket
        let c = UdpSocket::bind(SocketAddr::new(from.ip(), 0)).unwrap();
        c.connect(to).unwrap();
        c.send(b"x").unwrap();
        let from = c.local_addr().unwrap();
        assert_eq!(owner(&m, UDP, from, to), Some(me()), "send {from} -> {to}");
    }
    if ipv6() {
        let server = UdpSocket::bind("127.0.0.1:0").unwrap();
        let to: SocketAddr = format!("[::ffff:127.0.0.1]:{}", server.local_addr().unwrap().port())
            .parse()
            .unwrap();
        let s = UdpSocket::bind("[::]:0").unwrap();
        s.send_to(b"x", to).unwrap();
        let from: SocketAddr = format!("127.0.0.1:{}", s.local_addr().unwrap().port()).parse().unwrap();
        assert_eq!(owner(&m, UDP, from, to), Some(me()), "sendto {from} -> {to}");
    }
}

/// Another process's connection is its own, and dropping the monitor
/// removes the probes.
#[test]
#[ignore = "loads kprobes: needs root"]
fn other_process_and_unload() {
    let m = Monitor::load().expect("probes loaded");
    let server = UdpSocket::bind("127.0.0.1:0").unwrap();
    let to = server.local_addr().unwrap();
    let script = format!(
        "import socket, sys; s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind(('127.0.0.1', 0)); \
         s.sendto(b'x', ('127.0.0.1', {})); print(s.getsockname()[1], flush=True); sys.stdin.read()",
        to.port()
    );
    let mut child = std::process::Command::new("python3")
        .args(["-c", &script])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .spawn()
        .expect("python3");
    let mut line = String::new();
    std::io::BufRead::read_line(&mut std::io::BufReader::new(child.stdout.take().unwrap()), &mut line).unwrap();
    let from: SocketAddr = format!("127.0.0.1:{}", line.trim()).parse().unwrap();
    let found = owner(&m, UDP, from, to);
    drop(child.stdin.take());
    let _ = child.wait();
    assert_eq!(found.map(|o| o.pid), Some(child.id()));
    drop(m);
    let m = Monitor::load().expect("probes loaded again");
    assert_eq!(owner(&m, UDP, from, to), None, "a new map");
}
