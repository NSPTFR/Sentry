//! The eBPF process monitor against the running kernel. Loading kprobes
//! needs root (CAP_BPF and CAP_PERFMON), so these tests are ignored unless
//! asked for:
//!   CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUNNER="sudo -E" cargo test -p sentryd --test ebpf -- --ignored

use sentryd::procmon::ebpf::{Monitor, Owner, Sender};
use std::io::{BufRead, BufReader, Write};
use std::net::{IpAddr, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::process::{Child, ChildStdout, Command, Stdio};

const TCP: u8 = 6;
const UDP: u8 = 17;

/// (pid, uid) of this process.
fn me() -> (u32, u32) {
    // SAFETY: getuid(2) cannot fail.
    (std::process::id(), unsafe { libc::getuid() })
}

/// An address as the packets carry it: IPv4 for an IPv4-mapped one.
fn wire(a: SocketAddr) -> (IpAddr, u16) {
    match a.ip() {
        IpAddr::V6(v6) => (v6.to_ipv4_mapped().map_or(IpAddr::V6(v6), IpAddr::V4), a.port()),
        v4 => (v4, a.port()),
    }
}

fn owner_of(m: &Monitor, proto: u8, src: SocketAddr, dst: SocketAddr) -> Option<Owner> {
    let ((s, sport), (d, dport)) = (wire(src), wire(dst));
    m.lookup(proto, &s, sport, &d, dport)
}

/// (pid, uid) of the sender of a connection.
fn owner(m: &Monitor, proto: u8, src: SocketAddr, dst: SocketAddr) -> Option<(u32, u32)> {
    owner_of(m, proto, src, dst).map(|o| (o.pid, o.uid))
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
    assert_eq!(found.map(|o| o.0), Some(child.id()));
    drop(m);
    let m = Monitor::load().expect("probes loaded again");
    assert_eq!(owner(&m, UDP, from, to), None, "a new map");
}

/// A Python program that sends a datagram to `port` (once a line comes on
/// its stdin, with `wait`), prints its source port, then does `then` once
/// another line comes.
fn python(port: u16, wait: bool, then: &str) -> (Child, BufReader<ChildStdout>) {
    let wait = if wait { "sys.stdin.readline()" } else { "" };
    let script = [
        "import os, socket, sys",
        wait,
        "s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)",
        "s.bind(('127.0.0.1', 0))",
        &format!("s.sendto(b'x', ('127.0.0.1', {port}))"),
        "print(s.getsockname()[1], flush=True)",
        "sys.stdin.readline()",
        then,
    ]
    .join("\n");
    spawn(&script)
}

fn spawn(script: &str) -> (Child, BufReader<ChildStdout>) {
    let mut child = Command::new("python3")
        .args(["-c", script])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("python3");
    let out = BufReader::new(child.stdout.take().unwrap());
    (child, out)
}

fn line(out: &mut BufReader<ChildStdout>) -> String {
    let mut l = String::new();
    out.read_line(&mut l).unwrap();
    l.trim().to_string()
}

fn exe(pid: u32) -> Option<std::path::PathBuf> {
    std::fs::read_link(format!("/proc/{pid}/exe")).ok()
}

fn wait_for(what: &str, cond: impl Fn() -> bool) {
    for _ in 0..500 {
        if cond() {
            return;
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    panic!("timeout waiting for {what}");
}

/// (pid, ppid, path, second argument) of the process that sent as `owner`.
fn sender(m: &Monitor, owner: &Owner) -> (i64, i64, String, Option<String>) {
    match m.sender(owner) {
        Sender::Known(p) => (p.pid, p.ppid, p.path.clone(), p.args.get(1).cloned()),
        other => panic!("{owner:?}: {other:?}"),
    }
}

/// A process that execs another program right after sending: the
/// connection is the first program's, not the one /proc shows by then.
#[test]
#[ignore = "loads kprobes: needs root"]
fn exec_after_sending() {
    let m = Monitor::load().expect("probes loaded");
    m.tracks_execs().expect("execs tracked");
    let server = UdpSocket::bind("127.0.0.1:0").unwrap();
    let to = server.local_addr().unwrap();
    let (mut child, mut out) = python(to.port(), false, "os.execv('/bin/sleep', ['sleep', '30'])");
    let from: SocketAddr = format!("127.0.0.1:{}", line(&mut out)).parse().unwrap();
    let pid = child.id();
    let python = exe(pid).unwrap();
    let owner = owner_of(&m, UDP, from, to).unwrap();
    assert_eq!((owner.pid, owner.image.origin), (pid, pid), "{owner:?}");
    writeln!(child.stdin.as_mut().unwrap()).unwrap();
    wait_for("the exec", || exe(pid).is_some_and(|e| e != python));
    let found = sender(&m, &owner);
    let _ = child.kill();
    let _ = child.wait();
    assert_eq!(found.2, python.to_string_lossy());
    assert_eq!(found.3.as_deref(), Some("-c"));
}

/// A process that exits right after sending: its connection is still its.
#[test]
#[ignore = "loads kprobes: needs root"]
fn exit_after_sending() {
    let m = Monitor::load().expect("probes loaded");
    let server = UdpSocket::bind("127.0.0.1:0").unwrap();
    let to = server.local_addr().unwrap();
    let (mut child, mut out) = python(to.port(), false, "os._exit(0)");
    let from: SocketAddr = format!("127.0.0.1:{}", line(&mut out)).parse().unwrap();
    let python = exe(child.id()).unwrap();
    let owner = owner_of(&m, UDP, from, to).unwrap();
    writeln!(child.stdin.as_mut().unwrap()).unwrap();
    child.wait().unwrap();
    assert!(exe(child.id()).is_none(), "gone");
    let (pid, _, path, _) = sender(&m, &owner);
    assert_eq!((pid, path), (child.id() as i64, python.to_string_lossy().into_owned()));
}

/// A process forked from another, that sends and exits: it ran its
/// parent's program.
#[test]
#[ignore = "loads kprobes: needs root"]
fn fork_after_sending() {
    let m = Monitor::load().expect("probes loaded");
    let server = UdpSocket::bind("127.0.0.1:0").unwrap();
    let to = server.local_addr().unwrap();
    let script = [
        "import os, socket, sys",
        "pid = os.fork()",
        "if pid == 0:",
        "    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)",
        "    s.bind(('127.0.0.1', 0))",
        &format!("    s.sendto(b'x', ('127.0.0.1', {}))", to.port()),
        "    print(os.getpid(), s.getsockname()[1], flush=True)",
        "    os._exit(0)",
        "os.waitpid(pid, 0)",
        "print('reaped', flush=True)",
        "sys.stdin.readline()",
    ]
    .join("\n");
    let (mut parent, mut out) = spawn(&script);
    let l = line(&mut out);
    let (pid, port) = l.split_once(' ').unwrap();
    let (pid, port): (u32, u16) = (pid.parse().unwrap(), port.parse().unwrap());
    assert_eq!(line(&mut out), "reaped");
    let python = exe(parent.id()).unwrap();
    let owner = owner_of(&m, UDP, format!("127.0.0.1:{port}").parse().unwrap(), to).unwrap();
    assert_eq!(
        (owner.pid, owner.image.origin),
        (pid, parent.id()),
        "the parent's image"
    );
    let found = sender(&m, &owner);
    drop(parent.stdin.take());
    let _ = parent.wait();
    let expected = (pid as i64, parent.id() as i64, python.to_string_lossy().into_owned());
    assert_eq!((found.0, found.1, found.2), expected);
}

/// A process that started before the probes has no image: what /proc shows
/// of it is its, until it execs.
#[test]
#[ignore = "loads kprobes: needs root"]
fn started_before_the_probes() {
    let server = UdpSocket::bind("127.0.0.1:0").unwrap();
    let to = server.local_addr().unwrap();
    let (mut child, mut out) = python(to.port(), true, "os.execv('/bin/sleep', ['sleep', '30'])");
    // (python3 has exec'd by now: spawn() returns after the exec)
    let m = Monitor::load().expect("probes loaded");
    let pid = child.id();
    writeln!(child.stdin.as_mut().unwrap()).unwrap();
    let from: SocketAddr = format!("127.0.0.1:{}", line(&mut out)).parse().unwrap();
    let owner = owner_of(&m, UDP, from, to).unwrap();
    assert_eq!(owner.image.at, 0, "{owner:?}");
    assert!(matches!(m.sender(&owner), Sender::Untracked));
    assert!(!m.exec_since(pid));
    let python = exe(pid).unwrap();
    writeln!(child.stdin.as_mut().unwrap()).unwrap();
    wait_for("the exec", || exe(pid).is_some_and(|e| e != python));
    let exec_since = m.exec_since(pid);
    let _ = child.kill();
    let _ = child.wait();
    assert!(exec_since);
}
