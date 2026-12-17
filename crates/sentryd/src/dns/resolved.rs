//! What systemd-resolved resolves, whoever asked it and however: through
//! its stub (DNS packets, which the daemon reads too), but also through
//! nss-resolve, glibc's module on Arch or Fedora (varlink: no DNS packet),
//! and whatever it asked its servers over (DNS over TLS: nothing to read).
//! It tells the subscribers of `io.systemd.Resolve.Monitor` (systemd 252 or
//! later), the interface of `resolvectl monitor`, which root may use.
//!
//! The daemon learns from a result as from an answer of the system's
//! resolver ([`super::learn`]): the addresses the question resolved to,
//! through its CNAME chain, under the name that was asked. The monitor
//! does not say which program asked: a name the server blocks
//! ([`super::names`]) is said to be systemd-resolved's.

use super::{learn, names, text_name, Answer, Message, RData, NAMES};
use parking_lot::{Condvar, Mutex};
use serde::Deserialize;
use std::io::{self, Read, Write};
use std::net::{Ipv4Addr, Ipv6Addr};
use std::os::fd::{AsRawFd, RawFd};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::time::{Duration, Instant};

/// systemd-resolved's monitor.
pub const MONITOR: &str = "/run/systemd/resolve/io.systemd.Resolve.Monitor";
const SUBSCRIBE: &[u8] = b"{\"method\":\"io.systemd.Resolve.Monitor.SubscribeQueryResults\",\"more\":true}\0";
/// A longer message is not one of systemd-resolved's.
const MAX_MESSAGE: usize = 1 << 20;
/// Between two attempts to subscribe.
const RETRY: Duration = Duration::from_secs(5);
/// After a refusal.
const RETRY_REFUSED: Duration = Duration::from_secs(60);

const CLASS_IN: u16 = 1;
const TYPE_A: u16 = 1;
const TYPE_CNAME: u16 = 5;
const TYPE_AAAA: u16 = 28;

/// The subscription, as [`catch_up`] needs it.
struct Link {
    /// The socket, while subscribed.
    fd: Option<RawFd>,
    /// Reading what came, or learning from it.
    busy: bool,
    /// The readings done (and learned from), ever.
    reads: u64,
}

static LINK: Mutex<Link> = Mutex::new(Link {
    fd: None,
    busy: false,
    reads: 0,
});
static READ: Condvar = Condvar::new();

/// Follows what systemd-resolved resolves, from a thread of its own, and
/// again after it restarts.
pub fn start() {
    let spawned = std::thread::Builder::new()
        .name("resolved-monitor".into())
        .spawn(|| watch(Path::new(MONITOR)));
    if let Err(e) = spawned {
        crate::warning!("unable to follow systemd-resolved: {}", e);
    }
}

fn watch(path: &Path) {
    // what was last said of the monitor, not to say it every time
    let mut said = String::new();
    let mut say = |warn: bool, what: String| {
        if what != said {
            if warn {
                crate::warning!("{}", what);
            } else {
                crate::info!("{}", what);
            }
            said = what;
        }
    };
    let only_packets = "names are learned from DNS answers only";
    loop {
        let wait = match UnixStream::connect(path) {
            Err(e) => {
                say(false, format!("systemd-resolved's monitor: {e}: {only_packets}"));
                RETRY
            }
            Ok(s) => match follow(s, &mut || {
                say(false, "Learning names from what systemd-resolved resolves".to_string())
            }) {
                Ended::Closed => {
                    say(false, format!("systemd-resolved closed its monitor: {only_packets}"));
                    RETRY
                }
                Ended::Failed(e) => {
                    say(true, format!("systemd-resolved's monitor: {e}: {only_packets}"));
                    RETRY
                }
                Ended::Refused(e) => {
                    // (only root is let in, without polkit's say)
                    let root = unsafe { libc::geteuid() } == 0;
                    say(
                        root,
                        format!("systemd-resolved refuses to say what it resolves ({e}): {only_packets}"),
                    );
                    RETRY_REFUSED
                }
            },
        };
        std::thread::sleep(wait);
    }
}

/// Why a subscription ended.
#[derive(Debug)]
enum Ended {
    /// systemd-resolved closed it (it stops, say).
    Closed,
    /// It answered with this error.
    Refused(String),
    Failed(io::Error),
}

/// While subscribed: the socket, for [`catch_up`].
struct Subscribed;

impl Subscribed {
    fn new(fd: RawFd) -> Subscribed {
        let mut l = LINK.lock();
        l.fd = Some(fd);
        l.busy = false;
        Subscribed
    }
}

impl Drop for Subscribed {
    fn drop(&mut self) {
        let mut l = LINK.lock();
        l.fd = None;
        l.busy = false;
        READ.notify_all();
    }
}

/// Subscribes to the results on `s` and learns from them until the
/// subscription ends; `ready` is called once systemd-resolved sends them.
fn follow(mut s: UnixStream, ready: &mut dyn FnMut()) -> Ended {
    if let Err(e) = s.write_all(SUBSCRIBE) {
        return Ended::Failed(e);
    }
    let fd = s.as_raw_fd();
    let _subscribed = Subscribed::new(fd);
    let resolved = peer(fd);
    let mut pending: Vec<u8> = Vec::new();
    let mut chunk = vec![0u8; 64 * 1024];
    loop {
        // busy only once something came: catch_up waits for what came
        if let Err(e) = wait_readable(fd) {
            return Ended::Failed(e);
        }
        LINK.lock().busy = true;
        let n = match s.read(&mut chunk) {
            Ok(0) => return Ended::Closed,
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Ended::Failed(e),
        };
        pending.extend_from_slice(&chunk[..n]);
        while let Some(end) = pending.iter().position(|b| *b == 0) {
            let reply = serde_json::from_slice::<Reply>(&pending[..end]);
            pending.drain(..=end);
            match reply {
                Ok(Reply { error: Some(e), .. }) => return Ended::Refused(e),
                Ok(Reply { parameters: r, .. }) if r.ready => ready(),
                Ok(Reply { parameters: r, .. }) => {
                    let learned = message(&r).and_then(|msg| learn(&msg, &mut NAMES.write()));
                    if let Some(o) = learned {
                        let receiver = o.blocked().then(|| resolved.and_then(receiver)).flatten();
                        names::record(&o, receiver);
                    }
                }
                Err(e) => crate::debug!("systemd-resolved's monitor: unexpected message: {}", e),
            }
        }
        if pending.len() > MAX_MESSAGE {
            return Ended::Failed(io::Error::new(io::ErrorKind::InvalidData, "message too long"));
        }
        let mut l = LINK.lock();
        l.busy = false;
        l.reads += 1;
        READ.notify_all();
    }
}

/// The process at the other end of the unix socket `fd`: (pid, uid).
fn peer(fd: RawFd) -> Option<(i32, u32)> {
    let mut cred = libc::ucred { pid: 0, uid: 0, gid: 0 };
    let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    // SAFETY: `cred` is a ucred, and `len` its size.
    let r = unsafe {
        libc::getsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            (&mut cred as *mut libc::ucred).cast(),
            &mut len,
        )
    };
    (r == 0 && cred.pid > 0).then_some((cred.pid, cred.uid))
}

/// systemd-resolved (`pid`, `uid`), which got the answers it tells of.
fn receiver((pid, uid): (i32, u32)) -> Option<names::Receiver> {
    Some(names::Receiver {
        process: crate::procmon::find_process(i64::from(pid), false)?,
        uid: i64::from(uid),
        at: None,
        asker: false,
    })
}

fn poll_in(fd: RawFd, timeout_ms: i32) -> io::Result<bool> {
    let mut p = libc::pollfd {
        fd,
        events: libc::POLLIN,
        revents: 0,
    };
    match unsafe { libc::poll(&mut p, 1, timeout_ms) } {
        -1 => Err(io::Error::last_os_error()),
        n => Ok(n > 0),
    }
}

fn wait_readable(fd: RawFd) -> io::Result<()> {
    loop {
        match poll_in(fd, -1) {
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            r => return r.map(|_| ()),
        }
    }
}

/// Whether the daemon follows what systemd-resolved resolves: subscribed
/// to its monitor.
pub fn following() -> bool {
    LINK.lock().fd.is_some()
}

/// Waits, `at_most`, for what systemd-resolved already sent to be learned:
/// it can answer a program before the daemon has read what it told the
/// monitor, and the program connect. Whether there was something to wait
/// for.
pub fn catch_up(at_most: Duration) -> bool {
    let mut l = LINK.lock();
    let Some(fd) = l.fd else {
        return false;
    };
    // what is being learned is the current reading's; what is still in the
    // socket, the next one's
    let waiting = poll_in(fd, 0).unwrap_or(false);
    let want = l.reads + u64::from(l.busy) + u64::from(waiting);
    if want == l.reads {
        return false;
    }
    let deadline = Instant::now() + at_most;
    while l.fd.is_some() && l.reads < want {
        if READ.wait_until(&mut l, deadline).timed_out() {
            break;
        }
    }
    true
}

/// A message of the monitor (varlink).
#[derive(Deserialize)]
struct Reply {
    #[serde(default)]
    parameters: Results,
    error: Option<String>,
}

/// `SubscribeQueryResults`'s, as far as names go.
#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase", default)]
struct Results {
    ready: bool,
    state: Option<String>,
    /// The question last asked: after a CNAME, its target's.
    question: Vec<Key>,
    /// Those asked before, first the program's.
    collected_questions: Vec<Key>,
    answer: Vec<Item>,
}

#[derive(Deserialize)]
struct Key {
    #[serde(default = "class_in")]
    class: u16,
    #[serde(rename = "type")]
    rtype: u16,
    name: String,
}

fn class_in() -> u16 {
    CLASS_IN
}

#[derive(Deserialize)]
struct Item {
    rr: Option<Record>,
}

#[derive(Deserialize)]
struct Record {
    key: Key,
    #[serde(default)]
    address: Vec<u8>,
    /// A CNAME's target, among others.
    name: Option<String>,
}

/// The DNS answer a result amounts to: the question the program asked,
/// and the records.
fn message(r: &Results) -> Option<Message> {
    if r.state.as_deref() != Some("success") {
        return None;
    }
    // The names resolved went through, first the program's: when the
    // answer to it did not hold the addresses of the CNAME's target, it
    // asked for them, and the result has only those (dns_query_go resets
    // the answer). The chain is then in the questions, not the answer.
    let mut chain: Vec<&str> = Vec::new();
    for (i, key) in r.collected_questions.iter().chain(&r.question).enumerate() {
        match text_name(&key.name) {
            Some(n) if !chain.iter().any(|c| c.eq_ignore_ascii_case(n)) => chain.push(n),
            Some(_) => {}
            // the program's question: a name a DNS message can't carry
            None if i == 0 => return None,
            None => {}
        }
    }
    let question = chain.first()?.to_string();
    let followed = chain.windows(2).map(|w| Answer {
        name: w[0].to_string(),
        data: RData::Cname(w[1].to_string()),
    });
    let answers = followed
        .chain(
            r.answer
                .iter()
                .filter_map(|a| a.rr.as_ref())
                .filter(|rr| rr.key.class == CLASS_IN)
                .map(|rr| {
                    let a = &rr.address;
                    let data = match (rr.key.rtype, a.len()) {
                        (TYPE_A, 4) => RData::A(Ipv4Addr::new(a[0], a[1], a[2], a[3])),
                        (TYPE_AAAA, 16) => {
                            RData::Aaaa(Ipv6Addr::from(<[u8; 16]>::try_from(a.as_slice()).unwrap_or_default()))
                        }
                        (TYPE_CNAME, _) => match rr.name.as_deref().and_then(text_name) {
                            Some(target) => RData::Cname(target.to_string()),
                            None => RData::Other,
                        },
                        _ => RData::Other,
                    };
                    let name = &rr.key.name;
                    Answer {
                        name: name.strip_suffix('.').unwrap_or(name).to_string(),
                        data,
                    }
                }),
        )
        .collect();
    Some(Message {
        response: true,
        questions: vec![question],
        answers,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dns::host_or;
    use std::io::BufRead;

    fn known(ip: &str) -> String {
        host_or(&ip.parse().unwrap(), "")
    }

    fn results(json: &str) -> Results {
        serde_json::from_str::<Reply>(json).unwrap().parameters
    }

    /// A result as systemd 259 sends it: www.shop.test, a CNAME to
    /// edge.cdn.test, which has an IPv4 and an IPv6 address.
    const RESULT: &str = r#"{"parameters":{"state":"success",
        "question":[{"class":1,"type":1,"name":"edge.cdn.test"},{"class":1,"type":28,"name":"edge.cdn.test"}],
        "collectedQuestions":[{"class":1,"type":1,"name":"www.shop.test"},{"class":1,"type":28,"name":"www.shop.test"}],
        "answer":[
            {"rr":{"key":{"class":1,"type":5,"name":"www.shop.test"},"name":"Edge.CDN.test"},"raw":"AAAA","ifindex":2},
            {"rr":{"key":{"class":1,"type":1,"name":"edge.cdn.test"},"address":[198,51,100,21]},"raw":"AAAA","ifindex":2},
            {"rr":{"key":{"class":1,"type":28,"name":"edge.cdn.test"},"address":[32,1,13,184,0,0,0,0,0,0,0,0,0,0,0,21]},"raw":"AAAA"},
            {"rr":{"key":{"class":1,"type":1,"name":"bank.test"},"address":[198,51,100,22]},"raw":"AAAA"},
            {"raw":"AAAA"}
        ]},"continues":true}"#;

    #[test]
    fn a_result_names_the_addresses_after_the_question_asked() {
        let msg = message(&results(RESULT)).unwrap();
        assert_eq!(msg.questions, ["www.shop.test"]);
        learn(&msg, &mut NAMES.write());
        assert_eq!(known("198.51.100.21"), "www.shop.test");
        assert_eq!(known("2001:db8::15"), "www.shop.test");
        assert_eq!(known("198.51.100.22"), "", "not on the question's chain");

        // The answer to www.shop.test held only the CNAME: resolved asked
        // for its target, and the result has only the target's addresses
        // (as for www.wikipedia.org with DNSSEC=allow-downgrade, systemd 259).
        let asked_again = r#"{"parameters":{"state":"success",
            "question":[{"class":1,"type":1,"name":"edge2.cdn.test"},{"class":1,"type":28,"name":"edge2.cdn.test"}],
            "collectedQuestions":[{"class":1,"type":1,"name":"www2.shop.test"},{"class":1,"type":28,"name":"www2.shop.test"},
                {"class":1,"type":1,"name":"Mid.shop.test"},{"class":1,"type":28,"name":"mid.shop.test"}],
            "answer":[
                {"rr":{"key":{"class":1,"type":1,"name":"edge2.cdn.test"},"address":[198,51,100,24]},"raw":"AAAA","ifindex":2},
                {"rr":{"key":{"class":1,"type":28,"name":"edge2.cdn.test"},"address":[32,1,13,184,0,0,0,0,0,0,0,0,0,0,0,24]},"raw":"AAAA"}
            ]},"continues":true}"#;
        let msg = message(&results(asked_again)).unwrap();
        assert_eq!(msg.questions, ["www2.shop.test"]);
        learn(&msg, &mut NAMES.write());
        assert_eq!(known("198.51.100.24"), "www2.shop.test");
        assert_eq!(known("2001:db8::18"), "www2.shop.test");

        // no CNAME: the question is the program's
        let direct = r#"{"parameters":{"state":"success","question":[{"class":1,"type":1,"name":"direct.test."}],
            "answer":[{"rr":{"key":{"class":1,"type":1,"name":"direct.test."},"address":[198,51,100,23]},"raw":""}]}}"#;
        learn(&message(&results(direct)).unwrap(), &mut NAMES.write());
        assert_eq!(known("198.51.100.23"), "direct.test");
    }

    #[test]
    fn only_successes_with_names_a_dns_message_can_carry() {
        let failed = RESULT.replace(r#""state":"success""#, r#""state":"rcode-failure","rcode":3"#);
        assert!(message(&results(&failed)).is_none());
        let escaped = RESULT.replace(
            r#""name":"www.shop.test"},{"class":1,"type":28"#,
            r#""name":"www\\.shop.test"},{"class":1,"type":28"#,
        );
        assert_ne!(escaped, RESULT);
        assert!(message(&results(&escaped)).is_none());
        assert!(message(&results(r#"{"parameters":{"state":"success"}}"#)).is_none());
        assert!(results(r#"{"parameters":{"ready":true},"continues":true}"#).ready);
    }

    /// A fake systemd-resolved: checks the call, then sends `replies`.
    fn serve(replies: Vec<String>) -> (UnixStream, std::thread::JoinHandle<UnixStream>) {
        let (ours, theirs) = UnixStream::pair().unwrap();
        let server = std::thread::spawn(move || {
            let mut call = Vec::new();
            io::BufReader::new(&theirs).read_until(0, &mut call).unwrap();
            assert_eq!(call, SUBSCRIBE);
            for r in replies {
                (&theirs).write_all(r.as_bytes()).unwrap();
                (&theirs).write_all(b"\0").unwrap();
            }
            theirs
        });
        (ours, server)
    }

    #[test]
    fn follows_the_monitor() {
        let result = RESULT.replace("198,51,100,21", "198,51,100,31").replace(
            "32,1,13,184,0,0,0,0,0,0,0,0,0,0,0,21",
            "32,1,13,184,0,0,0,0,0,0,0,0,0,0,0,31",
        );
        // NextDNS's answer for a name it blocks
        let blocked = r#"{"parameters":{"state":"success","question":[{"class":1,"type":1,"name":"ads.monitor.test"}],
            "answer":[{"rr":{"key":{"class":1,"type":1,"name":"ads.monitor.test"},"address":[0,0,0,0]},"raw":""}]},"continues":true}"#;
        let (ours, server) = serve(vec![
            r#"{"parameters":{"ready":true},"continues":true}"#.into(),
            result,
            blocked.into(),
        ]);
        let mut ready = 0;
        let follower = std::thread::spawn(move || {
            let ended = follow(ours, &mut || ready += 1);
            (ended, ready)
        });
        let theirs = server.join().unwrap();
        // what was sent is learned before a lookup gives up
        let deadline = Instant::now() + Duration::from_secs(10);
        while known("198.51.100.31").is_empty() && Instant::now() < deadline {
            catch_up(Duration::from_secs(1));
        }
        assert_eq!(known("198.51.100.31"), "www.shop.test");
        assert_eq!(known("2001:db8::1f"), "www.shop.test");
        // the blocked name: an event of the process at the other end
        // (this one), which the monitor says got the answer
        let deadline = Instant::now() + Duration::from_secs(10);
        let mut notice = None;
        while notice.is_none() && Instant::now() < deadline {
            std::thread::sleep(names::HOLD);
            notice = names::take_notices().into_iter().find(|n| n.name == "ads.monitor.test");
        }
        let receiver = notice
            .expect("an event of the blocked name")
            .receiver
            .expect("its receiver");
        assert_eq!(receiver.process.pid, i64::from(std::process::id()));
        assert!(!receiver.asker);
        assert_eq!(known("0.0.0.0"), "");
        let shown = names::snapshot().names;
        let state = |n: &str| shown.iter().find(|x| x.name == n).map(|x| x.state);
        assert_eq!(state("ads.monitor.test"), Some("blocked"));
        assert_eq!(state("www.shop.test"), Some("resolved"));
        drop(theirs);
        let (ended, ready) = follower.join().unwrap();
        assert!(matches!(ended, Ended::Closed), "{ended:?}");
        assert_eq!(ready, 1);
        assert!(LINK.lock().fd.is_none());
        assert!(!catch_up(Duration::from_secs(1)), "nothing to wait for");
    }

    /// With the real systemd-resolved, as root (and a network):
    /// `cargo test -p sentryd --lib -- --ignored real_systemd_resolved`.
    #[test]
    #[ignore = "needs root, systemd-resolved and a network"]
    fn real_systemd_resolved() {
        let s = UnixStream::connect(MONITOR).expect(MONITOR);
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let ended = follow(s, &mut || tx.send(()).unwrap());
            eprintln!("the subscription ended: {ended:?}");
        });
        rx.recv_timeout(Duration::from_secs(5)).expect("subscribed");
        // resolvectl asks over varlink, as nss-resolve does; getent through
        // NSS (here, perhaps the stub). Names with a CNAME.
        for (cmd, args, name) in [
            ("resolvectl", &["query", "--cache=no"][..], "www.wikipedia.org"),
            ("getent", &["ahosts"][..], "www.github.com"),
        ] {
            let out = std::process::Command::new(cmd).args(args).arg(name).output().unwrap();
            let text = String::from_utf8_lossy(&out.stdout);
            eprintln!("{cmd} {}:\n{text}", args.join(" "));
            let ips: Vec<std::net::IpAddr> = text
                .split(|c: char| c.is_whitespace() || c == ',')
                .filter_map(|w| w.parse().ok())
                .collect();
            assert!(!ips.is_empty(), "{cmd}: no address");
            catch_up(Duration::from_secs(2));
            for ip in ips {
                assert_eq!(host_or(&ip, "?"), name, "{ip} ({cmd})");
            }
        }
    }

    #[test]
    fn a_refusal_ends_the_subscription() {
        let (ours, server) = serve(vec![
            r#"{"error":"org.varlink.service.PermissionDenied","parameters":{}}"#.into(),
        ]);
        let ended = follow(ours, &mut || panic!("not ready"));
        assert!(
            matches!(&ended, Ended::Refused(e) if e == "org.varlink.service.PermissionDenied"),
            "{ended:?}"
        );
        drop(server.join().unwrap());
    }
}
