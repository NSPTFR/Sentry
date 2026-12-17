//! Connection model: decoded packet + owning process (port of `daemon/conman`).

use crate::netfilter::Packet;
use crate::packet::ParsedPacket;
use crate::procmon::{self, Process};
use crate::{dns, netlink, netstat};
use parking_lot::Mutex;
use sentry_proto::protocol as pb;
use std::collections::HashMap;
use std::fmt;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

/// Why a packet is not a connection to match with the rules.
#[derive(Debug)]
pub enum Unmatched {
    /// Not an outgoing connection this daemon handles.
    NotHandled,
    /// An outgoing connection whose process was not found, and the pid of
    /// its sender if one was (-1: not even its socket was;
    /// [`SEVERAL_SENDERS`]).
    NoProcess(Box<Connection>, i64),
}

/// Who gets a DNS answer queued on its way in (`parsed`): the program
/// whose socket sent the query it answers, found as that query would be,
/// from the answer's addresses and ports the other way round. Asked before
/// the answer goes on: once it has it, the program may close its socket.
/// systemd-resolved, when it gets the answer of its server, asks for
/// another program.
pub fn answer_receiver(parsed: &ParsedPacket) -> Option<dns::names::Receiver> {
    let protocol = parsed.proto_name()?;
    let none = Arc::new(Process::empty(-1, ""));
    let query = Connection::new(
        &protocol,
        parsed.dst,
        parsed.dst_port,
        parsed.src,
        parsed.src_port,
        none,
    );
    let con = query.find_process(None, false).ok()?;
    let asker = !dns::names::is_systemd_resolved(&con.process.path);
    Some(dns::names::Receiver {
        process: con.process,
        uid: con.user_id,
        at: Some((con.src_ip, con.src_port)),
        asker,
    })
}

/// The pid of a connection that several sockets could have sent (they share
/// its port): its process is unknown.
pub const SEVERAL_SENDERS: i64 = -2;

#[derive(Debug, Clone)]
pub struct Connection {
    pub protocol: String,
    pub src_ip: IpAddr,
    pub src_port: u16,
    pub dst_ip: IpAddr,
    pub dst_port: u16,
    pub dst_host: String,
    pub user_id: i64,
    pub inode: i64,
    pub iface_in: u32,
    pub iface_out: u32,
    pub process: Arc<Process>,
}

impl Connection {
    /// Builds a connection with just the network tuple (used by tests and
    /// for connections whose process could not be resolved).
    pub fn new(protocol: &str, src: IpAddr, sport: u16, dst: IpAddr, dport: u16, process: Arc<Process>) -> Connection {
        Connection {
            protocol: protocol.to_string(),
            src_ip: src,
            src_port: sport,
            dst_ip: dst,
            dst_port: dport,
            dst_host: String::new(),
            user_id: -1,
            inode: -1,
            iface_in: 0,
            iface_out: 0,
            process,
        }
    }

    /// Parses an intercepted packet and resolves which process originated it.
    pub fn parse(pkt: &Packet, parsed: &ParsedPacket, intercept_unknown: bool) -> Result<Connection, Unmatched> {
        if parsed.version == 6 && !crate::core::ipv6_enabled() {
            return Err(Unmatched::NotHandled);
        }
        let protocol = parsed.proto_name().ok_or(Unmatched::NotHandled)?;
        let mut dst_host = dns::host_or(&parsed.dst, "");
        // A query to the system's resolver is named after what it asks. To
        // another address, it is a connection to that address: a question
        // can be put in a datagram to anywhere.
        if parsed.dst_port == 53
            && (protocol.starts_with("udp") || protocol.starts_with("tcp"))
            && dns::is_resolver(&parsed.dst)
        {
            if let Some(q) = dns::query_name(&pkt.data, parsed) {
                dst_host = q;
            }
        }
        crate::debug!(
            "new connection {} => {}:{} -> {} ({}):{} uid: {:?}, mark: {:x}",
            protocol,
            parsed.src_port,
            parsed.src,
            parsed.dst,
            dst_host,
            parsed.dst_port,
            pkt.uid,
            pkt.mark
        );

        let con = Connection {
            protocol,
            src_ip: parsed.src,
            src_port: parsed.src_port,
            dst_ip: parsed.dst,
            dst_port: parsed.dst_port,
            dst_host,
            user_id: -1,
            inode: -1,
            iface_in: pkt.iface_in,
            iface_out: pkt.iface_out,
            process: Arc::new(Process::empty(-1, "")),
        };
        con.find_process(pkt.uid, intercept_unknown)
    }

    /// Finds the process that sent the connection, and its user:
    /// `sender_uid` is the user of the sending socket, when the kernel
    /// gives it.
    fn find_process(mut self, sender_uid: Option<u32>, intercept_unknown: bool) -> Result<Connection, Unmatched> {
        let owner = procmon::ebpf::lookup(&self.protocol, &self.src_ip, self.src_port, &self.dst_ip, self.dst_port);
        let (pid, mut uid) = match &owner {
            Some(o) => {
                crate::debug!("[ebpf] PID found {} (uid {}, {:?})", o.pid, o.uid, o.image);
                (o.pid as i64, o.uid as i64)
            }
            None => self.find_socket_owner(sender_uid),
        };

        if let Some(sender_uid) = sender_uid {
            uid = sender_uid as i64;
        }
        self.user_id = uid;

        if pid == std::process::id() as i64 {
            self.process = Arc::new(Process::empty(pid, ""));
            return Ok(self);
        }

        let found = match &owner {
            Some(o) => procmon::find_owner(o, intercept_unknown),
            None => procmon::find_process(pid, intercept_unknown),
        };
        match found {
            Some(p) => {
                self.process = p;
                Ok(self)
            }
            None => {
                crate::debug!("Could not find process by its pid {} for: {}", pid, self);
                Err(Unmatched::NoProcess(Box::new(self), pid))
            }
        }
    }

    /// (pid, uid) of the socket of the connection, through its inode
    /// (sock_diag, /proc/net and /proc/<pid>/fd): -1 for what is not found,
    /// and the pid [`SEVERAL_SENDERS`] when several sockets could have sent
    /// it. `sender_uid` is the user of the sending socket, when the kernel
    /// gives it.
    fn find_socket_owner(&mut self, sender_uid: Option<u32>) -> (i64, i64) {
        use netlink::sock::Sender;
        let (inode, uid) = match netlink::sock::get_socket_info(
            &self.protocol,
            &self.src_ip,
            self.src_port,
            &self.dst_ip,
            self.dst_port,
            sender_uid,
        ) {
            Sender::Found { uid, inode } => (inode, if uid == u32::MAX { -1 } else { uid as i64 }),
            Sender::Several(n) => {
                crate::debug!(
                    "{} sockets could have sent {} {}:{} -> {}:{}: its process is unknown",
                    n,
                    self.protocol,
                    self.src_ip,
                    self.src_port,
                    self.dst_ip,
                    self.dst_port
                );
                return (SEVERAL_SENDERS, -1);
            }
            Sender::NotFound => {
                // (the connected socket of that 4-tuple, of the sender's user)
                match netstat::find_entry(&self.protocol, &self.src_ip, self.src_port, &self.dst_ip, self.dst_port)
                    .filter(|e| sender_uid.is_none_or(|u| e.user_id == i64::from(u)))
                {
                    Some(e) if e.inode > 0 => (e.inode as u32, e.user_id),
                    Some(e) => return (-1, e.user_id),
                    None => return (-1, -1),
                }
            }
        };
        let key = format!(
            "{}{}{}{}{}",
            inode, self.src_ip, self.src_port, self.dst_ip, self.dst_port
        );
        let pid = procmon::find::pid_from_inode(inode, &key);
        if pid != -1 {
            crate::debug!("PID found {} [{}]", pid, inode);
            self.inode = inode as i64;
        }
        (pid, uid)
    }

    pub fn to(&self) -> String {
        if self.dst_host.is_empty() {
            self.dst_ip.to_string()
        } else {
            format!("{} ({})", self.dst_host, self.dst_ip)
        }
    }

    pub fn serialize(&self) -> pb::Connection {
        let p = &self.process;
        pb::Connection {
            protocol: self.protocol.clone(),
            src_ip: self.src_ip.to_string(),
            src_port: self.src_port as u32,
            dst_ip: self.dst_ip.to_string(),
            dst_host: self.dst_host.clone(),
            dst_port: self.dst_port as u32,
            user_id: self.user_id as u32,
            process_id: p.pid as u32,
            process_path: p.path.clone(),
            process_cwd: p.cwd.clone(),
            process_args: p.args.clone(),
            process_env: p.env.clone(),
            process_checksums: p.checksums.read().clone(),
            process_tree: p.tree_pb(),
        }
    }
}

impl fmt::Display for Connection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{} ({}) -> {}:{} (proto:{} uid:{})",
            self.process.path,
            self.process.pid,
            self.to(),
            self.dst_port,
            self.protocol,
            self.user_id
        )
    }
}

/// Warnings about connections of unknown processes, which get the default
/// action without anyone being asked: one per destination per minute, and
/// so many a minute at most (a flood of them is no flood of the log).
#[derive(Default)]
struct Warnings {
    /// When each destination was last told about.
    told: HashMap<String, Instant>,
    /// Start of the current minute, and the warnings in it.
    minute: Option<Instant>,
    count: u32,
    /// Connections not told about since the last warning.
    untold: u64,
}

const WARNING_PERIOD: Duration = Duration::from_secs(60);
const WARNINGS_PER_PERIOD: u32 = 20;

impl Warnings {
    /// Whether to tell about a connection to `dest` now, with how many were
    /// not told about before it.
    fn tell(&mut self, dest: &str, now: Instant) -> Option<u64> {
        if self.minute.is_none_or(|m| now.duration_since(m) >= WARNING_PERIOD) {
            self.minute = Some(now);
            self.count = 0;
        }
        let recent = self
            .told
            .get(dest)
            .is_some_and(|t| now.duration_since(*t) < WARNING_PERIOD);
        if recent || self.count >= WARNINGS_PER_PERIOD {
            self.untold += 1;
            return None;
        }
        self.told.retain(|_, t| now.duration_since(*t) < WARNING_PERIOD);
        self.told.insert(dest.to_string(), now);
        self.count += 1;
        Some(std::mem::take(&mut self.untold))
    }
}

static WARNINGS: std::sync::LazyLock<Mutex<Warnings>> = std::sync::LazyLock::new(Mutex::default);

/// Logs that `con`, whose process was not found (`pid` from
/// [`Unmatched::NoProcess`]), got the default `action`.
pub fn warn_unknown(con: &Connection, pid: i64, action: &str) {
    let dest = format!("{} {}:{}", con.protocol, con.to(), con.dst_port);
    let Some(untold) = WARNINGS.lock().tell(&dest, Instant::now()) else {
        return;
    };
    let why = if pid == SEVERAL_SENDERS {
        "several sockets share its port (SO_REUSEADDR), which one sent it is not known".to_string()
    } else if pid < 0 {
        "no process had its socket (closed already, or not sent from one)".to_string()
    } else {
        format!("its process {pid} had exited, or run another program, before it could be read")
    };
    let more = match untold {
        0 => String::new(),
        n => format!(" ({n} more connection(s) of unknown processes since the last warning)"),
    };
    crate::warning!(
        "Connection of an unknown process, {} from port {} (uid {}): {}; default action: {}{}",
        dest,
        con.src_port,
        con.user_id,
        why,
        action,
        more
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn warnings_are_limited() {
        let mut w = Warnings::default();
        let t0 = Instant::now();
        let at = |s: u64| t0 + Duration::from_secs(s);
        assert_eq!(w.tell("udp 1.1.1.1:53", at(0)), Some(0));
        assert_eq!(
            w.tell("udp 1.1.1.1:53", at(1)),
            None,
            "the same destination, within the minute"
        );
        assert_eq!(
            w.tell("udp 9.9.9.9:53", at(2)),
            Some(1),
            "another one, and the one not told"
        );
        assert_eq!(w.tell("udp 1.1.1.1:53", at(61)), Some(0), "a minute later");
        // so many destinations a minute at most
        for i in 0..WARNINGS_PER_PERIOD - 1 {
            assert!(w.tell(&format!("tcp 10.0.0.{i}:443"), at(62)).is_some());
        }
        assert_eq!(w.tell("tcp 10.0.1.1:443", at(63)), None);
        assert_eq!(w.tell("tcp 10.0.1.2:443", at(64)), None);
        assert_eq!(
            w.tell("tcp 10.0.1.1:443", at(122)),
            Some(2),
            "the next minute: with the two not told"
        );
        assert!(w.told.len() <= WARNINGS_PER_PERIOD as usize, "{}", w.told.len());
    }
}
