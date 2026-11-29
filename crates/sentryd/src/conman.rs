//! Connection model: decoded packet + owning process (port of `daemon/conman`).

use crate::netfilter::Packet;
use crate::packet::ParsedPacket;
use crate::procmon::{self, Process};
use crate::{dns, netlink, netstat};
use sentry_proto::protocol as pb;
use std::fmt;
use std::net::IpAddr;
use std::sync::Arc;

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
    /// Returns `None` when the packet is not an outgoing connection we handle
    /// or when its process can't be found.
    pub fn parse(pkt: &Packet, parsed: &ParsedPacket, intercept_unknown: bool) -> Option<Connection> {
        if parsed.version == 6 && !crate::core::ipv6_enabled() {
            return None;
        }
        let protocol = parsed.proto_name()?;
        let mut dst_host = dns::host_or(&parsed.dst, "");
        if parsed.dst_port == 53 && (protocol.starts_with("udp") || protocol.starts_with("tcp")) {
            if let Some(q) = dns::questions(&pkt.data, parsed).pop() {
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

        let mut con = Connection {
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

        let owner = procmon::ebpf::lookup(&con.protocol, &con.src_ip, con.src_port, &con.dst_ip, con.dst_port);
        let (pid, mut uid) = match &owner {
            Some(o) => {
                crate::debug!("[ebpf] PID found {} (uid {}, {:?})", o.pid, o.uid, o.image);
                (o.pid as i64, o.uid as i64)
            }
            None => con.find_socket_owner(),
        };

        if let Some(pkt_uid) = pkt.uid {
            uid = pkt_uid as i64;
        }
        con.user_id = uid;

        if pid == std::process::id() as i64 {
            con.process = Arc::new(Process::empty(pid, ""));
            return Some(con);
        }

        let found = match &owner {
            Some(o) => procmon::find_owner(o, intercept_unknown),
            None => procmon::find_process(pid, intercept_unknown),
        };
        match found {
            Some(p) => {
                con.process = p;
                Some(con)
            }
            None => {
                crate::debug!("Could not find process by its pid {} for: {}", pid, con);
                None
            }
        }
    }

    /// (pid, uid) of the socket of the connection, through its inode
    /// (sock_diag, /proc/net and /proc/<pid>/fd): -1 for what is not found.
    fn find_socket_owner(&mut self) -> (i64, i64) {
        let (uid, mut inodes) =
            netlink::sock::get_socket_info(&self.protocol, &self.src_ip, self.src_port, &self.dst_ip, self.dst_port);
        let mut uid = uid;
        if inodes.is_empty() {
            if let Some(e) =
                netstat::find_entry(&self.protocol, &self.src_ip, self.src_port, &self.dst_ip, self.dst_port)
            {
                if e.inode > 0 {
                    inodes.insert(0, e.inode as u32);
                }
                if uid < 0 {
                    uid = e.user_id;
                }
            }
        }
        for inode in inodes {
            let key = format!(
                "{}{}{}{}{}",
                inode, self.src_ip, self.src_port, self.dst_ip, self.dst_port
            );
            let pid = procmon::find::pid_from_inode(inode, &key);
            if pid != -1 {
                crate::debug!("PID found {} [{}]", pid, inode);
                self.inode = inode as i64;
                return (pid, uid);
            }
        }
        (-1, uid)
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
