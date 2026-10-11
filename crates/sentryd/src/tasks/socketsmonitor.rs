//! Dumps the sockets of the system at regular intervals (port of
//! `tasks/socketsmonitor`), in the JSON format the GUI's netstat tab reads:
//! `{"Table": [{"Socket": {...}, "Iface": "", "PID": 1, "Mark": 0, "Proto": 6}], "Processes": {"1": {...}}}`.

use super::pidmonitor::{self, socket_inode, ProcessInfo};
use super::{interval_param, periodic, to_json, Task, TaskContext, TaskFuture};
use crate::netlink::sock::{self, Socket};
use crate::procmon;
use serde::Serialize;
use serde_json::Value;
use std::collections::{BTreeMap, HashMap};
use std::time::Duration;

pub const NAME: &str = "sockets-monitor";

/// Filter value matching any state, protocol or family.
pub const ANY: u8 = 0;

/// Protocol / family combinations dumped through sock_diag.
const OPTIONS: [(i32, i32); 16] = [
    (libc::IPPROTO_DCCP, libc::AF_INET),
    (libc::IPPROTO_DCCP, libc::AF_INET6),
    (libc::IPPROTO_ICMPV6, libc::AF_INET6),
    (libc::IPPROTO_ICMP, libc::AF_INET),
    (libc::IPPROTO_IGMP, libc::AF_INET),
    (libc::IPPROTO_IGMP, libc::AF_INET6),
    (libc::IPPROTO_RAW, libc::AF_INET),
    (libc::IPPROTO_RAW, libc::AF_INET6),
    (libc::IPPROTO_SCTP, libc::AF_INET),
    (libc::IPPROTO_SCTP, libc::AF_INET6),
    (libc::IPPROTO_TCP, libc::AF_INET),
    (libc::IPPROTO_TCP, libc::AF_INET6),
    (libc::IPPROTO_UDP, libc::AF_INET),
    (libc::IPPROTO_UDP, libc::AF_INET6),
    (libc::IPPROTO_UDPLITE, libc::AF_INET),
    (libc::IPPROTO_UDPLITE, libc::AF_INET6),
];

/// `{"interval": "5s", "state": 0, "proto": 0, "family": 0}`, 0 meaning any.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Config {
    pub interval: Duration,
    pub state: u8,
    pub proto: u8,
    pub family: u8,
}

fn u8_param(data: &Value, key: &str) -> anyhow::Result<u8> {
    let Some(v) = data.get(key).filter(|v| !v.is_null()) else {
        return Ok(ANY);
    };
    v.as_u64()
        .or_else(|| v.as_f64().filter(|f| *f >= 0.0 && f.fract() == 0.0).map(|f| f as u64))
        .or_else(|| v.as_str()?.trim().parse().ok())
        .and_then(|n| u8::try_from(n).ok())
        .ok_or_else(|| anyhow::anyhow!("[sockmon] invalid {key}: {v}"))
}

impl Config {
    pub fn from_data(data: &Value) -> anyhow::Result<Config> {
        Ok(Config {
            interval: interval_param(data)?,
            state: u8_param(data, "state")?,
            proto: u8_param(data, "proto")?,
            family: u8_param(data, "family")?,
        })
    }
}

fn exclude(expected: u8, what: u8) -> bool {
    expected > ANY && expected != what
}

#[derive(Debug, Default, Serialize)]
#[serde(rename_all = "PascalCase")]
pub struct SocketId {
    pub source: String,
    pub destination: String,
    pub cookie: [u32; 2],
    pub interface: u32,
    pub source_port: u16,
    pub destination_port: u16,
}

/// Upstream's `netlink.Socket`.
#[derive(Debug, Default, Serialize)]
#[serde(rename_all = "PascalCase")]
pub struct SocketInfo {
    #[serde(rename = "ID")]
    pub id: SocketId,
    pub expires: u32,
    pub r_queue: u32,
    pub w_queue: u32,
    #[serde(rename = "UID")]
    pub uid: u32,
    #[serde(rename = "INode")]
    pub inode: u32,
    pub family: u8,
    pub state: u8,
    pub timer: u8,
    pub retrans: u8,
}

impl From<&Socket> for SocketInfo {
    fn from(s: &Socket) -> Self {
        SocketInfo {
            id: SocketId {
                source: s.src.to_string(),
                destination: s.dst.to_string(),
                cookie: s.cookie,
                interface: s.interface,
                source_port: s.src_port,
                destination_port: s.dst_port,
            },
            uid: s.uid,
            inode: s.inode,
            family: s.family,
            state: s.state,
            ..Default::default()
        }
    }
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "PascalCase")]
pub struct SocketEntry {
    pub socket: SocketInfo,
    pub iface: String,
    /// -1 when the owner is unknown.
    #[serde(rename = "PID")]
    pub pid: i64,
    pub mark: u32,
    pub proto: u16,
}

#[derive(Debug, Default, Serialize)]
#[serde(rename_all = "PascalCase")]
pub struct SocketsTable {
    pub table: Vec<SocketEntry>,
    pub processes: BTreeMap<i64, ProcessInfo>,
}

pub struct SocketsMonitor {
    pub config: Config,
}

impl SocketsMonitor {
    pub fn from_data(data: &Value) -> anyhow::Result<Self> {
        Ok(SocketsMonitor {
            config: Config::from_data(data)?,
        })
    }
}

impl Task for SocketsMonitor {
    fn run(self: Box<Self>, ctx: TaskContext) -> TaskFuture {
        Box::pin(async move {
            let cfg = self.config;
            periodic(&ctx, cfg.interval, false, move || to_json(&dump_sockets(&cfg))).await;
            crate::debug!("[tasks.SocketsMonitor] stopped");
        })
    }
}

/// Dumps the sockets matching `cfg` along with their owners (blocking).
pub fn dump_sockets(cfg: &Config) -> SocketsTable {
    let mut socks: Vec<(u16, SocketInfo)> = Vec::new();
    for (proto, fam) in OPTIONS.map(|(p, f)| (p as u8, f as u8)) {
        if exclude(cfg.family, fam) || exclude(cfg.proto, proto) {
            continue;
        }
        match sock::dump(fam, proto) {
            Ok(list) => socks.extend(
                list.iter()
                    .filter(|s| !exclude(cfg.state, s.state))
                    .map(|s| (proto as u16, SocketInfo::from(s))),
            ),
            Err(e) => crate::debug!("[sockmon] fam: {}, proto: {}, error: {}", fam, proto, e),
        }
    }
    // Packet sockets have an ethertype, not an IP protocol: the RAW
    // protocol filter selects them.
    if !exclude(cfg.family, libc::AF_PACKET as u8) && !exclude(cfg.proto, libc::IPPROTO_RAW as u8) {
        if let Ok(data) = std::fs::read_to_string("/proc/net/packet") {
            socks.extend(
                parse_packet(&data)
                    .into_iter()
                    .filter(|(_, s)| !exclude(cfg.state, s.state)),
            );
        }
    }

    let owners = socket_owners();
    let mut ifaces: HashMap<u32, String> = HashMap::new();
    let mut table = SocketsTable::default();
    for (proto, socket) in socks {
        let pid = owners.get(&socket.inode).copied().unwrap_or(-1);
        if pid != -1 && !table.processes.contains_key(&pid) {
            if let Some(p) = process_info(pid) {
                table.processes.insert(pid, p);
            }
        }
        let iface = ifaces
            .entry(socket.id.interface)
            .or_insert_with(|| iface_name(socket.id.interface))
            .clone();
        table.table.push(SocketEntry {
            socket,
            iface,
            pid,
            mark: 0,
            proto,
        });
    }
    table
}

/// AF_PACKET sockets from /proc/net/packet:
/// `sk RefCnt Type Proto Iface R Rmem User Inode`. The protocol is the
/// socket's ethertype (hexadecimal, host order, e.g. 3 for ETH_P_ALL), as
/// upstream's netlink dump reports it.
fn parse_packet(data: &str) -> Vec<(u16, SocketInfo)> {
    data.lines()
        .skip(1)
        .filter_map(|l| {
            let f: Vec<&str> = l.split_whitespace().collect();
            let proto = u16::from_str_radix(f.get(3)?, 16).ok()?;
            let info = SocketInfo {
                id: SocketId {
                    interface: f.get(4)?.parse().ok()?,
                    ..Default::default()
                },
                uid: f.get(7)?.parse().ok()?,
                inode: f.get(8)?.parse().ok()?,
                family: libc::AF_PACKET as u8,
                ..Default::default()
            };
            Some((proto, info))
        })
        .collect()
}

/// Socket inode -> owner pid, scanning every /proc/<pid>/fd once.
fn socket_owners() -> HashMap<u32, i64> {
    let mut owners = HashMap::new();
    let Ok(procs) = std::fs::read_dir("/proc") else {
        return owners;
    };
    for pid in procs
        .flatten()
        .filter_map(|e| e.file_name().to_str()?.parse::<i64>().ok())
    {
        let Ok(fds) = std::fs::read_dir(format!("/proc/{pid}/fd")) else {
            continue;
        };
        for fd in fds.flatten() {
            if let Some(inode) = std::fs::read_link(fd.path())
                .ok()
                .and_then(|l| socket_inode(&l.to_string_lossy()))
            {
                owners.entry(inode).or_insert(pid);
            }
        }
    }
    owners
}

fn process_info(pid: i64) -> Option<ProcessInfo> {
    // procmon doesn't inspect the daemon itself.
    if pid == std::process::id() as i64 {
        return pidmonitor::load(pid).ok().map(|p| ProcessInfo::from_process(&p));
    }
    procmon::find_process(pid, false).map(|p| ProcessInfo::from_process(&p))
}

fn iface_name(index: u32) -> String {
    if index == 0 {
        return String::new();
    }
    let mut buf = [0 as libc::c_char; libc::IF_NAMESIZE];
    // SAFETY: buf is IF_NAMESIZE bytes long, as if_indextoname requires, and
    // is NUL-terminated on success.
    unsafe {
        if libc::if_indextoname(index, buf.as_mut_ptr()).is_null() {
            return String::new();
        }
        std::ffi::CStr::from_ptr(buf.as_ptr()).to_string_lossy().into_owned()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tasks::{from_notification, TaskManager, TaskOutput};
    use serde_json::json;
    use tokio::time::timeout;

    #[test]
    fn config() {
        let data = json!({"interval": "10s", "state": 10, "proto": 6, "family": 2});
        let cfg = Config::from_data(&data).unwrap();
        assert_eq!(
            cfg,
            Config {
                interval: Duration::from_secs(10),
                state: 10,
                proto: 6,
                family: 2
            }
        );
        let cfg = Config::from_data(&json!({})).unwrap();
        assert_eq!(
            cfg,
            Config {
                interval: Duration::from_secs(5),
                state: ANY,
                proto: ANY,
                family: ANY
            }
        );
        let cfg = Config::from_data(&json!({"state": "1", "proto": 17.0, "family": null})).unwrap();
        assert_eq!((cfg.state, cfg.proto, cfg.family), (1, 17, ANY));
        assert!(Config::from_data(&json!({"state": 300})).is_err());
        assert!(Config::from_data(&json!({"proto": -1})).is_err());
        assert!(Config::from_data(&json!({"family": "inet"})).is_err());
        assert!(Config::from_data(&json!({"interval": "often"})).is_err());

        assert!(exclude(6, 17) && !exclude(6, 6) && !exclude(ANY, 17));
        let (key, _) = from_notification(NAME, &data).unwrap();
        assert_eq!(key, "sockets-monitor");
    }

    #[test]
    fn packet_sockets() {
        let raw = "sk               RefCnt Type Proto  Iface R Rmem   User   Inode\n\
                   ffff90b72f893800 3      3    0003   3     1 0      1000   257944535\n\
                   ffff90b72f893c00 3      2    88cc   2     1 0      0      257944536\n";
        let socks = parse_packet(raw);
        assert_eq!(socks.len(), 2);
        let (proto, s) = &socks[0];
        // ETH_P_ALL
        assert_eq!((*proto, s.id.interface, s.uid, s.inode), (3, 3, 1000, 257944535));
        // ETH_P_LLDP
        assert_eq!(socks[1].0, 0x88cc);
        assert_eq!(s.family, libc::AF_PACKET as u8);
    }

    #[test]
    fn dumps_own_listener() {
        if sock::dump(libc::AF_INET as u8, libc::IPPROTO_TCP as u8).is_err() {
            eprintln!("sock_diag not permitted here, skipping");
            return;
        }
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let cfg = Config {
            interval: Duration::from_secs(1),
            state: 10,
            proto: 6,
            family: 2,
        };
        let table = dump_sockets(&cfg);
        assert!(table
            .table
            .iter()
            .all(|e| e.socket.state == 10 && e.proto == 6 && e.socket.family == 2));
        let me = std::process::id() as i64;
        let entry = table
            .table
            .iter()
            .find(|e| e.socket.id.source_port == port)
            .expect("listener not found");
        assert_eq!(entry.pid, me);
        assert_eq!(entry.iface, "");
        assert!(table.processes[&me].path.starts_with('/'));

        let v: Value = serde_json::from_str(&to_json(&table).unwrap()).unwrap();
        let row = v["Table"]
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["Socket"]["ID"]["SourcePort"] == json!(port))
            .unwrap();
        assert_eq!(row["Socket"]["ID"]["Source"], "127.0.0.1");
        assert_eq!(row["Socket"]["ID"]["Destination"], "0.0.0.0");
        assert_eq!(row["Socket"]["ID"]["Cookie"].as_array().unwrap().len(), 2);
        for k in [
            "Expires", "RQueue", "WQueue", "UID", "INode", "Family", "State", "Timer", "Retrans",
        ] {
            assert!(row["Socket"][k].is_number(), "missing key {k}");
        }
        assert_eq!(
            (row["PID"].as_i64(), row["Proto"].as_u64(), row["Mark"].as_u64()),
            (Some(me), Some(6), Some(0))
        );
        let proc = &v["Processes"][me.to_string()];
        assert!(proc["Path"].is_string() && proc["Comm"].is_string());
    }

    #[tokio::test]
    async fn reports_tables() {
        let (key, task) = from_notification(NAME, &json!({"interval": "50ms", "proto": 6})).unwrap();
        let mgr = TaskManager::new();
        let mut rx = mgr.add_task(key, task, true).unwrap();
        let Some(TaskOutput::Data(raw)) = timeout(Duration::from_secs(10), rx.recv()).await.unwrap() else {
            panic!("data expected");
        };
        let v: Value = serde_json::from_str(&raw).unwrap();
        assert!(v["Table"].is_array() && v["Processes"].is_object());
        mgr.stop_all();
        timeout(Duration::from_secs(10), async { while rx.recv().await.is_some() {} })
            .await
            .unwrap();
    }
}
