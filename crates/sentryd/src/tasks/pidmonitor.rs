//! Reports the details of a process at regular intervals (port of
//! `tasks/pidmonitor`), as the JSON-serialized upstream `procmon.Process`
//! the GUI's process details dialog reads.

use super::{interval_param, periodic, str_param, to_json, Task, TaskContext, TaskFuture};
use crate::netlink::sock::{self, Socket};
use crate::procmon::{self, Process};
use serde::Serialize;
use serde_json::Value;
use std::collections::HashMap;
use std::sync::OnceLock;
use std::time::{Duration, SystemTime};

pub const NAME: &str = "pid-monitor";
pub const GONE: &str = "The process is no longer running";
const ZERO_TIME: &str = "0001-01-01T00:00:00Z";

pub fn key(pid: i64) -> String {
    format!("{NAME}-{pid}")
}

pub(crate) fn parse_pid(data: &Value) -> anyhow::Result<i64> {
    let raw = str_param(data, "pid").ok_or_else(|| anyhow::anyhow!("[pidmon] pid expected: {data}"))?;
    raw.trim()
        .parse::<i64>()
        .ok()
        .filter(|p| *p > 0)
        .ok_or_else(|| anyhow::anyhow!("[pidmon] invalid pid: {raw}"))
}

pub struct PidMonitor {
    pub pid: i64,
    pub interval: Duration,
}

impl PidMonitor {
    /// From the notification data: `{"interval": "5s", "pid": "1234"}`.
    pub fn from_data(data: &Value) -> anyhow::Result<Self> {
        let pid = parse_pid(data)?;
        if !crate::core::exists(format!("/proc/{pid}")) {
            anyhow::bail!(GONE);
        }
        Ok(PidMonitor {
            pid,
            interval: interval_param(data)?,
        })
    }

    pub fn key(&self) -> String {
        key(self.pid)
    }
}

impl Task for PidMonitor {
    fn run(self: Box<Self>, ctx: TaskContext) -> TaskFuture {
        Box::pin(async move {
            let pid = self.pid;
            let mut proc: Option<Process> = None;
            periodic(&ctx, self.interval, true, move || {
                let p = match proc.take() {
                    Some(p) => p,
                    None => load(pid)?,
                };
                if !alive(pid, p.start_time) {
                    return Err(GONE.into());
                }
                let json = snapshot(&p);
                proc = Some(p);
                json
            })
            .await;
            crate::debug!("[tasks.PIDMonitor] stopped ({})", pid);
        })
    }
}

/// Reads the details of `pid` that don't change over time.
pub(crate) fn load(pid: i64) -> Result<Process, String> {
    let (ppid, start_time) = procmon::read_stat(pid).ok_or(GONE)?;
    let mut p = Process::empty(pid, "");
    p.ppid = ppid;
    p.start_time = start_time;
    p.read_comm();
    p.read_cmdline();
    p.read_path();
    p.read_cwd();
    p.read_env();
    p.build_tree();
    if let Some(uid) = std::fs::read_to_string(format!("/proc/{pid}/status"))
        .ok()
        .and_then(|s| status_uid(&s))
    {
        p.uid = uid;
    }
    if let Some(cached) = procmon::cache::get(pid) {
        *p.checksums.write() = cached.checksums.read().clone();
    }
    Ok(p)
}

/// Whether `pid` is still the process started at `start` (and not a zombie).
fn alive(pid: i64, start: u64) -> bool {
    let Ok(stat) = std::fs::read_to_string(format!("/proc/{pid}/stat")) else {
        return false;
    };
    let fields: Vec<&str> = stat
        .rsplit_once(')')
        .map(|(_, r)| r.split_whitespace().collect())
        .unwrap_or_default();
    fields.first().is_some_and(|s| *s != "Z" && *s != "X") && fields.get(19).and_then(|s| s.parse().ok()) == Some(start)
}

fn snapshot(p: &Process) -> Result<String, String> {
    let mut info = ProcessInfo::from_process(p);
    info.env = read_env(p.pid);
    info.read_extra(p);
    to_json(&info)
}

fn read_env(pid: i64) -> HashMap<String, String> {
    let mut p = Process::empty(pid, "");
    p.read_env();
    p.env
}

fn status_uid(status: &str) -> Option<i64> {
    status
        .lines()
        .find_map(|l| l.strip_prefix("Uid:"))?
        .split_whitespace()
        .next()?
        .parse()
        .ok()
}

pub(crate) fn socket_inode(link: &str) -> Option<u32> {
    link.strip_prefix("socket:[")?.strip_suffix(']')?.parse().ok()
}

fn page_size() -> i64 {
    // SAFETY: sysconf has no preconditions.
    (unsafe { libc::sysconf(libc::_SC_PAGESIZE) }).max(1) as i64
}

/// Process start time (clock ticks since boot) as unix nanoseconds.
fn start_time_nanos(ticks: u64) -> i64 {
    static BOOT: OnceLock<(i64, i64)> = OnceLock::new();
    let (btime, hz) = *BOOT.get_or_init(|| {
        let btime = std::fs::read_to_string("/proc/stat")
            .ok()
            .and_then(|s| s.lines().find_map(|l| l.strip_prefix("btime ")?.trim().parse().ok()))
            .unwrap_or(0);
        // SAFETY: sysconf has no preconditions.
        (btime, (unsafe { libc::sysconf(libc::_SC_CLK_TCK) }).max(1) as i64)
    });
    btime * 1_000_000_000 + ticks as i64 * (1_000_000_000 / hz)
}

/// Memory usage in bytes, from /proc/<pid>/statm.
#[derive(Debug, Default, Serialize)]
#[serde(rename_all = "PascalCase")]
pub struct Statm {
    pub size: i64,
    pub resident: i64,
    pub shared: i64,
    pub text: i64,
    pub lib: i64,
    pub data: i64,
    pub dt: i64,
}

impl Statm {
    fn parse(statm: &str) -> Statm {
        let page = page_size();
        let v: Vec<i64> = statm
            .split_whitespace()
            .map(|f| f.parse::<i64>().unwrap_or(0) * page)
            .collect();
        let f = |i: usize| v.get(i).copied().unwrap_or(0);
        Statm {
            size: f(0),
            resident: f(1),
            shared: f(2),
            text: f(3),
            lib: f(4),
            data: f(5),
            dt: f(6),
        }
    }
}

#[derive(Debug, Default, Serialize)]
#[serde(rename_all = "PascalCase")]
pub struct IoStats {
    pub r_char: u64,
    pub w_char: u64,
    pub syscall_read: u64,
    pub syscall_write: u64,
    pub read_bytes: u64,
    pub write_bytes: u64,
}

#[derive(Debug, Default, Serialize)]
#[serde(rename_all = "PascalCase")]
pub struct NetStats {
    pub read_bytes: u64,
    pub write_bytes: u64,
}

#[derive(Debug, Serialize)]
pub struct TreeItem {
    pub key: String,
    pub value: u32,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "PascalCase")]
pub struct Descriptor {
    pub mod_time: String,
    pub name: String,
    pub sym_link: String,
    pub size: i64,
}

/// Upstream's `procmon.Process` as serialized to JSON (minus `Parent`).
#[derive(Debug, Default, Serialize)]
#[serde(rename_all = "PascalCase")]
pub struct ProcessInfo {
    pub statm: Statm,
    #[serde(rename = "IOStats")]
    pub io_stats: IoStats,
    pub net_stats: NetStats,
    pub env: HashMap<String, String>,
    pub checksums: HashMap<String, String>,
    pub status: String,
    pub stat: String,
    pub stack: String,
    pub maps: String,
    pub comm: String,
    pub path: String,
    pub root: String,
    pub real_path: String,
    #[serde(rename = "CWD")]
    pub cwd: String,
    pub tree: Vec<TreeItem>,
    pub descriptors: Vec<Descriptor>,
    pub args: Vec<String>,
    pub starttime: i64,
    #[serde(rename = "ID")]
    pub id: i64,
    #[serde(rename = "PPID")]
    pub ppid: i64,
    #[serde(rename = "UID")]
    pub uid: i64,
}

impl ProcessInfo {
    pub fn from_process(p: &Process) -> ProcessInfo {
        ProcessInfo {
            env: p.env.clone(),
            checksums: p.checksums.read().clone(),
            comm: p.comm.clone(),
            path: p.path.clone(),
            root: p.root.clone(),
            real_path: p.real_path.clone(),
            cwd: p.cwd.clone(),
            tree: p
                .tree
                .iter()
                .map(|(key, value)| TreeItem {
                    key: key.clone(),
                    value: *value,
                })
                .collect(),
            args: p.args.clone(),
            starttime: start_time_nanos(p.start_time),
            id: p.pid,
            ppid: p.ppid,
            uid: p.uid,
            ..Default::default()
        }
    }

    /// Reads the details that change over time (upstream's GetExtraInfo).
    pub fn read_extra(&mut self, p: &Process) {
        let read = |f: &str| std::fs::read_to_string(format!("/proc/{}/{f}", p.pid)).unwrap_or_default();
        self.status = read("status");
        self.stat = read("stat");
        self.stack = read("stack");
        self.maps = read("maps");
        self.statm = Statm::parse(&read("statm"));
        if let Some(uid) = status_uid(&self.status) {
            self.uid = uid;
        }
        let io = p.io_stats();
        self.io_stats = IoStats {
            r_char: io.rchar,
            w_char: io.wchar,
            syscall_read: io.syscr,
            syscall_write: io.syscw,
            read_bytes: io.read_bytes,
            write_bytes: io.write_bytes,
        };
        self.descriptors = read_descriptors(p.pid);
    }
}

fn format_time(t: SystemTime) -> String {
    chrono::DateTime::<chrono::Local>::from(t).to_rfc3339_opts(chrono::SecondsFormat::AutoSi, true)
}

fn inet_sockets() -> HashMap<u32, Socket> {
    let mut socks = HashMap::new();
    for fam in [libc::AF_INET, libc::AF_INET6] {
        for proto in [libc::IPPROTO_TCP, libc::IPPROTO_UDP] {
            if let Ok(list) = sock::dump(fam as u8, proto as u8) {
                socks.extend(list.into_iter().map(|s| (s.inode, s)));
            }
        }
    }
    socks
}

fn read_descriptors(pid: i64) -> Vec<Descriptor> {
    let Ok(dir) = std::fs::read_dir(format!("/proc/{pid}/fd")) else {
        return Vec::new();
    };
    let mut fds: Vec<(String, String)> = dir
        .flatten()
        .filter_map(|e| {
            let link = std::fs::read_link(e.path()).ok()?;
            Some((
                e.file_name().to_string_lossy().into_owned(),
                link.to_string_lossy().into_owned(),
            ))
        })
        .collect();
    fds.sort_by_key(|(name, _)| name.parse::<u64>().unwrap_or(u64::MAX));
    let sockets = if fds.iter().any(|(_, l)| socket_inode(l).is_some()) {
        inet_sockets()
    } else {
        HashMap::new()
    };
    fds.into_iter()
        .map(|(name, link)| {
            let meta = link
                .starts_with('/')
                .then(|| std::fs::symlink_metadata(&link).ok())
                .flatten();
            let size = meta.as_ref().map_or(0, |m| m.len() as i64);
            let mod_time = meta
                .and_then(|m| m.modified().ok())
                .map_or_else(|| ZERO_TIME.to_string(), format_time);
            let sym_link = match socket_inode(&link).and_then(|ino| Some((ino, sockets.get(&ino)?))) {
                Some((ino, s)) => format!(
                    "socket:[{ino}] - {}:{} -> {}:{}, state: {}",
                    s.src_port,
                    s.src,
                    crate::dns::host_or(&s.dst, &s.dst.to_string()),
                    s.dst_port,
                    sock::tcp_state_name(s.state)
                ),
                None => link,
            };
            Descriptor {
                mod_time,
                name,
                sym_link,
                size,
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tasks::{from_notification, TaskManager, TaskOutput};
    use serde_json::json;
    use tokio::time::timeout;

    const WAIT: Duration = Duration::from_secs(5);

    #[test]
    fn config() {
        let pid = std::process::id();
        let m = PidMonitor::from_data(&json!({"pid": pid.to_string(), "interval": "2s"})).unwrap();
        assert_eq!((m.pid, m.interval), (pid as i64, Duration::from_secs(2)));
        assert_eq!(m.key(), format!("pid-monitor-{pid}"));
        assert_eq!(
            PidMonitor::from_data(&json!({"pid": pid})).unwrap().interval,
            Duration::from_secs(5)
        );
        assert!(PidMonitor::from_data(&json!({"interval": "5s"})).is_err());
        assert!(PidMonitor::from_data(&json!({"pid": "-1"})).is_err());
        assert!(PidMonitor::from_data(&json!({"pid": pid.to_string(), "interval": "x"})).is_err());

        let mut child = std::process::Command::new("true").spawn().unwrap();
        let dead = child.id();
        child.wait().unwrap();
        let err = PidMonitor::from_data(&json!({"pid": dead.to_string()})).err().unwrap();
        assert_eq!(err.to_string(), GONE);
    }

    #[test]
    fn parsers() {
        assert_eq!(status_uid("Name:\tx\nUid:\t1000\t1000\t1000\t1000\n"), Some(1000));
        assert_eq!(socket_inode("socket:[12345]"), Some(12345));
        assert_eq!(socket_inode("/dev/null"), None);
        let page = page_size();
        let s = Statm::parse("10 5 2 1 0 3 0\n");
        assert_eq!(
            (s.size, s.resident, s.shared, s.text, s.data),
            (10 * page, 5 * page, 2 * page, page, 3 * page)
        );
    }

    #[tokio::test]
    async fn reports_own_process() {
        let pid = std::process::id();
        let (key, task) = from_notification(NAME, &json!({"pid": pid.to_string(), "interval": "50ms"})).unwrap();
        let mgr = TaskManager::new();
        let mut rx = mgr.add_task(key.clone(), task, true).unwrap();
        for _ in 0..2 {
            let Some(TaskOutput::Data(raw)) = timeout(WAIT, rx.recv()).await.unwrap() else {
                panic!("data expected");
            };
            let v: Value = serde_json::from_str(&raw).unwrap();
            for k in [
                "Statm",
                "IOStats",
                "NetStats",
                "Env",
                "Checksums",
                "Status",
                "Stat",
                "Stack",
                "Maps",
                "Comm",
                "Path",
                "Root",
                "RealPath",
                "CWD",
                "Tree",
                "Descriptors",
                "Args",
                "Starttime",
                "ID",
                "PPID",
                "UID",
            ] {
                assert!(v.get(k).is_some(), "missing key {k}");
            }
            assert_eq!(v["ID"], json!(pid));
            assert!(v["Path"].as_str().unwrap().starts_with('/'));
            assert!(!v["Args"].as_array().unwrap().is_empty());
            assert!(v["Status"].as_str().unwrap().contains("Uid:"));
            assert!(v["Statm"]["Size"].as_i64().unwrap() > 0);
            assert!(v["Statm"]["Resident"].as_i64().is_some());
            assert!(v["IOStats"]["RChar"].as_u64().is_some());
            assert!(v["IOStats"]["SyscallRead"].as_u64().is_some());
            assert_eq!(v["Tree"][0]["value"], json!(pid));
            assert!(v["Tree"][0]["key"].is_string());
            let fds = v["Descriptors"].as_array().unwrap();
            assert!(!fds.is_empty());
            for k in ["Name", "SymLink", "Size", "ModTime"] {
                assert!(fds[0].get(k).is_some(), "missing descriptor key {k}");
            }
        }
        assert!(mgr.remove_task(&key));
        timeout(WAIT, async { while rx.recv().await.is_some() {} })
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn stops_when_the_process_exits() {
        let mut child = std::process::Command::new("sleep").arg("0.3").spawn().unwrap();
        let pid = child.id();
        let reaper = std::thread::spawn(move || child.wait());
        let (key, task) = from_notification(NAME, &json!({"pid": pid.to_string(), "interval": "50ms"})).unwrap();
        let mgr = TaskManager::new();
        let mut rx = mgr.add_task(key.clone(), task, true).unwrap();
        let mut outputs = Vec::new();
        timeout(WAIT, async {
            while let Some(out) = rx.recv().await {
                outputs.push(out);
            }
        })
        .await
        .unwrap();
        reaper.join().unwrap().unwrap();
        assert!(matches!(outputs.first(), Some(TaskOutput::Data(_))));
        assert_eq!(outputs.last(), Some(&TaskOutput::Error(GONE.into())));
    }
}
