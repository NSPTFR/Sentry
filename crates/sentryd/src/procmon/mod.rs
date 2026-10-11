//! Process inspection through `/proc` (port of `daemon/procmon`).
//!
//! Only the `proc` monitor method is implemented: the connection's socket
//! inode is resolved through sock_diag / `/proc/net`, then matched against
//! `/proc/<pid>/fd/*`.

pub mod cache;
pub mod find;

use md5::Md5;
use parking_lot::RwLock;
use sentry_proto::protocol as pb;
use sha1::{Digest, Sha1};
use std::collections::HashMap;
use std::io::Read;
use std::sync::Arc;

pub const KERNEL_CONNECTION: &str = "Kernel connection";
pub const PROC_SELF_EXE: &str = "/proc/self/exe";
pub const HASH_MD5: &str = "process.hash.md5";
pub const HASH_SHA1: &str = "process.hash.sha1";

pub const METHOD_PROC: &str = "proc";
pub const METHOD_EBPF: &str = "ebpf";
pub const METHOD_AUDIT: &str = "audit";

static MONITOR_METHOD: RwLock<String> = RwLock::new(String::new());

pub fn monitor_method() -> String {
    let m = MONITOR_METHOD.read();
    if m.is_empty() {
        METHOD_PROC.to_string()
    } else {
        m.clone()
    }
}

/// Selects the process monitor method. Only `proc` is available in this
/// implementation; other values fall back to it with an error.
pub fn set_monitor_method(method: &str) -> Result<(), String> {
    *MONITOR_METHOD.write() = METHOD_PROC.to_string();
    if method.is_empty() || method == METHOD_PROC {
        return Ok(());
    }
    Err(format!(
        "process monitor method \"{method}\" is not supported by this daemon, using \"{METHOD_PROC}\""
    ))
}

#[derive(Debug, Default, Clone, Copy)]
pub struct IoStats {
    pub rchar: u64,
    pub wchar: u64,
    pub syscr: u64,
    pub syscw: u64,
    pub read_bytes: u64,
    pub write_bytes: u64,
}

#[derive(Debug, Default)]
pub struct Process {
    pub pid: i64,
    pub ppid: i64,
    pub uid: i64,
    pub comm: String,
    pub path: String,
    pub real_path: String,
    pub root: String,
    pub cwd: String,
    pub args: Vec<String>,
    pub env: HashMap<String, String>,
    /// `[(path, pid)]` from this process up to init.
    pub tree: Vec<(String, u32)>,
    /// Process start time (clock ticks since boot), used to detect PID reuse.
    pub start_time: u64,
    pub checksums: RwLock<HashMap<String, String>>,
}

fn proc_path(pid: i64, what: &str) -> String {
    format!("/proc/{pid}/{what}")
}

impl Process {
    pub fn empty(pid: i64, comm: &str) -> Process {
        Process {
            pid,
            comm: comm.to_string(),
            ..Default::default()
        }
    }

    /// Reads every detail about `pid` from /proc.
    pub fn from_pid(pid: i64) -> Result<Process, String> {
        let mut p = Process::empty(pid, "");
        p.read_details()?;
        Ok(p)
    }

    pub fn is_alive(&self) -> bool {
        crate::core::exists(proc_path(self.pid, ""))
    }

    pub fn read_details(&mut self) -> Result<(), String> {
        if self.pid == std::process::id() as i64 {
            return Ok(());
        }
        self.read_comm();
        if !self.is_alive() && self.comm.is_empty() {
            return Err("Unable to get process information".into());
        }
        self.read_stat();
        self.read_uid();
        self.read_cmdline();
        self.read_path();
        self.read_cwd();
        self.read_env();
        self.build_tree();
        Ok(())
    }

    pub fn read_comm(&mut self) {
        if self.comm.is_empty() {
            if let Ok(c) = std::fs::read_to_string(proc_path(self.pid, "comm")) {
                self.comm = c.trim().to_string();
            }
        }
    }

    /// Parses ppid and start time from /proc/<pid>/stat.
    pub fn read_stat(&mut self) {
        if let Some((ppid, start)) = read_stat(self.pid) {
            self.ppid = ppid;
            self.start_time = start;
        }
    }

    fn read_uid(&mut self) {
        if let Ok(status) = std::fs::read_to_string(proc_path(self.pid, "status")) {
            if let Some(line) = status.lines().find(|l| l.starts_with("Uid:")) {
                if let Some(uid) = line.split_whitespace().nth(1).and_then(|u| u.parse().ok()) {
                    self.uid = uid;
                }
            }
        }
    }

    pub fn read_cmdline(&mut self) {
        if !self.args.is_empty() {
            return;
        }
        if let Ok(data) = std::fs::read(proc_path(self.pid, "cmdline")) {
            self.args = data
                .split(|b| *b == 0)
                .map(|a| String::from_utf8_lossy(a).trim().to_string())
                .filter(|a| !a.is_empty())
                .collect();
        }
    }

    pub fn read_cwd(&mut self) {
        if self.cwd.is_empty() {
            if let Ok(l) = std::fs::read_link(proc_path(self.pid, "cwd")) {
                self.cwd = l.to_string_lossy().into_owned();
            }
        }
    }

    pub fn read_env(&mut self) {
        if let Ok(raw) = std::fs::read(proc_path(self.pid, "environ")) {
            self.env = raw
                .split(|b| *b == 0)
                .filter_map(|kv| {
                    let s = String::from_utf8_lossy(kv);
                    let (k, v) = s.split_once('=')?;
                    Some((k.to_string(), v.to_string()))
                })
                .collect();
        }
    }

    fn read_root(&mut self) {
        if self.root.is_empty() {
            self.root = std::fs::read_link(proc_path(self.pid, "root"))
                .map(|l| l.to_string_lossy().into_owned())
                .unwrap_or_else(|_| "/".into());
        }
    }

    pub fn read_path(&mut self) {
        if !self.path.is_empty() && self.path.starts_with('/') {
            return;
        }
        match std::fs::read_link(proc_path(self.pid, "exe")) {
            Ok(link) => self.set_path(&link.to_string_lossy()),
            Err(_) => {
                // Kernel threads have no exe link and empty maps.
                if std::fs::read(proc_path(self.pid, "maps"))
                    .map(|d| d.is_empty())
                    .unwrap_or(false)
                {
                    self.path = KERNEL_CONNECTION.into();
                    if self.args.is_empty() {
                        self.args.push(self.comm.clone());
                    }
                } else if self.path.is_empty() {
                    self.path = self.comm.clone();
                }
            }
        }
        if let Some(first) = self.args.first_mut() {
            if first == PROC_SELF_EXE {
                *first = self.path.clone();
            }
        }
    }

    pub fn set_path(&mut self, path: &str) {
        self.path = path.strip_suffix(" (deleted)").unwrap_or(path).to_string();
        self.read_root();
        self.real_path = format!("{}{}", proc_path(self.pid, "root"), self.path);
        if !crate::core::exists(&self.real_path) {
            self.real_path = self.path.clone();
        }
        if self.root != "/" && !self.path.starts_with(&self.root) {
            let chroot = format!("{}{}", self.root, self.path);
            if crate::core::exists(&chroot) {
                self.path = chroot;
            }
        }
    }

    /// Builds the process tree `[(path, pid)]` walking up the ppid chain.
    pub fn build_tree(&mut self) {
        let mut tree = vec![(self.path.clone(), self.pid as u32)];
        let mut ppid = self.ppid;
        let mut guard = 0;
        while ppid > 0 && guard < 64 {
            guard += 1;
            let path = cache::lookup_path(ppid).unwrap_or_else(|| {
                std::fs::read_link(proc_path(ppid, "exe"))
                    .map(|l| {
                        let s = l.to_string_lossy();
                        s.strip_suffix(" (deleted)").unwrap_or(&s).to_string()
                    })
                    .unwrap_or_else(|_| {
                        std::fs::read_to_string(proc_path(ppid, "comm"))
                            .map(|c| c.trim().to_string())
                            .unwrap_or_default()
                    })
            });
            tree.push((path, ppid as u32));
            if ppid == 1 {
                break;
            }
            ppid = read_stat(ppid).map(|(p, _)| p).unwrap_or(0);
        }
        self.tree = tree;
    }

    /// Paths of the ancestors of this process (closest first).
    pub fn parent_paths(&self) -> impl Iterator<Item = &str> {
        self.tree.iter().skip(1).map(|(p, _)| p.as_str())
    }

    pub fn checksum(&self, algo: &str) -> Option<String> {
        self.checksums.read().get(algo).cloned()
    }

    /// Computes the requested checksums of the process binary, if not done yet.
    pub fn compute_checksums(&self, algos: &[&str]) {
        if self.path.is_empty() || self.path == KERNEL_CONNECTION {
            return;
        }
        for algo in algos {
            if self.checksums.read().contains_key(*algo) {
                continue;
            }
            let candidates = [proc_path(self.pid, "exe"), self.real_path.clone(), self.path.clone()];
            for path in candidates.iter().filter(|p| !p.is_empty()) {
                if let Some(sum) = hash_file(path, algo) {
                    self.checksums.write().insert(algo.to_string(), sum);
                    break;
                }
            }
        }
    }

    pub fn io_stats(&self) -> IoStats {
        let mut s = IoStats::default();
        if let Ok(data) = std::fs::read_to_string(proc_path(self.pid, "io")) {
            for line in data.lines() {
                let mut it = line.split_whitespace();
                let (Some(k), Some(v)) = (it.next(), it.next().and_then(|v| v.parse().ok())) else {
                    continue;
                };
                match k {
                    "rchar:" => s.rchar = v,
                    "wchar:" => s.wchar = v,
                    "syscr:" => s.syscr = v,
                    "syscw:" => s.syscw = v,
                    "read_bytes:" => s.read_bytes = v,
                    "write_bytes:" => s.write_bytes = v,
                    _ => {}
                }
            }
        }
        s
    }

    pub fn tree_pb(&self) -> Vec<pb::StringInt> {
        self.tree
            .iter()
            .map(|(k, v)| pb::StringInt {
                key: k.clone(),
                value: *v,
            })
            .collect()
    }

    pub fn serialize(&self) -> pb::Process {
        let io = self.io_stats();
        pb::Process {
            pid: self.pid.max(0) as u64,
            ppid: self.ppid.max(0) as u64,
            uid: self.uid.max(0) as u64,
            comm: self.comm.clone(),
            path: self.path.clone(),
            args: self.args.clone(),
            env: self.env.clone(),
            cwd: self.cwd.clone(),
            checksums: self.checksums.read().clone(),
            io_reads: io.rchar,
            io_writes: io.wchar,
            net_reads: 0,
            net_writes: 0,
            process_tree: self.tree_pb(),
        }
    }
}

/// Returns (ppid, starttime) from /proc/<pid>/stat.
pub fn read_stat(pid: i64) -> Option<(i64, u64)> {
    let data = std::fs::read_to_string(proc_path(pid, "stat")).ok()?;
    // comm may contain spaces and parens: parse after the last ')'.
    let rest = &data[data.rfind(')')? + 1..];
    let fields: Vec<&str> = rest.split_whitespace().collect();
    // fields[0]=state, [1]=ppid, ..., [19]=starttime
    Some((fields.get(1)?.parse().ok()?, fields.get(19)?.parse().ok()?))
}

fn hash_file(path: &str, algo: &str) -> Option<String> {
    let mut f = std::fs::File::open(path).ok()?;
    let mut buf = vec![0u8; 64 * 1024];
    match algo {
        HASH_MD5 => {
            let mut h = Md5::new();
            loop {
                let n = f.read(&mut buf).ok()?;
                if n == 0 {
                    break;
                }
                h.update(&buf[..n]);
            }
            Some(hex::encode(h.finalize()))
        }
        HASH_SHA1 => {
            let mut h = Sha1::new();
            loop {
                let n = f.read(&mut buf).ok()?;
                if n == 0 {
                    break;
                }
                h.update(&buf[..n]);
            }
            Some(hex::encode(h.finalize()))
        }
        _ => None,
    }
}

/// Returns the process owning `pid`, from the cache when possible.
pub fn find_process(pid: i64, intercept_unknown: bool) -> Option<Arc<Process>> {
    if intercept_unknown && pid < 0 {
        return Some(Arc::new(Process::empty(0, "")));
    }
    if pid < 0 {
        return None;
    }
    if let Some(p) = cache::get(pid) {
        return Some(p);
    }
    match Process::from_pid(pid) {
        Ok(p) => {
            let p = Arc::new(p);
            cache::add(p.clone());
            Some(p)
        }
        Err(e) => {
            crate::debug!("[{}] find_process() error: {}", pid, e);
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_self() {
        let pid = std::process::id() as i64;
        let mut p = Process::empty(pid, "");
        p.read_comm();
        p.read_stat();
        p.read_cmdline();
        p.read_path();
        p.build_tree();
        assert!(!p.comm.is_empty());
        assert!(p.path.starts_with('/'));
        assert!(p.ppid > 0);
        assert!(!p.args.is_empty());
        assert_eq!(p.tree[0].1 as i64, pid);
        p.compute_checksums(&[HASH_MD5, HASH_SHA1]);
        assert_eq!(p.checksum(HASH_MD5).unwrap().len(), 32);
        assert_eq!(p.checksum(HASH_SHA1).unwrap().len(), 40);
    }

    #[test]
    fn unsupported_methods_fall_back() {
        assert!(set_monitor_method("proc").is_ok());
        assert!(set_monitor_method("ebpf").is_err());
        assert_eq!(monitor_method(), METHOD_PROC);
    }
}
