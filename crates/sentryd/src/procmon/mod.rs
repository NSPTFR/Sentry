//! Process inspection through `/proc` (port of `daemon/procmon`).
//!
//! Two monitor methods find the process of a connection: `proc` resolves
//! the connection's socket inode through sock_diag / `/proc/net`, then
//! matches it against `/proc/<pid>/fd/*`; `ebpf` reads what kprobes
//! recorded when the connection was opened (see [`ebpf`]), and falls back
//! to `proc` for the connections they did not see. Either way, the details
//! of the process are read from /proc.

pub mod cache;
pub mod ebpf;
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

/// Selects the process monitor method: `proc`, or `ebpf` when its probes
/// can be loaded. Otherwise (`audit` is not implemented) the method is
/// `proc`, and the error tells why.
pub fn set_monitor_method(method: &str) -> Result<(), String> {
    let mut current = MONITOR_METHOD.write();
    let result = match method {
        METHOD_EBPF => ebpf::start().map_err(|e| {
            format!("process monitor method \"{method}\" is not available ({e}), using \"{METHOD_PROC}\"")
        }),
        "" | METHOD_PROC => Ok(()),
        _ => Err(format!(
            "process monitor method \"{method}\" is not supported by this daemon, using \"{METHOD_PROC}\""
        )),
    };
    if method != METHOD_EBPF || result.is_err() {
        ebpf::stop();
    }
    *current = if ebpf::running() { METHOD_EBPF } else { METHOD_PROC }.to_string();
    result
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

/// The arguments in a /proc/<pid>/cmdline.
fn args_of(cmdline: &[u8]) -> Vec<String> {
    cmdline
        .split(|b| *b == 0)
        .map(|a| String::from_utf8_lossy(a).trim().to_string())
        .filter(|a| !a.is_empty())
        .collect()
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
    /// What the pid was running when these details were read, used to
    /// detect an `exec`.
    pub image: Image,
    pub checksums: RwLock<HashMap<String, String>>,
}

/// The program a pid runs, in what is cheap to read: the process cache
/// compares it at every lookup. An `exec` keeps the pid and its start time,
/// but maps a new stack (another address at each exec, unless address
/// randomization is off) and changes the exe link or the command line when
/// it starts another program.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Image {
    /// start_stack, arg_start and env_end of /proc/<pid>/stat.
    layout: [u64; 3],
    exe: Option<std::path::PathBuf>,
    cmdline: Vec<u8>,
}

impl Image {
    /// A process that is exiting has no memory left to tell what it ran.
    fn is_gone(&self) -> bool {
        self.exe.is_none() && self.cmdline.is_empty() && self.layout == [0; 3]
    }

    /// Whether a process that ran `self` and now shows `now` is still the
    /// same program.
    pub fn still(&self, now: &Image) -> bool {
        self == now || now.is_gone()
    }
}

/// Start time and image of `pid` as of now, None once it is gone.
pub fn identity(pid: i64) -> Option<(u64, Image)> {
    let stat = Stat::read(pid)?;
    let image = Image {
        layout: stat.layout,
        exe: std::fs::read_link(proc_path(pid, "exe")).ok(),
        cmdline: std::fs::read(proc_path(pid, "cmdline")).unwrap_or_default(),
    };
    Some((stat.start_time, image))
}

fn proc_path(pid: i64, what: &str) -> String {
    format!("/proc/{pid}/{what}")
}

impl Clone for Process {
    fn clone(&self) -> Process {
        Process {
            pid: self.pid,
            ppid: self.ppid,
            uid: self.uid,
            comm: self.comm.clone(),
            path: self.path.clone(),
            real_path: self.real_path.clone(),
            root: self.root.clone(),
            cwd: self.cwd.clone(),
            args: self.args.clone(),
            env: self.env.clone(),
            tree: self.tree.clone(),
            start_time: self.start_time,
            image: self.image.clone(),
            checksums: RwLock::new(self.checksums.read().clone()),
        }
    }
}

impl Process {
    pub fn empty(pid: i64, comm: &str) -> Process {
        Process {
            pid,
            comm: comm.to_string(),
            ..Default::default()
        }
    }

    /// A process forked from this one, gone before it could be read: it ran
    /// the same program (its parent is taken to be this one).
    pub fn fork_of(&self, pid: i64) -> Process {
        let mut tree = vec![(self.path.clone(), pid as u32)];
        tree.extend(self.tree.iter().cloned());
        Process {
            pid,
            ppid: self.pid,
            tree,
            start_time: 0,
            ..self.clone()
        }
    }

    /// What tells the program `pid` runs, read quickly (at its exec, to be
    /// done before a short-lived process is gone): its path and arguments,
    /// with its parent, start time, cwd and comm; not its environment, user
    /// and tree (see [`Process::read_details`]).
    pub fn read_image(pid: i64) -> Result<Process, String> {
        let stat = Stat::read(pid).ok_or("the process is gone")?;
        let exe = std::fs::read_link(proc_path(pid, "exe")).map_err(|e| format!("no program to read: {e}"))?;
        let cmdline = std::fs::read(proc_path(pid, "cmdline")).unwrap_or_default();
        let mut p = Process::empty(pid, "");
        p.ppid = stat.ppid;
        p.start_time = stat.start_time;
        p.args = args_of(&cmdline);
        p.set_path(&exe.to_string_lossy());
        if let Some(first) = p.args.first_mut().filter(|a| *a == PROC_SELF_EXE) {
            first.clone_from(&p.path);
        }
        p.image = Image {
            layout: stat.layout,
            exe: Some(exe),
            cmdline,
        };
        p.read_comm();
        p.read_cwd();
        Ok(p)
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
        // First: should the process exec while the rest is read, the next
        // lookup finds another image and reads the details again.
        if let Some((start, image)) = identity(self.pid) {
            self.start_time = start;
            self.image = image;
        }
        self.read_comm();
        if !self.is_alive() && self.comm.is_empty() {
            return Err("Unable to get process information".into());
        }
        self.read_stat();
        self.read_uid();
        self.read_cmdline();
        self.read_path();
        if self.path.is_empty() {
            return Err("the process exited before its program could be read".into());
        }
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
            self.args = args_of(&data);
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
            // No exe link: no memory, or no right to read the link. Kernel
            // threads never had memory; a process loses its own early in its
            // exit, before its sockets: what it ran can't be read any more,
            // the path stays empty (an unknown process).
            Err(_) => match Stat::read(self.pid) {
                Some(stat) if stat.kernel_thread() => {
                    self.path = KERNEL_CONNECTION.into();
                    if self.args.is_empty() {
                        self.args.push(self.comm.clone());
                    }
                }
                Some(stat) if !stat.exiting() && self.path.is_empty() => self.path = self.comm.clone(),
                _ => {}
            },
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

/// The fields of /proc/<pid>/stat this daemon uses.
struct Stat {
    ppid: i64,
    start_time: u64,
    /// The PF_* flags of the task.
    flags: u64,
    /// start_stack, arg_start, env_end (0 for kernel threads).
    layout: [u64; 3],
}

/// PF_* flags of include/linux/sched.h. PF_EXITING is set when do_exit
/// starts, before the task releases its memory, then its files (so its
/// sockets), and stays until the task is reaped.
const PF_EXITING: u64 = 0x0000_0004;
const PF_KTHREAD: u64 = 0x0020_0000;

impl Stat {
    fn kernel_thread(&self) -> bool {
        self.flags & PF_KTHREAD != 0
    }

    /// Exiting or a zombie; also when the main thread alone has exited,
    /// the other threads running on.
    fn exiting(&self) -> bool {
        self.flags & PF_EXITING != 0
    }

    fn read(pid: i64) -> Option<Stat> {
        Stat::parse(&std::fs::read_to_string(proc_path(pid, "stat")).ok()?)
    }

    fn parse(data: &str) -> Option<Stat> {
        // comm may contain spaces and parens: parse after the last ')'.
        let rest = &data[data.rfind(')')? + 1..];
        let fields: Vec<&str> = rest.split_whitespace().collect();
        // fields[0]=state, [1]=ppid, ..., [6]=flags, ..., [19]=starttime,
        // [25]=startstack, [45]=arg_start, [48]=env_end
        let number = |i: usize| fields.get(i).and_then(|f| f.parse().ok()).unwrap_or(0);
        Some(Stat {
            ppid: fields.get(1)?.parse().ok()?,
            start_time: fields.get(19)?.parse().ok()?,
            flags: number(6),
            layout: [number(25), number(45), number(48)],
        })
    }
}

/// Returns (ppid, starttime) from /proc/<pid>/stat.
pub fn read_stat(pid: i64) -> Option<(i64, u64)> {
    Stat::read(pid).map(|s| (s.ppid, s.start_time))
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

/// A process that is not known: None, or an empty process when unknown
/// ones are intercepted.
fn unknown(intercept_unknown: bool) -> Option<Arc<Process>> {
    intercept_unknown.then(|| Arc::new(Process::empty(0, "")))
}

/// Returns the process owning `pid`, from the cache when possible. A
/// process that is not known (no pid, or one gone before its details could
/// be read) is [`unknown`].
pub fn find_process(pid: i64, intercept_unknown: bool) -> Option<Arc<Process>> {
    let unknown = || unknown(intercept_unknown);
    if pid < 0 {
        return unknown();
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
            unknown()
        }
    }
}

/// Returns the process the eBPF probes saw sending as `owner`: as it was
/// then, when execs are tracked; else as /proc shows it, unless it has
/// exec'd since (/proc would show another program).
pub fn find_owner(owner: &ebpf::Owner, intercept_unknown: bool) -> Option<Arc<Process>> {
    match ebpf::sender(owner) {
        ebpf::Sender::Known(p) => {
            cache::maybe_checksum(&p);
            Some(p)
        }
        ebpf::Sender::Untracked => {
            let p = find_process(i64::from(owner.pid), intercept_unknown);
            if ebpf::exec_since(owner.pid) {
                crate::debug!("[{}] find_owner(): it has exec'd since it sent", owner.pid);
                return unknown(intercept_unknown);
            }
            p
        }
        ebpf::Sender::Unknown => {
            crate::debug!("[{}] find_owner(): the program that sent is gone", owner.pid);
            unknown(intercept_unknown)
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
    fn stat_fields() {
        // comm with spaces and parentheses, fields as of proc(5)
        let mut f: Vec<String> = (3..=52).map(|n| n.to_string()).collect();
        f[0] = "S".into();
        let s = Stat::parse(&format!("4242 (a b) c) {}", f.join(" "))).unwrap();
        assert_eq!((s.ppid, s.start_time), (4, 22));
        assert_eq!(s.layout, [28, 48, 51]);
        // short lines of old kernels: no layout, the rest still reads
        let s = Stat::parse(&format!("1 (x) {}", f[..20].join(" "))).unwrap();
        assert_eq!((s.ppid, s.start_time, s.layout), (4, 22, [0; 3]));
        assert!(Stat::parse("garbage").is_none());
        // the flags of kthreadd, then of a zombie, on Linux 7.0
        f[6] = 0x208040.to_string();
        let s = Stat::parse(&format!("2 (kthreadd) {}", f.join(" "))).unwrap();
        assert!(s.kernel_thread() && !s.exiting());
        f[6] = 0x40804c.to_string();
        let s = Stat::parse(&format!("3 (python3) {}", f.join(" "))).unwrap();
        assert!(s.exiting() && !s.kernel_thread());
    }

    #[test]
    fn kernel_thread_is_a_kernel_connection() {
        // (kthreadd is pid 2, except in a pid namespace of its own)
        if std::fs::read_to_string("/proc/2/comm").map_or(true, |c| c.trim() != "kthreadd") {
            eprintln!("skipped: kthreadd is not pid 2 here");
            return;
        }
        let p = Process::from_pid(2).unwrap();
        assert_eq!(
            (p.path.as_str(), p.args.as_slice()),
            (KERNEL_CONNECTION, ["kthreadd".to_string()].as_slice())
        );
    }

    /// A process found only once it is exiting (its sockets are among the
    /// last things it releases), when its memory and so its exe link are
    /// gone already, is unknown: neither a kernel thread nor its comm.
    #[test]
    fn exited_process_is_unknown() {
        let mut child = std::process::Command::new("sleep").arg("300").spawn().unwrap();
        let pid = child.id() as i64;
        let _ = child.kill();
        // not waited for yet: a zombie
        wait_for("the zombie", || std::fs::read_link(proc_path(pid, "exe")).is_err());
        let found = find_process(pid, false).map(|p| p.path.clone());
        let intercepted = find_process(pid, true).map(|p| (p.pid, p.path.clone()));
        let _ = child.wait();
        assert_eq!(found, None);
        assert_eq!(
            intercepted,
            Some((0, String::new())),
            "as unknown as a connection without pid"
        );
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

    /// Waits until the image of `pid` stops changing. During an `exec` the
    /// kernel switches the exe link first and sets the stack layout and the
    /// command line a little later: a read in between is a half-made image.
    fn settle(pid: i64) {
        let last = std::cell::RefCell::new(None);
        let same = std::cell::Cell::new(0);
        wait_for("a settled image", || {
            let now = identity(pid);
            same.set(if now.is_some() && now == *last.borrow() {
                same.get() + 1
            } else {
                0
            });
            *last.borrow_mut() = now;
            std::thread::sleep(std::time::Duration::from_millis(20));
            same.get() >= 3
        });
    }

    /// A process that replaces itself with another program (same pid, same
    /// start time) is not taken for the program it was.
    #[test]
    fn exec_is_noticed() {
        let mut child = std::process::Command::new("/bin/sh")
            .args(["-c", "read x; exec sleep 300"])
            .stdin(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        let pid = child.id() as i64;
        let exe = || std::fs::read_link(proc_path(pid, "exe")).unwrap_or_default();
        let shell = std::fs::canonicalize("/bin/sh").unwrap();
        wait_for("the shell", || exe() == shell);
        settle(pid);
        let before = find_process(pid, false).unwrap();
        assert_eq!(before.path, shell.to_string_lossy());
        assert!(
            Arc::ptr_eq(&before, &find_process(pid, false).unwrap()),
            "unchanged: served from the cache"
        );
        // let the shell go on to its exec
        drop(child.stdin.take());
        wait_for("the exec", || exe() != shell);
        settle(pid);
        let after = find_process(pid, false).unwrap();
        let _ = child.kill();
        let _ = child.wait();
        assert_ne!(after.path, before.path);
        assert_eq!(after.args.last().map(String::as_str), Some("300"));
        assert_eq!(after.start_time, before.start_time);
    }

    /// The details of a process that is exiting (no exe link, no command
    /// line any more) are kept: its last packets are still its own.
    #[test]
    fn exiting_process_keeps_its_details() {
        let mut child = std::process::Command::new("sleep").arg("300").spawn().unwrap();
        let pid = child.id() as i64;
        wait_for("sleep", || {
            std::fs::read(proc_path(pid, "cmdline")).is_ok_and(|c| c.starts_with(b"sleep"))
        });
        let before = find_process(pid, false).unwrap();
        assert!(before.path.ends_with("sleep"), "{}", before.path);
        let _ = child.kill();
        // not waited for yet: a zombie
        wait_for("the zombie", || std::fs::read_link(proc_path(pid, "exe")).is_err());
        let zombie = cache::get(pid).expect("still cached");
        let _ = child.wait();
        assert!(Arc::ptr_eq(&before, &zombie));
        assert!(cache::get(pid).is_none(), "gone once reaped");
    }

    /// The quick read: what tells the program, the same as the full read's.
    #[test]
    fn read_image() {
        let mut child = std::process::Command::new("sleep").arg("300").spawn().unwrap();
        let pid = child.id() as i64;
        wait_for("sleep", || {
            std::fs::read(proc_path(pid, "cmdline")).is_ok_and(|c| c.starts_with(b"sleep"))
        });
        let quick = Process::read_image(pid).unwrap();
        let full = Process::from_pid(pid).unwrap();
        let _ = child.kill();
        let _ = child.wait();
        assert_eq!(quick.path, full.path);
        assert_eq!(quick.args, ["sleep", "300"]);
        assert_eq!((quick.ppid, quick.start_time), (full.ppid, full.start_time));
        assert_eq!(
            (&quick.comm, &quick.cwd, &quick.root),
            (&full.comm, &full.cwd, &full.root)
        );
        assert_eq!(quick.image, full.image);
        assert!(quick.env.is_empty() && quick.tree.is_empty());
        assert!(Process::read_image(pid).is_err(), "gone");
    }

    #[test]
    fn fork_of() {
        let mut parent = Process::empty(100, "a");
        parent.path = "/bin/a".into();
        parent.args = vec!["a".into(), "-x".into()];
        parent.tree = vec![(parent.path.clone(), 100), ("/sbin/init".into(), 1)];
        parent.checksums.write().insert(HASH_MD5.into(), "x".into());
        let child = parent.fork_of(101);
        assert_eq!((child.pid, child.ppid, child.path.as_str()), (101, 100, "/bin/a"));
        assert_eq!(
            (child.comm.as_str(), child.args.as_slice()),
            ("a", parent.args.as_slice())
        );
        let pids: Vec<u32> = child.tree.iter().map(|(_, p)| *p).collect();
        assert_eq!(pids, [101, 100, 1]);
        assert_eq!(child.checksum(HASH_MD5).as_deref(), Some("x"));
    }

    #[test]
    fn unsupported_methods_fall_back() {
        assert!(set_monitor_method("proc").is_ok());
        assert!(set_monitor_method("audit").unwrap_err().contains("audit"));
        assert_eq!(monitor_method(), METHOD_PROC);
    }
}
