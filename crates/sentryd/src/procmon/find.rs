//! Socket inode -> pid resolution by scanning `/proc/<pid>/fd`.

use parking_lot::Mutex;
use std::collections::{HashMap, VecDeque};
use std::sync::LazyLock;
use std::time::{Duration, Instant};

const INODE_TTL: Duration = Duration::from_secs(10);
const RECENT_PIDS: usize = 64;

struct Caches {
    /// connection key -> (pid, when)
    inodes: HashMap<String, (i64, Instant)>,
    /// pids that recently owned sockets: scanned first.
    recent: VecDeque<i64>,
}

static CACHES: LazyLock<Mutex<Caches>> = LazyLock::new(|| {
    Mutex::new(Caches {
        inodes: HashMap::new(),
        recent: VecDeque::new(),
    })
});

fn pid_has_inode(pid: i64, expect: &str) -> bool {
    let Ok(rd) = std::fs::read_dir(format!("/proc/{pid}/fd")) else {
        return false;
    };
    rd.flatten().any(|fd| {
        std::fs::read_link(fd.path())
            .map(|l| l.as_os_str() == expect)
            .unwrap_or(false)
    })
}

/// All numeric entries of /proc, most recently started first.
fn proc_pids() -> Vec<i64> {
    let Ok(rd) = std::fs::read_dir("/proc") else {
        return Vec::new();
    };
    let mut pids: Vec<(i64, std::time::SystemTime)> = rd
        .flatten()
        .filter_map(|e| {
            let pid = e.file_name().to_str()?.parse::<i64>().ok()?;
            let mtime = e.metadata().and_then(|m| m.modified()).unwrap_or(std::time::UNIX_EPOCH);
            Some((pid, mtime))
        })
        .collect();
    pids.sort_by_key(|p| std::cmp::Reverse(p.1));
    pids.into_iter().map(|(p, _)| p).collect()
}

/// The first process, in the chain of `pid`'s ancestors, that holds socket
/// `expect` too. A child has a copy of its parent's descriptors from its
/// fork until it execs (when the CLOEXEC ones, sockets of Rust or Go among
/// them, are closed): a scan that comes on it then (and the newest processes
/// are scanned first) finds the child, which is about to run another
/// program, while the socket is its parent's.
fn first_holder(mut pid: i64, expect: &str) -> i64 {
    // (bounded: pids could be reused between two reads)
    for _ in 0..64 {
        match super::read_stat(pid) {
            Some((parent, _)) if parent > 0 && pid_has_inode(parent, expect) => pid = parent,
            _ => break,
        }
    }
    pid
}

fn remember(c: &mut Caches, key: &str, pid: i64) {
    let now = Instant::now();
    c.inodes.retain(|_, (_, t)| now.duration_since(*t) < INODE_TTL);
    c.inodes.insert(key.to_string(), (pid, now));
    c.recent.retain(|p| *p != pid);
    c.recent.push_front(pid);
    c.recent.truncate(RECENT_PIDS);
}

/// Finds the pid owning socket `inode`. `key` identifies the connection
/// (inode + 5-tuple) for the short-lived lookup cache.
pub fn pid_from_inode(inode: u32, key: &str) -> i64 {
    if inode == 0 {
        return -1;
    }
    let expect = format!("socket:[{inode}]");
    let recent: Vec<i64> = {
        let c = CACHES.lock();
        if let Some((pid, t)) = c.inodes.get(key) {
            if t.elapsed() < INODE_TTL && pid_has_inode(*pid, &expect) {
                return *pid;
            }
        }
        c.recent.iter().copied().collect()
    };
    let start = Instant::now();
    for pid in recent
        .iter()
        .copied()
        .chain(proc_pids().into_iter().filter(|p| !recent.contains(p)))
    {
        if pid_has_inode(pid, &expect) {
            let pid = first_holder(pid, &expect);
            remember(&mut CACHES.lock(), key, pid);
            crate::debug!("new pid lookup took ({}): {:?}", pid, start.elapsed());
            return pid;
        }
    }
    -1
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::MetadataExt;

    #[test]
    fn finds_own_socket() {
        let sock = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let fd = std::os::fd::AsRawFd::as_raw_fd(&sock);
        let inode = std::fs::metadata(format!("/proc/self/fd/{fd}")).unwrap().ino() as u32;
        assert_eq!(pid_from_inode(inode, "test-key"), std::process::id() as i64);
        // second lookup is served by the cache
        assert_eq!(pid_from_inode(inode, "test-key"), std::process::id() as i64);
        assert_eq!(pid_from_inode(0, "x"), -1);
    }

    /// A child that holds a copy of our socket (as one between its fork and
    /// its exec, here for as long as it lives): the socket is still ours.
    #[test]
    fn inherited_socket_is_the_parents() {
        use std::os::unix::process::CommandExt;
        struct Kill(std::process::Child);
        impl Drop for Kill {
            fn drop(&mut self) {
                let _ = self.0.kill();
                let _ = self.0.wait();
            }
        }
        let sock = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let fd = std::os::fd::AsRawFd::as_raw_fd(&sock);
        let inode = std::fs::metadata(format!("/proc/self/fd/{fd}")).unwrap().ino() as u32;
        let mut sleep = std::process::Command::new("sleep");
        sleep.arg("30");
        // SAFETY: fcntl is async-signal-safe; it only clears the child's
        // FD_CLOEXEC, so that the socket stays open across its exec.
        unsafe {
            sleep.pre_exec(move || match libc::fcntl(fd, libc::F_SETFD, 0) {
                -1 => Err(std::io::Error::last_os_error()),
                _ => Ok(()),
            });
        }
        let child = Kill(sleep.spawn().unwrap());
        let expect = format!("socket:[{inode}]");
        assert!(
            pid_has_inode(child.0.id() as i64, &expect),
            "the child holds the socket"
        );
        // the child is the newest process: scanned before us
        assert_eq!(pid_from_inode(inode, "inherited"), std::process::id() as i64);
    }
}
