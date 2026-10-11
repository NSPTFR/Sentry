//! Cache of known processes, keyed by pid and validated against the process
//! start time so that recycled pids are never confused.

use super::Process;
use parking_lot::RwLock;
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, LazyLock};
use std::time::{Duration, Instant};

const MAX_ENTRIES: usize = 4096;
const VALIDATE_AFTER: Duration = Duration::from_secs(5);

struct Item {
    proc: Arc<Process>,
    checked: Instant,
}

static CACHE: LazyLock<RwLock<HashMap<i64, Item>>> = LazyLock::new(|| RwLock::new(HashMap::new()));

static COMPUTE_CHECKSUMS: AtomicBool = AtomicBool::new(false);
static HASHES: RwLock<Vec<&'static str>> = RwLock::new(Vec::new());

pub fn set_compute_checksums(enable: bool) {
    COMPUTE_CHECKSUMS.store(enable, Ordering::Relaxed);
}

pub fn compute_checksums_enabled() -> bool {
    COMPUTE_CHECKSUMS.load(Ordering::Relaxed)
}

pub fn add_checksum_hash(algo: &str) {
    let algo: &'static str = match algo {
        super::HASH_MD5 => super::HASH_MD5,
        super::HASH_SHA1 => super::HASH_SHA1,
        _ => return,
    };
    let mut h = HASHES.write();
    if !h.contains(&algo) {
        h.push(algo);
    }
}

fn maybe_checksum(p: &Process) {
    if compute_checksums_enabled() {
        let algos = HASHES.read().clone();
        p.compute_checksums(&algos);
    }
}

pub fn get(pid: i64) -> Option<Arc<Process>> {
    {
        let c = CACHE.read();
        let item = c.get(&pid)?;
        if item.checked.elapsed() < VALIDATE_AFTER {
            maybe_checksum(&item.proc);
            return Some(item.proc.clone());
        }
    }
    // Re-validate: same start time means same process.
    let alive = super::read_stat(pid).map(|(_, st)| st);
    let mut c = CACHE.write();
    let item = c.get_mut(&pid)?;
    if alive == Some(item.proc.start_time) {
        item.checked = Instant::now();
        let p = item.proc.clone();
        drop(c);
        maybe_checksum(&p);
        return Some(p);
    }
    c.remove(&pid);
    None
}

pub fn add(p: Arc<Process>) {
    maybe_checksum(&p);
    let mut c = CACHE.write();
    if c.len() >= MAX_ENTRIES {
        // Drop dead processes first, then the oldest checked entries.
        c.retain(|pid, _| crate::core::exists(format!("/proc/{pid}")));
        if c.len() >= MAX_ENTRIES {
            let mut items: Vec<(i64, Instant)> = c.iter().map(|(k, v)| (*k, v.checked)).collect();
            items.sort_by_key(|(_, t)| *t);
            for (pid, _) in items.iter().take(MAX_ENTRIES / 4) {
                c.remove(pid);
            }
        }
    }
    c.insert(
        p.pid,
        Item {
            proc: p,
            checked: Instant::now(),
        },
    );
}

/// Path of a cached process, used when building process trees.
pub fn lookup_path(pid: i64) -> Option<String> {
    CACHE.read().get(&pid).map(|i| i.proc.path.clone())
}

pub fn len() -> usize {
    CACHE.read().len()
}

/// Removes dead processes from the cache.
pub fn purge_dead() {
    CACHE
        .write()
        .retain(|pid, _| crate::core::exists(format!("/proc/{pid}")));
}
