//! Cache of known processes, keyed by pid. An entry is served only while
//! /proc shows the same start time (a recycled pid has another one) and the
//! same image (an `exec` keeps the pid and its start time), checked at every
//! lookup.

use super::Process;
use parking_lot::RwLock;
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, LazyLock};
use std::time::Instant;

const MAX_ENTRIES: usize = 4096;

struct Item {
    proc: Arc<Process>,
    /// Last lookup, to evict the least recently used entries.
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

/// Computes the checksums the rules use, if they are enabled.
pub(crate) fn maybe_checksum(p: &Process) {
    if compute_checksums_enabled() {
        let algos = HASHES.read().clone();
        p.compute_checksums(&algos);
    }
}

/// The cached process of `pid` if it is still the one /proc shows.
fn valid(pid: i64) -> Option<Arc<Process>> {
    let cached = CACHE.read().get(&pid)?.proc.clone();
    // /proc is read without holding the lock
    let same =
        super::identity(pid).is_some_and(|(start, image)| start == cached.start_time && cached.image.still(&image));
    let mut c = CACHE.write();
    // (the entry may have been replaced meanwhile: only `cached` was checked)
    let item = c.get_mut(&pid).filter(|i| Arc::ptr_eq(&i.proc, &cached))?;
    if same {
        item.checked = Instant::now();
        return Some(cached);
    }
    c.remove(&pid);
    None
}

pub fn get(pid: i64) -> Option<Arc<Process>> {
    let p = valid(pid)?;
    // (hashing a binary takes a while: not under the cache lock)
    maybe_checksum(&p);
    Some(p)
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
    valid(pid).map(|p| p.path.clone())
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
