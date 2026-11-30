//! Loads rules from disk, keeps them sorted, live-reloads the rules
//! directory and finds the rule matching a connection.

use super::{operator, Rule, ALWAYS, DENY, ONCE, REJECT};
use crate::conman::Connection;
use crate::procmon;
use notify::{EventKind, RecursiveMode, Watcher};
use parking_lot::{Condvar, Mutex, MutexGuard, RwLock};
use std::collections::{BinaryHeap, HashMap};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Weak};
use std::time::Instant;

#[derive(Default)]
struct Inner {
    rules: HashMap<String, Arc<Rule>>,
    path: String,
}

/// A temporary rule and the time it ends at.
struct Pending {
    at: Instant,
    /// Tells apart rules ending at the same instant.
    seq: u64,
    rule: Arc<Rule>,
}

impl PartialEq for Pending {
    fn eq(&self, other: &Self) -> bool {
        (self.at, self.seq) == (other.at, other.seq)
    }
}

impl Eq for Pending {}

impl PartialOrd for Pending {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for Pending {
    /// Reversed: the heap gives the rule ending first.
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        (other.at, other.seq).cmp(&(self.at, self.seq))
    }
}

#[derive(Default)]
struct ExpiryQueue {
    pending: BinaryHeap<Pending>,
    seq: u64,
    /// The thread serving the queue is alive.
    running: bool,
}

/// The temporary rules waiting for their end, served by one thread: it is
/// started when a rule is queued and ends once none is left.
#[derive(Default)]
struct Expiry {
    queue: Mutex<ExpiryQueue>,
    wake: Condvar,
}

impl Expiry {
    fn run(&self, loader: Weak<Loader>) {
        let mut q = self.queue.lock();
        loop {
            let next = q.pending.peek().map(|p| p.at);
            let Some(at) = next.filter(|_| loader.strong_count() > 0) else {
                // nothing to wait for, or nobody to expire the rules of
                q.pending.clear();
                q.running = false;
                return;
            };
            if at > Instant::now() {
                self.wake.wait_until(&mut q, at);
                continue;
            }
            if let Some(due) = q.pending.pop() {
                // (the loader locks its rules, and may be dropped here)
                MutexGuard::unlocked(&mut q, || {
                    if let Some(l) = loader.upgrade() {
                        l.expire(&due.rule);
                    }
                });
            }
        }
    }
}

pub struct Loader {
    inner: RwLock<Inner>,
    active: RwLock<Arc<Vec<Arc<Rule>>>>,
    checksums: AtomicBool,
    live_reload: bool,
    watcher: Mutex<Option<notify::RecommendedWatcher>>,
    expiry: Arc<Expiry>,
    me: Weak<Loader>,
}

impl Drop for Loader {
    fn drop(&mut self) {
        // The expiry thread has nothing left to do. (With the lock held: it
        // is either waiting, or yet to look at the queue.)
        let _q = self.expiry.queue.lock();
        self.expiry.wake.notify_all();
    }
}

impl Loader {
    pub fn new(live_reload: bool) -> Arc<Loader> {
        Arc::new_cyclic(|me| Loader {
            inner: RwLock::new(Inner::default()),
            active: RwLock::new(Arc::new(Vec::new())),
            checksums: AtomicBool::new(false),
            live_reload,
            watcher: Mutex::new(None),
            expiry: Arc::default(),
            me: me.clone(),
        })
    }

    pub fn path(&self) -> String {
        self.inner.read().path.clone()
    }

    pub fn num_rules(&self) -> usize {
        self.inner.read().rules.len()
    }

    pub fn get_all(&self) -> Vec<Arc<Rule>> {
        let mut v: Vec<Arc<Rule>> = self.inner.read().rules.values().cloned().collect();
        v.sort_by(|a, b| a.name.cmp(&b.name));
        v
    }

    pub fn get(&self, name: &str) -> Option<Arc<Rule>> {
        self.inner.read().rules.get(name).cloned()
    }

    pub fn enable_checksums(&self, enable: bool) {
        crate::debug!("[rules loader] EnableChecksums: {}", enable);
        self.checksums.store(enable, Ordering::Relaxed);
        procmon::cache::set_compute_checksums(enable);
        procmon::cache::add_checksum_hash(procmon::HASH_MD5);
    }

    fn note_checksum_operands(rule: &Rule) {
        let ops = std::iter::once(&rule.operator).chain(rule.operator.list.iter());
        for op in ops {
            if op.operand == operator::OP_PROCESS_HASH_MD5 || op.operand == operator::OP_HASH_MD5_LISTS {
                procmon::cache::add_checksum_hash(procmon::HASH_MD5);
            } else if op.operand == operator::OP_PROCESS_HASH_SHA1 {
                procmon::cache::add_checksum_hash(procmon::HASH_SHA1);
            }
        }
    }

    /// Replaces every rule with the ones found in `path` (the default
    /// directory if empty).
    pub fn reload(&self, path: &str) -> anyhow::Result<()> {
        let path = if path.is_empty() { super::DEFAULT_PATH } else { path };
        crate::info!("rules.Loader.Reload(): {}", path);
        self.load(path)
    }

    /// Replaces every rule with the ones found in `path`, in one step: the
    /// rules in force stay until the new ones are all read, and stay if
    /// `path` cannot be read.
    pub fn load(&self, path: &str) -> anyhow::Result<()> {
        if !Path::new(path).exists() {
            anyhow::bail!(
                "Path '{}' does not exist\nCreate it if you want to save rules to disk",
                path
            );
        }
        let path = crate::core::expand_path(path)?;
        let mut files: Vec<PathBuf> = std::fs::read_dir(&path)?
            .flatten()
            .map(|e| e.path())
            .filter(|p| p.extension().is_some_and(|e| e == "json"))
            .collect();
        files.sort();
        let mut rules = HashMap::new();
        for f in files {
            match Self::read_rule(&f) {
                Ok(rule) => {
                    rules.insert(rule.name.clone(), Arc::new(rule));
                }
                Err(e) => crate::warning!("{}", e),
            }
        }
        let temporary: Vec<Arc<Rule>> = rules
            .values()
            .filter(|r| r.enabled && r.is_temporary())
            .cloned()
            .collect();
        // (the files of another directory no longer change the rules)
        *self.watcher.lock() = None;
        {
            let mut inner = self.inner.write();
            inner.path = path.clone();
            inner.rules = rules;
            self.sort(&inner);
        }
        for rule in temporary {
            self.schedule_temporary(rule);
        }
        if self.live_reload {
            self.start_live_reload(&path);
        }
        Ok(())
    }

    fn start_live_reload(&self, path: &str) {
        let me = self.me.clone();
        let handler = move |res: notify::Result<notify::Event>| {
            let Ok(ev) = res else { return };
            let Some(loader) = me.upgrade() else { return };
            if !matches!(
                ev.kind,
                EventKind::Create(_) | EventKind::Modify(_) | EventKind::Remove(_)
            ) {
                return;
            }
            // Whatever the event, the file as it is now: a file removed
            // may be back already (`install` and `rm && cp` unlink, then
            // create), and one created may be gone.
            for p in ev.paths.iter().filter(|p| p.extension().is_some_and(|e| e == "json")) {
                if p.exists() {
                    crate::important!("Ruleset changed due to {}, reloading ...", p.display());
                    if let Err(e) = loader.load_rule(p) {
                        crate::warning!("{}", e);
                    }
                } else {
                    loader.forget_rule_file(p);
                }
            }
        };
        match notify::recommended_watcher(handler) {
            Ok(mut w) => match w.watch(Path::new(path), RecursiveMode::NonRecursive) {
                Ok(()) => {
                    crate::debug!("Rules watcher started on path {} ...", path);
                    *self.watcher.lock() = Some(w);
                }
                Err(e) => crate::error!("Could not watch path: {}", e),
            },
            Err(e) => crate::error!("Could not create rules watcher: {}", e),
        }
    }

    /// The rule of a file that is gone (removed, or renamed away) is gone
    /// too. Only from memory: whoever removed the file removed it, and
    /// another one may already be in its place.
    fn forget_rule_file(&self, p: &Path) {
        let Some(name) = p.file_stem().and_then(|s| s.to_str()) else {
            return;
        };
        let mut inner = self.inner.write();
        if inner.rules.get(name).is_some_and(|r| r.duration == ALWAYS) {
            crate::important!("Rule deleted {}", p.display());
            inner.rules.remove(name);
            self.sort(&inner);
        }
    }

    /// Checks and compiles a rule; disabled rules are only normalized.
    fn prepare(rule: &mut Rule) -> Result<(), String> {
        // the name is a file name in the rules directory from here on
        super::check_name(&rule.name)?;
        rule.operator.unmarshal_list()?;
        if rule.enabled {
            rule.operator
                .compile()
                .map_err(|e| format!("error compiling rule {}: {}", rule.name, e))?;
            Self::note_checksum_operands(rule);
        }
        Ok(())
    }

    fn read_rule(file: &Path) -> anyhow::Result<Rule> {
        let raw = std::fs::read_to_string(file)
            .map_err(|e| anyhow::anyhow!("Error while reading {}: {}", file.display(), e))?;
        let mut rule: Rule = serde_json::from_str(&raw)
            .map_err(|e| anyhow::anyhow!("Error parsing rule from {}: {}", file.display(), e))?;
        Self::prepare(&mut rule).map_err(|e| anyhow::anyhow!("{} ({})", e, file.display()))?;
        crate::debug!("Loaded rule from {}: {}", file.display(), rule);
        Ok(rule)
    }

    pub fn load_rule(&self, file: &Path) -> anyhow::Result<()> {
        self.insert(Self::read_rule(file)?);
        Ok(())
    }

    fn insert(&self, rule: Rule) {
        let rule = Arc::new(rule);
        {
            let mut inner = self.inner.write();
            if let Some(old) = inner.rules.get(&rule.name) {
                if old.duration == ALWAYS && rule.duration != ALWAYS {
                    let _ = std::fs::remove_file(Path::new(&inner.path).join(format!("{}.json", old.name)));
                }
            }
            inner.rules.insert(rule.name.clone(), rule.clone());
            self.sort(&inner);
        }
        if rule.enabled && rule.is_temporary() {
            self.schedule_temporary(rule);
        }
    }

    fn schedule_temporary(&self, rule: Arc<Rule>) {
        let Some(d) = crate::core::parse_duration(&rule.duration) else {
            crate::warning!("invalid duration for temporary rule {}: {}", rule.name, rule.duration);
            return;
        };
        let Some(at) = Instant::now().checked_add(d) else {
            crate::warning!(
                "temporary rule {} lasts until restart: {} is too long",
                rule.name,
                rule.duration
            );
            return;
        };
        let mut q = self.expiry.queue.lock();
        q.seq += 1;
        let pending = Pending { at, seq: q.seq, rule };
        q.pending.push(pending);
        if q.running {
            // it may be the next one to end now
            self.expiry.wake.notify_one();
            return;
        }
        let (expiry, me) = (self.expiry.clone(), self.me.clone());
        let thread = std::thread::Builder::new()
            .name("rules-expiry".into())
            .spawn(move || expiry.run(me));
        match thread {
            Ok(_) => q.running = true,
            Err(e) => crate::error!("temporary rules will not expire, unable to start their timer: {}", e),
        }
    }

    /// Removes a temporary rule that reached its end, unless it was
    /// replaced meanwhile.
    fn expire(&self, rule: &Arc<Rule>) {
        let mut inner = self.inner.write();
        if inner.rules.get(&rule.name).is_some_and(|cur| Arc::ptr_eq(cur, rule)) {
            crate::info!("Temporary rule expired: {} - {}", rule.name, rule.duration);
            inner.rules.remove(&rule.name);
            self.sort(&inner);
        }
    }

    fn sort(&self, inner: &Inner) {
        let mut active: Vec<Arc<Rule>> = inner.rules.values().filter(|r| r.enabled).cloned().collect();
        active.sort_by(|a, b| a.name.cmp(&b.name));
        *self.active.write() = Arc::new(active);
    }

    /// Adds a rule created by the user; `once` rules are not stored.
    pub fn add(&self, mut rule: Rule, save_to_disk: bool) -> anyhow::Result<Rule> {
        if rule.duration == ONCE {
            return Ok(rule);
        }
        {
            let inner = self.inner.read();
            let base = rule.name.clone();
            let mut idx = 1;
            while inner.rules.contains_key(&rule.name) {
                idx += 1;
                rule.name = format!("{base}-{idx}");
            }
        }
        self.replace(rule, save_to_disk)
    }

    /// Adds or replaces a rule by name. Not a "once" rule: it is for the
    /// connection it answered, and never stored (it would apply to every
    /// connection until the daemon restarts).
    pub fn replace(&self, mut rule: Rule, save_to_disk: bool) -> anyhow::Result<Rule> {
        if rule.duration == ONCE {
            anyhow::bail!(
                "rule {}: a \"once\" rule applies to the connection asked about only, choose another duration",
                rule.name
            );
        }
        Self::prepare(&mut rule).map_err(|e| anyhow::anyhow!(e))?;
        if save_to_disk {
            rule.updated = crate::core::now_rfc3339();
        }
        let saved = rule.clone();
        self.insert(rule);
        if save_to_disk {
            let path = self.path();
            Self::save(&saved, &Path::new(&path).join(format!("{}.json", saved.name)))?;
        }
        Ok(saved)
    }

    /// Writes a rule file (mode 0600), replacing it in one step: an
    /// interrupted save keeps the previous rule, not a truncated file.
    pub fn save(rule: &Rule, path: &Path) -> anyhow::Result<()> {
        let raw = serde_json::to_string_pretty(rule)?;
        crate::core::write_atomic(path, raw.as_bytes())
            .map_err(|e| anyhow::anyhow!("Error while saving rule {} to {}: {}", rule.name, path.display(), e))
    }

    pub fn delete(&self, name: &str) -> anyhow::Result<()> {
        let mut inner = self.inner.write();
        let Some(rule) = inner.rules.remove(name) else {
            return Ok(());
        };
        self.sort(&inner);
        if rule.duration != ALWAYS {
            return Ok(());
        }
        crate::info!("Delete() rule: {}", rule);
        let file = Path::new(&inner.path).join(format!("{name}.json"));
        match std::fs::remove_file(&file) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(e.into()),
        }
    }

    /// Returns the rule that applies to `con`: the first deny/reject or
    /// precedence rule that matches, otherwise the last matching rule.
    pub fn find_first_match(&self, con: &Connection) -> Option<Arc<Rule>> {
        let active = self.active.read().clone();
        let has_checksums = self.checksums.load(Ordering::Relaxed);
        let mut found = None;
        for rule in active.iter() {
            if rule.matches(con, has_checksums) {
                if rule.action == REJECT || rule.action == DENY || rule.precedence {
                    return Some(rule.clone());
                }
                found = Some(rule.clone());
            }
        }
        found
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::procmon::Process;
    use crate::rule::{operator::*, Operator, ALLOW, RESTART};

    fn con(path: &str, port: u16) -> Connection {
        let mut p = Process::empty(10, "x");
        p.path = path.into();
        Connection::new(
            "tcp",
            "10.0.0.1".parse().unwrap(),
            5000,
            "1.1.1.1".parse().unwrap(),
            port,
            Arc::new(p),
        )
    }

    fn rule(name: &str, action: &str, precedence: bool, operand: &str, data: &str) -> Rule {
        let mut r = Rule::create(
            name,
            "",
            true,
            precedence,
            false,
            action,
            ALWAYS,
            Operator::new(SIMPLE, false, operand, data),
        );
        r.operator.compile().unwrap();
        r
    }

    #[test]
    fn loads_upstream_rules_and_matches() {
        let dir = tempfile::tempdir().unwrap();
        let src = concat!(env!("CARGO_MANIFEST_DIR"), "/../../data/rules");
        for e in std::fs::read_dir(src).unwrap().flatten() {
            std::fs::copy(e.path(), dir.path().join(e.file_name())).unwrap();
        }
        let l = Loader::new(false);
        l.load(dir.path().to_str().unwrap()).unwrap();
        assert_eq!(l.num_rules(), 2);
        let mut c = con("/usr/bin/x", 80);
        c.dst_ip = "127.0.0.1".parse().unwrap();
        assert_eq!(l.find_first_match(&c).unwrap().name, "000-allow-localhost");
        assert!(l.find_first_match(&con("/usr/bin/x", 80)).is_none());
    }

    #[test]
    fn precedence_and_deny() {
        let l = Loader::new(false);
        l.replace(
            rule("001-allow-curl", ALLOW, false, OP_PROCESS_PATH, "/usr/bin/curl"),
            false,
        )
        .unwrap();
        l.replace(rule("002-deny-443", DENY, false, OP_DST_PORT, "443"), false)
            .unwrap();
        // deny wins over a previous non-precedence allow
        assert_eq!(
            l.find_first_match(&con("/usr/bin/curl", 443)).unwrap().name,
            "002-deny-443"
        );
        assert_eq!(
            l.find_first_match(&con("/usr/bin/curl", 80)).unwrap().name,
            "001-allow-curl"
        );
        l.replace(
            rule("000-allow-curl", ALLOW, true, OP_PROCESS_PATH, "/usr/bin/curl"),
            false,
        )
        .unwrap();
        assert_eq!(
            l.find_first_match(&con("/usr/bin/curl", 443)).unwrap().name,
            "000-allow-curl"
        );
    }

    #[test]
    fn add_save_delete() {
        let dir = tempfile::tempdir().unwrap();
        let l = Loader::new(false);
        l.load(dir.path().to_str().unwrap()).unwrap();
        let r = l.add(rule("allow-x", ALLOW, false, OP_DST_PORT, "22"), true).unwrap();
        let r2 = l.add(rule("allow-x", ALLOW, false, OP_DST_PORT, "23"), true).unwrap();
        assert_eq!(r2.name, "allow-x-2");
        let file = dir.path().join("allow-x.json");
        assert!(file.exists());
        let saved: Rule = serde_json::from_str(&std::fs::read_to_string(&file).unwrap()).unwrap();
        assert_eq!(saved.operator.data, "22");
        assert!(!saved.updated.is_empty());
        l.delete(&r.name).unwrap();
        assert!(!file.exists());
        assert_eq!(l.num_rules(), 1);
        // once rules are never stored: an answer's is used once, a GUI's
        // change is refused
        let mut once = rule("tmp", ALLOW, false, OP_DST_PORT, "1");
        once.duration = ONCE.into();
        l.add(once.clone(), false).unwrap();
        assert_eq!(l.num_rules(), 1);
        let e = l.replace(once, true).unwrap_err().to_string();
        assert!(e.contains("\"once\""), "{e}");
        assert_eq!(l.num_rules(), 1);
        assert!(!dir.path().join("tmp.json").exists());
    }

    #[test]
    fn temporary_rules_expire() {
        let l = Loader::new(false);
        let mut r = rule("tmp", ALLOW, false, OP_DST_PORT, "1");
        r.duration = "100ms".into();
        l.replace(r, false).unwrap();
        assert_eq!(l.num_rules(), 1);
        std::thread::sleep(std::time::Duration::from_millis(400));
        assert_eq!(l.num_rules(), 0);
        let mut r = rule("restart", ALLOW, false, OP_DST_PORT, "1");
        r.duration = RESTART.into();
        l.replace(r, false).unwrap();
        assert_eq!(l.num_rules(), 1);
        // too long for a duration: no panic, it lasts until restart
        let mut r = rule("forever", ALLOW, false, OP_DST_PORT, "1");
        r.duration = "99999999999999999999h".into();
        l.replace(r, false).unwrap();
        assert_eq!(l.num_rules(), 2);
    }

    /// One timer serves every temporary rule, whatever the order they
    /// were added in; a rule replaced meanwhile does not take its
    /// successor with it.
    #[test]
    fn temporary_rules_expire_in_their_own_time() {
        let l = Loader::new(false);
        let temp = |name: &str, duration: &str| {
            let mut r = rule(name, ALLOW, false, OP_DST_PORT, "1");
            r.duration = duration.into();
            r
        };
        l.replace(temp("long", "600ms"), false).unwrap();
        l.replace(temp("short", "100ms"), false).unwrap();
        l.replace(temp("replaced", "100ms"), false).unwrap();
        l.replace(temp("replaced", "1h"), false).unwrap();
        std::thread::sleep(std::time::Duration::from_millis(300));
        let names = || l.get_all().iter().map(|r| r.name.clone()).collect::<Vec<_>>();
        assert_eq!(names(), ["long", "replaced"]);
        std::thread::sleep(std::time::Duration::from_millis(600));
        assert_eq!(names(), ["replaced"]);
        // the timer ended with nothing due soon... and starts again
        l.replace(temp("again", "50ms"), false).unwrap();
        std::thread::sleep(std::time::Duration::from_millis(300));
        assert_eq!(names(), ["replaced"]);
    }

    /// Rule names are file names: one that points elsewhere is refused,
    /// from the GUI as from a rule file, and nothing is written or deleted
    /// outside the rules directory.
    #[test]
    fn names_cannot_leave_the_rules_directory() {
        let dir = tempfile::tempdir().unwrap();
        let rules = dir.path().join("rules");
        std::fs::create_dir(&rules).unwrap();
        let outside = dir.path().join("escaped.json");
        std::fs::write(&outside, "keep").unwrap();
        let l = Loader::new(false);
        l.load(rules.to_str().unwrap()).unwrap();
        let absolute = dir.path().join("abs").to_string_lossy().into_owned();
        for name in ["../escaped", absolute.as_str(), "", ".."] {
            assert!(
                l.replace(rule(name, ALLOW, false, OP_DST_PORT, "1"), true).is_err(),
                "{name:?}"
            );
            assert!(
                l.add(rule(name, ALLOW, false, OP_DST_PORT, "1"), true).is_err(),
                "{name:?}"
            );
            l.delete(name).unwrap();
        }
        assert_eq!(l.num_rules(), 0);
        assert_eq!(std::fs::read_to_string(&outside).unwrap(), "keep");
        assert!(!dir.path().join("abs.json").exists());
        // a rule file naming another file
        let mut r = rule("ok", ALLOW, false, OP_DST_PORT, "1");
        r.name = "../escaped".into();
        std::fs::write(rules.join("bad.json"), serde_json::to_string(&r).unwrap()).unwrap();
        assert!(l.load_rule(&rules.join("bad.json")).is_err());
        assert_eq!(l.num_rules(), 0);
    }

    #[test]
    fn disabled_rules_are_kept_but_inactive() {
        let l = Loader::new(false);
        let mut r = rule("d", DENY, true, OP_DST_PORT, "80");
        r.enabled = false;
        l.replace(r, false).unwrap();
        assert_eq!(l.num_rules(), 1);
        assert!(l.find_first_match(&con("/x", 80)).is_none());
    }

    #[test]
    fn live_reload() {
        let dir = tempfile::tempdir().unwrap();
        let l = Loader::new(true);
        l.load(dir.path().to_str().unwrap()).unwrap();
        let r = rule("live", ALLOW, false, OP_DST_PORT, "80");
        Loader::save(&r, &dir.path().join("live.json")).unwrap();
        let mut ok = false;
        for _ in 0..50 {
            std::thread::sleep(std::time::Duration::from_millis(50));
            if l.num_rules() == 1 {
                ok = true;
                break;
            }
        }
        assert!(ok, "rule not live-loaded");
        std::fs::remove_file(dir.path().join("live.json")).unwrap();
        for _ in 0..50 {
            std::thread::sleep(std::time::Duration::from_millis(50));
            if l.num_rules() == 0 {
                return;
            }
        }
        panic!("rule not live-deleted");
    }

    /// A reload replaces the rules in one step, and only once the new
    /// directory is read: one that can't be read changes nothing.
    #[test]
    fn reload_keeps_the_rules_it_cannot_replace() {
        let dir = tempfile::tempdir().unwrap();
        let (a, b) = (dir.path().join("a"), dir.path().join("b"));
        std::fs::create_dir(&a).unwrap();
        std::fs::create_dir(&b).unwrap();
        Loader::save(&rule("in-a", ALLOW, false, OP_DST_PORT, "1"), &a.join("in-a.json")).unwrap();
        Loader::save(&rule("in-b", ALLOW, false, OP_DST_PORT, "2"), &b.join("in-b.json")).unwrap();
        let l = Loader::new(false);
        l.reload(a.to_str().unwrap()).unwrap();
        let mut temp = rule("temp", ALLOW, false, OP_DST_PORT, "3");
        temp.duration = "1h".into();
        l.replace(temp, false).unwrap();
        let names = || l.get_all().iter().map(|r| r.name.clone()).collect::<Vec<_>>();
        assert_eq!(names(), ["in-a", "temp"]);
        let file = a.join("in-a.json");
        for bad in [dir.path().join("missing"), file] {
            assert!(l.reload(bad.to_str().unwrap()).is_err());
            assert_eq!(names(), ["in-a", "temp"]);
            assert_eq!(l.path(), std::fs::canonicalize(&a).unwrap().to_str().unwrap());
        }
        l.reload(b.to_str().unwrap()).unwrap();
        assert_eq!(names(), ["in-b"]);
        assert_eq!(l.path(), std::fs::canonicalize(&b).unwrap().to_str().unwrap());
    }

    /// A rule file replaced by unlinking it, then creating the new one
    /// (`install`, `rm && cp`): the new file and its rule stay.
    #[test]
    fn live_reload_of_a_replaced_file() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("live.json");
        Loader::save(&rule("live", ALLOW, false, OP_DST_PORT, "1"), &file).unwrap();
        let l = Loader::new(true);
        l.load(dir.path().to_str().unwrap()).unwrap();
        for port in 2..12 {
            std::fs::remove_file(&file).unwrap();
            Loader::save(&rule("live", ALLOW, false, OP_DST_PORT, &port.to_string()), &file).unwrap();
            let mut seen = false;
            for _ in 0..50 {
                std::thread::sleep(std::time::Duration::from_millis(20));
                if l.find_first_match(&con("/x", port)).is_some() {
                    seen = true;
                    break;
                }
            }
            assert!(seen, "rule for port {port} not live-loaded");
        }
        // the last events are handled too
        std::thread::sleep(std::time::Duration::from_millis(300));
        assert!(file.exists(), "the new rule file was deleted");
        assert_eq!(l.num_rules(), 1);
        assert!(l.find_first_match(&con("/x", 11)).is_some());
    }
}
