//! Loads rules from disk, keeps them sorted, live-reloads the rules
//! directory and finds the rule matching a connection.

use super::{operator, Rule, ALWAYS, DENY, ONCE, REJECT};
use crate::conman::Connection;
use crate::procmon;
use notify::{EventKind, RecursiveMode, Watcher};
use parking_lot::{Mutex, RwLock};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Weak};

#[derive(Default)]
struct Inner {
    rules: HashMap<String, Arc<Rule>>,
    path: String,
}

pub struct Loader {
    inner: RwLock<Inner>,
    active: RwLock<Arc<Vec<Arc<Rule>>>>,
    checksums: AtomicBool,
    live_reload: bool,
    watcher: Mutex<Option<notify::RecommendedWatcher>>,
    me: Weak<Loader>,
}

impl Loader {
    pub fn new(live_reload: bool) -> Arc<Loader> {
        Arc::new_cyclic(|me| Loader {
            inner: RwLock::new(Inner::default()),
            active: RwLock::new(Arc::new(Vec::new())),
            checksums: AtomicBool::new(false),
            live_reload,
            watcher: Mutex::new(None),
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

    /// Drops every rule and loads the ones found in `path`.
    pub fn reload(&self, path: &str) -> anyhow::Result<()> {
        let path = if path.is_empty() { super::DEFAULT_PATH } else { path };
        crate::info!("rules.Loader.Reload(): {}", path);
        if !Path::new(path).exists() {
            anyhow::bail!("The new path '{}' does not exist", path);
        }
        *self.watcher.lock() = None;
        {
            let mut inner = self.inner.write();
            inner.rules.clear();
            self.sort(&inner);
        }
        self.load(path)
    }

    pub fn load(&self, path: &str) -> anyhow::Result<()> {
        if !Path::new(path).exists() {
            anyhow::bail!(
                "Path '{}' does not exist\nCreate it if you want to save rules to disk",
                path
            );
        }
        let path = crate::core::expand_path(path)?;
        self.inner.write().path = path.clone();
        let mut files: Vec<PathBuf> = std::fs::read_dir(&path)?
            .flatten()
            .map(|e| e.path())
            .filter(|p| p.extension().is_some_and(|e| e == "json"))
            .collect();
        files.sort();
        for f in files {
            if let Err(e) = self.load_rule(&f) {
                crate::warning!("{}", e);
            }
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
            for p in ev.paths.iter().filter(|p| p.extension().is_some_and(|e| e == "json")) {
                match ev.kind {
                    EventKind::Create(_) | EventKind::Modify(_) => {
                        if p.exists() {
                            crate::important!("Ruleset changed due to {}, reloading ...", p.display());
                            if let Err(e) = loader.load_rule(p) {
                                crate::warning!("{}", e);
                            }
                        } else {
                            loader.delete_rule_file(p);
                        }
                    }
                    EventKind::Remove(_) => {
                        crate::important!("Rule deleted {}", p.display());
                        loader.delete_rule_file(p);
                    }
                    _ => {}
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

    fn delete_rule_file(&self, p: &Path) {
        let Some(name) = p.file_stem().and_then(|s| s.to_str()) else {
            return;
        };
        let is_always = self.get(name).is_some_and(|r| r.duration == ALWAYS);
        if is_always {
            let _ = self.delete(name);
        }
    }

    /// Compiles a rule; disabled rules are only normalized.
    fn prepare(rule: &mut Rule) -> Result<(), String> {
        rule.operator.unmarshal_list()?;
        if rule.enabled {
            rule.operator
                .compile()
                .map_err(|e| format!("error compiling rule {}: {}", rule.name, e))?;
            Self::note_checksum_operands(rule);
        }
        Ok(())
    }

    pub fn load_rule(&self, file: &Path) -> anyhow::Result<()> {
        let raw = std::fs::read_to_string(file)
            .map_err(|e| anyhow::anyhow!("Error while reading {}: {}", file.display(), e))?;
        let mut rule: Rule = serde_json::from_str(&raw)
            .map_err(|e| anyhow::anyhow!("Error parsing rule from {}: {}", file.display(), e))?;
        Self::prepare(&mut rule).map_err(|e| anyhow::anyhow!("{} ({})", e, file.display()))?;
        crate::debug!("Loaded rule from {}: {}", file.display(), rule);
        self.insert(rule);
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
        let me = self.me.clone();
        std::thread::spawn(move || {
            std::thread::sleep(d);
            let Some(loader) = me.upgrade() else { return };
            let mut inner = loader.inner.write();
            if inner.rules.get(&rule.name).is_some_and(|cur| Arc::ptr_eq(cur, &rule)) {
                crate::info!("Temporary rule expired: {} - {}", rule.name, rule.duration);
                inner.rules.remove(&rule.name);
                loader.sort(&inner);
            }
        });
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

    /// Adds or replaces a rule by name.
    pub fn replace(&self, mut rule: Rule, save_to_disk: bool) -> anyhow::Result<Rule> {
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

    pub fn save(rule: &Rule, path: &Path) -> anyhow::Result<()> {
        use std::os::unix::fs::OpenOptionsExt;
        let raw = serde_json::to_string_pretty(rule)?;
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(path)
            .map_err(|e| anyhow::anyhow!("Error while saving rule {} to {}: {}", rule.name, path.display(), e))?;
        std::io::Write::write_all(&mut f, raw.as_bytes())?;
        Ok(())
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
        // once rules are never stored
        let mut once = rule("tmp", ALLOW, false, OP_DST_PORT, "1");
        once.duration = ONCE.into();
        l.add(once, false).unwrap();
        assert_eq!(l.num_rules(), 1);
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
}
