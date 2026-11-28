//! Blocklists loaded from a directory and reloaded when files change
//! (operators of type `lists`).

use super::aliases::parse_net;
use ipnet::IpNet;
use parking_lot::RwLock;
use regex::Regex;
use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, SystemTime};

const POLL_INTERVAL: Duration = Duration::from_secs(4);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ListKind {
    /// hosts-file format: `0.0.0.0 domain`
    Domains,
    /// one regexp per line
    DomainsRegexp,
    /// one IP or CIDR per line
    Ips,
    /// one CIDR (or IP) per line
    Nets,
    /// one md5 hash per line
    Md5,
}

#[derive(Debug, Default)]
pub struct Snapshot {
    exact: HashSet<String>,
    /// `*.example.com` / `.example.com` entries, stored as "example.com".
    wildcard_suffixes: HashSet<String>,
    globs: Vec<Vec<glob::Pattern>>,
    nets: Vec<IpNet>,
    regexps: Vec<Regex>,
}

impl Snapshot {
    pub fn len(&self) -> usize {
        self.exact.len() + self.wildcard_suffixes.len() + self.globs.len() + self.nets.len() + self.regexps.len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    fn match_domain(&self, host: &str) -> bool {
        if self.exact.contains(host) {
            return true;
        }
        // Wildcards match strict subdomains only.
        let mut rest = host;
        while let Some((_, tail)) = rest.split_once('.') {
            if self.wildcard_suffixes.contains(tail) {
                return true;
            }
            rest = tail;
        }
        let labels: Vec<&str> = host.split('.').collect();
        self.globs
            .iter()
            .any(|g| g.len() == labels.len() && g.iter().zip(&labels).all(|(p, l)| p.matches(l)))
    }
}

fn wildcard_suffix(host: &str) -> Option<&str> {
    let s = host.strip_prefix("*.").or_else(|| host.strip_prefix('.'))?;
    let s = s.trim_matches('.');
    (!s.is_empty()).then_some(s)
}

/// Parses one line of a hosts-format list, returning the domain.
fn hosts_line(line: &str) -> Option<&str> {
    let line = line.trim();
    if line.len() < 9 {
        return None;
    }
    let host = line
        .strip_prefix("0.0.0.0")
        .or_else(|| line.strip_prefix("127.0.0.1"))?
        .trim();
    let host = host.split_whitespace().next()?;
    if matches!(host, "local" | "localhost" | "localhost.localdomain" | "broadcasthost") {
        return None;
    }
    Some(host)
}

fn lines(raw: &str) -> impl Iterator<Item = &str> {
    raw.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
}

pub fn load_snapshot(dir: &str, kind: ListKind, sensitive: bool) -> Snapshot {
    let mut snap = Snapshot::default();
    for file in list_files(dir) {
        let raw = match std::fs::read_to_string(&file) {
            Ok(r) => r,
            Err(e) => {
                crate::warning!("Error reading list {}: {}", file.display(), e);
                continue;
            }
        };
        match kind {
            ListKind::Domains => {
                for host in raw.lines().filter_map(hosts_line) {
                    let host = if sensitive {
                        host.to_string()
                    } else {
                        host.to_lowercase()
                    };
                    if let Some(suffix) = wildcard_suffix(&host) {
                        snap.wildcard_suffixes.insert(suffix.to_string());
                    } else if host.contains(['*', '?', '[', ']']) {
                        match host.split('.').map(glob::Pattern::new).collect::<Result<Vec<_>, _>>() {
                            Ok(g) => snap.globs.push(g),
                            Err(e) => {
                                crate::warning!("Error validating domain glob from list: {}, ({})", e, file.display())
                            }
                        }
                    } else {
                        snap.exact.insert(host);
                    }
                }
            }
            ListKind::DomainsRegexp => {
                for (n, l) in lines(&raw).enumerate() {
                    let pattern = if sensitive { l.to_string() } else { format!("(?i){l}") };
                    match Regex::new(&pattern) {
                        Ok(re) => snap.regexps.push(re),
                        Err(e) => {
                            crate::warning!("Error compiling regexp from list: {}, ({}:{})", e, n, file.display())
                        }
                    }
                }
            }
            ListKind::Ips | ListKind::Nets => {
                for l in lines(&raw) {
                    if let Ok(ip) = l.parse::<IpAddr>() {
                        // as looked up: an address has several spellings
                        snap.exact.insert(ip.to_string());
                    } else if let Some(net) = parse_net(l) {
                        snap.nets.push(net);
                    } else if kind == ListKind::Nets {
                        crate::warning!("Error parsing net from list: {} ({})", l, file.display());
                    }
                }
            }
            ListKind::Md5 => {
                for l in lines(&raw) {
                    snap.exact.insert(l.split_whitespace().next().unwrap_or(l).to_string());
                }
            }
        }
    }
    crate::info!("lists loaded from {}: {} entries", dir, snap.len());
    snap
}

/// Files matching `<dir>/*.*`, skipping hidden ones.
fn list_files(dir: &str) -> Vec<PathBuf> {
    let Ok(rd) = std::fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut files: Vec<PathBuf> = rd
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.is_file())
        .filter(|p| {
            p.file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| !n.starts_with('.') && n.contains('.'))
        })
        .collect();
    files.sort();
    files
}

fn mod_times(dir: &str) -> HashMap<PathBuf, SystemTime> {
    list_files(dir)
        .into_iter()
        .filter_map(|p| {
            let m = std::fs::metadata(&p).and_then(|m| m.modified()).ok()?;
            Some((p, m))
        })
        .collect()
}

struct Shared {
    snapshot: RwLock<Arc<Snapshot>>,
    stop: AtomicBool,
}

/// Owns a background thread that keeps the lists of `dir` up to date. The
/// thread stops when the monitor is dropped (rule deleted or replaced).
pub struct ListsMonitor {
    shared: Arc<Shared>,
    kind: ListKind,
    sensitive: bool,
}

impl std::fmt::Debug for ListsMonitor {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "ListsMonitor({:?}, {} entries)",
            self.kind,
            self.shared.snapshot.read().len()
        )
    }
}

impl ListsMonitor {
    pub fn start(dir: &str, kind: ListKind, sensitive: bool) -> ListsMonitor {
        crate::info!("loading lists: {:?}, {}", kind, dir);
        let shared = Arc::new(Shared {
            snapshot: RwLock::new(Arc::new(load_snapshot(dir, kind, sensitive))),
            stop: AtomicBool::new(false),
        });
        let weak = Arc::downgrade(&shared);
        let dir = dir.to_string();
        let _ = std::thread::Builder::new().name("lists-monitor".into()).spawn(move || {
            let mut last = mod_times(&dir);
            loop {
                std::thread::sleep(POLL_INTERVAL);
                let Some(shared) = weak.upgrade() else { break };
                if shared.stop.load(Ordering::Relaxed) {
                    break;
                }
                let now = mod_times(&dir);
                if now != last {
                    crate::debug!("lists changed in {}, reloading", dir);
                    *shared.snapshot.write() = Arc::new(load_snapshot(&dir, kind, sensitive));
                    last = now;
                }
            }
            crate::info!("lists monitor stopped: {}", dir);
        });
        ListsMonitor {
            shared,
            kind,
            sensitive,
        }
    }

    fn snapshot(&self) -> Arc<Snapshot> {
        self.shared.snapshot.read().clone()
    }

    pub fn matches_str(&self, v: &str) -> bool {
        if v.is_empty() {
            return false;
        }
        let s = self.snapshot();
        match self.kind {
            ListKind::Domains => {
                let v = if self.sensitive {
                    v.to_string()
                } else {
                    v.to_lowercase()
                };
                s.match_domain(&v)
            }
            ListKind::DomainsRegexp => s.regexps.iter().any(|re| re.is_match(v)),
            ListKind::Md5 => s.exact.contains(v),
            ListKind::Ips | ListKind::Nets => v.parse::<IpAddr>().is_ok_and(|ip| self.matches_ip(&ip)),
        }
    }

    pub fn matches_ip(&self, ip: &IpAddr) -> bool {
        let s = self.snapshot();
        s.exact.contains(&ip.to_string()) || s.nets.iter().any(|n| n.contains(ip))
    }

    pub fn len(&self) -> usize {
        self.snapshot().len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

impl Drop for ListsMonitor {
    fn drop(&mut self) {
        self.shared.stop.store(true, Ordering::Relaxed);
    }
}

pub fn exists(dir: &str) -> bool {
    Path::new(dir).is_dir()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn domains_list() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("ads.txt"),
            "# comment\n127.0.0.1 localhost\n0.0.0.0 ads.example.com\n0.0.0.0 *.tracker.net\n0.0.0.0 cdn?.Glob.org\nbad line\n",
        )
        .unwrap();
        std::fs::write(dir.path().join(".hidden.txt"), "0.0.0.0 hidden.example.com\n").unwrap();
        let m = ListsMonitor::start(dir.path().to_str().unwrap(), ListKind::Domains, false);
        assert!(m.matches_str("ads.example.com"));
        assert!(m.matches_str("ADS.example.com"));
        assert!(!m.matches_str("example.com"));
        assert!(m.matches_str("a.b.tracker.net"));
        assert!(!m.matches_str("tracker.net"));
        assert!(m.matches_str("cdn1.glob.org"));
        assert!(!m.matches_str("cdn12.glob.org"));
        assert!(!m.matches_str("hidden.example.com"));
        assert!(!m.matches_str("localhost"));
    }

    #[test]
    fn nets_and_regexps() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("nets.list"), "10.0.0.0/8\n1.2.3.4\n2001:db8::/32\n").unwrap();
        let m = ListsMonitor::start(dir.path().to_str().unwrap(), ListKind::Nets, false);
        assert!(m.matches_ip(&"10.1.2.3".parse().unwrap()));
        assert!(m.matches_ip(&"1.2.3.4".parse().unwrap()));
        assert!(m.matches_ip(&"2001:db8::1".parse().unwrap()));
        assert!(!m.matches_ip(&"8.8.8.8".parse().unwrap()));

        // addresses match whatever their spelling in the list
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("ips.list"), "2001:0DB8::0001\n2001:db8:0:0:0:0:0:2\n").unwrap();
        let m = ListsMonitor::start(dir.path().to_str().unwrap(), ListKind::Ips, false);
        assert!(m.matches_ip(&"2001:db8::1".parse().unwrap()));
        assert!(m.matches_str("2001:DB8::2"));
        assert!(!m.matches_ip(&"2001:db8::3".parse().unwrap()));

        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("re.list"), r"^.*\.doubleclick\.net$".to_string() + "\n").unwrap();
        let m = ListsMonitor::start(dir.path().to_str().unwrap(), ListKind::DomainsRegexp, false);
        assert!(m.matches_str("ad.DoubleClick.net"));
        assert!(!m.matches_str("doubleclick.com"));
    }
}
