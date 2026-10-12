//! Network (AS) names of IP addresses, like upstream's optional pyasn
//! lookup: a pyasn IPASN database (`ipasn_db.dat.gz`: lines
//! `prefix<TAB>asn`, `;` comments, gzipped or plain) and `asnames.json`
//! (`{"asn": "name"}`). Nothing is shown when no database is installed.

use parking_lot::Mutex;
use std::collections::HashMap;
use std::io::{BufRead, BufReader, Read};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;

/// Database file names, as upstream looks for them.
pub const IPASN_FILE: &str = "ipasn_db.dat.gz";
pub const NAMES_FILE: &str = "asnames.json";
/// The copies shipped with python3-pyasn (upstream's fallback).
const PYASN_IPASN: &str = "/usr/lib/python3/dist-packages/data/ipasn_20140513_v12.dat.gz";
const PYASN_NAMES: &str = "/usr/lib/python3/dist-packages/data/asnames.json";

/// Prefixes by length, each sorted by network: longest prefix match.
#[derive(Default)]
pub struct AsnDb {
    v4: Vec<Vec<(u32, u32)>>,
    v6: Vec<Vec<(u128, u32)>>,
    names: HashMap<u32, String>,
}

fn mask4(len: usize) -> u32 {
    if len == 0 {
        0
    } else {
        u32::MAX << (32 - len)
    }
}

fn mask6(len: usize) -> u128 {
    if len == 0 {
        0
    } else {
        u128::MAX << (128 - len)
    }
}

impl AsnDb {
    /// Reads an IPASN database and optionally the AS names (JSON text).
    /// Lines that are not `prefix asn` are skipped.
    pub fn parse(ipasn: &mut dyn BufRead, names: Option<&str>) -> std::io::Result<AsnDb> {
        let mut db = AsnDb {
            v4: vec![Vec::new(); 33],
            v6: vec![Vec::new(); 129],
            names: HashMap::new(),
        };
        let mut line = String::new();
        while {
            line.clear();
            ipasn.read_line(&mut line)? > 0
        } {
            let l = line.trim();
            if l.is_empty() || l.starts_with(';') {
                continue;
            }
            let mut parts = l.split_whitespace();
            let (Some(prefix), Some(asn)) = (parts.next(), parts.next()) else {
                continue;
            };
            let Ok(asn) = asn.parse::<u32>() else { continue };
            let Some((addr, len)) = prefix.split_once('/') else {
                continue;
            };
            let (Ok(addr), Ok(len)) = (addr.parse::<IpAddr>(), len.parse::<usize>()) else {
                continue;
            };
            match addr {
                IpAddr::V4(a) if len <= 32 => db.v4[len].push((u32::from(a) & mask4(len), asn)),
                IpAddr::V6(a) if len <= 128 => db.v6[len].push((u128::from(a) & mask6(len), asn)),
                _ => {}
            }
        }
        for v in &mut db.v4 {
            v.sort_unstable();
            v.dedup_by_key(|e| e.0);
        }
        for v in &mut db.v6 {
            v.sort_unstable();
            v.dedup_by_key(|e| e.0);
        }
        if let Some(json) = names {
            let map: HashMap<String, String> = serde_json::from_str(json).unwrap_or_default();
            db.names = map
                .into_iter()
                .filter_map(|(k, v)| Some((k.trim().parse().ok()?, v)))
                .collect();
        }
        Ok(db)
    }

    /// Loads the files (the IPASN one gzipped or not).
    pub fn load(ipasn: &Path, names: Option<&Path>) -> anyhow::Result<AsnDb> {
        let mut file = BufReader::new(std::fs::File::open(ipasn)?);
        let gzipped = file.fill_buf()?.starts_with(&[0x1f, 0x8b]);
        let mut reader: Box<dyn BufRead> = if gzipped {
            Box::new(BufReader::new(flate2::read::MultiGzDecoder::new(file)))
        } else {
            Box::new(file)
        };
        let names = match names {
            Some(p) => {
                let mut s = String::new();
                std::fs::File::open(p)?.read_to_string(&mut s)?;
                Some(s)
            }
            None => None,
        };
        Ok(AsnDb::parse(&mut reader, names.as_deref())?)
    }

    /// The AS number of the longest prefix containing `ip`.
    pub fn lookup(&self, ip: IpAddr) -> Option<u32> {
        match ip {
            IpAddr::V4(a) => {
                let a = u32::from(a);
                (0..=32).rev().find_map(|len| {
                    let v = &self.v4[len];
                    let key = a & mask4(len);
                    v.binary_search_by_key(&key, |e| e.0).ok().map(|i| v[i].1)
                })
            }
            IpAddr::V6(a) => {
                if let Some(v4) = a.to_ipv4_mapped() {
                    return self.lookup(IpAddr::V4(v4));
                }
                let a = u128::from(a);
                (0..=128).rev().find_map(|len| {
                    let v = &self.v6[len];
                    let key = a & mask6(len);
                    v.binary_search_by_key(&key, |e| e.0).ok().map(|i| v[i].1)
                })
            }
        }
    }

    /// The network name of `ip` ("AS<number>" when the names file lacks
    /// it), or None when the database has no prefix for it.
    pub fn name(&self, ip: &str) -> Option<String> {
        let asn = self.lookup(ip.trim().parse().ok()?)?;
        Some(
            self.names
                .get(&asn)
                .filter(|n| !n.is_empty())
                .cloned()
                .unwrap_or_else(|| format!("AS{asn}")),
        )
    }
}

/// The database files: the first IPASN database found in `dirs`, then
/// python3-pyasn's; the AS names likewise (each found on its own, like
/// upstream).
pub fn find(dirs: &[PathBuf]) -> Option<(PathBuf, Option<PathBuf>)> {
    let first = |file: &str, fallback: &str| {
        dirs.iter()
            .map(|d| d.join(file))
            .chain(std::iter::once(PathBuf::from(fallback)))
            .find(|p| p.is_file())
    };
    Some((first(IPASN_FILE, PYASN_IPASN)?, first(NAMES_FILE, PYASN_NAMES)))
}

/// The directories searched: `own` (the settings folder), then upstream's
/// `~/.config/opensnitch`.
pub fn default_dirs(own: Option<&Path>) -> Vec<PathBuf> {
    let mut dirs: Vec<PathBuf> = own.map(Path::to_path_buf).into_iter().collect();
    let config = std::env::var_os("XDG_CONFIG_HOME")
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
        .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".config")));
    if let Some(c) = config {
        dirs.push(c.join("opensnitch"));
    }
    dirs
}

enum State {
    Unloaded,
    Loading,
    Ready(Arc<AsnDb>),
    Missing,
}

/// The database, loaded in a thread on first use (a full table takes a
/// moment to read).
pub struct Lookup {
    dirs: Vec<PathBuf>,
    state: Arc<Mutex<State>>,
}

impl Lookup {
    pub fn new(dirs: Vec<PathBuf>) -> Lookup {
        Lookup {
            dirs,
            state: Arc::new(Mutex::new(State::Unloaded)),
        }
    }

    /// The database once loaded. The first call starts loading it and
    /// returns None; `loaded` runs when it is ready.
    pub fn get(&self, loaded: impl FnOnce() + Send + 'static) -> Option<Arc<AsnDb>> {
        let mut state = self.state.lock();
        match &*state {
            State::Ready(db) => return Some(db.clone()),
            State::Loading | State::Missing => return None,
            State::Unloaded => {}
        }
        let Some((ipasn, names)) = find(&self.dirs) else {
            *state = State::Missing;
            return None;
        };
        *state = State::Loading;
        let shared = self.state.clone();
        std::thread::spawn(move || match AsnDb::load(&ipasn, names.as_deref()) {
            Ok(db) => {
                *shared.lock() = State::Ready(Arc::new(db));
                loaded();
            }
            Err(e) => {
                eprintln!("unable to load the network names database {}: {e}", ipasn.display());
                *shared.lock() = State::Missing;
            }
        });
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    const IPASN: &str =
        "; IP-ASN32-DAT file\n; Prefixes-v4: 3\n;\n1.0.0.0/24\t13335\n10.0.0.0/8\t64500\n10.1.0.0/16\t64501\n\
                         bogus line\n2001:db8::/32\t64502\n";
    const NAMES: &str = r#"{"13335": "CLOUDFLARENET, US", "64500": "EXAMPLE-NET", "64502": ""}"#;

    #[test]
    fn longest_prefix_and_names() {
        let db = AsnDb::parse(&mut IPASN.as_bytes(), Some(NAMES)).unwrap();
        assert_eq!(db.name("1.0.0.1").as_deref(), Some("CLOUDFLARENET, US"));
        assert_eq!(db.name("10.200.0.1").as_deref(), Some("EXAMPLE-NET"));
        // the most specific prefix wins; no name: the number
        assert_eq!(db.name("10.1.2.3").as_deref(), Some("AS64501"));
        assert_eq!(db.name("2001:db8::1").as_deref(), Some("AS64502"));
        assert_eq!(db.name("::ffff:1.0.0.7").as_deref(), Some("CLOUDFLARENET, US"));
        assert_eq!(db.name("192.0.2.1"), None);
        assert_eq!(db.name("not an ip"), None);
    }

    #[test]
    fn gzipped_files_load_in_the_background() {
        let dir = tempfile::tempdir().unwrap();
        assert!(find(&[dir.path().to_path_buf()]).is_none_or(|(p, _)| p.starts_with("/usr")));
        let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        gz.write_all(IPASN.as_bytes()).unwrap();
        std::fs::write(dir.path().join(IPASN_FILE), gz.finish().unwrap()).unwrap();
        std::fs::write(dir.path().join(NAMES_FILE), NAMES).unwrap();
        let lookup = Lookup::new(vec![dir.path().to_path_buf()]);
        let (tx, rx) = std::sync::mpsc::channel();
        assert!(lookup.get(move || tx.send(()).unwrap()).is_none());
        rx.recv_timeout(std::time::Duration::from_secs(10)).unwrap();
        let db = lookup.get(|| {}).unwrap();
        assert_eq!(db.name("1.0.0.1").as_deref(), Some("CLOUDFLARENET, US"));
        // a plain (not gzipped) database too
        std::fs::write(dir.path().join(IPASN_FILE), IPASN).unwrap();
        let db = AsnDb::load(&dir.path().join(IPASN_FILE), None).unwrap();
        assert_eq!(db.name("1.0.0.1").as_deref(), Some("AS13335"));
    }
}
