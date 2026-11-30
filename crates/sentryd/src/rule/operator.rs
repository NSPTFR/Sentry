//! Rule operators: what part of a connection is compared, and how.

use super::aliases;
use super::lists::{ListKind, ListsMonitor};
use crate::conman::Connection;
use crate::procmon;
use ipnet::IpNet;
use regex::Regex;
use serde::{Deserialize, Deserializer, Serialize};
use std::net::IpAddr;
use std::sync::Arc;

// Operator types
pub const SIMPLE: &str = "simple";
pub const REGEXP: &str = "regexp";
pub const COMPLEX: &str = "complex";
pub const LIST: &str = "list";
pub const NETWORK: &str = "network";
pub const LISTS: &str = "lists";
pub const RANGE: &str = "range";

// Operands
pub const OP_TRUE: &str = "true";
pub const OP_PROCESS_ID: &str = "process.id";
pub const OP_PROCESS_PATH: &str = "process.path";
pub const OP_PROCESS_PARENT_PATH: &str = "process.parent.path";
pub const OP_PROCESS_CMD: &str = "process.command";
pub const OP_PROCESS_ENV_PREFIX: &str = "process.env.";
pub const OP_PROCESS_HASH_MD5: &str = "process.hash.md5";
pub const OP_PROCESS_HASH_SHA1: &str = "process.hash.sha1";
pub const OP_USER_ID: &str = "user.id";
pub const OP_USER_NAME: &str = "user.name";
pub const OP_SRC_IP: &str = "source.ip";
pub const OP_SRC_PORT: &str = "source.port";
pub const OP_DST_IP: &str = "dest.ip";
pub const OP_DST_HOST: &str = "dest.host";
pub const OP_DST_PORT: &str = "dest.port";
pub const OP_DST_NETWORK: &str = "dest.network";
pub const OP_SRC_NETWORK: &str = "source.network";
pub const OP_PROTO: &str = "protocol";
pub const OP_IFACE_IN: &str = "iface.in";
pub const OP_IFACE_OUT: &str = "iface.out";
pub const OP_LIST: &str = "list";
pub const OP_DOMAINS_LISTS: &str = "lists.domains";
pub const OP_DOMAINS_REGEXP_LISTS: &str = "lists.domains_regexp";
pub const OP_IP_LISTS: &str = "lists.ips";
pub const OP_NET_LISTS: &str = "lists.nets";
pub const OP_HASH_MD5_LISTS: &str = "lists.hash.md5";

#[derive(Debug)]
enum Matcher {
    True,
    Simple(String),
    Hash(String),
    Regexp(Regex),
    Range(u64, u64),
    Network(Vec<IpNet>),
    Lists(ListsMonitor),
    List,
}

fn null_as_empty<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<Operator>, D::Error> {
    Ok(Option::<Vec<Operator>>::deserialize(d)?.unwrap_or_default())
}

/// JSON field order matches upstream rule files.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct Operator {
    #[serde(default)]
    pub operand: String,
    #[serde(default)]
    pub data: String,
    #[serde(rename = "type", default)]
    pub op_type: String,
    #[serde(default, deserialize_with = "null_as_empty")]
    pub list: Vec<Operator>,
    #[serde(default)]
    pub sensitive: bool,
    #[serde(skip)]
    compiled: Option<Arc<Matcher>>,
}

impl Operator {
    pub fn new(op_type: &str, sensitive: bool, operand: &str, data: &str) -> Operator {
        Operator {
            op_type: op_type.to_string(),
            sensitive,
            operand: operand.to_string(),
            data: data.to_string(),
            list: Vec::new(),
            compiled: None,
        }
    }

    pub fn is_compiled(&self) -> bool {
        self.compiled.is_some()
    }

    /// For `list` operators saved with their children serialized in `data`,
    /// expands them into `list`.
    pub fn unmarshal_list(&mut self) -> Result<(), String> {
        if self.op_type == LIST && self.list.is_empty() && !self.data.is_empty() {
            self.list =
                serde_json::from_str(&self.data).map_err(|e| format!("error loading rule of type list: {e}"))?;
            self.data.clear();
        }
        Ok(())
    }

    /// Validates the operator and prepares it for matching.
    pub fn compile(&mut self) -> Result<(), String> {
        if self.compiled.is_some() {
            return Ok(());
        }
        let t = self.op_type.as_str();
        if !(t == SIMPLE || t == REGEXP || t == LIST) && self.operand != OP_TRUE && self.data.is_empty() {
            return Err(format!("Operand {} cannot be empty ({})", self.operand, self.op_type));
        }
        let matcher = if self.operand == OP_TRUE {
            Matcher::True
        } else {
            match t {
                SIMPLE => {
                    if self.operand == OP_USER_NAME {
                        let uid = lookup_uid(&self.data)
                            .ok_or_else(|| format!("user.name Operand error: unknown user {}", self.data))?;
                        Matcher::Simple(uid.to_string())
                    } else if self.operand == OP_PROCESS_HASH_MD5 || self.operand == OP_PROCESS_HASH_SHA1 {
                        Matcher::Hash(self.data.clone())
                    } else {
                        Matcher::Simple(self.data.clone())
                    }
                }
                RANGE => {
                    let compact = self.data.replace(' ', "");
                    let (lo, hi) = compact
                        .split_once('-')
                        .ok_or_else(|| format!("Range format error: expected 'min-max', got '{}'", self.data))?;
                    let lo: u64 = lo.parse().map_err(|e| format!("Range min parsing error: {e}"))?;
                    let hi: u64 = hi.parse().map_err(|e| format!("Range max parsing error: {e}"))?;
                    if lo > hi {
                        return Err(format!("Range error: min ({lo}) cannot be greater than max ({hi})"));
                    }
                    Matcher::Range(lo, hi)
                }
                REGEXP => {
                    let pattern = if self.sensitive {
                        self.data.clone()
                    } else {
                        format!("(?i){}", self.data)
                    };
                    Matcher::Regexp(Regex::new(&pattern).map_err(|e| e.to_string())?)
                }
                LIST => {
                    self.operand = OP_LIST.into();
                    for child in self.list.iter_mut() {
                        child.compile()?;
                    }
                    Matcher::List
                }
                NETWORK => {
                    if self.operand != OP_DST_NETWORK && self.operand != OP_SRC_NETWORK {
                        return Err(format!("operand {} is not allowed with type {}", self.operand, NETWORK));
                    }
                    match aliases::get(&self.data) {
                        Some(nets) => Matcher::Network(nets),
                        None => {
                            let net: IpNet = self
                                .data
                                .trim()
                                .parse()
                                .map_err(|e| format!("CIDR parsing error: {e}"))?;
                            Matcher::Network(vec![net])
                        }
                    }
                }
                LISTS => {
                    let kind = match self.operand.as_str() {
                        OP_DOMAINS_LISTS => ListKind::Domains,
                        OP_DOMAINS_REGEXP_LISTS => ListKind::DomainsRegexp,
                        OP_IP_LISTS => ListKind::Ips,
                        OP_NET_LISTS => ListKind::Nets,
                        OP_HASH_MD5_LISTS => ListKind::Md5,
                        _ => return Err(format!("Unknown Lists operand {}", self.operand)),
                    };
                    Matcher::Lists(ListsMonitor::start(&self.data, kind, self.sensitive))
                }
                _ => return Err(format!("Unknown Operator type {}", self.op_type)),
            }
        };
        crate::trace!("Operator compiled: {}", self);
        self.compiled = Some(Arc::new(matcher));
        Ok(())
    }

    fn cmp(&self, m: &Matcher, v: &str) -> bool {
        match m {
            Matcher::True => true,
            Matcher::Simple(d) => {
                if self.sensitive {
                    v == d
                } else {
                    v.eq_ignore_ascii_case(d) || v.to_lowercase() == d.to_lowercase()
                }
            }
            Matcher::Hash(d) => v.is_empty() || v == d,
            Matcher::Regexp(re) => re.is_match(v),
            Matcher::Range(lo, hi) => v.parse::<u64>().map(|n| n >= *lo && n <= *hi).unwrap_or(false),
            Matcher::Lists(l) => l.matches_str(v),
            Matcher::Network(_) | Matcher::List => false,
        }
    }

    fn cmp_ip(&self, m: &Matcher, ip: &IpAddr) -> bool {
        let ip = canonical(ip);
        match m {
            Matcher::Network(nets) => nets.iter().any(|n| n.contains(&ip)),
            Matcher::Lists(l) => l.matches_ip(&ip),
            other => self.cmp(other, &ip.to_string()),
        }
    }

    pub fn matches(&self, con: &Connection, has_checksums: bool) -> bool {
        let Some(m) = self.compiled.as_deref() else {
            return false;
        };
        if matches!(m, Matcher::True) {
            return true;
        }
        let p = &con.process;
        match self.operand.as_str() {
            OP_LIST => self.list.iter().all(|o| o.matches(con, has_checksums)),
            OP_PROCESS_PATH => self.cmp(m, &p.path),
            OP_PROCESS_CMD => self.cmp(m, &p.args.join(" ")),
            // (a connection to an address no name is known for has no
            // host to match, whatever the pattern accepts)
            OP_DST_HOST | OP_DOMAINS_LISTS | OP_DOMAINS_REGEXP_LISTS => {
                !con.dst_host.is_empty() && self.cmp(m, &con.dst_host)
            }
            OP_DST_IP | OP_IP_LISTS | OP_NET_LISTS | OP_DST_NETWORK => self.cmp_ip(m, &con.dst_ip),
            OP_SRC_IP | OP_SRC_NETWORK => self.cmp_ip(m, &con.src_ip),
            OP_DST_PORT => self.cmp(m, &con.dst_port.to_string()),
            OP_SRC_PORT => self.cmp(m, &con.src_port.to_string()),
            OP_HASH_MD5_LISTS => self.cmp(m, &p.checksum(procmon::HASH_MD5).unwrap_or_default()),
            OP_USER_ID | OP_USER_NAME => self.cmp(m, &con.user_id.to_string()),
            OP_IFACE_IN => iface_name(con.iface_in).is_some_and(|n| self.cmp(m, &n)),
            OP_IFACE_OUT => iface_name(con.iface_out).is_some_and(|n| self.cmp(m, &n)),
            OP_PROCESS_HASH_MD5 | OP_PROCESS_HASH_SHA1 => {
                if !has_checksums {
                    return true;
                }
                let sums = p.checksums.read();
                if sums.is_empty() {
                    return true;
                }
                sums.values().any(|v| self.cmp(m, v))
            }
            OP_PROTO => self.cmp(m, &con.protocol),
            OP_PROCESS_ID => self.cmp(m, &p.pid.to_string()),
            OP_PROCESS_PARENT_PATH => p.parent_paths().any(|pp| self.cmp(m, pp)),
            op if op.starts_with(OP_PROCESS_ENV_PREFIX) => {
                let name = op[OP_PROCESS_ENV_PREFIX.len()..].trim();
                self.cmp(m, p.env.get(name).map(String::as_str).unwrap_or(""))
            }
            _ => false,
        }
    }

    /// Data to display/serialize, replacing IPs by their network alias.
    pub fn serialize_data(&self) -> String {
        aliases::alias_for_ip(&self.data).unwrap_or_else(|| self.data.clone())
    }
}

impl std::fmt::Display for Operator {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let how = if self.op_type == REGEXP { "matches" } else { "is" };
        write!(
            f,
            "{} {} '{}'",
            crate::log::bold(&self.operand),
            how,
            crate::log::yellow(&self.data)
        )
    }
}

fn canonical(ip: &IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(*ip),
        _ => *ip,
    }
}

fn iface_name(idx: u32) -> Option<String> {
    if idx == 0 {
        return None;
    }
    let mut buf = [0 as libc::c_char; libc::IF_NAMESIZE];
    // SAFETY: buf is IF_NAMESIZE bytes as required by if_indextoname.
    let r = unsafe { libc::if_indextoname(idx, buf.as_mut_ptr()) };
    if r.is_null() {
        return None;
    }
    // SAFETY: on success the buffer holds a NUL-terminated name.
    Some(
        unsafe { std::ffi::CStr::from_ptr(buf.as_ptr()) }
            .to_string_lossy()
            .into_owned(),
    )
}

/// Resolves a user name to its uid as the system does (NSS): users of
/// LDAP, sssd, systemd-homed or userdb too, not only those of /etc/passwd
/// (a rule on another one was refused).
pub fn lookup_uid(name: &str) -> Option<u32> {
    let name = std::ffi::CString::new(name).ok()?;
    let mut buf: Vec<libc::c_char> = vec![0; 1024];
    loop {
        // SAFETY: a passwd and a result pointer to fill, and a buffer of
        // buf.len() bytes for its strings, all valid for the call.
        let (r, found, uid) = unsafe {
            let mut pwd: libc::passwd = std::mem::zeroed();
            let mut found: *mut libc::passwd = std::ptr::null_mut();
            let r = libc::getpwnam_r(name.as_ptr(), &mut pwd, buf.as_mut_ptr(), buf.len(), &mut found);
            (r, !found.is_null(), pwd.pw_uid)
        };
        match r {
            0 => return found.then_some(uid),
            libc::ERANGE if buf.len() < 1 << 20 => buf.resize(buf.len() * 2, 0),
            libc::EINTR => {}
            _ => return None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::procmon::Process;

    fn con() -> Connection {
        let mut p = Process::empty(1234, "curl");
        p.path = "/usr/bin/curl".into();
        p.args = vec!["curl".into(), "-s".into(), "https://example.org".into()];
        p.env.insert("HOME".into(), "/home/user".into());
        p.tree = vec![
            ("/usr/bin/curl".into(), 1234),
            ("/usr/bin/bash".into(), 1000),
            ("/sbin/init".into(), 1),
        ];
        let mut c = Connection::new(
            "tcp",
            "192.168.1.10".parse().unwrap(),
            40000,
            "93.184.216.34".parse().unwrap(),
            443,
            Arc::new(p),
        );
        c.dst_host = "www.Example.org".into();
        c.user_id = 1000;
        c
    }

    fn check(t: &str, operand: &str, data: &str, sensitive: bool) -> bool {
        let mut o = Operator::new(t, sensitive, operand, data);
        o.compile().unwrap();
        o.matches(&con(), false)
    }

    #[test]
    fn simple() {
        assert!(check(SIMPLE, OP_PROCESS_PATH, "/usr/bin/curl", false));
        assert!(!check(SIMPLE, OP_PROCESS_PATH, "/usr/bin/wget", false));
        assert!(check(SIMPLE, OP_DST_HOST, "www.example.org", false));
        assert!(!check(SIMPLE, OP_DST_HOST, "www.example.org", true));
        assert!(check(SIMPLE, OP_DST_PORT, "443", false));
        assert!(check(SIMPLE, OP_DST_IP, "93.184.216.34", false));
        assert!(check(SIMPLE, OP_USER_ID, "1000", false));
        assert!(check(SIMPLE, OP_PROTO, "TCP", false));
        assert!(check(SIMPLE, OP_PROCESS_ID, "1234", false));
        assert!(check(SIMPLE, OP_PROCESS_CMD, "curl -s https://example.org", false));
        assert!(check(SIMPLE, "process.env.HOME", "/home/user", false));
        assert!(check(SIMPLE, OP_PROCESS_PARENT_PATH, "/usr/bin/bash", false));
        assert!(!check(SIMPLE, OP_PROCESS_PARENT_PATH, "/usr/bin/curl", false));
        assert!(check(SIMPLE, OP_TRUE, "", false));
    }

    #[test]
    fn user_name() {
        assert!(check(SIMPLE, OP_USER_NAME, "root", false) == (con().user_id == 0));
        let mut o = Operator::new(SIMPLE, false, OP_USER_NAME, "no-such-user-xyz");
        assert!(o.compile().is_err());
        assert_eq!(lookup_uid("no\0such"), None);
    }

    /// Users are those the system knows (NSS, as getent lists them), not
    /// only those of /etc/passwd.
    #[test]
    fn user_names_of_the_system() {
        assert_eq!(lookup_uid("root"), Some(0));
        let Ok(out) = std::process::Command::new("getent").arg("passwd").output() else {
            return; // no getent here
        };
        let mut seen = 0;
        for line in String::from_utf8_lossy(&out.stdout).lines() {
            let f: Vec<&str> = line.split(':').collect();
            if let [name, _, uid, ..] = f[..] {
                assert_eq!(lookup_uid(name), uid.parse().ok(), "{line}");
                seen += 1;
            }
        }
        assert!(seen > 0);
    }

    #[test]
    fn regexp() {
        assert!(check(REGEXP, OP_DST_HOST, r"^.*\.example\.org$", false));
        assert!(!check(REGEXP, OP_DST_HOST, r"^.*\.example\.org$", true));
        assert!(check(REGEXP, OP_PROCESS_PATH, "^/usr/bin/(curl|wget)$", false));
        let mut o = Operator::new(REGEXP, false, OP_PROCESS_PATH, "^(/di(rmngr$");
        assert!(o.compile().is_err());
    }

    /// A connection to an address no name is known for matches no host
    /// rule, not even one whose pattern accepts the empty string.
    #[test]
    fn no_host_matches_no_host_rule() {
        let mut c = con();
        c.dst_host.clear();
        for (t, data) in [(REGEXP, ".*"), (REGEXP, r"^(.*\.)?$"), (SIMPLE, "")] {
            let mut o = Operator::new(t, false, OP_DST_HOST, data);
            o.compile().unwrap();
            assert!(!o.matches(&c, false), "{t} {data:?}");
        }
        // with a host they do apply
        assert!(check(REGEXP, OP_DST_HOST, ".*", false));
    }

    #[test]
    fn network_and_range() {
        assert!(check(NETWORK, OP_DST_NETWORK, "93.184.216.0/24", false));
        assert!(!check(NETWORK, OP_DST_NETWORK, "10.0.0.0/8", false));
        assert!(check(NETWORK, OP_SRC_NETWORK, "192.168.0.0/16", false));
        aliases::insert("TESTLAN", &["192.168.0.0/16", "10.0.0.0/8"]);
        assert!(check(NETWORK, OP_SRC_NETWORK, "TESTLAN", false));
        assert!(check(RANGE, OP_DST_PORT, "400 - 500", false));
        assert!(!check(RANGE, OP_DST_PORT, "1-442", false));
        assert!(Operator::new(RANGE, false, OP_DST_PORT, "9-1").compile().is_err());
        assert!(Operator::new(NETWORK, false, OP_DST_NETWORK, "").compile().is_err());
    }

    #[test]
    fn list() {
        let mut o = Operator::new(LIST, false, OP_LIST, "");
        o.list = vec![
            Operator::new(SIMPLE, false, OP_PROCESS_PATH, "/usr/bin/curl"),
            Operator::new(SIMPLE, false, OP_DST_PORT, "443"),
        ];
        o.compile().unwrap();
        assert!(o.matches(&con(), false));
        o.list.push(Operator::new(SIMPLE, false, OP_DST_PORT, "80"));
        o.compiled = None;
        o.compile().unwrap();
        assert!(!o.matches(&con(), false));
    }

    #[test]
    fn list_from_data() {
        let mut o = Operator::new(
            LIST,
            false,
            OP_LIST,
            r#"[{"type":"simple","operand":"dest.port","data":"443","sensitive":false,"list":null}]"#,
        );
        o.unmarshal_list().unwrap();
        assert_eq!(o.list.len(), 1);
        assert!(o.data.is_empty());
    }

    #[test]
    fn checksums() {
        assert!(check(SIMPLE, OP_PROCESS_HASH_MD5, "abc", false));
        let c = con();
        c.process
            .checksums
            .write()
            .insert(procmon::HASH_MD5.into(), "abc".into());
        let mut o = Operator::new(SIMPLE, false, OP_PROCESS_HASH_MD5, "def");
        o.compile().unwrap();
        assert!(!o.matches(&c, true));
        assert!(o.matches(&c, false));
    }
}
