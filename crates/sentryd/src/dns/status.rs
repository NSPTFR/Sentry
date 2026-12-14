//! What systemd-resolved says of itself, as `resolvectl status`,
//! `show-server-state` and `statistics` show it, for the GUI: over its
//! varlink interfaces, which root may use.
//! - its DNS configuration, global and per interface: `DumpDNSConfiguration`
//!   (systemd 259), or the first reply of the Monitor's
//!   `SubscribeDNSConfiguration` (258);
//! - the state of its servers (`DumpServerState`) and its statistics
//!   (`DumpStatistics`), systemd 255 or later.
//!
//! An older systemd-resolved does not know some of these calls: what it
//! answers is sent, and why the rest is missing.

use super::resolved::MONITOR;
use serde::Serialize;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::io::{self, Read, Write};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::time::Duration;

/// systemd-resolved's interface.
pub const RESOLVE: &str = "/run/systemd/resolve/io.systemd.Resolve";
const DUMP_CONFIGURATION: &str = "io.systemd.Resolve.DumpDNSConfiguration";
const SUBSCRIBE_CONFIGURATION: &str = "io.systemd.Resolve.Monitor.SubscribeDNSConfiguration";
const DUMP_SERVERS: &str = "io.systemd.Resolve.Monitor.DumpServerState";
const DUMP_STATISTICS: &str = "io.systemd.Resolve.Monitor.DumpStatistics";
/// The longest wait for an answer.
const TIMEOUT: Duration = Duration::from_secs(2);
/// A longer reply is not one of systemd-resolved's.
const MAX_REPLY: usize = 4 << 20;

/// What systemd-resolved says, and what the daemon does with it.
#[derive(Debug, Default, Serialize)]
#[serde(rename_all = "PascalCase")]
pub struct Status {
    /// It answers.
    pub running: bool,
    /// Its DNS configurations: the global one first, then those of the
    /// interfaces (`DNSConfiguration` of io.systemd.Resolve).
    pub configuration: Option<Value>,
    /// The state of each of its servers (`ServerState`).
    pub servers: Option<Value>,
    /// Its transactions, cache and DNSSEC verdicts.
    pub statistics: Option<Value>,
    /// Why a part is missing (`Configuration`, `Servers`, `Statistics`):
    /// the varlink error it answered (`org.varlink.service.MethodNotFound`
    /// from an older one), or what went wrong.
    pub errors: BTreeMap<&'static str, String>,
    /// The daemon sends the DNS queries to it (`DNS.Redirect`).
    pub redirecting: bool,
    /// Those to IPv6 servers too (else they are refused).
    #[serde(rename = "RedirectingIPv6")]
    pub redirecting_ipv6: bool,
    /// The daemon follows what it resolves (its monitor).
    pub following: bool,
}

#[derive(Debug)]
enum CallError {
    /// No one answers there.
    Unreachable(io::Error),
    /// It answered this varlink error.
    Refused(String),
    /// What it answered could not be read, or it did not.
    Failed(String),
}

impl std::fmt::Display for CallError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            // the Monitor's socket, of a systemd-resolved that answers:
            // it is too old to have that interface
            CallError::Unreachable(e) if e.kind() == io::ErrorKind::NotFound => {
                f.write_str("org.varlink.service.InterfaceNotFound")
            }
            CallError::Unreachable(e) => write!(f, "{e}"),
            CallError::Refused(e) | CallError::Failed(e) => f.write_str(e),
        }
    }
}

/// Whether a varlink error says that systemd-resolved does not know the
/// call: it is older.
fn unknown_call(e: &CallError) -> bool {
    matches!(e, CallError::Refused(name)
        if name == "org.varlink.service.MethodNotFound" || name == "org.varlink.service.InterfaceNotFound")
}

/// Calls `method` on the varlink socket `path`: the parameters of its
/// (first) reply. A `more` call (a subscription) ends with that reply.
fn call(path: &Path, method: &str, more: bool) -> Result<Value, CallError> {
    let mut s = UnixStream::connect(path).map_err(CallError::Unreachable)?;
    let failed = |e: io::Error| CallError::Failed(e.to_string());
    s.set_read_timeout(Some(TIMEOUT)).map_err(failed)?;
    s.set_write_timeout(Some(TIMEOUT)).map_err(failed)?;
    let mut request = json!({"method": method, "parameters": {}});
    if more {
        request["more"] = Value::Bool(true);
    }
    let mut bytes = request.to_string().into_bytes();
    bytes.push(0);
    s.write_all(&bytes).map_err(failed)?;
    let mut reply = Vec::new();
    let mut chunk = vec![0u8; 64 * 1024];
    loop {
        let n = match s.read(&mut chunk) {
            Ok(0) => return Err(CallError::Failed("no reply".into())),
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(failed(e)),
        };
        if let Some(end) = chunk[..n].iter().position(|b| *b == 0) {
            reply.extend_from_slice(&chunk[..end]);
            break;
        }
        reply.extend_from_slice(&chunk[..n]);
        if reply.len() > MAX_REPLY {
            return Err(CallError::Failed("reply too long".into()));
        }
    }
    let mut reply: Value =
        serde_json::from_slice(&reply).map_err(|e| CallError::Failed(format!("unreadable reply: {e}")))?;
    if let Some(e) = reply.get("error").and_then(Value::as_str) {
        return Err(CallError::Refused(e.to_string()));
    }
    Ok(reply
        .get_mut("parameters")
        .map(Value::take)
        .unwrap_or_else(|| json!({})))
}

/// What systemd-resolved says now.
pub fn read() -> Status {
    read_from(Path::new(RESOLVE), Path::new(MONITOR))
}

fn read_from(resolve: &Path, monitor: &Path) -> Status {
    let mut st = Status {
        redirecting: super::redirect::redirecting(),
        redirecting_ipv6: super::redirect::redirecting_ipv6(),
        following: super::resolved::following(),
        ..Status::default()
    };
    let configuration = match call(resolve, DUMP_CONFIGURATION, false) {
        Err(CallError::Unreachable(_)) => return st,
        // 258: the first reply of the subscription is the configuration
        Err(e) if unknown_call(&e) => call(monitor, SUBSCRIBE_CONFIGURATION, true),
        r => r,
    };
    st.running = true;
    let mut part = |name: &'static str, r: Result<Value, CallError>, key: Option<&str>| match r {
        Ok(mut p) => Some(match key {
            Some(k) => p.get_mut(k).map(Value::take).unwrap_or(Value::Null),
            None => p,
        }),
        Err(e) => {
            st.errors.insert(name, e.to_string());
            None
        }
    };
    let configuration = part("Configuration", configuration, Some("configuration"));
    let servers = part("Servers", call(monitor, DUMP_SERVERS, false), Some("dump"));
    let statistics = part("Statistics", call(monitor, DUMP_STATISTICS, false), None);
    Status {
        configuration,
        servers,
        statistics,
        ..st
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::BufRead;
    use std::os::unix::net::UnixListener;

    /// A fake systemd-resolved on `path`: the reply to each method it
    /// knows (the others are unknown to it).
    fn serve(path: &Path, replies: &[(&str, &str)]) {
        let listener = UnixListener::bind(path).unwrap();
        let replies: Vec<(String, String)> = replies.iter().map(|(m, r)| (m.to_string(), r.to_string())).collect();
        std::thread::spawn(move || {
            for s in listener.incoming() {
                let s = s.unwrap();
                let mut request = Vec::new();
                io::BufReader::new(&s).read_until(0, &mut request).unwrap();
                request.pop();
                let request: Value = serde_json::from_slice(&request).unwrap();
                let method = request["method"].as_str().unwrap();
                let reply = replies.iter().find(|(m, _)| m == method).map_or(
                    r#"{"error":"org.varlink.service.MethodNotFound","parameters":{}}"#,
                    |(_, r)| r,
                );
                (&s).write_all(reply.as_bytes()).unwrap();
                (&s).write_all(b"\0").unwrap();
                if request["more"] == true {
                    // a subscription: more would come
                    (&s).write_all(b"{\"parameters\":{\"configuration\":[]},\"continues\":true}\0")
                        .ok();
                }
            }
        });
    }

    const CONFIGURATION: &str = r#"{"parameters":{"configuration":[{"dnssec":"allow-downgrade","resolvConfMode":"stub",
        "servers":[{"addressString":"9.9.9.9","address":[9,9,9,9],"family":2,"port":53,"name":"dns.quad9.net","accessible":true}]},
        {"ifname":"enp1s0","ifindex":2,"defaultRoute":true}]}}"#;
    const SERVERS: &str = r#"{"parameters":{"dump":[{"Server":"9.9.9.9#dns.quad9.net","Type":"system",
        "VerifiedFeatureLevel":"TLS+EDNS0+DO","DNSSECSupported":true}]}}"#;
    const STATISTICS: &str = r#"{"parameters":{"transactions":{"currentTransactions":0,"totalTransactions":12},
        "cache":{"size":3,"hits":4,"misses":8},"dnssec":{"secure":1,"insecure":2,"bogus":0,"indeterminate":0}}}"#;

    fn paths(dir: &Path) -> (std::path::PathBuf, std::path::PathBuf) {
        (dir.join("io.systemd.Resolve"), dir.join("io.systemd.Resolve.Monitor"))
    }

    #[test]
    fn says_all_it_tells() {
        let dir = tempfile::tempdir().unwrap();
        let (resolve, monitor) = paths(dir.path());
        serve(&resolve, &[(DUMP_CONFIGURATION, CONFIGURATION)]);
        serve(&monitor, &[(DUMP_SERVERS, SERVERS), (DUMP_STATISTICS, STATISTICS)]);
        let st = read_from(&resolve, &monitor);
        assert!(st.running && st.errors.is_empty(), "{st:?}");
        let conf = st.configuration.as_ref().unwrap();
        assert_eq!(conf[0]["servers"][0]["name"], "dns.quad9.net");
        assert_eq!(conf[1]["ifname"], "enp1s0");
        assert_eq!(st.servers.as_ref().unwrap()[0]["VerifiedFeatureLevel"], "TLS+EDNS0+DO");
        assert_eq!(st.statistics.as_ref().unwrap()["cache"]["misses"], 8);

        let json: Value = serde_json::from_str(&serde_json::to_string(&st).unwrap()).unwrap();
        for key in [
            "Running",
            "Configuration",
            "Servers",
            "Statistics",
            "Errors",
            "Redirecting",
            "RedirectingIPv6",
            "Following",
        ] {
            assert!(json.get(key).is_some(), "{key}: {json}");
        }
    }

    #[test]
    fn systemd_258_subscription_and_older_ones() {
        let dir = tempfile::tempdir().unwrap();
        let (resolve, monitor) = paths(dir.path());
        // 258: no DumpDNSConfiguration, the subscription's first reply
        serve(&resolve, &[]);
        serve(
            &monitor,
            &[
                (
                    SUBSCRIBE_CONFIGURATION,
                    &CONFIGURATION.replace("}]}}", "}]},\"continues\":true}"),
                ),
                (DUMP_SERVERS, SERVERS),
                (DUMP_STATISTICS, STATISTICS),
            ],
        );
        let st = read_from(&resolve, &monitor);
        assert!(st.errors.is_empty(), "{st:?}");
        assert_eq!(st.configuration.unwrap()[0]["resolvConfMode"], "stub");

        // older: neither, nor statistics
        let dir = tempfile::tempdir().unwrap();
        let (resolve, monitor) = paths(dir.path());
        serve(&resolve, &[]);
        serve(&monitor, &[(DUMP_SERVERS, SERVERS)]);
        let st = read_from(&resolve, &monitor);
        assert!(st.running && st.configuration.is_none() && st.statistics.is_none());
        assert!(st.servers.is_some());
        assert_eq!(
            st.errors.keys().copied().collect::<Vec<_>>(),
            ["Configuration", "Statistics"]
        );
        assert!(st.errors.values().all(|e| e == "org.varlink.service.MethodNotFound"));

        // older still: no Monitor
        let dir = tempfile::tempdir().unwrap();
        let (resolve, monitor) = paths(dir.path());
        serve(&resolve, &[]);
        let st = read_from(&resolve, &monitor);
        assert!(st.running, "{st:?}");
        assert_eq!(st.errors.len(), 3);
        assert!(
            st.errors.values().all(|e| e == "org.varlink.service.InterfaceNotFound"),
            "{st:?}"
        );
    }

    #[test]
    fn refusals_and_absence() {
        let dir = tempfile::tempdir().unwrap();
        let (resolve, monitor) = paths(dir.path());
        // not running: nothing else is asked
        let st = read_from(&resolve, &monitor);
        assert!(!st.running && st.errors.is_empty() && st.configuration.is_none());

        // not root: the Monitor's calls are refused
        let denied = r#"{"error":"io.systemd.InteractiveAuthenticationRequired","parameters":{}}"#;
        serve(&resolve, &[(DUMP_CONFIGURATION, CONFIGURATION)]);
        serve(&monitor, &[(DUMP_SERVERS, denied), (DUMP_STATISTICS, denied)]);
        let st = read_from(&resolve, &monitor);
        assert!(st.running && st.configuration.is_some());
        assert_eq!(st.errors["Servers"], "io.systemd.InteractiveAuthenticationRequired");
        assert_eq!(st.errors["Statistics"], "io.systemd.InteractiveAuthenticationRequired");
    }

    /// With the real systemd-resolved, as root:
    /// `cargo test -p sentryd --lib -- --ignored --nocapture real_systemd_resolved_status`.
    #[test]
    #[ignore = "needs root and systemd-resolved"]
    fn real_systemd_resolved_status() {
        let st = read();
        println!("{}", serde_json::to_string_pretty(&st).unwrap());
        assert!(st.running, "{st:?}");
        assert!(st.servers.is_some() && st.statistics.is_some(), "{:?}", st.errors);
    }
}
