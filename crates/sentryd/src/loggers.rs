//! Connection event loggers: local syslog, remote (TCP/UDP) and remote
//! syslog, with CSV / JSON / RFC5424 / RFC3164 formats (port of
//! `daemon/log/loggers` and `daemon/log/formats`).

use crate::config::LoggerConfig;
use crossbeam_channel::{Receiver, Sender, TrySendError};
use parking_lot::RwLock;
use sentry_proto::protocol as pb;
use std::io::Write;
use std::net::{TcpStream, ToSocketAddrs, UdpSocket};
use std::os::unix::net::UnixDatagram;
use std::time::Duration;

pub const LOGGER_SYSLOG: &str = "syslog";
pub const LOGGER_REMOTE: &str = "remote";
pub const LOGGER_REMOTE_SYSLOG: &str = "remote_syslog";

pub const FORMAT_CSV: &str = "csv";
pub const FORMAT_JSON: &str = "json";
pub const FORMAT_RFC5424: &str = "rfc5424";
pub const FORMAT_RFC3164: &str = "rfc3164";

// facility daemon (3) * 8 + severity info (6)
const SYSLOG_PRIORITY: u32 = 30;
const QUEUE_SIZE: usize = 1024;

#[derive(Debug, Clone)]
pub struct Event {
    pub conn: pb::Connection,
    pub action: String,
    pub rule: String,
}

fn csv(e: &Event) -> String {
    let c = &e.conn;
    format!(
        "{},{},{},{},{},{},{},{},{},[{}],{},{},{}",
        c.src_ip,
        c.src_port,
        c.dst_ip,
        c.dst_host,
        c.dst_port,
        c.protocol,
        c.process_id,
        c.user_id,
        c.process_path,
        c.process_args.join(" "),
        c.process_cwd,
        e.action,
        e.rule
    )
}

fn conn_json(c: &pb::Connection) -> serde_json::Value {
    serde_json::json!({
        "protocol": c.protocol,
        "src_ip": c.src_ip,
        "src_port": c.src_port,
        "dst_ip": c.dst_ip,
        "dst_host": c.dst_host,
        "dst_port": c.dst_port,
        "user_id": c.user_id,
        "process_id": c.process_id,
        "process_path": c.process_path,
        "process_cwd": c.process_cwd,
        "process_args": c.process_args,
        "process_env": c.process_env,
        "process_checksums": c.process_checksums,
        "process_tree": c.process_tree.iter().map(|t| serde_json::json!({"key": t.key, "value": t.value})).collect::<Vec<_>>(),
    })
}

fn json(e: &Event) -> String {
    serde_json::json!({
        "Event": conn_json(&e.conn),
        "Rule": e.rule,
        "Action": e.action,
        "Type": 0,
    })
    .to_string()
}

fn sd_escape(s: &str) -> String {
    s.replace('\\', "\\\\").replace('"', "\\\"").replace(']', "\\]")
}

fn structured(e: &Event) -> String {
    let c = &e.conn;
    let pairs = [
        ("SRC", c.src_ip.clone()),
        ("SPT", c.src_port.to_string()),
        ("DST", c.dst_ip.clone()),
        ("DSTHOST", c.dst_host.clone()),
        ("DPT", c.dst_port.to_string()),
        ("PROTO", c.protocol.clone()),
        ("PID", c.process_id.to_string()),
        ("UID", c.user_id.to_string()),
        ("PATH", c.process_path.clone()),
        ("CMDLINE", c.process_args.join(" ")),
        ("CWD", c.process_cwd.clone()),
        ("ACTION", e.action.clone()),
        ("RULE", e.rule.clone()),
    ];
    pairs
        .iter()
        .map(|(k, v)| format!("{k}=\"{}\"", sd_escape(v)))
        .collect::<Vec<_>>()
        .join(" ")
}

fn rfc5424(e: &Event, host: &str, tag: &str) -> String {
    format!(
        "<{SYSLOG_PRIORITY}>1 {} {host} {tag} {} CONNECTION - [{}]\n",
        chrono::Local::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, false),
        std::process::id(),
        structured(e)
    )
}

fn rfc3164(msg: &str, tag: &str) -> String {
    format!(
        "<{SYSLOG_PRIORITY}>{} {tag}[{}]: {msg}\n",
        chrono::Local::now().format("%b %e %H:%M:%S"),
        std::process::id()
    )
}

fn format(fmt: &str, e: &Event, host: &str, tag: &str) -> String {
    match fmt {
        FORMAT_JSON => json(e) + "\n",
        FORMAT_RFC5424 => rfc5424(e, host, tag),
        FORMAT_RFC3164 => rfc3164(&structured(e), tag),
        _ => csv(e) + "\n",
    }
}

enum Conn {
    None,
    Tcp(TcpStream),
    Udp(UdpSocket),
    Unix(UnixDatagram),
}

struct Writer {
    cfg: LoggerConfig,
    host: String,
    conn: Conn,
    attempts: u16,
}

impl Writer {
    fn tag(&self) -> &str {
        if self.cfg.tag.is_empty() {
            "opensnitchd"
        } else {
            &self.cfg.tag
        }
    }

    fn connect(&mut self) -> std::io::Result<()> {
        let timeout = crate::core::parse_duration(&self.cfg.connect_timeout).unwrap_or(Duration::from_secs(5));
        let write_timeout = crate::core::parse_duration(&self.cfg.write_timeout).unwrap_or(Duration::from_secs(1));
        self.conn = match self.cfg.name.as_str() {
            LOGGER_SYSLOG => {
                let s = UnixDatagram::unbound()?;
                s.connect("/dev/log")?;
                Conn::Unix(s)
            }
            _ if self.cfg.protocol == "udp" => {
                let s = UdpSocket::bind("0.0.0.0:0")?;
                s.connect(&self.cfg.server)?;
                Conn::Udp(s)
            }
            _ => {
                let addr = self
                    .cfg
                    .server
                    .to_socket_addrs()?
                    .next()
                    .ok_or_else(|| std::io::Error::other("invalid server address"))?;
                let s = TcpStream::connect_timeout(&addr, timeout)?;
                s.set_write_timeout(Some(write_timeout))?;
                Conn::Tcp(s)
            }
        };
        Ok(())
    }

    fn line(&self, e: &Event) -> String {
        match self.cfg.name.as_str() {
            LOGGER_SYSLOG => rfc3164(&structured(e), self.tag()),
            LOGGER_REMOTE_SYSLOG if self.cfg.format != FORMAT_RFC5424 && self.cfg.format != FORMAT_RFC3164 => rfc3164(
                format(&self.cfg.format, e, &self.host, self.tag()).trim_end(),
                self.tag(),
            ),
            _ => format(&self.cfg.format, e, &self.host, self.tag()),
        }
    }

    fn write(&mut self, e: &Event) {
        if matches!(self.conn, Conn::None) {
            let max = self.cfg.max_connect_attempts;
            if max > 0 && self.attempts >= max {
                return;
            }
            self.attempts = self.attempts.saturating_add(1);
            if let Err(err) = self.connect() {
                crate::debug!("[{}] unable to connect to {}: {}", self.cfg.name, self.cfg.server, err);
                return;
            }
            self.attempts = 0;
        }
        let line = self.line(e);
        let res = match &mut self.conn {
            Conn::Tcp(s) => s.write_all(line.as_bytes()),
            Conn::Udp(s) => s.send(line.as_bytes()).map(|_| ()),
            Conn::Unix(s) => s.send(line.as_bytes()).map(|_| ()),
            Conn::None => Ok(()),
        };
        if let Err(err) = res {
            crate::debug!("[{}] write error: {}", self.cfg.name, err);
            self.conn = Conn::None;
        }
    }
}

struct Instance {
    tx: Sender<Event>,
}

#[derive(Default)]
pub struct LoggerManager {
    loggers: RwLock<Vec<Instance>>,
}

impl LoggerManager {
    pub fn new() -> LoggerManager {
        LoggerManager::default()
    }

    pub fn load(&self, configs: &[LoggerConfig]) {
        let host = crate::core::hostname();
        let mut loggers = Vec::new();
        for cfg in configs {
            if ![LOGGER_SYSLOG, LOGGER_REMOTE, LOGGER_REMOTE_SYSLOG].contains(&cfg.name.as_str()) {
                crate::warning!("unknown logger: {}", cfg.name);
                continue;
            }
            let (tx, rx): (Sender<Event>, Receiver<Event>) = crossbeam_channel::bounded(QUEUE_SIZE);
            let mut w = Writer {
                cfg: cfg.clone(),
                host: host.clone(),
                conn: Conn::None,
                attempts: 0,
            };
            let spawned = std::thread::Builder::new()
                .name(format!("logger-{}", cfg.name))
                .spawn(move || {
                    for e in rx {
                        w.write(&e);
                    }
                });
            if let Err(e) = spawned {
                crate::error!("unable to start logger {}: {}", cfg.name, e);
                continue;
            }
            crate::info!("logger {} enabled ({} {})", cfg.name, cfg.protocol, cfg.server);
            loggers.push(Instance { tx });
        }
        *self.loggers.write() = loggers;
    }

    /// Stops every logger (their threads exit once the queue drains).
    pub fn stop(&self) {
        self.loggers.write().clear();
    }

    pub fn log(&self, conn: &pb::Connection, action: &str, rule: &str) {
        let loggers = self.loggers.read();
        if loggers.is_empty() {
            return;
        }
        let ev = Event {
            conn: conn.clone(),
            action: action.to_string(),
            rule: rule.to_string(),
        };
        for l in loggers.iter() {
            if let Err(TrySendError::Full(_)) = l.tx.try_send(ev.clone()) {
                crate::trace!("logger queue full, dropping event");
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ev() -> Event {
        Event {
            conn: pb::Connection {
                protocol: "tcp".into(),
                src_ip: "10.0.0.1".into(),
                src_port: 5000,
                dst_ip: "1.1.1.1".into(),
                dst_host: "one.one.one.one".into(),
                dst_port: 443,
                user_id: 1000,
                process_id: 42,
                process_path: "/usr/bin/curl".into(),
                process_args: vec!["curl".into(), "x\"y".into()],
                ..Default::default()
            },
            action: "allow".into(),
            rule: "r1".into(),
        }
    }

    #[test]
    fn formats() {
        let e = ev();
        assert!(csv(&e).starts_with("10.0.0.1,5000,1.1.1.1,one.one.one.one,443,tcp,42,1000,/usr/bin/curl"));
        let j: serde_json::Value = serde_json::from_str(&json(&e)).unwrap();
        assert_eq!(j["Action"], "allow");
        assert_eq!(j["Event"]["dst_port"], 443);
        let r = rfc5424(&e, "host", "tag");
        assert!(r.starts_with("<30>1 "));
        assert!(r.contains("CMDLINE=\"curl x\\\"y\""));
        assert!(rfc3164("msg", "tag").contains("tag["));
    }

    #[test]
    fn remote_udp_logger() {
        let server = UdpSocket::bind("127.0.0.1:0").unwrap();
        server.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        let mgr = LoggerManager::new();
        mgr.load(&[LoggerConfig {
            name: LOGGER_REMOTE.into(),
            format: FORMAT_JSON.into(),
            protocol: "udp".into(),
            server: server.local_addr().unwrap().to_string(),
            ..Default::default()
        }]);
        mgr.log(&ev().conn, "deny", "r2");
        let mut buf = [0u8; 4096];
        let n = server.recv(&mut buf).unwrap();
        let j: serde_json::Value = serde_json::from_slice(&buf[..n]).unwrap();
        assert_eq!(j["Action"], "deny");
        assert_eq!(j["Rule"], "r2");
        mgr.stop();
    }
}
