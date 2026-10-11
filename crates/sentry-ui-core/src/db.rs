//! SQLite storage for connection events and alerts (in memory by default,
//! or in a file). Aggregated views (hosts, applications, ...) are computed
//! from the stored connections.

use parking_lot::Mutex;
use rusqlite::{params, Connection, ToSql};
use sentry_proto::protocol as pb;
use serde_json::{json, Map, Value};

const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS connections (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    time TEXT NOT NULL,
    unixnano INTEGER NOT NULL,
    node TEXT NOT NULL,
    action TEXT NOT NULL,
    rule TEXT NOT NULL,
    protocol TEXT NOT NULL,
    src_ip TEXT NOT NULL,
    src_port INTEGER NOT NULL,
    dst_ip TEXT NOT NULL,
    dst_host TEXT NOT NULL,
    dst_port INTEGER NOT NULL,
    uid INTEGER NOT NULL,
    pid INTEGER NOT NULL,
    process TEXT NOT NULL,
    process_args TEXT NOT NULL,
    process_cwd TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_conn_time ON connections(unixnano);
CREATE INDEX IF NOT EXISTS idx_conn_host ON connections(dst_host);
CREATE INDEX IF NOT EXISTS idx_conn_process ON connections(process);
CREATE TABLE IF NOT EXISTS alerts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    time TEXT NOT NULL,
    unixnano INTEGER NOT NULL,
    node TEXT NOT NULL,
    type INTEGER NOT NULL,
    action INTEGER NOT NULL,
    priority INTEGER NOT NULL,
    what INTEGER NOT NULL,
    body TEXT NOT NULL
);
";

/// Aggregated views over the connections table: (name, column).
pub const AGGREGATES: &[(&str, &str)] = &[
    ("hosts", "dst_host"),
    ("apps", "process"),
    ("addresses", "dst_ip"),
    ("ports", "dst_port"),
    ("users", "uid"),
    ("protocols", "protocol"),
    ("rules-hits", "rule"),
];

pub struct Db {
    conn: Mutex<Connection>,
}

/// Filters for list queries; every field is optional.
#[derive(Debug, Default, Clone, serde::Deserialize)]
#[serde(default)]
pub struct Filter {
    pub node: Option<String>,
    pub action: Option<String>,
    /// Free text matched against host, IP, process, args and rule.
    pub text: Option<String>,
    /// Exact match on the aggregated column (e.g. a host for "events of host").
    pub column: Option<String>,
    pub value: Option<String>,
    pub limit: Option<i64>,
    pub offset: Option<i64>,
}

fn row_to_json(row: &rusqlite::Row<'_>, cols: &[String]) -> rusqlite::Result<Value> {
    let mut m = Map::new();
    for (i, c) in cols.iter().enumerate() {
        let v: rusqlite::types::Value = row.get(i)?;
        m.insert(
            c.clone(),
            match v {
                rusqlite::types::Value::Null => Value::Null,
                rusqlite::types::Value::Integer(n) => json!(n),
                rusqlite::types::Value::Real(f) => json!(f),
                rusqlite::types::Value::Text(t) => json!(t),
                rusqlite::types::Value::Blob(_) => Value::Null,
            },
        );
    }
    Ok(Value::Object(m))
}

const CONN_COLUMNS: &[&str] = &[
    "node",
    "action",
    "rule",
    "protocol",
    "src_ip",
    "dst_ip",
    "dst_host",
    "process",
    "process_args",
    "uid",
    "dst_port",
];

/// Creates the database file (and missing directories) readable by this
/// user only: command lines can hold secrets. SQLite gives its -wal and
/// -shm files the database file's mode.
fn private_file(path: &std::path::Path) -> anyhow::Result<()> {
    use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
    if let Some(dir) = path.parent().filter(|d| !d.as_os_str().is_empty() && !d.exists()) {
        std::fs::DirBuilder::new().recursive(true).mode(0o700).create(dir)?;
    }
    let f = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .mode(0o600)
        .open(path)?;
    let mode = f.metadata()?.permissions().mode();
    if mode & 0o077 != 0 {
        // Not fatal: the file may belong to someone else.
        let _ = f.set_permissions(std::fs::Permissions::from_mode(mode & 0o700));
    }
    Ok(())
}

impl Db {
    /// Opens the database; an empty path means in-memory.
    pub fn open(path: &str) -> anyhow::Result<Db> {
        let conn = if path.is_empty() {
            Connection::open_in_memory()?
        } else {
            private_file(std::path::Path::new(path))?;
            Connection::open(path)?
        };
        conn.execute_batch("PRAGMA journal_mode=WAL; PRAGMA synchronous=NORMAL;")?;
        conn.execute_batch(SCHEMA)?;
        Ok(Db { conn: Mutex::new(conn) })
    }

    pub fn insert_events(&self, node: &str, events: &[pb::Event]) -> anyhow::Result<usize> {
        let mut conn = self.conn.lock();
        let tx = conn.transaction()?;
        let mut n = 0;
        {
            let mut st = tx.prepare_cached(
                "INSERT INTO connections (time, unixnano, node, action, rule, protocol, src_ip, src_port, dst_ip, \
                 dst_host, dst_port, uid, pid, process, process_args, process_cwd) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16)",
            )?;
            for e in events {
                let Some(c) = &e.connection else { continue };
                let (action, rule) = e
                    .rule
                    .as_ref()
                    .map_or(("", ""), |r| (r.action.as_str(), r.name.as_str()));
                st.execute(params![
                    e.time,
                    e.unixnano,
                    node,
                    action,
                    rule,
                    c.protocol,
                    c.src_ip,
                    c.src_port,
                    c.dst_ip,
                    c.dst_host,
                    c.dst_port,
                    c.user_id,
                    c.process_id,
                    c.process_path,
                    c.process_args.join(" "),
                    c.process_cwd
                ])?;
                n += 1;
            }
        }
        tx.commit()?;
        Ok(n)
    }

    pub fn insert_alert(&self, node: &str, a: &pb::Alert, body: &str) -> anyhow::Result<()> {
        let now = chrono::Local::now();
        self.conn.lock().execute(
            "INSERT INTO alerts (time, unixnano, node, type, action, priority, what, body) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            params![
                now.format("%Y-%m-%d %H:%M:%S").to_string(),
                now.timestamp_nanos_opt().unwrap_or(0),
                node,
                a.r#type,
                a.action,
                a.priority,
                a.what,
                body
            ],
        )?;
        Ok(())
    }

    fn where_clause(f: &Filter, aggregate_col: Option<&str>) -> (String, Vec<Box<dyn ToSql>>) {
        let mut conds: Vec<String> = Vec::new();
        let mut args: Vec<Box<dyn ToSql>> = Vec::new();
        if let Some(n) = f.node.as_ref().filter(|n| !n.is_empty()) {
            args.push(Box::new(n.clone()));
            conds.push(format!("node = ?{}", args.len()));
        }
        if let Some(a) = f.action.as_ref().filter(|a| !a.is_empty()) {
            args.push(Box::new(a.clone()));
            conds.push(format!("action = ?{}", args.len()));
        }
        if let (Some(c), Some(v)) = (&f.column, &f.value) {
            if CONN_COLUMNS.contains(&c.as_str()) {
                args.push(Box::new(v.clone()));
                conds.push(format!("CAST({c} AS TEXT) = ?{}", args.len()));
            }
        }
        if let Some(t) = f.text.as_ref().filter(|t| !t.is_empty()) {
            args.push(Box::new(format!("%{t}%")));
            let i = args.len();
            let cols: Vec<&str> = match aggregate_col {
                Some(c) => vec![c],
                None => vec![
                    "dst_host",
                    "dst_ip",
                    "process",
                    "process_args",
                    "rule",
                    "protocol",
                    "CAST(dst_port AS TEXT)",
                ],
            };
            conds.push(format!(
                "({})",
                cols.iter()
                    .map(|c| format!("{c} LIKE ?{i}"))
                    .collect::<Vec<_>>()
                    .join(" OR ")
            ));
        }
        let w = if conds.is_empty() {
            String::new()
        } else {
            format!("WHERE {}", conds.join(" AND "))
        };
        (w, args)
    }

    fn select(&self, sql: &str, args: &[Box<dyn ToSql>]) -> anyhow::Result<Vec<Value>> {
        let conn = self.conn.lock();
        let mut st = conn.prepare(sql)?;
        let cols: Vec<String> = st.column_names().iter().map(|s| s.to_string()).collect();
        let refs: Vec<&dyn ToSql> = args.iter().map(|b| b.as_ref()).collect();
        let rows = st.query_map(refs.as_slice(), |r| row_to_json(r, &cols))?;
        Ok(rows.collect::<Result<Vec<_>, _>>()?)
    }

    /// Latest connection events, newest first.
    pub fn events(&self, f: &Filter) -> anyhow::Result<Vec<Value>> {
        let (w, args) = Self::where_clause(f, None);
        let sql = format!(
            "SELECT id, time, unixnano, node, action, rule, protocol, src_ip, src_port, dst_ip, dst_host, dst_port, \
             uid, pid, process, process_args, process_cwd FROM connections {w} ORDER BY unixnano DESC, id DESC LIMIT {} OFFSET {}",
            f.limit.unwrap_or(500).clamp(1, 100_000),
            f.offset.unwrap_or(0).max(0)
        );
        self.select(&sql, &args)
    }

    /// Hits per value of an aggregated column, most hit first.
    pub fn aggregate(&self, name: &str, f: &Filter) -> anyhow::Result<Vec<Value>> {
        let col = AGGREGATES
            .iter()
            .find(|(n, _)| *n == name)
            .map(|(_, c)| *c)
            .ok_or_else(|| anyhow::anyhow!("unknown view {name}"))?;
        let (w, args) = Self::where_clause(f, Some(col));
        let sql = format!(
            "SELECT CAST({col} AS TEXT) AS what, COUNT(*) AS hits, MAX(time) AS last, \
             SUM(action = 'allow') AS allowed, SUM(action != 'allow') AS denied \
             FROM connections {w} GROUP BY {col} ORDER BY hits DESC LIMIT {}",
            f.limit.unwrap_or(500).clamp(1, 100_000)
        );
        self.select(&sql, &args)
    }

    pub fn alerts(&self, f: &Filter) -> anyhow::Result<Vec<Value>> {
        let mut args: Vec<Box<dyn ToSql>> = Vec::new();
        let mut w = String::new();
        if let Some(t) = f.text.as_ref().filter(|t| !t.is_empty()) {
            args.push(Box::new(format!("%{t}%")));
            w = "WHERE body LIKE ?1 OR node LIKE ?1".into();
        }
        let sql = format!(
            "SELECT id, time, node, type, action, priority, what, body FROM alerts {w} ORDER BY id DESC LIMIT {}",
            f.limit.unwrap_or(500).clamp(1, 100_000)
        );
        self.select(&sql, &args)
    }

    pub fn delete_alerts(&self, ids: &[i64]) -> anyhow::Result<()> {
        let conn = self.conn.lock();
        for id in ids {
            conn.execute("DELETE FROM alerts WHERE id = ?1", [id])?;
        }
        Ok(())
    }

    pub fn count(&self, table: &str) -> i64 {
        if table != "connections" && table != "alerts" {
            return 0;
        }
        self.conn
            .lock()
            .query_row(&format!("SELECT COUNT(*) FROM {table}"), [], |r| r.get(0))
            .unwrap_or(0)
    }

    pub fn clear(&self, table: &str) -> anyhow::Result<()> {
        anyhow::ensure!(table == "connections" || table == "alerts", "unknown table {table}");
        self.conn.lock().execute(&format!("DELETE FROM {table}"), [])?;
        Ok(())
    }

    /// Deletes rows older than `max_days` (0 = keep) and keeps at most
    /// `max_rows` connections (0 = unlimited).
    pub fn purge(&self, max_days: u32, max_rows: u64) -> anyhow::Result<usize> {
        let conn = self.conn.lock();
        let mut n = 0;
        if max_days > 0 {
            let cutoff =
                chrono::Utc::now().timestamp_nanos_opt().unwrap_or(0) - (max_days as i64) * 86_400 * 1_000_000_000;
            n += conn.execute("DELETE FROM connections WHERE unixnano < ?1", [cutoff])?;
            n += conn.execute("DELETE FROM alerts WHERE unixnano < ?1", [cutoff])?;
        }
        if max_rows > 0 {
            n += conn.execute(
                "DELETE FROM connections WHERE id <= (SELECT id FROM connections ORDER BY id DESC LIMIT 1 OFFSET ?1)",
                [max_rows as i64],
            )?;
        }
        Ok(n)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ev(host: &str, process: &str, action: &str, port: u32, t: i64) -> pb::Event {
        pb::Event {
            time: "2026-01-01 10:00:00".into(),
            unixnano: t,
            connection: Some(pb::Connection {
                protocol: "tcp".into(),
                dst_ip: "1.2.3.4".into(),
                dst_host: host.into(),
                dst_port: port,
                process_path: process.into(),
                process_args: vec![process.into(), "-x".into()],
                user_id: 1000,
                ..Default::default()
            }),
            rule: Some(pb::Rule {
                name: format!("r-{action}"),
                action: action.into(),
                ..Default::default()
            }),
        }
    }

    #[test]
    fn events_filters_and_aggregates() {
        let db = Db::open("").unwrap();
        let n = db
            .insert_events(
                "n1",
                &[
                    ev("a.com", "/usr/bin/curl", "allow", 443, 1),
                    ev("b.com", "/usr/bin/curl", "deny", 80, 2),
                    ev("a.com", "/usr/bin/wget", "allow", 443, 3),
                ],
            )
            .unwrap();
        assert_eq!(n, 3);
        let all = db.events(&Filter::default()).unwrap();
        assert_eq!(all.len(), 3);
        assert_eq!(all[0]["process"], "/usr/bin/wget");
        assert_eq!(all[0]["process_args"], "/usr/bin/wget -x");
        let denied = db
            .events(&Filter {
                action: Some("deny".into()),
                ..Default::default()
            })
            .unwrap();
        assert_eq!(denied.len(), 1);
        let text = db
            .events(&Filter {
                text: Some("wget".into()),
                ..Default::default()
            })
            .unwrap();
        assert_eq!(text.len(), 1);
        let of_host = db
            .events(&Filter {
                column: Some("dst_host".into()),
                value: Some("a.com".into()),
                ..Default::default()
            })
            .unwrap();
        assert_eq!(of_host.len(), 2);
        let hosts = db.aggregate("hosts", &Filter::default()).unwrap();
        assert_eq!(hosts[0]["what"], "a.com");
        assert_eq!(hosts[0]["hits"], 2);
        assert_eq!(hosts[0]["allowed"], 2);
        let ports = db.aggregate("ports", &Filter::default()).unwrap();
        assert_eq!(ports[0]["what"], "443");
        assert!(db.aggregate("nope", &Filter::default()).is_err());
        // injection attempts through column names are ignored
        let inj = db
            .events(&Filter {
                column: Some("1=1; DROP TABLE connections; --".into()),
                value: Some("x".into()),
                ..Default::default()
            })
            .unwrap();
        assert_eq!(inj.len(), 3);
    }

    #[test]
    fn purge_and_alerts() {
        let db = Db::open("").unwrap();
        db.insert_events(
            "n",
            &[
                ev("a", "p", "allow", 1, 1),
                ev("b", "p", "allow", 1, 2),
                ev("c", "p", "allow", 1, 3),
            ],
        )
        .unwrap();
        db.purge(0, 2).unwrap();
        assert_eq!(db.count("connections"), 2);
        db.purge(1, 0).unwrap(); // unixnano 1..3 is 1970: older than a day
        assert_eq!(db.count("connections"), 0);
        db.insert_alert(
            "n",
            &pb::Alert {
                r#type: 1,
                ..Default::default()
            },
            "eBPF not loaded",
        )
        .unwrap();
        let a = db
            .alerts(&Filter {
                text: Some("eBPF".into()),
                ..Default::default()
            })
            .unwrap();
        assert_eq!(a.len(), 1);
        db.clear("alerts").unwrap();
        assert_eq!(db.count("alerts"), 0);
        assert!(db.clear("sqlite_master").is_err());
    }

    #[test]
    fn file_database() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("sub/events.db");
        let db = Db::open(p.to_str().unwrap()).unwrap();
        db.insert_events("n", &[ev("a", "p", "allow", 1, 1)]).unwrap();
        drop(db);
        assert_eq!(Db::open(p.to_str().unwrap()).unwrap().count("connections"), 1);
    }

    #[test]
    fn database_files_are_private() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let mode = |p: &std::path::Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
        let file = dir.path().join("new/sub/events.db");
        let db = Db::open(file.to_str().unwrap()).unwrap();
        db.insert_events("unix:/local", &[ev("a.org", "/bin/a", "allow", 443, 1)])
            .unwrap();
        assert_eq!(mode(&file), 0o600);
        assert_eq!(mode(&dir.path().join("new")), 0o700);
        assert_eq!(mode(&dir.path().join("new/sub")), 0o700);
        let wal = dir.path().join("new/sub/events.db-wal");
        assert!(!wal.exists() || mode(&wal) == 0o600);
        drop(db);
        // An existing world-readable file is restricted.
        let old = dir.path().join("old.db");
        std::fs::write(&old, "").unwrap();
        std::fs::set_permissions(&old, std::fs::Permissions::from_mode(0o644)).unwrap();
        Db::open(old.to_str().unwrap()).unwrap();
        assert_eq!(mode(&old), 0o600);
    }
}
