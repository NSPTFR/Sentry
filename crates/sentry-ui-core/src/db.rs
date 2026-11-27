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
CREATE INDEX IF NOT EXISTS idx_conn_rule ON connections(rule);
CREATE INDEX IF NOT EXISTS idx_conn_ip ON connections(dst_ip);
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
    /// Search text: words matched against most columns, and `key<op>value`
    /// conditions (see `search_conditions`). Aggregates match their column.
    pub text: Option<String>,
    /// Exact match on the aggregated column (e.g. a host for "events of host").
    pub column: Option<String>,
    pub value: Option<String>,
    pub limit: Option<i64>,
    pub offset: Option<i64>,
    /// Alerts of this type only (Alert.Type: 0 error, 1 warning, 2 info).
    #[serde(rename = "type")]
    pub alert_type: Option<i64>,
    /// Order of the events: a `SORT_KEYS` key (default "time").
    pub sort: Option<String>,
    /// Descending order (default true).
    pub desc: Option<bool>,
    /// Users whose rows also match the text of an aggregate (the uids of
    /// the user names that match it).
    #[serde(skip)]
    pub uids: Vec<u32>,
}

/// Alerts kept at most, whatever the size limit of the events.
pub const MAX_ALERTS: u64 = 10_000;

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

/// Columns the search words are matched against (upstream's list but the
/// daemon's time string: the GUI shows times from `unixnano`).
const SEARCH_COLUMNS: &[&str] = &[
    "dst_host",
    "dst_ip",
    "process",
    "process_args",
    "process_cwd",
    "rule",
    "protocol",
    "node",
    "src_ip",
    "CAST(dst_port AS TEXT)",
    "CAST(src_port AS TEXT)",
    "CAST(uid AS TEXT)",
    "CAST(pid AS TEXT)",
];

/// Keys of `key<op>value` search conditions: upstream's (`conn.dstport`...),
/// the column names and a few short names.
const SEARCH_KEYS: &[(&str, &str)] = &[
    ("conn.time", "time"),
    ("conn.dsthost", "dst_host"),
    ("conn.dstport", "dst_port"),
    ("conn.srcport", "src_port"),
    ("conn.dstip", "dst_ip"),
    ("conn.srcip", "src_ip"),
    ("conn.pid", "pid"),
    ("conn.uid", "uid"),
    ("conn.rule", "rule"),
    ("conn.process_cwd", "process_cwd"),
    ("conn.process", "process"),
    ("conn.process_args", "process_args"),
    ("conn.proto", "protocol"),
    ("conn.action", "action"),
    ("conn.node", "node"),
    ("node.addr", "node"),
    ("rule.action", "action"),
    ("rule.name", "rule"),
    ("time", "time"),
    ("node", "node"),
    ("action", "action"),
    ("rule", "rule"),
    ("protocol", "protocol"),
    ("proto", "protocol"),
    ("src_ip", "src_ip"),
    ("src_port", "src_port"),
    ("dst_ip", "dst_ip"),
    ("ip", "dst_ip"),
    ("dst_host", "dst_host"),
    ("host", "dst_host"),
    ("dst_port", "dst_port"),
    ("port", "dst_port"),
    ("uid", "uid"),
    ("pid", "pid"),
    ("process", "process"),
    ("process_args", "process_args"),
    ("cmdline", "process_args"),
    ("process_cwd", "process_cwd"),
    ("cwd", "process_cwd"),
];

/// Bound arguments of a query.
type Args = Vec<Box<dyn ToSql>>;

/// Operators of search conditions, longest first.
const SEARCH_OPS: &[&str] = &["!=", "<>", "!~", ">~", "<~", ">=", "<=", "=", "~", ">", "<"];

/// Sort keys of the events query: (key, ORDER BY expression).
pub const SORT_KEYS: &[(&str, &str)] = &[
    ("time", "unixnano"),
    ("node", "node COLLATE NOCASE"),
    ("action", "action"),
    ("rule", "rule COLLATE NOCASE"),
    ("protocol", "protocol"),
    ("src_ip", "src_ip"),
    ("src_port", "src_port"),
    ("dst_ip", "dst_ip"),
    ("dst_host", "dst_host COLLATE NOCASE"),
    ("dst_port", "dst_port"),
    (
        "destination",
        "(CASE WHEN dst_host != '' THEN dst_host ELSE dst_ip END) COLLATE NOCASE",
    ),
    ("uid", "uid"),
    ("pid", "pid"),
    ("process", "process COLLATE NOCASE"),
    ("process_args", "process_args COLLATE NOCASE"),
    ("process_cwd", "process_cwd COLLATE NOCASE"),
];

/// Events columns of `events` rows, in order.
const EVENT_COLUMNS: &str = "id, time, unixnano, node, action, rule, protocol, src_ip, src_port, dst_ip, dst_host, \
     dst_port, uid, pid, process, process_args, process_cwd";

/// One search condition: `key<op>value` with a known key, e.g. `dst_port>1024`.
fn search_condition(word: &str) -> Option<(&'static str, &'static str, &str)> {
    let end = word
        .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_' || c == '.'))
        .unwrap_or(word.len());
    let key = word[..end].to_ascii_lowercase();
    let col = SEARCH_KEYS.iter().find(|(k, _)| *k == key)?.1;
    let rest = &word[end..];
    let op = SEARCH_OPS.iter().find(|op| rest.starts_with(**op))?;
    let value = &rest[op.len()..];
    (!value.is_empty()).then_some((col, *op, value))
}

/// SQL condition of the search text: the `key<op>value` words (joined by
/// AND, or by OR where a word OR separates them), and the other words as
/// one text matched against `columns`. None when the text is empty.
fn search_conditions(text: &str, columns: &[&str], args: &mut Args) -> Option<String> {
    let text = text.trim();
    if text.is_empty() {
        return None;
    }
    let mut groups: Vec<Vec<String>> = vec![Vec::new()];
    let mut words: Vec<&str> = Vec::new();
    let mut advanced = false;
    for word in text.split_whitespace() {
        if word.eq_ignore_ascii_case("and") {
            continue;
        }
        if word.eq_ignore_ascii_case("or") {
            if groups.last().is_some_and(|g| !g.is_empty()) {
                groups.push(Vec::new());
            }
            continue;
        }
        let Some((col, op, value)) = search_condition(word) else {
            words.push(word);
            continue;
        };
        let sql = match op {
            "=" | "!=" | "<>" => {
                args.push(Box::new(value.to_string()));
                format!("{col} {} ?{}", if op == "=" { "=" } else { "!=" }, args.len())
            }
            "~" | "!~" | ">~" | "<~" => {
                let pattern = match op {
                    ">~" => format!("{value}%"),
                    "<~" => format!("%{value}"),
                    _ => format!("%{value}%"),
                };
                args.push(Box::new(pattern));
                format!("{col} {}LIKE ?{}", if op == "!~" { "NOT " } else { "" }, args.len())
            }
            // comparisons need a number, like upstream
            _ => match value.parse::<i64>() {
                Ok(n) => {
                    args.push(Box::new(n));
                    format!("{col} {op} ?{}", args.len())
                }
                Err(_) => {
                    words.push(word);
                    continue;
                }
            },
        };
        advanced = true;
        groups.last_mut().expect("a group").push(sql);
    }
    let mut conds = Vec::new();
    if advanced {
        let groups: Vec<String> = groups
            .iter()
            .filter(|g| !g.is_empty())
            .map(|g| g.join(" AND "))
            .collect();
        conds.push(format!("(({}))", groups.join(") OR (")));
    }
    // without conditions the text is matched as typed, spaces included
    let phrase = if advanced { words.join(" ") } else { text.to_string() };
    if !phrase.is_empty() {
        args.push(Box::new(format!("%{phrase}%")));
        let i = args.len();
        conds.push(format!(
            "({})",
            columns
                .iter()
                .map(|c| format!("{c} LIKE ?{i}"))
                .collect::<Vec<_>>()
                .join(" OR ")
        ));
    }
    (!conds.is_empty()).then(|| conds.join(" AND "))
}

/// How many events an export reads at a time (also within SQLite's limit
/// of bound parameters).
const EXPORT_CHUNK: usize = 500;

/// An extra CSV column of an aggregate: its name and its value for a `what`.
pub type ExtraColumn<'a> = (&'a str, &'a dyn Fn(&str) -> String);

/// A CSV field (RFC 4180).
fn csv_field(v: &rusqlite::types::Value) -> String {
    match v {
        rusqlite::types::Value::Null | rusqlite::types::Value::Blob(_) => String::new(),
        rusqlite::types::Value::Integer(n) => n.to_string(),
        rusqlite::types::Value::Real(f) => f.to_string(),
        rusqlite::types::Value::Text(t) => csv_text(t),
    }
}

/// A text CSV field (RFC 4180). Text that a spreadsheet would run as a
/// formula (host names, command lines and rule names come from the
/// daemons and the processes) is prefixed with a quote. A leading minus
/// is kept for numbers and words ("-bash"), unless the text could call
/// something (a function, DDE).
fn csv_text(s: &str) -> String {
    let formula = match s.chars().next() {
        Some('=' | '+' | '@' | '\t' | '\r') => true,
        Some('-') => {
            s.len() > 1
                && s.parse::<f64>().is_err()
                && (s.contains(['(', '|']) || !s[1..].starts_with(|c: char| c.is_ascii_alphabetic()))
        }
        _ => false,
    };
    let s = if formula { format!("'{s}") } else { s.to_string() };
    if s.contains([',', '"', '\n', '\r']) {
        format!("\"{}\"", s.replace('"', "\"\""))
    } else {
        s
    }
}

/// `WHERE` and the conditions, or nothing.
fn where_sql(conds: &[String]) -> String {
    if conds.is_empty() {
        String::new()
    } else {
        format!("WHERE {}", conds.join(" AND "))
    }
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

    /// Conditions of filter `f` and their arguments. Aggregates
    /// (`aggregate_col`) match the search text against their column only.
    fn conditions(f: &Filter, aggregate_col: Option<&str>) -> (Vec<String>, Args) {
        let mut conds: Vec<String> = Vec::new();
        let mut args: Args = Vec::new();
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
                // no CAST: the column's index applies, and a text value
                // compared with an integer column is converted to a number
                args.push(Box::new(v.clone()));
                conds.push(format!("{c} = ?{}", args.len()));
            }
        }
        if let Some(t) = f.text.as_ref().filter(|t| !t.trim().is_empty()) {
            match aggregate_col {
                Some(c) => {
                    args.push(Box::new(format!("%{}%", t.trim())));
                    let like = format!("{c} LIKE ?{}", args.len());
                    if f.uids.is_empty() {
                        conds.push(like);
                    } else {
                        let uids: Vec<String> = f.uids.iter().map(u32::to_string).collect();
                        conds.push(format!("({like} OR uid IN ({}))", uids.join(", ")));
                    }
                }
                None => conds.extend(search_conditions(t, SEARCH_COLUMNS, &mut args)),
            }
        }
        (conds, args)
    }

    fn where_clause(f: &Filter, aggregate_col: Option<&str>) -> (String, Args) {
        let (conds, args) = Self::conditions(f, aggregate_col);
        (where_sql(&conds), args)
    }

    /// `ORDER BY` of the events query.
    fn events_order(f: &Filter) -> anyhow::Result<String> {
        let key = f.sort.as_deref().filter(|s| !s.is_empty()).unwrap_or("time");
        let expr = SORT_KEYS
            .iter()
            .find(|(k, _)| *k == key)
            .map(|(_, e)| *e)
            .ok_or_else(|| anyhow::anyhow!("unknown sort \"{key}\""))?;
        let dir = if f.desc.unwrap_or(true) { "DESC" } else { "ASC" };
        Ok(if key == "time" {
            format!("ORDER BY unixnano {dir}, id {dir}")
        } else {
            format!("ORDER BY {expr} {dir}, unixnano DESC, id DESC")
        })
    }

    /// Conditions and SQL source of an aggregate: the column it groups and
    /// the rows it covers.
    fn aggregate_parts(name: &str, f: &Filter) -> anyhow::Result<(&'static str, String, Args)> {
        let col = AGGREGATES
            .iter()
            .find(|(n, _)| *n == name)
            .map(|(_, c)| *c)
            .ok_or_else(|| anyhow::anyhow!("unknown view {name}"))?;
        let (mut conds, args) = Self::conditions(f, Some(col));
        if name == "hosts" {
            // connections without a host name are in the addresses, like
            // the daemons' by-host counters
            conds.push("dst_host != '' AND dst_host != dst_ip".into());
        }
        Ok((col, where_sql(&conds), args))
    }

    fn select(&self, sql: &str, args: &[Box<dyn ToSql>]) -> anyhow::Result<Vec<Value>> {
        let conn = self.conn.lock();
        let mut st = conn.prepare(sql)?;
        let cols: Vec<String> = st.column_names().iter().map(|s| s.to_string()).collect();
        let refs: Vec<&dyn ToSql> = args.iter().map(|b| b.as_ref()).collect();
        let rows = st.query_map(refs.as_slice(), |r| row_to_json(r, &cols))?;
        Ok(rows.collect::<Result<Vec<_>, _>>()?)
    }

    /// Connection events, newest first unless `f.sort`/`f.desc` say otherwise.
    pub fn events(&self, f: &Filter) -> anyhow::Result<Vec<Value>> {
        let (w, args) = Self::where_clause(f, None);
        let sql = format!(
            "SELECT {EVENT_COLUMNS} FROM connections {w} {} LIMIT {} OFFSET {}",
            Self::events_order(f)?,
            f.limit.unwrap_or(500).clamp(1, 100_000),
            f.offset.unwrap_or(0).max(0)
        );
        self.select(&sql, &args)
    }

    /// Hits per value of an aggregated column, most hit first. `last` is
    /// the `unixnano` of the latest event; `denied` and `rejected` count
    /// the deny and reject actions.
    pub fn aggregate(&self, name: &str, f: &Filter) -> anyhow::Result<Vec<Value>> {
        let (col, w, args) = Self::aggregate_parts(name, f)?;
        let sql = format!(
            "SELECT CAST({col} AS TEXT) AS what, COUNT(*) AS hits, MAX(unixnano) AS last, \
             SUM(action = 'allow') AS allowed, SUM(action = 'deny') AS denied, SUM(action = 'reject') AS rejected \
             FROM connections {w} GROUP BY {col} ORDER BY hits DESC, what ASC LIMIT {}",
            f.limit.unwrap_or(500).clamp(1, 100_000)
        );
        self.select(&sql, &args)
    }

    /// `{count, oldest, newest}` of the events matching `f` (`unixnano`s,
    /// 0 without events).
    pub fn summary(&self, f: &Filter) -> anyhow::Result<Value> {
        let (w, args) = Self::where_clause(f, None);
        let conn = self.conn.lock();
        let refs: Vec<&dyn ToSql> = args.iter().map(|b| b.as_ref()).collect();
        let (count, oldest, newest): (i64, Option<i64>, Option<i64>) = conn.query_row(
            &format!("SELECT COUNT(*), MIN(unixnano), MAX(unixnano) FROM connections {w}"),
            refs.as_slice(),
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )?;
        Ok(json!({"count": count, "oldest": oldest.unwrap_or(0), "newest": newest.unwrap_or(0)}))
    }

    /// `unixnano` of the oldest stored event (of `node`, unless empty), 0
    /// without events. An index lookup for every node; with a node, SQLite
    /// walks the time index until a row of that node (no index on node).
    pub fn oldest(&self, node: Option<&str>) -> anyhow::Result<i64> {
        let conn = self.conn.lock();
        let oldest: Option<i64> = match node.filter(|n| !n.is_empty()) {
            Some(n) => conn.query_row("SELECT MIN(unixnano) FROM connections WHERE node = ?1", [n], |r| {
                r.get(0)
            })?,
            None => conn.query_row("SELECT MIN(unixnano) FROM connections", [], |r| r.get(0))?,
        };
        Ok(oldest.unwrap_or(0))
    }

    /// Deletes the events matching `f`; returns how many.
    pub fn delete_events(&self, f: &Filter) -> anyhow::Result<usize> {
        let (w, args) = Self::where_clause(f, None);
        let refs: Vec<&dyn ToSql> = args.iter().map(|b| b.as_ref()).collect();
        Ok(self
            .conn
            .lock()
            .execute(&format!("DELETE FROM connections {w}"), refs.as_slice())?)
    }

    /// Writes every row of `source` ("events" or an aggregate) matching `f`
    /// as CSV, a header first, ignoring `f.limit`; times are local. `extra`
    /// adds a column computed from an aggregate's `what`. Returns the rows.
    ///
    /// The connection is never held while writing: `out` may be slow (a
    /// network folder, a pipe) or stall, and events go on being stored
    /// meanwhile. The events are those matching when the export starts,
    /// read a few hundred at a time; one deleted before its turn is left
    /// out.
    pub fn export_csv(
        &self,
        source: &str,
        f: &Filter,
        out: &mut dyn std::io::Write,
        extra: Option<ExtraColumn>,
    ) -> anyhow::Result<usize> {
        const LOCAL_TIME: &str = "strftime('%Y-%m-%d %H:%M:%S', unixnano / 1000000000, 'unixepoch', 'localtime')";
        let line = |fields: Vec<String>| fields.join(",");
        if source == "events" {
            const COLUMNS: &str = "node, action, rule, protocol, src_ip, src_port, dst_ip, dst_host, dst_port, uid, \
                                   pid, process, process_args, process_cwd";
            let (w, args) = Self::where_clause(f, None);
            let refs: Vec<&dyn ToSql> = args.iter().map(|b| b.as_ref()).collect();
            let ids: Vec<i64> = {
                let conn = self.conn.lock();
                let mut st = conn.prepare(&format!("SELECT id FROM connections {w} {}", Self::events_order(f)?))?;
                let ids = st.query_map(refs.as_slice(), |r| r.get(0))?.collect::<Result<_, _>>()?;
                ids
            };
            writeln!(out, "time,{}", COLUMNS.replace(", ", ","))?;
            let mut count = 0;
            for chunk in ids.chunks(EXPORT_CHUNK) {
                let marks = vec!["?"; chunk.len()].join(",");
                let args: Vec<&dyn ToSql> = chunk.iter().map(|id| id as &dyn ToSql).collect();
                let (_, rows) = self.read(
                    &format!("SELECT id, {LOCAL_TIME} AS time, {COLUMNS} FROM connections WHERE id IN ({marks})"),
                    &args,
                )?;
                let mut by_id: std::collections::HashMap<i64, String> = rows
                    .iter()
                    .filter_map(|r| match r.split_first() {
                        Some((rusqlite::types::Value::Integer(id), fields)) => {
                            Some((*id, line(fields.iter().map(csv_field).collect())))
                        }
                        _ => None,
                    })
                    .collect();
                for row in chunk.iter().filter_map(|id| by_id.remove(id)) {
                    writeln!(out, "{row}")?;
                    count += 1;
                }
            }
            return Ok(count);
        }
        let (col, w, args) = Self::aggregate_parts(source, f)?;
        let last = LOCAL_TIME.replace("unixnano", "MAX(unixnano)");
        let sql = format!(
            "SELECT CAST({col} AS TEXT) AS what, COUNT(*) AS hits, SUM(action = 'allow') AS allowed, \
             SUM(action = 'deny') AS denied, SUM(action = 'reject') AS rejected, {last} AS last \
             FROM connections {w} GROUP BY {col} ORDER BY hits DESC, what ASC"
        );
        let refs: Vec<&dyn ToSql> = args.iter().map(|b| b.as_ref()).collect();
        let (mut header, rows) = self.read(&sql, &refs)?;
        if let Some((name, _)) = extra {
            header.push(name.to_string());
        }
        writeln!(out, "{}", line(header))?;
        for r in &rows {
            let mut fields: Vec<String> = r.iter().map(csv_field).collect();
            if let Some((_, f)) = extra {
                let what = match r.first() {
                    Some(rusqlite::types::Value::Text(t)) => t.as_str(),
                    _ => "",
                };
                fields.push(csv_field(&rusqlite::types::Value::Text(f(what))));
            }
            writeln!(out, "{}", line(fields))?;
        }
        Ok(rows.len())
    }

    /// The column names and the rows of a query, all read before the
    /// connection is released.
    fn read(&self, sql: &str, args: &[&dyn ToSql]) -> anyhow::Result<(Vec<String>, Vec<Vec<rusqlite::types::Value>>)> {
        let conn = self.conn.lock();
        let mut st = conn.prepare(sql)?;
        let names: Vec<String> = st.column_names().iter().map(|s| s.to_string()).collect();
        let mut rows = st.query(args)?;
        let mut out = Vec::new();
        while let Some(r) = rows.next()? {
            out.push((0..names.len()).map(|i| r.get(i)).collect::<Result<_, _>>()?);
        }
        Ok((names, out))
    }

    /// Latest alerts, newest first, matching the text (body or node) and
    /// the type.
    pub fn alerts(&self, f: &Filter) -> anyhow::Result<Vec<Value>> {
        let mut args: Vec<Box<dyn ToSql>> = Vec::new();
        let mut conds: Vec<String> = Vec::new();
        if let Some(t) = f.text.as_ref().filter(|t| !t.is_empty()) {
            args.push(Box::new(format!("%{t}%")));
            conds.push(format!("(body LIKE ?{0} OR node LIKE ?{0})", args.len()));
        }
        if let Some(t) = f.alert_type {
            args.push(Box::new(t));
            conds.push(format!("type = ?{}", args.len()));
        }
        let w = if conds.is_empty() {
            String::new()
        } else {
            format!("WHERE {}", conds.join(" AND "))
        };
        let sql = format!(
            "SELECT id, time, node, type, action, priority, what, body FROM alerts {w} ORDER BY id DESC LIMIT {}",
            f.limit.unwrap_or(500).clamp(1, 100_000)
        );
        self.select(&sql, &args)
    }

    /// The alerts with these ids, newest first.
    pub fn alerts_by_id(&self, ids: &[i64]) -> anyhow::Result<Vec<Value>> {
        let mut ids = ids.to_vec();
        ids.sort_unstable();
        ids.dedup();
        let mut rows = Vec::new();
        // In chunks: SQLite limits the number of parameters.
        for chunk in ids.chunks(500) {
            let marks = vec!["?"; chunk.len()].join(",");
            let args: Vec<Box<dyn ToSql>> = chunk.iter().map(|id| Box::new(*id) as Box<dyn ToSql>).collect();
            rows.extend(self.select(
                &format!("SELECT id, time, node, type, action, priority, what, body FROM alerts WHERE id IN ({marks})"),
                &args,
            )?);
        }
        rows.sort_by_key(|r| std::cmp::Reverse(r["id"].as_i64().unwrap_or(0)));
        Ok(rows)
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
    /// `max_rows` connections (0 = unlimited). Alerts are limited too: at
    /// most `max_rows`, and never more than `MAX_ALERTS` (daemons can send
    /// many, e.g. kernel events).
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
        let max_alerts = if max_rows > 0 {
            max_rows.min(MAX_ALERTS)
        } else {
            MAX_ALERTS
        };
        n += conn.execute(
            "DELETE FROM alerts WHERE id <= (SELECT id FROM alerts ORDER BY id DESC LIMIT 1 OFFSET ?1)",
            [max_alerts as i64],
        )?;
        Ok(n)
    }
}

/// Alerts as CSV (RFC 4180, "\n" line ends): a header, then one line per
/// alert with upstream's names of the type, priority and source. The text
/// is the body without the "node: <addr>" header added for remote nodes.
pub fn alerts_csv(rows: &[Value]) -> String {
    let num = |r: &Value, k: &str| r[k].as_i64().and_then(|n| i32::try_from(n).ok()).unwrap_or(-1);
    let name = |n: Option<&str>| n.unwrap_or("").replace('_', " ");
    let mut out = String::from("time,node,type,priority,source,text\n");
    for r in rows {
        let node = r["node"].as_str().unwrap_or("");
        let body = r["body"].as_str().unwrap_or("");
        let header = format!("node: {node}\n\n");
        let text = body.strip_prefix(header.as_str()).unwrap_or(body);
        let line = [
            r["time"].as_str().unwrap_or("").to_string(),
            node.to_string(),
            name(pb::alert::Type::try_from(num(r, "type")).ok().map(|t| t.as_str_name())),
            name(
                pb::alert::Priority::try_from(num(r, "priority"))
                    .ok()
                    .map(|p| p.as_str_name()),
            ),
            name(pb::alert::What::try_from(num(r, "what")).ok().map(|w| w.as_str_name())),
            text.to_string(),
        ]
        .iter()
        .map(|f| csv_text(f))
        .collect::<Vec<_>>()
        .join(",");
        out.push_str(&line);
        out.push('\n');
    }
    out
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

    /// Rows with every column set: (host, ip, port, uid, pid, action, args).
    fn full_ev(host: &str, ip: &str, port: u32, uid: u32, pid: u32, action: &str, t: i64) -> pb::Event {
        pb::Event {
            time: "2026-01-01 10:00:00".into(),
            unixnano: t,
            connection: Some(pb::Connection {
                protocol: "udp".into(),
                src_ip: "192.168.1.5".into(),
                src_port: 50000 + pid,
                dst_ip: ip.into(),
                dst_host: host.into(),
                dst_port: port,
                user_id: uid,
                process_id: pid,
                process_path: format!("/usr/bin/p{pid}"),
                process_args: vec![format!("p{pid}"), "-c".into(), "a  \"b\",c".into()],
                process_cwd: "/srv/work".into(),
                ..Default::default()
            }),
            rule: Some(pb::Rule {
                name: format!("rule-{action}"),
                action: action.into(),
                ..Default::default()
            }),
        }
    }

    fn sample_db() -> Db {
        let db = Db::open("").unwrap();
        db.insert_events(
            "unix:/local",
            &[
                full_ev("a.org", "10.0.0.1", 443, 1000, 4242, "allow", 10),
                full_ev("", "10.0.0.2", 53, 0, 17, "deny", 20),
                full_ev("10.0.0.3", "10.0.0.3", 80, 1000, 99, "reject", 30),
                full_ev("b.org", "10.0.0.4", 8080, 33, 4243, "allow", 40),
            ],
        )
        .unwrap();
        db.insert_events(
            "10.1.1.1:50051",
            &[full_ev("a.org", "10.0.0.1", 443, 1000, 5, "deny", 50)],
        )
        .unwrap();
        db
    }

    fn search(db: &Db, text: &str) -> Vec<i64> {
        db.events(&Filter {
            text: Some(text.into()),
            sort: Some("time".into()),
            desc: Some(false),
            ..Default::default()
        })
        .unwrap()
        .iter()
        .map(|r| r["unixnano"].as_i64().unwrap())
        .collect()
    }

    #[test]
    fn search_words_and_conditions() {
        let db = sample_db();
        // words: pid, uid, source, node, cwd too
        assert_eq!(search(&db, "4242"), vec![10]);
        assert_eq!(search(&db, "192.168.1.5"), vec![10, 20, 30, 40, 50]);
        assert_eq!(search(&db, "10.1.1.1"), vec![50]);
        assert_eq!(search(&db, "/srv/work"), vec![10, 20, 30, 40, 50]);
        assert_eq!(search(&db, "50017"), vec![20]);
        // the text is one phrase, spaces included
        assert_eq!(search(&db, "-c a  \"b\""), vec![10, 20, 30, 40, 50]);
        assert_eq!(search(&db, "a.org b.org"), Vec::<i64>::new());
        // key<op>value, with upstream's keys too
        assert_eq!(search(&db, "dst_port>100"), vec![10, 40, 50]);
        assert_eq!(search(&db, "conn.dstport>123 AND conn.dstport<1024"), vec![10, 50]);
        assert_eq!(search(&db, "uid=1000"), vec![10, 30, 50]);
        assert_eq!(search(&db, "pid=4242 OR pid=17"), vec![10, 20]);
        assert_eq!(search(&db, "host!=a.org"), vec![20, 30, 40]);
        assert_eq!(search(&db, "host<>a.org"), vec![20, 30, 40]);
        assert_eq!(search(&db, "process~p42"), vec![10, 40]);
        assert_eq!(search(&db, "process!~p42"), vec![20, 30, 50]);
        assert_eq!(search(&db, "host>~a."), vec![10, 50]);
        assert_eq!(search(&db, "host<~.org"), vec![10, 40, 50]);
        assert_eq!(search(&db, "node=10.1.1.1:50051"), vec![50]);
        assert_eq!(search(&db, "rule.action=deny"), vec![20, 50]);
        // conditions and words together
        assert_eq!(search(&db, "uid=1000 a.org"), vec![10, 50]);
        // a comparison needs a number; unknown keys are words
        assert_eq!(search(&db, "port>abc"), Vec::<i64>::new());
        assert_eq!(search(&db, "bogus=1"), Vec::<i64>::new());
    }

    #[test]
    fn column_filters_use_the_indexes() {
        let db = sample_db();
        let of = |c: &str, v: &str| {
            db.events(&Filter {
                column: Some(c.into()),
                value: Some(v.into()),
                ..Default::default()
            })
            .unwrap()
            .len()
        };
        // integer columns match the text values the aggregates return
        assert_eq!(of("dst_port", "443"), 2);
        assert_eq!(of("uid", "0"), 1);
        assert_eq!(of("dst_host", "a.org"), 2);
        assert_eq!(of("dst_host", ""), 1);
        assert_eq!(of("rule", "rule-deny"), 2);
        for (col, index) in [
            ("dst_host", "idx_conn_host"),
            ("process", "idx_conn_process"),
            ("rule", "idx_conn_rule"),
            ("dst_ip", "idx_conn_ip"),
        ] {
            let (w, _) = Db::where_clause(
                &Filter {
                    column: Some(col.into()),
                    value: Some("x".into()),
                    ..Default::default()
                },
                None,
            );
            let conn = db.conn.lock();
            let plan: Vec<String> = conn
                .prepare(&format!(
                    "EXPLAIN QUERY PLAN SELECT id FROM connections {w} ORDER BY unixnano DESC LIMIT 100"
                ))
                .unwrap()
                .query_map(["x"], |r| r.get::<_, String>(3))
                .unwrap()
                .map(Result::unwrap)
                .collect();
            assert!(plan.iter().any(|p| p.contains(index)), "{col}: {plan:?}");
        }
    }

    #[test]
    fn sorted_events() {
        let db = sample_db();
        let sorted = |sort: &str, desc: bool| -> Vec<i64> {
            db.events(&Filter {
                sort: Some(sort.into()),
                desc: Some(desc),
                ..Default::default()
            })
            .unwrap()
            .iter()
            .map(|r| r["unixnano"].as_i64().unwrap())
            .collect()
        };
        assert_eq!(sorted("time", true), vec![50, 40, 30, 20, 10]);
        assert_eq!(sorted("time", false), vec![10, 20, 30, 40, 50]);
        // ties: newest first
        assert_eq!(sorted("dst_port", false), vec![20, 30, 50, 10, 40]);
        assert_eq!(sorted("pid", true), vec![40, 10, 30, 20, 50]);
        assert_eq!(sorted("destination", false), vec![20, 30, 50, 10, 40]);
        assert_eq!(sorted("uid", false)[0], 20);
        assert!(db
            .events(&Filter {
                sort: Some("id; DROP TABLE connections".into()),
                ..Default::default()
            })
            .is_err());
    }

    #[test]
    fn aggregates_hosts_actions_and_last_seen() {
        let db = sample_db();
        let hosts = db.aggregate("hosts", &Filter::default()).unwrap();
        // no empty host, no IP as host name
        let names: Vec<&str> = hosts.iter().map(|h| h["what"].as_str().unwrap()).collect();
        assert_eq!(names, vec!["a.org", "b.org"]);
        assert_eq!(hosts[0]["last"], 50);
        assert_eq!(hosts[0]["denied"], 1);
        assert_eq!(hosts[0]["rejected"], 0);
        let addrs = db.aggregate("addresses", &Filter::default()).unwrap();
        assert_eq!(addrs.len(), 4);
        let rejected = addrs.iter().find(|a| a["what"] == "10.0.0.3").unwrap();
        assert_eq!(
            (rejected["denied"].as_i64(), rejected["rejected"].as_i64()),
            (Some(0), Some(1))
        );
        // equal counts: a stable order
        let ports = db.aggregate("ports", &Filter::default()).unwrap();
        let names: Vec<&str> = ports.iter().map(|h| h["what"].as_str().unwrap()).collect();
        assert_eq!(names, vec!["443", "53", "80", "8080"]);
        // user names found by the caller
        let users = db
            .aggregate(
                "users",
                &Filter {
                    text: Some("www".into()),
                    uids: vec![33],
                    ..Default::default()
                },
            )
            .unwrap();
        assert_eq!(users.len(), 1);
        assert_eq!(users[0]["what"], "33");
    }

    #[test]
    fn summary_delete_and_export() {
        let db = sample_db();
        let s = db.summary(&Filter::default()).unwrap();
        assert_eq!(s, json!({"count": 5, "oldest": 10, "newest": 50}));
        let local = Filter {
            node: Some("unix:/local".into()),
            ..Default::default()
        };
        assert_eq!(db.summary(&local).unwrap()["newest"], 40);
        assert_eq!(db.oldest(None).unwrap(), 10);
        assert_eq!(db.oldest(Some("")).unwrap(), 10);
        assert_eq!(
            db.oldest(Some("unix:/local")).unwrap(),
            db.summary(&local).unwrap()["oldest"]
        );
        assert_eq!(db.oldest(Some("unix:/nope")).unwrap(), 0);
        let mut csv = Vec::new();
        let n = db
            .export_csv(
                "events",
                &Filter {
                    text: Some("uid=1000".into()),
                    limit: Some(1),
                    ..Default::default()
                },
                &mut csv,
                None,
            )
            .unwrap();
        assert_eq!(n, 3);
        let text = String::from_utf8(csv).unwrap();
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(
            lines[0],
            "time,node,action,rule,protocol,src_ip,src_port,dst_ip,dst_host,dst_port,uid,pid,process,process_args,process_cwd"
        );
        assert!(lines[1].starts_with("1970-01-01 ") || lines[1].starts_with("1969-12-31 "));
        assert!(
            lines[1].ends_with(
                ",10.1.1.1:50051,deny,rule-deny,udp,192.168.1.5,50005,10.0.0.1,a.org,443,1000,5,/usr/bin/p5,\"p5 -c a  \"\"b\"\",c\",/srv/work"
            ),
            "{}",
            lines[1]
        );
        let mut csv = Vec::new();
        let upper = |w: &str| w.to_uppercase();
        let n = db
            .export_csv("hosts", &Filter::default(), &mut csv, Some(("upper", &upper)))
            .unwrap();
        assert_eq!(n, 2);
        let text = String::from_utf8(csv).unwrap();
        assert!(
            text.starts_with("what,hits,allowed,denied,rejected,last,upper\na.org,2,1,1,0,"),
            "{text}"
        );
        assert!(text.contains(",A.ORG\n"), "{text}");
        assert!(db
            .export_csv("bogus", &Filter::default(), &mut Vec::new(), None)
            .is_err());
        // deleting what a filter shows
        let n = db
            .delete_events(&Filter {
                column: Some("dst_host".into()),
                value: Some("a.org".into()),
                ..Default::default()
            })
            .unwrap();
        assert_eq!(n, 2);
        assert_eq!(db.count("connections"), 3);
    }

    /// An export never writes with the connection held (its file may be
    /// slow, and events go on being stored): more events than one read,
    /// in order, without the one deleted before its turn.
    #[test]
    fn export_writes_with_the_database_free() {
        struct Out<'a> {
            db: &'a Db,
            last: String,
            text: Vec<u8>,
            writes_with_the_lock: usize,
            deleted: bool,
        }
        impl std::io::Write for Out<'_> {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                if self.db.conn.try_lock().is_none() {
                    self.writes_with_the_lock += 1;
                } else if !self.deleted {
                    let last = Filter {
                        column: Some("dst_host".into()),
                        value: Some(self.last.clone()),
                        ..Default::default()
                    };
                    self.deleted = self.db.delete_events(&last).unwrap() == 1;
                }
                self.text.extend_from_slice(buf);
                Ok(buf.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let db = Db::open("").unwrap();
        let n = EXPORT_CHUNK * 2 + 7;
        let events: Vec<pb::Event> = (0..n)
            .map(|i| ev(&format!("h{i}"), "p", "allow", 443, i as i64 + 1))
            .collect();
        db.insert_events("n", &events).unwrap();
        let mut out = Out {
            db: &db,
            last: "h0".into(),
            text: Vec::new(),
            writes_with_the_lock: 0,
            deleted: false,
        };
        // newest first: h0 comes last, and is deleted while the header is
        // written
        let rows = db.export_csv("events", &Filter::default(), &mut out, None).unwrap();
        assert_eq!(out.writes_with_the_lock, 0);
        assert!(out.deleted);
        assert_eq!(rows, n - 1);
        let text = String::from_utf8(out.text).unwrap();
        let hosts: Vec<&str> = text.lines().skip(1).map(|l| l.split(',').nth(8).unwrap()).collect();
        let expected: Vec<String> = (1..n).rev().map(|i| format!("h{i}")).collect();
        assert!(
            hosts.iter().eq(expected.iter()),
            "{} rows, from {:?} to {:?}",
            hosts.len(),
            hosts.first(),
            hosts.last()
        );

        // aggregates: read whole, then written
        let mut out = Out {
            db: &db,
            last: String::new(),
            text: Vec::new(),
            writes_with_the_lock: 0,
            deleted: true,
        };
        let rows = db.export_csv("hosts", &Filter::default(), &mut out, None).unwrap();
        assert_eq!((rows, out.writes_with_the_lock), (n - 1, 0));
        assert_eq!(out.text.split(|b| *b == b'\n').count(), n + 1);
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

    fn alert(db: &Db, node: &str, atype: i32, body: &str) {
        let a = pb::Alert {
            r#type: atype,
            priority: 2,
            what: pb::alert::What::KernelEvent as i32,
            ..Default::default()
        };
        db.insert_alert(node, &a, body).unwrap();
    }

    #[test]
    fn alerts_are_limited() {
        let db = Db::open("").unwrap();
        for i in 0..30 {
            alert(&db, "n", 2, &format!("a{i}"));
        }
        // The size limit of the events applies to alerts too.
        db.purge(0, 20).unwrap();
        assert_eq!(db.count("alerts"), 20);
        let kept = db.alerts(&Filter::default()).unwrap();
        assert_eq!(kept[0]["body"], "a29");
        assert_eq!(kept[19]["body"], "a10");
        // Without a size limit, at most MAX_ALERTS are kept.
        {
            let mut conn = db.conn.lock();
            let tx = conn.transaction().unwrap();
            for _ in 0..MAX_ALERTS {
                tx.execute(
                    "INSERT INTO alerts (time, unixnano, node, type, action, priority, what, body) \
                     VALUES ('', 0, 'n', 2, 2, 0, 0, 'flood')",
                    [],
                )
                .unwrap();
            }
            tx.commit().unwrap();
        }
        alert(&db, "n", 0, "last");
        db.purge(0, 0).unwrap();
        assert_eq!(db.count("alerts") as u64, MAX_ALERTS);
        assert_eq!(db.alerts(&Filter::default()).unwrap()[0]["body"], "last");
        // A size limit above MAX_ALERTS doesn't raise it.
        alert(&db, "n", 0, "more");
        db.purge(0, MAX_ALERTS * 5).unwrap();
        assert_eq!(db.count("alerts") as u64, MAX_ALERTS);
    }

    #[test]
    fn alerts_by_type() {
        let db = Db::open("").unwrap();
        alert(&db, "n", 0, "old error");
        for i in 0..5 {
            alert(&db, "n", 2, &format!("info {i}"));
        }
        alert(&db, "n", 1, "warning about the error");
        // The type is filtered before the limit: older errors are found.
        let only = |t: Option<i64>, text: &str| {
            db.alerts(&serde_json::from_value(json!({"type": t, "text": text, "limit": 3})).unwrap())
                .unwrap()
                .iter()
                .map(|r| r["body"].as_str().unwrap().to_string())
                .collect::<Vec<_>>()
        };
        assert_eq!(only(Some(0), ""), ["old error"]);
        assert_eq!(only(Some(1), ""), ["warning about the error"]);
        assert_eq!(only(None, ""), ["warning about the error", "info 4", "info 3"]);
        assert_eq!(only(None, "error"), ["warning about the error", "old error"]);
        assert_eq!(only(Some(0), "warning"), Vec::<String>::new());
        // Text matches the node too.
        assert_eq!(only(Some(2), "n").len(), 3);
    }

    #[test]
    fn alerts_export_as_csv() {
        let db = Db::open("").unwrap();
        alert(&db, "unix:/local", 0, "eBPF: \"probe\" failed, using proc");
        alert(&db, "ipv4:10.0.0.5", 1, "node: ipv4:10.0.0.5\n\nline 1\nline 2");
        alert(&db, "unix:/local", 2, "plain");
        let ids: Vec<i64> = db
            .alerts(&Filter::default())
            .unwrap()
            .iter()
            .map(|r| r["id"].as_i64().unwrap())
            .collect();
        let rows = db.alerts_by_id(&[ids[2], ids[1], 9999]).unwrap();
        assert_eq!(rows.len(), 2);
        let csv = alerts_csv(&rows);
        let time = rows[0]["time"].as_str().unwrap();
        assert_eq!(
            csv,
            format!(
                "time,node,type,priority,source,text\n\
                 {time},ipv4:10.0.0.5,WARNING,HIGH,KERNEL EVENT,\"line 1\nline 2\"\n\
                 {time},unix:/local,ERROR,HIGH,KERNEL EVENT,\"eBPF: \"\"probe\"\" failed, using proc\"\n"
            )
        );
        let many: Vec<i64> = (0..1200).chain(ids.iter().copied()).collect();
        assert_eq!(db.alerts_by_id(&many).unwrap().len(), 3);
    }

    #[test]
    fn csv_text_is_not_run_as_a_formula() {
        assert_eq!(
            csv_text("=HYPERLINK(\"http://x\",\"y\")"),
            "\"'=HYPERLINK(\"\"http://x\"\",\"\"y\"\")\""
        );
        assert_eq!(csv_text("+1+2"), "'+1+2");
        assert_eq!(csv_text("@SUM(A1)"), "'@SUM(A1)");
        assert_eq!(csv_text("\tx"), "'\tx");
        assert_eq!(csv_text("\rx"), "\"'\rx\"");
        assert_eq!(csv_text("-cmd|' /C calc'!A0"), "'-cmd|' /C calc'!A0");
        assert_eq!(csv_text("-1+2"), "'-1+2");
        assert_eq!(csv_text("--x"), "'--x");
        // numbers, words and plain text stay as they are
        for s in ["-bash", "-c", "-", "-1.5", "a=b", "curl -s x", ""] {
            assert_eq!(csv_text(s), s);
        }

        let db = Db::open("").unwrap();
        let mut e = ev("=HYPERLINK(\"http://x\")", "/usr/bin/p", "allow", 443, 1);
        e.connection.as_mut().unwrap().process_args = vec!["-bash".into()];
        db.insert_events("n1", &[e]).unwrap();
        let mut csv = Vec::new();
        db.export_csv("events", &Filter::default(), &mut csv, None).unwrap();
        let text = String::from_utf8(csv).unwrap();
        assert!(text.contains(",\"'=HYPERLINK(\"\"http://x\"\")\",443,"), "{text}");
        assert!(text.contains(",/usr/bin/p,-bash,"), "{text}");
        let mut csv = Vec::new();
        db.export_csv("hosts", &Filter::default(), &mut csv, None).unwrap();
        assert!(String::from_utf8(csv).unwrap().contains("\n\"'=HYPERLINK("));

        alert(&db, "unix:/local", 0, "@x");
        let csv = alerts_csv(&db.alerts(&Filter::default()).unwrap());
        assert!(csv.trim_end().ends_with(",'@x"), "{csv}");
    }
}
