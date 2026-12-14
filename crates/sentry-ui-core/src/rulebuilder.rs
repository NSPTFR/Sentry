//! Rules <-> JSON for the UI, validation, and the rules produced by
//! answering a prompt.

use crate::settings::PromptSettings;
use sentry_proto::protocol as pb;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

pub const ACTIONS: &[&str] = &["allow", "deny", "reject"];
pub const DURATIONS: &[&str] = &[
    "once",
    "30s",
    "5m",
    "15m",
    "30m",
    "1h",
    "12h",
    "until restart",
    "always",
];

// ---- JSON conversions --------------------------------------------------------

fn op_to_json(o: &pb::Operator) -> Value {
    json!({
        "type": o.r#type,
        "operand": o.operand,
        "data": o.data,
        "sensitive": o.sensitive,
        "list": o.list.iter().map(op_to_json).collect::<Vec<_>>(),
    })
}

fn op_from_json(v: &Value) -> pb::Operator {
    let s = |k: &str| v.get(k).and_then(Value::as_str).unwrap_or("").to_string();
    pb::Operator {
        r#type: s("type"),
        operand: s("operand"),
        data: s("data"),
        sensitive: v.get("sensitive").and_then(Value::as_bool).unwrap_or(false),
        list: v
            .get("list")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .map(op_from_json)
            .collect(),
    }
}

pub fn rule_to_json(r: &pb::Rule) -> Value {
    json!({
        "created": r.created,
        "name": r.name,
        "description": r.description,
        "enabled": r.enabled,
        "precedence": r.precedence,
        "nolog": r.nolog,
        "action": r.action,
        "duration": r.duration,
        "operator": r.operator.as_ref().map(op_to_json).unwrap_or(Value::Null),
    })
}

/// A rule from its JSON (the UI's, a daemon rule file or an export).
/// Missing fields take their protobuf defaults, as protobuf's JSON parsers
/// do: exports leave out the booleans that are false, so a
/// missing `enabled` means a disabled rule.
pub fn rule_from_json(v: &Value) -> Result<pb::Rule, String> {
    let v = if let Some(s) = v.as_str() {
        serde_json::from_str(s).map_err(|e| e.to_string())?
    } else {
        v.clone()
    };
    let s = |k: &str| v.get(k).and_then(Value::as_str).unwrap_or("").to_string();
    let b = |k: &str| v.get(k).and_then(Value::as_bool).unwrap_or(false);
    Ok(pb::Rule {
        created: parse_created(v.get("created")),
        name: s("name"),
        description: s("description"),
        enabled: b("enabled"),
        precedence: b("precedence"),
        nolog: b("nolog"),
        action: s("action"),
        duration: s("duration"),
        operator: v.get("operator").filter(|o| o.is_object()).map(op_from_json),
    })
}

/// `created` as unix seconds: a number, a numeric string, the upstream
/// export format (local time with exactly 6 fractional digits and a literal
/// Z, see [`rule_to_export_json`]), RFC3339 (daemon rule files), or a local
/// time without offset.
fn parse_created(v: Option<&Value>) -> i64 {
    let now = || chrono::Utc::now().timestamp();
    let local = |s: &str| {
        chrono::NaiveDateTime::parse_from_str(s, "%Y-%m-%dT%H:%M:%S%.f")
            .ok()
            .and_then(|n| n.and_local_timezone(chrono::Local).earliest())
            .map(|d| d.timestamp())
    };
    match v {
        Some(Value::Number(n)) => n.as_i64().unwrap_or_else(now),
        Some(Value::String(s)) => {
            if let Ok(n) = s.parse::<i64>() {
                return n;
            }
            // Upstream writes local time followed by a literal "Z", and reads
            // it back with strptime("%Y-%m-%dT%H:%M:%S.%fZ") as local time.
            let export_shape = s.strip_suffix('Z').filter(|body| {
                body.rsplit_once('.')
                    .is_some_and(|(_, frac)| frac.len() == 6 && frac.bytes().all(|b| b.is_ascii_digit()))
            });
            if let Some(t) = export_shape.and_then(local) {
                return t;
            }
            if let Ok(d) = chrono::DateTime::parse_from_rfc3339(s) {
                return d.timestamp();
            }
            local(s.trim_end_matches('Z')).unwrap_or_else(now)
        }
        _ => now(),
    }
}

/// A rule as the GUI exports it: protobuf JSON without default values,
/// `created` as local ISO time with a literal Z, indented with 4 spaces.
pub fn rule_to_export_json(r: &pb::Rule) -> String {
    fn op(o: &pb::Operator) -> Value {
        let mut m = serde_json::Map::new();
        for (k, v) in [("type", &o.r#type), ("operand", &o.operand), ("data", &o.data)] {
            if !v.is_empty() {
                m.insert(k.into(), json!(v));
            }
        }
        if o.sensitive {
            m.insert("sensitive".into(), json!(true));
        }
        if !o.list.is_empty() {
            m.insert("list".into(), Value::Array(o.list.iter().map(op).collect()));
        }
        Value::Object(m)
    }
    let mut m = serde_json::Map::new();
    let created = chrono::DateTime::from_timestamp(r.created, 0)
        .map(|d| {
            d.with_timezone(&chrono::Local)
                .format("%Y-%m-%dT%H:%M:%S%.6fZ")
                .to_string()
        })
        .unwrap_or_default();
    m.insert("created".into(), json!(created));
    for (k, v) in [("name", &r.name), ("description", &r.description)] {
        if !v.is_empty() {
            m.insert(k.into(), json!(v));
        }
    }
    for (k, v) in [("enabled", r.enabled), ("precedence", r.precedence), ("nolog", r.nolog)] {
        if v {
            m.insert(k.into(), json!(true));
        }
    }
    for (k, v) in [("action", &r.action), ("duration", &r.duration)] {
        if !v.is_empty() {
            m.insert(k.into(), json!(v));
        }
    }
    if let Some(o) = &r.operator {
        let mut o = o.clone();
        if o.r#type == "list" {
            o.data.clear();
        }
        m.insert("operator".into(), op(&o));
    }
    let mut buf = Vec::new();
    let fmt = serde_json::ser::PrettyFormatter::with_indent(b"    ");
    let mut ser = serde_json::Serializer::with_formatter(&mut buf, fmt);
    serde::Serialize::serialize(&Value::Object(m), &mut ser).expect("serializable");
    String::from_utf8(buf).expect("utf8")
}

pub fn connection_to_json(c: &pb::Connection) -> Value {
    json!({
        "protocol": c.protocol,
        "srcIp": c.src_ip,
        "srcPort": c.src_port,
        "dstIp": c.dst_ip,
        "dstHost": c.dst_host,
        "dstPort": c.dst_port,
        "userId": c.user_id,
        "processId": c.process_id,
        "processPath": c.process_path,
        "processCwd": c.process_cwd,
        "processArgs": c.process_args,
        "processEnv": c.process_env,
        "processChecksums": c.process_checksums,
        "processTree": c.process_tree.iter().map(|t| json!({"path": t.key, "pid": t.value})).collect::<Vec<_>>(),
    })
}

// ---- validation and description ----------------------------------------------

const OPERATOR_TYPES: &[&str] = &["simple", "regexp", "network", "list", "lists", "range"];

fn validate_op(o: &pb::Operator, depth: usize) -> Result<(), String> {
    if !OPERATOR_TYPES.contains(&o.r#type.as_str()) {
        return Err(format!("unknown operator type \"{}\"", o.r#type));
    }
    match o.r#type.as_str() {
        "list" => {
            if depth > 0 {
                return Err("nested lists are not supported".into());
            }
            if o.list.is_empty() {
                return Err("a list operator needs at least one condition".into());
            }
            for c in &o.list {
                validate_op(c, depth + 1)?;
            }
        }
        "regexp" => {
            regex::Regex::new(&o.data).map_err(|e| format!("invalid regular expression for {}: {e}", o.operand))?;
        }
        "network" => {
            let ok = o.data.parse::<std::net::IpAddr>().is_ok()
                || o.data
                    .split_once('/')
                    .is_some_and(|(ip, bits)| ip.parse::<std::net::IpAddr>().is_ok() && bits.parse::<u8>().is_ok())
                || o.data.chars().all(|c| c.is_ascii_uppercase() || c == '_');
            if !ok {
                return Err(format!("invalid network \"{}\"", o.data));
            }
        }
        "range" => {
            let compact = o.data.replace(' ', "");
            let ok = compact
                .split_once('-')
                .is_some_and(|(a, b)| matches!((a.parse::<u64>(), b.parse::<u64>()), (Ok(x), Ok(y)) if x <= y));
            if !ok {
                return Err(format!("invalid range \"{}\" (expected min-max)", o.data));
            }
        }
        _ => {}
    }
    if o.operand.is_empty() {
        return Err("missing operand".into());
    }
    // Like the daemons: simple and regexp operators may match an empty
    // value (e.g. connections without a host name).
    if o.data.is_empty() && o.operand != "true" && !matches!(o.r#type.as_str(), "list" | "simple" | "regexp") {
        return Err(format!("{} cannot be empty", o.operand));
    }
    Ok(())
}

pub fn validate(r: &pb::Rule) -> Result<(), String> {
    if r.name.trim().is_empty() {
        return Err("the rule needs a name".into());
    }
    if r.name.contains('/') {
        return Err("rule names cannot contain '/'".into());
    }
    if !ACTIONS.contains(&r.action.as_str()) {
        return Err(format!("invalid action \"{}\"", r.action));
    }
    if !DURATIONS.contains(&r.duration.as_str()) && go_duration(&r.duration).is_none() {
        return Err(format!("invalid duration \"{}\"", r.duration));
    }
    if r.duration == "once" {
        // (the daemons would apply it until they restart, or refuse it)
        return Err("a \"once\" rule applies to the connection asked about only: choose another duration".into());
    }
    validate_op(r.operator.as_ref().ok_or("the rule has no condition")?, 0)
}

fn describe_op(o: &pb::Operator) -> String {
    match o.r#type.as_str() {
        "list" => o.list.iter().map(describe_op).collect::<Vec<_>>().join(" AND "),
        _ if o.operand == "true" => "always".into(),
        "regexp" => format!("{} matches {}", o.operand, o.data),
        "network" => format!("{} in {}", o.operand, o.data),
        "lists" => format!("{} in lists {}", o.operand, o.data),
        "range" => format!("{} in range {}", o.operand, o.data),
        _ => format!("{} is {}", o.operand, o.data),
    }
}

/// e.g. "allow always: process.path is /usr/bin/curl AND dest.port is 443".
pub fn describe(r: &pb::Rule) -> String {
    let cond = r.operator.as_ref().map(describe_op).unwrap_or_default();
    format!("{} {}: {}", r.action, r.duration, cond)
}

/// What the rules search looks in, lower-cased, one value per line: the
/// name, description, action, duration, "enabled" or "disabled", and the
/// type, operand and data of every condition (as upstream's rules filter).
/// Not the JSON key names, nor the creation time.
pub fn search_text(r: &pb::Rule) -> String {
    fn op(o: &pb::Operator, out: &mut Vec<String>) {
        out.push(o.r#type.clone());
        out.push(o.operand.clone());
        // a list's data is the JSON of its conditions, listed below
        if o.r#type != "list" {
            out.push(o.data.clone());
        }
        for c in &o.list {
            op(c, out);
        }
    }
    let mut out = vec![
        r.name.clone(),
        r.description.clone(),
        r.action.clone(),
        r.duration.clone(),
        (if r.enabled { "enabled" } else { "disabled" }).to_string(),
    ];
    if let Some(o) = &r.operator {
        op(o, &mut out);
    }
    out.join("\n").to_lowercase()
}

/// Orders durations from the shortest-lived: once, temporary ones by
/// length, until restart, always (unknown ones last).
pub fn duration_rank(d: &str) -> (u8, std::time::Duration) {
    match d {
        "once" => (0, Default::default()),
        "until restart" => (2, Default::default()),
        "always" => (3, Default::default()),
        _ => go_duration(d).map_or((4, Default::default()), |t| (1, t)),
    }
}

// ---- prompt answers -------------------------------------------------------------
//
// A main "target" (what the rule matches), optional extra conditions from
// the advanced section, and a rule name made from them.

/// What the user picked in a prompt.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct Answer {
    pub action: String,
    pub duration: String,
    /// Key of the main target (see [`targets`]).
    pub target: String,
    /// Add the "destination IP" condition, using `dst_ip_target`.
    pub check_dst_ip: bool,
    /// Key from [`ip_targets`].
    pub dst_ip_target: String,
    pub check_dst_port: bool,
    /// The ports of the "destination port" condition, `first-last`: a
    /// range holding the connection's port. Empty, or anything else, for
    /// that port alone (see [`port_range`]).
    pub dst_port_range: String,
    /// Add the protocol condition, over IPv4 and IPv6 (see
    /// [`protocol_operator`]).
    pub check_protocol: bool,
    /// Its protocols, without their IP version: some of [`PROTOCOLS`], or
    /// the connection's own. Empty, or none of those, for the
    /// connection's (see [`protocol_families`]).
    pub protocols: Vec<String>,
    pub check_uid: bool,
    pub check_sum: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Target {
    pub key: String,
    pub label: String,
    #[serde(rename = "type")]
    pub op_type: String,
    pub operand: String,
    pub data: String,
}

pub const APPIMAGE_PREFIX: &str = "/tmp/.mount_";
pub const SNAP_PREFIX: &str = "/snap/";

/// The fixed targets selectable as default in the settings, in upstream
/// order (`global/default_target` indexes).
pub const DEFAULT_TARGETS: &[&str] = &[
    "process_path",
    "process_args",
    "dst_port",
    "dst_ip",
    "user_id",
    "process_id",
];

fn target(key: &str, label: String, ty: &str, operand: &str, data: String) -> Target {
    Target {
        key: key.into(),
        label,
        op_type: ty.into(),
        operand: operand.into(),
        data,
    }
}

fn basename(p: &str) -> &str {
    p.rsplit('/').next().unwrap_or(p)
}

fn dirname(p: &str) -> &str {
    match p.rfind('/') {
        Some(0) => "/",
        Some(i) => &p[..i],
        None => "",
    }
}

/// `s` as a regexp matching exactly it. Hosts, addresses and paths come
/// from the daemons and the processes: a `|` or a `(` left as is would
/// make the rule match something else (even everything). A dash needs no
/// escape outside a class and is kept, so that ordinary host names give
/// the regexps upstream writes (only their dots escaped).
fn escape_regexp(s: &str) -> String {
    regex::escape(s).replace("\\-", "-")
}

/// `*.example.com` suffixes offered for a host (never the bare TLD, none
/// for two-label hosts): nas.lan.example.co.uk -> lan.example.co.uk,
/// example.co.uk, co.uk.
pub fn domain_suffixes(host: &str) -> Vec<String> {
    let parts: Vec<&str> = host.split('.').skip(1).collect();
    (0..parts.len().saturating_sub(1))
        .map(|i| parts[i..].join("."))
        .collect()
}

/// `1.*`, `1.2.*`, `1.2.3.*` prefixes of an IPv4 address.
pub fn ip_prefixes(ip: &str) -> Vec<String> {
    let parts: Vec<&str> = ip.split('.').collect();
    if parts.len() < 2 {
        return Vec::new();
    }
    (1..parts.len()).map(|i| parts[..i].join(".")).collect()
}

/// Networks containing the destination: its alias (LAN, MULTICAST...),
/// then /24 /16 /8 (IPv4) or /64 /128 (IPv6).
pub fn networks(ip: &str) -> Vec<String> {
    let Ok(addr) = ip.parse::<std::net::IpAddr>() else {
        return Vec::new();
    };
    let mut out = Vec::new();
    if let Some(alias) = network_alias(&addr) {
        out.push(alias.to_string());
    }
    let prefixes: &[u8] = if addr.is_ipv4() { &[24, 16, 8] } else { &[64, 128] };
    for p in prefixes {
        if let Ok(net) = ipnet::IpNet::new(addr, *p) {
            out.push(net.trunc().to_string());
        }
    }
    out
}

const ALIASES: &[(&str, &[&str])] = &[
    (
        "LAN",
        &[
            "10.0.0.0/8",
            "172.16.0.0/12",
            "192.168.0.0/16",
            "127.0.0.0/8",
            "::1/128",
            "fc00::/7",
        ],
    ),
    ("MULTICAST", &["224.0.0.0/4", "ff00::/8"]),
];

pub fn network_alias(ip: &std::net::IpAddr) -> Option<&'static str> {
    ALIASES.iter().find_map(|(name, nets)| {
        nets.iter()
            .filter_map(|n| n.parse::<ipnet::IpNet>().ok())
            .any(|n| n.contains(ip))
            .then_some(*name)
    })
}

fn host_known(c: &pb::Connection) -> bool {
    !c.dst_host.is_empty() && c.dst_host != c.dst_ip
}

fn host_targets(c: &pb::Connection) -> Vec<Target> {
    let mut v = Vec::new();
    if host_known(c) {
        v.push(target(
            "simple_host",
            c.dst_host.clone(),
            "simple",
            "dest.host",
            c.dst_host.clone(),
        ));
        for d in domain_suffixes(&c.dst_host) {
            v.push(target(
                &format!("regex_host:{d}"),
                format!("to *.{d}"),
                "regexp",
                "dest.host",
                format!("^(|.*\\.){}$", escape_regexp(&d)),
            ));
        }
    }
    v
}

fn ip_prefix_targets(c: &pb::Connection) -> Vec<Target> {
    ip_prefixes(&c.dst_ip)
        .into_iter()
        .map(|p| {
            target(
                &format!("regex_ip:{p}"),
                format!("to {p}.*"),
                "regexp",
                "dest.ip",
                format!("^{}\\..*", escape_regexp(&p)),
            )
        })
        .collect()
}

fn network_targets(c: &pb::Connection) -> Vec<Target> {
    networks(&c.dst_ip)
        .into_iter()
        .map(|n| {
            target(
                &format!("dst_network:{n}"),
                format!("to {n}"),
                "network",
                "dest.network",
                n,
            )
        })
        .collect()
}

fn user_label(c: &pb::Connection) -> String {
    let name = crate::users::name(c.user_id);
    if name == c.user_id.to_string() {
        format!("from user {}", c.user_id)
    } else {
        format!("from user {} ({name})", c.user_id)
    }
}

/// The target of an application whose path changes from one run (AppImage:
/// the mount point) or one update (Snap: the revision) to the next: a
/// regexp matching the application under every such path. None when the
/// regexp would not match the path of this very connection (not such an
/// application after all, e.g. `/snapshots/...`): the rule would never
/// apply, and the prompt would come back on every connection.
fn packaged_target(c: &pb::Connection) -> Option<Target> {
    let path = &c.process_path;
    let t = if path.starts_with(APPIMAGE_PREFIX) {
        // The mount point is /tmp/.mount_<6 first characters of the file
        // name><random>: cut the directory before escaping it, never in
        // the middle of an escape.
        let stem: String = dirname(path).chars().take(APPIMAGE_PREFIX.len() + 6).collect();
        target(
            "appimage_path",
            format!("from {stem}*/{}", basename(path)),
            "regexp",
            "process.path",
            // (the file name, not the end of another one)
            format!(
                "^{}[0-9A-Za-z]+\\/(.*\\/)?{}$",
                escape_regexp(&stem),
                escape_regexp(basename(path))
            ),
        )
    } else if path.starts_with(SNAP_PREFIX) {
        // /snap/<name>/<revision>/<file>; snaps installed from a file have
        // revisions x1, x2...
        let parts: Vec<&str> = path.split('/').collect();
        let (name, revision, file) = (parts.get(2)?, parts.get(3)?, parts.get(4..)?);
        let revisions = if revision.starts_with('x') { "x[0-9]+" } else { "[0-9]+" };
        target(
            "snap_path",
            format!("from /snap/{name}/*/{}", file.join("/")),
            "regexp",
            "process.path",
            format!(
                "^\\/snap\\/{}\\/{revisions}\\/{}$",
                escape_regexp(name),
                file.iter().map(|p| escape_regexp(p)).collect::<Vec<_>>().join("\\/")
            ),
        )
    } else {
        return None;
    };
    regex::Regex::new(&t.data)
        .is_ok_and(|re| re.is_match(path))
        .then_some(t)
}

/// The main targets offered for this connection, in upstream order.
pub fn targets(c: &pb::Connection) -> Vec<Target> {
    let path = c.process_path.clone();
    let mut v = vec![
        target(
            "process_path",
            "from this executable".into(),
            "simple",
            "process.path",
            path.clone(),
        ),
        target(
            "process_args",
            "from this command line".into(),
            "simple",
            "process.command",
            c.process_args.join(" "),
        ),
        target(
            "dst_port",
            format!("to port {}", c.dst_port),
            "simple",
            "dest.port",
            c.dst_port.to_string(),
        ),
        target(
            "dst_ip",
            format!("to {}", c.dst_ip),
            "simple",
            "dest.ip",
            c.dst_ip.clone(),
        ),
        target("user_id", user_label(c), "simple", "user.id", c.user_id.to_string()),
    ];
    // pid 0 is an unidentified process: `process.id is 0` would match every
    // connection whose process is unknown.
    if c.process_id > 0 {
        v.push(target(
            "process_id",
            "from this PID".into(),
            "simple",
            "process.id",
            c.process_id.to_string(),
        ));
    }
    v.extend(packaged_target(c));
    v.extend(network_targets(c));
    v.extend(host_targets(c));
    v.extend(ip_prefix_targets(c));
    v
}

/// Choices for the advanced "destination IP" condition: host items, the
/// IP, IP prefixes, then networks. The first one is the default.
pub fn ip_targets(c: &pb::Connection) -> Vec<Target> {
    let mut v = host_targets(c);
    v.push(target(
        "dst_ip",
        format!("to {}", c.dst_ip),
        "simple",
        "dest.ip",
        c.dst_ip.clone(),
    ));
    v.extend(ip_prefix_targets(c));
    v.extend(network_targets(c));
    v
}

/// Upstream's default target selection (AppImage/Snap first, then the
/// configured default when it applies). Never a target with nothing to
/// match (e.g. the executable of a process whose path is unknown, which
/// would match every path-less connection): the port instead.
pub fn default_target(saved: &str, c: &pb::Connection) -> String {
    let path = &c.process_path;
    if let Some(t) = packaged_target(c) {
        return t.key;
    }
    let args = c.process_args.join(" ");
    let key = match saved {
        "process_id" if c.process_id > 0 => "process_id",
        "user_id" | "dst_ip" | "dst_port" => saved,
        "process_path" | "process_args" | "process_id" if c.process_id > 0 && !args.is_empty() => saved,
        _ if !path.is_empty() => "process_path",
        _ => "dst_port",
    };
    if target_operator(key, c).is_some_and(|o| !o.data.is_empty()) {
        key.into()
    } else {
        "dst_port".into()
    }
}

pub fn default_answer(p: &PromptSettings, c: &pb::Connection) -> Answer {
    Answer {
        action: p.default_action.clone(),
        duration: p.default_duration.clone(),
        target: default_target(&p.default_target, c),
        check_dst_ip: p.advanced_dst_ip,
        dst_ip_target: ip_targets(c).first().map(|t| t.key.clone()).unwrap_or_default(),
        check_dst_port: p.advanced_dst_port,
        dst_port_range: String::new(),
        check_protocol: p.advanced_protocol,
        protocols: protocol_family(c).into_iter().collect(),
        check_uid: p.advanced_uid,
        check_sum: p.advanced_checksum,
    }
}

/// python-slugify with default arguments (ASCII transliteration,
/// lowercase, non alphanumerics collapsed into single dashes).
pub fn slugify(s: &str) -> String {
    // Quotes become separators before the transliteration; the quotes it
    // produces (e.g. from a typographic apostrophe) are dropped.
    let ascii = deunicode::deunicode(&s.replace('\'', "-")).replace('\'', "");
    let mut out = String::new();
    let mut dash = false;
    let bytes: Vec<char> = ascii.chars().collect();
    for (i, ch) in bytes.iter().enumerate() {
        // commas between digits are dropped: "1,000" -> "1000"
        if *ch == ',' && i > 0 && i + 1 < bytes.len() && bytes[i - 1].is_ascii_digit() && bytes[i + 1].is_ascii_digit()
        {
            continue;
        }
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_lowercase());
            dash = false;
        } else if !dash {
            out.push('-');
            dash = true;
        }
    }
    out.trim_matches('-').to_string()
}

fn op(t: &str, operand: &str, data: &str) -> pb::Operator {
    pb::Operator {
        r#type: t.into(),
        operand: operand.into(),
        data: data.into(),
        sensitive: false,
        list: Vec::new(),
    }
}

/// Operator for a target key; `process_args` falls back to the path when
/// the command line is unknown.
fn target_operator(key: &str, c: &pb::Connection) -> Option<pb::Operator> {
    if key == "process_args" && c.process_args.first().is_none_or(|a| a.is_empty()) {
        return Some(op("simple", "process.path", &c.process_path));
    }
    targets(c)
        .into_iter()
        .chain(ip_targets(c))
        .find(|t| t.key == key)
        .map(|t| op(&t.op_type, &t.operand, &t.data))
}

/// The ports of `s` ("19300-19305", spaces allowed around the numbers)
/// when they are a range holding `port` and other ports. None otherwise:
/// a range without the port would not apply to the connection asked
/// about, which would be asked about again.
pub fn port_range(s: &str, port: u32) -> Option<(u16, u16)> {
    let num = |t: &str| {
        let t = t.trim();
        if t.is_empty() || !t.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        t.parse::<u16>().ok()
    };
    let (first, last) = s.split_once('-')?;
    let (first, last) = (num(first)?, num(last)?);
    (first < last && u32::from(first) <= port && port <= u32::from(last)).then_some((first, last))
}

/// The protocols a rule can match, by their names without the IP version,
/// which the daemon names connections with ("tcp", "tcp6", ..., "icmp",
/// "icmp6"). The prompt offers them all for its protocol condition.
pub const PROTOCOLS: [&str; 5] = ["tcp", "udp", "udplite", "sctp", "icmp"];

/// The connection's protocol without its IP version ("udp" for udp and
/// udp6). None for a connection without a protocol name.
fn protocol_family(c: &pb::Connection) -> Option<String> {
    let p = c.protocol.trim().to_ascii_lowercase();
    let family = p.strip_suffix('6').unwrap_or(&p);
    (!family.is_empty() && family.chars().all(|ch| ch.is_ascii_alphanumeric())).then(|| family.to_string())
}

/// The protocols the prompt offers for its protocol condition:
/// [`PROTOCOLS`], and the connection's own if it is not one of them.
pub fn offered_protocols(c: &pb::Connection) -> Vec<String> {
    let mut all: Vec<String> = PROTOCOLS.iter().map(|p| p.to_string()).collect();
    if let Some(own) = protocol_family(c).filter(|own| !all.contains(own)) {
        all.push(own);
    }
    all
}

/// The protocols of the protocol condition: those of `asked` that a rule
/// can match ([`PROTOCOLS`], in that order, and the connection's own), the
/// connection's if none. Empty only for a connection without a protocol
/// name, when nothing else was asked for.
pub fn protocol_families(asked: &[String], c: &pb::Connection) -> Vec<String> {
    let own = protocol_family(c);
    let wanted = |p: &str| asked.iter().any(|a| a.trim().eq_ignore_ascii_case(p));
    let mut out: Vec<String> = PROTOCOLS.iter().filter(|p| wanted(p)).map(|p| p.to_string()).collect();
    match own {
        Some(own) if out.is_empty() || (wanted(&own) && !out.contains(&own)) => out.push(own),
        _ => {}
    }
    out
}

/// The protocol condition: `families` over IPv4 and IPv6, as the daemons
/// name them for each ("udp", "udp6"), so that the same program reaching
/// the same port over the other IP version is not asked about again. The
/// rule editor shows `^(udp|udp6)$` as "UDP, UDP6". None without families.
fn protocol_operator(families: &[String]) -> Option<pb::Operator> {
    if families.is_empty() {
        return None;
    }
    let names: Vec<String> = families.iter().map(|f| format!("{f}|{f}6")).collect();
    Some(op("regexp", "protocol", &format!("^({})$", names.join("|"))))
}

/// JSON of a list operator's children, as upstream stores it in `data`.
pub(crate) fn list_data(ops: &[pb::Operator]) -> String {
    let items: Vec<String> = ops
        .iter()
        .map(|o| {
            format!(
                "{{\"type\": {}, \"operand\": {}, \"data\": {}}}",
                json!(o.r#type),
                json!(o.operand),
                json!(o.data)
            )
        })
        .collect();
    format!("[{}]", items.join(", "))
}

/// `a` with the main target resolved and the extra conditions that would
/// add nothing left out: a condition repeating the main target, the port
/// of a port-less connection (ICMP...), an unknown checksum. An unknown
/// target falls back to the executable, a target with nothing to match to
/// the port. The window's preview, its answer and the answer applied on
/// timeout (raw settings defaults) thus give the same rule.
pub fn normalize(a: &Answer, c: &pb::Connection) -> Answer {
    let mut n = a.clone();
    if target_operator(&n.target, c).is_none() {
        n.target = "process_path".into();
    }
    if target_operator(&n.target, c).is_none_or(|o| o.data.is_empty()) {
        n.target = "dst_port".into();
    }
    n.check_dst_ip &= n.target != "dst_ip" && n.dst_ip_target != n.target;
    n.check_dst_port &= n.target != "dst_port" && c.dst_port != 0;
    n.dst_port_range = match port_range(&n.dst_port_range, c.dst_port) {
        Some((first, last)) if n.check_dst_port => format!("{first}-{last}"),
        _ => String::new(),
    };
    n.protocols = protocol_families(&n.protocols, c);
    n.check_protocol &= !n.protocols.is_empty();
    if !n.check_protocol {
        n.protocols.clear();
    }
    n.check_uid &= n.target != "user_id";
    n.check_sum &= c
        .process_checksums
        .get("process.hash.md5")
        .is_some_and(|s| !s.is_empty());
    n
}

/// Builds the rule an answer gives, to be saved with CHANGE_RULE (which
/// replaces a rule by name). `existing` are the node's rules: the same rule
/// already known under the base name keeps that name (saving it replaces
/// it), any other gets a name of its own.
pub fn build(c: &pb::Connection, a: &Answer, existing: &std::collections::BTreeMap<String, pb::Rule>) -> pb::Rule {
    build_named(c, a, existing, true)
}

/// Builds the rule answering a prompt (the reply to AskRule). Unlike
/// [`build`], it never takes the name of a rule of the node: the daemons
/// add the rule of an answer, and sentryd renames one whose name is taken
/// (`name-2`), also by a disabled rule or one that is the same. The GUI
/// would then list (and change, or delete) another rule than the one in
/// force.
pub fn build_answer(
    c: &pb::Connection,
    a: &Answer,
    existing: &std::collections::BTreeMap<String, pb::Rule>,
) -> pb::Rule {
    build_named(c, a, existing, false)
}

fn build_named(
    c: &pb::Connection,
    a: &Answer,
    existing: &std::collections::BTreeMap<String, pb::Rule>,
    replace_same: bool,
) -> pb::Rule {
    let a = &normalize(a, c);
    let action = if ACTIONS.contains(&a.action.as_str()) {
        a.action.clone()
    } else {
        "deny".to_string()
    };
    let duration = if DURATIONS.contains(&a.duration.as_str()) {
        a.duration.clone()
    } else {
        "once".to_string()
    };
    let main_key = a.target.clone();
    let main = target_operator(&main_key, c).expect("normalize resolves the target");

    // An AppImage is mounted in /tmp, where any user can make a directory
    // of that name, with a program of that name: the rule is for this
    // user's.
    let pin_user = main_key == "appimage_path";
    let checked = a.check_dst_ip || a.check_dst_port || a.check_protocol || a.check_uid || a.check_sum || pin_user;
    let base = slugify(&format!(
        "{} {} {}",
        slugify(&format!("{action} {duration}")),
        if checked { "list" } else { "simple" },
        main.data
    ))
    .chars()
    .take(128)
    .collect::<String>();
    let mut name = base.clone();
    let mut list = Vec::new();
    let mut alias_selected = false;

    let ip: Option<std::net::IpAddr> = c.dst_ip.parse().ok();
    if main_key.starts_with("dst_network:") && ip.as_ref().and_then(network_alias).is_some() {
        list.push(op("simple", "process.path", &c.process_path));
        name = slugify(&format!("{name} {}", basename(&c.process_path)));
        alias_selected = true;
    }
    if a.check_dst_ip && main_key != "dst_ip" {
        if let Some(o) = target_operator(&a.dst_ip_target, c).or_else(|| target_operator("dst_ip", c)) {
            name = slugify(&format!("{name} {}", o.data));
            list.push(o);
        }
    }
    if a.check_dst_port && main_key != "dst_port" {
        let (t, ports) = match port_range(&a.dst_port_range, c.dst_port) {
            Some((first, last)) => ("range", format!("{first}-{last}")),
            None => ("simple", c.dst_port.to_string()),
        };
        list.push(op(t, "dest.port", &ports));
        name = slugify(&format!("{name} {ports}"));
    }
    if a.check_protocol {
        let families = protocol_families(&a.protocols, c);
        if let Some(o) = protocol_operator(&families) {
            list.push(o);
            name = slugify(&format!("{name} {}", families.join(" ")));
        }
    }
    if (a.check_uid || pin_user) && main_key != "user_id" {
        list.push(op("simple", "user.id", &c.user_id.to_string()));
        name = slugify(&format!("{name} {}", c.user_id));
    }
    if a.check_sum {
        if let Some(sum) = c.process_checksums.get("process.hash.md5").filter(|s| !s.is_empty()) {
            list.push(op("simple", "process.hash.md5", sum));
            name = slugify(&format!("{name} process.hash.md5"));
        }
    }
    let mut is_list = checked;
    // A program chooses its command line (`exec -a /usr/bin/firefox ...`):
    // any can show this one. The executable is a condition too.
    if main.operand == "process.command" {
        is_list = true;
        list.push(op("simple", "process.path", &c.process_path));
    }
    let operator = if is_list || alias_selected {
        list.push(main.clone());
        pb::Operator {
            r#type: "list".into(),
            operand: "list".into(),
            data: list_data(&list),
            sensitive: false,
            list,
        }
    } else {
        main.clone()
    };

    let mut rule = pb::Rule {
        created: chrono::Utc::now().timestamp(),
        name: base.clone(),
        description: String::new(),
        enabled: true,
        precedence: false,
        nolog: false,
        action,
        duration,
        operator: Some(operator),
    };
    // Same rule already known under the base name: keep it (replaces it).
    let same = replace_same
        && existing.get(&base).is_some_and(|r| {
            r.action == rule.action
                && r.duration == rule.duration
                && r.operator.as_ref().map(|o| {
                    (
                        &o.r#type,
                        &o.operand,
                        if o.r#type == "list" { o.list.clone() } else { Vec::new() },
                        if o.r#type == "list" { "" } else { o.data.as_str() },
                    )
                }) == rule.operator.as_ref().map(|o| {
                    (
                        &o.r#type,
                        &o.operand,
                        if o.r#type == "list" { o.list.clone() } else { Vec::new() },
                        if o.r#type == "list" { "" } else { o.data.as_str() },
                    )
                })
        });
    if !same {
        rule.name = unique_name(&name, existing);
    }
    rule
}

/// A rule of the node pinning the executable of a connection to another
/// checksum (upstream "bad checksum" warning).
#[derive(Debug, Clone, PartialEq)]
pub struct ChecksumMismatch {
    pub name: String,
    /// The MD5 the rule expects.
    pub expected: String,
    /// The rule with the connection's MD5 instead, for CHANGE_RULE.
    pub updated: pb::Rule,
}

/// Enabled, non-`once` list rules matching the executable of `c` (a simple
/// `process.path` condition) whose simple `process.hash.md5` condition
/// differs from the checksum of the connection; newest first. None when
/// the daemon sent no checksum.
pub fn checksum_mismatches(
    c: &pb::Connection,
    rules: &std::collections::BTreeMap<String, pb::Rule>,
) -> Vec<ChecksumMismatch> {
    let Some(md5) = c.process_checksums.get("process.hash.md5").filter(|s| !s.is_empty()) else {
        return Vec::new();
    };
    let simple = |o: &pb::Operator, operand: &str| o.r#type == "simple" && o.operand == operand;
    let mut found: Vec<(&pb::Rule, String)> = rules
        .values()
        .filter(|r| r.enabled && r.duration != "once" && !c.process_path.is_empty())
        .filter_map(|r| {
            let o = r.operator.as_ref().filter(|o| o.r#type == "list")?;
            o.list
                .iter()
                .any(|x| simple(x, "process.path") && x.data == c.process_path)
                .then_some(())?;
            let expected = o
                .list
                .iter()
                .find(|x| simple(x, "process.hash.md5") && x.data != *md5)?;
            Some((r, expected.data.clone()))
        })
        .collect();
    found.sort_by_key(|(r, _)| std::cmp::Reverse(r.created));
    found
        .into_iter()
        .map(|(r, expected)| {
            let mut updated = r.clone();
            if let Some(o) = updated.operator.as_mut() {
                for x in o.list.iter_mut().filter(|x| simple(x, "process.hash.md5")) {
                    x.data = md5.clone();
                }
                o.data = list_data(&o.list);
            }
            ChecksumMismatch {
                name: r.name.clone(),
                expected,
                updated,
            }
        })
        .collect()
}

/// `name`, or `name-0` .. `name-99` if taken.
pub fn unique_name(name: &str, existing: &std::collections::BTreeMap<String, pb::Rule>) -> String {
    if !existing.contains_key(name) {
        return name.to_string();
    }
    (0..100)
        .map(|i| format!("{name}-{i}"))
        .find(|n| !existing.contains_key(n))
        .unwrap_or_else(|| name.to_string())
}

/// A duration as Go's `time.ParseDuration` reads the duration of a
/// temporary rule: one or more `<number><unit>` (units ns, us, µs, ms, s,
/// m, h; the number may have a fraction), e.g. "5m", "1h30m", "1.5h".
/// None for anything else, including once, until restart and always.
pub fn go_duration(d: &str) -> Option<std::time::Duration> {
    const UNITS: &[(&str, f64)] = &[
        ("ns", 1e-9),
        ("us", 1e-6),
        ("\u{b5}s", 1e-6),
        ("\u{3bc}s", 1e-6),
        ("ms", 1e-3),
        ("s", 1.0),
        ("m", 60.0),
        ("h", 3600.0),
    ];
    let mut rest = d;
    let mut secs = 0.0;
    if rest.is_empty() {
        return None;
    }
    while !rest.is_empty() {
        let num_len = rest
            .find(|c: char| !c.is_ascii_digit() && c != '.')
            .unwrap_or(rest.len());
        let (num, tail) = rest.split_at(num_len);
        if num.is_empty() || num.starts_with('.') || num.ends_with('.') || num.matches('.').count() > 1 {
            return None;
        }
        let n: f64 = num.parse().ok()?;
        // the longest unit first: "ms" before "m"
        let (unit, factor) = UNITS
            .iter()
            .filter(|(u, _)| tail.starts_with(u))
            .max_by_key(|(u, _)| u.len())?;
        secs += n * factor;
        rest = &tail[unit.len()..];
    }
    std::time::Duration::try_from_secs_f64(secs).ok()
}

/// Whole seconds a temporary rule lasts (rounded up), None for
/// once/until restart/always.
pub fn duration_secs(d: &str) -> Option<u64> {
    go_duration(d).map(|t| t.as_secs() + u64::from(t.subsec_nanos() > 0))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    fn conn() -> pb::Connection {
        pb::Connection {
            protocol: "tcp".into(),
            dst_ip: "142.250.184.4".into(),
            dst_host: "www.google.com".into(),
            dst_port: 443,
            user_id: 1000,
            process_id: 42,
            process_path: "/usr/bin/curl".into(),
            process_args: vec!["curl".into(), "https://www.google.com".into()],
            ..Default::default()
        }
    }

    fn ans(action: &str, duration: &str, target: &str) -> Answer {
        Answer {
            action: action.into(),
            duration: duration.into(),
            target: target.into(),
            ..Default::default()
        }
    }

    fn data(r: &pb::Rule) -> (String, String, String) {
        let o = r.operator.as_ref().unwrap();
        (o.r#type.clone(), o.operand.clone(), o.data.clone())
    }

    #[test]
    fn upstream_names_and_operators() {
        let none = BTreeMap::new();
        let r = build(&conn(), &ans("allow", "12h", "process_path"), &none);
        assert_eq!(r.name, "allow-12h-simple-usr-bin-curl");
        assert_eq!(
            data(&r),
            ("simple".into(), "process.path".into(), "/usr/bin/curl".into())
        );

        let r = build(&conn(), &ans("allow", "12h", "regex_host:google.com"), &none);
        assert_eq!(r.name, "allow-12h-simple-google-com");
        assert_eq!(
            data(&r),
            ("regexp".into(), "dest.host".into(), "^(|.*\\.)google\\.com$".into())
        );

        // the command line: the path is added and the rule becomes a list,
        // also with an absolute argv0 (any program can show it)
        let mut absolute = conn();
        absolute.process_args[0] = "/usr/bin/curl".into();
        let r = build(&absolute, &ans("allow", "always", "process_args"), &none);
        let o = r.operator.as_ref().unwrap();
        assert_eq!(o.r#type, "list");
        assert_eq!(
            (o.list[0].operand.as_str(), o.list[0].data.as_str()),
            ("process.path", "/usr/bin/curl")
        );
        assert_eq!(o.list[1].data, "/usr/bin/curl https://www.google.com");
        let r = build(&conn(), &ans("deny", "until restart", "process_args"), &none);
        assert_eq!(r.name, "deny-until-restart-simple-curl-https-www-google-com");
        let o = r.operator.as_ref().unwrap();
        assert_eq!(o.r#type, "list");
        assert_eq!(o.list[0].operand, "process.path");
        assert_eq!(o.list[1].operand, "process.command");
        assert_eq!(
            o.data,
            r#"[{"type": "simple", "operand": "process.path", "data": "/usr/bin/curl"}, {"type": "simple", "operand": "process.command", "data": "curl https://www.google.com"}]"#
        );

        let mut a = ans("allow", "12h", "process_path");
        a.check_dst_ip = true;
        a.dst_ip_target = "simple_host".into();
        let r = build(&conn(), &a, &none);
        assert_eq!(r.name, "allow-12h-list-usr-bin-curl-www-google-com");
        let o = r.operator.as_ref().unwrap();
        assert_eq!(
            (o.list[0].operand.as_str(), o.list[1].operand.as_str()),
            ("dest.host", "process.path")
        );

        let mut c = conn();
        c.process_checksums.insert("process.hash.md5".into(), "abc".into());
        let a = Answer {
            action: "allow".into(),
            duration: "always".into(),
            target: "process_path".into(),
            check_dst_ip: true,
            dst_ip_target: "regex_host:google.com".into(),
            check_dst_port: true,
            dst_port_range: String::new(),
            check_protocol: true,
            protocols: vec![],
            check_uid: true,
            check_sum: true,
        };
        let r = build(&c, &a, &none);
        assert_eq!(
            r.name,
            "allow-always-list-usr-bin-curl-google-com-443-tcp-1000-process-hash-md5"
        );
        let ops: Vec<&str> = r
            .operator
            .as_ref()
            .unwrap()
            .list
            .iter()
            .map(|o| o.operand.as_str())
            .collect();
        assert_eq!(
            ops,
            vec![
                "dest.host",
                "dest.port",
                "protocol",
                "user.id",
                "process.hash.md5",
                "process.path"
            ]
        );
    }

    /// The port condition can be a range, when it holds the connection's
    /// port; otherwise it is that port.
    #[test]
    fn port_range_condition() {
        let none = BTreeMap::new();
        let mut c = conn();
        c.dst_port = 19302;
        let mut a = ans("allow", "always", "process_path");
        a.check_dst_port = true;
        a.dst_port_range = " 19300 - 19305 ".into();
        let r = build(&c, &a, &none);
        assert_eq!(r.name, "allow-always-list-usr-bin-curl-19300-19305");
        let o = r.operator.as_ref().unwrap();
        assert_eq!(
            (
                o.list[0].r#type.as_str(),
                o.list[0].operand.as_str(),
                o.list[0].data.as_str()
            ),
            ("range", "dest.port", "19300-19305")
        );
        assert!(validate(&r).is_ok());
        assert_eq!(
            describe(&r),
            "allow always: dest.port in range 19300-19305 AND process.path is /usr/bin/curl"
        );
        assert_eq!(normalize(&a, &c).dst_port_range, "19300-19305");
        // the bounds are in the range
        for ok in ["19302-19305", "19300-19302", "0-65535"] {
            assert!(port_range(ok, 19302).is_some(), "{ok}");
        }
        // not a range holding the port and others: the port alone
        for bad in [
            "",
            "19302",
            "19302-19302",
            "19303-19305",
            "19300-19301",
            "19305-19300",
            "19300-70000",
            "+19300-19305",
            "19300-",
            "-19305",
            "a-b",
            "19300-19305-19310",
            "19300,19305",
        ] {
            a.dst_port_range = bad.into();
            assert_eq!(normalize(&a, &c).dst_port_range, "", "{bad}");
            let r = build(&c, &a, &none);
            assert_eq!(r.name, "allow-always-list-usr-bin-curl-19302", "{bad}");
            assert_eq!(data(&r).0, "list");
            let o = r.operator.as_ref().unwrap();
            assert_eq!(
                (o.list[0].r#type.as_str(), o.list[0].data.as_str()),
                ("simple", "19302"),
                "{bad}"
            );
        }
        // without the port condition, no range
        a.dst_port_range = "19300-19305".into();
        a.check_dst_port = false;
        assert_eq!(normalize(&a, &c).dst_port_range, "");
        assert_eq!(build(&c, &a, &none).name, "allow-always-simple-usr-bin-curl");
        // nor when the port is the main target (the condition would repeat it)
        a.check_dst_port = true;
        a.target = "dst_port".into();
        let n = normalize(&a, &c);
        assert!(!n.check_dst_port && n.dst_port_range.is_empty());
        assert_eq!(
            data(&build(&c, &a, &none)),
            ("simple".into(), "dest.port".into(), "19302".into())
        );
    }

    /// The protocol condition is the protocol over IPv4 and IPv6, whichever
    /// the connection used.
    #[test]
    fn protocol_condition() {
        let none = BTreeMap::new();
        let mut c = conn();
        c.protocol = "udp6".into();
        c.dst_port = 4451;
        let mut a = ans("allow", "always", "process_path");
        a.check_dst_port = true;
        a.check_protocol = true;
        let r = build(&c, &a, &none);
        assert_eq!(r.name, "allow-always-list-usr-bin-curl-4451-udp");
        let o = r.operator.as_ref().unwrap();
        let ops: Vec<(&str, &str, &str)> = o
            .list
            .iter()
            .map(|o| (o.r#type.as_str(), o.operand.as_str(), o.data.as_str()))
            .collect();
        assert_eq!(
            ops,
            vec![
                ("simple", "dest.port", "4451"),
                ("regexp", "protocol", "^(udp|udp6)$"),
                ("simple", "process.path", "/usr/bin/curl"),
            ]
        );
        assert!(validate(&r).is_ok());
        let re = regex::Regex::new(&format!("(?i){}", ops[1].2)).unwrap();
        for (p, m) in [
            ("udp", true),
            ("udp6", true),
            ("UDP", true),
            ("tcp", false),
            ("udplite", false),
        ] {
            assert_eq!(re.is_match(p), m, "{p}");
        }
        // alone, it still makes a list (with the main target)
        a.check_dst_port = false;
        c.protocol = "tcp".into();
        let r = build(&c, &a, &none);
        assert_eq!(r.name, "allow-always-list-usr-bin-curl-tcp");
        assert_eq!(data(&r).0, "list");
        assert_eq!(r.operator.as_ref().unwrap().list[0].data, "^(tcp|tcp6)$");
        // a connection without a protocol name: no condition
        c.protocol = String::new();
        assert!(!normalize(&a, &c).check_protocol);
        assert_eq!(build(&c, &a, &none).name, "allow-always-simple-usr-bin-curl");
        // preselected by the settings
        let p = PromptSettings {
            advanced_protocol: true,
            ..Default::default()
        };
        assert!(default_answer(&p, &conn()).check_protocol);
        assert!(!default_answer(&PromptSettings::default(), &conn()).check_protocol);
        assert_eq!(default_answer(&p, &conn()).protocols, ["tcp"]);
    }

    /// Any protocol can be chosen, several too, whatever the connection's.
    #[test]
    fn chosen_protocols() {
        let none = BTreeMap::new();
        let mut c = conn();
        c.dst_port = 443;
        let mut a = ans("allow", "always", "process_path");
        a.check_dst_port = true;
        a.check_protocol = true;
        let list = |r: &pb::Rule| r.operator.as_ref().unwrap().list[1].data.clone();

        // the connection's and another, in the order offered
        a.protocols = vec!["UDP".into(), " tcp ".into()];
        let r = build(&c, &a, &none);
        assert_eq!(r.name, "allow-always-list-usr-bin-curl-443-tcp-udp");
        assert_eq!(list(&r), "^(tcp|tcp6|udp|udp6)$");
        assert!(validate(&r).is_ok());
        assert_eq!(normalize(&a, &c).protocols, ["tcp", "udp"]);
        let re = regex::Regex::new(&format!("(?i){}", list(&r))).unwrap();
        for (p, m) in [("tcp", true), ("udp6", true), ("udplite", false), ("icmp", false)] {
            assert_eq!(re.is_match(p), m, "{p}");
        }

        // another than the connection's alone
        a.protocols = vec!["icmp".into()];
        let r = build(&c, &a, &none);
        assert_eq!(r.name, "allow-always-list-usr-bin-curl-443-icmp");
        assert_eq!(list(&r), "^(icmp|icmp6)$");

        // all of them
        a.protocols = PROTOCOLS.iter().rev().map(|p| p.to_string()).collect();
        assert_eq!(
            list(&build(&c, &a, &none)),
            "^(tcp|tcp6|udp|udp6|udplite|udplite6|sctp|sctp6|icmp|icmp6)$"
        );

        // nothing a rule can match: the connection's
        for asked in [
            vec![],
            vec!["".to_string()],
            vec!["gre".into(), "tcp|udp".into(), "^tcp".into()],
        ] {
            a.protocols = asked.clone();
            assert_eq!(list(&build(&c, &a, &none)), "^(tcp|tcp6)$", "{asked:?}");
            assert_eq!(normalize(&a, &c).protocols, ["tcp"], "{asked:?}");
        }

        // a protocol of the connection not among PROTOCOLS is offered too
        c.protocol = "dccp6".into();
        assert_eq!(offered_protocols(&c), ["tcp", "udp", "udplite", "sctp", "icmp", "dccp"]);
        a.protocols = vec!["dccp".into(), "udp".into()];
        assert_eq!(list(&build(&c, &a, &none)), "^(udp|udp6|dccp|dccp6)$");
        assert_eq!(offered_protocols(&conn()), PROTOCOLS);

        // without the condition, no protocols
        a.check_protocol = false;
        assert!(normalize(&a, &c).protocols.is_empty());
        // a connection without a protocol name gets those chosen
        c.protocol = String::new();
        a.check_protocol = true;
        a.protocols = vec!["udp".into()];
        assert_eq!(list(&build(&c, &a, &none)), "^(udp|udp6)$");
        a.protocols.clear();
        assert!(!normalize(&a, &c).check_protocol);
    }

    #[test]
    fn networks_and_aliases() {
        let mut c = conn();
        c.dst_ip = "192.168.1.20".into();
        let keys: Vec<String> = targets(&c).into_iter().map(|t| t.key).collect();
        assert!(keys.contains(&"dst_network:LAN".to_string()));
        assert!(keys.contains(&"dst_network:192.168.1.0/24".to_string()));
        assert!(keys.contains(&"regex_ip:192.168".to_string()));
        let r = build(&c, &ans("allow", "always", "dst_network:LAN"), &BTreeMap::new());
        assert_eq!(r.name, "allow-always-simple-lan-curl");
        let o = r.operator.as_ref().unwrap();
        assert_eq!(o.list[0].data, "/usr/bin/curl");
        assert_eq!((o.list[1].r#type.as_str(), o.list[1].data.as_str()), ("network", "LAN"));
        let r = build(
            &c,
            &ans("allow", "always", "dst_network:192.168.1.0/24"),
            &BTreeMap::new(),
        );
        assert_eq!(r.name, "allow-always-simple-192-168-1-0-24-curl");
        let r = build(&c, &ans("deny", "once", "regex_ip:192.168"), &BTreeMap::new());
        let re = regex::Regex::new(&data(&r).2).unwrap();
        assert!(re.is_match("192.168.7.1") && !re.is_match("10.192.168.1"));
        assert_eq!(
            networks("2a00:1450:4007:80c::200e"),
            vec!["2a00:1450:4007:80c::/64", "2a00:1450:4007:80c::200e/128"]
        );
    }

    #[test]
    fn appimage_and_snap() {
        let mut c = conn();
        c.process_path = "/tmp/.mount_FirefoXy12/usr/lib/firefox".into();
        assert_eq!(default_target("process_path", &c), "appimage_path");
        let t = targets(&c).into_iter().find(|t| t.key == "appimage_path").unwrap();
        assert_eq!(t.label, "from /tmp/.mount_Firefo*/firefox");
        let re = regex::Regex::new(&t.data).unwrap();
        assert!(re.is_match("/tmp/.mount_FirefoAb34/usr/lib/firefox"));
        assert!(re.is_match("/tmp/.mount_FirefoAb34/firefox"));
        assert!(!re.is_match("/tmp/.mount_FirefoAb34/usr/lib/evil-firefox"));
        // another user can make such a mount point in /tmp: the rule is
        // for this user's
        let r = build(&c, &ans("allow", "always", "appimage_path"), &BTreeMap::new());
        let o = r.operator.as_ref().unwrap();
        assert_eq!(o.r#type, "list");
        let operands: Vec<_> = o.list.iter().map(|o| (o.operand.as_str(), o.data.as_str())).collect();
        assert_eq!(operands, [("user.id", "1000"), ("process.path", t.data.as_str())]);
        c.process_path = "/snap/firefox/4567/usr/lib/firefox/firefox".into();
        let t = targets(&c).into_iter().find(|t| t.key == "snap_path").unwrap();
        assert_eq!(t.label, "from /snap/firefox/*/usr/lib/firefox/firefox");
        assert!(regex::Regex::new(&t.data)
            .unwrap()
            .is_match("/snap/firefox/9999/usr/lib/firefox/firefox"));
    }

    /// As the daemons compile the regexp of a rule (not case-sensitive).
    fn daemon_regexp(data: &str) -> regex::Regex {
        regex::Regex::new(&format!("(?i){data}")).unwrap()
    }

    /// The regexp of an AppImage or Snap target matches the program of the
    /// connection itself; a path it cannot match gets no such target.
    #[test]
    fn packaged_targets_match_their_own_path() {
        let mut c = conn();
        let mut packaged = |path: &str| {
            c.process_path = path.into();
            let key = default_target("process_path", &c);
            let offered = targets(&c)
                .into_iter()
                .find(|t| matches!(t.key.as_str(), "appimage_path" | "snap_path"));
            assert_eq!(offered.is_some(), key != "process_path", "{path}: default {key}");
            offered.map(|t| {
                assert_eq!(t.key, key, "{path}");
                assert!(daemon_regexp(&t.data).is_match(path), "{path}: {}", t.data);
                daemon_regexp(&t.data)
            })
        };
        // a dot among the 6 characters kept of the file name (the escaped
        // text was cut after its backslash) or next to them
        let re = packaged("/tmp/.mount_krita.AbCdEf/usr/bin/krita").unwrap();
        assert!(re.is_match("/tmp/.mount_krita.Zz99Yy/usr/bin/krita"));
        assert!(!re.is_match("/tmp/.mount_kritaXAbCdEf/usr/bin/krita"));
        let re = packaged("/tmp/.mount_a.b.c.XyZ123/usr/bin/a(1)").unwrap();
        assert!(re.is_match("/tmp/.mount_a.b.c.Q0/opt/a(1)"));
        assert!(!re.is_match("/tmp/.mount_a.b.c.Q0/opt/a1"));
        let re = packaged("/tmp/.mount_FirefoXy12/usr/lib/firefox").unwrap();
        assert!(re.is_match("/tmp/.mount_FirefoAb34/usr/lib/firefox"));
        // nothing after the kept characters: not a mount point
        assert!(packaged("/tmp/.mount_ab/firefox").is_none());

        let re = packaged("/snap/firefox/4567/usr/lib/firefox/firefox").unwrap();
        assert!(re.is_match("/snap/firefox/9999/usr/lib/firefox/firefox"));
        assert!(!re.is_match("/snap/firefoxy/9999/usr/lib/firefox/firefox"));
        // a snap installed from a file
        let re = packaged("/snap/my.app/x1/bin/app").unwrap();
        assert!(re.is_match("/snap/my.app/x2/bin/app") && !re.is_match("/snap/myXapp/x2/bin/app"));
        // not snaps: another folder, no revision, no file
        for path in [
            "/snapshots/2026/11/bin/tool",
            "/snappy/core/1/bin/tool",
            "/snap/bin/firefox",
            "/snap/core/current/bin/tool",
            "/snap/firefox/4567",
        ] {
            assert!(packaged(path).is_none(), "{path}");
        }
    }

    /// Hosts and addresses are escaped whole in the regexps built from
    /// them: a daemon (or a DNS answer) does not write the rule.
    #[test]
    fn regexp_targets_are_escaped() {
        let mut c = conn();
        c.dst_host = "x.|.evil.example".into();
        let hosts: Vec<Target> = targets(&c)
            .into_iter()
            .filter(|t| t.key.starts_with("regex_host:"))
            .collect();
        assert_eq!(hosts.len(), 2);
        for t in &hosts {
            let re = daemon_regexp(&t.data);
            assert!(!re.is_match("www.bank.example") && !re.is_match(""), "{}", t.data);
        }
        assert_eq!(hosts[0].data, "^(|.*\\.)\\|\\.evil\\.example$");
        assert!(daemon_regexp(&hosts[0].data).is_match("y.|.evil.example"));
        let r = build(
            &c,
            &ans("allow", "always", "regex_host:|.evil.example"),
            &BTreeMap::new(),
        );
        assert_eq!(data(&r).2, hosts[0].data);
        // ordinary names: as upstream writes them
        c.dst_host = "cdn.my-site.example.com".into();
        let t = targets(&c)
            .into_iter()
            .find(|t| t.key == "regex_host:my-site.example.com")
            .unwrap();
        assert_eq!(t.data, "^(|.*\\.)my-site\\.example\\.com$");

        c.dst_ip = "10.(1|2).3.4".into();
        let prefixes: Vec<Target> = ip_targets(&c)
            .into_iter()
            .filter(|t| t.key.starts_with("regex_ip:10.("))
            .collect();
        assert_eq!(prefixes.len(), 2);
        for t in &prefixes {
            let re = daemon_regexp(&t.data);
            assert!(!re.is_match("10.1.3.4") && !re.is_match("10.2.9.9"), "{}", t.data);
        }
    }

    #[test]
    fn suffixes_prefixes_and_defaults() {
        assert_eq!(
            domain_suffixes("nas.lan.example.co.uk"),
            vec!["lan.example.co.uk", "example.co.uk", "co.uk"]
        );
        assert!(domain_suffixes("example.com").is_empty());
        assert_eq!(ip_prefixes("1.2.3.4"), vec!["1", "1.2", "1.2.3"]);
        assert!(ip_prefixes("::1").is_empty());
        let mut c = conn();
        assert_eq!(default_target("process_args", &c), "process_args");
        assert_eq!(default_target("user_id", &c), "user_id");
        c.process_args.clear();
        assert_eq!(default_target("process_args", &c), "process_path");
        assert_eq!(ip_targets(&conn())[0].key, "simple_host");
        assert_eq!(slugify("Allow 12h"), "allow-12h");
        assert_eq!(slugify("déjà vu, 1,000 /usr/bin/x"), "deja-vu-1000-usr-bin-x");
        // python-slugify: ASCII quotes are separators, transliterated ones vanish
        assert_eq!(slugify("/home/alice/Bob's Files/app"), "home-alice-bob-s-files-app");
        assert_eq!(slugify("Bob\u{2019}s"), "bobs");
        assert_eq!(slugify("it''s"), "it-s");
    }

    #[test]
    fn checksum_mismatches_of_pinned_rules() {
        let mut c = conn();
        c.process_checksums.insert("process.hash.md5".into(), "new".into());
        let mut a = ans("allow", "always", "process_path");
        a.check_sum = true;
        let mut old = c.clone();
        old.process_checksums.insert("process.hash.md5".into(), "old".into());
        let pinned = build(&old, &a, &BTreeMap::new());
        let mut rules = BTreeMap::new();
        rules.insert(pinned.name.clone(), pinned.clone());
        // the first rule too (upstream skips it), and only pinned rules
        let other = build(&old, &ans("allow", "always", "process_path"), &BTreeMap::new());
        rules.insert("other".into(), other);
        let m = checksum_mismatches(&c, &rules);
        assert_eq!(m.len(), 1);
        assert_eq!(
            (m[0].name.as_str(), m[0].expected.as_str()),
            (pinned.name.as_str(), "old")
        );
        let o = m[0].updated.operator.as_ref().unwrap();
        assert_eq!(o.list[0].operand, "process.hash.md5");
        assert_eq!(o.list[0].data, "new");
        assert!(o.data.contains("\"data\": \"new\""), "{}", o.data);
        assert_eq!(m[0].updated.name, pinned.name);
        // same checksum, disabled or once rules, unknown checksum: nothing
        assert!(checksum_mismatches(&old, &rules).is_empty());
        rules.get_mut(&pinned.name).unwrap().enabled = false;
        assert!(checksum_mismatches(&c, &rules).is_empty());
        rules.get_mut(&pinned.name).unwrap().enabled = true;
        rules.get_mut(&pinned.name).unwrap().duration = "once".into();
        assert!(checksum_mismatches(&c, &rules).is_empty());
        rules.get_mut(&pinned.name).unwrap().duration = "12h".into();
        c.process_checksums.insert("process.hash.md5".into(), String::new());
        assert!(checksum_mismatches(&c, &rules).is_empty());
    }

    /// The rule applied on timeout (raw settings defaults) is the one the
    /// window previews (it leaves out conditions that add nothing).
    #[test]
    fn defaults_are_normalized() {
        let none = BTreeMap::new();
        let mut p = crate::settings::PromptSettings {
            default_action: "deny".into(),
            default_duration: "12h".into(),
            default_target: "user_id".into(),
            advanced_uid: true,
            advanced_dst_port: true,
            ..Default::default()
        };
        // ICMP: no port condition; the uid repeats the target: no list
        let mut c = conn();
        c.protocol = "icmp".into();
        c.dst_port = 0;
        let r = build(&c, &default_answer(&p, &c), &none);
        assert_eq!(r.name, "deny-12h-simple-1000");
        assert_eq!(data(&r), ("simple".into(), "user.id".into(), "1000".into()));
        // the destination condition repeats a dst_ip target
        p.default_target = "dst_ip".into();
        p.advanced_dst_port = false;
        p.advanced_uid = false;
        p.advanced_dst_ip = true;
        c.dst_host.clear();
        let a = default_answer(&p, &c);
        assert_eq!((a.target.as_str(), a.dst_ip_target.as_str()), ("dst_ip", "dst_ip"));
        assert_eq!(build(&c, &a, &none).name, "deny-12h-simple-142-250-184-4");
        // no checksum known: no checksum condition
        let mut a = ans("allow", "once", "process_path");
        a.check_sum = true;
        assert_eq!(build(&conn(), &a, &none).name, "allow-once-simple-usr-bin-curl");
        // a known process without path: never `process.path is ""`
        let mut c = conn();
        c.process_path.clear();
        c.process_args.clear();
        assert_eq!(default_target("process_path", &c), "dst_port");
        let r = build(&c, &ans("deny", "12h", "process_path"), &none);
        assert_eq!(data(&r), ("simple".into(), "dest.port".into(), "443".into()));
        // pid 0 (unidentified process): no "from this PID"
        c.process_id = 0;
        assert!(targets(&c).iter().all(|t| t.key != "process_id"));
        assert_eq!(default_target("process_id", &c), "dst_port");
        assert!(targets(&conn()).iter().any(|t| t.key == "process_id"));
    }

    #[test]
    fn uniqueness() {
        let none = BTreeMap::new();
        let r = build(&conn(), &ans("allow", "always", "process_path"), &none);
        let mut existing = BTreeMap::new();
        existing.insert(r.name.clone(), r.clone());
        // the same rule again keeps its name
        assert_eq!(
            build(&conn(), &ans("allow", "always", "process_path"), &existing).name,
            r.name
        );
        // a different rule with the same name gets a suffix
        let mut other = r.clone();
        other.operator.as_mut().unwrap().data = "/usr/bin/other".into();
        existing.insert(r.name.clone(), other);
        assert_eq!(
            build(&conn(), &ans("allow", "always", "process_path"), &existing).name,
            format!("{}-0", r.name)
        );
    }

    /// The answer to a prompt never takes the name of a rule of the node:
    /// sentryd adds it under another name (`name-2`) when the name is
    /// taken, whatever the rule that has it.
    #[test]
    fn answers_get_a_free_name() {
        let none = BTreeMap::new();
        let a = ans("allow", "always", "process_path");
        let first = build_answer(&conn(), &a, &none);
        assert_eq!(first.name, build(&conn(), &a, &none).name);
        let mut existing = BTreeMap::new();
        // the same rule, enabled or disabled (asked again because it does
        // not apply)
        for enabled in [true, false] {
            let mut known = first.clone();
            known.enabled = enabled;
            existing.insert(known.name.clone(), known);
            let again = build_answer(&conn(), &a, &existing);
            assert_eq!(again.name, format!("{}-0", first.name), "enabled: {enabled}");
            assert!(again.enabled);
            assert_eq!(again.operator, first.operator);
        }
        // saving the rule of an event (CHANGE_RULE) replaces it
        assert_eq!(build(&conn(), &a, &existing).name, first.name);
    }

    #[test]
    fn json_roundtrip_and_validation() {
        let r = build(&conn(), &ans("allow", "always", "process_path"), &BTreeMap::new());
        assert_eq!(rule_from_json(&rule_to_json(&r)).unwrap(), r);
        assert!(validate(&r).is_ok());
        let mut bad = r.clone();
        bad.duration = "once".into();
        assert!(validate(&bad).unwrap_err().contains("\"once\""));
        bad = r.clone();
        bad.operator = Some(op("regexp", "dest.host", "("));
        assert!(validate(&bad).is_err());
        bad.operator = Some(op("range", "dest.port", "9-1"));
        assert!(validate(&bad).is_err());
        assert_eq!(duration_secs("15m"), Some(900));
        let exported = rule_to_export_json(&r);
        assert!(exported.contains("\n    \"name\": "));
        assert!(!exported.contains("\"precedence\""));
        let back = rule_from_json(&serde_json::from_str::<Value>(&exported).unwrap()).unwrap();
        assert_eq!((back.created, back.name.as_str()), (r.created, r.name.as_str()));
        let daemon_style = json!({"created": "2026-01-02T03:04:05+01:00", "name": "x", "action": "allow",
            "duration": "always", "enabled": true, "operator": {"type": "simple", "operand": "dest.port", "data": "22"}});
        assert_eq!(rule_from_json(&daemon_style).unwrap().created, 1767319445);
        assert_eq!(duration_secs("always"), None);
    }

    /// Exports leave out false booleans (protobuf JSON): importing them
    /// back keeps a disabled rule disabled.
    #[test]
    fn disabled_rules_stay_disabled_through_an_export() {
        let mut r = build(&conn(), &ans("deny", "always", "process_path"), &BTreeMap::new());
        r.enabled = false;
        r.precedence = false;
        r.nolog = true;
        let exported = rule_to_export_json(&r);
        assert!(!exported.contains("\"enabled\""), "{exported}");
        let back = rule_from_json(&serde_json::from_str::<Value>(&exported).unwrap()).unwrap();
        assert_eq!((back.enabled, back.precedence, back.nolog), (false, false, true));
        r.enabled = true;
        let back = rule_from_json(&serde_json::from_str::<Value>(&rule_to_export_json(&r)).unwrap()).unwrap();
        assert!(back.enabled);
        assert!(!rule_from_json(&json!({"name": "x"})).unwrap().enabled);
    }

    /// The export's "Z" is not UTC: upstream writes and reads local time.
    /// Independent of the test's time zone (also run it with e.g.
    /// TZ=Europe/Paris).
    #[test]
    fn exported_created_is_local_time() {
        let local = |s: &str| {
            chrono::NaiveDateTime::parse_from_str(s, "%Y-%m-%dT%H:%M:%S")
                .unwrap()
                .and_local_timezone(chrono::Local)
                .earliest()
                .unwrap()
                .timestamp()
        };
        let v = json!({"created": "2026-01-02T03:04:05.000000Z"});
        assert_eq!(parse_created(v.get("created")), local("2026-01-02T03:04:05"));
        // RFC3339 with another fraction or an offset: as written
        let v = json!({"created": "2026-01-02T03:04:05.123Z"});
        assert_eq!(parse_created(v.get("created")), 1767323045);
        let v = json!({"created": "2026-01-02T03:04:05.123456+02:00"});
        assert_eq!(parse_created(v.get("created")), 1767315845);
        for created in [1_767_323_045, 1_790_000_000, 1_800_000_000] {
            let r = pb::Rule {
                created,
                name: "x".into(),
                ..Default::default()
            };
            let back = rule_from_json(&serde_json::from_str::<Value>(&rule_to_export_json(&r)).unwrap()).unwrap();
            assert_eq!(back.created, created);
        }
    }

    #[test]
    fn search_text_has_values_only() {
        let mut r = build(&conn(), &ans("allow", "12h", "process_path"), &BTreeMap::new());
        r.created = 1_790_000_017;
        r.operator = Some(pb::Operator {
            r#type: "list".into(),
            operand: "list".into(),
            data: "[{\"type\": \"regexp\"}]".into(),
            list: vec![
                op("regexp", "dest.host", "example\\.org"),
                op("simple", "dest.port", "443"),
            ],
            ..Default::default()
        });
        let t = search_text(&r);
        assert!(t.contains("example\\.org") && t.contains("dest.port") && t.contains("allow"));
        assert!(t.contains("enabled") && t.contains("12h"));
        for absent in ["17", "created", "operand", "sensitive", "\"type\""] {
            assert!(!t.contains(absent), "{absent}: {t}");
        }
        let mut ds = vec!["always", "5m", "until restart", "once", "1h", "30s", "weird"];
        ds.sort_by_key(|d| duration_rank(d));
        assert_eq!(ds, vec!["once", "30s", "5m", "1h", "until restart", "always", "weird"]);
    }

    /// The validator accepts what the daemons accept.
    #[test]
    fn daemon_rules_validate() {
        let mut r = build(&conn(), &ans("allow", "always", "process_path"), &BTreeMap::new());
        // empty values: simple and regexp only
        r.operator = Some(op("simple", "dest.host", ""));
        assert!(validate(&r).is_ok());
        r.operator = Some(op("regexp", "dest.host", ""));
        assert!(validate(&r).is_ok());
        for t in ["network", "lists", "range"] {
            r.operator = Some(op(t, "dest.network", ""));
            assert!(validate(&r).is_err(), "{t}");
        }
        r.operator = Some(op("simple", "dest.port", "22"));
        // Go durations
        for d in ["1h30m", "90s", "1.5h", "250ms", "2h45m30s", "5m", "until restart"] {
            r.duration = d.into();
            assert!(validate(&r).is_ok(), "{d}");
        }
        for d in ["", "2d", "h", "1.h", "5 m", "-5m", "forever", "1h-"] {
            r.duration = d.into();
            assert!(validate(&r).is_err(), "{d}");
        }
        assert_eq!(go_duration("1h30m"), Some(std::time::Duration::from_secs(5400)));
        assert_eq!(go_duration("1.5h"), Some(std::time::Duration::from_secs(5400)));
        assert_eq!(go_duration("250ms"), Some(std::time::Duration::from_millis(250)));
        assert_eq!(go_duration("3\u{b5}s"), Some(std::time::Duration::from_micros(3)));
        assert_eq!(duration_secs("250ms"), Some(1));
        assert_eq!(duration_secs("2h"), Some(7200));
        assert_eq!(duration_secs("once"), None);
    }
}
