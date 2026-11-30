//! Translation of system-fw.json statements and verdicts to nft syntax (port
//! of `firewall/nftables/parser.go` and `firewall/nftables/exprs`).
//!
//! Every value ends up in an nft script, so all of them are validated here:
//! an invalid value makes the whole rule fail instead of corrupting the script.

use super::config::{ExprStatement, ExprValues, FwRule};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

pub const DEFAULT_COUNTER: &str = "opensnitch";

const PROTOCOLS: &[(&str, u8)] = &[
    ("tcp", 6),
    ("udp", 17),
    ("udplite", 136),
    ("sctp", 132),
    ("dccp", 33),
    ("icmp", 1),
    ("icmpv6", 58),
    ("ah", 51),
    ("ethernet", 143),
    ("gre", 47),
    ("ip", 0),
    ("ipip", 4),
    ("l2tp", 115),
    ("comp", 108),
    ("igmp", 2),
    ("esp", 50),
    ("raw", 255),
    ("encap", 98),
];

const CT_STATES: &[&str] = &["new", "established", "related", "invalid", "untracked"];
const LOG_LEVELS: &[&str] = &[
    "emerg", "alert", "crit", "err", "warn", "notice", "info", "debug", "audit",
];
const TIME_UNITS: &[&str] = &["second", "minute", "hour", "day"];
const NAT_FLAGS: &[&str] = &["random", "fully-random", "persistent"];
const ETHER_TYPES: &[&str] = &["ip", "ip6", "arp", "vlan", "8021ad"];

const ICMP_TYPES: &[&str] = &[
    "echo-reply",
    "destination-unreachable",
    "source-quench",
    "redirect",
    "echo-request",
    "router-advertisement",
    "router-solicitation",
    "time-exceeded",
    "parameter-problem",
    "timestamp-request",
    "timestamp-reply",
    "info-request",
    "info-reply",
    "address-mask-request",
    "address-mask-reply",
];
const ICMPV6_TYPES: &[&str] = &[
    "destination-unreachable",
    "packet-too-big",
    "time-exceeded",
    "parameter-problem",
    "echo-request",
    "echo-reply",
    "mld-listener-query",
    "mld-listener-report",
    "mld-listener-done",
    "mld-listener-reduction",
    "nd-router-solicit",
    "nd-router-advert",
    "nd-neighbor-solicit",
    "nd-neighbor-advert",
    "nd-redirect",
    "router-renumbering",
    "ind-neighbor-solicit",
    "ind-neighbor-advert",
    "mld2-listener-report",
];
/// Names used by the GUI that nft spells differently.
const ICMPV6_ALIASES: &[(&str, &str)] = &[
    ("router-solicitation", "nd-router-solicit"),
    ("router-advertisement", "nd-router-advert"),
    ("neighbour-solicitation", "nd-neighbor-solicit"),
    ("neighbour-advertisement", "nd-neighbor-advert"),
    ("redirect", "nd-redirect"),
];
const ICMP_CODES: &[&str] = &[
    "net-unreachable",
    "host-unreachable",
    "prot-unreachable",
    "port-unreachable",
    "frag-needed",
    "net-prohibited",
    "host-prohibited",
    "admin-prohibited",
];
const ICMPV6_CODES: &[&str] = &[
    "no-route",
    "admin-prohibited",
    "addr-unreachable",
    "port-unreachable",
    "policy-fail",
    "reject-route",
];

/// A translated rule: its nft text (without comment) and the named counters
/// it references, which must be declared in the rule's table.
#[derive(Debug, Clone, PartialEq)]
pub struct RuleText {
    pub text: String,
    pub counters: Vec<String>,
    /// A rule to add right after it, for the packets nft leaves out of it
    /// (see [`reject_rest`]).
    pub rest: Option<String>,
}

/// Translates a rule. `Ok(None)` means the rule has no matches and must be
/// skipped, like upstream does.
pub fn rule(rule: &FwRule, family: &str) -> Result<Option<RuleText>, String> {
    let mut counters = Vec::new();
    let mut parts = Vec::new();
    for expr in &rule.expressions {
        let st = expr
            .statement
            .as_ref()
            .ok_or("invalid rule parameters: empty statement")?;
        let s = statement(st, &mut counters).map_err(|e| format!("invalid rule parameters: {e}"))?;
        if !s.is_empty() {
            parts.push(s);
        }
    }
    if parts.is_empty() {
        return Ok(None);
    }
    let v = verdict(&rule.target, &rule.target_parameters, family).map_err(|e| {
        let target = format!("{} {}", rule.target, rule.target_parameters);
        format!("invalid verdict {}: {}", target.trim(), e)
    })?;
    let rest = reject_rest(&v, family, &parts).map(|r| format!("{} {r}", parts.join(" ")));
    if !v.is_empty() {
        parts.push(v);
    }
    Ok(Some(RuleText {
        text: parts.join(" "),
        counters,
        rest,
    }))
}

/// nft makes `reject with tcp reset` a rule for TCP only (it adds `meta
/// l4proto tcp`), and in inet, bridge and netdev tables `reject with icmp`
/// one for IPv4 only, `reject with icmpv6` for IPv6 only (`meta nfproto`).
/// The rest of what the rule matches went on, accepted by the chain's
/// policy: `ip saddr 203.0.113.0/24 reject with tcp reset` let that
/// network's UDP in. (OpenSnitch hands the kernel the reject itself, which
/// drops every packet the rule matches.) Returns the verdict of a rule with
/// the same matches for the rest: the closest reject that applies to it.
/// None when the matches (`parts`) leave nothing else, e.g. `tcp dport 22`.
fn reject_rest(v: &str, family: &str, parts: &[String]) -> Option<String> {
    // whether a match is for that protocol (`tcp dport 22`) or family only
    let implied = |prefixes: &[&str], meta: &str| {
        parts
            .iter()
            .any(|p| prefixes.iter().any(|x| p.starts_with(x)) || p == meta || p.starts_with(&format!("{meta} ")))
    };
    if v == "reject with tcp reset" {
        return (!implied(&["tcp "], "meta l4proto 6")).then(|| "reject".to_string());
    }
    if !matches!(family, "inet" | "bridge" | "netdev") {
        return None;
    }
    if let Some(code) = v.strip_prefix("reject with icmp type ") {
        if implied(&["ip ", "icmp "], "meta protocol ip") {
            return None;
        }
        let code = match code {
            "net-unreachable" => "no-route",
            "port-unreachable" | "prot-unreachable" => "port-unreachable",
            "net-prohibited" | "host-prohibited" | "admin-prohibited" => "admin-prohibited",
            _ => "host-unreachable",
        };
        return Some(format!("reject with icmpx type {code}"));
    }
    if let Some(code) = v.strip_prefix("reject with icmpv6 type ") {
        if implied(&["ip6 ", "icmpv6 "], "meta protocol ip6") {
            return None;
        }
        let code = match code {
            "no-route" => "no-route",
            "addr-unreachable" => "host-unreachable",
            "port-unreachable" => "port-unreachable",
            _ => "admin-prohibited",
        };
        return Some(format!("reject with icmpx type {code}"));
    }
    None
}

/// Translates one statement. Named counters are appended to `counters`.
pub fn statement(st: &ExprStatement, counters: &mut Vec<String>) -> Result<String, String> {
    let op = operator(&st.op)?;
    let name = st.name.trim().to_ascii_lowercase();
    let vals = &st.values;
    match name.as_str() {
        "tcp" | "udp" | "udplite" | "sctp" | "dccp" => transport(&name, vals, op),
        "ip" | "ip6" => ip(&name, vals, op),
        "iifname" | "oifname" => {
            let v = vals.first().map(|v| if v.key.is_empty() { &v.value } else { &v.key });
            let v = v
                .filter(|v| !v.is_empty())
                .ok_or(format!("{name}: network interface missing"))?;
            Ok(format!("{name} {op}{}", iface(v)?))
        }
        "meta" => meta(vals, op),
        "ct" => ct(vals, op),
        "icmp" | "icmpv6" => icmp(&name, vals, op),
        "ether" => ether(vals, op),
        "log" => log(vals),
        "limit" => limit(vals),
        "quota" => quota(vals),
        "counter" => counter(vals, counters),
        "notrack" => Ok("notrack".to_string()),
        "" => Err("empty statement name".to_string()),
        other => Err(format!("statement not supported: {other}")),
    }
}

fn operator(op: &str) -> Result<&'static str, String> {
    Ok(match op.trim() {
        "" | "==" => "",
        "!=" => "!= ",
        ">" => "> ",
        ">=" => ">= ",
        "<" => "< ",
        "<=" => "<= ",
        o => return Err(format!("invalid operator: {o}")),
    })
}

fn transport(name: &str, vals: &[ExprValues], op: &str) -> Result<String, String> {
    if vals.is_empty() {
        return Ok(format!("meta l4proto {op}{}", proto(name)?));
    }
    let parts = vals
        .iter()
        .map(|v| match v.key.as_str() {
            "dport" | "sport" => Ok(format!("{name} {} {op}{}", v.key, ports(&v.value)?)),
            k => Err(format!("invalid {name} option: {k}")),
        })
        .collect::<Result<Vec<_>, _>>()?;
    Ok(parts.join(" "))
}

fn ip(name: &str, vals: &[ExprValues], op: &str) -> Result<String, String> {
    let v6 = name == "ip6";
    if vals.is_empty() {
        return Err(format!("{name}: no values"));
    }
    let parts = vals
        .iter()
        .map(|v| match v.key.as_str() {
            "saddr" | "daddr" => Ok(format!("{name} {} {op}{}", v.key, list(&v.value, |a| addr(a, v6))?)),
            "protocol" if v6 => Ok(format!("ip6 nexthdr {op}{}", proto(&v.value)?)),
            "protocol" => Ok(format!("ip protocol {op}{}", proto(&v.value)?)),
            k => Err(format!("invalid {name} option: {k}")),
        })
        .collect::<Result<Vec<_>, _>>()?;
    Ok(parts.join(" "))
}

fn meta(vals: &[ExprValues], op: &str) -> Result<String, String> {
    let has_ports = vals.iter().any(|v| v.key == "dport" || v.key == "sport");
    let mut out = Vec::new();
    let mut set = false;
    for v in vals {
        let val = v.value.trim();
        let s = match v.key.as_str() {
            "set" => {
                set = true;
                continue;
            }
            "mark" if set => format!("meta mark set {}", uint(val, "meta mark")?),
            "mark" => format!("meta mark {op}{}", uint(val, "meta mark")?),
            "nftrace" => {
                let n = uint(val, "nftrace")?;
                if n > 1 {
                    return Err(format!("invalid nftrace value: {n}, only 1 or 0 allowed"));
                }
                if set {
                    format!("meta nftrace set {n}")
                } else {
                    format!("meta nftrace {op}{n}")
                }
            }
            "priority" => {
                let ok = val == "none"
                    || val == "root"
                    || (!val.is_empty() && val.chars().all(|c| c.is_ascii_hexdigit() || c == ':'));
                if !ok {
                    return Err(format!("invalid meta priority: {val}"));
                }
                if set {
                    format!("meta priority set {val}")
                } else {
                    format!("meta priority {op}{val}")
                }
            }
            "skuid" | "skgid" => {
                let id = if val.parse::<u32>().is_ok() {
                    val
                } else {
                    ident(val, "user/group")?
                };
                format!("meta {} {op}{id}", v.key)
            }
            "protocol" => {
                let ok = ETHER_TYPES.contains(&val) || uint(val, "").is_ok_and(|n| n <= 0xffff);
                if !ok {
                    return Err(format!("invalid meta protocol: {val}"));
                }
                format!("meta protocol {op}{val}")
            }
            "l4proto" => {
                // with ports, the operator applies to the ports
                let l4op = if has_ports { "" } else { op };
                format!("meta l4proto {l4op}{}", list(val, proto)?)
            }
            "dport" | "sport" => format!("th {} {op}{}", v.key, ports(val)?),
            k => return Err(format!("meta keyword not supported: {k}")),
        };
        if set && v.key != "mark" && v.key != "nftrace" && v.key != "priority" {
            return Err(format!("meta {} cannot be set", v.key));
        }
        set = false;
        out.push(s);
    }
    if out.is_empty() {
        return Err("meta: no values".to_string());
    }
    Ok(out.join(" "))
}

fn ct(vals: &[ExprValues], op: &str) -> Result<String, String> {
    let mut states: Vec<String> = Vec::new();
    let mut out = Vec::new();
    let mut set = false;
    for v in vals {
        match v.key.as_str() {
            "state" => {
                let items: Vec<String> = v
                    .value
                    .split(',')
                    .map(|s| s.trim().to_ascii_lowercase())
                    .filter(|s| !s.is_empty())
                    .collect();
                if items.is_empty() {
                    return Err(format!("invalid conntrack state: {:?}", v.value));
                }
                for s in items {
                    if !CT_STATES.contains(&s.as_str()) {
                        return Err(format!("invalid conntrack state: {s}"));
                    }
                    if !states.contains(&s) {
                        states.push(s);
                    }
                }
            }
            "set" => set = true,
            "mark" => {
                let m = uint(&v.value, "conntrack mark")?;
                out.push(if set {
                    format!("ct mark set {m}")
                } else {
                    format!("ct mark {op}{m}")
                });
                set = false;
            }
            k => return Err(format!("invalid conntrack option: {k}")),
        }
    }
    if !states.is_empty() {
        out.insert(0, format!("ct state {op}{}", states.join(",")));
    }
    Ok(out.join(" "))
}

fn icmp(name: &str, vals: &[ExprValues], op: &str) -> Result<String, String> {
    let v6 = name == "icmpv6";
    let mut types = Vec::new();
    let mut out = Vec::new();
    for v in vals {
        match v.key.as_str() {
            "type" => {
                for t in v.value.split(',').map(str::trim).filter(|t| !t.is_empty()) {
                    types.push(icmp_type(t, v6)?);
                }
            }
            "code" => out.push(format!("{name} code {op}{}", icmp_code(&v.value, v6)?)),
            k => return Err(format!("invalid {name} option: {k}")),
        }
    }
    match types.len() {
        0 => {}
        1 => out.insert(0, format!("{name} type {op}{}", types[0])),
        _ => out.insert(0, format!("{name} type {op}{{ {} }}", types.join(", "))),
    }
    if out.is_empty() {
        out.push(format!("meta l4proto {op}{}", proto(name)?));
    }
    Ok(out.join(" "))
}

fn icmp_type(t: &str, v6: bool) -> Result<String, String> {
    let t = t.to_ascii_lowercase();
    if t.parse::<u8>().is_ok() {
        return Ok(t);
    }
    let found = if v6 {
        ICMPV6_ALIASES
            .iter()
            .find(|(a, _)| *a == t)
            .map(|(_, n)| *n)
            .or(ICMPV6_TYPES.iter().copied().find(|n| *n == t))
    } else {
        ICMP_TYPES.iter().copied().find(|n| *n == t)
    };
    found.map(str::to_string).ok_or(format!("invalid ICMP type: {t}"))
}

fn icmp_code(c: &str, v6: bool) -> Result<String, String> {
    let c = c.trim().to_ascii_lowercase();
    let names = if v6 { ICMPV6_CODES } else { ICMP_CODES };
    if c.parse::<u8>().is_ok() || names.contains(&c.as_str()) {
        Ok(c)
    } else {
        Err(format!("invalid ICMP code: {c}"))
    }
}

fn ether(vals: &[ExprValues], op: &str) -> Result<String, String> {
    if vals.is_empty() {
        return Err("ether: no values".to_string());
    }
    let parts = vals
        .iter()
        .map(|v| {
            let dir = if v.key == "daddr" { "daddr" } else { "saddr" };
            Ok(format!("ether {dir} {op}{}", mac(&v.value)?))
        })
        .collect::<Result<Vec<_>, String>>()?;
    Ok(parts.join(" "))
}

fn log(vals: &[ExprValues]) -> Result<String, String> {
    let mut prefix = "opensnitch".to_string();
    let mut level = String::new();
    for v in vals {
        match v.key.as_str() {
            "prefix" if v.value.is_empty() => return Err("invalid log prefix, it's empty".to_string()),
            "prefix" => prefix = v.value.clone(),
            "level" => {
                let l = v.value.trim().to_ascii_lowercase();
                if !LOG_LEVELS.contains(&l.as_str()) {
                    return Err(format!("invalid log level: {}", v.value));
                }
                level = format!(" level {l}");
            }
            _ => {}
        }
    }
    Ok(format!("log prefix {}{level}", quoted(&prefix, 127)?))
}

fn limit(vals: &[ExprValues]) -> Result<String, String> {
    let mut over = "";
    let mut rate = 0u64;
    let mut burst = 0u64;
    let mut unit = String::new();
    let mut time = "second".to_string();
    for v in vals {
        let val = v.value.trim();
        match v.key.as_str() {
            "over" => over = "over ",
            "units" => rate = val.parse().map_err(|_| format!("invalid limit rate: {val}"))?,
            "burst" => {
                burst = val
                    .parse()
                    .ok()
                    .filter(|b| *b > 0)
                    .ok_or(format!("invalid burst limit: {val}"))?;
            }
            "rate-units" => unit = val.to_ascii_lowercase(),
            "time-units" => {
                time = val.to_ascii_lowercase();
                if !TIME_UNITS.contains(&time.as_str()) {
                    return Err(format!("invalid limit time unit: {val}"));
                }
            }
            _ => {}
        }
    }
    if rate == 0 {
        return Err("invalid limit rate: 0".to_string());
    }
    let (rate, unit) = match unit.as_str() {
        "" | "packets" => {
            let burst = if burst > 0 {
                format!(" burst {burst} packets")
            } else {
                String::new()
            };
            return Ok(format!("limit rate {over}{rate}/{time}{burst}"));
        }
        "bytes" | "kbytes" | "mbytes" => (rate, unit.as_str()),
        "gbytes" => (rate.checked_mul(1024).ok_or("invalid limit rate")?, "mbytes"),
        u => return Err(format!("invalid limit rate unit: {u}")),
    };
    let burst = if burst > 0 {
        format!(" burst {burst} bytes")
    } else {
        String::new()
    };
    Ok(format!("limit rate {over}{rate} {unit}/{time}{burst}"))
}

fn quota(vals: &[ExprValues]) -> Result<String, String> {
    let mut over = "";
    let mut bytes = 0u64;
    let mut used = 0u64;
    for v in vals {
        let n = || {
            v.value
                .trim()
                .parse::<u64>()
                .map_err(|_| format!("invalid quota bytes: {}", v.value))
        };
        let mult: u64 = match v.key.as_str() {
            "over" => {
                over = "over ";
                continue;
            }
            "until" => {
                over = "";
                continue;
            }
            "used" => {
                used = n()?;
                continue;
            }
            "bytes" => 1,
            "kbytes" => 1 << 10,
            "mbytes" => 1 << 20,
            "gbytes" => 1 << 30,
            k => return Err(format!("invalid quota key: {k}")),
        };
        bytes = n()?
            .checked_mul(mult)
            .ok_or(format!("invalid quota bytes: {}", v.value))?;
    }
    if bytes == 0 {
        return Err("quota bytes cannot be 0".to_string());
    }
    let used = if used > 0 {
        format!(" used {used} bytes")
    } else {
        String::new()
    };
    Ok(format!("quota {over}{bytes} bytes{used}"))
}

fn counter(vals: &[ExprValues], counters: &mut Vec<String>) -> Result<String, String> {
    let mut name = DEFAULT_COUNTER;
    for v in vals {
        match v.key.as_str() {
            "name" if !v.value.trim().is_empty() => name = v.value.trim(),
            "name" | "packets" | "bytes" => {}
            k => return Err(format!("invalid counter option: {k}")),
        }
    }
    let name = ident(name, "counter name")?;
    if !counters.iter().any(|c| c == name) {
        counters.push(name.to_string());
    }
    Ok(format!("counter name \"{name}\""))
}

/// Translates a rule target (verdict or non-terminal action).
/// `family` is the table family, needed to disambiguate NAT addresses.
pub fn verdict(target: &str, params: &str, family: &str) -> Result<String, String> {
    let params = params.trim();
    let target = target.trim().to_ascii_lowercase();
    match target.as_str() {
        // the target can be empty for "log", "ct set mark", ...
        "" => Ok(String::new()),
        "accept" | "drop" | "return" | "continue" => Ok(target),
        "reject" => Ok(reject(params)),
        "jump" | "goto" => Ok(format!("{target} {}", ident(params, "chain")?)),
        "queue" => {
            let tok: Vec<&str> = params.split_whitespace().collect();
            let num = match tok.first() {
                Some(&"num") => port_range(tok[tok.len() - 1]).map_err(|_| format!("invalid queue num: {params}"))?,
                Some(_) => return Err(format!("invalid queue parameters: {params}")),
                None => "0".to_string(),
            };
            Ok(format!("queue num {num} bypass"))
        }
        "snat" | "dnat" => {
            let nat = Nat::parse(params)?;
            if nat.addr.is_none() && nat.port.is_none() {
                return Err(format!("{target}: destination missing"));
            }
            Ok(format!("{target}{} to {}{}", nat.family(family), nat.to(), nat.flags()))
        }
        "masquerade" | "redirect" => {
            let nat = Nat::parse(params)?;
            let to = nat.port.as_ref().map(|p| format!(" to :{p}")).unwrap_or_default();
            Ok(format!("{target}{to}{}", nat.flags()))
        }
        "tproxy" => {
            let nat = Nat::parse(params)?;
            if (nat.addr.is_none() && nat.port.is_none()) || !nat.flags.is_empty() {
                return Err(format!("invalid tproxy parameters: {params}"));
            }
            Ok(format!("tproxy{} to {} accept", nat.family(family), nat.to()))
        }
        "stop" => Err("verdict stop is not supported by nftables".to_string()),
        t => Err(format!("invalid verdict: {t}")),
    }
}

/// `with tcp reset`, `with icmp host-unreachable`, `with icmpx no-route`, ...
fn reject(params: &str) -> String {
    let tok: Vec<&str> = params.split_whitespace().collect();
    if tok.len() <= 1 {
        return "reject".to_string();
    }
    let how = tok[tok.len() - 1];
    let code = match tok[1] {
        "tcp" => return "reject with tcp reset".to_string(),
        "icmp" => match how {
            "addr-unreachable" => "host-unreachable",
            c if ICMP_CODES.contains(&c) => c,
            _ => "net-unreachable",
        },
        "icmpx" => match how {
            "port-unreachable" | "admin-prohibited" | "host-unreachable" => how,
            _ => "no-route",
        },
        "icmpv6" => match how {
            c if ICMPV6_CODES.contains(&c) => c,
            _ => "no-route",
        },
        _ => return "reject".to_string(),
    };
    format!("reject with {} type {code}", tok[1])
}

/// NAT parameters: `[to] [addr][:port] [flags]`, flags being
/// random, fully-random and persistent, comma separated.
#[derive(Debug, Default)]
struct Nat {
    addr: Option<IpAddr>,
    port: Option<String>,
    flags: Vec<String>,
}

impl Nat {
    fn parse(params: &str) -> Result<Nat, String> {
        let mut tok = params.split_whitespace().peekable();
        if tok.peek() == Some(&"to") {
            tok.next();
            if tok.peek().is_none() {
                return Err(format!("invalid parameters: {params}"));
            }
        }
        let mut nat = Nat::default();
        let mut target_seen = false;
        for t in tok {
            let flags: Vec<&str> = t.split(',').filter(|f| !f.is_empty()).collect();
            if !flags.is_empty() && flags.iter().all(|f| NAT_FLAGS.contains(f)) {
                nat.flags.extend(flags.into_iter().map(String::from));
                continue;
            }
            if target_seen {
                return Err(format!("invalid parameter: {t}"));
            }
            target_seen = true;
            nat.target(t)?;
        }
        Ok(nat)
    }

    fn target(&mut self, t: &str) -> Result<(), String> {
        let (addr, port) = if let Some(rest) = t.strip_prefix('[') {
            let (a, p) = rest.split_once(']').ok_or(format!("invalid address: {t}"))?;
            let p = if p.is_empty() {
                None
            } else {
                Some(p.strip_prefix(':').ok_or(format!("invalid port: {t}"))?)
            };
            (a, p)
        } else if t.matches(':').count() > 1 {
            (t, None)
        } else {
            match t.split_once(':') {
                Some((a, p)) => (a, Some(p)),
                None => (t, None),
            }
        };
        if !addr.is_empty() {
            self.addr = Some(addr.parse().map_err(|_| format!("invalid IP: {addr}"))?);
        }
        if let Some(p) = port {
            self.port = Some(port_range(p).map_err(|_| format!("invalid port: {p}"))?);
        }
        Ok(())
    }

    /// In inet tables the address family must be explicit.
    fn family(&self, table_family: &str) -> &'static str {
        match self.addr {
            Some(IpAddr::V4(_)) if table_family == "inet" => " ip",
            Some(IpAddr::V6(_)) if table_family == "inet" => " ip6",
            _ => "",
        }
    }

    fn to(&self) -> String {
        match (&self.addr, &self.port) {
            (Some(IpAddr::V6(a)), Some(p)) => format!("[{a}]:{p}"),
            (Some(a), Some(p)) => format!("{a}:{p}"),
            (Some(a), None) => a.to_string(),
            (None, Some(p)) => format!(":{p}"),
            (None, None) => String::new(),
        }
    }

    fn flags(&self) -> String {
        if self.flags.is_empty() {
            String::new()
        } else {
            format!(" {}", self.flags.join(","))
        }
    }
}

/// Comma separated values become an anonymous set.
fn list(v: &str, item: impl Fn(&str) -> Result<String, String>) -> Result<String, String> {
    if !v.contains(',') {
        return item(v.trim());
    }
    let items = v
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(item)
        .collect::<Result<Vec<_>, _>>()?;
    if items.is_empty() {
        return Err(format!("invalid list: {v}"));
    }
    Ok(format!("{{ {} }}", items.join(", ")))
}

/// `22`, `1000-2000` or `80,443,8000-8080`.
fn ports(v: &str) -> Result<String, String> {
    list(v, port_range)
}

fn port_range(v: &str) -> Result<String, String> {
    let port = |p: &str| p.trim().parse::<u16>().map_err(|_| format!("invalid port: {v}"));
    match v.split_once('-') {
        Some((a, b)) => {
            let (a, b) = (port(a)?, port(b)?);
            if a > b {
                return Err(format!("invalid port range: {v}"));
            }
            Ok(format!("{a}-{b}"))
        }
        None => Ok(port(v)?.to_string()),
    }
}

/// Protocol name or number, as a number (no dependency on /etc/protocols).
fn proto(v: &str) -> Result<String, String> {
    let v = v.trim();
    PROTOCOLS
        .iter()
        .find(|(n, _)| n.eq_ignore_ascii_case(v))
        .map(|(_, c)| *c)
        .or_else(|| v.parse().ok())
        .map(|c| c.to_string())
        .ok_or(format!("invalid protocol: {v}"))
}

/// An address, a network (a.b.c.d/nn) or a range (a.b.c.d-e.f.g.h).
fn addr(v: &str, v6: bool) -> Result<String, String> {
    let check = |a: &str| {
        let ok = if v6 {
            a.parse::<Ipv6Addr>().is_ok()
        } else {
            a.parse::<Ipv4Addr>().is_ok()
        };
        if ok {
            Ok(())
        } else {
            Err(format!("invalid IP: {v}"))
        }
    };
    if let Some((a, b)) = v.split_once('-') {
        check(a)?;
        check(b)?;
    } else if let Some((a, m)) = v.split_once('/') {
        check(a)?;
        let max = if v6 { 128 } else { 32 };
        m.parse::<u8>()
            .ok()
            .filter(|m| *m <= max)
            .ok_or(format!("invalid network mask: {v}"))?;
    } else {
        check(v)?;
    }
    Ok(v.to_string())
}

fn mac(v: &str) -> Result<String, String> {
    let parts: Vec<&str> = v.trim().split(':').collect();
    let ok = parts.len() == 6
        && parts
            .iter()
            .all(|p| (1..=2).contains(&p.len()) && u8::from_str_radix(p, 16).is_ok());
    if !ok {
        return Err(format!("invalid MAC address: {v}"));
    }
    Ok(parts
        .iter()
        .map(|p| format!("{:02x}", u8::from_str_radix(p, 16).unwrap_or(0)))
        .collect::<Vec<_>>()
        .join(":"))
}

/// Interface name, optionally ending in `*` (wildcard), quoted. At most 15
/// characters, the wildcard included: the kernel's names are that long, and
/// nft refuses the whole script for a longer one.
fn iface(v: &str) -> Result<String, String> {
    let name = v.strip_suffix('*').unwrap_or(v);
    let ok =
        !name.is_empty() && v.len() <= 15 && name.chars().all(|c| c.is_ascii_alphanumeric() || "_-.:@+".contains(c));
    if !ok {
        return Err(format!("invalid network interface: {v}"));
    }
    Ok(format!("\"{v}\""))
}

/// Decimal or 0x-prefixed hexadecimal u32.
fn uint(v: &str, what: &str) -> Result<u32, String> {
    let v = v.trim();
    let n = match v.strip_prefix("0x") {
        Some(h) => u32::from_str_radix(h, 16),
        None => v.parse(),
    };
    n.map_err(|_| format!("invalid {what}: {v}"))
}

/// A quoted string without characters that could break the script.
fn quoted(v: &str, max: usize) -> Result<String, String> {
    if v.len() > max || v.chars().any(|c| c == '"' || c == '\\' || c.is_control()) {
        return Err(format!("invalid string: {v}"));
    }
    Ok(format!("\"{v}\""))
}

/// Table, chain and object names.
pub fn ident<'a>(v: &'a str, what: &str) -> Result<&'a str, String> {
    let mut chars = v.chars();
    let ok = chars.next().is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
        && chars.all(|c| c.is_ascii_alphanumeric() || "_-.".contains(c))
        && v.len() <= 255;
    if ok {
        Ok(v)
    } else {
        Err(format!("invalid {what}: {v:?}"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::firewall::config::Expressions;

    fn st(op: &str, name: &str, values: &[(&str, &str)]) -> ExprStatement {
        ExprStatement {
            op: op.to_string(),
            name: name.to_string(),
            values: values
                .iter()
                .map(|(k, v)| ExprValues {
                    key: k.to_string(),
                    value: v.to_string(),
                })
                .collect(),
        }
    }

    fn tr(op: &str, name: &str, values: &[(&str, &str)]) -> Result<String, String> {
        statement(&st(op, name, values), &mut Vec::new())
    }

    fn ok(op: &str, name: &str, values: &[(&str, &str)]) -> String {
        tr(op, name, values).unwrap_or_else(|e| panic!("{name} {values:?}: {e}"))
    }

    fn fw_rule(exprs: Vec<ExprStatement>, target: &str, params: &str) -> FwRule {
        FwRule {
            uuid: "u".to_string(),
            enabled: true,
            expressions: exprs.into_iter().map(|s| Expressions { statement: Some(s) }).collect(),
            target: target.to_string(),
            target_parameters: params.to_string(),
            ..Default::default()
        }
    }

    #[test]
    fn operators() {
        assert_eq!(ok("", "tcp", &[("dport", "22")]), "tcp dport 22");
        assert_eq!(ok("==", "tcp", &[("dport", "22")]), "tcp dport 22");
        assert_eq!(ok("!=", "tcp", &[("dport", "22")]), "tcp dport != 22");
        assert_eq!(ok(">", "udp", &[("sport", "1024")]), "udp sport > 1024");
        assert_eq!(ok(">=", "udp", &[("sport", "1024")]), "udp sport >= 1024");
        assert_eq!(ok("<", "udp", &[("sport", "1024")]), "udp sport < 1024");
        assert_eq!(ok("<=", "udp", &[("sport", "1024")]), "udp sport <= 1024");
        assert!(tr("=~", "tcp", &[("dport", "22")]).is_err());
    }

    #[test]
    fn transport_ports() {
        assert_eq!(ok("", "udp", &[("dport", "51820")]), "udp dport 51820");
        assert_eq!(ok("", "tcp", &[("dport", "1000-2000")]), "tcp dport 1000-2000");
        assert_eq!(ok("!=", "tcp", &[("dport", "1000-2000")]), "tcp dport != 1000-2000");
        assert_eq!(
            ok("", "tcp", &[("dport", "80,443, 8000-8080")]),
            "tcp dport { 80, 443, 8000-8080 }"
        );
        assert_eq!(
            ok("", "sctp", &[("dport", "80"), ("sport", "1024-65535")]),
            "sctp dport 80 sctp sport 1024-65535"
        );
        assert_eq!(ok("", "udplite", &[]), "meta l4proto 136");
        // (not "meta l4proto 6": the rule would apply to TCP only)
        assert_eq!(ok("!=", "tcp", &[]), "meta l4proto != 6");
        assert_eq!(ok("", "dccp", &[("sport", "5000")]), "dccp sport 5000");
        for bad in ["", "http", "70000", "2000-1000", "1-", ",", "22;flush ruleset"] {
            assert!(tr("", "tcp", &[("dport", bad)]).is_err(), "{bad}");
        }
        assert!(tr("", "tcp", &[("flags", "syn")]).is_err());
    }

    #[test]
    fn ip_addresses() {
        assert_eq!(ok("", "ip", &[("daddr", "1.1.1.1")]), "ip daddr 1.1.1.1");
        assert_eq!(
            ok("==", "ip", &[("daddr", "127.0.0.0-127.255.255.255")]),
            "ip daddr 127.0.0.0-127.255.255.255"
        );
        assert_eq!(ok("!=", "ip", &[("saddr", "10.0.0.0/8")]), "ip saddr != 10.0.0.0/8");
        assert_eq!(
            ok("", "ip", &[("daddr", "1.1.1.1,2.2.2.2")]),
            "ip daddr { 1.1.1.1, 2.2.2.2 }"
        );
        assert_eq!(
            ok("", "ip", &[("saddr", "1.1.1.1"), ("daddr", "1.1.1.2")]),
            "ip saddr 1.1.1.1 ip daddr 1.1.1.2"
        );
        assert_eq!(ok("", "ip", &[("protocol", "tcp")]), "ip protocol 6");
        assert_eq!(ok("", "ip6", &[("daddr", "::1")]), "ip6 daddr ::1");
        assert_eq!(ok("", "ip6", &[("saddr", "fe80::/10")]), "ip6 saddr fe80::/10");
        assert_eq!(ok("!=", "ip6", &[("protocol", "17")]), "ip6 nexthdr != 17");
        let invalid = [
            "1.1.1",
            "1..1.1.1",
            "www.test.com",
            "",
            "1.1.1.1--2.2.2.2",
            "1.1.1.1-1..2.2.2",
        ];
        for bad in invalid.into_iter().chain(["1.1.1.1/33", "::1"]) {
            assert!(tr("", "ip", &[("daddr", bad)]).is_err(), "{bad}");
        }
        assert!(tr("", "ip6", &[("daddr", "1.1.1.1")]).is_err());
        assert!(tr("", "ip", &[]).is_err());
        assert!(tr("", "ip", &[("dport", "22")]).is_err());
    }

    #[test]
    fn interfaces() {
        assert_eq!(ok("", "iifname", &[("eth0", "")]), "iifname \"eth0\"");
        assert_eq!(ok("!=", "oifname", &[("lo", "")]), "oifname != \"lo\"");
        assert_eq!(ok("", "oifname", &[("wlan*", "")]), "oifname \"wlan*\"");
        assert_eq!(ok("", "iifname", &[("", "eth1")]), "iifname \"eth1\"");
        assert!(tr("", "iifname", &[("", "")]).is_err());
        assert!(tr("", "iifname", &[]).is_err());
        assert!(tr("", "iifname", &[("eth0\" accept", "")]).is_err());
        assert!(tr("", "iifname", &[("averyveryverylongname", "")]).is_err());
        // 15 characters at most, the wildcard included (as nft)
        assert!(tr("", "iifname", &[("abcdefghijklmno", "")]).is_ok());
        assert!(tr("", "iifname", &[("abcdefghijklmn*", "")]).is_ok());
        assert!(tr("", "iifname", &[("abcdefghijklmnop", "")]).is_err());
        assert!(tr("", "iifname", &[("abcdefghijklmno*", "")]).is_err());
    }

    #[test]
    fn meta_statements() {
        assert_eq!(ok("", "meta", &[("mark", "666")]), "meta mark 666");
        assert_eq!(ok("!=", "meta", &[("mark", "0x10")]), "meta mark != 16");
        assert_eq!(ok("", "meta", &[("set", ""), ("mark", "666")]), "meta mark set 666");
        assert_eq!(ok("", "meta", &[("l4proto", "tcp")]), "meta l4proto 6");
        assert_eq!(ok("!=", "meta", &[("l4proto", "15")]), "meta l4proto != 15");
        assert_eq!(
            ok("!=", "meta", &[("l4proto", "tcp,udp"), ("dport", "22")]),
            "meta l4proto { 6, 17 } th dport != 22"
        );
        assert_eq!(
            ok("", "meta", &[("l4proto", "tcp"), ("sport", "1-1024")]),
            "meta l4proto 6 th sport 1-1024"
        );
        assert_eq!(ok("", "meta", &[("skuid", "1000")]), "meta skuid 1000");
        assert_eq!(ok("!=", "meta", &[("skgid", "root")]), "meta skgid != root");
        assert_eq!(ok("", "meta", &[("priority", "1")]), "meta priority 1");
        assert_eq!(
            ok("", "meta", &[("set", ""), ("priority", "1:2")]),
            "meta priority set 1:2"
        );
        assert_eq!(ok("", "meta", &[("protocol", "ip6")]), "meta protocol ip6");
        assert_eq!(ok("", "meta", &[("set", ""), ("nftrace", "1")]), "meta nftrace set 1");
        assert!(tr("", "meta", &[("nftrace", "2")]).is_err());
        assert!(tr("", "meta", &[("mark", "abc")]).is_err());
        assert!(tr("", "meta", &[("set", "")]).is_err());
        assert!(tr("", "meta", &[("set", ""), ("skuid", "0")]).is_err());
        assert!(tr("", "meta", &[("l4proto", "foo")]).is_err());
        assert!(tr("", "meta", &[("protocol", "tcp")]).is_err());
        assert!(tr("", "meta", &[("pkttype", "host")]).is_err());
        assert!(tr("", "meta", &[("skuid", "x;y")]).is_err());
    }

    #[test]
    fn conntrack() {
        assert_eq!(ok("", "ct", &[("state", "new")]), "ct state new");
        assert_eq!(
            ok("", "ct", &[("state", "related"), ("state", "established")]),
            "ct state related,established"
        );
        assert_eq!(
            ok("", "ct", &[("state", "established,related")]),
            "ct state established,related"
        );
        assert_eq!(ok("!=", "ct", &[("state", "NEW")]), "ct state != new");
        assert_eq!(ok("", "ct", &[("mark", "10")]), "ct mark 10");
        assert_eq!(ok("!=", "ct", &[("mark", "10")]), "ct mark != 10");
        assert_eq!(ok("", "ct", &[("set", ""), ("mark", "10")]), "ct mark set 10");
        assert!(tr("", "ct", &[("state", "xxx")]).is_err());
        assert!(tr("", "ct", &[("state", "new,xxx")]).is_err());
        assert!(tr("", "ct", &[("state", "")]).is_err());
        assert!(tr("", "ct", &[("mark", "a")]).is_err());
        assert!(tr("", "ct", &[("zone", "1")]).is_err());
    }

    #[test]
    fn icmp_types() {
        assert_eq!(ok("", "icmp", &[("type", "echo-request")]), "icmp type echo-request");
        assert_eq!(
            ok(
                "",
                "icmp",
                &[("type", "echo-request,echo-reply,destination-unreachable")]
            ),
            "icmp type { echo-request, echo-reply, destination-unreachable }"
        );
        assert_eq!(
            ok(
                "",
                "icmpv6",
                &[("type", "echo-request"), ("type", "neighbour-solicitation")]
            ),
            "icmpv6 type { echo-request, nd-neighbor-solicit }"
        );
        assert_eq!(ok("!=", "icmp", &[("type", "8")]), "icmp type != 8");
        assert_eq!(
            ok("", "icmp", &[("code", "port-unreachable")]),
            "icmp code port-unreachable"
        );
        assert_eq!(ok("", "icmpv6", &[("code", "4")]), "icmpv6 code 4");
        assert_eq!(ok("", "icmpv6", &[]), "meta l4proto 58");
        assert_eq!(ok("!=", "icmp", &[]), "meta l4proto != 1");
        assert!(tr("", "icmp", &[("type", "packet-too-big")]).is_err());
        assert!(tr("", "icmp", &[("type", "foo")]).is_err());
        assert!(tr("", "icmp", &[("code", "no-route")]).is_err());
    }

    #[test]
    fn ether_addresses() {
        assert_eq!(
            ok("", "ether", &[("saddr", "de:ad:be:af:ca:fe")]),
            "ether saddr de:ad:be:af:ca:fe"
        );
        assert_eq!(
            ok("!=", "ether", &[("daddr", "DE:AD:BE:AF:CA:FE")]),
            "ether daddr != de:ad:be:af:ca:fe"
        );
        assert_eq!(
            ok("", "ether", &[("ether", "0:1:2:3:4:5")]),
            "ether saddr 00:01:02:03:04:05"
        );
        assert!(tr("", "ether", &[("saddr", "de:ad:be:af:ca")]).is_err());
        assert!(tr("", "ether", &[("saddr", "de:ad:be:af:ca:zz")]).is_err());
    }

    #[test]
    fn log_statement() {
        assert_eq!(ok("", "log", &[]), "log prefix \"opensnitch\"");
        assert_eq!(
            ok("", "log", &[("prefix", "counter-test")]),
            "log prefix \"counter-test\""
        );
        assert_eq!(
            ok("", "log", &[("prefix", "test emerg"), ("level", "emerg")]),
            "log prefix \"test emerg\" level emerg"
        );
        assert!(tr("", "log", &[("prefix", ""), ("level", "emerg")]).is_err());
        assert!(tr("", "log", &[("prefix", "x"), ("level", "")]).is_err());
        assert!(tr("", "log", &[("prefix", "a\"; flush ruleset")]).is_err());
    }

    #[test]
    fn limit_statement() {
        assert_eq!(ok("", "limit", &[("units", "10")]), "limit rate 10/second");
        assert_eq!(
            ok(
                "",
                "limit",
                &[("over", ""), ("units", "10"), ("time-units", "minute"), ("burst", "5")]
            ),
            "limit rate over 10/minute burst 5 packets"
        );
        assert_eq!(
            ok(
                "",
                "limit",
                &[("units", "1024"), ("rate-units", "kbytes"), ("time-units", "second")]
            ),
            "limit rate 1024 kbytes/second"
        );
        assert_eq!(
            ok(
                "",
                "limit",
                &[
                    ("over", ""),
                    ("units", "1"),
                    ("rate-units", "mbytes"),
                    ("time-units", "hour")
                ]
            ),
            "limit rate over 1 mbytes/hour"
        );
        assert_eq!(
            ok(
                "",
                "limit",
                &[("units", "2"), ("rate-units", "gbytes"), ("time-units", "day")]
            ),
            "limit rate 2048 mbytes/day"
        );
        assert!(tr("", "limit", &[]).is_err());
        assert!(tr("", "limit", &[("units", "x")]).is_err());
        assert!(tr("", "limit", &[("units", "1"), ("burst", "0")]).is_err());
        assert!(tr("", "limit", &[("units", "1"), ("rate-units", "tbytes")]).is_err());
        assert!(tr("", "limit", &[("units", "1"), ("time-units", "week")]).is_err());
    }

    #[test]
    fn quota_statement() {
        assert_eq!(
            ok("", "quota", &[("over", ""), ("bytes", "12345")]),
            "quota over 12345 bytes"
        );
        assert_eq!(
            ok("", "quota", &[("over", ""), ("kbytes", "1")]),
            "quota over 1024 bytes"
        );
        assert_eq!(ok("", "quota", &[("mbytes", "1")]), "quota 1048576 bytes");
        assert_eq!(
            ok("", "quota", &[("until", ""), ("gbytes", "1")]),
            "quota 1073741824 bytes"
        );
        assert_eq!(
            ok("", "quota", &[("gbytes", "1"), ("used", "1024")]),
            "quota 1073741824 bytes used 1024 bytes"
        );
        assert!(tr("", "quota", &[("gbyte", "1")]).is_err());
        assert!(tr("", "quota", &[("gbytes", "1a")]).is_err());
        assert!(tr("", "quota", &[("gbytes", "")]).is_err());
        assert!(tr("", "quota", &[("gbytes", "0")]).is_err());
    }

    #[test]
    fn counters_and_notrack() {
        let mut counters = Vec::new();
        let s = statement(
            &st("", "counter", &[("packets", ""), ("name", "my-counter")]),
            &mut counters,
        )
        .unwrap();
        assert_eq!(s, "counter name \"my-counter\"");
        let s = statement(&st("", "counter", &[("bytes", "")]), &mut counters).unwrap();
        assert_eq!(s, "counter name \"opensnitch\"");
        statement(&st("", "counter", &[("name", "my-counter")]), &mut counters).unwrap();
        assert_eq!(counters, ["my-counter", "opensnitch"]);
        assert!(tr("", "counter", &[("name", "bad name")]).is_err());
        assert_eq!(ok("", "notrack", &[]), "notrack");
        assert!(tr("", "foo", &[]).is_err());
        assert!(tr("", "", &[]).is_err());
    }

    #[test]
    fn verdicts() {
        let v = |t: &str, p: &str| verdict(t, p, "inet");
        assert_eq!(v("accept", "").unwrap(), "accept");
        assert_eq!(v("AcCePt", "").unwrap(), "accept");
        assert_eq!(v("DROP", "").unwrap(), "drop");
        assert_eq!(v("return", "").unwrap(), "return");
        assert_eq!(v("continue", "").unwrap(), "continue");
        assert_eq!(v("", "").unwrap(), "");
        assert_eq!(v("jump", "custom-chain").unwrap(), "jump custom-chain");
        assert_eq!(v("goto", "custom").unwrap(), "goto custom");
        assert!(v("jump", "").is_err());
        assert!(v("jump", "a; flush ruleset").is_err());
        assert!(v("stop", "").is_err());
        assert!(v("foo", "").is_err());

        assert_eq!(v("queue", "num 0").unwrap(), "queue num 0 bypass");
        assert_eq!(v("queue", "num 3").unwrap(), "queue num 3 bypass");
        assert_eq!(v("queue", "num 1-3").unwrap(), "queue num 1-3 bypass");
        assert_eq!(v("queue", "").unwrap(), "queue num 0 bypass");
        assert!(v("queue", "num").is_err());
        assert!(v("queue", "num x").is_err());

        assert_eq!(v("reject", "").unwrap(), "reject");
        assert_eq!(v("reject", "with tcp reset").unwrap(), "reject with tcp reset");
        assert_eq!(
            v("reject", "with icmp host-unreachable").unwrap(),
            "reject with icmp type host-unreachable"
        );
        assert_eq!(
            v("reject", "with icmp addr-unreachable").unwrap(),
            "reject with icmp type host-unreachable"
        );
        assert_eq!(
            v("reject", "with icmp admin-prohibited").unwrap(),
            "reject with icmp type admin-prohibited"
        );
        assert_eq!(
            v("reject", "with icmp foo").unwrap(),
            "reject with icmp type net-unreachable"
        );
        assert_eq!(
            v("reject", "with icmpx port-unreachable").unwrap(),
            "reject with icmpx type port-unreachable"
        );
        assert_eq!(
            v("reject", "with icmpx net-unreachable").unwrap(),
            "reject with icmpx type no-route"
        );
        assert_eq!(
            v("reject", "with icmpv6 addr-unreachable").unwrap(),
            "reject with icmpv6 type addr-unreachable"
        );
        assert_eq!(
            v("reject", "with icmpv6 host-unreachable").unwrap(),
            "reject with icmpv6 type no-route"
        );
    }

    #[test]
    fn nat_verdicts() {
        let v = |t: &str, p: &str| verdict(t, p, "inet");
        assert_eq!(v("snat", "to 127.0.0.1").unwrap(), "snat ip to 127.0.0.1");
        assert_eq!(v("snat", "127.0.0.1").unwrap(), "snat ip to 127.0.0.1");
        assert_eq!(v("snat", "to 127.0.0.1:12345").unwrap(), "snat ip to 127.0.0.1:12345");
        assert_eq!(v("snat", "to :12345").unwrap(), "snat to :12345");
        assert_eq!(
            v("dnat", "to 127.0.0.1:80-90 persistent").unwrap(),
            "dnat ip to 127.0.0.1:80-90 persistent"
        );
        assert_eq!(v("dnat", "to [::1]:8080").unwrap(), "dnat ip6 to [::1]:8080");
        assert_eq!(v("dnat", "to ::1").unwrap(), "dnat ip6 to ::1");
        assert_eq!(verdict("dnat", "to 1.2.3.4", "ip").unwrap(), "dnat to 1.2.3.4");
        for bad in [
            "",
            "to",
            "to 127..0.0.1",
            "to 127.0.0.1:aaa",
            "to 1.2.3.4 5.6.7.8",
            "to 1.2.3.4 foo",
        ] {
            assert!(v("snat", bad).is_err(), "{bad}");
            assert!(v("dnat", bad).is_err(), "{bad}");
        }

        assert_eq!(v("masquerade", "").unwrap(), "masquerade");
        assert_eq!(v("masquerade", "to :12345").unwrap(), "masquerade to :12345");
        assert_eq!(
            v("masquerade", "random,fully-random,persistent").unwrap(),
            "masquerade random,fully-random,persistent"
        );
        assert_eq!(
            v("masquerade", "to :1000-2000 random").unwrap(),
            "masquerade to :1000-2000 random"
        );
        assert_eq!(v("redirect", "to :12345").unwrap(), "redirect to :12345");
        assert_eq!(v("redirect", "to 127.0.0.1:12345").unwrap(), "redirect to :12345");
        assert_eq!(
            v("tproxy", "to 127.0.0.1:12345").unwrap(),
            "tproxy ip to 127.0.0.1:12345 accept"
        );
        assert_eq!(v("tproxy", "to :12345").unwrap(), "tproxy to :12345 accept");
        assert!(v("tproxy", "").is_err());
        assert!(v("tproxy", "to :1 random").is_err());
    }

    #[test]
    fn rules() {
        let r = fw_rule(vec![st("", "tcp", &[("dport", "22")])], "accept", "");
        assert_eq!(rule(&r, "inet").unwrap().unwrap().text, "tcp dport 22 accept");

        let r = fw_rule(
            vec![
                st("", "ct", &[("state", "new")]),
                st("", "log", &[("prefix", "new-conn")]),
            ],
            "queue",
            "num 0",
        );
        assert_eq!(
            rule(&r, "inet").unwrap().unwrap().text,
            "ct state new log prefix \"new-conn\" queue num 0 bypass"
        );

        let r = fw_rule(
            vec![
                st("", "counter", &[("name", "c1")]),
                st("", "ip", &[("daddr", "1.1.1.1")]),
            ],
            "drop",
            "",
        );
        let t = rule(&r, "inet").unwrap().unwrap();
        assert_eq!(t.text, "counter name \"c1\" ip daddr 1.1.1.1 drop");
        assert_eq!(t.counters, ["c1"]);

        // set mark only, no verdict
        let r = fw_rule(vec![st("", "meta", &[("set", ""), ("mark", "1")])], "", "");
        assert_eq!(rule(&r, "inet").unwrap().unwrap().text, "meta mark set 1");

        // no expressions: skipped, like upstream
        assert_eq!(rule(&fw_rule(vec![], "accept", ""), "inet").unwrap(), None);

        // invalid expressions and verdicts are errors
        let r = fw_rule(vec![st("", "tcp", &[("dport", "abc")])], "accept", "");
        assert!(rule(&r, "inet").unwrap_err().contains("invalid port"));
        let r = fw_rule(vec![st("", "tcp", &[("dport", "22")])], "snat", "to x");
        assert!(rule(&r, "inet").unwrap_err().contains("invalid verdict"));
        let r = FwRule {
            expressions: vec![Expressions { statement: None }],
            ..fw_rule(vec![], "accept", "")
        };
        assert!(rule(&r, "inet").is_err());
    }

    /// What nft leaves out of a reject (it adds a match for its protocol)
    /// gets a rule of its own, right after; not when the rule's matches
    /// leave nothing out.
    #[test]
    fn rejects_take_what_they_match() {
        let t = |family: &str, exprs: Vec<ExprStatement>, params: &str| {
            let t = rule(&fw_rule(exprs, "reject", params), family).unwrap().unwrap();
            (t.text, t.rest)
        };
        let net = || st("", "ip", &[("saddr", "203.0.113.0/24")]);
        let ssh = || st("", "tcp", &[("dport", "22")]);
        let both = |text: &str, rest: &str| (text.to_string(), Some(rest.to_string()));
        let one = |text: &str| (text.to_string(), None);
        // tcp reset: the rest of that network's traffic is rejected too
        for family in ["inet", "ip", "bridge"] {
            assert_eq!(
                t(family, vec![net()], "with tcp reset"),
                both(
                    "ip saddr 203.0.113.0/24 reject with tcp reset",
                    "ip saddr 203.0.113.0/24 reject"
                )
            );
        }
        assert_eq!(
            t("inet", vec![ssh()], "with tcp reset"),
            one("tcp dport 22 reject with tcp reset")
        );
        let tcp = st("", "meta", &[("l4proto", "tcp")]);
        assert_eq!(
            t("inet", vec![tcp], "with tcp reset"),
            one("meta l4proto 6 reject with tcp reset")
        );
        // icmp: IPv6 SSH is rejected too
        assert_eq!(
            t("inet", vec![ssh()], "with icmp type host-unreachable"),
            both(
                "tcp dport 22 reject with icmp type host-unreachable",
                "tcp dport 22 reject with icmpx type host-unreachable"
            )
        );
        assert_eq!(
            t("netdev", vec![ssh()], "with icmp type admin-prohibited").1.unwrap(),
            "tcp dport 22 reject with icmpx type admin-prohibited"
        );
        assert_eq!(
            t("inet", vec![ssh()], "with icmpv6 type no-route"),
            both(
                "tcp dport 22 reject with icmpv6 type no-route",
                "tcp dport 22 reject with icmpx type no-route"
            )
        );
        assert_eq!(
            t("inet", vec![ssh()], "with icmpv6 type addr-unreachable").1.unwrap(),
            "tcp dport 22 reject with icmpx type host-unreachable"
        );
        // the matches are of that family already, or the table is
        assert_eq!(t("inet", vec![net()], "with icmp type host-unreachable").1, None);
        let v6 = st("", "ip6", &[("daddr", "2001:db8::1")]);
        assert_eq!(t("inet", vec![v6], "with icmpv6 type no-route").1, None);
        assert_eq!(t("ip", vec![ssh()], "with icmp type host-unreachable").1, None);
        assert_eq!(t("ip6", vec![ssh()], "with icmpv6 type no-route").1, None);
        // nft adds nothing to these
        assert_eq!(t("inet", vec![net()], "").1, None);
        assert_eq!(t("inet", vec![net()], "with icmpx type port-unreachable").1, None);
    }
}
