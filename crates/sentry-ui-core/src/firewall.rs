//! System firewall configuration (`SysFirewall`) <-> JSON for the UI. The
//! JSON uses the same keys as the daemons' `system-fw.json`.

use sentry_proto::protocol as pb;
use serde_json::{json, Value};

fn s(v: &Value, k: &str) -> String {
    v.get(k)
        .map(|x| {
            x.as_str()
                .map(String::from)
                .unwrap_or_else(|| if x.is_null() { String::new() } else { x.to_string() })
        })
        .unwrap_or_default()
}

fn b(v: &Value, k: &str) -> bool {
    v.get(k).and_then(Value::as_bool).unwrap_or(false)
}

fn arr<'a>(v: &'a Value, k: &str) -> impl Iterator<Item = &'a Value> {
    v.get(k).and_then(Value::as_array).into_iter().flatten()
}

fn rule_to_json(r: &pb::FwRule) -> Value {
    json!({
        "Table": r.table,
        "Chain": r.chain,
        "UUID": r.uuid,
        "Enabled": r.enabled,
        "Position": r.position.to_string(),
        "Description": r.description,
        "Parameters": r.parameters,
        "Expressions": r.expressions.iter().map(|e| {
            let st = e.statement.clone().unwrap_or_default();
            json!({"Statement": {
                "Op": st.op,
                "Name": st.name,
                "Values": st.values.iter().map(|v| json!({"Key": v.key, "Value": v.value})).collect::<Vec<_>>(),
            }})
        }).collect::<Vec<_>>(),
        "Target": r.target,
        "TargetParameters": r.target_parameters,
    })
}

fn rule_from_json(v: &Value) -> pb::FwRule {
    let position = v
        .get("Position")
        .and_then(|p| p.as_u64().or_else(|| p.as_str().and_then(|s| s.parse().ok())))
        .unwrap_or(0);
    pb::FwRule {
        table: s(v, "Table"),
        chain: s(v, "Chain"),
        uuid: s(v, "UUID"),
        enabled: b(v, "Enabled"),
        position,
        description: s(v, "Description"),
        parameters: s(v, "Parameters"),
        expressions: arr(v, "Expressions")
            .map(|e| {
                let st = e.get("Statement").cloned().unwrap_or(Value::Null);
                pb::Expressions {
                    statement: Some(pb::Statement {
                        op: s(&st, "Op"),
                        name: s(&st, "Name"),
                        values: arr(&st, "Values")
                            .map(|kv| pb::StatementValues {
                                key: s(kv, "Key"),
                                value: s(kv, "Value"),
                            })
                            .collect(),
                    }),
                }
            })
            .collect(),
        target: s(v, "Target"),
        target_parameters: s(v, "TargetParameters"),
    }
}

pub fn to_json(fw: &pb::SysFirewall) -> Value {
    json!({
        "Enabled": fw.enabled,
        "Version": fw.version,
        "SystemRules": fw.system_rules.iter().map(|c| json!({
            "Rule": c.rule.as_ref().map(rule_to_json),
            "Chains": c.chains.iter().map(|ch| json!({
                "Name": ch.name,
                "Table": ch.table,
                "Family": ch.family,
                "Priority": ch.priority,
                "Type": ch.r#type,
                "Hook": ch.hook,
                "Policy": ch.policy,
                "Rules": ch.rules.iter().map(rule_to_json).collect::<Vec<_>>(),
            })).collect::<Vec<_>>(),
        })).collect::<Vec<_>>(),
    })
}

pub fn from_json(v: &Value) -> Result<pb::SysFirewall, String> {
    let v = if let Some(s) = v.as_str() {
        serde_json::from_str(s).map_err(|e| e.to_string())?
    } else {
        v.clone()
    };
    if !v.is_object() {
        return Err("invalid firewall configuration".into());
    }
    Ok(pb::SysFirewall {
        enabled: b(&v, "Enabled"),
        version: v.get("Version").and_then(Value::as_u64).unwrap_or(1) as u32,
        system_rules: arr(&v, "SystemRules")
            .map(|c| pb::FwChains {
                rule: c.get("Rule").filter(|r| r.is_object()).map(rule_from_json),
                chains: arr(c, "Chains")
                    .map(|ch| pb::FwChain {
                        name: s(ch, "Name"),
                        table: s(ch, "Table"),
                        family: s(ch, "Family"),
                        priority: s(ch, "Priority"),
                        r#type: s(ch, "Type"),
                        hook: s(ch, "Hook"),
                        policy: s(ch, "Policy"),
                        rules: arr(ch, "Rules").map(rule_from_json).collect(),
                    })
                    .collect(),
            })
            .collect(),
    })
}

fn is_policy_chain(c: &pb::FwChain) -> bool {
    c.family == "inet" && ((c.hook == "input" && c.r#type == "filter") || (c.hook == "output" && c.r#type == "mangle"))
}

/// Whether the inbound (filter input) or outbound (mangle output) policy
/// of the opensnitch tables is drop.
pub fn has_drop_policy(fw: &pb::SysFirewall) -> bool {
    fw.system_rules
        .iter()
        .flat_map(|g| &g.chains)
        .any(|c| is_policy_chain(c) && c.policy.eq_ignore_ascii_case("drop"))
}

/// The same configuration with the input/output policies set to accept.
pub fn with_accept_policies(fw: &pb::SysFirewall) -> pb::SysFirewall {
    let mut fw = fw.clone();
    for c in fw.system_rules.iter_mut().flat_map(|g| g.chains.iter_mut()) {
        if is_policy_chain(c) {
            c.policy = "accept".into();
        }
    }
    fw
}

/// Human readable form of a rule's expressions, e.g. `tcp dport != 22` or
/// `iifname != lo`. The operator goes before each value (only before the
/// port in `meta l4proto tcp,udp dport != 22`, like daemons); interfaces are
/// in the key (upstream format), so it goes before the interface. Other
/// keys without a value are flags (`ct set mark 1`, `quota over`): no
/// operator applies to them.
pub fn describe_expressions(r: &pb::FwRule) -> String {
    r.expressions
        .iter()
        .filter_map(|e| e.statement.as_ref())
        .map(|st| {
            let op = if st.op.is_empty() || st.op == "==" {
                String::new()
            } else {
                format!("{} ", st.op)
            };
            let interface = st.name.eq_ignore_ascii_case("iifname") || st.name.eq_ignore_ascii_case("oifname");
            // `meta l4proto tcp,udp dport 22`: the operator is the port's
            let has_ports = st.values.iter().any(|v| v.key == "dport" || v.key == "sport");
            let vals = st
                .values
                .iter()
                .map(|v| match (v.key.is_empty(), v.value.is_empty()) {
                    (_, true) if interface => format!("{op}{}", v.key),
                    (_, true) => v.key.clone(),
                    (true, false) => format!("{op}{}", v.value),
                    (false, false) if has_ports && v.key == "l4proto" => format!("{} {}", v.key, v.value),
                    (false, false) => format!("{} {op}{}", v.key, v.value),
                })
                .filter(|s| !s.is_empty())
                .collect::<Vec<_>>()
                .join(" ");
            format!("{} {}", st.name, vals).trim().to_string()
        })
        .collect::<Vec<_>>()
        .join(" ")
}

/// The services of an `/etc/services` file, as upstream's editor reads
/// them (`name port/proto` lines, comments skipped): `[{name, port,
/// proto, text}]` with `text` like `ssh/22 (tcp)`, without duplicates,
/// plus WireGuard (51820/udp) which is not in the file.
pub fn parse_services(text: &str) -> Vec<Value> {
    static LINE: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();
    let line = LINE.get_or_init(|| regex::Regex::new(r"^([A-Za-z0-9\-]+)[ \t]+([0-9]+)/([A-Za-z0-9\-]+)").unwrap());
    let mut seen = std::collections::HashSet::new();
    let mut out = Vec::new();
    let mut add = |name: &str, port: u16, proto: &str| {
        if seen.insert((name.to_string(), port, proto.to_string())) {
            out.push(json!({"name": name, "port": port, "proto": proto, "text": format!("{name}/{port} ({proto})")}));
        }
    };
    for l in text.lines().filter(|l| !l.starts_with('#')) {
        if let Some(c) = line.captures(l) {
            if let Ok(port) = c[2].parse::<u16>() {
                add(&c[1], port, &c[3]);
            }
        }
    }
    add("wireguard", 51820, "udp");
    out
}

/// The services of this host (`/etc/services`, or `/usr/etc/services`),
/// read once; empty when neither can be read.
pub fn services() -> &'static [Value] {
    static SERVICES: std::sync::OnceLock<Vec<Value>> = std::sync::OnceLock::new();
    SERVICES.get_or_init(|| {
        ["/etc/services", "/usr/etc/services"]
            .iter()
            .find_map(|p| std::fs::read_to_string(p).ok())
            .map(|t| parse_services(&t))
            .unwrap_or_default()
    })
}

/// Whether the daemon of node `addr` runs on this host: a unix socket, or
/// an address of this host (it can be bound to).
pub fn is_local_node(addr: &str) -> bool {
    if addr.starts_with("unix") {
        return true;
    }
    addr.strip_prefix("ipv4:")
        .or_else(|| addr.strip_prefix("ipv6:"))
        .map(|ip| ip.trim_start_matches('[').trim_end_matches(']'))
        .and_then(|ip| ip.parse::<std::net::IpAddr>().ok())
        .is_some_and(|ip| std::net::UdpSocket::bind((ip, 0)).is_ok())
}

/// The network interfaces of this host, sorted.
pub fn interfaces() -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir("/sys/class/net")
        .map(|d| d.flatten().filter_map(|e| e.file_name().into_string().ok()).collect())
        .unwrap_or_default();
    names.sort();
    names
}

/// One row per chain rule (plus legacy iptables rules), for list views.
pub fn rows(fw: &pb::SysFirewall) -> Vec<Value> {
    let mut out = Vec::new();
    for (gi, group) in fw.system_rules.iter().enumerate() {
        if let Some(r) = &group.rule {
            if !r.chain.is_empty() {
                out.push(json!({
                    "group": gi, "chainIndex": -1, "ruleIndex": -1,
                    "chain": r.chain, "table": r.table, "family": "", "hook": "", "policy": "",
                    "uuid": r.uuid, "enabled": r.enabled, "description": r.description,
                    "expressions": r.parameters, "target": r.target, "targetParameters": r.target_parameters,
                }));
            }
        }
        for (ci, ch) in group.chains.iter().enumerate() {
            for (ri, r) in ch.rules.iter().enumerate() {
                out.push(json!({
                    "group": gi, "chainIndex": ci, "ruleIndex": ri,
                    "chain": ch.name, "table": ch.table, "family": ch.family, "hook": ch.hook, "policy": ch.policy,
                    "uuid": r.uuid, "enabled": r.enabled, "description": r.description,
                    "expressions": describe_expressions(r), "target": r.target, "targetParameters": r.target_parameters,
                }));
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    const SYSTEM_FW: &str = include_str!("../../../data/system-fw.json");

    #[test]
    fn roundtrip_upstream_config() {
        let v: Value = serde_json::from_str(SYSTEM_FW).unwrap();
        let fw = from_json(&v).unwrap();
        assert!(fw.enabled);
        assert_eq!(fw.version, 1);
        assert_eq!(fw.system_rules[0].rule.as_ref().unwrap().target, "ACCEPT");
        let input = fw.system_rules[1]
            .chains
            .iter()
            .find(|c| c.name == "filter_input")
            .unwrap();
        assert_eq!(
            input.rules[0].expressions[0].statement.as_ref().unwrap().values[0].value,
            "22"
        );
        let again = from_json(&to_json(&fw)).unwrap();
        assert_eq!(again, fw);
        let rows = rows(&fw);
        let ssh = rows.iter().find(|r| r["chain"] == "filter_input").unwrap();
        assert_eq!(ssh["expressions"], "tcp dport 22");
        assert_eq!(ssh["target"], "accept");
        assert!(from_json(&json!("not json")).is_err());
        assert!(from_json(&json!(SYSTEM_FW)).is_ok());
    }

    /// (Op, Name, [(Key, Value)])
    type St<'a> = (&'a str, &'a str, &'a [(&'a str, &'a str)]);

    fn rule(statements: &[St]) -> pb::FwRule {
        pb::FwRule {
            expressions: statements
                .iter()
                .map(|(op, name, values)| pb::Expressions {
                    statement: Some(pb::Statement {
                        op: op.to_string(),
                        name: name.to_string(),
                        values: values
                            .iter()
                            .map(|(k, v)| pb::StatementValues {
                                key: k.to_string(),
                                value: v.to_string(),
                            })
                            .collect(),
                    }),
                })
                .collect(),
            ..Default::default()
        }
    }

    #[test]
    fn expressions_keep_their_operator() {
        // the interface is in the key, with an empty value (upstream format)
        let d = |st| describe_expressions(&rule(st));
        assert_eq!(d(&[("!=", "iifname", &[("lo", "")])]), "iifname != lo");
        assert_eq!(d(&[("", "oifname", &[("wlan*", "")])]), "oifname wlan*");
        assert_eq!(d(&[("!=", "tcp", &[("dport", "22")])]), "tcp dport != 22");
        assert_eq!(d(&[("==", "tcp", &[("dport", "22")])]), "tcp dport 22");
        assert_eq!(
            d(&[("!=", "meta", &[("l4proto", "tcp,udp"), ("dport", "53")])]),
            "meta l4proto tcp,udp dport != 53"
        );
        assert_eq!(d(&[("!=", "meta", &[("l4proto", "udp")])]), "meta l4proto != udp");
        // flags have no operator
        assert_eq!(d(&[("", "ct", &[("set", ""), ("mark", "1")])]), "ct set mark 1");
        assert_eq!(
            d(&[("", "quota", &[("over", ""), ("mbytes", "10")]), ("", "notrack", &[])]),
            "quota over mbytes 10 notrack"
        );
    }

    #[test]
    fn services_file() {
        let s = parse_services(
            "# comment 1/tcp\n\
             ssh\t\t22/tcp\t\t\t# SSH Remote Login Protocol\n\
             domain 53/tcp\n\
             domain 53/udp\n\
             domain 53/udp\n\
             imap2  143/tcp  imap\n\
             bad 70000/tcp\n\
             x11 6000/tcp x11-0",
        );
        let texts: Vec<_> = s.iter().map(|v| v["text"].as_str().unwrap()).collect();
        assert_eq!(
            texts,
            [
                "ssh/22 (tcp)",
                "domain/53 (tcp)",
                "domain/53 (udp)",
                "imap2/143 (tcp)",
                "x11/6000 (tcp)",
                "wireguard/51820 (udp)"
            ]
        );
        assert_eq!(
            s[0],
            json!({"name": "ssh", "port": 22, "proto": "tcp", "text": "ssh/22 (tcp)"})
        );
        assert_eq!(parse_services("").len(), 1);
    }

    #[test]
    fn local_nodes() {
        assert!(is_local_node("unix:/local"));
        assert!(is_local_node("unix:@opensnitch"));
        assert!(is_local_node("ipv4:127.0.0.1"));
        assert!(!is_local_node("ipv4:192.0.2.1"));
        assert!(!is_local_node("ipv4:nonsense"));
        assert!(!is_local_node(""));
    }
}
