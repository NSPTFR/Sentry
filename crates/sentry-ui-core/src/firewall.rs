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

/// Human readable form of a rule's expressions, e.g. `tcp dport 22`.
pub fn describe_expressions(r: &pb::FwRule) -> String {
    r.expressions
        .iter()
        .filter_map(|e| e.statement.as_ref())
        .map(|st| {
            let vals = st
                .values
                .iter()
                .map(|v| {
                    if v.value.is_empty() {
                        v.key.clone()
                    } else {
                        format!(
                            "{} {}{}",
                            v.key,
                            if st.op.is_empty() || st.op == "==" { "" } else { &st.op },
                            v.value
                        )
                        .replace("  ", " ")
                    }
                })
                .collect::<Vec<_>>()
                .join(" ");
            format!("{} {}", st.name, vals).trim().to_string()
        })
        .collect::<Vec<_>>()
        .join(" ")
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
}
