//! System firewall configuration (`system-fw.json`), shared by both backends
//! (port of `firewall/config`).

use sentry_proto::protocol as pb;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::io::Write;
use std::path::Path;

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase", default)]
pub struct ExprValues {
    pub key: String,
    pub value: String,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase", default)]
pub struct ExprStatement {
    /// `==`, `!=`, `>`, ... applied to the whole statement.
    pub op: String,
    /// tcp, udp, ip, ct, meta, log, ...
    pub name: String,
    #[serde(deserialize_with = "null_default")]
    pub values: Vec<ExprValues>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase", default)]
pub struct Expressions {
    pub statement: Option<ExprStatement>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase", default)]
pub struct FwRule {
    /// Deprecated iptables fields, kept so legacy rules survive a round trip.
    pub table: String,
    pub chain: String,
    #[serde(rename = "UUID")]
    pub uuid: String,
    pub enabled: bool,
    #[serde(with = "position")]
    pub position: u64,
    pub description: String,
    pub parameters: String,
    #[serde(deserialize_with = "null_default")]
    pub expressions: Vec<Expressions>,
    pub target: String,
    pub target_parameters: String,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase", default)]
pub struct FwChain {
    pub name: String,
    pub table: String,
    pub family: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub description: String,
    pub priority: String,
    pub r#type: String,
    pub hook: String,
    pub policy: String,
    #[serde(deserialize_with = "null_default")]
    pub rules: Vec<FwRule>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase", default)]
pub struct FwChains {
    /// Deprecated iptables rule.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rule: Option<FwRule>,
    #[serde(deserialize_with = "null_default")]
    pub chains: Vec<FwChain>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase", default)]
pub struct SystemConfig {
    pub enabled: bool,
    pub version: u32,
    #[serde(deserialize_with = "null_default")]
    pub system_rules: Vec<FwChains>,
}

fn null_default<'de, D: Deserializer<'de>, T: Default + Deserialize<'de>>(d: D) -> Result<T, D::Error> {
    Ok(Option::<T>::deserialize(d)?.unwrap_or_default())
}

/// `Position` is a uint64 encoded as a JSON string ("0"), like jsonpb does.
mod position {
    use super::*;

    pub fn serialize<S: Serializer>(v: &u64, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&v.to_string())
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<u64, D::Error> {
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum Pos {
            Num(u64),
            Str(String),
        }
        match Option::<Pos>::deserialize(d)? {
            None => Ok(0),
            Some(Pos::Num(n)) => Ok(n),
            Some(Pos::Str(s)) if s.trim().is_empty() => Ok(0),
            Some(Pos::Str(s)) => s.trim().parse().map_err(serde::de::Error::custom),
        }
    }
}

impl SystemConfig {
    pub fn parse(raw: &str) -> anyhow::Result<SystemConfig> {
        let mut cfg: SystemConfig = serde_json::from_str(raw)?;
        cfg.ensure_uuids();
        Ok(cfg)
    }

    /// Reads the configuration, returning it along with the raw file content.
    pub fn load(path: &str) -> anyhow::Result<(SystemConfig, String)> {
        let raw = std::fs::read_to_string(path)
            .map_err(|e| anyhow::anyhow!("Error reading firewall configuration from disk {}: {}", path, e))?;
        let cfg = SystemConfig::parse(&raw)
            .map_err(|e| anyhow::anyhow!("Error parsing firewall configuration {}: {}", path, e))?;
        Ok((cfg, raw))
    }

    pub fn to_json(&self) -> anyhow::Result<String> {
        Ok(serde_json::to_string_pretty(self)? + "\n")
    }

    /// Rules without UUID get one, so the GUI can address them.
    pub fn ensure_uuids(&mut self) {
        let rules = self
            .system_rules
            .iter_mut()
            .flat_map(|g| g.chains.iter_mut())
            .flat_map(|c| c.rules.iter_mut());
        for rule in rules.filter(|r| r.uuid.is_empty()) {
            rule.uuid = uuid::Uuid::new_v4().to_string();
        }
    }
}

/// Atomically replaces `path` with `content` (mode 0600).
pub fn write(path: &str, content: &str) -> anyhow::Result<()> {
    use std::os::unix::fs::OpenOptionsExt;
    let dst = Path::new(path);
    let name = dst.file_name().and_then(|n| n.to_str()).unwrap_or("system-fw.json");
    let tmp = dst.with_file_name(format!(".{name}.tmp"));
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(&tmp)?;
    f.write_all(content.as_bytes())?;
    f.sync_all()?;
    std::fs::rename(&tmp, dst).map_err(|e| {
        let _ = std::fs::remove_file(&tmp);
        anyhow::anyhow!("writing firewall configuration to disk: {}", e)
    })
}

impl From<&ExprValues> for pb::StatementValues {
    fn from(v: &ExprValues) -> Self {
        pb::StatementValues {
            key: v.key.clone(),
            value: v.value.clone(),
        }
    }
}

impl From<&pb::StatementValues> for ExprValues {
    fn from(v: &pb::StatementValues) -> Self {
        ExprValues {
            key: v.key.clone(),
            value: v.value.clone(),
        }
    }
}

impl From<&Expressions> for pb::Expressions {
    fn from(e: &Expressions) -> Self {
        pb::Expressions {
            statement: e.statement.as_ref().map(|s| pb::Statement {
                op: s.op.clone(),
                name: s.name.clone(),
                values: s.values.iter().map(Into::into).collect(),
            }),
        }
    }
}

impl From<&pb::Expressions> for Expressions {
    fn from(e: &pb::Expressions) -> Self {
        Expressions {
            statement: e.statement.as_ref().map(|s| ExprStatement {
                op: s.op.clone(),
                name: s.name.clone(),
                values: s.values.iter().map(Into::into).collect(),
            }),
        }
    }
}

impl From<&FwRule> for pb::FwRule {
    fn from(r: &FwRule) -> Self {
        pb::FwRule {
            table: r.table.clone(),
            chain: r.chain.clone(),
            uuid: r.uuid.clone(),
            enabled: r.enabled,
            position: r.position,
            description: r.description.clone(),
            parameters: r.parameters.clone(),
            expressions: r.expressions.iter().map(Into::into).collect(),
            target: r.target.clone(),
            target_parameters: r.target_parameters.clone(),
        }
    }
}

impl From<&pb::FwRule> for FwRule {
    fn from(r: &pb::FwRule) -> Self {
        FwRule {
            table: r.table.clone(),
            chain: r.chain.clone(),
            uuid: r.uuid.clone(),
            enabled: r.enabled,
            position: r.position,
            description: r.description.clone(),
            parameters: r.parameters.clone(),
            expressions: r.expressions.iter().map(Into::into).collect(),
            target: r.target.clone(),
            target_parameters: r.target_parameters.clone(),
        }
    }
}

impl From<&FwChain> for pb::FwChain {
    fn from(c: &FwChain) -> Self {
        pb::FwChain {
            name: c.name.clone(),
            table: c.table.clone(),
            family: c.family.clone(),
            priority: c.priority.clone(),
            r#type: c.r#type.clone(),
            hook: c.hook.clone(),
            policy: c.policy.clone(),
            rules: c.rules.iter().map(Into::into).collect(),
        }
    }
}

impl From<&pb::FwChain> for FwChain {
    fn from(c: &pb::FwChain) -> Self {
        FwChain {
            name: c.name.clone(),
            table: c.table.clone(),
            family: c.family.clone(),
            description: String::new(),
            priority: c.priority.clone(),
            r#type: c.r#type.clone(),
            hook: c.hook.clone(),
            policy: c.policy.clone(),
            rules: c.rules.iter().map(Into::into).collect(),
        }
    }
}

impl From<&SystemConfig> for pb::SysFirewall {
    fn from(c: &SystemConfig) -> Self {
        pb::SysFirewall {
            enabled: c.enabled,
            version: c.version,
            system_rules: c
                .system_rules
                .iter()
                .map(|g| pb::FwChains {
                    rule: g.rule.as_ref().map(Into::into),
                    chains: g.chains.iter().map(Into::into).collect(),
                })
                .collect(),
        }
    }
}

impl From<&pb::SysFirewall> for SystemConfig {
    fn from(c: &pb::SysFirewall) -> Self {
        SystemConfig {
            enabled: c.enabled,
            version: c.version,
            system_rules: c
                .system_rules
                .iter()
                .map(|g| FwChains {
                    rule: g.rule.as_ref().map(Into::into),
                    chains: g.chains.iter().map(Into::into).collect(),
                })
                .collect(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SYSTEM_FW: &str = include_str!("../../../../data/system-fw.json");

    #[test]
    fn parse_default_config() {
        let cfg = SystemConfig::parse(SYSTEM_FW).unwrap();
        assert!(cfg.enabled);
        assert_eq!(cfg.version, 1);
        assert_eq!(cfg.system_rules.len(), 2);

        let legacy = cfg.system_rules[0].rule.as_ref().unwrap();
        assert_eq!((legacy.table.as_str(), legacy.chain.as_str()), ("mangle", "OUTPUT"));
        assert_eq!(legacy.parameters, "-p icmp");
        assert_eq!(legacy.target, "ACCEPT");
        assert!(!legacy.enabled);

        let chains = &cfg.system_rules[1].chains;
        assert_eq!(chains.len(), 12);
        let out = chains.iter().find(|c| c.name == "mangle_output").unwrap();
        assert_eq!((out.table.as_str(), out.family.as_str()), ("opensnitch", "inet"));
        assert_eq!(
            (out.r#type.as_str(), out.hook.as_str(), out.policy.as_str()),
            ("mangle", "output", "accept")
        );
        assert_eq!(out.rules.len(), 4);
        let icmp = &out.rules[1];
        assert!(icmp.enabled);
        assert_eq!(icmp.position, 0);
        assert!(!icmp.uuid.is_empty(), "missing UUIDs are generated");
        let st = icmp.expressions[0].statement.as_ref().unwrap();
        assert_eq!(st.name, "icmp");
        assert_eq!(st.values[0].key, "type");
        assert_eq!(st.values[0].value, "echo-request,echo-reply,destination-unreachable");

        let fwd = chains.iter().find(|c| c.name == "mangle_forward").unwrap();
        assert_eq!(fwd.rules[0].uuid, "7d7394e1-100d-4b87-a90a-cd68c46edb0b");
        assert_eq!(fwd.rules[0].target_parameters, "num 0");
    }

    #[test]
    fn position_and_nulls() {
        let raw = r#"{"Enabled": true, "SystemRules": [{"Rule": null, "Chains": [{"Name": "c", "Rules": [
            {"UUID": "a", "Position": "12", "Expressions": null},
            {"UUID": "b", "Position": 3},
            {"UUID": "c", "Position": ""}]}]}]}"#;
        let cfg = SystemConfig::parse(raw).unwrap();
        let rules = &cfg.system_rules[0].chains[0].rules;
        assert_eq!(rules.iter().map(|r| r.position).collect::<Vec<_>>(), [12, 3, 0]);
        assert!(cfg.system_rules[0].rule.is_none());
        assert!(SystemConfig::parse(r#"{"SystemRules": [{"Chains": [{"Rules": [{"Position": "x"}]}]}]}"#).is_err());
    }

    #[test]
    fn json_round_trip() {
        let cfg = SystemConfig::parse(SYSTEM_FW).unwrap();
        let json = cfg.to_json().unwrap();
        assert!(json.contains(r#""Position": "0""#));
        assert!(json.contains(r#""UUID": "7d7394e1-100d-4b87-a90a-cd68c46edb0b""#));
        assert!(json.contains(r#""TargetParameters": "num 0""#));
        assert_eq!(SystemConfig::parse(&json).unwrap(), cfg);
    }

    #[test]
    fn proto_round_trip() {
        let cfg = SystemConfig::parse(SYSTEM_FW).unwrap();
        let pb = pb::SysFirewall::from(&cfg);
        assert!(pb.enabled);
        assert_eq!(pb.version, 1);
        assert_eq!(pb.system_rules[0].rule.as_ref().unwrap().parameters, "-p icmp");
        let chain = &pb.system_rules[1].chains[2];
        assert_eq!((chain.name.as_str(), chain.r#type.as_str()), ("filter_input", "filter"));
        let rule = &chain.rules[0];
        assert_eq!(rule.expressions[0].statement.as_ref().unwrap().values[0].value, "22");
        assert_eq!(SystemConfig::from(&pb), cfg);
    }

    #[test]
    fn atomic_write() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("system-fw.json");
        let path = path.to_str().unwrap();
        write(path, "{}").unwrap();
        write(path, SYSTEM_FW).unwrap();
        assert_eq!(std::fs::read_to_string(path).unwrap(), SYSTEM_FW);
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(std::fs::metadata(path).unwrap().permissions().mode() & 0o777, 0o600);
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 1);
    }
}
