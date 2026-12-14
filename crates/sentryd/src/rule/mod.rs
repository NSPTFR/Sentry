//! Firewall rules (port of `daemon/rule`).

pub mod aliases;
pub mod builtin;
pub mod lists;
pub mod loader;
pub mod operator;

pub use loader::Loader;
pub use operator::Operator;

use crate::conman::Connection;
use sentry_proto::protocol as pb;
use serde::{Deserialize, Serialize};

pub const DEFAULT_PATH: &str = "/etc/sentryd/rules";

pub const ALLOW: &str = "allow";
pub const DENY: &str = "deny";
pub const REJECT: &str = "reject";

pub const ONCE: &str = "once";
pub const RESTART: &str = "until restart";
pub const ALWAYS: &str = "always";

/// Rules are stored as `<name>.json` in the rules directory: a name must be
/// a plain file name, whoever it comes from (the GUI, a rule file).
pub fn check_name(name: &str) -> Result<(), String> {
    let plain = !name.is_empty() && name != "." && name != ".." && name.len() <= 250 && !name.contains(['/', '\0']);
    if plain {
        Ok(())
    } else {
        Err(format!(
            "invalid rule name {name:?}: it cannot be empty, hold a '/' or be longer than 250 bytes"
        ))
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct Rule {
    #[serde(default)]
    pub created: String,
    #[serde(default)]
    pub updated: String,
    pub name: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub action: String,
    #[serde(default)]
    pub duration: String,
    pub operator: Operator,
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub precedence: bool,
    #[serde(default)]
    pub nolog: bool,
}

impl Rule {
    #[allow(clippy::too_many_arguments)]
    pub fn create(
        name: &str,
        description: &str,
        enabled: bool,
        precedence: bool,
        nolog: bool,
        action: &str,
        duration: &str,
        op: Operator,
    ) -> Rule {
        Rule {
            created: crate::core::now_rfc3339(),
            updated: String::new(),
            name: name.to_string(),
            description: description.to_string(),
            action: action.to_string(),
            duration: duration.to_string(),
            operator: op,
            enabled,
            precedence,
            nolog,
        }
    }

    pub fn matches(&self, con: &Connection, has_checksums: bool) -> bool {
        self.operator.matches(con, has_checksums)
    }

    /// A rule whose duration is a time span ("5m", "1h", ...).
    pub fn is_temporary(&self) -> bool {
        self.duration != RESTART && self.duration != ALWAYS && self.duration != ONCE
    }

    pub fn deserialize(reply: &pb::Rule) -> Result<Rule, String> {
        let op = reply.operator.as_ref().ok_or("invalid operator")?;
        let mut operator = Operator::new(&op.r#type, op.sensitive, &op.operand, &op.data);
        if op.r#type == operator::LIST {
            operator.data.clear();
            operator.list = op
                .list
                .iter()
                .map(|o| Operator::new(&o.r#type, o.sensitive, &o.operand, &o.data))
                .collect();
        }
        let mut rule = Rule::create(
            &reply.name,
            &reply.description,
            reply.enabled,
            reply.precedence,
            reply.nolog,
            &reply.action,
            &reply.duration,
            operator,
        );
        // A rule the GUI changes, enables or disables comes back with the
        // creation date it was sent with: it is not a new rule. (A temporary
        // one starts again when it changes, and its date is the time it
        // counts from: the GUI works out what is left of it from there.)
        let created =
            chrono::DateTime::from_timestamp(reply.created, 0).filter(|_| reply.created > 0 && !rule.is_temporary());
        if let Some(created) = created {
            rule.created = created
                .with_timezone(&chrono::Local)
                .to_rfc3339_opts(chrono::SecondsFormat::Secs, false);
        }
        Ok(rule)
    }

    pub fn serialize(&self) -> pb::Rule {
        let created = chrono::DateTime::parse_from_rfc3339(&self.created)
            .map(|d| d.timestamp())
            .unwrap_or_else(|_| chrono::Utc::now().timestamp());
        let op = &self.operator;
        let mut pop = pb::Operator {
            r#type: op.op_type.clone(),
            operand: op.operand.clone(),
            data: op.data.clone(),
            sensitive: op.sensitive,
            list: Vec::new(),
        };
        if op.op_type == operator::LIST {
            pop.data.clear();
            pop.list = op
                .list
                .iter()
                .map(|o| pb::Operator {
                    r#type: o.op_type.clone(),
                    operand: o.operand.clone(),
                    data: o.data.clone(),
                    sensitive: o.sensitive,
                    list: Vec::new(),
                })
                .collect();
        }
        pb::Rule {
            created,
            name: self.name.clone(),
            description: self.description.clone(),
            enabled: self.enabled,
            precedence: self.precedence,
            nolog: self.nolog,
            action: self.action.clone(),
            duration: self.duration.clone(),
            operator: Some(pop),
        }
    }
}

impl std::fmt::Display for Rule {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "[{}] {}: if({}){{ {} {} }}",
            if self.enabled { "Enabled" } else { "Disabled" },
            self.name,
            self.operator,
            self.action,
            self.duration
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_are_plain_file_names() {
        for ok in ["allow-curl", "000 allow localhost", "a.b", ".hidden", "ünï"] {
            assert!(check_name(ok).is_ok(), "{ok}");
        }
        let long = "x".repeat(251);
        for bad in [
            "",
            ".",
            "..",
            "../escaped",
            "/etc/cron.d/x",
            "a/b",
            "a\0b",
            long.as_str(),
        ] {
            assert!(check_name(bad).is_err(), "{bad:?}");
        }
    }

    /// Changing, enabling or disabling a rule from the GUI keeps its
    /// creation date.
    #[test]
    fn creation_date_survives_the_gui() {
        let mut r = Rule::create(
            "r",
            "",
            true,
            false,
            false,
            ALLOW,
            ALWAYS,
            Operator::new("simple", false, "dest.port", "1"),
        );
        r.created = "2020-01-02T03:04:05+00:00".into();
        let sent = r.serialize();
        assert_eq!(sent.created, 1577934245);
        let back = Rule::deserialize(&sent).unwrap();
        assert_eq!(back.serialize().created, sent.created);
        // a rule without a date (new, from the GUI) is created now
        let new = Rule::deserialize(&pb::Rule {
            created: 0,
            ..sent.clone()
        })
        .unwrap();
        assert!(new.serialize().created > 1_700_000_000);
        // so is a temporary rule: its time starts again
        let temporary = Rule::deserialize(&pb::Rule {
            duration: "5m".into(),
            ..sent
        })
        .unwrap();
        assert!(temporary.serialize().created > 1_700_000_000);
    }
}
