//! Firewall rules (port of `daemon/rule`).

pub mod aliases;
pub mod lists;
pub mod loader;
pub mod operator;

pub use loader::Loader;
pub use operator::Operator;

use crate::conman::Connection;
use sentry_proto::protocol as pb;
use serde::{Deserialize, Serialize};

pub const DEFAULT_PATH: &str = "/etc/opensnitchd/rules";

pub const ALLOW: &str = "allow";
pub const DENY: &str = "deny";
pub const REJECT: &str = "reject";

pub const ONCE: &str = "once";
pub const RESTART: &str = "until restart";
pub const ALWAYS: &str = "always";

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
        Ok(Rule::create(
            &reply.name,
            &reply.description,
            reply.enabled,
            reply.precedence,
            reply.nolog,
            &reply.action,
            &reply.duration,
            operator,
        ))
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
