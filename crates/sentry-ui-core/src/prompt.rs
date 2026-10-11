//! Pending AskRule requests ("prompts"). Daemons block on AskRule until the
//! user answers; requests are queued and shown one at a time. The countdown
//! of a prompt starts when it reaches the head of the queue; when it expires
//! (or popups are disabled) the default answer from the settings is used.

use crate::bus::{self, Bus};
use crate::desktop::{self, AppInfo};
use crate::nodes::Nodes;
use crate::rulebuilder::{self, Answer};
use crate::settings::Settings;
use crate::users;
use parking_lot::{Mutex, RwLock};
use sentry_proto::protocol as pb;
use serde_json::{json, Value};
use std::collections::VecDeque;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::oneshot;

/// Daemons give up on AskRule after 120s; answer before that.
pub const MAX_WAIT: Duration = Duration::from_secs(110);

pub struct Request {
    pub id: u64,
    pub node: String,
    pub conn: pb::Connection,
    pub app: AppInfo,
    pub user: String,
    pub received: chrono::DateTime<chrono::Local>,
    shown_at: Option<Instant>,
    paused: bool,
    reply: Option<oneshot::Sender<pb::Rule>>,
}

impl Request {
    pub fn to_json(&self, settings: &Settings, queued: usize) -> Value {
        let timeout = settings.prompt.timeout_secs as u64;
        let remaining = match (timeout, self.shown_at) {
            (0, _) => 0,
            _ if self.paused => 0,
            (t, Some(s)) => t.saturating_sub(s.elapsed().as_secs()),
            (t, None) => t,
        };
        let local = self.node.starts_with("unix");
        json!({
            "id": self.id,
            "node": self.node,
            "received": self.received.format("%Y-%m-%d %H:%M:%S").to_string(),
            "queued": queued,
            "timeout": timeout,
            "remaining": remaining,
            "paused": self.paused,
            "local": local,
            "user": if local { self.user.clone() } else { String::new() },
            "app": self.app,
            "connection": rulebuilder::connection_to_json(&self.conn),
            "targets": rulebuilder::targets(&self.conn),
            "ipTargets": rulebuilder::ip_targets(&self.conn),
            "defaults": rulebuilder::default_answer(&settings.prompt, &self.conn),
        })
    }
}

#[derive(Clone)]
pub struct Prompts {
    nodes: Nodes,
    queue: Arc<Mutex<VecDeque<Request>>>,
    settings: Arc<RwLock<Settings>>,
    bus: Bus,
    next_id: Arc<AtomicU64>,
}

impl Prompts {
    pub fn new(settings: Arc<RwLock<Settings>>, bus: Bus, nodes: Nodes) -> Prompts {
        Prompts {
            nodes,
            queue: Arc::new(Mutex::new(VecDeque::new())),
            settings,
            bus,
            next_id: Arc::new(AtomicU64::new(1)),
        }
    }

    fn changed(&self) {
        self.bus.publish(bus::TOPIC_PROMPT, json!({"pending": self.pending()}));
    }

    pub fn pending(&self) -> usize {
        self.queue.lock().len()
    }

    /// Marks the head of the queue as shown (starting its countdown).
    fn mark_head_shown(q: &mut VecDeque<Request>) {
        if let Some(h) = q.front_mut() {
            h.shown_at.get_or_insert_with(Instant::now);
        }
    }

    /// The prompt to show, if any.
    pub fn current(&self) -> Option<Value> {
        let mut q = self.queue.lock();
        Self::mark_head_shown(&mut q);
        let s = self.settings.read();
        let n = q.len();
        q.front().map(|r| r.to_json(&s, n.saturating_sub(1)))
    }

    /// Called by the AskRule handler; resolves with the rule to apply.
    pub async fn ask(&self, node: &str, conn: pb::Connection) -> pb::Rule {
        let prompt_settings = self.settings.read().prompt.clone();
        if prompt_settings.disable_popups {
            let ans = rulebuilder::default_answer(&prompt_settings, &conn);
            let rule = self.build(node, &conn, &ans);
            self.on_decided(node, &conn, &rule, true);
            return rule;
        }
        let (tx, mut rx) = oneshot::channel();
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let app = desktop::app_info(&conn.process_path);
        let user = users::name(conn.user_id);
        let started = Instant::now();
        {
            let mut q = self.queue.lock();
            q.push_back(Request {
                id,
                node: node.to_string(),
                conn: conn.clone(),
                app,
                user,
                received: chrono::Local::now(),
                shown_at: None,
                paused: false,
                reply: Some(tx),
            });
            Self::mark_head_shown(&mut q);
        }
        self.changed();

        let mut tick = tokio::time::interval(Duration::from_millis(250));
        loop {
            tokio::select! {
                r = &mut rx => {
                    if let Ok(rule) = r {
                        return rule;
                    }
                    break;
                }
                _ = tick.tick() => {
                    let timeout = self.settings.read().prompt.timeout_secs as u64;
                    let expired = {
                        let q = self.queue.lock();
                        let req = q.iter().find(|r| r.id == id);
                        let shown = req.and_then(|r| (!r.paused).then_some(r.shown_at).flatten());
                        let by_user_timeout = timeout > 0 && shown.is_some_and(|s| s.elapsed() >= Duration::from_secs(timeout));
                        by_user_timeout || started.elapsed() >= MAX_WAIT
                    };
                    if expired {
                        break;
                    }
                }
            }
        }
        // Timed out (or the request vanished): apply the defaults.
        self.remove(id);
        let ans = rulebuilder::default_answer(&self.settings.read().prompt, &conn);
        let rule = self.build(node, &conn, &ans);
        self.on_decided(node, &conn, &rule, true);
        rule
    }

    fn build(&self, node: &str, conn: &pb::Connection, ans: &Answer) -> pb::Rule {
        let existing = self.nodes.get(node).map(|n| n.rules).unwrap_or_default();
        rulebuilder::build(conn, ans, &existing)
    }

    /// Records the rule on the node (the daemon adds it too) and notifies
    /// the UI when the decision was automatic.
    fn on_decided(&self, node: &str, conn: &pb::Connection, rule: &pb::Rule, automatic: bool) {
        if rule.duration != "once" {
            let r = rule.clone();
            self.nodes.update(node, |n| {
                n.rules.insert(r.name.clone(), r);
            });
            self.bus.publish(bus::TOPIC_RULES, json!({"node": node}));
            if let Some(secs) = rulebuilder::duration_secs(&rule.duration) {
                let (nodes, bus, node, rule) = (self.nodes.clone(), self.bus.clone(), node.to_string(), rule.clone());
                tokio::spawn(async move {
                    tokio::time::sleep(Duration::from_secs(secs)).await;
                    let mut expired = false;
                    nodes.update(&node, |n| {
                        if n.rules.get(&rule.name).is_some_and(|r| r.created == rule.created) {
                            n.rules.remove(&rule.name);
                            expired = true;
                        }
                    });
                    if expired {
                        bus.publish(bus::TOPIC_RULES, json!({"node": node}));
                    }
                });
            }
        }
        if automatic {
            let target = if conn.dst_host.is_empty() {
                &conn.dst_ip
            } else {
                &conn.dst_host
            };
            let title = if conn.process_path.is_empty() {
                format!("{target}:{} ({})", conn.dst_port, conn.protocol)
            } else {
                conn.process_path.clone()
            };
            let (template, hostname) = {
                let s = self.settings.read();
                (
                    s.ui.missed_prompt_template.clone(),
                    self.nodes.get(node).map(|n| n.name).unwrap_or_default(),
                )
            };
            self.bus.publish(
                "prompt-timeout",
                json!({
                    "node": node,
                    "title": title,
                    "body": missed_prompt_text(&template, node, &hostname, conn, rule),
                    "rule": rulebuilder::rule_to_json(rule),
                }),
            );
        }
    }

    /// Stops the countdown of prompt `id` (the user is interacting).
    pub fn pause(&self, id: u64) {
        if let Some(r) = self.queue.lock().iter_mut().find(|r| r.id == id) {
            r.paused = true;
        }
        self.changed();
    }

    fn remove(&self, id: u64) -> Option<Request> {
        let r = {
            let mut q = self.queue.lock();
            let pos = q.iter().position(|r| r.id == id)?;
            let r = q.remove(pos);
            Self::mark_head_shown(&mut q);
            r
        };
        self.changed();
        r
    }

    /// The rule an answer would produce, for previews.
    pub fn preview(&self, id: u64, ans: &Answer) -> Option<pb::Rule> {
        let q = self.queue.lock();
        let (node, conn) = q
            .iter()
            .find(|r| r.id == id)
            .map(|r| (r.node.clone(), r.conn.clone()))?;
        drop(q);
        Some(self.build(&node, &conn, ans))
    }

    /// Answers prompt `id`; returns the rule sent to the daemon.
    pub fn answer(&self, id: u64, ans: &Answer) -> anyhow::Result<pb::Rule> {
        let mut req = self
            .remove(id)
            .ok_or_else(|| anyhow::anyhow!("prompt {id} is no longer pending"))?;
        let rule = self.build(&req.node, &req.conn, ans);
        if let Some(tx) = req.reply.take() {
            tx.send(rule.clone())
                .map_err(|_| anyhow::anyhow!("the daemon stopped waiting for an answer"))?;
        }
        self.on_decided(&req.node, &req.conn, &rule, false);
        Ok(rule)
    }
}

/// Fills the missed-prompt notification template.
pub fn missed_prompt_text(template: &str, node: &str, hostname: &str, c: &pb::Connection, rule: &pb::Rule) -> String {
    let node_text = if node.starts_with("unix") {
        String::new()
    } else {
        format!("on node {node}")
    };
    if template.is_empty() {
        return format!(
            "{} action applied {node_text}\nProcess: {}",
            rule.action,
            c.process_args.join(" ")
        );
    }
    let vars = [
        ("%conn.srcport%", c.src_port.to_string()),
        ("%conn.srcip%", c.src_ip.clone()),
        ("%conn.dsthost%", c.dst_host.clone()),
        ("%conn.dstip%", c.dst_ip.clone()),
        ("%conn.dstport%", c.dst_port.to_string()),
        ("%conn.proto%", c.protocol.clone()),
        ("%conn.process_cwd%", c.process_cwd.clone()),
        ("%conn.process_args%", c.process_args.join(" ")),
        ("%conn.process%", c.process_path.clone()),
        ("%rule.action%", rule.action.clone()),
        ("%conn.action%", rule.action.clone()),
        ("%node.addr%", node_text),
        ("%node.hostname%", hostname.to_string()),
    ];
    vars.iter().fold(template.to_string(), |acc, (k, v)| acc.replace(k, v))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn template() {
        let c = pb::Connection {
            process_args: vec!["curl".into(), "x".into()],
            dst_port: 443,
            ..Default::default()
        };
        let r = pb::Rule {
            action: "deny".into(),
            ..Default::default()
        };
        let t = crate::settings::DEFAULT_MISSED_PROMPT_TEMPLATE;
        assert_eq!(
            missed_prompt_text(t, "unix:/local", "h", &c, &r),
            "deny action applied \nCommand line: curl x"
        );
        assert_eq!(
            missed_prompt_text(t, "ipv4:10.0.0.2", "h", &c, &r),
            "deny action applied on node ipv4:10.0.0.2\nCommand line: curl x"
        );
        assert_eq!(
            missed_prompt_text("%conn.dstport% %node.hostname%", "n", "h", &c, &r),
            "443 h"
        );
    }
}
