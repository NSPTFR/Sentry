//! Pending AskRule requests ("prompts"). Daemons block on AskRule until the
//! user answers; requests are queued and shown one at a time. The countdown
//! of a prompt starts when it reaches the head of the queue; when it expires
//! (or popups are disabled) the default answer from the settings is used.

use crate::bus::{self, Bus};
use crate::desktop::{self, AppInfo};
use crate::nodes::{self, Nodes};
use crate::rulebuilder::{self, Answer};
use crate::settings::Settings;
use crate::users;
use parking_lot::{Mutex, RwLock};
use sentry_proto::protocol as pb;
use serde_json::{json, Value};
use std::collections::{BTreeMap, VecDeque};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::oneshot;

/// Daemons give up on AskRule after 120s; answer before that.
pub const MAX_WAIT: Duration = Duration::from_secs(110);

/// Whether `c` is invisible or moves text around when displayed: control
/// characters (Cc), format characters (Cf: bidi overrides and isolates,
/// zero-width characters, tags...) and the line and paragraph separators.
fn is_hidden_char(c: char) -> bool {
    c.is_control()
        || matches!(
            c as u32,
            0xAD | 0x600..=0x605
                | 0x61C
                | 0x6DD
                | 0x70F
                | 0x890..=0x891
                | 0x8E2
                | 0x180E
                | 0x200B..=0x200F
                | 0x2028..=0x202E
                | 0x2060..=0x2064
                | 0x2066..=0x206F
                | 0xFEFF
                | 0xFFF9..=0xFFFB
                | 0x110BD
                | 0x110CD
                | 0x13430..=0x1343F
                | 0x1BCA0..=0x1BCA3
                | 0x1D173..=0x1D17A
                | 0xE0001
                | 0xE0020..=0xE007F
        )
}

/// `s` for display in the prompt: characters that would hide or reorder
/// text (e.g. U+202E RIGHT-TO-LEFT OVERRIDE in a file name, or a newline in
/// an argument) are shown as `‹U+202E›`, so a process cannot make the
/// prompt show something else than what the rule matches. (Upstream
/// deletes them; a visible mark also tells the user something is odd.)
pub fn display_safe(s: &str) -> String {
    if !s.chars().any(is_hidden_char) {
        return s.to_string();
    }
    s.chars()
        .map(|c| {
            if is_hidden_char(c) {
                format!("\u{2039}U+{:04X}\u{203A}", c as u32)
            } else {
                c.to_string()
            }
        })
        .collect()
}

/// The connection with every text made [`display_safe`].
fn display_connection(c: &pb::Connection) -> pb::Connection {
    let d = |s: &String| display_safe(s);
    let mut c = c.clone();
    for s in [
        &mut c.protocol,
        &mut c.src_ip,
        &mut c.dst_ip,
        &mut c.dst_host,
        &mut c.process_path,
        &mut c.process_cwd,
    ] {
        *s = d(s);
    }
    c.process_args = c.process_args.iter().map(d).collect();
    c.process_env = c.process_env.iter().map(|(k, v)| (d(k), d(v))).collect();
    c.process_checksums = c.process_checksums.iter().map(|(k, v)| (k.clone(), d(v))).collect();
    for t in &mut c.process_tree {
        t.key = d(&t.key);
    }
    c
}

pub struct Request {
    pub id: u64,
    pub node: String,
    pub conn: pb::Connection,
    pub app: AppInfo,
    pub user: String,
    pub received: chrono::DateTime<chrono::Local>,
    /// When the daemon asked: it stops waiting [`MAX_WAIT`] later.
    asked: Instant,
    shown_at: Option<Instant>,
    paused: bool,
    /// The last answer previewed by the window: the choices on screen,
    /// applied (with the default action) when the prompt times out.
    previewed: Option<Answer>,
    reply: Option<oneshot::Sender<pb::Rule>>,
}

impl Request {
    pub fn to_json(&self, settings: &Settings, queued: usize, rules: &BTreeMap<String, pb::Rule>) -> Value {
        let timeout = settings.prompt.timeout_secs as u64;
        // Seconds before the core answers anyway (the daemon's own limit).
        let deadline = MAX_WAIT.saturating_sub(self.asked.elapsed()).as_secs();
        let remaining = match (timeout, self.shown_at) {
            (0, _) => 0,
            _ if self.paused => 0,
            (t, Some(s)) => t.saturating_sub(s.elapsed().as_secs()),
            (t, None) => t,
        }
        .min(deadline);
        let local = nodes::is_local(&self.node);
        let display_targets = |mut v: Vec<rulebuilder::Target>| {
            for t in &mut v {
                t.label = display_safe(&t.label);
            }
            v
        };
        let mut app = self.app.clone();
        app.name = display_safe(&app.name);
        let mismatches: Vec<Value> = rulebuilder::checksum_mismatches(&self.conn, rules)
            .into_iter()
            .map(|m| {
                json!({
                    "name": m.name,
                    "expected": m.expected,
                    "rule": rulebuilder::rule_to_json(&m.updated),
                })
            })
            .collect();
        json!({
            "id": self.id,
            "node": self.node,
            "received": self.received.format("%Y-%m-%d %H:%M:%S").to_string(),
            "queued": queued,
            "timeout": timeout,
            "remaining": remaining,
            "deadline": deadline,
            "paused": self.paused,
            "local": local,
            "user": if local { display_safe(&self.user) } else { String::new() },
            "app": app,
            "connection": rulebuilder::connection_to_json(&self.conn),
            "display": rulebuilder::connection_to_json(&display_connection(&self.conn)),
            "targets": display_targets(rulebuilder::targets(&self.conn)),
            "ipTargets": display_targets(rulebuilder::ip_targets(&self.conn)),
            "defaults": rulebuilder::default_answer(&settings.prompt, &self.conn),
            "checksumMismatch": mismatches,
        })
    }
}

/// Removes prompt `id` when dropped: also when the AskRule call is
/// cancelled (daemon restarted or gone, link down, its own deadline), which
/// drops the future waiting for the answer.
struct Cleanup<'a>(&'a Prompts, u64);

impl Drop for Cleanup<'_> {
    fn drop(&mut self) {
        self.0.remove(self.1);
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
        let mut q = self.queue.lock();
        Self::prune(&mut q);
        q.len()
    }

    /// Drops the requests nobody waits for any more (a safety net: a
    /// cancelled request removes itself, see [`Cleanup`]). True when some
    /// were dropped.
    fn prune(q: &mut VecDeque<Request>) -> bool {
        let before = q.len();
        q.retain(|r| r.reply.as_ref().is_none_or(|tx| !tx.is_closed()));
        Self::mark_head_shown(q);
        q.len() != before
    }

    /// Marks the head of the queue as shown (starting its countdown).
    fn mark_head_shown(q: &mut VecDeque<Request>) {
        if let Some(h) = q.front_mut() {
            h.shown_at.get_or_insert_with(Instant::now);
        }
    }

    /// The prompt to show, if any.
    pub fn current(&self) -> Option<Value> {
        let (pruned, node) = {
            let mut q = self.queue.lock();
            (Self::prune(&mut q), q.front().map(|r| r.node.clone()))
        };
        if pruned {
            self.changed();
        }
        let rules = node
            .and_then(|n| self.nodes.get(&n))
            .map(|n| n.rules)
            .unwrap_or_default();
        let q = self.queue.lock();
        let s = self.settings.read();
        let n = q.len();
        q.front().map(|r| r.to_json(&s, n.saturating_sub(1), &rules))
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
                asked: started,
                shown_at: None,
                paused: false,
                previewed: None,
                reply: Some(tx),
            });
            Self::mark_head_shown(&mut q);
        }
        let _cleanup = Cleanup(self, id);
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
        // Timed out (or the request vanished): the default action, with the
        // choices the window showed last, else the default ones.
        let previewed = self.remove(id).and_then(|r| r.previewed);
        let prompt_settings = self.settings.read().prompt.clone();
        let mut ans = previewed.unwrap_or_else(|| rulebuilder::default_answer(&prompt_settings, &conn));
        ans.action = prompt_settings.default_action;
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
            let title = display_safe(&if conn.process_path.is_empty() {
                format!("{target}:{} ({})", conn.dst_port, conn.protocol)
            } else {
                conn.process_path.clone()
            });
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
                    "body": missed_prompt_text(&template, node, nodes::is_local(node), &hostname, conn, rule),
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

    /// The rule an answer would produce, for previews. The answer is kept:
    /// it is what the window shows, applied if the prompt times out.
    pub fn preview(&self, id: u64, ans: &Answer) -> Option<pb::Rule> {
        let mut q = self.queue.lock();
        let r = q.iter_mut().find(|r| r.id == id)?;
        r.previewed = Some(ans.clone());
        let (node, conn) = (r.node.clone(), r.conn.clone());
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
            if tx.send(rule.clone()).is_err() {
                // Also told outside the (often hidden) main window.
                self.bus.publish(
                    "warning",
                    json!({"title": "Answer not applied", "body": format!(
                        "The daemon stopped waiting for an answer about {}: the rule \"{}\" was not applied.",
                        display_safe(&req.conn.process_path), rule.name)}),
                );
                anyhow::bail!("the daemon stopped waiting for an answer");
            }
        }
        self.on_decided(&req.node, &req.conn, &rule, false);
        Ok(rule)
    }
}

/// Fills the missed-prompt notification template (`local`: the node is
/// this host, see [`nodes::is_local`]). Values are [`display_safe`].
pub fn missed_prompt_text(
    template: &str,
    node: &str,
    local: bool,
    hostname: &str,
    c: &pb::Connection,
    rule: &pb::Rule,
) -> String {
    let node_text = if local {
        String::new()
    } else {
        format!("on node {node}")
    };
    if template.is_empty() {
        return format!(
            "{} action applied {node_text}\nProcess: {}",
            rule.action,
            display_safe(&c.process_args.join(" "))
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
    vars.iter()
        .fold(template.to_string(), |acc, (k, v)| acc.replace(k, &display_safe(v)))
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
            missed_prompt_text(t, "unix:/local", true, "h", &c, &r),
            "deny action applied \nCommand line: curl x"
        );
        assert_eq!(
            missed_prompt_text(t, "ipv4:10.0.0.2", false, "h", &c, &r),
            "deny action applied on node ipv4:10.0.0.2\nCommand line: curl x"
        );
        assert_eq!(
            missed_prompt_text("%conn.dstport% %node.hostname%", "n", false, "h", &c, &r),
            "443 h"
        );
        let c = pb::Connection {
            process_args: vec!["x\n/usr/bin/firefox".into()],
            ..c
        };
        assert_eq!(
            missed_prompt_text("%conn.process_args%", "n", true, "h", &c, &r),
            "x\u{2039}U+000A\u{203A}/usr/bin/firefox"
        );
    }

    #[test]
    fn hidden_characters_are_shown() {
        assert_eq!(display_safe("/usr/bin/curl --x"), "/usr/bin/curl --x");
        assert_eq!(
            display_safe("/tmp/\u{202E}exe.hsab"),
            "/tmp/\u{2039}U+202E\u{203A}exe.hsab"
        );
        assert_eq!(
            display_safe("a\u{200B}b\tc"),
            "a\u{2039}U+200B\u{203A}b\u{2039}U+0009\u{203A}c"
        );
        assert_eq!(display_safe("tag\u{E0041}"), "tag\u{2039}U+E0041\u{203A}");
        // printable non-ASCII text is kept
        assert_eq!(display_safe("café 日本 עברית"), "café 日本 עברית");
        let c = display_connection(&pb::Connection {
            process_path: "/x/\u{2066}y".into(),
            process_args: vec!["a\rb".into()],
            process_env: [("K\u{0}".to_string(), "v\u{2029}".to_string())].into(),
            process_tree: vec![pb::StringInt {
                key: "/p\u{200F}".into(),
                value: 1,
            }],
            ..Default::default()
        });
        assert_eq!(c.process_path, "/x/\u{2039}U+2066\u{203A}y");
        assert_eq!(c.process_args, vec!["a\u{2039}U+000D\u{203A}b"]);
        assert_eq!(c.process_env["K\u{2039}U+0000\u{203A}"], "v\u{2039}U+2029\u{203A}");
        assert_eq!(c.process_tree[0].key, "/p\u{2039}U+200F\u{203A}");
    }
}
