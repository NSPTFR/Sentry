//! Event bus from the core to the UI layer. Every state change is published
//! as a `(topic, payload)` pair; views refresh the data behind a topic.

use serde_json::Value;
use tokio::sync::broadcast;

pub const TOPIC_STATUS: &str = "status";
pub const TOPIC_NODES: &str = "nodes";
pub const TOPIC_EVENTS: &str = "events";
pub const TOPIC_RULES: &str = "rules";
pub const TOPIC_STATS: &str = "stats";
pub const TOPIC_ALERTS: &str = "alerts";
pub const TOPIC_PROMPT: &str = "prompt";
pub const TOPIC_FIREWALL: &str = "firewall";
pub const TOPIC_SETTINGS: &str = "settings";
/// Output of a running task: payload `{"task": id, "node", "code", "data"}`.
pub const TOPIC_TASK: &str = "task";
/// A reply to a notification sent to a daemon.
pub const TOPIC_REPLY: &str = "reply";

#[derive(Debug, Clone, PartialEq)]
pub struct UiEvent {
    pub topic: String,
    pub payload: Value,
}

#[derive(Clone)]
pub struct Bus {
    tx: broadcast::Sender<UiEvent>,
}

impl Default for Bus {
    fn default() -> Self {
        Bus::new()
    }
}

impl Bus {
    pub fn new() -> Bus {
        Bus {
            tx: broadcast::channel(4096).0,
        }
    }

    pub fn publish(&self, topic: &str, payload: Value) {
        let _ = self.tx.send(UiEvent {
            topic: topic.to_string(),
            payload,
        });
    }

    pub fn subscribe(&self) -> broadcast::Receiver<UiEvent> {
        self.tx.subscribe()
    }
}
