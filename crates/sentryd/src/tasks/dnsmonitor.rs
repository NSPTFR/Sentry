//! Reports the names the system's resolvers answered at regular intervals
//! ([`crate::dns::names`]): those resolved, and those the server blocks.

use super::{interval_param, periodic, to_json, Task, TaskContext, TaskFuture};
use serde_json::Value;
use std::time::Duration;

pub const NAME: &str = "dns-monitor";

pub struct DnsMonitor {
    pub interval: Duration,
}

impl DnsMonitor {
    /// From the notification data: `{"interval": "5s"}`.
    pub fn from_data(data: &Value) -> anyhow::Result<Self> {
        Ok(DnsMonitor {
            interval: interval_param(data)?,
        })
    }
}

impl Task for DnsMonitor {
    fn run(self: Box<Self>, ctx: TaskContext) -> TaskFuture {
        Box::pin(async move {
            periodic(&ctx, self.interval, false, || to_json(&crate::dns::names::snapshot())).await;
            crate::debug!("[tasks.DnsMonitor] stopped");
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dns::names::{self, Outcome};
    use crate::tasks::{from_notification, task_key_for_stop, TaskManager, TaskOutput};
    use serde_json::json;
    use tokio::time::timeout;

    #[test]
    fn config() {
        let m = DnsMonitor::from_data(&json!({"interval": "2s"})).unwrap();
        assert_eq!(m.interval, Duration::from_secs(2));
        assert_eq!(
            DnsMonitor::from_data(&json!({})).unwrap().interval,
            Duration::from_secs(5)
        );
        assert!(DnsMonitor::from_data(&json!({"interval": "-"})).is_err());
        assert_eq!(task_key_for_stop(NAME, &json!({})).unwrap(), NAME);
    }

    #[tokio::test]
    async fn reports_the_names() {
        let blocked = Outcome {
            name: "ads.task.test".into(),
            addresses: vec!["0.0.0.0".parse().unwrap()],
        };
        names::record(&blocked, None);
        let (key, task) = from_notification(NAME, &json!({"interval": "50ms"})).unwrap();
        assert_eq!(key, NAME);
        let mgr = TaskManager::new();
        let mut rx = mgr.add_task(key, task, true).unwrap();
        let Some(TaskOutput::Data(raw)) = timeout(Duration::from_secs(10), rx.recv()).await.unwrap() else {
            panic!("data expected");
        };
        let v: Value = serde_json::from_str(&raw).unwrap();
        assert!(v["Following"].is_boolean(), "{v}");
        let name = v["Names"]
            .as_array()
            .unwrap()
            .iter()
            .find(|n| n["Name"] == "ads.task.test")
            .cloned()
            .unwrap_or_else(|| panic!("{v}"));
        assert_eq!(name["State"], "blocked");
        assert_eq!(name["Blocked"], 1);
        assert_eq!(name["Resolved"], 0);
        assert!(name["Last"].as_u64().unwrap() > 0 && name["Addresses"].as_array().unwrap().is_empty());
        mgr.stop_all();
        timeout(Duration::from_secs(10), async { while rx.recv().await.is_some() {} })
            .await
            .unwrap();
    }
}
