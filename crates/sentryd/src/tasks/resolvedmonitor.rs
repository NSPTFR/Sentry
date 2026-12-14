//! Reports the state of systemd-resolved at regular intervals
//! ([`crate::dns::status`]): its DNS configuration, servers and statistics,
//! and whether the daemon redirects the DNS queries to it and follows what
//! it resolves.

use super::{interval_param, periodic, to_json, Task, TaskContext, TaskFuture};
use serde_json::Value;
use std::time::Duration;

pub const NAME: &str = "resolved-monitor";

pub struct ResolvedMonitor {
    pub interval: Duration,
}

impl ResolvedMonitor {
    /// From the notification data: `{"interval": "5s"}`.
    pub fn from_data(data: &Value) -> anyhow::Result<Self> {
        Ok(ResolvedMonitor {
            interval: interval_param(data)?,
        })
    }
}

impl Task for ResolvedMonitor {
    fn run(self: Box<Self>, ctx: TaskContext) -> TaskFuture {
        Box::pin(async move {
            periodic(&ctx, self.interval, false, || to_json(&crate::dns::status::read())).await;
            crate::debug!("[tasks.ResolvedMonitor] stopped");
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tasks::{from_notification, task_key_for_stop, TaskManager, TaskOutput};
    use serde_json::json;
    use tokio::time::timeout;

    #[test]
    fn config() {
        let m = ResolvedMonitor::from_data(&json!({"interval": "2s"})).unwrap();
        assert_eq!(m.interval, Duration::from_secs(2));
        assert_eq!(
            ResolvedMonitor::from_data(&json!({})).unwrap().interval,
            Duration::from_secs(5)
        );
        assert!(ResolvedMonitor::from_data(&json!({"interval": "-"})).is_err());
        assert_eq!(task_key_for_stop(NAME, &json!({})).unwrap(), NAME);
    }

    #[tokio::test]
    async fn reports_the_state() {
        let (key, task) = from_notification(NAME, &json!({"interval": "50ms"})).unwrap();
        assert_eq!(key, NAME);
        let mgr = TaskManager::new();
        let mut rx = mgr.add_task(key, task, true).unwrap();
        // whether systemd-resolved runs here or not
        let Some(TaskOutput::Data(raw)) = timeout(Duration::from_secs(10), rx.recv()).await.unwrap() else {
            panic!("data expected");
        };
        let v: Value = serde_json::from_str(&raw).unwrap();
        assert!(v["Running"].is_boolean() && v["Errors"].is_object(), "{v}");
        mgr.stop_all();
        timeout(Duration::from_secs(10), async { while rx.recv().await.is_some() {} })
            .await
            .unwrap();
    }
}
