//! Reports the resources of the node (memory, swap, load, uptime) at regular
//! intervals (port of `tasks/nodemonitor`), as upstream's JSON-serialized
//! `syscall.Sysinfo_t`.

use super::{interval_param, periodic, str_param, to_json, Task, TaskContext, TaskFuture};
use serde::Serialize;
use serde_json::Value;
use std::time::Duration;

pub const NAME: &str = "node-monitor";

pub fn key(node: &str) -> String {
    format!("{NAME}-{node}")
}

/// `sysinfo(2)`. Memory sizes are in `Unit` bytes, loads are scaled by 65536.
#[derive(Debug, Serialize)]
#[serde(rename_all = "PascalCase")]
pub struct NodeStats {
    pub uptime: i64,
    pub loads: [u64; 3],
    pub totalram: u64,
    pub freeram: u64,
    pub sharedram: u64,
    pub bufferram: u64,
    pub totalswap: u64,
    pub freeswap: u64,
    pub procs: u16,
    pub totalhigh: u64,
    pub freehigh: u64,
    pub unit: u32,
}

impl NodeStats {
    pub fn read() -> std::io::Result<NodeStats> {
        // SAFETY: sysinfo only writes to the zero-initialized struct we own.
        let mut si: libc::sysinfo = unsafe { std::mem::zeroed() };
        if unsafe { libc::sysinfo(&mut si) } != 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(NodeStats {
            uptime: si.uptime as i64,
            loads: [si.loads[0] as u64, si.loads[1] as u64, si.loads[2] as u64],
            totalram: si.totalram as u64,
            freeram: si.freeram as u64,
            sharedram: si.sharedram as u64,
            bufferram: si.bufferram as u64,
            totalswap: si.totalswap as u64,
            freeswap: si.freeswap as u64,
            procs: si.procs,
            totalhigh: si.totalhigh as u64,
            freehigh: si.freehigh as u64,
            unit: si.mem_unit,
        })
    }
}

pub struct NodeMonitor {
    pub node: String,
    pub interval: Duration,
}

impl NodeMonitor {
    /// From the notification data: `{"node": "unix:/tmp/sentry-ui.sock", "interval": "5s"}`.
    pub fn from_data(data: &Value) -> anyhow::Result<Self> {
        let node = str_param(data, "node")
            .filter(|n| !n.is_empty())
            .ok_or_else(|| anyhow::anyhow!("[nodemon] node expected: {data}"))?;
        Ok(NodeMonitor {
            node,
            interval: interval_param(data)?,
        })
    }

    pub fn key(&self) -> String {
        key(&self.node)
    }
}

impl Task for NodeMonitor {
    fn run(self: Box<Self>, ctx: TaskContext) -> TaskFuture {
        Box::pin(async move {
            periodic(&ctx, self.interval, false, || {
                NodeStats::read().map_err(|e| e.to_string()).and_then(|s| to_json(&s))
            })
            .await;
            crate::debug!("[tasks.NodeMonitor] stopped ({})", self.node);
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tasks::{from_notification, TaskManager, TaskOutput};
    use serde_json::json;
    use tokio::time::timeout;

    #[test]
    fn config() {
        let m = NodeMonitor::from_data(&json!({"node": "unix:/tmp/sentry-ui.sock", "interval": "1s"})).unwrap();
        assert_eq!(m.key(), "node-monitor-unix:/tmp/sentry-ui.sock");
        assert_eq!(m.interval, Duration::from_secs(1));
        assert_eq!(
            NodeMonitor::from_data(&json!({"node": "n"})).unwrap().interval,
            Duration::from_secs(5)
        );
        assert!(NodeMonitor::from_data(&json!({"interval": "5s"})).is_err());
        assert!(NodeMonitor::from_data(&json!({"node": "n", "interval": "-"})).is_err());
    }

    #[tokio::test]
    async fn reports_stats() {
        let (key, task) = from_notification(NAME, &json!({"node": "local", "interval": "50ms"})).unwrap();
        assert_eq!(key, "node-monitor-local");
        let mgr = TaskManager::new();
        let mut rx = mgr.add_task(key.clone(), task, true).unwrap();
        for _ in 0..2 {
            let Some(TaskOutput::Data(raw)) = timeout(Duration::from_secs(5), rx.recv()).await.unwrap() else {
                panic!("data expected");
            };
            let v: Value = serde_json::from_str(&raw).unwrap();
            for k in [
                "Uptime",
                "Totalram",
                "Freeram",
                "Sharedram",
                "Bufferram",
                "Totalswap",
                "Freeswap",
                "Procs",
                "Unit",
            ] {
                assert!(v[k].is_number(), "missing key {k}");
            }
            assert_eq!(v["Loads"].as_array().unwrap().len(), 3);
            assert!(v["Totalram"].as_u64().unwrap() > 0);
            assert!(v["Procs"].as_u64().unwrap() > 0);
        }
        mgr.stop_all();
        timeout(Duration::from_secs(5), async { while rx.recv().await.is_some() {} })
            .await
            .unwrap();
    }
}
