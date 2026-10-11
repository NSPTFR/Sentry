//! Example task reporting its interval at regular intervals (port of
//! `tasks/looptask`). Loaded from the tasks file as type `looper`.

use super::{interval_str, parse_interval, Task, TaskContext, TaskFuture};
use serde_json::Value;
use std::time::Duration;

pub const NAME: &str = "looper";

pub struct Looper {
    pub interval: String,
    period: Duration,
}

impl Looper {
    /// From the task data: `{"interval": "5s"}`.
    pub fn from_data(data: &Value) -> anyhow::Result<Self> {
        let interval = interval_str(data);
        Ok(Looper {
            period: parse_interval(&interval)?,
            interval,
        })
    }
}

impl Task for Looper {
    fn run(self: Box<Self>, ctx: TaskContext) -> TaskFuture {
        Box::pin(async move {
            let start = tokio::time::Instant::now() + self.period;
            let mut ticker = tokio::time::interval_at(start, self.period);
            while ctx.tick(&mut ticker).await {
                crate::info!("[tasks.Looper] looping {}", self.interval);
                if !ctx.data(self.interval.clone()).await {
                    break;
                }
            }
            crate::debug!("[tasks.Looper] stopped");
        })
    }
}
