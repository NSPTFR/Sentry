//! Background tasks (port of `daemon/tasks`).
//!
//! Tasks are either temporary, started by the GUI through `TASK_START`
//! notifications (pid/node/sockets monitors), or permanent, loaded from the
//! tasks file. Each one runs as a tokio task and reports JSON results or
//! errors through the channel returned by [`TaskManager::add_task`].
//!
//! The name of a task instance is its unique key in the manager:
//! `pid-monitor-1234`, `node-monitor-<node>`, `sockets-monitor`,
//! `resolved-monitor`, `dns-monitor`...

pub mod config;
pub mod dnsmonitor;
mod load;
pub mod looptask;
pub mod nodemonitor;
pub mod pidmonitor;
pub mod resolvedmonitor;
pub mod scheduler;
pub mod socketsmonitor;

use parking_lot::Mutex;
use serde_json::Value;
use std::collections::HashMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Weak};
use std::time::Duration;
use tokio::sync::{broadcast, mpsc, watch};
use tokio::time::{Interval, MissedTickBehavior};

pub const DEFAULT_INTERVAL: &str = "5s";
const OUTPUT_QUEUE: usize = 8;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TaskOutput {
    Data(String),
    Error(String),
}

pub type TaskFuture = Pin<Box<dyn Future<Output = ()> + Send>>;

/// A unit of background work. The returned future must complete once
/// `ctx` is cancelled.
pub trait Task: Send {
    fn run(self: Box<Self>, ctx: TaskContext) -> TaskFuture;
}

/// What a running task gets: its stop signal and its output channel.
pub struct TaskContext {
    cancel: watch::Receiver<bool>,
    tx: mpsc::Sender<TaskOutput>,
}

impl TaskContext {
    pub fn is_cancelled(&self) -> bool {
        *self.cancel.borrow() || self.cancel.has_changed().is_err()
    }

    /// Completes when the task is stopped.
    pub async fn cancelled(&self) {
        let mut rx = self.cancel.clone();
        let _ = rx.wait_for(|stop| *stop).await;
    }

    /// Sleeps `d`, returning false if the task was stopped meanwhile.
    pub async fn sleep(&self, d: Duration) -> bool {
        tokio::select! {
            biased;
            _ = self.cancelled() => false,
            _ = tokio::time::sleep(d) => true,
        }
    }

    /// Waits for the next tick of `interval`, false if the task was stopped.
    pub async fn tick(&self, interval: &mut Interval) -> bool {
        tokio::select! {
            biased;
            _ = self.cancelled() => false,
            _ = interval.tick() => true,
        }
    }

    /// Runs blocking work off the runtime; None if the task was stopped
    /// meanwhile.
    pub async fn blocking<T: Send + 'static>(&self, f: impl FnOnce() -> T + Send + 'static) -> Option<T> {
        tokio::select! {
            biased;
            _ = self.cancelled() => None,
            r = tokio::task::spawn_blocking(f) => r.map_err(|e| crate::error!("[tasks] {}", e)).ok(),
        }
    }

    /// Sends an output, false if the task was stopped or nobody listens.
    pub async fn send(&self, out: TaskOutput) -> bool {
        tokio::select! {
            biased;
            _ = self.cancelled() => false,
            r = self.tx.send(out) => r.is_ok(),
        }
    }

    pub async fn data(&self, data: String) -> bool {
        self.send(TaskOutput::Data(data)).await
    }

    pub async fn error(&self, err: impl std::fmt::Display) -> bool {
        self.send(TaskOutput::Error(err.to_string())).await
    }
}

/// Runs `probe` off the runtime every `period` (the first time right away)
/// and sends its result, until the task is stopped. An error ends the loop
/// when `stop_on_error` is set.
pub(crate) async fn periodic<F>(ctx: &TaskContext, period: Duration, stop_on_error: bool, mut probe: F)
where
    F: FnMut() -> Result<String, String> + Send + 'static,
{
    let mut interval = tokio::time::interval(period);
    interval.set_missed_tick_behavior(MissedTickBehavior::Delay);
    while ctx.tick(&mut interval).await {
        let Some((f, res)) = ctx
            .blocking(move || {
                let res = probe();
                (probe, res)
            })
            .await
        else {
            return;
        };
        probe = f;
        let go_on = match res {
            Ok(data) => ctx.data(data).await,
            Err(e) => ctx.error(e).await && !stop_on_error,
        };
        if !go_on {
            return;
        }
    }
}

pub(crate) fn to_json<T: serde::Serialize>(v: &T) -> Result<String, String> {
    serde_json::to_string(v).map_err(|e| e.to_string())
}

struct Entry {
    gen: u64,
    temporary: bool,
    cancel: watch::Sender<bool>,
}

impl Entry {
    fn stop(&self) {
        self.cancel.send_replace(true);
    }
}

/// Runs and keeps track of the tasks, keyed by instance name.
pub struct TaskManager {
    tasks: Mutex<HashMap<String, Entry>>,
    gen: AtomicU64,
    disk_events: broadcast::Sender<(String, TaskOutput)>,
    loader: Mutex<load::LoaderState>,
    me: Weak<TaskManager>,
}

impl TaskManager {
    pub fn new() -> Arc<Self> {
        Arc::new_cyclic(|me| TaskManager {
            tasks: Mutex::default(),
            gen: AtomicU64::new(0),
            disk_events: broadcast::channel(64).0,
            loader: Mutex::default(),
            me: me.clone(),
        })
    }

    /// Starts `task` as `key`, replacing (stopping) a running task with the
    /// same key. Temporary tasks are the ones stopped by
    /// [`stop_temp_tasks`](Self::stop_temp_tasks). The returned receiver
    /// yields the task's outputs and is closed when the task ends.
    pub fn add_task(
        &self,
        key: String,
        task: Box<dyn Task>,
        temporary: bool,
    ) -> anyhow::Result<mpsc::Receiver<TaskOutput>> {
        let rt = tokio::runtime::Handle::try_current()
            .map_err(|_| anyhow::anyhow!("unable to start task {key}: no tokio runtime"))?;
        let (tx, rx) = mpsc::channel(OUTPUT_QUEUE);
        let (cancel, cancel_rx) = watch::channel(false);
        let gen = self.gen.fetch_add(1, Ordering::Relaxed);
        crate::important!("[tasks] Adding task: {}", key);
        if let Some(old) = self.tasks.lock().insert(key.clone(), Entry { gen, temporary, cancel }) {
            crate::debug!("[tasks] replacing task {}", key);
            old.stop();
        }
        let fut = task.run(TaskContext { cancel: cancel_rx, tx });
        let me = self.me.clone();
        rt.spawn(async move {
            fut.await;
            crate::debug!("[tasks] task {} finished", key);
            if let Some(mgr) = me.upgrade() {
                mgr.finished(&key, gen);
            }
        });
        Ok(rx)
    }

    fn finished(&self, key: &str, gen: u64) {
        let mut tasks = self.tasks.lock();
        if tasks.get(key).is_some_and(|e| e.gen == gen) {
            tasks.remove(key);
        }
    }

    /// Stops and forgets a task. Returns false if it wasn't running.
    pub fn remove_task(&self, name: &str) -> bool {
        let Some(entry) = self.tasks.lock().remove(name) else {
            crate::debug!("[tasks] RemoveTask() task {} does not exist", name);
            return false;
        };
        crate::debug!("[tasks] RemoveTask() stopping task {}", name);
        entry.stop();
        true
    }

    pub fn has_task(&self, name: &str) -> bool {
        self.tasks.lock().contains_key(name)
    }

    pub fn task_names(&self) -> Vec<String> {
        let mut names: Vec<String> = self.tasks.lock().keys().cloned().collect();
        names.sort();
        names
    }

    /// Stops the tasks that only live while the GUI is connected.
    pub fn stop_temp_tasks(&self) {
        self.tasks.lock().retain(|name, e| {
            if e.temporary {
                crate::debug!("[tasks] Stopping temporary task {}", name);
                e.stop();
            }
            !e.temporary
        });
    }

    /// Stops every task and the tasks file watcher.
    pub fn stop_all(&self) {
        self.stop_live_reload();
        for (name, e) in self.tasks.lock().drain() {
            crate::debug!("[tasks] Stopping task {}", name);
            e.stop();
        }
    }

    /// Outputs of the permanent tasks loaded from the tasks file, as
    /// `(task name, output)`.
    pub fn subscribe_disk_tasks(&self) -> broadcast::Receiver<(String, TaskOutput)> {
        self.disk_events.subscribe()
    }
}

/// Parses a `TASK_START` / `TASK_STOP` notification payload:
/// `{"name": "pid-monitor", "data": {"interval": "5s", "pid": "1234"}}`.
pub fn parse_notification(raw: &str) -> anyhow::Result<(String, Value)> {
    let v: Value = serde_json::from_str(raw).map_err(|e| anyhow::anyhow!("invalid task notification ({e}): {raw}"))?;
    let name = field(&v, "name")
        .and_then(Value::as_str)
        .filter(|n| !n.is_empty())
        .ok_or_else(|| anyhow::anyhow!("task notification without name: {raw}"))?;
    Ok((name.to_string(), field(&v, "data").cloned().unwrap_or(Value::Null)))
}

/// Builds the task requested by a `TASK_START` notification, along with
/// the key it must be added with.
pub fn from_notification(name: &str, data: &Value) -> anyhow::Result<(String, Box<dyn Task>)> {
    match name {
        pidmonitor::NAME => {
            let t = pidmonitor::PidMonitor::from_data(data)?;
            Ok((t.key(), Box::new(t)))
        }
        nodemonitor::NAME => {
            let t = nodemonitor::NodeMonitor::from_data(data)?;
            Ok((t.key(), Box::new(t)))
        }
        socketsmonitor::NAME => {
            let t = socketsmonitor::SocketsMonitor::from_data(data)?;
            Ok((socketsmonitor::NAME.to_string(), Box::new(t)))
        }
        resolvedmonitor::NAME => {
            let t = resolvedmonitor::ResolvedMonitor::from_data(data)?;
            Ok((resolvedmonitor::NAME.to_string(), Box::new(t)))
        }
        dnsmonitor::NAME => {
            let t = dnsmonitor::DnsMonitor::from_data(data)?;
            Ok((dnsmonitor::NAME.to_string(), Box::new(t)))
        }
        _ => anyhow::bail!("unknown task: {name}"),
    }
}

/// Key of the task a `TASK_STOP` notification refers to.
pub fn task_key_for_stop(name: &str, data: &Value) -> Option<String> {
    match name {
        pidmonitor::NAME => pidmonitor::parse_pid(data).ok().map(pidmonitor::key),
        nodemonitor::NAME => str_param(data, "node").map(|n| nodemonitor::key(&n)),
        socketsmonitor::NAME => Some(socketsmonitor::NAME.to_string()),
        resolvedmonitor::NAME => Some(resolvedmonitor::NAME.to_string()),
        dnsmonitor::NAME => Some(dnsmonitor::NAME.to_string()),
        _ => None,
    }
}

/// Looks up a struct field the way Go's encoding/json does: exact name
/// first, then case-insensitively.
pub(crate) fn field<'a>(v: &'a Value, name: &str) -> Option<&'a Value> {
    let obj = v.as_object()?;
    obj.get(name)
        .or_else(|| obj.iter().find(|(k, _)| k.eq_ignore_ascii_case(name)).map(|(_, v)| v))
}

/// A string parameter of a task's data (numbers are accepted too).
pub(crate) fn str_param(data: &Value, key: &str) -> Option<String> {
    match data.get(key)? {
        Value::String(s) => Some(s.clone()),
        Value::Number(n) => Some(n.to_string()),
        _ => None,
    }
}

/// The `interval` parameter, `5s` when missing.
pub(crate) fn interval_str(data: &Value) -> String {
    str_param(data, "interval")
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| DEFAULT_INTERVAL.into())
}

pub(crate) fn parse_interval(s: &str) -> anyhow::Result<Duration> {
    match crate::core::parse_duration(s) {
        Some(d) if !d.is_zero() => Ok(d),
        _ => anyhow::bail!("invalid interval: {s}"),
    }
}

pub(crate) fn interval_param(data: &Value) -> anyhow::Result<Duration> {
    parse_interval(&interval_str(data))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use tokio::time::timeout;

    const WAIT: Duration = Duration::from_secs(5);

    struct Ticker(&'static str);

    impl Task for Ticker {
        fn run(self: Box<Self>, ctx: TaskContext) -> TaskFuture {
            Box::pin(
                async move { while ctx.data(self.0.into()).await && ctx.sleep(Duration::from_millis(10)).await {} },
            )
        }
    }

    struct Fail;

    impl Task for Fail {
        fn run(self: Box<Self>, ctx: TaskContext) -> TaskFuture {
            Box::pin(async move {
                ctx.error("boom").await;
            })
        }
    }

    async fn next(rx: &mut mpsc::Receiver<TaskOutput>) -> Option<TaskOutput> {
        timeout(WAIT, rx.recv()).await.expect("timed out waiting for the task")
    }

    async fn drained(rx: &mut mpsc::Receiver<TaskOutput>) {
        timeout(WAIT, async { while rx.recv().await.is_some() {} })
            .await
            .expect("task didn't stop");
    }

    #[test]
    fn notifications() {
        let (name, data) =
            parse_notification(r#"{"name": "pid-monitor", "data": { "interval": "5s", "pid": "1234" }}"#).unwrap();
        assert_eq!(name, "pid-monitor");
        assert_eq!(data, json!({"interval": "5s", "pid": "1234"}));
        let (name, data) = parse_notification(r#"{"Name": "sockets-monitor", "Data": {}}"#).unwrap();
        assert_eq!((name.as_str(), data), ("sockets-monitor", json!({})));
        assert_eq!(parse_notification(r#"{"name": "x"}"#).unwrap().1, Value::Null);
        assert!(parse_notification("{").is_err());
        assert!(parse_notification(r#"{"data": {}}"#).is_err());
        assert!(from_notification("downloader", &json!({})).is_err());
    }

    #[test]
    fn stop_keys() {
        assert_eq!(
            task_key_for_stop("pid-monitor", &json!({"pid": "123"})).unwrap(),
            "pid-monitor-123"
        );
        assert_eq!(
            task_key_for_stop("pid-monitor", &json!({"pid": 123})).unwrap(),
            "pid-monitor-123"
        );
        assert_eq!(task_key_for_stop("pid-monitor", &json!({"pid": "abc"})), None);
        assert_eq!(
            task_key_for_stop(
                "node-monitor",
                &json!({"node": "unix:/tmp/sentry-ui.sock", "interval": "5s"})
            )
            .unwrap(),
            "node-monitor-unix:/tmp/sentry-ui.sock"
        );
        assert_eq!(task_key_for_stop("node-monitor", &json!({})), None);
        assert_eq!(
            task_key_for_stop("sockets-monitor", &json!({})).unwrap(),
            "sockets-monitor"
        );
        assert_eq!(task_key_for_stop("looper", &json!({})), None);
    }

    #[test]
    fn intervals() {
        assert_eq!(interval_param(&json!({})).unwrap(), Duration::from_secs(5));
        assert_eq!(
            interval_param(&json!({"interval": ""})).unwrap(),
            Duration::from_secs(5)
        );
        assert_eq!(
            interval_param(&json!({"interval": "250ms"})).unwrap(),
            Duration::from_millis(250)
        );
        assert!(interval_param(&json!({"interval": "0s"})).is_err());
        assert!(interval_param(&json!({"interval": "soon"})).is_err());
    }

    #[test]
    fn needs_a_runtime() {
        assert!(TaskManager::new()
            .add_task("t".into(), Box::new(Ticker("x")), true)
            .is_err());
    }

    #[tokio::test]
    async fn replace_and_remove() {
        let mgr = TaskManager::new();
        let mut first = mgr.add_task("t".into(), Box::new(Ticker("first")), true).unwrap();
        assert_eq!(next(&mut first).await, Some(TaskOutput::Data("first".into())));

        let mut second = mgr.add_task("t".into(), Box::new(Ticker("second")), true).unwrap();
        drained(&mut first).await;
        assert_eq!(next(&mut second).await, Some(TaskOutput::Data("second".into())));
        assert_eq!(mgr.task_names(), vec!["t".to_string()]);

        assert!(mgr.remove_task("t"));
        drained(&mut second).await;
        assert!(!mgr.has_task("t"));
        assert!(!mgr.remove_task("t"));
    }

    #[tokio::test]
    async fn temp_tasks_and_stop_all() {
        let mgr = TaskManager::new();
        let mut temp = mgr.add_task("temp".into(), Box::new(Ticker("a")), true).unwrap();
        let mut perm = mgr.add_task("perm".into(), Box::new(Ticker("b")), false).unwrap();
        mgr.stop_temp_tasks();
        drained(&mut temp).await;
        assert_eq!(mgr.task_names(), vec!["perm".to_string()]);
        assert_eq!(next(&mut perm).await, Some(TaskOutput::Data("b".into())));
        mgr.stop_all();
        drained(&mut perm).await;
        assert!(mgr.task_names().is_empty());
    }

    #[tokio::test]
    async fn finished_tasks_are_forgotten() {
        let mgr = TaskManager::new();
        let mut rx = mgr.add_task("fail".into(), Box::new(Fail), true).unwrap();
        assert_eq!(next(&mut rx).await, Some(TaskOutput::Error("boom".into())));
        drained(&mut rx).await;
        timeout(WAIT, async {
            while mgr.has_task("fail") {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn dropping_the_receiver_stops_the_task() {
        let mgr = TaskManager::new();
        drop(mgr.add_task("t".into(), Box::new(Ticker("x")), true).unwrap());
        timeout(WAIT, async {
            while mgr.has_task("t") {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .unwrap();
    }
}
