// TEMPORARY STUB
use std::sync::Arc;
pub enum TaskOutput { Data(String), Error(String) }
pub trait Task: Send {}
pub struct TaskManager;
impl TaskManager {
    pub fn new() -> Arc<Self> { Arc::new(TaskManager) }
    pub fn add_task(&self, _: String, _: Box<dyn Task>, _: bool) -> anyhow::Result<tokio::sync::mpsc::Receiver<TaskOutput>> { anyhow::bail!("x") }
    pub fn remove_task(&self, _: &str) {}
    pub fn stop_temp_tasks(&self) {}
    pub fn stop_all(&self) {}
    pub fn load_task_file(&self, _: &str) -> anyhow::Result<()> { Ok(()) }
}
pub fn parse_notification(_: &str) -> anyhow::Result<(String, serde_json::Value)> { anyhow::bail!("x") }
pub fn from_notification(_: &str, _: &serde_json::Value) -> anyhow::Result<(String, Box<dyn Task>)> { anyhow::bail!("x") }
pub fn task_key_for_stop(_: &str, _: &serde_json::Value) -> Option<String> { None }
