//! The tasks file (port of `tasks/config`):
//!
//! ```json
//! {"tasks": [{"name": "looper", "enabled": true, "configfile": "/etc/opensnitchd/tasks/looper/looper.json"}]}
//! ```
//!
//! `name` is the type of the task, and each config file describes one
//! instance: `{"name": "my-looper", "parent": "looper", "data": {"interval": "1m"}}`.
//! Keys are matched case-insensitively, like Go's encoding/json does.

use super::field;
use serde_json::Value;
use std::path::Path;

pub const DEFAULT_CFG_FILE: &str = "/etc/opensnitchd/tasks/tasks.json";

/// An entry of the tasks list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TaskConfig {
    pub name: String,
    pub config_file: String,
    pub enabled: bool,
}

/// The configuration of a task instance.
#[derive(Debug, Clone, PartialEq)]
pub struct TaskData {
    pub parent: String,
    /// Unique name of this instance, used as the task key.
    pub name: String,
    pub data: Value,
}

fn str_field(v: &Value, name: &str) -> String {
    field(v, name).and_then(Value::as_str).unwrap_or_default().to_string()
}

fn read_object(path: &Path) -> anyhow::Result<Value> {
    let raw = std::fs::read_to_string(path).map_err(|e| anyhow::anyhow!("error reading {}: {e}", path.display()))?;
    let v: Value =
        serde_json::from_str(&raw).map_err(|e| anyhow::anyhow!("error unmarshalling {}: {e}", path.display()))?;
    if !v.is_object() {
        anyhow::bail!("error unmarshalling {}: JSON object expected", path.display());
    }
    Ok(v)
}

pub fn load_list(path: &Path) -> anyhow::Result<Vec<TaskConfig>> {
    let v = read_object(path)?;
    let tasks = match field(&v, "tasks") {
        None | Some(Value::Null) => return Ok(Vec::new()),
        Some(Value::Array(a)) => a,
        Some(_) => anyhow::bail!("error unmarshalling {}: \"tasks\" must be a list", path.display()),
    };
    Ok(tasks
        .iter()
        .map(|t| TaskConfig {
            name: str_field(t, "name"),
            config_file: str_field(t, "configfile"),
            enabled: field(t, "enabled").and_then(Value::as_bool).unwrap_or(false),
        })
        .collect())
}

pub fn load_task_data(path: &Path) -> anyhow::Result<TaskData> {
    let v = read_object(path)?;
    let parent = str_field(&v, "parent");
    let mut name = str_field(&v, "name");
    if name.is_empty() {
        name = parent.clone();
    }
    if name.is_empty() {
        anyhow::bail!("task file {} without name", path.display());
    }
    let data = field(&v, "data").cloned().unwrap_or(Value::Null);
    Ok(TaskData { parent, name, data })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn parses_files() {
        let dir = tempfile::tempdir().unwrap();
        let list = dir.path().join("tasks.json");
        std::fs::write(
            &list,
            r#"{"Tasks": [{"name": "downloader", "enabled": true, "ConfigFile": "/a.json"}, {"Name": "looper"}]}"#,
        )
        .unwrap();
        assert_eq!(
            load_list(&list).unwrap(),
            vec![
                TaskConfig {
                    name: "downloader".into(),
                    config_file: "/a.json".into(),
                    enabled: true
                },
                TaskConfig {
                    name: "looper".into(),
                    config_file: String::new(),
                    enabled: false
                },
            ]
        );
        std::fs::write(&list, r#"{"tasks": []}"#).unwrap();
        assert!(load_list(&list).unwrap().is_empty());
        std::fs::write(&list, "").unwrap();
        assert!(load_list(&list).is_err());

        let task = dir.path().join("looper.json");
        std::fs::write(&task, r#"{"parent": "looper", "data": {"interval": "1s"}}"#).unwrap();
        let data = load_task_data(&task).unwrap();
        assert_eq!((data.parent.as_str(), data.name.as_str()), ("looper", "looper"));
        assert_eq!(data.data, json!({"interval": "1s"}));
        std::fs::write(&task, r#"{"data": {}}"#).unwrap();
        assert!(load_task_data(&task).is_err());
        assert!(load_task_data(&dir.path().join("missing.json")).is_err());
    }
}
