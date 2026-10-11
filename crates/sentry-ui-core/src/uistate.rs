//! What the pages remember between visits and runs (filters, limits, the
//! statistics tab, visible columns): a JSON object kept next to the
//! settings file, in `<settings name>.state.json`. Not settings: nothing
//! validates it, and losing it only resets the pages.

use parking_lot::Mutex;
use serde_json::{Map, Value};
use std::path::{Path, PathBuf};

pub struct UiState {
    path: PathBuf,
    /// Read on first use.
    values: Mutex<Option<Map<String, Value>>>,
}

impl UiState {
    /// The state kept beside `settings_path` (`settings.json` gives
    /// `settings.state.json`).
    pub fn new(settings_path: &Path) -> UiState {
        let stem = settings_path
            .file_stem()
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_else(|| "settings".into());
        UiState {
            path: settings_path.with_file_name(format!("{stem}.state.json")),
            values: Mutex::new(None),
        }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    fn load(&self) -> Map<String, Value> {
        std::fs::read_to_string(&self.path)
            .ok()
            .and_then(|raw| serde_json::from_str::<Value>(&raw).ok())
            .and_then(|v| match v {
                Value::Object(m) => Some(m),
                _ => None,
            })
            .unwrap_or_default()
    }

    /// Every saved value, as an object (`{}` when none).
    pub fn get(&self) -> Value {
        let mut values = self.values.lock();
        Value::Object(values.get_or_insert_with(|| self.load()).clone())
    }

    /// Saves `value` under `key` (null removes it) and writes the file.
    pub fn set(&self, key: &str, value: Value) -> anyhow::Result<()> {
        anyhow::ensure!(!key.is_empty(), "missing key");
        let mut values = self.values.lock();
        let map = values.get_or_insert_with(|| self.load());
        if value.is_null() {
            map.remove(key);
        } else {
            map.insert(key.to_string(), value);
        }
        if let Some(dir) = self.path.parent() {
            std::fs::create_dir_all(dir)?;
        }
        // a complete file or the previous one, never half of it
        let tmp = self.path.with_extension("json.tmp");
        std::fs::write(&tmp, serde_json::to_string_pretty(&Value::Object(map.clone()))?)?;
        std::fs::rename(&tmp, &self.path)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn kept_across_runs() {
        let dir = tempfile::tempdir().unwrap();
        let settings = dir.path().join("conf/s.json");
        let state = UiState::new(&settings);
        assert_eq!(state.path(), dir.path().join("conf/s.state.json"));
        assert_eq!(state.get(), json!({}));
        state.set("events", json!({"limit": 500})).unwrap();
        state.set("stats", json!({"tab": 2})).unwrap();
        state.set("stats", Value::Null).unwrap();
        assert!(state.set("", json!(1)).is_err());
        let again = UiState::new(&settings);
        assert_eq!(again.get(), json!({"events": {"limit": 500}}));
        // a damaged file only resets the pages
        std::fs::write(again.path(), "{oops").unwrap();
        assert_eq!(UiState::new(&settings).get(), json!({}));
    }
}
