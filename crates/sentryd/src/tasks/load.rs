//! Loading of the permanent tasks defined in the tasks file, and live reload
//! of that file and of the tasks' config files (port of `tasks/load.go`).

use super::config::{self, TaskData};
use super::{looptask, Task, TaskManager};
use notify::{EventKind, RecursiveMode, Watcher};
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::time::Duration;
use tokio::sync::mpsc;

/// Changes are applied after this delay, as editors write files in bursts.
const RELOAD_DELAY: Duration = Duration::from_millis(500);

/// Upstream task types this daemon doesn't implement.
const UNSUPPORTED: [&str; 2] = ["downloader", "IOC-scanner"];

#[derive(Debug, Clone)]
struct TaskFile {
    kind: String,
    key: String,
}

#[derive(Default)]
pub(super) struct LoaderState {
    cfg_file: PathBuf,
    /// Config files of the enabled tasks.
    files: HashMap<PathBuf, TaskFile>,
    watcher: Option<notify::RecommendedWatcher>,
    dirs: HashSet<PathBuf>,
}

/// Absolute path of `p` with its directory canonicalized, so that it
/// matches the paths reported by the watcher even if the file is missing.
fn canonical(p: &Path) -> PathBuf {
    let dir = match p.parent() {
        Some(d) if !d.as_os_str().is_empty() => d,
        _ => Path::new("."),
    };
    match (std::fs::canonicalize(dir), p.file_name()) {
        (Ok(d), Some(name)) => d.join(name),
        _ => p.to_path_buf(),
    }
}

impl TaskManager {
    /// Loads (and keeps watching) the tasks file. Running tasks are left
    /// untouched, disabled or delisted ones are stopped. An empty path or a
    /// missing file is not an error.
    pub fn load_task_file(&self, path: &str) -> anyhow::Result<()> {
        if path.is_empty() {
            return Ok(());
        }
        let cfg = canonical(Path::new(path));
        if !cfg.exists() {
            crate::debug!("[tasks] tasks file {} doesn't exist", path);
            return Ok(());
        }
        let list = config::load_list(&cfg).inspect_err(|e| crate::warning!("[tasks] error loading tasks: {}", e))?;
        let mut files = HashMap::new();
        for tc in list {
            let file = canonical(Path::new(&tc.config_file));
            let data = config::load_task_data(&file);
            if !tc.enabled {
                if let Ok(d) = &data {
                    crate::info!("[tasks] task disabled: {}, {}", tc.name, d.name);
                    self.remove_task(&d.name);
                }
                continue;
            }
            let key = data.as_ref().map(|d| d.name.clone()).unwrap_or_default();
            files.insert(
                file,
                TaskFile {
                    kind: tc.name.clone(),
                    key,
                },
            );
            let data = match data {
                Ok(d) => d,
                Err(e) => {
                    crate::error!("[tasks] loading task {}: {}", tc.name, e);
                    continue;
                }
            };
            if self.has_task(&data.name) {
                crate::debug!("[tasks] {} already running, {}", tc.name, data.name);
                continue;
            }
            if let Err(e) = self.load_disk_task(&tc.name, &data) {
                crate::error!("[tasks] loading task {}: {}", tc.name, e);
            }
        }
        let delisted: Vec<String> = {
            let mut st = self.loader.lock();
            st.cfg_file = cfg;
            let old = std::mem::replace(&mut st.files, files);
            old.into_iter()
                .filter(|(p, _)| !st.files.contains_key(p))
                .map(|(_, f)| f.key)
                .collect()
        };
        for key in delisted {
            self.remove_task(&key);
        }
        self.watch_files();
        Ok(())
    }

    fn load_disk_task(&self, kind: &str, data: &TaskData) -> anyhow::Result<()> {
        crate::debug!("[tasks] loading task {}: {}", kind, data.name);
        let task: Box<dyn Task> = match kind {
            looptask::NAME => Box::new(looptask::Looper::from_data(&data.data)?),
            _ if UNSUPPORTED.contains(&kind) => {
                crate::warning!(
                    "[tasks] {} ({}): task not supported by this daemon, skipping",
                    kind,
                    data.name
                );
                return Ok(());
            }
            _ => {
                crate::warning!("[tasks] unknown task {} ({}), skipping", kind, data.name);
                return Ok(());
            }
        };
        let mut rx = self.add_task(data.name.clone(), task, false)?;
        let events = self.disk_events.clone();
        let name = data.name.clone();
        tokio::spawn(async move {
            while let Some(out) = rx.recv().await {
                crate::debug!("[tasks] {}: {:?}", name, out);
                let _ = events.send((name.clone(), out));
            }
        });
        Ok(())
    }

    /// Watches the directories of the tasks file and of the tasks' config
    /// files (directories rather than files, to survive atomic saves).
    fn watch_files(&self) {
        let mut guard = self.loader.lock();
        let st = &mut *guard;
        if st.watcher.is_none() {
            let Ok(rt) = tokio::runtime::Handle::try_current() else {
                crate::warning!("[tasks] no tokio runtime, tasks live reload disabled");
                return;
            };
            // The handler runs on the watcher's thread: it must not lock
            // anything, the changes are applied by a tokio task.
            let (tx, mut rx) = mpsc::unbounded_channel::<PathBuf>();
            let handler = move |res: notify::Result<notify::Event>| {
                let Ok(ev) = res else { return };
                if matches!(ev.kind, EventKind::Create(_) | EventKind::Modify(_)) {
                    for p in ev
                        .paths
                        .into_iter()
                        .filter(|p| p.extension().is_some_and(|e| e == "json"))
                    {
                        let _ = tx.send(p);
                    }
                }
            };
            match notify::recommended_watcher(handler) {
                Ok(w) => st.watcher = Some(w),
                Err(e) => {
                    crate::error!("[tasks] could not create the tasks watcher: {}", e);
                    return;
                }
            }
            st.dirs.clear();
            let me = self.me.clone();
            rt.spawn(async move {
                while let Some(p) = rx.recv().await {
                    let mut changed = HashSet::from([p]);
                    tokio::time::sleep(RELOAD_DELAY).await;
                    while let Ok(p) = rx.try_recv() {
                        changed.insert(p);
                    }
                    let Some(mgr) = me.upgrade() else { break };
                    mgr.files_changed(&changed);
                }
                crate::debug!("[tasks] tasks watcher stopped");
            });
        }
        let dirs: HashSet<PathBuf> = std::iter::once(&st.cfg_file)
            .chain(st.files.keys())
            .filter_map(|p| p.parent().map(Path::to_path_buf))
            .collect();
        let Some(w) = st.watcher.as_mut() else { return };
        for d in st.dirs.difference(&dirs) {
            let _ = w.unwatch(d);
        }
        for d in dirs.difference(&st.dirs) {
            match w.watch(d, RecursiveMode::NonRecursive) {
                Ok(()) => crate::debug!("[tasks] watching {}", d.display()),
                Err(e) => crate::error!("[tasks] could not watch {}: {}", d.display(), e),
            }
        }
        st.dirs = dirs;
    }

    pub(super) fn stop_live_reload(&self) {
        let mut st = self.loader.lock();
        st.watcher = None;
        st.dirs.clear();
    }

    fn files_changed(&self, changed: &HashSet<PathBuf>) {
        let (cfg, files) = {
            let st = self.loader.lock();
            (st.cfg_file.clone(), st.files.clone())
        };
        if changed.contains(&cfg) {
            crate::important!("[tasks] tasks file changed, reloading {} ...", cfg.display());
            if let Err(e) = self.load_task_file(&cfg.to_string_lossy()) {
                crate::error!("[tasks] reloading {}: {}", cfg.display(), e);
            }
            return;
        }
        for (path, tf) in changed.iter().filter_map(|p| Some((p, files.get(p)?))) {
            crate::important!("[tasks] task changed {}, reloading ...", path.display());
            let data = match config::load_task_data(path) {
                Ok(d) => d,
                Err(e) => {
                    crate::error!("[tasks] {}", e);
                    continue;
                }
            };
            self.remove_task(&tf.key);
            self.remove_task(&data.name);
            if let Some(f) = self.loader.lock().files.get_mut(path) {
                f.key = data.name.clone();
            }
            if let Err(e) = self.load_disk_task(&tf.kind, &data) {
                crate::error!("[tasks] loading task {}: {}", data.name, e);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tasks::TaskOutput;
    use tokio::time::timeout;

    async fn wait_until(what: &str, cond: impl Fn() -> bool) {
        timeout(Duration::from_secs(10), async {
            while !cond() {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .unwrap_or_else(|_| panic!("timed out waiting: {what}"));
    }

    #[tokio::test]
    async fn empty_or_missing_files() {
        let mgr = TaskManager::new();
        mgr.load_task_file("").unwrap();
        mgr.load_task_file("/nonexistent/tasks.json").unwrap();
        let dir = tempfile::tempdir().unwrap();
        let list = dir.path().join("tasks.json");
        std::fs::write(&list, r#"{"tasks": []}"#).unwrap();
        mgr.load_task_file(list.to_str().unwrap()).unwrap();
        assert!(mgr.task_names().is_empty());
        std::fs::write(&list, "{").unwrap();
        assert!(mgr.load_task_file(list.to_str().unwrap()).is_err());
        mgr.stop_all();
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn loads_and_live_reloads() {
        let dir = tempfile::tempdir().unwrap();
        let looper = dir.path().join("looper.json");
        let list = dir.path().join("tasks.json");
        let write_list = |enabled: bool| {
            let raw = format!(
                r#"{{"tasks": [
                    {{"name": "looper", "enabled": {enabled}, "configfile": "{}"}},
                    {{"name": "downloader", "enabled": true, "configfile": "{}/downloader.json"}},
                    {{"name": "IOC-scanner", "enabled": true, "configfile": "/nonexistent.json"}}
                ]}}"#,
                looper.display(),
                dir.path().display()
            );
            std::fs::write(&list, raw).unwrap();
        };
        std::fs::write(
            &looper,
            r#"{"name": "my-looper", "parent": "looper", "data": {"interval": "20ms"}}"#,
        )
        .unwrap();
        std::fs::write(dir.path().join("downloader.json"), r#"{"name": "dl", "data": {}}"#).unwrap();
        write_list(true);

        let mgr = TaskManager::new();
        let mut events = mgr.subscribe_disk_tasks();
        mgr.load_task_file(list.to_str().unwrap()).unwrap();
        assert_eq!(mgr.task_names(), vec!["my-looper".to_string()]);
        let (name, out) = timeout(Duration::from_secs(5), events.recv()).await.unwrap().unwrap();
        assert_eq!((name.as_str(), out), ("my-looper", TaskOutput::Data("20ms".into())));

        // renaming the instance restarts it under the new name
        std::fs::write(
            &looper,
            r#"{"name": "renamed", "parent": "looper", "data": {"interval": "20ms"}}"#,
        )
        .unwrap();
        wait_until("task renamed", || mgr.task_names() == vec!["renamed".to_string()]).await;

        write_list(false);
        wait_until("task disabled", || mgr.task_names().is_empty()).await;

        write_list(true);
        wait_until("task re-enabled", || mgr.has_task("renamed")).await;
        mgr.stop_all();
        assert!(mgr.task_names().is_empty());
    }
}
