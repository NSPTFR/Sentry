//! Desktop integration: the system tray (StatusNotifierItem, as used by
//! Plasma), desktop notifications and autostart.

use ksni::TrayMethods;
use sentry_ui_core::Core;
use serde_json::{json, Value};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use tokio::sync::broadcast::error::RecvError;

pub const APP_ID: &str = "io.github.nsptfr.sentry-ui";
const HELP_URL: &str = "https://github.com/nsptfr/sentry";

/// Set when a decision was taken without the user (missed prompt); cleared
/// when the main window is shown.
pub static ATTENTION: AtomicBool = AtomicBool::new(false);

fn show_window(core: &Core) {
    ATTENTION.store(false, Ordering::Relaxed);
    core.bus.publish("ui", json!({"action": "show"}));
}

/// Shows the main window on the Server category of the settings.
fn show_server_settings(core: &Core) {
    ATTENTION.store(false, Ordering::Relaxed);
    core.bus.publish(
        "ui",
        json!({"action": "page", "page": "SettingsPage", "props": {"initialCategory": "server"}}),
    );
}

struct SentryTray {
    core: Arc<Core>,
    online: usize,
    intercepting: bool,
    pending: usize,
    attention: bool,
    /// The server listens (otherwise `error` says why).
    listening: bool,
    address: String,
    error: String,
}

impl SentryTray {
    fn refresh(&mut self) {
        let status = self.core.call("status", Value::Null).unwrap_or(Value::Null);
        self.online = status["onlineNodes"].as_u64().unwrap_or(0) as usize;
        self.pending = status["pendingPrompts"].as_u64().unwrap_or(0) as usize;
        self.listening = status["listening"] == true;
        self.address = status["address"].as_str().unwrap_or("").to_string();
        self.error = status["error"].as_str().unwrap_or("").to_string();
        let nodes = self.core.query("nodes", &Value::Null).unwrap_or_default();
        self.intercepting = nodes
            .iter()
            .filter(|n| n["online"] == true)
            .all(|n| n["interception"] != false);
        self.attention = ATTENTION.load(Ordering::Relaxed);
    }
}

impl SentryTray {
    /// The server can't listen: daemons can't connect.
    fn failed(&self) -> bool {
        !self.listening && !self.error.is_empty()
    }
}

impl ksni::Tray for SentryTray {
    fn id(&self) -> String {
        APP_ID.into()
    }

    fn title(&self) -> String {
        "Sentry".into()
    }

    fn category(&self) -> ksni::Category {
        ksni::Category::ApplicationStatus
    }

    fn icon_name(&self) -> String {
        if self.failed() {
            return "dialog-error".into();
        }
        match (self.online, self.intercepting) {
            (0, _) => "security-low",
            (_, false) => "security-medium",
            _ => "security-high",
        }
        .into()
    }

    fn attention_icon_name(&self) -> String {
        "security-low".into()
    }

    fn status(&self) -> ksni::Status {
        if self.pending > 0 || self.attention || self.failed() {
            ksni::Status::NeedsAttention
        } else {
            ksni::Status::Active
        }
    }

    fn tool_tip(&self) -> ksni::ToolTip {
        let state = match (self.online, self.intercepting) {
            _ if self.failed() => self.error.clone(),
            (0, _) => "No daemon connected".to_string(),
            (n, true) => format!("{n} daemon(s) connected, filtering connections"),
            (n, false) => format!("{n} daemon(s) connected, interception paused"),
        };
        let pending = if self.pending > 0 {
            format!("\n{} question(s) waiting", self.pending)
        } else {
            String::new()
        };
        ksni::ToolTip {
            icon_name: self.icon_name(),
            title: "Sentry".into(),
            description: format!("{state}{pending}"),
            ..Default::default()
        }
    }

    fn activate(&mut self, _x: i32, _y: i32) {
        ATTENTION.store(false, Ordering::Relaxed);
        self.core.bus.publish("ui", json!({"action": "toggle"}));
    }

    fn menu(&self) -> Vec<ksni::MenuItem<Self>> {
        use ksni::menu::*;
        vec![
            StandardItem {
                label: "Open Sentry".into(),
                icon_name: "security-high".into(),
                activate: Box::new(|t: &mut Self| show_window(&t.core)),
                ..Default::default()
            }
            .into(),
            StandardItem {
                label: "Not listening: Server Settings…".into(),
                icon_name: "dialog-error".into(),
                visible: self.failed(),
                activate: Box::new(|t: &mut Self| show_server_settings(&t.core)),
                ..Default::default()
            }
            .into(),
            StandardItem {
                label: if self.intercepting {
                    "Pause interception".into()
                } else {
                    "Resume interception".into()
                },
                icon_name: if self.intercepting {
                    "media-playback-pause".into()
                } else {
                    "media-playback-start".into()
                },
                enabled: self.online > 0,
                activate: Box::new(|t: &mut Self| {
                    let enable = !t.intercepting;
                    if t.core
                        .call("node.interception", json!({"all": true, "enable": enable}))
                        .is_ok()
                    {
                        t.intercepting = enable;
                    }
                }),
                ..Default::default()
            }
            .into(),
            MenuItem::Separator,
            CheckmarkItem {
                label: "Start automatically".into(),
                checked: autostart_enabled(),
                activate: Box::new(|_t: &mut Self| {
                    if let Err(e) = set_autostart(!autostart_enabled()) {
                        eprintln!("autostart: {e}");
                    }
                }),
                ..Default::default()
            }
            .into(),
            StandardItem {
                label: "Help".into(),
                icon_name: "help-contents".into(),
                activate: Box::new(|_t: &mut Self| {
                    let _ = std::process::Command::new("xdg-open").arg(HELP_URL).spawn();
                }),
                ..Default::default()
            }
            .into(),
            MenuItem::Separator,
            StandardItem {
                label: "Quit".into(),
                icon_name: "application-exit".into(),
                activate: Box::new(|t: &mut Self| t.core.bus.publish("ui", json!({"action": "quit"}))),
                ..Default::default()
            }
            .into(),
        ]
    }
}

/// Starts the tray and the notification dispatcher. Without a session bus
/// (e.g. headless) both are skipped with a message.
pub fn start(core: Arc<Core>) {
    let rt = core.runtime().clone();
    let c = core.clone();
    rt.spawn(async move {
        let mut tray = SentryTray {
            core: c.clone(),
            online: 0,
            intercepting: true,
            pending: 0,
            attention: false,
            listening: true,
            address: String::new(),
            error: String::new(),
        };
        // Subscribe first: a failure after it arrives as an event, one
        // before it shows in the status (duplicates are coalesced).
        let mut rx = c.bus.subscribe();
        tray.refresh();
        let failed = tray
            .failed()
            .then(|| json!({"address": tray.address, "error": tray.error}));
        let handle = match tray.spawn().await {
            Ok(h) => Some(h),
            Err(e) => {
                eprintln!("system tray unavailable: {e}");
                None
            }
        };
        // Problems found before the bus had listeners (e.g. reset settings),
        // and a server that already failed.
        for w in crate::STARTUP_WARNINGS.get().into_iter().flatten() {
            notify(&c, "warning", w);
        }
        if let Some(p) = failed {
            notify(&c, sentry_ui_core::api::TOPIC_SERVER_ERROR, &p);
        }
        loop {
            let ev = match rx.recv().await {
                Ok(ev) => ev,
                Err(RecvError::Lagged(_)) => continue,
                Err(RecvError::Closed) => break,
            };
            notify(&c, &ev.topic, &ev.payload);
            if let Some(h) = &handle {
                if matches!(
                    ev.topic.as_str(),
                    "status" | "nodes" | "prompt" | "prompt-timeout" | "ui" | "server-error"
                ) {
                    h.update(|t| t.refresh()).await;
                }
            }
        }
    });
}

/// Recently shown notifications, to coalesce floods of identical alerts
/// (e.g. kernel events from eBPF daemons).
static RECENT: std::sync::LazyLock<parking_lot::Mutex<std::collections::HashMap<String, std::time::Instant>>> =
    std::sync::LazyLock::new(Default::default);
const COALESCE: std::time::Duration = std::time::Duration::from_secs(10);

fn seen_recently(key: &str) -> bool {
    let mut recent = RECENT.lock();
    let now = std::time::Instant::now();
    recent.retain(|_, t| now.duration_since(*t) < COALESCE);
    if recent.contains_key(key) {
        return true;
    }
    recent.insert(key.to_string(), now);
    false
}

/// Shows a desktop notification for events the user should know about.
fn notify(core: &Arc<Core>, topic: &str, p: &Value) {
    let ui = core.settings.read().ui.clone();
    if !ui.notifications {
        return;
    }
    // What activating the notification opens.
    let mut open_settings = false;
    let (summary, body, urgency) = match topic {
        "alerts" if ui.notify_alerts && p["show"] == true => {
            let urgency = match p["priority"].as_i64() {
                Some(2) => notify_rust::Urgency::Critical,
                Some(0) => notify_rust::Urgency::Low,
                _ => notify_rust::Urgency::Normal,
            };
            (
                p["title"].as_str().unwrap_or("Sentry").to_string(),
                p["body"].as_str().unwrap_or("").to_string(),
                urgency,
            )
        }
        "prompt-timeout" => {
            ATTENTION.store(true, Ordering::Relaxed);
            if !ui.notify_missed_prompts {
                return;
            }
            (
                p["title"].as_str().unwrap_or("Sentry").to_string(),
                p["body"].as_str().unwrap_or("").to_string(),
                notify_rust::Urgency::Normal,
            )
        }
        "node-connected" if ui.notify_nodes => (
            "New node connected".into(),
            format!(
                "{}\n{}",
                p["name"].as_str().unwrap_or(""),
                p["node"].as_str().unwrap_or("")
            ),
            notify_rust::Urgency::Low,
        ),
        "status"
            if ui.notify_nodes
                && p["event"] == "disconnected"
                && !p["node"].as_str().unwrap_or("unix").starts_with("unix") =>
        {
            (
                "Node disconnected".into(),
                p["node"].as_str().unwrap_or("").to_string(),
                notify_rust::Urgency::Low,
            )
        }
        "warning" => (
            p["title"].as_str().unwrap_or("Sentry").to_string(),
            p["body"].as_str().unwrap_or("").to_string(),
            notify_rust::Urgency::Normal,
        ),
        sentry_ui_core::api::TOPIC_SERVER_ERROR => {
            open_settings = true;
            (
                "Daemons cannot connect".into(),
                format!(
                    "{}\nAnother GUI (OpenSnitch?) may be using this address. Sentry tries again every few seconds.",
                    p["error"].as_str().unwrap_or("")
                ),
                notify_rust::Urgency::Critical,
            )
        }
        _ => return,
    };
    if seen_recently(&format!("{summary}\n{body}")) {
        return;
    }
    let core = core.clone();
    // Showing and waiting for the action blocks: use a thread.
    std::thread::spawn(move || {
        let mut n = notify_rust::Notification::new();
        n.appname("Sentry")
            .summary(&summary)
            .body(&body)
            .icon(if open_settings { "dialog-error" } else { "security-high" })
            .hint(notify_rust::Hint::DesktopEntry(APP_ID.into()))
            .hint(notify_rust::Hint::Category("network".into()))
            .urgency(urgency)
            .action("default", "Open");
        if open_settings {
            n.action("open", "Server Settings");
        } else {
            n.action("open", "Open Sentry");
        }
        match n.show() {
            Ok(handle) => handle.wait_for_action(|action| {
                if action == "default" || action == "open" {
                    if open_settings {
                        show_server_settings(&core);
                    } else {
                        show_window(&core);
                    }
                }
            }),
            Err(e) => eprintln!("desktop notification failed: {e}"),
        }
    });
}

fn autostart_file() -> std::path::PathBuf {
    let base = std::env::var("XDG_CONFIG_HOME")
        .ok()
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| format!("{}/.config", std::env::var("HOME").unwrap_or_default()));
    std::path::PathBuf::from(base)
        .join("autostart")
        .join(format!("{APP_ID}.desktop"))
}

pub fn autostart_enabled() -> bool {
    std::fs::read_to_string(autostart_file()).is_ok_and(|c| !c.lines().any(|l| l.trim() == "Hidden=true"))
}

pub fn set_autostart(enable: bool) -> std::io::Result<()> {
    let f = autostart_file();
    if !enable {
        return match std::fs::remove_file(&f) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e),
            _ => Ok(()),
        };
    }
    if let Some(dir) = f.parent() {
        std::fs::create_dir_all(dir)?;
    }
    let exe = std::env::current_exe()
        .map(|p| p.display().to_string())
        .unwrap_or_else(|_| "sentry-ui".into());
    std::fs::write(
        f,
        format!(
            "[Desktop Entry]\nType=Application\nName=Sentry\nComment=Application firewall\nIcon=security-high\nExec={exe} --background\nX-GNOME-Autostart-enabled=true\nX-KDE-autostart-phase=2\n"
        ),
    )
}

fn instance_socket() -> std::path::PathBuf {
    let dir = std::env::var("XDG_RUNTIME_DIR")
        .ok()
        .filter(|d| !d.is_empty())
        .unwrap_or_else(|| format!("/tmp/sentry-ui-{}", unsafe { libc::getuid() }));
    let _ = std::fs::create_dir_all(&dir);
    std::path::PathBuf::from(dir).join("sentry-ui.instance")
}

/// If another instance runs, asks it to show its window and returns true.
pub fn activate_running_instance() -> bool {
    use std::io::Write;
    match std::os::unix::net::UnixStream::connect(instance_socket()) {
        Ok(mut s) => s.write_all(b"show\n").is_ok(),
        Err(_) => false,
    }
}

/// Listens for other instances asking this one to show itself.
pub fn listen_for_instances(core: Arc<Core>) {
    use std::io::Read;
    let path = instance_socket();
    let _ = std::fs::remove_file(&path);
    let listener = match std::os::unix::net::UnixListener::bind(&path) {
        Ok(l) => l,
        Err(e) => {
            eprintln!("single instance socket {}: {e}", path.display());
            return;
        }
    };
    std::thread::spawn(move || {
        for mut conn in listener.incoming().flatten() {
            let mut buf = [0u8; 16];
            let _ = conn.read(&mut buf);
            show_window(&core);
        }
    });
}

/// Quits cleanly on SIGTERM / SIGINT / SIGHUP (session logout, systemd).
pub fn handle_signals(core: Arc<Core>) {
    let c = core.clone();
    core.runtime().spawn(async move {
        use tokio::signal::unix::{signal, SignalKind};
        let (Ok(mut term), Ok(mut int), Ok(mut hup)) = (
            signal(SignalKind::terminate()),
            signal(SignalKind::interrupt()),
            signal(SignalKind::hangup()),
        ) else {
            return;
        };
        tokio::select! {
            _ = term.recv() => {}
            _ = int.recv() => {}
            _ = hup.recv() => {}
        }
        c.bus.publish("ui", json!({"action": "quit"}));
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn autostart_roundtrip() {
        let dir = std::env::temp_dir().join(format!("sentry-ui-autostart-{}", std::process::id()));
        std::env::set_var("XDG_CONFIG_HOME", &dir);
        assert!(!autostart_enabled());
        set_autostart(true).unwrap();
        assert!(autostart_enabled());
        set_autostart(false).unwrap();
        assert!(!autostart_enabled());
        let _ = std::fs::remove_dir_all(dir);
    }
}
