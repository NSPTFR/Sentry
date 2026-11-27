//! Desktop integration: the system tray (StatusNotifierItem, as used by
//! Plasma), desktop notifications, autostart, the single instance and
//! signals.

use ksni::TrayMethods;
use sentry_ui_core::{nodes, Core};
use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::broadcast::error::RecvError;

pub const APP_ID: &str = "io.github.nsptfr.sentry-ui";
const HELP_URL: &str = "https://github.com/nsptfr/sentry";

/// Set when a decision was taken without the user (missed prompt); cleared
/// when the main window is shown.
pub static ATTENTION: AtomicBool = AtomicBool::new(false);

/// Set by the first SIGTERM / SIGINT / SIGHUP. The quit event sent then is
/// lost if QML doesn't listen yet, so the Backend also checks this flag.
pub static QUIT_REQUESTED: AtomicBool = AtomicBool::new(false);
/// How long a quit requested by a signal may take before the process ends
/// anyway (also on a second signal).
const QUIT_GRACE: Duration = Duration::from_secs(3);

const TRAY_UNKNOWN: u8 = 0;
const TRAY_YES: u8 = 1;
const TRAY_NO: u8 = 2;
static TRAY: AtomicU8 = AtomicU8::new(TRAY_UNKNOWN);

/// Whether Sentry's icon is in a system tray; `None` while the tray starts.
pub fn tray_available() -> Option<bool> {
    match TRAY.load(Ordering::Relaxed) {
        TRAY_YES => Some(true),
        TRAY_NO => Some(false),
        _ => None,
    }
}

/// Records the tray state and tells QML (`ui {action: "tray", available}`)
/// when it changes.
fn set_tray_available(core: &Core, available: bool) {
    let state = if available { TRAY_YES } else { TRAY_NO };
    if TRAY.swap(state, Ordering::Relaxed) != state {
        core.bus
            .publish("ui", json!({"action": "tray", "available": available}));
    }
}

/// The interception switch of the tray waiting for the daemons' replies:
/// the token of its job.
static TOGGLE_JOB: parking_lot::Mutex<Option<u64>> = parking_lot::Mutex::new(None);

/// What activating the tray, a notification or a second launch opens.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Open {
    Window,
    /// The Server category of the settings (the server can't listen).
    ServerSettings,
    Alerts,
    /// The question waiting (the prompt window).
    Prompt,
}

/// Shows `what`. `token` is an XDG activation token, which lets the window
/// come to the front on Wayland.
fn open(core: &Core, what: Open, token: Option<String>) {
    ATTENTION.store(false, Ordering::Relaxed);
    let mut ev = match what {
        Open::Window => json!({"action": "show"}),
        Open::ServerSettings => {
            json!({"action": "page", "page": "SettingsPage", "props": {"initialCategory": "server"}})
        }
        Open::Alerts => json!({"action": "page", "page": "AlertsPage"}),
        Open::Prompt => json!({"action": "prompt"}),
    };
    if let Some(t) = token {
        ev["token"] = json!(t);
    }
    core.bus.publish("ui", ev);
}

/// Opens a web page in the default browser.
fn open_url(url: &str) {
    match std::process::Command::new("xdg-open").arg(url).spawn() {
        // Reaped, so that no zombie is left behind.
        Ok(mut child) => {
            std::thread::spawn(move || child.wait());
        }
        Err(e) => eprintln!("xdg-open {url}: {e}"),
    }
}

/// "1 daemon", "2 daemons".
fn plural(n: usize, one: &str, many: &str) -> String {
    if n == 1 {
        format!("1 {one}")
    } else {
        format!("{n} {many}")
    }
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
    /// `error` is another program holding the address.
    busy: bool,
}

impl SentryTray {
    fn refresh(&mut self) {
        let status = self.core.call("status", Value::Null).unwrap_or(Value::Null);
        self.online = status["onlineNodes"].as_u64().unwrap_or(0) as usize;
        self.pending = status["pendingPrompts"].as_u64().unwrap_or(0) as usize;
        self.listening = status["listening"] == true;
        self.address = status["address"].as_str().unwrap_or("").to_string();
        self.error = status["error"].as_str().unwrap_or("").to_string();
        self.busy = status["serverBusy"] == true;
        let nodes = self.core.query("nodes", &Value::Null).unwrap_or_default();
        self.intercepting = nodes
            .iter()
            .filter(|n| n["online"] == true)
            .all(|n| n["interception"] != false);
        self.attention = ATTENTION.load(Ordering::Relaxed);
    }

    /// The server can't listen: daemons can't connect.
    fn failed(&self) -> bool {
        !self.listening && !self.error.is_empty()
    }

    /// Pauses or resumes interception on every node. A daemon refusing it
    /// is reported when its reply arrives, and the tray then shows the
    /// nodes' real state (see `start`).
    fn toggle_interception(&mut self) {
        let enable = !self.intercepting;
        // Locked until the job's token is stored: a job failing at once
        // can't have its result checked before (`toggle_result`).
        let mut job = TOGGLE_JOB.lock();
        match self
            .core
            .call("node.interception", json!({"all": true, "enable": enable}))
        {
            Ok(r) => {
                *job = r["pending"].as_u64();
                drop(job);
                self.intercepting = enable;
            }
            Err(e) => {
                drop(job);
                show_notification(
                    &self.core,
                    Note {
                        summary: "Interception not changed".into(),
                        body: e,
                        icon: "dialog-error",
                        urgency: 1,
                        open: Open::Window,
                    },
                )
            }
        }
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

    /// Shown while the status is NeedsAttention, distinct from the "no
    /// daemon" icon.
    fn attention_icon_name(&self) -> String {
        if self.failed() {
            "dialog-error"
        } else if self.pending > 0 {
            "dialog-question"
        } else {
            "dialog-warning"
        }
        .into()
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
            (0, _) => "No node connected".to_string(),
            (n, true) => format!("{} connected, filtering connections", plural(n, "node", "nodes")),
            (n, false) => format!("{} connected, interception paused", plural(n, "node", "nodes")),
        };
        let pending = if self.pending > 0 {
            format!("\n{} waiting", plural(self.pending, "question", "questions"))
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

    /// Middle click: like a click, as upstream.
    fn secondary_activate(&mut self, x: i32, y: i32) {
        self.activate(x, y);
    }

    fn watcher_online(&self) {
        set_tray_available(&self.core, true);
    }

    fn watcher_offline(&self, reason: ksni::OfflineReason) -> bool {
        eprintln!("system tray unavailable: {reason:?}");
        set_tray_available(&self.core, false);
        // Keep the item: it shows again when a tray comes back.
        true
    }

    fn menu(&self) -> Vec<ksni::MenuItem<Self>> {
        use ksni::menu::*;
        vec![
            StandardItem {
                label: "Open Sentry".into(),
                icon_name: "security-high".into(),
                activate: Box::new(|t: &mut Self| open(&t.core, Open::Window, None)),
                ..Default::default()
            }
            .into(),
            StandardItem {
                label: "Show Question…".into(),
                icon_name: "dialog-question".into(),
                visible: self.pending > 0,
                activate: Box::new(|t: &mut Self| open(&t.core, Open::Prompt, None)),
                ..Default::default()
            }
            .into(),
            StandardItem {
                label: "Not listening: Server Settings…".into(),
                icon_name: "dialog-error".into(),
                visible: self.failed(),
                activate: Box::new(|t: &mut Self| open(&t.core, Open::ServerSettings, None)),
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
                activate: Box::new(|t: &mut Self| t.toggle_interception()),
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
                activate: Box::new(|_t: &mut Self| open_url(HELP_URL)),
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
/// (e.g. headless) both are skipped with a message, and QML is told there
/// is no tray.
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
            busy: false,
        };
        // Subscribe first: a failure after it arrives as an event, one
        // before it shows in the status (duplicates are coalesced).
        let mut rx = c.bus.subscribe();
        tray.refresh();
        let failed = tray
            .failed()
            .then(|| json!({"address": tray.address, "error": tray.error, "busy": tray.busy}));
        // A tray that isn't there yet (e.g. at login) is waited for: it is
        // reported through watcher_offline / watcher_online.
        let handle = match tray.assume_sni_available(true).spawn().await {
            Ok(h) => {
                if TRAY
                    .compare_exchange(TRAY_UNKNOWN, TRAY_YES, Ordering::Relaxed, Ordering::Relaxed)
                    .is_ok()
                {
                    c.bus.publish("ui", json!({"action": "tray", "available": true}));
                }
                Some(h)
            }
            Err(e) => {
                eprintln!("system tray unavailable: {e}");
                set_tray_available(&c, false);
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
            if ev.topic == "result" {
                // Not on every result (each database query has one): only
                // the tray's switch, whose nodes may not have changed (a
                // refusal or a timeout publishes no `nodes`).
                if toggle_result(&c, &ev.payload) {
                    if let Some(h) = &handle {
                        h.update(|t| t.refresh()).await;
                    }
                }
                continue;
            }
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

/// Reports a failed interception switch of the tray: the main window,
/// where `Api.failed` shows it, is usually hidden. Returns whether `p` was
/// the result of the tray's switch.
fn toggle_result(core: &Arc<Core>, p: &Value) -> bool {
    {
        let mut job = TOGGLE_JOB.lock();
        if job.is_none() || p["token"].as_u64() != *job {
            return false;
        }
        *job = None;
    }
    if p["ok"] != true {
        show_notification(
            core,
            Note {
                summary: "Interception not changed".into(),
                body: p["error"].as_str().unwrap_or("").to_string(),
                icon: "dialog-error",
                urgency: 1,
                open: Open::Window,
            },
        );
    }
    true
}

/// Recently shown notifications, to coalesce floods of identical alerts
/// (e.g. kernel events from eBPF daemons).
static RECENT: std::sync::LazyLock<parking_lot::Mutex<std::collections::HashMap<String, std::time::Instant>>> =
    std::sync::LazyLock::new(Default::default);
const COALESCE: Duration = Duration::from_secs(10);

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

/// A desktop notification.
struct Note {
    summary: String,
    /// Plain text (escaped when the server renders markup).
    body: String,
    icon: &'static str,
    /// 0 low, 1 normal, 2 critical.
    urgency: u8,
    /// What its actions open.
    open: Open,
}

/// Shows a desktop notification for events the user should know about.
fn notify(core: &Arc<Core>, topic: &str, p: &Value) {
    // The tray signals automatic answers even without notifications, as
    // upstream's alert icon does.
    if topic == "prompt-timeout" {
        ATTENTION.store(true, Ordering::Relaxed);
    }
    let ui = core.settings.read().ui.clone();
    if !ui.notifications {
        return;
    }
    let text = |key: &str, default: &str| p[key].as_str().unwrap_or(default).to_string();
    let note = match topic {
        "alerts" if ui.notify_alerts && p["show"] == true => Note {
            summary: text("title", "Sentry"),
            body: text("body", ""),
            // Alert.Type: ERROR, WARNING, INFO
            icon: match p["type"].as_i64() {
                Some(0) => "dialog-error",
                Some(1) => "dialog-warning",
                _ => "dialog-information",
            },
            urgency: match p["priority"].as_i64() {
                Some(2) => 2,
                Some(0) => 0,
                _ => 1,
            },
            open: Open::Alerts,
        },
        "prompt-timeout" if ui.notify_missed_prompts => Note {
            summary: text("title", "Sentry"),
            body: text("body", ""),
            icon: "security-high",
            urgency: 1,
            open: Open::Window,
        },
        "node-connected" if ui.notify_nodes => Note {
            summary: "New node connected".into(),
            body: format!("{}\n{}", text("name", ""), text("node", "")),
            icon: "security-high",
            urgency: 0,
            open: Open::Window,
        },
        "status"
            if ui.notify_nodes
                && p["event"] == "disconnected"
                // like "New node connected": remote nodes only
                && !nodes::is_local(p["node"].as_str().unwrap_or(nodes::LOCAL_ADDR)) =>
        {
            Note {
                summary: "Node disconnected".into(),
                body: text("node", ""),
                icon: "security-high",
                urgency: 0,
                open: Open::Window,
            }
        }
        "warning" => Note {
            summary: text("title", "Sentry"),
            body: text("body", ""),
            icon: "dialog-warning",
            urgency: 1,
            open: Open::Window,
        },
        sentry_ui_core::api::TOPIC_SERVER_ERROR => Note {
            summary: "Daemons cannot connect".into(),
            body: format!(
                "{}\n{}Sentry tries again every few seconds.",
                text("error", ""),
                // only when another program holds the address
                if p["busy"] == true {
                    "Another GUI (OpenSnitch?) may be using this address. "
                } else {
                    ""
                }
            ),
            icon: "dialog-error",
            urgency: 2,
            open: Open::ServerSettings,
        },
        _ => return,
    };
    if seen_recently(&format!("{}\n{}", note.summary, note.body)) {
        return;
    }
    show_notification(core, note);
}

const NOTIFICATIONS: &str = "org.freedesktop.Notifications";
const NOTIFICATIONS_PATH: &str = "/org/freedesktop/Notifications";
/// How long a notification's actions are waited for.
const NOTIFICATION_LIFETIME: Duration = Duration::from_secs(3600);

static SESSION_BUS: tokio::sync::OnceCell<zbus::Connection> = tokio::sync::OnceCell::const_new();
static BODY_MARKUP: tokio::sync::OnceCell<bool> = tokio::sync::OnceCell::const_new();

/// Escapes a plain text for a notification server that renders markup
/// (Plasma does): command lines must not turn into links or formatting.
fn escape_markup(text: &str) -> String {
    text.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;")
}

fn show_notification(core: &Arc<Core>, note: Note) {
    let c = core.clone();
    core.runtime().spawn(async move {
        match send_notification(&note).await {
            Ok(shown) => shown.handle_actions(&c, note.open).await,
            Err(e) => eprintln!("desktop notification failed: {e}"),
        }
    });
}

/// `app.testNotification`: shows a notification whatever the settings,
/// as an async job that fails when no notification server shows it.
pub fn test_notification(core: &Arc<Core>, summary: &str, body: &str) -> Value {
    let note = Note {
        summary: if summary.trim().is_empty() { "Sentry" } else { summary }.to_string(),
        body: if body.trim().is_empty() {
            "Desktop notifications work.".to_string()
        } else {
            body.to_string()
        },
        icon: "security-high",
        urgency: 1,
        open: Open::Window,
    };
    let c = core.clone();
    core.spawn_job(async move {
        let shown = send_notification(&note)
            .await
            .map_err(|e| format!("Desktop notifications are not available: {e}"))?;
        let rt = c.runtime().clone();
        rt.spawn(async move { shown.handle_actions(&c, note.open).await });
        Ok(Value::Null)
    })
}

/// Next item of a stream.
async fn next<S: zbus::export::futures_core::Stream + Unpin>(s: &mut S) -> Option<S::Item> {
    std::future::poll_fn(|cx| std::pin::Pin::new(&mut *s).poll_next(cx)).await
}

/// A notification on screen, and the signals telling what happens to it.
struct Shown {
    id: u32,
    signals: zbus::MessageStream,
}

/// Shows `note`: done once the notification server has accepted it.
async fn send_notification(note: &Note) -> zbus::Result<Shown> {
    let conn = SESSION_BUS.get_or_try_init(zbus::Connection::session).await?;
    let markup = *BODY_MARKUP
        .get_or_init(|| async {
            match conn
                .call_method(
                    Some(NOTIFICATIONS),
                    NOTIFICATIONS_PATH,
                    Some(NOTIFICATIONS),
                    "GetCapabilities",
                    &(),
                )
                .await
            {
                Ok(reply) => reply
                    .body()
                    .deserialize::<Vec<String>>()
                    .is_ok_and(|caps| caps.iter().any(|c| c == "body-markup")),
                // Unknown: escaping is the safe choice.
                Err(_) => true,
            }
        })
        .await;
    let body = if markup {
        escape_markup(&note.body)
    } else {
        note.body.clone()
    };
    // Subscribed before showing it: an action can't be missed.
    let rule = zbus::MatchRule::builder()
        .msg_type(zbus::message::Type::Signal)
        .interface(NOTIFICATIONS)?
        .path(NOTIFICATIONS_PATH)?
        .build();
    let signals = zbus::MessageStream::for_match_rule(rule, conn, Some(64)).await?;
    let open_label = match note.open {
        Open::ServerSettings => "Server Settings",
        Open::Alerts => "Show Alerts",
        _ => "Open Sentry",
    };
    let actions = ["default", "Open", "open", open_label];
    let hints = std::collections::HashMap::from([
        ("desktop-entry", zbus::zvariant::Value::from(APP_ID)),
        ("category", zbus::zvariant::Value::from("network")),
        ("urgency", zbus::zvariant::Value::U8(note.urgency)),
    ]);
    let id: u32 = conn
        .call_method(
            Some(NOTIFICATIONS),
            NOTIFICATIONS_PATH,
            Some(NOTIFICATIONS),
            "Notify",
            &(
                "Sentry",
                0u32,
                note.icon,
                note.summary.as_str(),
                body.as_str(),
                &actions[..],
                hints,
                -1i32,
            ),
        )
        .await?
        .body()
        .deserialize()?;
    Ok(Shown { id, signals })
}

impl Shown {
    /// Handles the notification's actions until it is closed. The XDG
    /// activation token the server sends with an action lets the window
    /// come to the front.
    async fn handle_actions(mut self, core: &Arc<Core>, what: Open) {
        let id = self.id;
        let wait = async {
            let mut token = None;
            while let Some(msg) = next(&mut self.signals).await {
                let Ok(msg) = msg else { continue };
                let header = msg.header();
                match header.member().map(|m| m.as_str()) {
                    Some("ActivationToken") => {
                        if let Ok((nid, t)) = msg.body().deserialize::<(u32, String)>() {
                            if nid == id {
                                token = Some(t);
                            }
                        }
                    }
                    Some("ActionInvoked") => {
                        if let Ok((nid, action)) = msg.body().deserialize::<(u32, String)>() {
                            if nid == id {
                                if action == "default" || action == "open" {
                                    open(core, what, token.take());
                                }
                                return;
                            }
                        }
                    }
                    Some("NotificationClosed")
                        if msg.body().deserialize::<(u32, u32)>().is_ok_and(|(nid, _)| nid == id) =>
                    {
                        return
                    }
                    _ => {}
                }
            }
        };
        let _ = tokio::time::timeout(NOTIFICATION_LIFETIME, wait).await;
    }
}

// ---- autostart ----------------------------------------------------------

fn config_home() -> PathBuf {
    std::env::var("XDG_CONFIG_HOME")
        .ok()
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(format!("{}/.config", std::env::var("HOME").unwrap_or_default())))
}

/// System configuration directories (XDG_CONFIG_DIRS), most important first.
fn config_dirs() -> Vec<PathBuf> {
    std::env::var("XDG_CONFIG_DIRS")
        .ok()
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "/etc/xdg".into())
        .split(':')
        .filter(|d| !d.is_empty())
        .map(PathBuf::from)
        .collect()
}

fn entry_name() -> String {
    format!("{APP_ID}.desktop")
}

/// The autostart entries: the user's, and the system one (e.g. installed
/// by a package in /etc/xdg/autostart), which the user's overrides.
struct Autostart {
    user: PathBuf,
    system: Option<PathBuf>,
}

impl Autostart {
    fn new() -> Self {
        Self::in_dirs(&config_home(), &config_dirs())
    }

    fn in_dirs(home: &Path, system_dirs: &[PathBuf]) -> Self {
        Self {
            user: home.join("autostart").join(entry_name()),
            system: system_dirs
                .iter()
                .map(|d| d.join("autostart").join(entry_name()))
                .find(|p| p.exists()),
        }
    }

    fn enabled(&self) -> bool {
        match std::fs::read_to_string(&self.user) {
            Ok(c) => entry_enabled(&c),
            Err(_) => self
                .system
                .as_ref()
                .and_then(|p| std::fs::read_to_string(p).ok())
                .is_some_and(|c| entry_enabled(&c)),
        }
    }

    /// `exec`: the Exec value starting Sentry.
    fn set(&self, enable: bool, exec: &str) -> std::io::Result<()> {
        let system = self
            .system
            .as_ref()
            .and_then(|p| std::fs::read_to_string(p).ok())
            .is_some_and(|c| entry_enabled(&c));
        if enable == system {
            // The system entry decides.
            return match std::fs::remove_file(&self.user) {
                Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e),
                _ => Ok(()),
            };
        }
        if let Some(dir) = self.user.parent() {
            std::fs::create_dir_all(dir)?;
        }
        // No --background: "Start hidden in the tray" decides, as for any
        // other start.
        let mut entry = format!(
            "[Desktop Entry]\nType=Application\nName=Sentry\nGenericName=Application Firewall\n\
             Comment=Decide which applications may connect to the network\nIcon={APP_ID}\nExec={exec}\n\
             X-GNOME-Autostart-enabled=true\nX-KDE-autostart-phase=2\n"
        );
        if !enable {
            // Overrides the system entry.
            entry.push_str("Hidden=true\n");
        }
        std::fs::write(&self.user, entry)
    }
}

/// An entry that isn't hidden nor disabled.
fn entry_enabled(content: &str) -> bool {
    !content
        .lines()
        .map(str::trim)
        .any(|l| l == "Hidden=true" || l == "X-GNOME-Autostart-enabled=false")
}

pub fn autostart_enabled() -> bool {
    Autostart::new().enabled()
}

pub fn set_autostart(enable: bool) -> std::io::Result<()> {
    Autostart::new().set(enable, &exec_command())
}

/// The Exec value starting this executable: `sentry-ui` when that is what
/// PATH finds, else its quoted path.
fn exec_command() -> String {
    let Ok(exe) = std::env::current_exe() else {
        return "sentry-ui".into();
    };
    // /proc/self/exe of a binary replaced by an upgrade.
    let exe = match exe.to_str().and_then(|s| s.strip_suffix(" (deleted)")) {
        Some(s) => PathBuf::from(s),
        None => exe,
    };
    let same = |p: &Path| matches!((std::fs::canonicalize(p), std::fs::canonicalize(&exe)), (Ok(a), Ok(b)) if a == b);
    let on_path = std::env::var_os("PATH")
        .map(|p| std::env::split_paths(&p).map(|d| d.join("sentry-ui")).any(|p| same(&p)))
        .unwrap_or(false);
    if on_path {
        return "sentry-ui".into();
    }
    exec_arg(&exe.to_string_lossy())
}

/// `arg` as one argument of an Exec value (Desktop Entry specification):
/// quoted when needed, with `"`, `` ` ``, `$` and `\` escaped inside the
/// quotes and `%` doubled, then backslashes escaped again as in any string
/// value.
fn exec_arg(arg: &str) -> String {
    const RESERVED: &str = " \t\n\"'\\><~|&;$*?#()`";
    let quote = arg.chars().any(|c| RESERVED.contains(c));
    let mut out = String::new();
    if quote {
        out.push('"');
    }
    for c in arg.chars() {
        match c {
            '"' | '`' | '$' | '\\' if quote => {
                out.push('\\');
                out.push(c);
            }
            '%' => out.push_str("%%"),
            _ => out.push(c),
        }
    }
    if quote {
        out.push('"');
    }
    out.replace('\\', "\\\\").replace('\n', "\\n").replace('\t', "\\t")
}

// ---- single instance ----------------------------------------------------

/// The socket other instances connect to. Without XDG_RUNTIME_DIR it is in
/// /tmp/sentry-ui-UID, which must then be a private directory of ours
/// (otherwise another user could make every start of Sentry exit):
/// `None` if it isn't.
fn instance_socket() -> Option<PathBuf> {
    if let Some(dir) = std::env::var_os("XDG_RUNTIME_DIR").filter(|d| !d.is_empty()) {
        return Some(PathBuf::from(dir).join("sentry-ui.instance"));
    }
    // SAFETY: getuid can't fail.
    let dir = PathBuf::from(format!("/tmp/sentry-ui-{}", unsafe { libc::getuid() }));
    match private_dir(&dir) {
        Ok(()) => Some(dir.join("sentry-ui.instance")),
        Err(e) => {
            eprintln!("single instance disabled: {}: {e}", dir.display());
            None
        }
    }
}

/// Creates `dir` with mode 0700, or checks that the existing one is a
/// directory (not a symlink) of ours that only we could write to, and
/// makes it private (older versions created it 0755).
fn private_dir(dir: &Path) -> Result<(), String> {
    use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
    match std::fs::DirBuilder::new().mode(0o700).create(dir) {
        Err(e) if e.kind() != std::io::ErrorKind::AlreadyExists => return Err(e.to_string()),
        _ => {}
    }
    let md = std::fs::symlink_metadata(dir).map_err(|e| e.to_string())?;
    // SAFETY: getuid can't fail.
    let uid = unsafe { libc::getuid() };
    if !md.is_dir() {
        Err("not a directory".into())
    } else if md.uid() != uid {
        Err(format!("owned by uid {}", md.uid()))
    } else if md.mode() & 0o022 != 0 {
        Err(format!("mode {:o}, writable by others", md.mode() & 0o777))
    } else if md.mode() & 0o077 != 0 {
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700)).map_err(|e| e.to_string())
    } else {
        Ok(())
    }
}

/// What a start found out about other instances (`claim_instance`).
pub enum Instance {
    /// This process is the instance, for as long as the claim lives.
    Ours(InstanceClaim),
    /// Another instance runs: it was asked to show its window.
    Shown,
    /// Another instance runs (or starts) but did not take the request.
    Busy,
}

/// Being the instance: the lock that says so, and the socket the next
/// starts connect to.
pub struct InstanceClaim {
    /// Locked (flock) until the process ends, however it ends. `None`:
    /// the lock file could not be used, nothing tells two starts apart.
    lock: Option<std::fs::File>,
    listener: Option<std::os::unix::net::UnixListener>,
}

/// How long a start waits for the instance holding the lock to take its
/// request. That instance listens from the moment it has the lock: only one
/// that is stuck, or whose socket could not be created, makes this run out.
const INSTANCE_PATIENCE: Duration = Duration::from_secs(3);

/// Decides, before anything else starts, whether this process is the
/// instance. If another one is, it is asked to show its window: the XDG
/// activation token we were started with (e.g. by Plasma's launcher) is
/// passed on, so that the window can come to the front.
pub fn claim_instance() -> Instance {
    let Some(path) = instance_socket() else {
        return Instance::Ours(InstanceClaim {
            lock: None,
            listener: None,
        });
    };
    let token = ["XDG_ACTIVATION_TOKEN", "DESKTOP_STARTUP_ID"]
        .iter()
        .filter_map(|v| std::env::var(v).ok())
        .find(|t| valid_token(t));
    let msg = match token {
        Some(t) => format!("show {t}\n"),
        None => "show\n".into(),
    };
    claim_at(&path, &msg, INSTANCE_PATIENCE)
}

/// The lock file of the instance socket `socket`.
fn instance_lock(socket: &Path) -> PathBuf {
    let mut name = socket.as_os_str().to_os_string();
    name.push(".lock");
    PathBuf::from(name)
}

/// `claim_instance` for the socket at `socket`.
///
/// The instance is the process holding an exclusive lock on the lock file.
/// The socket cannot say who it is: a start that found nobody listening used
/// to remove the socket and create its own, so of two starts a moment apart
/// (session restore and autostart, a double click) the second removed the
/// socket of the first and both ran, one of them out of reach for good. Nor
/// can a socket merely kept say it: one left by a crash is refused by every
/// later start, which would then all run. The kernel drops the lock with
/// the process: a socket nobody answers on is nobody's for whoever holds
/// the lock, and only that process replaces it.
fn claim_at(socket: &Path, msg: &str, patience: Duration) -> Instance {
    use std::os::fd::AsRawFd;
    use std::os::unix::fs::OpenOptionsExt;
    use std::os::unix::net::UnixListener;
    let listen = || {
        let _ = std::fs::remove_file(socket);
        UnixListener::bind(socket)
            .map_err(|e| eprintln!("single instance socket {}: {e}", socket.display()))
            .ok()
    };
    let lock_path = instance_lock(socket);
    // (closed on exec: a program we start does not keep the lock)
    let lock = match std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .open(&lock_path)
    {
        Ok(f) => f,
        Err(e) => return unlocked_claim(socket, msg, &lock_path, &e, listen),
    };
    let deadline = std::time::Instant::now() + patience;
    loop {
        // SAFETY: flock on a descriptor we own.
        if unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0 {
            // Someone answering without the lock is an instance all the
            // same: one that could not use the lock file, or of a version
            // that had none.
            if send_request(socket, msg) {
                return Instance::Shown;
            }
            return Instance::Ours(InstanceClaim {
                lock: Some(lock),
                listener: listen(),
            });
        }
        let e = std::io::Error::last_os_error();
        match e.kind() {
            std::io::ErrorKind::WouldBlock => {}
            std::io::ErrorKind::Interrupted => continue,
            _ => return unlocked_claim(socket, msg, &lock_path, &e, listen),
        }
        if send_request(socket, msg) {
            return Instance::Shown;
        }
        if std::time::Instant::now() >= deadline {
            return Instance::Busy;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// Without a usable lock file (a file system without locks, a runtime
/// directory we cannot write to): as before it existed, whoever answers on
/// the socket is the instance, and nobody answering means there is none.
fn unlocked_claim(
    socket: &Path,
    msg: &str,
    lock_path: &Path,
    error: &std::io::Error,
    listen: impl Fn() -> Option<std::os::unix::net::UnixListener>,
) -> Instance {
    eprintln!("single instance lock {}: {error}", lock_path.display());
    if send_request(socket, msg) {
        return Instance::Shown;
    }
    Instance::Ours(InstanceClaim {
        lock: None,
        listener: listen(),
    })
}

/// Sends `msg` to the instance listening on `socket`; false if there is none.
fn send_request(socket: &Path, msg: &str) -> bool {
    use std::io::Write;
    match std::os::unix::net::UnixStream::connect(socket) {
        Ok(mut s) => s.write_all(msg.as_bytes()).is_ok(),
        Err(_) => false,
    }
}

fn valid_token(t: &str) -> bool {
    !t.is_empty() && t.len() <= 512 && t.bytes().all(|b| b.is_ascii_graphic())
}

/// The activation token of a `show [TOKEN]` request.
fn parse_show(line: &str) -> Option<String> {
    let mut words = line.split_whitespace();
    if words.next() != Some("show") {
        return None;
    }
    words.next().filter(|t| valid_token(t)).map(str::to_string)
}

/// Answers the other starts asking this instance to show itself (those
/// that came since the claim waited on its socket).
pub fn listen_for_instances(core: Arc<Core>, claim: InstanceClaim) {
    use std::io::Read;
    let InstanceClaim { lock, listener } = claim;
    // Never closed: this process is the instance until it ends.
    std::mem::forget(lock);
    let Some(listener) = listener else {
        return;
    };
    std::thread::spawn(move || {
        for mut conn in listener.incoming().flatten() {
            let _ = conn.set_read_timeout(Some(Duration::from_secs(1)));
            let mut buf = Vec::new();
            let _ = (&mut conn).take(1024).read_to_end(&mut buf);
            let line = String::from_utf8_lossy(&buf);
            open(&core, Open::Window, parse_show(line.lines().next().unwrap_or("")));
        }
    });
}

// ---- signals ------------------------------------------------------------

/// Quits cleanly on SIGTERM / SIGINT / SIGHUP (session logout, systemd,
/// Ctrl+C). A second signal, or a quit taking longer than QUIT_GRACE,
/// ends the process at once.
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
        loop {
            let signo = tokio::select! {
                _ = term.recv() => libc::SIGTERM,
                _ = int.recv() => libc::SIGINT,
                _ = hup.recv() => libc::SIGHUP,
            };
            if QUIT_REQUESTED.swap(true, Ordering::SeqCst) {
                exit_now(signo);
            }
            c.bus.publish("ui", json!({"action": "quit"}));
            tokio::spawn(async move {
                tokio::time::sleep(QUIT_GRACE).await;
                exit_now(signo);
            });
        }
    });
}

fn exit_now(signo: i32) -> ! {
    eprintln!("sentry-ui: quitting at once (signal {signo})");
    // _exit: the Qt thread may still be running, so no exit handlers.
    // SAFETY: ends the process.
    unsafe { libc::_exit(128 + signo) }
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

    /// A system entry counts as enabled; disabling it writes a hidden user
    /// entry, enabling it again removes that.
    #[test]
    fn system_autostart_entry() {
        let dir = std::env::temp_dir().join(format!("sentry-ui-autostart-sys-{}", std::process::id()));
        let (home, sys) = (dir.join("home"), dir.join("xdg"));
        std::fs::create_dir_all(sys.join("autostart")).unwrap();
        let none = Autostart::in_dirs(&home, std::slice::from_ref(&sys));
        assert!(!none.enabled());
        none.set(true, "sentry-ui").unwrap();
        let user = std::fs::read_to_string(&none.user).unwrap();
        assert!(
            user.contains("\nExec=sentry-ui\n") && !user.contains("--background"),
            "{user}"
        );

        std::fs::remove_file(&none.user).unwrap();
        std::fs::write(
            sys.join("autostart").join(entry_name()),
            "[Desktop Entry]\nExec=sentry-ui\n",
        )
        .unwrap();
        let a = Autostart::in_dirs(&home, std::slice::from_ref(&sys));
        assert!(a.enabled());
        a.set(false, "sentry-ui").unwrap();
        assert!(std::fs::read_to_string(&a.user).unwrap().contains("Hidden=true"));
        assert!(!a.enabled());
        a.set(true, "sentry-ui").unwrap();
        assert!(!a.user.exists());
        assert!(a.enabled());
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn exec_quoting() {
        assert_eq!(exec_arg("/usr/bin/sentry-ui"), "/usr/bin/sentry-ui");
        assert_eq!(exec_arg("/tmp/my apps/sentry-ui"), "\"/tmp/my apps/sentry-ui\"");
        assert_eq!(exec_arg("/opt/100%/sentry-ui"), "/opt/100%%/sentry-ui");
        // inside quotes: \$ and \\, then each backslash doubled again
        assert_eq!(exec_arg("/a b/$x\\y"), "\"/a b/\\\\$x\\\\\\\\y\"");
    }

    #[test]
    fn instance_requests() {
        assert_eq!(parse_show("show"), None);
        assert_eq!(parse_show("show kwin-1234_abc"), Some("kwin-1234_abc".into()));
        assert_eq!(parse_show("show \u{1}bad"), None);
        assert_eq!(parse_show("quit token"), None);
    }

    /// A directory for one test's instance socket (short: socket paths are
    /// limited to about 100 bytes).
    fn instance_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("sentry-ui-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    /// The request the instance `claim` got from another start.
    fn request_received(claim: &InstanceClaim) -> String {
        use std::io::Read;
        let (mut conn, _) = claim.listener.as_ref().unwrap().accept().unwrap();
        let mut text = String::new();
        conn.read_to_string(&mut text).unwrap();
        text
    }

    /// Of two starts, the first is the instance and the second asks it to
    /// show itself, also when the first does not answer requests yet.
    #[test]
    fn second_start_asks_the_first() {
        let dir = instance_dir("claim");
        let socket = dir.join("s");
        let Instance::Ours(first) = claim_at(&socket, "show a\n", Duration::ZERO) else {
            panic!("the first start is not the instance");
        };
        assert!(first.lock.is_some() && first.listener.is_some());
        assert!(matches!(
            claim_at(&socket, "show tok-1\n", Duration::ZERO),
            Instance::Shown
        ));
        assert_eq!(request_received(&first), "show tok-1\n");
        // The socket of the instance is still its own: a third start reaches it.
        assert!(matches!(
            claim_at(&socket, "show tok-2\n", Duration::ZERO),
            Instance::Shown
        ));
        assert_eq!(request_received(&first), "show tok-2\n");
        // The instance ends (lock dropped, socket left behind): the next
        // start is the instance.
        drop(first);
        assert!(socket.exists());
        assert!(matches!(
            claim_at(&socket, "show b\n", Duration::ZERO),
            Instance::Ours(_)
        ));
        let _ = std::fs::remove_dir_all(dir);
    }

    /// Starts that overlap: exactly one is the instance, every other one
    /// reaches it.
    #[test]
    fn overlapping_starts_have_one_instance() {
        let dir = instance_dir("race");
        let socket = dir.join("s");
        let go = Arc::new(std::sync::Barrier::new(8));
        let starts: Vec<_> = (0..8)
            .map(|i| {
                let (socket, go) = (socket.clone(), go.clone());
                std::thread::spawn(move || {
                    go.wait();
                    claim_at(&socket, &format!("show {i}\n"), Duration::from_secs(5))
                })
            })
            .collect();
        let outcomes: Vec<Instance> = starts.into_iter().map(|t| t.join().unwrap()).collect();
        let ours: Vec<&InstanceClaim> = outcomes
            .iter()
            .filter_map(|o| match o {
                Instance::Ours(c) => Some(c),
                _ => None,
            })
            .collect();
        assert_eq!(ours.len(), 1, "instances among 8 overlapping starts");
        let shown = outcomes.iter().filter(|o| matches!(o, Instance::Shown)).count();
        assert_eq!(shown, 7);
        let mut requests: Vec<String> = (0..7).map(|_| request_received(ours[0])).collect();
        requests.sort();
        assert_eq!(requests.len(), 7);
        assert!(requests.iter().all(|r| r.starts_with("show ")), "{requests:?}");
        let _ = std::fs::remove_dir_all(dir);
    }

    /// A socket left by an instance that is gone (a crash, a kill) does not
    /// stand for an instance: the next start takes its place, and the one
    /// after reaches it.
    #[test]
    fn stale_socket_is_replaced() {
        let dir = instance_dir("stale");
        let socket = dir.join("s");
        drop(std::os::unix::net::UnixListener::bind(&socket).unwrap());
        assert!(socket.exists());
        assert!(!send_request(&socket, "show\n"));
        let Instance::Ours(first) = claim_at(&socket, "show\n", Duration::ZERO) else {
            panic!("a stale socket was taken for an instance");
        };
        assert!(matches!(
            claim_at(&socket, "show again\n", Duration::ZERO),
            Instance::Shown
        ));
        assert_eq!(request_received(&first), "show again\n");
        let _ = std::fs::remove_dir_all(dir);
    }

    /// An instance that answers on the socket without holding the lock (a
    /// version without the lock, a lock file that cannot be used) is not
    /// replaced.
    #[test]
    fn instance_without_lock_is_asked() {
        use std::io::Read;
        let dir = instance_dir("nolock");
        let socket = dir.join("s");
        let old = std::os::unix::net::UnixListener::bind(&socket).unwrap();
        assert!(matches!(
            claim_at(&socket, "show old\n", Duration::ZERO),
            Instance::Shown
        ));
        let (mut conn, _) = old.accept().unwrap();
        let mut text = String::new();
        conn.read_to_string(&mut text).unwrap();
        assert_eq!(text, "show old\n");
        let _ = std::fs::remove_dir_all(dir);
    }

    /// An instance that has the lock but no socket is still the instance:
    /// no second one starts beside it.
    #[test]
    fn locked_without_socket_is_busy() {
        let dir = instance_dir("busy");
        let socket = dir.join("s");
        let Instance::Ours(mut first) = claim_at(&socket, "show\n", Duration::ZERO) else {
            panic!("the first start is not the instance");
        };
        first.listener = None;
        let _ = std::fs::remove_file(&socket);
        assert!(matches!(
            claim_at(&socket, "show\n", Duration::from_millis(120)),
            Instance::Busy
        ));
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn private_fallback_directory() {
        use std::os::unix::fs::PermissionsExt;
        let base = std::env::temp_dir().join(format!("sentry-ui-instance-{}", std::process::id()));
        std::fs::create_dir_all(&base).unwrap();
        let fresh = base.join("fresh");
        assert_eq!(private_dir(&fresh), Ok(()));
        let mode = std::fs::metadata(&fresh).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o700);
        let readable = base.join("readable");
        std::fs::create_dir(&readable).unwrap();
        std::fs::set_permissions(&readable, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert_eq!(private_dir(&readable), Ok(()));
        let mode = std::fs::metadata(&readable).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o700);
        let open = base.join("open");
        std::fs::create_dir(&open).unwrap();
        std::fs::set_permissions(&open, std::fs::Permissions::from_mode(0o777)).unwrap();
        assert!(private_dir(&open).is_err());
        let link = base.join("link");
        std::os::unix::fs::symlink(&fresh, &link).unwrap();
        assert!(private_dir(&link).is_err());
        let _ = std::fs::remove_dir_all(base);
    }

    #[test]
    fn markup_is_escaped() {
        assert_eq!(
            escape_markup("sh -c 'a && b' <a href=\"x\">"),
            "sh -c 'a &amp;&amp; b' &lt;a href=\"x\"&gt;"
        );
    }
}
