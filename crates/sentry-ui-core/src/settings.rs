//! GUI settings, stored as JSON in `$XDG_CONFIG_HOME/sentry-ui/settings.json`.

use serde::{Deserialize, Serialize};
use std::path::PathBuf;

pub const DEFAULT_ADDRESS: &str = "unix:///tmp/osui.sock";
pub const DEFAULT_MISSED_PROMPT_TEMPLATE: &str =
    "%rule.action% action applied %node.addr%\nCommand line: %conn.process_args%";

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct ServerSettings {
    /// `unix:///path`, `unix-abstract:name` or `host:port` / `[::]:port`.
    pub address: String,
    /// "simple", "tls-simple" or "tls-mutual".
    pub auth_type: String,
    pub ca_cert: String,
    pub server_cert: String,
    pub server_key: String,
    /// Seconds without ping before a node is shown offline.
    pub node_timeout_secs: u32,
    /// Largest message accepted from daemons, in MiB (upstream offers 4, 8
    /// and 16; netstat snapshots of busy hosts can exceed 4).
    #[serde(rename = "maxMessageMiB")]
    pub max_message_mib: u32,
}

impl ServerSettings {
    /// Whether `other` needs a server restart: a different address, TLS
    /// setup or message limit (not the node timeout, read live).
    pub fn listener_changed(&self, other: &ServerSettings) -> bool {
        let key = |s: &ServerSettings| {
            (
                s.address.trim().to_string(),
                s.auth_type.clone(),
                s.ca_cert.clone(),
                s.server_cert.clone(),
                s.server_key.clone(),
                s.max_message_mib,
            )
        };
        key(self) != key(other)
    }
}

impl Default for ServerSettings {
    fn default() -> Self {
        ServerSettings {
            address: DEFAULT_ADDRESS.into(),
            auth_type: "simple".into(),
            ca_cert: String::new(),
            server_cert: String::new(),
            server_key: String::new(),
            node_timeout_secs: 10,
            max_message_mib: 16,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct PromptSettings {
    /// Seconds before the default answer is applied (0 = no countdown: wait
    /// for the user, within the daemon's own 120s limit).
    pub timeout_secs: u32,
    pub default_action: String,
    pub default_duration: String,
    /// Default target: one of `rulebuilder::DEFAULT_TARGETS`.
    pub default_target: String,
    /// Where the prompt appears: center, top-right, bottom-right, top-left,
    /// bottom-left.
    pub position: String,
    /// Answer automatically with the defaults, never showing the prompt.
    pub disable_popups: bool,
    /// Show the advanced section (extra conditions) expanded.
    pub show_advanced: bool,
    /// Which advanced conditions are pre-checked.
    pub advanced_dst_ip: bool,
    pub advanced_dst_port: bool,
    pub advanced_uid: bool,
    pub advanced_checksum: bool,
}

impl Default for PromptSettings {
    fn default() -> Self {
        PromptSettings {
            timeout_secs: 30,
            default_action: "deny".into(),
            default_duration: "12h".into(),
            default_target: "process_path".into(),
            position: "center".into(),
            disable_popups: false,
            show_advanced: false,
            advanced_dst_ip: false,
            advanced_dst_port: false,
            advanced_uid: false,
            advanced_checksum: false,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct DbSettings {
    /// Empty: in memory.
    pub file: String,
    /// Delete events older than this (0 = keep).
    pub max_days: u32,
    /// Keep at most this many connection events (0 = unlimited).
    pub max_rows: u64,
}

impl Default for DbSettings {
    fn default() -> Self {
        DbSettings {
            file: String::new(),
            max_days: 0,
            max_rows: 50_000,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct UiSettings {
    /// Desktop notifications at all.
    pub notifications: bool,
    /// Desktop notifications for alerts sent by daemons.
    pub notify_alerts: bool,
    /// Notify when a prompt was answered automatically (timeout).
    pub notify_missed_prompts: bool,
    /// Text of that notification; placeholders: %rule.action%,
    /// %node.addr%, %node.hostname%, %conn.process_args%, %conn.process_cwd%,
    /// %conn.dsthost%, %conn.dstip%, %conn.dstport%, %conn.srcip%,
    /// %conn.srcport%, %conn.proto%, %conn.process%.
    pub missed_prompt_template: String,
    /// Remember whether interception was paused, and re-apply it when a
    /// daemon connects.
    pub persist_interception: bool,
    pub interception_enabled: bool,
    /// Seconds between refreshes of the live views (0 = immediate).
    pub refresh_secs: u32,
    /// Desktop notification when a node connects / disconnects.
    pub notify_nodes: bool,
    /// Closing the main window keeps the app in the system tray.
    pub close_to_tray: bool,
    pub start_hidden: bool,
}

impl Default for UiSettings {
    fn default() -> Self {
        UiSettings {
            notifications: true,
            notify_alerts: true,
            notify_missed_prompts: true,
            missed_prompt_template: DEFAULT_MISSED_PROMPT_TEMPLATE.into(),
            persist_interception: false,
            interception_enabled: true,
            refresh_secs: 0,
            notify_nodes: false,
            close_to_tray: true,
            start_hidden: false,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct Settings {
    pub server: ServerSettings,
    pub prompt: PromptSettings,
    pub db: DbSettings,
    pub ui: UiSettings,
}

pub fn config_dir() -> PathBuf {
    let base = std::env::var("XDG_CONFIG_HOME")
        .ok()
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| format!("{}/.config", std::env::var("HOME").unwrap_or_else(|_| "/tmp".into())));
    PathBuf::from(base).join("sentry-ui")
}

pub fn default_path() -> PathBuf {
    config_dir().join("settings.json")
}

/// Local socket addresses to suggest for `server.address`, as upstream:
/// the default, then `osui.sock` in OpenSnitch's per-user directories
/// (`/run/user/UID/opensnitch`, `/var/run/user/UID/opensnitch`) when they
/// exist (once when both are the same directory).
pub fn socket_presets() -> Vec<String> {
    // SAFETY: getuid() cannot fail.
    let uid = unsafe { libc::getuid() };
    socket_presets_in(&[
        PathBuf::from(format!("/run/user/{uid}/opensnitch")),
        PathBuf::from(format!("/var/run/user/{uid}/opensnitch")),
    ])
}

fn socket_presets_in(dirs: &[PathBuf]) -> Vec<String> {
    let mut out = vec![DEFAULT_ADDRESS.to_string()];
    let mut seen = Vec::new();
    for dir in dirs.iter().filter(|d| d.is_dir()) {
        let real = std::fs::canonicalize(dir).unwrap_or_else(|_| dir.clone());
        if !seen.contains(&real) {
            out.push(format!("unix://{}", dir.join("osui.sock").display()));
            seen.push(real);
        }
    }
    out
}

impl Settings {
    /// Loads settings; a missing file yields the defaults, a malformed one
    /// an error (so it isn't silently overwritten).
    pub fn load(path: &std::path::Path) -> anyhow::Result<Settings> {
        match std::fs::read_to_string(path) {
            Ok(raw) => Ok(serde_json::from_str(&raw)?),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Settings::default()),
            Err(e) => Err(e.into()),
        }
    }

    pub fn save(&self, path: &std::path::Path) -> anyhow::Result<()> {
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir)?;
        }
        let tmp = path.with_extension("json.tmp");
        std::fs::write(&tmp, serde_json::to_string_pretty(self)?)?;
        std::fs::rename(tmp, path)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_and_defaults() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("a/settings.json");
        assert_eq!(Settings::load(&p).unwrap(), Settings::default());
        let mut s = Settings::default();
        s.prompt.timeout_secs = 30;
        s.server.address = "127.0.0.1:50051".into();
        s.save(&p).unwrap();
        assert_eq!(Settings::load(&p).unwrap(), s);
        std::fs::write(&p, r#"{"prompt":{"timeoutSecs":5}}"#).unwrap();
        let partial = Settings::load(&p).unwrap();
        assert_eq!(partial.prompt.timeout_secs, 5);
        assert_eq!(partial.server.address, DEFAULT_ADDRESS);
        std::fs::write(&p, "{broken").unwrap();
        assert!(Settings::load(&p).is_err());
    }

    #[test]
    fn listener_changes() {
        let a = ServerSettings::default();
        let mut b = a.clone();
        b.node_timeout_secs = 30;
        assert!(!a.listener_changed(&b));
        b.address = format!(" {} ", a.address);
        assert!(!a.listener_changed(&b));
        b.max_message_mib = 32;
        assert!(a.listener_changed(&b));
        let mut c = a.clone();
        c.auth_type = "tls-simple".into();
        assert!(a.listener_changed(&c));
        assert_eq!(serde_json::to_value(&a).unwrap()["maxMessageMiB"], 16);
    }

    #[test]
    fn socket_presets_of_existing_directories() {
        let dir = tempfile::tempdir().unwrap();
        let run = dir.path().join("run/user/1000/opensnitch");
        let var_run = dir.path().join("var/run");
        let missing = dir.path().join("missing/opensnitch");
        assert_eq!(socket_presets_in(std::slice::from_ref(&missing)), [DEFAULT_ADDRESS]);
        std::fs::create_dir_all(&run).unwrap();
        std::fs::create_dir_all(dir.path().join("var")).unwrap();
        // /var/run is usually a link to /run: offered once.
        std::os::unix::fs::symlink(dir.path().join("run"), &var_run).unwrap();
        let presets = socket_presets_in(&[run.clone(), var_run.join("user/1000/opensnitch"), missing]);
        assert_eq!(
            presets,
            [
                DEFAULT_ADDRESS.to_string(),
                format!("unix://{}/osui.sock", run.display())
            ]
        );
        assert_eq!(socket_presets()[0], DEFAULT_ADDRESS);
    }
}
