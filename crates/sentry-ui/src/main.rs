//! Sentry GUI: a KDE Plasma (Qt 6 / Kirigami) interface for Sentry daemons.

// First: its macros (tr!, trn!) are for the modules below.
#[macro_use]
mod i18n;
mod bridge;
mod integration;
#[cfg(test)]
mod qml_sources;

use clap::Parser;
use sentry_ui_core::{settings, Core, Settings};
use std::ffi::{CString, OsString};
use std::sync::OnceLock;

#[derive(Parser, Debug, Clone, serde::Serialize)]
#[command(name = "sentry-ui", version, about = "Sentry application firewall GUI")]
pub struct Args {
    /// Address daemons connect to, for this run only (the settings keep
    /// theirs), e.g. unix:///tmp/sentry-ui.sock or 0.0.0.0:50051.
    #[arg(long)]
    pub socket: Option<String>,
    /// Settings file (default: ~/.config/sentry-ui/settings.json).
    #[arg(long)]
    #[serde(serialize_with = "lossy_path")]
    pub settings: Option<std::path::PathBuf>,
    /// Start hidden in the system tray, and stay hidden even when there
    /// is no tray.
    #[arg(long)]
    pub background: bool,
    /// Load every page and dialog, then exit (0 on success). For CI.
    #[arg(long, hide = true)]
    pub selftest: bool,
    /// With --selftest: save a PNG of every step into this directory.
    #[arg(long, hide = true)]
    pub screenshots: Option<String>,
}

/// A path for QML (`app.info`), which only shows it: what is not UTF-8 in
/// it is replaced. serde refuses such a path, and the method would panic.
fn lossy_path<S: serde::Serializer>(path: &Option<std::path::PathBuf>, s: S) -> Result<S::Ok, S::Error> {
    match path {
        Some(p) => s.serialize_some(&p.to_string_lossy()),
        None => s.serialize_none(),
    }
}

pub static ARGS: OnceLock<Args> = OnceLock::new();
/// Problems found while starting (`{title, body}`), shown once the window
/// and the tray exist (bus events published before would be lost).
pub static STARTUP_WARNINGS: OnceLock<Vec<serde_json::Value>> = OnceLock::new();
/// Where the window keeps its size, maximized state and last page.
pub static STATE_FILE: OnceLock<std::path::PathBuf> = OnceLock::new();

/// The window state file: `sentry-uistaterc` in `$XDG_STATE_HOME` (like
/// KDE applications), or next to the `--settings` file (another profile,
/// tests).
fn state_file(settings: Option<&std::path::Path>) -> std::path::PathBuf {
    const NAME: &str = "sentry-uistaterc";
    if let Some(path) = settings {
        let path = std::path::absolute(path).unwrap_or_else(|_| path.to_path_buf());
        return path.parent().map_or_else(|| NAME.into(), |d| d.join(NAME));
    }
    let base = std::env::var("XDG_STATE_HOME")
        .ok()
        .filter(|s| s.starts_with('/'))
        .unwrap_or_else(|| {
            format!(
                "{}/.local/state",
                std::env::var("HOME").unwrap_or_else(|_| "/tmp".into())
            )
        });
    std::path::PathBuf::from(base).join(NAME)
}

/// `path` as a `file://` URL (for QML), percent-encoding what a URL
/// can't hold as is.
pub fn file_url(path: &std::path::Path) -> String {
    use std::os::unix::ffi::OsStrExt;
    let mut url = String::from("file://");
    for &b in path.as_os_str().as_bytes() {
        if b.is_ascii_alphanumeric() || b"/-._~".contains(&b) {
            url.push(b as char);
        } else {
            url.push_str(&format!("%{b:02X}"));
        }
    }
    url
}

/// Loads the settings. A file that can't be read is moved aside (so the
/// next save doesn't overwrite it) and the defaults are used, with a
/// warning for the user.
fn load_settings(path: &std::path::Path, warnings: &mut Vec<serde_json::Value>) -> Settings {
    let e = match Settings::load(path) {
        Ok(s) => return s,
        Err(e) => e,
    };
    let mut name = path.file_name().unwrap_or_default().to_os_string();
    name.push(".bak");
    let bak = path.with_file_name(name);
    let body = match std::fs::rename(path, &bak) {
        Ok(()) => tr!(
            "%1 could not be read (%2). The default settings are used; the old file was saved as %3.",
            path.display().to_string(),
            e.to_string(),
            bak.display().to_string()
        ),
        Err(re) => tr!(
            "%1 could not be read (%2) nor moved aside (%3). The default settings are used, and saving \
             them will replace that file.",
            path.display().to_string(),
            e.to_string(),
            re.to_string()
        ),
    };
    eprintln!("{body}");
    warnings.push(serde_json::json!({"title": tr!("Settings reset"), "body": body}));
    Settings::default()
}

/// Qt's standard command-line options taking a value (`-session ID`, also
/// `--session ID` and `-session=ID`), e.g. from X11 session restore.
const QT_VALUE_OPTIONS: &[&str] = &[
    "platform",
    "platformpluginpath",
    "platformtheme",
    "plugin",
    "qmljsdebugger",
    "qwindowgeometry",
    "geometry",
    "qwindowicon",
    "qwindowtitle",
    "title",
    "session",
    "display",
    "name",
    "style",
    "stylesheet",
];
/// Qt's standard options without a value.
const QT_FLAGS: &[&str] = &["reverse", "widgetcount", "nograb", "dograb", "sync", "testability"];

/// The command line without Qt's standard options, which QApplication
/// handles (it gets the full command line).
fn without_qt_options(args: impl IntoIterator<Item = OsString>) -> Vec<OsString> {
    let mut out = Vec::new();
    let mut args = args.into_iter();
    if let Some(program) = args.next() {
        out.push(program);
    }
    while let Some(arg) = args.next() {
        let name = arg
            .to_str()
            .and_then(|a| a.strip_prefix("--").or_else(|| a.strip_prefix('-')))
            .map(|a| a.split_once('=').map_or((a, false), |(n, _)| (n, true)));
        match name {
            Some((n, inline)) if QT_VALUE_OPTIONS.contains(&n) => {
                if !inline {
                    args.next();
                }
            }
            Some((n, false)) if QT_FLAGS.contains(&n) => {}
            _ => out.push(arg),
        }
    }
    out
}

extern "C" {
    fn sentry_ui_exec(argc: i32, argv: *mut *mut std::os::raw::c_char, qml_url: *const std::os::raw::c_char) -> i32;
}

/// The command line as C strings, for Qt: the arguments byte for byte.
/// `std::env::args()` panics on one that is not UTF-8 (a path can be any
/// bytes, and clap takes such a `--settings`), which here would be after the
/// server started.
fn c_args(args: impl IntoIterator<Item = OsString>) -> Vec<CString> {
    use std::os::unix::ffi::OsStringExt;
    args.into_iter()
        // (an argument has no NUL byte: it came as a C string)
        .map(|a| CString::new(a.into_vec()).unwrap_or_default())
        .collect()
}

fn main() {
    let args = Args::parse_from(without_qt_options(std::env::args_os()));
    i18n::init();
    // Before anything starts: two instances must never both listen for
    // daemons. --selftest runs beside an instance.
    let instance = if args.selftest {
        None
    } else {
        match integration::claim_instance() {
            integration::Instance::Ours(claim) => Some(claim),
            integration::Instance::Shown => {
                eprintln!("sentry-ui is already running: showing its window");
                return;
            }
            integration::Instance::Busy => {
                eprintln!("sentry-ui is already running but does not answer: not starting another one");
                std::process::exit(1);
            }
        }
    };
    let path = args.settings.clone().unwrap_or_else(settings::default_path);
    let mut warnings = Vec::new();
    let s = load_settings(&path, &mut warnings);
    let _ = STARTUP_WARNINGS.set(warnings);
    let state = state_file(args.settings.as_deref());
    if let Some(dir) = state.parent() {
        let _ = std::fs::create_dir_all(dir);
    }
    let _ = STATE_FILE.set(state);
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .thread_name("sentry-ui-rt")
        .build()
        .expect("tokio runtime");
    let core = Core::new(s, path, rt.handle().clone()).expect("core");
    // --socket is used for this run only, never saved.
    core.set_address_override(args.socket.clone());
    core.start();
    bridge::set_core(core.clone());
    integration::handle_signals(core.clone());
    if let Some(claim) = instance {
        integration::start(core.clone());
        integration::listen_for_instances(core.clone(), claim);
    }
    let _ = ARGS.set(args);

    // Qt keeps pointers to argv for the lifetime of the application.
    let argv = c_args(std::env::args_os());
    let mut ptrs: Vec<*mut std::os::raw::c_char> = argv.iter().map(|a| a.as_ptr() as *mut _).collect();
    ptrs.push(std::ptr::null_mut());
    let url = CString::new("qrc:/qt/qml/org/sentry/ui/qml/Main.qml").unwrap();
    // SAFETY: argv/url outlive the call; the C++ side only reads them.
    let code = unsafe { sentry_ui_exec(argv.len() as i32, ptrs.as_mut_ptr(), url.as_ptr()) };
    core.stop();
    rt.shutdown_timeout(std::time::Duration::from_secs(1));
    std::process::exit(code);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn arguments_keep_their_bytes() {
        use std::os::unix::ffi::OsStringExt;
        let args = vec![
            OsString::from("sentry-ui"),
            OsString::from("--settings"),
            // Latin-1 "é": not UTF-8
            OsString::from_vec(b"/tmp/caf\xe9/settings.json".to_vec()),
        ];
        let c = c_args(args.clone());
        assert_eq!(c.len(), 3);
        assert_eq!(c[0].as_bytes(), b"sentry-ui");
        assert_eq!(c[2].as_bytes(), b"/tmp/caf\xe9/settings.json");

        // parsed, and given to QML (app.info) without a panic
        let parsed = Args::parse_from(args);
        assert_eq!(
            parsed.settings.as_deref().map(|p| p.as_os_str().as_encoded_bytes()),
            Some(&b"/tmp/caf\xe9/settings.json"[..])
        );
        let shown = serde_json::json!({ "args": parsed });
        assert_eq!(shown["args"]["settings"], "/tmp/caf\u{fffd}/settings.json");
        assert_eq!(shown["args"]["background"], false);
        let none = serde_json::json!({ "args": Args::parse_from(["sentry-ui"]) });
        assert!(none["args"]["settings"].is_null());
    }

    #[test]
    fn window_state_file() {
        assert_eq!(
            state_file(Some(std::path::Path::new("/tmp/a b/s.json"))),
            std::path::PathBuf::from("/tmp/a b/sentry-uistaterc")
        );
        assert!(state_file(Some(std::path::Path::new("s.json"))).is_absolute());
        assert!(state_file(None).ends_with("sentry-uistaterc"));
        assert_eq!(
            file_url(std::path::Path::new("/tmp/a b/#1é")),
            "file:///tmp/a%20b/%231%C3%A9"
        );
    }

    #[test]
    fn qt_options_are_left_to_qt() {
        let args = |a: &[&str]| a.iter().map(OsString::from).collect::<Vec<_>>();
        assert_eq!(
            without_qt_options(args(&["sentry-ui", "-session", "1234abcd", "--background"])),
            args(&["sentry-ui", "--background"])
        );
        assert_eq!(
            without_qt_options(args(&[
                "sentry-ui",
                "-platform",
                "offscreen",
                "-reverse",
                "-style=Breeze",
                "--qwindowtitle",
                "T",
                "--socket",
                "unix:///tmp/s.sock",
            ])),
            args(&["sentry-ui", "--socket", "unix:///tmp/s.sock"])
        );
        let parsed = Args::try_parse_from(without_qt_options(args(&["sentry-ui", "-session", "x", "--selftest"])));
        assert!(parsed.is_ok_and(|a| a.selftest));
    }

    #[test]
    fn malformed_settings_are_moved_aside() {
        let dir = std::env::temp_dir().join(format!("sentry-ui-settings-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("settings.json");
        let mut warnings = Vec::new();
        // missing: defaults, no warning
        assert_eq!(load_settings(&path, &mut warnings), Settings::default());
        assert!(warnings.is_empty());
        std::fs::write(&path, "{broken").unwrap();
        assert_eq!(load_settings(&path, &mut warnings), Settings::default());
        assert!(!path.exists());
        assert_eq!(
            std::fs::read_to_string(dir.join("settings.json.bak")).unwrap(),
            "{broken"
        );
        assert_eq!(warnings.len(), 1);
        assert!(warnings[0]["body"].as_str().unwrap().contains("settings.json.bak"));
        let _ = std::fs::remove_dir_all(dir);
    }
}
