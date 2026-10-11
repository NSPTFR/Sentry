//! Sentry GUI: a KDE Plasma (Qt 6 / Kirigami) interface for Sentry and
//! OpenSnitch daemons.

mod bridge;
mod integration;

use clap::Parser;
use sentry_ui_core::{settings, Core, Settings};
use std::ffi::{CString, OsString};
use std::sync::OnceLock;

#[derive(Parser, Debug, Clone, serde::Serialize)]
#[command(name = "sentry-ui", version, about = "Sentry application firewall GUI")]
pub struct Args {
    /// Address daemons connect to, for this run only (the settings keep
    /// theirs), e.g. unix:///tmp/osui.sock or 0.0.0.0:50051.
    #[arg(long)]
    pub socket: Option<String>,
    /// Settings file (default: ~/.config/sentry-ui/settings.json).
    #[arg(long)]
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

pub static ARGS: OnceLock<Args> = OnceLock::new();
/// Problems found while starting (`{title, body}`), shown once the window
/// and the tray exist (bus events published before would be lost).
pub static STARTUP_WARNINGS: OnceLock<Vec<serde_json::Value>> = OnceLock::new();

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
        Ok(()) => format!(
            "{} could not be read ({e}). The default settings are used; the old file was saved as {}.",
            path.display(),
            bak.display()
        ),
        Err(re) => format!(
            "{} could not be read ({e}) nor moved aside ({re}). The default settings are used, and saving \
             them will replace that file.",
            path.display()
        ),
    };
    eprintln!("{body}");
    warnings.push(serde_json::json!({"title": "Settings reset", "body": body}));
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

fn main() {
    let args = Args::parse_from(without_qt_options(std::env::args_os()));
    if !args.selftest && integration::activate_running_instance() {
        eprintln!("sentry-ui is already running: showing its window");
        return;
    }
    let path = args.settings.clone().unwrap_or_else(settings::default_path);
    let mut warnings = Vec::new();
    let s = load_settings(&path, &mut warnings);
    let _ = STARTUP_WARNINGS.set(warnings);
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
    if !args.selftest {
        integration::start(core.clone());
        integration::listen_for_instances(core.clone());
    }
    let _ = ARGS.set(args);

    // Qt keeps pointers to argv for the lifetime of the application.
    let argv: Vec<CString> = std::env::args().map(|a| CString::new(a).unwrap_or_default()).collect();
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
