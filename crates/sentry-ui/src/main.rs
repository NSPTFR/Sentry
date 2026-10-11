//! Sentry GUI: a KDE Plasma (Qt 6 / Kirigami) interface for Sentry and
//! OpenSnitch daemons.

mod bridge;
mod integration;

use clap::Parser;
use sentry_ui_core::{settings, Core, Settings};
use std::ffi::CString;
use std::sync::OnceLock;

#[derive(Parser, Debug, Clone, serde::Serialize)]
#[command(name = "sentry-ui", version, about = "Sentry application firewall GUI")]
pub struct Args {
    /// Address daemons connect to (overrides the settings), e.g.
    /// unix:///tmp/osui.sock or 0.0.0.0:50051.
    #[arg(long)]
    pub socket: Option<String>,
    /// Settings file (default: ~/.config/sentry-ui/settings.json).
    #[arg(long)]
    pub settings: Option<std::path::PathBuf>,
    /// Start hidden in the system tray.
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

extern "C" {
    fn sentry_ui_exec(argc: i32, argv: *mut *mut std::os::raw::c_char, qml_url: *const std::os::raw::c_char) -> i32;
}

fn main() {
    let args = Args::parse();
    if !args.selftest && integration::activate_running_instance() {
        eprintln!("sentry-ui is already running: showing its window");
        return;
    }
    let path = args.settings.clone().unwrap_or_else(settings::default_path);
    let mut s = match Settings::load(&path) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("error reading {}: {e}; using defaults", path.display());
            Settings::default()
        }
    };
    if let Some(addr) = &args.socket {
        s.server.address = addr.clone();
    }
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .thread_name("sentry-ui-rt")
        .build()
        .expect("tokio runtime");
    let core = Core::new(s, path, rt.handle().clone()).expect("core");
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
