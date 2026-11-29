//! Leveled, optionally colored logger mirroring OpenSnitch's `daemon/log`.
//!
//! Levels keep the upstream numeric values (`DEBUG=0 .. FATAL=5`, `TRACE=-1`)
//! because the GUI sends and displays them as integers.

use parking_lot::RwLock;
use std::borrow::Cow;
use std::fs::OpenOptions;
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::sync::atomic::{AtomicBool, AtomicI32, Ordering};

pub const TRACE: i32 = -1;
pub const DEBUG: i32 = 0;
pub const INFO: i32 = 1;
pub const IMPORTANT: i32 = 2;
pub const WARNING: i32 = 3;
pub const ERROR: i32 = 4;
pub const FATAL: i32 = 5;

pub const STDOUT_FILE: &str = "/dev/stdout";

const BOLD: &str = "\x1b[1m";
const DIM: &str = "\x1b[2m";
const RED: &str = "\x1b[31m";
const GREEN: &str = "\x1b[32m";
const YELLOW: &str = "\x1b[33m";
const FG_BLACK: &str = "\x1b[30m";
const FG_WHITE: &str = "\x1b[97m";
const BG_PURPLE: &str = "\x1b[45m";
const BG_RED: &str = "\x1b[41m";
const BG_GREEN: &str = "\x1b[42m";
const BG_YELLOW: &str = "\x1b[43m";
const BG_DGRAY: &str = "\x1b[100m";
const BG_LBLUE: &str = "\x1b[104m";
const RESET: &str = "\x1b[0m";

static MIN_LEVEL: AtomicI32 = AtomicI32::new(INFO);
static LOG_UTC: AtomicBool = AtomicBool::new(true);
static LOG_MICRO: AtomicBool = AtomicBool::new(false);
static WITH_COLORS: AtomicBool = AtomicBool::new(true);

enum Sink {
    Stdout,
    File(std::fs::File),
}

static OUTPUT: RwLock<Option<Sink>> = RwLock::new(None);

pub fn set_log_level(level: i32) {
    MIN_LEVEL.store(level, Ordering::Relaxed);
}

pub fn get_log_level() -> i32 {
    MIN_LEVEL.load(Ordering::Relaxed)
}

pub fn set_log_utc(v: bool) {
    LOG_UTC.store(v, Ordering::Relaxed);
}

pub fn set_log_micro(v: bool) {
    LOG_MICRO.store(v, Ordering::Relaxed);
}

pub fn enabled(level: i32) -> bool {
    level >= get_log_level()
}

/// Redirects the output to `path`. `/dev/stdout` keeps colors, any other
/// file disables them. A symbolic link is not followed (but those of /dev,
/// as /dev/stderr): one put in /var/log, which a group may write, would
/// make root write where it points.
pub fn open_file(path: &str) -> std::io::Result<()> {
    if path.is_empty() || path == STDOUT_FILE {
        WITH_COLORS.store(true, Ordering::Relaxed);
        *OUTPUT.write() = Some(Sink::Stdout);
        return Ok(());
    }
    let mut options = OpenOptions::new();
    options.create(true).append(true);
    if !path.starts_with("/dev/") {
        options.custom_flags(libc::O_NOFOLLOW);
    }
    let f = options.open(path)?;
    WITH_COLORS.store(false, Ordering::Relaxed);
    *OUTPUT.write() = Some(Sink::File(f));
    Ok(())
}

pub fn close() {
    *OUTPUT.write() = None;
}

fn wrap(s: &str, effect: &str) -> String {
    if WITH_COLORS.load(Ordering::Relaxed) {
        format!("{effect}{s}{RESET}")
    } else {
        s.to_string()
    }
}

pub fn bold(s: &str) -> String {
    wrap(s, BOLD)
}
pub fn dim(s: &str) -> String {
    wrap(s, DIM)
}
pub fn red(s: &str) -> String {
    wrap(s, RED)
}
pub fn green(s: &str) -> String {
    wrap(s, GREEN)
}
pub fn yellow(s: &str) -> String {
    wrap(s, YELLOW)
}

fn label(level: i32) -> (&'static str, String) {
    match level {
        TRACE => ("TRC", format!("{FG_WHITE}{BG_PURPLE}")),
        DEBUG => ("DBG", format!("{DIM}{FG_BLACK}{BG_DGRAY}")),
        INFO => ("INF", format!("{FG_WHITE}{BG_GREEN}")),
        IMPORTANT => ("IMP", format!("{FG_WHITE}{BG_LBLUE}")),
        WARNING => ("WAR", format!("{FG_WHITE}{BG_YELLOW}")),
        ERROR => ("ERR", format!("{FG_WHITE}{BG_RED}")),
        _ => ("!!!", format!("{FG_WHITE}{BG_RED}{BOLD}")),
    }
}

fn timestamp() -> String {
    let fmt = if LOG_MICRO.load(Ordering::Relaxed) {
        "%Y-%m-%d %H:%M:%S%.6f"
    } else {
        "%Y-%m-%d %H:%M:%S"
    };
    if LOG_UTC.load(Ordering::Relaxed) {
        chrono::Utc::now().format(fmt).to_string()
    } else {
        chrono::Local::now().format(fmt).to_string()
    }
}

fn write_raw(line: &str) {
    let mut out = OUTPUT.write();
    match out.as_mut() {
        Some(Sink::File(f)) => {
            let _ = f.write_all(line.as_bytes());
        }
        _ => {
            let mut stdout = std::io::stdout().lock();
            let _ = stdout.write_all(line.as_bytes());
            let _ = stdout.flush();
        }
    }
}

pub fn raw(msg: &str) {
    write_raw(msg);
}

/// The length of the color (SGR) escape `s` starts with, if it does.
fn color_escape(s: &str) -> Option<usize> {
    let codes = s.strip_prefix("\x1b[")?;
    let end = codes.find(|c: char| !c.is_ascii_digit() && c != ';')?;
    codes[end..].starts_with('m').then_some(2 + end + 1)
}

/// A message is one line: its control characters (a program chooses its
/// path and its arguments, a new line would start a forged message) are
/// written the way they are typed, but tabs and the colors of [`bold`],
/// [`red`]...
fn one_line(msg: &str) -> Cow<'_, str> {
    if !msg.contains(|c: char| c.is_control() && c != '\t') {
        return msg.into();
    }
    let mut out = String::with_capacity(msg.len() + 8);
    let mut i = 0;
    while let Some(c) = msg[i..].chars().next() {
        if let Some(n) = color_escape(&msg[i..]) {
            out.push_str(&msg[i..i + n]);
            i += n;
            continue;
        }
        match c {
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push(c),
            c if c.is_control() => out.push_str(&format!("\\u{{{:x}}}", c as u32)),
            c => out.push(c),
        }
        i += c.len_utf8();
    }
    out.into()
}

pub fn log(level: i32, msg: std::fmt::Arguments<'_>) {
    if !enabled(level) {
        return;
    }
    let (lbl, color) = label(level);
    let msg = msg.to_string();
    let line = format!(
        "[{}] {} {}\n",
        timestamp(),
        wrap(&format!(" {lbl} "), &color),
        one_line(&msg)
    );
    write_raw(&line);
}

#[macro_export]
macro_rules! trace {
    ($($arg:tt)*) => { $crate::log::log($crate::log::TRACE, format_args!($($arg)*)) };
}
#[macro_export]
macro_rules! debug {
    ($($arg:tt)*) => { $crate::log::log($crate::log::DEBUG, format_args!($($arg)*)) };
}
#[macro_export]
macro_rules! info {
    ($($arg:tt)*) => { $crate::log::log($crate::log::INFO, format_args!($($arg)*)) };
}
#[macro_export]
macro_rules! important {
    ($($arg:tt)*) => { $crate::log::log($crate::log::IMPORTANT, format_args!($($arg)*)) };
}
#[macro_export]
macro_rules! warning {
    ($($arg:tt)*) => { $crate::log::log($crate::log::WARNING, format_args!($($arg)*)) };
}
#[macro_export]
macro_rules! error {
    ($($arg:tt)*) => { $crate::log::log($crate::log::ERROR, format_args!($($arg)*)) };
}
#[macro_export]
macro_rules! fatal {
    ($($arg:tt)*) => {{
        $crate::log::log($crate::log::FATAL, format_args!($($arg)*));
        std::process::exit(1)
    }};
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn one_line_per_message() {
        assert_eq!(
            one_line("/tmp/x\n[2026-01-01 00:00:00]  ERR  forged"),
            "/tmp/x\\n[2026-01-01 00:00:00]  ERR  forged"
        );
        assert_eq!(one_line("a\rb\u{7}c\td\u{85}é"), "a\\rb\\u{7}c\td\\u{85}é");
        // the daemon's colors stay, other escapes are shown
        let colored = format!("{BOLD}{RED}x{RESET} {FG_WHITE}{BG_RED}y{RESET}");
        assert_eq!(one_line(&colored), colored);
        assert_eq!(one_line("\x1b]0;title\x07"), "\\u{1b}]0;title\\u{7}");
        assert_eq!(one_line("\x1b[2J\x1b[1"), "\\u{1b}[2J\\u{1b}[1");
        assert!(matches!(one_line("plain"), Cow::Borrowed(_)));
    }

    #[test]
    fn log_file_is_not_a_link() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("ld.so.preload");
        let link = dir.path().join("opensnitchd.log");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        let e = open_file(link.to_str().unwrap()).unwrap_err();
        assert_eq!(e.raw_os_error(), Some(libc::ELOOP), "{e}");
        assert!(!target.exists());
    }
}
