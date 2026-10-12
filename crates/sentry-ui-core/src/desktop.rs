//! Application name and icon lookup from `.desktop` files, so prompts can
//! show "Firefox" with its icon instead of `/usr/lib/firefox/firefox`.

use parking_lot::RwLock;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::LazyLock;
use std::time::{Duration, Instant};

#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize)]
pub struct AppInfo {
    pub name: String,
    pub icon: String,
    pub desktop_file: String,
}

struct Index {
    by_exec: HashMap<String, AppInfo>,
    built: Option<Instant>,
}

static INDEX: LazyLock<RwLock<Index>> = LazyLock::new(|| {
    RwLock::new(Index {
        by_exec: HashMap::new(),
        built: None,
    })
});

const REFRESH: Duration = Duration::from_secs(60);

fn data_dirs() -> Vec<PathBuf> {
    let home = std::env::var("HOME").unwrap_or_default();
    let data_home = std::env::var("XDG_DATA_HOME").unwrap_or_else(|_| format!("{home}/.local/share"));
    let dirs = std::env::var("XDG_DATA_DIRS").unwrap_or_else(|_| "/usr/local/share:/usr/share".into());
    std::iter::once(data_home)
        .chain(dirs.split(':').map(String::from))
        .chain([
            "/var/lib/flatpak/exports/share".to_string(),
            format!("{home}/.local/share/flatpak/exports/share"),
        ])
        .map(|d| PathBuf::from(d).join("applications"))
        .collect()
}

/// Parses the `[Desktop Entry]` group of a desktop file.
pub fn parse_desktop_entry(content: &str) -> Option<(String, String, String)> {
    let mut in_entry = false;
    let (mut name, mut icon, mut exec, mut try_exec) = (None, None, None, None);
    let mut hidden = false;
    for line in content.lines() {
        let line = line.trim();
        if line.starts_with('[') {
            in_entry = line == "[Desktop Entry]";
            continue;
        }
        if !in_entry {
            continue;
        }
        let Some((k, v)) = line.split_once('=') else { continue };
        match k.trim() {
            "Name" => name = Some(v.trim().to_string()),
            "Icon" => icon = Some(v.trim().to_string()),
            "Exec" => exec = Some(v.trim().to_string()),
            "TryExec" => try_exec = Some(v.trim().to_string()),
            "NoDisplay" | "Hidden" if v.trim() == "true" => hidden = true,
            _ => {}
        }
    }
    let _ = hidden;
    let exec = exec.or(try_exec)?;
    Some((name?, icon.unwrap_or_default(), exec))
}

/// The program of an `Exec=` line: first word, unquoted, with `env VAR=x`
/// prefixes and flatpak wrappers skipped.
pub fn exec_program(exec: &str) -> Option<String> {
    let mut words = exec.split_whitespace().map(|w| w.trim_matches('"'));
    let mut w = words.next()?;
    if w == "env" || w.ends_with("/env") {
        w = words.find(|x| !x.contains('='))?;
    }
    Some(w.to_string())
}

fn resolve_program(prog: &str) -> Vec<String> {
    let mut out = vec![prog.to_string()];
    let path = if prog.starts_with('/') {
        Some(PathBuf::from(prog))
    } else {
        std::env::var("PATH")
            .unwrap_or_default()
            .split(':')
            .map(|d| Path::new(d).join(prog))
            .find(|p| p.exists())
    };
    if let Some(p) = path {
        out.push(p.to_string_lossy().into_owned());
        if let Ok(real) = std::fs::canonicalize(&p) {
            out.push(real.to_string_lossy().into_owned());
        }
    }
    out
}

fn rebuild(idx: &mut Index) {
    idx.by_exec.clear();
    for dir in data_dirs() {
        let Ok(rd) = std::fs::read_dir(&dir) else { continue };
        for e in rd.flatten() {
            let p = e.path();
            if p.extension().is_none_or(|x| x != "desktop") {
                continue;
            }
            let Ok(content) = std::fs::read_to_string(&p) else {
                continue;
            };
            let Some((name, icon, exec)) = parse_desktop_entry(&content) else {
                continue;
            };
            let Some(prog) = exec_program(&exec) else { continue };
            let info = AppInfo {
                name,
                icon,
                desktop_file: p.to_string_lossy().into_owned(),
            };
            for key in resolve_program(&prog) {
                idx.by_exec.entry(key).or_insert_with(|| info.clone());
            }
        }
    }
    idx.built = Some(Instant::now());
}

/// Looks up the application whose desktop file launches `path`. Falls back
/// to the binary name (and the binary name as icon, which often matches).
pub fn app_info(path: &str) -> AppInfo {
    {
        let idx = INDEX.read();
        if idx.built.is_some_and(|t| t.elapsed() < REFRESH) {
            if let Some(i) = idx.by_exec.get(path) {
                return i.clone();
            }
            return fallback(path, &idx);
        }
    }
    let mut idx = INDEX.write();
    rebuild(&mut idx);
    idx.by_exec.get(path).cloned().unwrap_or_else(|| fallback(path, &idx))
}

fn fallback(path: &str, idx: &Index) -> AppInfo {
    let base = Path::new(path)
        .file_name()
        .map(|f| f.to_string_lossy().into_owned())
        .unwrap_or_default();
    // e.g. /usr/lib/firefox/firefox launched by "Exec=firefox"
    if let Some(i) = idx.by_exec.get(&base) {
        return i.clone();
    }
    AppInfo {
        name: base.clone(),
        icon: if base.is_empty() { String::new() } else { base },
        desktop_file: String::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_entries() {
        let d = "[Desktop Entry]\nName=Firefox\nName[fr]=Firefox FR\nIcon=firefox\nExec=env MOZ_X=1 /usr/lib/firefox/firefox %u\n[Desktop Action new]\nName=New\nExec=other\n";
        let (n, i, e) = parse_desktop_entry(d).unwrap();
        assert_eq!((n.as_str(), i.as_str()), ("Firefox", "firefox"));
        assert_eq!(exec_program(&e).unwrap(), "/usr/lib/firefox/firefox");
        assert_eq!(exec_program("\"/opt/my app/bin\" --x").unwrap(), "/opt/my");
        assert!(parse_desktop_entry("[Other]\nName=x\nExec=y").is_none());
    }

    #[test]
    fn falls_back_to_binary_name() {
        let i = app_info("/nonexistent/dir/sometool");
        assert_eq!(i.name, "sometool");
        assert!(i.desktop_file.is_empty());
    }
}
