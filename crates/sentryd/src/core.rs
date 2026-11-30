//! Small helpers shared by every module (port of `daemon/core`).

use std::path::Path;
use std::process::Command;
use std::sync::OnceLock;
use std::time::Duration;

pub const NAME: &str = "sentry-daemon";
pub const VERSION: &str = env!("CARGO_PKG_VERSION");
pub const WEBSITE: &str = "https://github.com/nsptfr/sentry";

pub fn exists(path: impl AsRef<Path>) -> bool {
    std::fs::symlink_metadata(path).is_ok()
}

/// Replaces `path` with `content` in one step (mode 0600): written to a
/// temporary file beside it, flushed to disk, then renamed over it. A crash
/// or a full disk leaves the previous file, never a truncated one. A
/// symbolic link is followed: the file it points to is the one replaced.
pub fn write_atomic(path: impl AsRef<Path>, content: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let path = path.as_ref();
    let dst = std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    let name = dst
        .file_name()
        .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::InvalidInput, "not a file path"))?;
    let mut tmp = std::ffi::OsString::from(".");
    tmp.push(name);
    tmp.push(".tmp");
    let tmp = dst.with_file_name(tmp);
    let staged = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(&tmp);
    let replaced = match staged {
        Ok(mut f) => match f.write_all(content).and_then(|()| f.sync_all()) {
            Ok(()) => std::fs::rename(&tmp, &dst),
            Err(e) => {
                // (a full disk...) the file is kept as it was
                let _ = std::fs::remove_file(&tmp);
                return Err(e);
            }
        },
        Err(e) => Err(e),
    };
    if let Err(e) = replaced {
        let _ = std::fs::remove_file(&tmp);
        // Where a file cannot be replaced (mounted alone into a container,
        // or in a directory that cannot be written), it is written in place.
        let in_place = matches!(
            e.raw_os_error(),
            Some(libc::EBUSY | libc::EXDEV | libc::EROFS | libc::EACCES | libc::EPERM)
        ) && dst.is_file();
        if !in_place {
            return Err(e);
        }
        std::fs::write(&dst, content)?;
    }
    // the new name is on disk once its directory is
    if let Some(dir) = dst.parent().and_then(|d| std::fs::File::open(d).ok()) {
        let _ = dir.sync_all();
    }
    Ok(())
}

pub fn hostname() -> String {
    std::fs::read_to_string("/proc/sys/kernel/hostname")
        .map(|s| s.trim().to_string())
        .unwrap_or_default()
}

pub fn kernel_version() -> String {
    std::fs::read_to_string("/proc/version")
        .map(|s| s.replace('\n', ""))
        .unwrap_or_default()
}

/// Whether the host has IPv6 enabled (checked once).
pub fn ipv6_enabled() -> bool {
    static V6: OnceLock<bool> = OnceLock::new();
    *V6.get_or_init(|| exists("/proc/net/if_inet6"))
}

/// Runs `bin args...` and returns stdout, or an error carrying stderr.
pub fn exec(bin: &str, args: &[&str]) -> anyhow::Result<String> {
    let out = Command::new(bin).args(args).output()?;
    if !out.status.success() {
        anyhow::bail!("{} {}: {}", bin, args.join(" "), failure(&out));
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

/// What a command that failed wrote on stderr, or else how it ended: one
/// killed by a signal writes nothing.
fn failure(out: &std::process::Output) -> String {
    let said = String::from_utf8_lossy(&out.stderr).trim().to_string();
    if said.is_empty() {
        out.status.to_string()
    } else {
        said
    }
}

/// Runs `bin args...` feeding `stdin` to it.
pub fn exec_stdin(bin: &str, args: &[&str], stdin: &str) -> anyhow::Result<String> {
    use std::io::Write;
    use std::process::Stdio;
    let mut child = Command::new(bin)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    child
        .stdin
        .take()
        .ok_or_else(|| anyhow::anyhow!("no stdin"))?
        .write_all(stdin.as_bytes())?;
    let out = child.wait_with_output()?;
    if !out.status.success() {
        anyhow::bail!("{}: {}", bin, failure(&out));
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

/// Searches `$PATH` (plus the usual sbin dirs) for an executable.
pub fn which(bin: &str) -> Option<String> {
    let path = std::env::var("PATH").unwrap_or_default();
    let found = path
        .split(':')
        .chain(["/usr/sbin", "/sbin", "/usr/local/sbin"])
        .map(|d| format!("{d}/{bin}"))
        .find(|p| exists(p));
    found
}

/// Parses Go-style durations ("300ms", "1.5h", "2h45m", "30s").
pub fn parse_duration(s: &str) -> Option<Duration> {
    let s = s.trim();
    if s.is_empty() {
        return None;
    }
    if s == "0" {
        return Some(Duration::ZERO);
    }
    let mut total = 0f64;
    let mut rest = s;
    while !rest.is_empty() {
        let num_end = rest
            .find(|c: char| !(c.is_ascii_digit() || c == '.'))
            .unwrap_or(rest.len());
        if num_end == 0 {
            return None;
        }
        let value: f64 = rest[..num_end].parse().ok()?;
        rest = &rest[num_end..];
        let unit_end = rest
            .find(|c: char| c.is_ascii_digit() || c == '.')
            .unwrap_or(rest.len());
        let mult = match &rest[..unit_end] {
            "ns" => 1e-9,
            "us" | "µs" => 1e-6,
            "ms" => 1e-3,
            "s" => 1.0,
            "m" => 60.0,
            "h" => 3600.0,
            _ => return None,
        };
        total += value * mult;
        rest = &rest[unit_end..];
    }
    // too long for a Duration ("99999999999999999999h"): not a duration
    Duration::try_from_secs_f64(total).ok()
}

/// Expands a leading `~` to `$HOME` and canonicalizes the path.
pub fn expand_path(path: &str) -> std::io::Result<String> {
    let p = if let Some(stripped) = path.strip_prefix('~') {
        format!("{}{}", std::env::var("HOME").unwrap_or_default(), stripped)
    } else {
        path.to_string()
    };
    Ok(std::fs::canonicalize(p)?.to_string_lossy().into_owned())
}

pub fn now_rfc3339() -> String {
    chrono::Local::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, false)
}

pub fn unix_nanos() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0)
}

/// Prints a report of the kernel features the daemon relies on.
pub fn check_sys_requirements() {
    let cfg = std::fs::read_to_string(format!("/boot/config-{}", kernel_release()))
        .or_else(|_| {
            let out = Command::new("zcat").arg("/proc/config.gz").output()?;
            Ok::<_, std::io::Error>(String::from_utf8_lossy(&out.stdout).into_owned())
        })
        .unwrap_or_default();
    if cfg.is_empty() {
        println!("Unable to read the kernel configuration, skipping checks");
        return;
    }
    // (title, items, whether the daemon needs them)
    let groups: &[(&str, &[&str], bool)] = &[
        (
            "[nfqueue]",
            &[
                "CONFIG_NETFILTER_NETLINK_QUEUE=[my]",
                "CONFIG_NFT_QUEUE=[my]",
                "CONFIG_NETFILTER_XT_TARGET_NFQUEUE=[my]",
            ],
            true,
        ),
        (
            "[nftables]",
            &[
                "CONFIG_NF_TABLES=[my]",
                "CONFIG_NF_TABLES_INET=[my]",
                "CONFIG_NFT_CT=[my]",
            ],
            true,
        ),
        (
            "[sock_diag]",
            &[
                "CONFIG_INET_DIAG=[my]",
                "CONFIG_INET_TCP_DIAG=[my]",
                "CONFIG_INET_UDP_DIAG=[my]",
                "CONFIG_INET_DIAG_DESTROY=[my]",
            ],
            true,
        ),
        (
            "[conntrack]",
            &["CONFIG_NF_CONNTRACK=[my]", "CONFIG_NF_CT_NETLINK=[my]"],
            true,
        ),
        (
            "[ebpf] (optional: the ebpf process monitor)",
            &[
                "CONFIG_BPF_SYSCALL=y",
                "CONFIG_BPF_EVENTS=y",
                "CONFIG_KPROBES=y",
                "CONFIG_DEBUG_INFO_BTF=y",
            ],
            false,
        ),
    ];
    let mut ok = true;
    for (title, items, needed) in groups {
        println!("\t{title}");
        for item in *items {
            let re = regex::Regex::new(&format!("(?m)^{item}$")).expect("valid regex");
            if re.is_match(&cfg) {
                println!("\t * {item}\t ✔");
            } else {
                ok &= !needed;
                println!("\t * {item}\t ✘");
            }
        }
    }
    if ok {
        println!("\n\t* Your kernel is compatible.\n");
    } else {
        println!("\n\tWARNING: Your kernel doesn't support some of the features the daemon needs.\n");
    }
}

pub fn kernel_release() -> String {
    std::fs::read_to_string("/proc/sys/kernel/osrelease")
        .map(|s| s.trim().to_string())
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A failed command's error says what it wrote, or how it ended.
    #[test]
    fn command_failures() {
        let err = |script: &str| exec("/bin/sh", &["-c", script]).unwrap_err().to_string();
        assert_eq!(err("echo no >&2; exit 2"), "/bin/sh -c echo no >&2; exit 2: no");
        assert_eq!(err("exit 3"), "/bin/sh -c exit 3: exit status: 3");
        // (as nft killed with the daemon, which then left its rules)
        assert!(err("kill -TERM $$").ends_with(": signal: 15 (SIGTERM)"));
        let err = exec_stdin("/bin/sh", &[], "kill -TERM $$").unwrap_err().to_string();
        assert_eq!(err, "/bin/sh: signal: 15 (SIGTERM)");
        assert_eq!(exec_stdin("/bin/sh", &[], "echo yes").unwrap(), "yes\n");
    }

    #[test]
    fn atomic_writes() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("a.json");
        write_atomic(&file, b"one").unwrap();
        write_atomic(&file, b"two").unwrap();
        assert_eq!(std::fs::read(&file).unwrap(), b"two");
        assert_eq!(std::fs::metadata(&file).unwrap().permissions().mode() & 0o777, 0o600);
        // a link keeps pointing to the file, which gets the content
        let link = dir.path().join("link.json");
        std::os::unix::fs::symlink(&file, &link).unwrap();
        write_atomic(&link, b"three").unwrap();
        assert!(std::fs::symlink_metadata(&link).unwrap().file_type().is_symlink());
        assert_eq!(std::fs::read(&file).unwrap(), b"three");
        // nothing else is left behind
        let mut names: Vec<_> = std::fs::read_dir(dir.path())
            .unwrap()
            .flatten()
            .map(|e| e.file_name())
            .collect();
        names.sort();
        assert_eq!(names, ["a.json", "link.json"]);
        // an error leaves the previous content
        assert!(write_atomic(dir.path().join("missing/b.json"), b"x").is_err());
        assert!(write_atomic(dir.path(), b"x").is_err());
        assert_eq!(std::fs::read(&file).unwrap(), b"three");
    }

    #[test]
    fn go_durations() {
        assert_eq!(parse_duration("30s"), Some(Duration::from_secs(30)));
        assert_eq!(parse_duration("1h30m"), Some(Duration::from_secs(5400)));
        assert_eq!(parse_duration("1.5h"), Some(Duration::from_secs(5400)));
        assert_eq!(parse_duration("250ms"), Some(Duration::from_millis(250)));
        assert_eq!(parse_duration("0s"), Some(Duration::ZERO));
        assert_eq!(parse_duration("99999999999999999999h"), None);
        assert_eq!(parse_duration(&"9".repeat(400)), None);
        assert_eq!(parse_duration("once"), None);
        assert_eq!(parse_duration("until restart"), None);
        assert_eq!(parse_duration(""), None);
    }
}
