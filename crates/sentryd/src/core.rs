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
        anyhow::bail!(
            "{} {}: {}",
            bin,
            args.join(" "),
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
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
        anyhow::bail!("{}: {}", bin, String::from_utf8_lossy(&out.stderr).trim());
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
    Some(Duration::from_secs_f64(total))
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
    let groups: &[(&str, &[&str])] = &[
        (
            "[nfqueue]",
            &[
                "CONFIG_NETFILTER_NETLINK_QUEUE=[my]",
                "CONFIG_NFT_QUEUE=[my]",
                "CONFIG_NETFILTER_XT_TARGET_NFQUEUE=[my]",
            ],
        ),
        (
            "[nftables]",
            &[
                "CONFIG_NF_TABLES=[my]",
                "CONFIG_NF_TABLES_INET=[my]",
                "CONFIG_NFT_CT=[my]",
            ],
        ),
        (
            "[sock_diag]",
            &[
                "CONFIG_INET_DIAG=[my]",
                "CONFIG_INET_TCP_DIAG=[my]",
                "CONFIG_INET_UDP_DIAG=[my]",
                "CONFIG_INET_DIAG_DESTROY=[my]",
            ],
        ),
        (
            "[conntrack]",
            &["CONFIG_NF_CONNTRACK=[my]", "CONFIG_NF_CT_NETLINK=[my]"],
        ),
    ];
    let mut ok = true;
    for (title, items) in groups {
        println!("\t{title}");
        for item in *items {
            let re = regex::Regex::new(&format!("(?m)^{item}$")).expect("valid regex");
            if re.is_match(&cfg) {
                println!("\t * {item}\t ✔");
            } else {
                ok = false;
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

    #[test]
    fn go_durations() {
        assert_eq!(parse_duration("30s"), Some(Duration::from_secs(30)));
        assert_eq!(parse_duration("1h30m"), Some(Duration::from_secs(5400)));
        assert_eq!(parse_duration("1.5h"), Some(Duration::from_secs(5400)));
        assert_eq!(parse_duration("250ms"), Some(Duration::from_millis(250)));
        assert_eq!(parse_duration("0s"), Some(Duration::ZERO));
        assert_eq!(parse_duration("once"), None);
        assert_eq!(parse_duration("until restart"), None);
        assert_eq!(parse_duration(""), None);
    }
}
