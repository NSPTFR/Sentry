//! uid -> user name resolution (`/etc/passwd`, then NSS via getpwuid_r).

use parking_lot::Mutex;
use std::collections::HashMap;
use std::sync::LazyLock;

static CACHE: LazyLock<Mutex<HashMap<u32, String>>> = LazyLock::new(|| Mutex::new(HashMap::new()));

fn from_passwd(uid: u32) -> Option<String> {
    let passwd = std::fs::read_to_string("/etc/passwd").ok()?;
    passwd.lines().find_map(|l| {
        let mut f = l.split(':');
        let name = f.next()?;
        (f.nth(1)?.parse::<u32>().ok()? == uid).then(|| name.to_string())
    })
}

fn from_nss(uid: u32) -> Option<String> {
    let mut buf = vec![0 as libc::c_char; 4096];
    // SAFETY: zeroed passwd struct and a buffer of the advertised size are
    // passed to getpwuid_r, which fills them or reports an error.
    unsafe {
        let mut pwd: libc::passwd = std::mem::zeroed();
        let mut out: *mut libc::passwd = std::ptr::null_mut();
        let r = libc::getpwuid_r(uid, &mut pwd, buf.as_mut_ptr(), buf.len(), &mut out);
        if r != 0 || out.is_null() || pwd.pw_name.is_null() {
            return None;
        }
        Some(std::ffi::CStr::from_ptr(pwd.pw_name).to_string_lossy().into_owned())
    }
}

/// User name for `uid`, or the uid itself when unknown. Note that the uid
/// belongs to the daemon's host, so names are only meaningful for local nodes.
pub fn name(uid: u32) -> String {
    if let Some(n) = CACHE.lock().get(&uid) {
        return n.clone();
    }
    let n = from_passwd(uid)
        .or_else(|| from_nss(uid))
        .unwrap_or_else(|| uid.to_string());
    CACHE.lock().insert(uid, n.clone());
    n
}

/// The users of this host (`/etc/passwd`): (name, uid), by uid.
pub fn list() -> Vec<(String, u32)> {
    let passwd = std::fs::read_to_string("/etc/passwd").unwrap_or_default();
    let mut users: Vec<(String, u32)> = passwd
        .lines()
        .filter_map(|l| {
            let mut f = l.split(':');
            let name = f.next().filter(|n| !n.is_empty() && !n.starts_with('#'))?;
            Some((name.to_string(), f.nth(1)?.parse().ok()?))
        })
        .collect();
    users.sort_by(|a, b| a.1.cmp(&b.1).then_with(|| a.0.cmp(&b.0)));
    users.dedup();
    users
}

#[cfg(test)]
mod tests {
    #[test]
    fn resolves_root() {
        assert_eq!(super::name(0), "root");
        assert_eq!(super::name(4_000_000_001), "4000000001");
    }

    #[test]
    fn lists_users() {
        let users = super::list();
        assert_eq!(users.first(), Some(&("root".to_string(), 0)));
        assert!(users.windows(2).all(|w| w[0].1 <= w[1].1));
    }
}
