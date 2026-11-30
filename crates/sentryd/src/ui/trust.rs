//! Which local users the daemon takes as its GUI.
//!
//! The daemon is the client: it connects to whatever listens on the GUI's
//! address. A local socket in a shared place (`/tmp/sentry-ui.sock`, an abstract
//! name, a port of 127.0.0.1) can be taken by any local user while the GUI
//! is not running, and whoever answers there sees every connection, decides
//! on them and can change the daemon's configuration and rules, as root.
//! So the daemon checks who listens: root, the daemon's own user, and the
//! users of `Server.AllowedUIDs`, or, when that list is empty, the user
//! accounts (`UID_MIN`..`UID_MAX` of /etc/login.defs): not the system
//! accounts of the services, `nobody` or the dynamic users of systemd.

use std::ops::RangeInclusive;
use std::sync::LazyLock;

const LOGIN_DEFS: &str = "/etc/login.defs";
/// The defaults of shadow-utils, when login.defs does not say.
const UID_MIN: u32 = 1000;
const UID_MAX: u32 = 60000;

/// The uids of the user accounts, read once.
static USER_ACCOUNTS: LazyLock<RangeInclusive<u32>> =
    LazyLock::new(|| user_accounts(&std::fs::read_to_string(LOGIN_DEFS).unwrap_or_default()));

fn user_accounts(login_defs: &str) -> RangeInclusive<u32> {
    let value = |key: &str| {
        login_defs.lines().find_map(|l| {
            let mut words = l.split_whitespace();
            (words.next() == Some(key)).then(|| words.next()?.parse::<u32>().ok())?
        })
    };
    let (min, max) = (value("UID_MIN").unwrap_or(UID_MIN), value("UID_MAX").unwrap_or(UID_MAX));
    if min <= max && min > 0 {
        min..=max
    } else {
        UID_MIN..=UID_MAX
    }
}

#[derive(Debug, Clone)]
pub struct Trust {
    /// `Server.AllowedUIDs`
    allowed: Vec<u32>,
    /// The daemon's own uid.
    daemon: u32,
    /// Trusted when `allowed` is empty.
    users: RangeInclusive<u32>,
}

impl Trust {
    pub fn new(allowed: &[u32]) -> Trust {
        Trust {
            allowed: allowed.to_vec(),
            // SAFETY: geteuid() cannot fail.
            daemon: unsafe { libc::geteuid() },
            users: USER_ACCOUNTS.clone(),
        }
    }

    #[cfg(test)]
    pub fn with(allowed: &[u32], daemon: u32, users: RangeInclusive<u32>) -> Trust {
        Trust {
            allowed: allowed.to_vec(),
            daemon,
            users,
        }
    }

    pub fn trusts(&self, uid: u32) -> bool {
        uid == 0
            || uid == self.daemon
            || if self.allowed.is_empty() {
                self.users.contains(&uid)
            } else {
                self.allowed.contains(&uid)
            }
    }

    /// Who is trusted, for the log.
    pub fn describe(&self) -> String {
        let mut who = String::from("root");
        if self.daemon != 0 {
            who += &format!(", uid {} (this daemon's)", self.daemon);
        }
        if self.allowed.is_empty() {
            who += &format!(
                " and the user accounts (uids {}-{})",
                self.users.start(),
                self.users.end()
            );
        } else {
            let list: Vec<String> = self.allowed.iter().map(u32::to_string).collect();
            who += &format!(" and Server.AllowedUIDs ({})", list.join(", "));
        }
        who
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn user_accounts_of_login_defs() {
        let defs = "# UID_MIN 5\nUID_MIN\t\t\t 1000\nSYS_UID_MIN 100\nUID_MAX  60000\n";
        assert_eq!(user_accounts(defs), 1000..=60000);
        assert_eq!(user_accounts("UID_MIN 500\nUID_MAX 1999\n"), 500..=1999);
        // missing, garbled or nonsensical: the defaults
        assert_eq!(user_accounts(""), 1000..=60000);
        assert_eq!(user_accounts("UID_MIN lots\n"), 1000..=60000);
        assert_eq!(user_accounts("UID_MIN 0\n"), 1000..=60000);
        assert_eq!(user_accounts("UID_MIN 70000\n"), 1000..=60000);
    }

    #[test]
    fn who_is_trusted() {
        let default = Trust::with(&[], 0, 1000..=60000);
        for uid in [0, 1000, 1001, 60000] {
            assert!(default.trusts(uid), "{uid}");
        }
        // services, nobody, systemd's dynamic users
        for uid in [1, 33, 999, 60001, 61184, 65534, u32::MAX] {
            assert!(!default.trusts(uid), "{uid}");
        }
        let listed = Trust::with(&[1001], 0, 1000..=60000);
        assert!(listed.trusts(0) && listed.trusts(1001));
        assert!(!listed.trusts(1000), "the list replaces the user accounts");
        let as_user = Trust::with(&[1001], 1000, 1000..=60000);
        assert!(as_user.trusts(1000), "the daemon's own user");
        assert_eq!(listed.describe(), "root and Server.AllowedUIDs (1001)",);
        assert_eq!(
            as_user.describe(),
            "root, uid 1000 (this daemon's) and Server.AllowedUIDs (1001)"
        );
        assert_eq!(default.describe(), "root and the user accounts (uids 1000-60000)");
    }
}
