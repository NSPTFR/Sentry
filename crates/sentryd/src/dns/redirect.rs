//! The redirection of this host's DNS queries to systemd-resolved
//! (`DNS.Redirect`). The firewall sends a query to port 53 of another
//! server to systemd-resolved's stub (127.0.0.53) instead, over IPv4. It
//! refuses those it cannot send there: to port 53 over IPv6 (the stub
//! listens on IPv4 only), and DNS over TLS or QUIC (port 853). The queries
//! of systemd-resolved itself, and those to this host (127.0.0.0/8, ::1),
//! go their way.
//!
//! The daemon sees a query before the firewall redirects it (its queue
//! comes first): it tells which ones will be, writes them in its log, and
//! the events name the rule that let them through, or refused them.

use crate::rule::operator::{Operator, OP_TRUE, SIMPLE};
use crate::rule::{self, Rule};
use parking_lot::RwLock;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::{Arc, LazyLock};

/// systemd-resolved's stub, where the queries go.
pub const STUB: Ipv4Addr = Ipv4Addr::new(127, 0, 0, 53);
/// The user systemd-resolved runs as: its own queries go their way.
pub const RESOLVED_USER: &str = "systemd-resolve";
pub const DNS_PORT: u16 = 53;
/// DNS over TLS (TCP) or over QUIC (UDP).
pub const DOT_PORT: u16 = 853;

/// The uid of systemd-resolved, while redirecting.
static REDIRECTING: RwLock<Option<u32>> = RwLock::new(None);

/// Redirects the queries of all but `resolved_uid` (systemd-resolved's), or
/// none.
pub fn set(resolved_uid: Option<u32>) {
    *REDIRECTING.write() = resolved_uid;
}

/// Whether the queries are redirected: the stub is then the system's
/// resolver, whatever /etc/resolv.conf says.
pub fn redirecting() -> bool {
    REDIRECTING.read().is_some()
}

/// What the firewall does with a connection, besides what the rules say.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Fate {
    /// A DNS query, sent to systemd-resolved instead.
    Redirected,
    /// A DNS query that cannot be sent there: refused.
    Refused,
}

/// The fate of a connection of `uid` (-1: unknown) to `dst`:`port`.
pub fn fate(protocol: &str, dst: &IpAddr, port: u16, uid: i64) -> Option<Fate> {
    fate_with((*REDIRECTING.read())?, protocol, dst, port, uid)
}

fn fate_with(resolved: u32, protocol: &str, dst: &IpAddr, port: u16, uid: i64) -> Option<Fate> {
    if uid == i64::from(resolved) || !matches!(protocol, "tcp" | "tcp6" | "udp" | "udp6") {
        return None;
    }
    if dst.to_canonical().is_loopback() {
        return None;
    }
    match (port, dst.to_canonical()) {
        (DNS_PORT, IpAddr::V4(_)) => Some(Fate::Redirected),
        (DNS_PORT, IpAddr::V6(_)) | (DOT_PORT, _) => Some(Fate::Refused),
        _ => None,
    }
}

fn builtin(name: &str, description: &str, action: &str) -> Arc<Rule> {
    Arc::new(Rule::create(
        name,
        description,
        true,
        false,
        false,
        action,
        rule::ALWAYS,
        Operator::new(SIMPLE, false, OP_TRUE, ""),
    ))
}

/// What the events name a redirected query after: unless a rule denies it,
/// it goes to systemd-resolved, whatever it was sent to.
pub static REDIRECTED: LazyLock<Arc<Rule>> = LazyLock::new(|| {
    builtin(
        "dns-redirected-to-systemd-resolved",
        "DNS.Redirect: a DNS query to another server goes to systemd-resolved",
        rule::ALLOW,
    )
});

/// What the events name a refused query after.
pub static REFUSED: LazyLock<Arc<Rule>> = LazyLock::new(|| {
    builtin(
        "dns-only-through-systemd-resolved",
        "DNS.Redirect: a DNS query that cannot go to systemd-resolved (port 53 over IPv6, port 853) is refused",
        rule::REJECT,
    )
});

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fates() {
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        let fate = |proto, dst: &str, port, uid| fate_with(977, proto, &ip(dst), port, uid);
        assert_eq!(fate("udp", "8.8.8.8", 53, 1000), Some(Fate::Redirected));
        assert_eq!(fate("tcp", "192.168.1.1", 53, 0), Some(Fate::Redirected));
        assert_eq!(fate("udp", "8.8.8.8", 53, -1), Some(Fate::Redirected), "unknown user");
        assert_eq!(fate("udp6", "::ffff:8.8.8.8", 53, 1000), Some(Fate::Redirected));
        assert_eq!(fate("udp6", "2001:4860:4860::8888", 53, 1000), Some(Fate::Refused));
        assert_eq!(fate("tcp", "9.9.9.9", 853, 1000), Some(Fate::Refused));
        assert_eq!(fate("udp6", "2620:fe::fe", 853, 1000), Some(Fate::Refused));
        // systemd-resolved's own, those to this host, the rest
        assert_eq!(fate("udp", "8.8.8.8", 53, 977), None);
        assert_eq!(fate("tcp", "9.9.9.9", 853, 977), None);
        assert_eq!(fate("udp", "127.0.0.53", 53, 1000), None);
        assert_eq!(fate("udp", "127.0.0.1", 53, 1000), None);
        assert_eq!(fate("udp6", "::1", 53, 1000), None);
        assert_eq!(fate("tcp", "8.8.8.8", 443, 1000), None);
        assert_eq!(fate("sctp", "8.8.8.8", 53, 1000), None);
        assert_eq!(fate("udplite", "8.8.8.8", 53, 1000), None);
        // not redirecting
        assert_eq!(super::fate("udp", &ip("8.8.8.8"), 53, 1000), None);
    }
}
