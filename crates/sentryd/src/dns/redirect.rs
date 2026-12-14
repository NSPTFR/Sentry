//! The redirection of this host's DNS queries to systemd-resolved
//! (`DNS.Redirect`). The firewall sends a query to port 53 of another
//! server to systemd-resolved's stub (127.0.0.53) instead, over IPv4; over
//! IPv6, to [::1]:53, where it listens too when the daemon runs it
//! (`DNS.Resolved.Manage`). It refuses those it cannot send there: over
//! IPv6 when systemd-resolved does not listen there, and DNS over TLS or
//! QUIC (port 853). The queries of systemd-resolved itself, and those to
//! this host (any of its addresses: a DNS server of its own, as libvirt's
//! dnsmasq), go their way.
//!
//! The stub (127.0.0.53) answers only the queries from 127.0.0.0/8: those
//! it is sent are given 127.0.0.1 as their source too (source NAT). The
//! listener on [::1]:53 answers any.
//!
//! The daemon sees a query before the firewall redirects it (its queue
//! comes first): it tells which ones will be, writes them in its log, and
//! the events name the rule that let them through, or refused them.

use crate::rule::operator::{Operator, OP_TRUE, SIMPLE};
use crate::rule::{self, Rule};
use parking_lot::RwLock;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::{Arc, LazyLock};

/// systemd-resolved's stub, where the queries go.
pub const STUB: Ipv4Addr = Ipv4Addr::new(127, 0, 0, 53);
/// The source they are given there: the stub ignores the queries from
/// other addresses than 127.0.0.0/8 ("non-localhost IP range"), as those
/// sent to another server have (the address of an interface).
pub const STUB_SOURCE: Ipv4Addr = Ipv4Addr::LOCALHOST;
/// Where those over IPv6 go: systemd-resolved listens there too, as the
/// daemon runs it (port 53).
pub const STUB6: Ipv6Addr = Ipv6Addr::LOCALHOST;
/// That listener, as resolved.conf writes it (`DNSStubListenerExtra`).
pub const STUB6_LISTENER: &str = "[::1]:53";
/// The user systemd-resolved runs as: its own queries go their way.
pub const RESOLVED_USER: &str = "systemd-resolve";
pub const DNS_PORT: u16 = 53;
/// DNS over TLS (TCP) or over QUIC (UDP).
pub const DOT_PORT: u16 = 853;

/// How the queries are redirected.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Redirect {
    /// systemd-resolved's uid: its own queries go their way.
    pub resolved_uid: u32,
    /// Those to IPv6 servers go to [`STUB6`]; else they are refused.
    pub ipv6: bool,
}

static REDIRECTING: RwLock<Option<Redirect>> = RwLock::new(None);

/// Redirects the queries so, or none.
pub fn set(redirect: Option<Redirect>) {
    *REDIRECTING.write() = redirect;
}

/// Whether the queries are redirected: the stub is then the system's
/// resolver, whatever /etc/resolv.conf says.
pub fn redirecting() -> bool {
    REDIRECTING.read().is_some()
}

/// Whether those over IPv6 are: [`STUB6`] is then one of the system's
/// resolvers too.
pub fn redirecting_ipv6() -> bool {
    REDIRECTING.read().is_some_and(|r| r.ipv6)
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
    fate_with((*REDIRECTING.read())?, protocol, dst, port, uid, |ip| {
        host_addresses().contains(ip)
    })
}

fn fate_with(
    r: Redirect,
    protocol: &str,
    dst: &IpAddr,
    port: u16,
    uid: i64,
    local: impl Fn(&IpAddr) -> bool,
) -> Option<Fate> {
    if uid == i64::from(r.resolved_uid)
        || !matches!(protocol, "tcp" | "tcp6" | "udp" | "udp6")
        || !matches!(port, DNS_PORT | DOT_PORT)
    {
        return None;
    }
    // (this host's: as the firewall's rules, `fib daddr type local` or
    // `addrtype LOCAL`, tell them)
    let dst = dst.to_canonical();
    if dst.is_loopback() || local(&dst) {
        return None;
    }
    match (port, dst) {
        (DNS_PORT, IpAddr::V4(_)) => Some(Fate::Redirected),
        (DNS_PORT, IpAddr::V6(_)) if r.ipv6 => Some(Fate::Redirected),
        _ => Some(Fate::Refused),
    }
}

/// The addresses of this host's interfaces (getifaddrs).
fn host_addresses() -> Vec<IpAddr> {
    let mut list = Vec::new();
    let mut first: *mut libc::ifaddrs = std::ptr::null_mut();
    // SAFETY: getifaddrs fills `first` with a list it allocated, freed below.
    if unsafe { libc::getifaddrs(&mut first) } != 0 {
        crate::debug!("getifaddrs: {}", std::io::Error::last_os_error());
        return list;
    }
    let mut p = first;
    while !p.is_null() {
        // SAFETY: `p` is an entry of that list, which is not freed yet.
        let ifa = unsafe { &*p };
        if !ifa.ifa_addr.is_null() {
            // SAFETY: ifa_addr points to a sockaddr whose family says its
            // type: sockaddr_in for AF_INET, sockaddr_in6 for AF_INET6.
            match i32::from(unsafe { (*ifa.ifa_addr).sa_family }) {
                libc::AF_INET => {
                    let sin = unsafe { &*ifa.ifa_addr.cast::<libc::sockaddr_in>() };
                    list.push(IpAddr::V4(Ipv4Addr::from(u32::from_be(sin.sin_addr.s_addr))));
                }
                libc::AF_INET6 => {
                    let sin6 = unsafe { &*ifa.ifa_addr.cast::<libc::sockaddr_in6>() };
                    list.push(IpAddr::V6(Ipv6Addr::from(sin6.sin6_addr.s6_addr)));
                }
                _ => {}
            }
        }
        p = ifa.ifa_next;
    }
    // SAFETY: the list getifaddrs gave, freed once.
    unsafe { libc::freeifaddrs(first) };
    list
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
        "DNS.Redirect: a DNS query that cannot go to systemd-resolved (port 853; port 53 over IPv6 when the daemon does not run it) is refused",
        rule::REJECT,
    )
});

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fates() {
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        let v4 = Redirect {
            resolved_uid: 977,
            ipv6: false,
        };
        // 192.168.122.1 and fd00::1 are this host's
        let local = |ip: &IpAddr| [IpAddr::from([192, 168, 122, 1]), "fd00::1".parse().unwrap()].contains(ip);
        let fate = |r, proto, dst: &str, port, uid| fate_with(r, proto, &ip(dst), port, uid, local);
        assert_eq!(fate(v4, "udp", "8.8.8.8", 53, 1000), Some(Fate::Redirected));
        assert_eq!(fate(v4, "tcp", "192.168.1.1", 53, 0), Some(Fate::Redirected));
        assert_eq!(
            fate(v4, "udp", "8.8.8.8", 53, -1),
            Some(Fate::Redirected),
            "unknown user"
        );
        assert_eq!(fate(v4, "udp6", "::ffff:8.8.8.8", 53, 1000), Some(Fate::Redirected));
        assert_eq!(fate(v4, "udp6", "2001:4860:4860::8888", 53, 1000), Some(Fate::Refused));
        assert_eq!(fate(v4, "tcp", "9.9.9.9", 853, 1000), Some(Fate::Refused));
        assert_eq!(fate(v4, "udp6", "2620:fe::fe", 853, 1000), Some(Fate::Refused));
        // systemd-resolved's own, those to this host, the rest
        assert_eq!(fate(v4, "udp", "8.8.8.8", 53, 977), None);
        assert_eq!(fate(v4, "tcp", "9.9.9.9", 853, 977), None);
        assert_eq!(fate(v4, "udp", "127.0.0.53", 53, 1000), None);
        assert_eq!(fate(v4, "udp", "127.0.0.1", 53, 1000), None);
        assert_eq!(fate(v4, "udp6", "::1", 53, 1000), None);
        assert_eq!(
            fate(v4, "udp", "192.168.122.1", 53, 1000),
            None,
            "libvirt's dnsmasq, say"
        );
        assert_eq!(fate(v4, "tcp6", "fd00::1", 853, 1000), None);
        assert_eq!(fate(v4, "udp6", "::ffff:192.168.122.1", 53, 1000), None);
        assert_eq!(fate(v4, "tcp", "8.8.8.8", 443, 1000), None);
        assert_eq!(fate(v4, "sctp", "8.8.8.8", 53, 1000), None);
        assert_eq!(fate(v4, "udplite", "8.8.8.8", 53, 1000), None);

        // systemd-resolved listens on [::1]:53 too
        let both = Redirect { ipv6: true, ..v4 };
        assert_eq!(
            fate(both, "udp6", "2001:4860:4860::8888", 53, 1000),
            Some(Fate::Redirected)
        );
        assert_eq!(
            fate(both, "tcp6", "2001:4860:4860::8888", 53, 1000),
            Some(Fate::Redirected)
        );
        assert_eq!(fate(both, "udp", "8.8.8.8", 53, 1000), Some(Fate::Redirected));
        assert_eq!(fate(both, "udp6", "2620:fe::fe", 853, 1000), Some(Fate::Refused));
        assert_eq!(fate(both, "udp6", "2001:4860:4860::8888", 53, 977), None);
        assert_eq!(fate(both, "udp6", "::1", 53, 1000), None);
        assert_eq!(fate(both, "udp6", "fd00::1", 53, 1000), None);

        // not redirecting
        assert_eq!(super::fate("udp", &ip("8.8.8.8"), 53, 1000), None);
        assert!(!redirecting() && !redirecting_ipv6());
    }

    #[test]
    fn this_hosts_addresses() {
        let list = host_addresses();
        assert!(list.iter().any(|ip| ip.is_loopback()), "lo's address: {list:?}");
    }
}
