//! The daemon's own rules: what it gives a connection that no rule of the
//! user's matches, instead of asking the GUI or applying the default
//! action, when it knows what that connection is for. They are not in the
//! rules directory; the events name them as any other rule.
//!
//! - `libvirt-dnsmasq`: the dnsmasq that libvirt runs for each of its
//!   virtual networks answers the DHCP requests of their virtual machines,
//!   and forwards their DNS queries. Its DHCP answers are new connections
//!   to the firewall (a machine with no address asks from 0.0.0.0, to the
//!   broadcast address): with no rule, they got the default action or a
//!   question each, and with `deny` the virtual machines had no address.
//!   Not the ping by which it checks that an address is free before
//!   offering it: sent from a raw socket, its process is not found, and no
//!   rule on dnsmasq applies to it (unanswered, it delays the offer by
//!   dnsmasq's 3 seconds).
//!
//! A rule of the user's that matches the connection comes first: one that
//! denies dnsmasq denies it. (DNS.Redirect's rules, which the firewall's
//! redirection decides, are in `dns::redirect`.)

use super::operator::{Operator, OP_TRUE, SIMPLE};
use super::{Rule, ALLOW, ALWAYS};
use crate::conman::Connection;
use std::sync::{Arc, LazyLock};

/// A rule of the daemon's: it decides itself which connections it applies
/// to, its operator matches anything.
pub fn rule(name: &str, description: &str, action: &str) -> Arc<Rule> {
    Arc::new(Rule::create(
        name,
        description,
        true,
        false,
        false,
        action,
        ALWAYS,
        Operator::new(SIMPLE, false, OP_TRUE, ""),
    ))
}

/// The built-in rule `con` gets when no rule of the user's matches it.
pub fn find(con: &Connection) -> Option<Arc<Rule>> {
    let p = &con.process;
    (is_libvirt_dnsmasq(&p.path, &p.args) && serves_its_network(&con.protocol, con.src_port, con.dst_port))
        .then(|| LIBVIRT_DNSMASQ.clone())
}

pub static LIBVIRT_DNSMASQ: LazyLock<Arc<Rule>> = LazyLock::new(|| {
    rule(
        "libvirt-dnsmasq",
        "Built-in: the dnsmasq of libvirt's virtual networks answers their DHCP requests and forwards their DNS queries",
        ALLOW,
    )
});

/// Where the distributions install dnsmasq (Arch: /usr/bin, Debian, Ubuntu
/// and Fedora: /usr/sbin).
const DNSMASQ: [&str; 2] = ["/usr/bin/dnsmasq", "/usr/sbin/dnsmasq"];
/// Where libvirt writes the configuration of each network's dnsmasq,
/// `<network>.conf`, which it gives as `--conf-file=`: a directory of its
/// state, which only root can write.
const CONF_DIR: &str = "/var/lib/libvirt/dnsmasq/";

/// Whether the program `path`, run with `args` (`args[0]` is its name),
/// is the dnsmasq of a libvirt network.
fn is_libvirt_dnsmasq(path: &str, args: &[String]) -> bool {
    DNSMASQ.contains(&path)
        && args.iter().skip(1).any(|a| {
            a.strip_prefix("--conf-file=")
                .and_then(|f| f.strip_prefix(CONF_DIR))
                .and_then(|f| f.strip_suffix(".conf"))
                .is_some_and(|network| !network.is_empty() && !network.contains('/'))
        })
}

/// What that dnsmasq sends to serve its network.
fn serves_its_network(protocol: &str, src_port: u16, dst_port: u16) -> bool {
    match protocol {
        // its DHCP answers, then those of DHCPv6
        "udp" if (src_port, dst_port) == (67, 68) => true,
        "udp6" if (src_port, dst_port) == (547, 546) => true,
        // the DNS queries it forwards, to the servers of /etc/resolv.conf
        // (systemd-resolved's stub) or of the network's configuration
        "udp" | "udp6" | "tcp" | "tcp6" => dst_port == 53,
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::procmon::Process;

    fn args(list: &[&str]) -> Vec<String> {
        list.iter().map(|s| s.to_string()).collect()
    }

    /// As libvirt runs it.
    fn libvirt(conf: &str) -> Vec<String> {
        args(&[
            "/usr/bin/dnsmasq",
            conf,
            "--leasefile-ro",
            "--dhcp-script=/usr/lib/libvirt/libvirt_leaseshelper",
        ])
    }

    #[test]
    fn libvirts_dnsmasq() {
        let default = libvirt("--conf-file=/var/lib/libvirt/dnsmasq/default.conf");
        assert!(is_libvirt_dnsmasq("/usr/bin/dnsmasq", &default));
        assert!(is_libvirt_dnsmasq("/usr/sbin/dnsmasq", &default));
        assert!(is_libvirt_dnsmasq(
            "/usr/sbin/dnsmasq",
            &libvirt("--conf-file=/var/lib/libvirt/dnsmasq/isolated-2.conf")
        ));

        // another dnsmasq (NetworkManager's, a system service, a copy)
        for other in [
            "--conf-file=/var/run/NetworkManager/dnsmasq.conf",
            "--conf-file=/etc/dnsmasq.conf",
            "--conf-file=/var/lib/libvirt/dnsmasq/default.hostsfile",
            "--conf-file=/var/lib/libvirt/dnsmasq/.conf",
            "--conf-file=/var/lib/libvirt/dnsmasq/../../../../home/u/x.conf",
            "--conf-file=/var/lib/libvirt/dnsmasq/sub/x.conf",
            "--conf-file /var/lib/libvirt/dnsmasq/default.conf",
            "-C/var/lib/libvirt/dnsmasq/default.conf",
            "--keep-in-foreground",
        ] {
            assert!(!is_libvirt_dnsmasq("/usr/bin/dnsmasq", &libvirt(other)), "{other}");
        }
        assert!(!is_libvirt_dnsmasq("/home/u/dnsmasq", &default));
        assert!(!is_libvirt_dnsmasq("/usr/bin/python3", &default));
        assert!(!is_libvirt_dnsmasq("/usr/bin/dnsmasq", &[]));
        // (the program's name is not one of its options)
        assert!(!is_libvirt_dnsmasq(
            "/usr/bin/dnsmasq",
            &args(&["--conf-file=/var/lib/libvirt/dnsmasq/default.conf"])
        ));
    }

    #[test]
    fn what_it_sends() {
        assert!(serves_its_network("udp", 67, 68), "DHCP");
        assert!(serves_its_network("udp6", 547, 546), "DHCPv6");
        for proto in ["udp", "udp6", "tcp", "tcp6"] {
            assert!(serves_its_network(proto, 40000, 53), "DNS over {proto}");
        }

        assert!(!serves_its_network("udp", 67, 67), "to a relay");
        assert!(!serves_its_network("udp", 68, 67));
        assert!(!serves_its_network("udp6", 67, 68));
        assert!(!serves_its_network("udp", 547, 546));
        assert!(!serves_its_network("tcp", 67, 68));
        assert!(!serves_its_network("tcp", 40000, 853), "DNS over TLS");
        assert!(!serves_its_network("tcp", 40000, 443));
        assert!(!serves_its_network("udp", 40000, 69), "TFTP");
        assert!(!serves_its_network("icmp", 0, 0), "its process is not found");
        assert!(!serves_its_network("icmp6", 0, 0));
        assert!(!serves_its_network("sctp", 40000, 53));
    }

    #[test]
    fn found() {
        let con = |path: &str, args: Vec<String>, proto: &str, sport, dst: &str, dport| {
            let mut p = Process::empty(909, "dnsmasq");
            p.path = path.into();
            p.args = args;
            let src = if proto.ends_with('6') {
                "fe80::1"
            } else {
                "192.168.122.1"
            };
            Connection::new(
                proto,
                src.parse().unwrap(),
                sport,
                dst.parse().unwrap(),
                dport,
                Arc::new(p),
            )
        };
        let default = libvirt("--conf-file=/var/lib/libvirt/dnsmasq/default.conf");
        let offer = con("/usr/bin/dnsmasq", default.clone(), "udp", 67, "192.168.122.77", 68);
        let r = find(&offer).expect("its DHCP answer");
        assert_eq!((r.name.as_str(), r.action.as_str()), ("libvirt-dnsmasq", ALLOW));
        assert!(r.enabled && !r.nolog);
        let broadcast = con("/usr/bin/dnsmasq", default.clone(), "udp", 67, "255.255.255.255", 68);
        assert!(find(&broadcast).is_some());
        let query = con("/usr/bin/dnsmasq", default.clone(), "udp", 41000, "127.0.0.53", 53);
        assert!(find(&query).is_some());

        let https = con("/usr/bin/dnsmasq", default.clone(), "tcp", 41000, "1.1.1.1", 443);
        assert!(find(&https).is_none());
        let other = con(
            "/usr/bin/dnsmasq",
            args(&["/usr/bin/dnsmasq"]),
            "udp",
            67,
            "10.0.0.2",
            68,
        );
        assert!(find(&other).is_none());
        let copy = con("/tmp/dnsmasq", default, "udp", 41000, "127.0.0.53", 53);
        assert!(find(&copy).is_none());
    }
}
