//! A fake daemon for developing and testing the GUI without root:
//!
//!   cargo run -p sentry-ui-core --example demo_daemon -- unix:///tmp/sentry-ui.sock [ask-every-secs]
//!
//! It subscribes with the stock configuration, rules and firewall, pings
//! realistic connection events every second, asks a question (AskRule)
//! periodically, posts alerts, acknowledges notifications and streams task
//! results.

use sentry_proto::protocol as pb;
use sentry_proto::protocol::ui_client::UiClient;
use serde_json::json;
use std::time::Duration;
use tokio::sync::mpsc;
use tokio_stream::wrappers::ReceiverStream;
use tokio_stream::StreamExt;
use tonic::transport::{Channel, Endpoint, Uri};

const APPS: &[(&str, &[&str], &str, &str, u32)] = &[
    (
        "/usr/lib/firefox/firefox",
        &["/usr/lib/firefox/firefox"],
        "www.kde.org",
        "198.51.100.10",
        443,
    ),
    (
        "/usr/bin/curl",
        &["curl", "-s", "https://api.github.com"],
        "api.github.com",
        "140.82.121.6",
        443,
    ),
    (
        "/usr/bin/plasmashell",
        &["/usr/bin/plasmashell", "--no-respawn"],
        "store.kde.org",
        "198.51.100.20",
        443,
    ),
    (
        "/usr/sbin/NetworkManager",
        &["/usr/sbin/NetworkManager", "--no-daemon"],
        "connectivity-check.ubuntu.com",
        "203.0.113.5",
        80,
    ),
    ("/usr/bin/ssh", &["ssh", "build@10.0.0.7"], "", "10.0.0.7", 22),
    (
        "/usr/lib/systemd/systemd-timesyncd",
        &["/usr/lib/systemd/systemd-timesyncd"],
        "ntp.ubuntu.com",
        "185.125.190.56",
        123,
    ),
    (
        "/usr/bin/discover",
        &["/usr/bin/discover"],
        "apps.kde.org",
        "198.51.100.30",
        443,
    ),
];

fn conn(i: usize) -> pb::Connection {
    let (path, args, host, ip, port) = APPS[i % APPS.len()];
    pb::Connection {
        protocol: if port == 123 { "udp".into() } else { "tcp".into() },
        src_ip: "192.168.1.23".into(),
        src_port: 40000 + (i as u32 % 20000),
        dst_ip: ip.into(),
        dst_host: host.into(),
        dst_port: port,
        user_id: if path.contains("sbin") || path.contains("systemd") {
            0
        } else {
            1000
        },
        process_id: 2000 + i as u32 % 300,
        process_path: path.into(),
        process_cwd: "/home/user".into(),
        process_args: args.iter().map(|s| s.to_string()).collect(),
        process_env: [
            ("LANG".to_string(), "en_US.UTF-8".to_string()),
            ("HOME".to_string(), "/home/user".to_string()),
        ]
        .into(),
        process_checksums: [(
            "process.hash.md5".to_string(),
            format!("{:032x}", 0xfeed_beef_u64 + i as u64),
        )]
        .into(),
        process_tree: vec![
            pb::StringInt {
                key: path.into(),
                value: 2000 + i as u32 % 300,
            },
            pb::StringInt {
                key: "/usr/bin/plasmashell".into(),
                value: 1500,
            },
            pb::StringInt {
                key: "/usr/lib/systemd/systemd".into(),
                value: 1,
            },
        ],
    }
}

/// The event of a name the DNS server blocked (0.0.0.0): the program that
/// asked, or systemd-resolved when the daemon read it from its monitor.
fn blocked_name(i: usize, now: chrono::DateTime<chrono::Utc>) -> pb::Event {
    let asker = i % 8 == 1;
    let mut c = if asker {
        conn(0)
    } else {
        pb::Connection {
            process_id: 640,
            process_path: "/usr/lib/systemd/systemd-resolved".into(),
            process_args: vec!["/usr/lib/systemd/systemd-resolved".into()],
            process_cwd: "/".into(),
            user_id: 977,
            ..Default::default()
        }
    };
    c.protocol = "dns".into();
    c.dst_host = if asker {
        "ads.example.net"
    } else {
        "telemetry.example.com"
    }
    .into();
    c.dst_ip = "0.0.0.0".into();
    c.dst_port = 0;
    // the program's socket, which asked the stub
    c.src_ip = if asker { "127.0.0.1" } else { "0.0.0.0" }.into();
    pb::Event {
        time: now.format("%Y-%m-%d %H:%M:%S").to_string(),
        unixnano: now.timestamp_nanos_opt().unwrap_or(0) + 10,
        rule: Some(pb::Rule {
            name: "dns-blocked-by-server".into(),
            description: "The DNS server answered 0.0.0.0 or :: for this name: it blocks it".into(),
            action: "deny".into(),
            duration: "always".into(),
            ..Default::default()
        }),
        connection: Some(c),
    }
}

/// An alert the GUI stores (without a desktop notification).
fn alert(t: pb::alert::Type, p: pb::alert::Priority, w: pb::alert::What, text: &str) -> pb::Alert {
    pb::Alert {
        r#type: t as i32,
        action: pb::alert::Action::SaveToDb as i32,
        priority: p as i32,
        what: w as i32,
        data: Some(pb::alert::Data::Text(text.into())),
        ..Default::default()
    }
}

async fn connect(addr: &str) -> anyhow::Result<UiClient<Channel>> {
    let ch = if let Some(path) = addr.strip_prefix("unix://").or_else(|| addr.strip_prefix("unix:")) {
        let path = path.to_string();
        Endpoint::from_static("http://[::]:50051")
            .connect_with_connector(tower::service_fn(move |_: Uri| {
                let p = path.clone();
                async move {
                    Ok::<_, std::io::Error>(hyper_util::rt::TokioIo::new(tokio::net::UnixStream::connect(p).await?))
                }
            }))
            .await?
    } else {
        Endpoint::from_shared(format!("http://{addr}"))?.connect().await?
    };
    Ok(UiClient::new(ch))
}

fn task_reply(name: &str, tick: u64) -> String {
    match name {
        "node-monitor" => json!({"Uptime": 3600 + tick, "Loads": [41216, 35000, 30000], "Totalram": 16_000_000_000u64,
            "Freeram": 9_000_000_000u64, "Sharedram": 500_000_000u64, "Bufferram": 300_000_000u64, "Totalswap": 4_000_000_000u64,
            "Freeswap": 3_900_000_000u64, "Procs": 312, "Totalhigh": 0, "Freehigh": 0, "Unit": 1})
        .to_string(),
        "pid-monitor" => json!({"ID": 2001, "PPID": 1500, "UID": 1000, "Comm": "firefox", "Path": "/usr/lib/firefox/firefox",
            "Args": ["/usr/lib/firefox/firefox"], "CWD": "/home/user", "Env": {"LANG": "en_US.UTF-8"},
            "Checksums": {"process.hash.md5": "0123456789abcdef0123456789abcdef"},
            "Tree": [{"key": "/usr/lib/firefox/firefox", "value": 2001}, {"key": "/usr/lib/systemd/systemd", "value": 1}],
            "IOStats": {"RChar": 1_000_000 + tick * 4096, "WChar": 500_000, "SyscallRead": 1200, "SyscallWrite": 800, "ReadBytes": 4096, "WriteBytes": 8192},
            "NetStats": {"ReadBytes": 0, "WriteBytes": 0},
            "Statm": {"Size": 1_000_000_000u64, "Resident": 400_000_000u64, "Shared": 100_000_000u64, "Text": 1_000_000, "Lib": 0, "Data": 300_000_000u64, "Dt": 0},
            "Status": "Name:\tfirefox\nState:\tS (sleeping)\nThreads:\t87\n", "Stat": "2001 (firefox) S 1500", "Stack": "[<0>] do_poll\n",
            "Maps": "5555-6666 r-xp 00000000 08:01 1234 /usr/lib/firefox/firefox\n",
            "Descriptors": [{"Name": "0", "SymLink": "/dev/null", "Size": 0, "ModTime": "2026-10-11T09:00:00Z"},
                            {"Name": "42", "SymLink": "socket:[123456]", "Size": 0, "ModTime": "2026-10-11T09:00:00Z"}],
            "Starttime": 1, "Root": "/", "RealPath": "/usr/lib/firefox/firefox"})
        .to_string(),
        "resolved-monitor" => json!({"Running": true, "Redirecting": true, "RedirectingIPv6": true, "Following": true, "Errors": {},
            "Configuration": [
                {"resolvConfMode": "stub", "dnssec": "allow-downgrade", "dnsOverTLS": "yes", "llmnr": "resolve", "mDNS": "no",
                 "currentServer": {"addressString": "9.9.9.9", "address": [9, 9, 9, 9], "family": 2, "port": 53, "name": "dns.quad9.net", "accessible": true},
                 "servers": [{"addressString": "9.9.9.9", "address": [9, 9, 9, 9], "family": 2, "port": 53, "name": "dns.quad9.net", "accessible": true},
                             {"addressString": "2620:fe::fe", "family": 10, "port": 853, "name": "dns.quad9.net", "accessible": true}],
                 "fallbackServers": [],
                 "searchDomains": [{"name": "lan", "routeOnly": false}, {"name": ".", "routeOnly": true}],
                 "negativeTrustAnchors": ["home.arpa", "168.192.in-addr.arpa", "lan", "local", "test"],
                 "scopes": [{"protocol": "dns", "dnssec": "allow-downgrade", "dnsOverTLS": "yes"}]},
                {"ifname": "enp1s0", "ifindex": 2, "defaultRoute": false, "dnssec": "allow-downgrade", "dnsOverTLS": "yes", "llmnr": "resolve", "mDNS": "no",
                 "currentServer": {"addressString": "192.168.1.1", "address": [192, 168, 1, 1], "family": 2, "port": 53, "ifindex": 2, "accessible": true},
                 "servers": [{"addressString": "192.168.1.1", "address": [192, 168, 1, 1], "family": 2, "port": 53, "ifindex": 2, "accessible": true}],
                 "searchDomains": [{"name": "home.arpa", "routeOnly": false, "ifindex": 2}],
                 "scopes": [{"protocol": "dns", "ifindex": 2, "ifname": "enp1s0"}, {"protocol": "llmnr", "family": 2, "ifindex": 2, "ifname": "enp1s0"}]},
                {"ifname": "lo", "ifindex": 1, "defaultRoute": false, "dnssec": "allow-downgrade", "dnsOverTLS": "yes", "llmnr": "resolve", "mDNS": "no"}],
            "Servers": [
                {"Server": "9.9.9.9#dns.quad9.net", "Type": "system", "VerifiedFeatureLevel": "TLS+EDNS0+DO", "PossibleFeatureLevel": "TLS+EDNS0+DO",
                 "DNSSECMode": "allow-downgrade", "DNSSECSupported": true, "ReceivedUDPFragmentMax": 512, "FailedUDPAttempts": 0, "FailedTCPAttempts": 0,
                 "PacketTruncated": false, "PacketBadOpt": false, "PacketRRSIGMissing": false, "PacketInvalid": false, "PacketDoOff": false},
                {"Server": "192.168.1.1", "Type": "link", "Interface": "enp1s0", "InterfaceIndex": 2, "VerifiedFeatureLevel": "n/a", "PossibleFeatureLevel": "TLS+EDNS0+DO",
                 "DNSSECMode": "allow-downgrade", "DNSSECSupported": false, "ReceivedUDPFragmentMax": 512, "FailedUDPAttempts": 2, "FailedTCPAttempts": 0,
                 "PacketTruncated": false, "PacketBadOpt": false, "PacketRRSIGMissing": true, "PacketInvalid": false, "PacketDoOff": false}],
            "Statistics": {"transactions": {"currentTransactions": 1, "totalTransactions": 1520 + tick, "totalTimeouts": 4, "totalTimeoutsServedStale": 1,
                                            "totalFailedResponses": 2, "totalFailedResponsesServedStale": 0},
                           "cache": {"size": 312, "hits": 980 + tick, "misses": 540}, "dnssec": {"secure": 230, "insecure": 800, "bogus": 0, "indeterminate": 3}}})
        .to_string(),
        "dns-monitor" => {
            let now = chrono::Utc::now().timestamp() as u64;
            json!({"Following": true, "Names": [
                {"Name": "ads.example.net", "State": "blocked", "Resolved": 0, "Blocked": 12 + tick, "First": now - 3000, "Last": now - 2, "Addresses": []},
                {"Name": "www.kde.org", "State": "resolved", "Resolved": 8, "Blocked": 0, "First": now - 2500, "Last": now - 5,
                 "Addresses": ["198.51.100.10", "2001:db8::10"]},
                {"Name": "telemetry.example.com", "State": "blocked", "Resolved": 3, "Blocked": 41, "First": now - 90_000, "Last": now - 30, "Addresses": ["203.0.113.40"]},
                {"Name": "api.github.com", "State": "resolved", "Resolved": 21, "Blocked": 0, "First": now - 3500, "Last": now - 60, "Addresses": ["140.82.121.6"]},
                {"Name": "connectivity-check.ubuntu.com", "State": "resolved", "Resolved": 2, "Blocked": 0, "First": now - 90_000, "Last": now - 86_400,
                 "Addresses": ["203.0.113.5", "203.0.113.6", "2001:db8::5"]}]})
            .to_string()
        }
        _ => json!({"Table": [
            {"Socket": {"ID": {"SourcePort": 40001, "DestinationPort": 443, "Source": "192.168.1.23", "Destination": "198.51.100.10", "Interface": 0, "Cookie": [1, 2]},
                        "Family": 2, "State": 1, "UID": 1000, "INode": 123456, "Timer": 0, "Retrans": 0, "Expires": 0, "RQueue": 0, "WQueue": 0},
             "Iface": "", "PID": 2001, "Mark": 0, "Proto": 6},
            {"Socket": {"ID": {"SourcePort": 631, "DestinationPort": 0, "Source": "127.0.0.1", "Destination": "0.0.0.0", "Interface": 0, "Cookie": [3, 4]},
                        "Family": 2, "State": 10, "UID": 0, "INode": 2222, "Timer": 0, "Retrans": 0, "Expires": 0, "RQueue": 0, "WQueue": 0},
             "Iface": "", "PID": 900, "Mark": 0, "Proto": 6}],
            "Processes": {"2001": {"ID": 2001, "Path": "/usr/lib/firefox/firefox", "Comm": "firefox", "Args": ["/usr/lib/firefox/firefox"]},
                          "900": {"ID": 900, "Path": "/usr/sbin/cupsd", "Comm": "cupsd", "Args": ["/usr/sbin/cupsd", "-l"]}}})
        .to_string(),
    }
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let mut args = std::env::args().skip(1);
    let addr = args.next().unwrap_or_else(|| "unix:///tmp/sentry-ui.sock".into());
    let ask_every: u64 = args.next().and_then(|a| a.parse().ok()).unwrap_or(20);
    let data = concat!(env!("CARGO_MANIFEST_DIR"), "/../../data");
    let config = std::fs::read_to_string(format!("{data}/default-config.json"))?;
    let fw_json: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(format!("{data}/system-fw.json"))?)?;
    let mut rules = Vec::new();
    for e in std::fs::read_dir(format!("{data}/rules"))?.flatten() {
        let v: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(e.path())?)?;
        rules.push(sentry_ui_core::rulebuilder::rule_from_json(&v).map_err(anyhow::Error::msg)?);
    }
    loop {
        let mut client = match connect(&addr).await {
            Ok(c) => c,
            Err(e) => {
                eprintln!("demo-daemon: {e}, retrying");
                tokio::time::sleep(Duration::from_secs(1)).await;
                continue;
            }
        };
        let cfg = pb::ClientConfig {
            name: "demo-host".into(),
            version: "6.12.0-demo".into(),
            is_firewall_running: true,
            config: config.replace('\n', ""),
            log_level: 1,
            rules: rules.clone(),
            system_firewall: Some(sentry_ui_core::firewall::from_json(&fw_json).map_err(anyhow::Error::msg)?),
            ..Default::default()
        };
        if let Err(e) = client.subscribe(cfg).await {
            eprintln!("demo-daemon: subscribe: {e}");
            tokio::time::sleep(Duration::from_secs(1)).await;
            continue;
        }
        eprintln!("demo-daemon: connected to {addr}");
        for (t, p, w, text) in [
            (
                pb::alert::Type::Error,
                pb::alert::Priority::High,
                pb::alert::What::Firewall,
                "Error while adding the interception rules: table inet mangle not found",
            ),
            (
                pb::alert::Type::Warning,
                pb::alert::Priority::Medium,
                pb::alert::What::ProcMonitor,
                "eBPF process monitor not available, using /proc instead.\nCheck that the kernel has CONFIG_BPF_EVENTS.",
            ),
            (
                pb::alert::Type::Info,
                pb::alert::Priority::Low,
                pb::alert::What::Generic,
                "Daemon started with the default configuration",
            ),
        ] {
            let _ = client.post_alert(alert(t, p, w, text)).await;
        }
        let (tx, rx) = mpsc::channel(64);
        tx.send(pb::NotificationReply::default()).await?;
        let mut stream = client.notifications(ReceiverStream::new(rx)).await?.into_inner();
        let replies = tx.clone();
        tokio::spawn(async move {
            let mut tasks: Vec<tokio::task::JoinHandle<()>> = Vec::new();
            while let Some(Ok(n)) = stream.next().await {
                let action = pb::Action::try_from(n.r#type).unwrap_or(pb::Action::None);
                eprintln!("demo-daemon: notification {action:?} id={}", n.id);
                if action == pb::Action::TaskStart {
                    let name = serde_json::from_str::<serde_json::Value>(&n.data)
                        .ok()
                        .and_then(|v| v["name"].as_str().map(String::from))
                        .unwrap_or_default();
                    let tx = replies.clone();
                    tasks.push(tokio::spawn(async move {
                        for tick in 0.. {
                            let r = pb::NotificationReply {
                                id: n.id,
                                code: 0,
                                data: task_reply(&name, tick),
                            };
                            if tx.send(r).await.is_err() {
                                break;
                            }
                            tokio::time::sleep(Duration::from_secs(2)).await;
                        }
                    }));
                    continue;
                }
                if action == pb::Action::TaskStop {
                    for t in tasks.drain(..) {
                        t.abort();
                    }
                }
                let _ = replies
                    .send(pb::NotificationReply {
                        id: n.id,
                        code: 0,
                        data: String::new(),
                    })
                    .await;
            }
        });
        let mut i = 0usize;
        // the daemon's own counters of every connection
        let mut counters = pb::Statistics::default();
        loop {
            i += 1;
            let now = chrono::Utc::now();
            let events = (0..3)
                .map(|k| {
                    let c = conn(i * 3 + k);
                    let deny = c.dst_port == 22;
                    pb::Event {
                        time: now.format("%Y-%m-%d %H:%M:%S").to_string(),
                        unixnano: now.timestamp_nanos_opt().unwrap_or(0) + k as i64,
                        rule: Some(pb::Rule {
                            name: if deny {
                                "deny-ssh".into()
                            } else {
                                "allow-browsing".into()
                            },
                            action: if deny { "deny".into() } else { "allow".into() },
                            duration: "always".into(),
                            ..Default::default()
                        }),
                        connection: Some(c),
                    }
                })
                .collect::<Vec<pb::Event>>();
            // now and then, a name the DNS server blocks (dns-blocked-by-server)
            let mut events = events;
            if i % 4 == 1 {
                events.push(blocked_name(i, now));
            }
            for e in events
                .iter()
                .filter(|e| e.connection.as_ref().is_some_and(|c| c.protocol != "dns"))
            {
                let c = e.connection.as_ref().expect("a connection");
                // a few more connections than events: rule misses
                for (map, key) in [
                    (&mut counters.by_host, c.dst_host.clone()),
                    (&mut counters.by_executable, c.process_path.clone()),
                    (&mut counters.by_address, c.dst_ip.clone()),
                    (&mut counters.by_port, c.dst_port.to_string()),
                    (&mut counters.by_uid, c.user_id.to_string()),
                    (&mut counters.by_proto, c.protocol.clone()),
                ] {
                    if !key.is_empty() {
                        *map.entry(key).or_default() += 2;
                    }
                }
            }
            let stats = pb::Statistics {
                by_host: counters.by_host.clone(),
                by_executable: counters.by_executable.clone(),
                by_address: counters.by_address.clone(),
                by_port: counters.by_port.clone(),
                by_uid: counters.by_uid.clone(),
                by_proto: counters.by_proto.clone(),
                daemon_version: env!("CARGO_PKG_VERSION").into(),
                rules: rules.len() as u64,
                uptime: i as u64,
                connections: i as u64 * 3,
                accepted: i as u64 * 2,
                dropped: i as u64,
                rule_hits: i as u64 * 3,
                events,
                ..Default::default()
            };
            if client
                .ping(pb::PingRequest {
                    id: i as u64,
                    stats: Some(stats),
                })
                .await
                .is_err()
            {
                break;
            }
            if i.is_multiple_of(5) {
                let a = alert(
                    pb::alert::Type::Info,
                    pb::alert::Priority::Low,
                    pb::alert::What::KernelEvent,
                    &format!("bind 0.0.0.0:{} by /usr/sbin/cupsd", 600 + i),
                );
                let _ = client.post_alert(a).await;
            }
            if ask_every > 0 && (i as u64).is_multiple_of(ask_every) {
                let mut c2 = client.clone();
                let c = conn(i);
                tokio::spawn(async move {
                    match c2.ask_rule(c).await {
                        Ok(r) => eprintln!("demo-daemon: answer {:?}", r.into_inner().name),
                        Err(e) => eprintln!("demo-daemon: ask error {e}"),
                    }
                });
            }
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
        eprintln!("demo-daemon: disconnected, reconnecting");
    }
}
