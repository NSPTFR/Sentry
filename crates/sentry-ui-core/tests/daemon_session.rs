//! A fake daemon talks to the GUI core over a unix socket, like sentryd
//! would.

use hyper_util::rt::TokioIo;
use sentry_proto::protocol as pb;
use sentry_proto::protocol::ui_client::UiClient;
use sentry_ui_core::{Core, Settings};
use serde_json::{json, Value};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::mpsc;
use tokio_stream::wrappers::ReceiverStream;
use tokio_stream::StreamExt;
use tonic::transport::{Channel, Endpoint, Uri};

async fn connect(path: std::path::PathBuf) -> UiClient<Channel> {
    for _ in 0..50 {
        let p = path.clone();
        let ch = Endpoint::from_static("http://[::]:50051")
            .connect_with_connector(tower::service_fn(move |_: Uri| {
                let p = p.clone();
                async move { Ok::<_, std::io::Error>(TokioIo::new(tokio::net::UnixStream::connect(p).await?)) }
            }))
            .await;
        if let Ok(ch) = ch {
            return UiClient::new(ch);
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!("server not listening");
}

async fn wait_for<T>(what: &str, mut f: impl FnMut() -> Option<T>) -> T {
    for _ in 0..100 {
        if let Some(v) = f() {
            return v;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("timed out waiting for {what}");
}

/// Waits for the result of a job started by `Core::call`.
async fn job_result(rx: &mut tokio::sync::broadcast::Receiver<sentry_ui_core::UiEvent>, token: u64) -> Value {
    loop {
        let ev = tokio::time::timeout(Duration::from_secs(5), rx.recv())
            .await
            .expect("job result")
            .unwrap();
        if ev.topic == "result" && ev.payload["token"] == token {
            return ev.payload;
        }
    }
}

/// Runs a job of `Core::call` to its end: its result, or its error.
async fn run_job(core: &Core, method: &str, args: Value) -> Result<Value, String> {
    let mut rx = core.bus.subscribe();
    let token = core.call(method, args)?["pending"]
        .as_u64()
        .unwrap_or_else(|| panic!("{method} is not a job"));
    let done = job_result(&mut rx, token).await;
    if done["ok"] == true {
        Ok(done["result"].clone())
    } else {
        Err(done["error"].as_str().unwrap_or_default().to_string())
    }
}

fn event(host: &str, action: &str) -> pb::Event {
    pb::Event {
        time: "2026-10-11 10:00:00".into(),
        unixnano: chrono::Utc::now().timestamp_nanos_opt().unwrap(),
        connection: Some(pb::Connection {
            protocol: "tcp".into(),
            dst_ip: "1.1.1.1".into(),
            dst_host: host.into(),
            dst_port: 443,
            process_path: "/usr/bin/curl".into(),
            ..Default::default()
        }),
        rule: Some(pb::Rule {
            name: "r".into(),
            action: action.into(),
            ..Default::default()
        }),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn full_daemon_session() {
    let dir = tempfile::tempdir().unwrap();
    let sock = dir.path().join("sentry-ui.sock");
    let mut settings = Settings::default();
    settings.server.address = format!("unix://{}", sock.display());
    settings.prompt.timeout_secs = 0;
    let core = Core::new(
        settings,
        dir.path().join("settings.json"),
        tokio::runtime::Handle::current(),
    )
    .unwrap();
    let mut bus = core.bus.subscribe();
    core.start();
    let mut client = connect(sock.clone()).await;

    // Subscribe: the GUI learns the node and answers with its DefaultAction.
    let reply = client
        .subscribe(pb::ClientConfig {
            name: "testhost".into(),
            version: "6.1.0".into(),
            config: r#"{"DefaultAction":"allow","LogLevel":2}"#.into(),
            rules: vec![pb::Rule {
                name: "000-allow-localhost".into(),
                action: "allow".into(),
                duration: "always".into(),
                enabled: true,
                operator: Some(pb::Operator {
                    r#type: "simple".into(),
                    operand: "dest.ip".into(),
                    data: "127.0.0.1".into(),
                    ..Default::default()
                }),
                ..Default::default()
            }],
            ..Default::default()
        })
        .await
        .unwrap()
        .into_inner();
    let cfg: Value = serde_json::from_str(&reply.config).unwrap();
    assert_eq!(cfg["DefaultAction"], "deny");
    assert_eq!(cfg["LogLevel"], 2);
    let nodes = core.query("nodes", &json!({})).unwrap();
    assert_eq!(nodes.len(), 1);
    assert_eq!(nodes[0]["name"], "testhost");
    let node = nodes[0]["addr"].as_str().unwrap().to_string();
    assert_eq!(node, "unix:/local");
    assert_eq!(
        core.query("rules", &json!({"node": node})).unwrap()[0]["name"],
        "000-allow-localhost"
    );

    // Ping with events: stored and aggregated.
    let pong = client
        .ping(pb::PingRequest {
            id: 77,
            stats: Some(pb::Statistics {
                daemon_version: env!("CARGO_PKG_VERSION").into(),
                connections: 3,
                events: vec![event("a.com", "allow"), event("b.com", "deny"), event("a.com", "allow")],
                ..Default::default()
            }),
        })
        .await
        .unwrap();
    assert_eq!(pong.into_inner().id, 77);
    // (stored behind the reply: a ping never waits for the database)
    wait_for("events", || {
        (core.query("events", &json!({})).unwrap().len() == 3).then_some(())
    })
    .await;
    let hosts = core.query("hosts", &json!({})).unwrap();
    assert_eq!(hosts[0]["what"], "a.com");
    let status = core.call("status", json!({})).unwrap();
    assert_eq!(status["connections"], 3);
    assert_eq!(status["listening"], true);

    // AskRule: blocks until the user answers through the API.
    let mut c2 = client.clone();
    let ask = tokio::spawn(async move {
        c2.ask_rule(pb::Connection {
            protocol: "tcp".into(),
            dst_ip: "93.184.216.34".into(),
            dst_host: "example.org".into(),
            dst_port: 443,
            process_path: "/usr/bin/wget".into(),
            process_args: vec!["wget".into(), "example.org".into()],
            user_id: 0,
            ..Default::default()
        })
        .await
    });
    let prompt = wait_for("prompt", || {
        Some(core.call("prompt.current", json!({})).unwrap()).filter(|p| !p.is_null())
    })
    .await;
    assert_eq!(prompt["connection"]["dstHost"], "example.org");
    assert_eq!(prompt["user"], "root");
    let id = prompt["id"].as_u64().unwrap();
    let preview = core
        .call(
            "prompt.preview",
            json!({"id": id, "action": "allow", "duration": "always", "target": "simple_host"}),
        )
        .unwrap();
    assert_eq!(preview["rule"]["operator"]["operand"], "dest.host");
    // a range of ports holding the connection's port
    let preview = core
        .call(
            "prompt.preview",
            json!({"id": id, "action": "allow", "duration": "always", "target": "process_path",
                   "checkDstPort": true, "dstPortRange": "440 - 450"}),
        )
        .unwrap();
    assert_eq!(
        preview["summary"],
        "allow always: dest.port in range 440-450 AND process.path is /usr/bin/wget"
    );
    assert_eq!(preview["rule"]["name"], "allow-always-list-usr-bin-wget-440-450");
    assert_eq!(prompt["ipTargets"][0]["key"], "simple_host");
    // any protocol, not only the connection's (TCP)
    assert_eq!(prompt["protocols"], json!(["tcp", "udp", "udplite", "sctp", "icmp"]));
    assert_eq!(prompt["defaults"]["protocols"], json!(["tcp"]));
    let preview = core
        .call(
            "prompt.preview",
            json!({"id": id, "action": "allow", "duration": "always", "target": "process_path",
                   "checkProtocol": true, "protocols": ["udp", "tcp"]}),
        )
        .unwrap();
    assert_eq!(
        preview["summary"],
        "allow always: protocol matches ^(tcp|tcp6|udp|udp6)$ AND process.path is /usr/bin/wget"
    );
    assert_eq!(preview["rule"]["name"], "allow-always-list-usr-bin-wget-tcp-udp");
    core.call("prompt.pause", json!({"id": id})).unwrap();
    assert_eq!(core.call("prompt.current", json!({})).unwrap()["paused"], true);
    core.call(
        "prompt.answer",
        json!({"id": id, "action": "allow", "duration": "always", "target": "process_path", "checkDstPort": true}),
    )
    .unwrap();
    let rule = ask.await.unwrap().unwrap().into_inner();
    assert_eq!(rule.action, "allow");
    assert_eq!(rule.operator.as_ref().unwrap().r#type, "list");
    assert_eq!(rule.name, "allow-always-list-usr-bin-wget-443");
    assert!(core.call("prompt.current", json!({})).unwrap().is_null());
    // the answered rule is now listed for the node
    assert!(core
        .query("rules", &json!({"node": node}))
        .unwrap()
        .iter()
        .any(|r| r["name"] == "allow-always-list-usr-bin-wget-443"));

    // Notifications: the daemon opens the stream and answers notifications.
    let (reply_tx, reply_rx) = mpsc::channel::<pb::NotificationReply>(16);
    reply_tx
        .send(pb::NotificationReply {
            id: 0,
            code: 0,
            data: String::new(),
        })
        .await
        .unwrap();
    let mut stream = client
        .notifications(ReceiverStream::new(reply_rx))
        .await
        .unwrap()
        .into_inner();
    wait_for("notifier", || core.nodes.is_connected(&node).then_some(())).await;
    let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
    let seen2 = seen.clone();
    tokio::spawn(async move {
        while let Some(Ok(n)) = stream.next().await {
            let action = pb::Action::try_from(n.r#type).unwrap();
            seen2.lock().unwrap().push(action);
            match action {
                pb::Action::TaskStart => {
                    for i in 0..2 {
                        reply_tx
                            .send(pb::NotificationReply {
                                id: n.id,
                                code: 0,
                                data: format!("{{\"tick\":{i}}}"),
                            })
                            .await
                            .unwrap();
                    }
                }
                pb::Action::DeleteRule if n.rules[0].name == "fail-me" => {
                    reply_tx
                        .send(pb::NotificationReply {
                            id: n.id,
                            code: 1,
                            data: "no such rule".into(),
                        })
                        .await
                        .unwrap();
                }
                _ => reply_tx
                    .send(pb::NotificationReply {
                        id: n.id,
                        code: 0,
                        data: String::new(),
                    })
                    .await
                    .unwrap(),
            }
        }
    });

    let new_rule = json!({"name": "allow-ssh", "action": "allow", "duration": "always", "enabled": true,
        "operator": {"type": "simple", "operand": "dest.port", "data": "22", "sensitive": false, "list": []}});
    let r = core
        .call("rules.save", json!({"node": node, "rule": new_rule}))
        .unwrap();
    let res = job_result(&mut bus, r["pending"].as_u64().unwrap()).await;
    assert_eq!(res["ok"], true, "{res}");
    assert!(core
        .query("rules", &json!({"node": node}))
        .unwrap()
        .iter()
        .any(|r| r["name"] == "allow-ssh"));

    // Renaming deletes the old rule first.
    let mut renamed = new_rule.clone();
    renamed["name"] = json!("allow-ssh-2");
    let r = core
        .call(
            "rules.save",
            json!({"node": node, "rule": renamed, "oldName": "allow-ssh"}),
        )
        .unwrap();
    assert_eq!(job_result(&mut bus, r["pending"].as_u64().unwrap()).await["ok"], true);
    let names: Vec<Value> = core
        .query("rules", &json!({"node": node}))
        .unwrap()
        .into_iter()
        .map(|r| r["name"].clone())
        .collect();
    assert!(names.contains(&json!("allow-ssh-2")) && !names.contains(&json!("allow-ssh")));

    // Errors reported by the daemon reach the caller.
    let r = core
        .call("rules.delete", json!({"node": node, "name": "fail-me"}))
        .unwrap();
    let res = job_result(&mut bus, r["pending"].as_u64().unwrap()).await;
    assert_eq!(res["ok"], false);
    assert!(res["error"].as_str().unwrap().contains("no such rule"));

    // Invalid rules are refused before reaching the daemon.
    assert!(core.call("rules.save", json!({"node": node, "rule": {"name": "x", "action": "allow", "duration": "always", "operator": {"type": "regexp", "operand": "dest.host", "data": "("}}})).is_err());
    // The editor validates as it goes, with the daemon's (RE2) regexp syntax.
    let check = |op: Value| {
        core.call(
            "rules.validate",
            json!({"rule": {"name": "x", "action": "allow", "duration": "always", "operator": op}}),
        )
        .unwrap()
    };
    let bad = check(json!({"type": "regexp", "operand": "dest.host", "data": "("}));
    assert_eq!(bad["valid"], false);
    assert!(bad["error"].as_str().unwrap().contains("dest.host"));
    assert_eq!(
        check(json!({"type": "regexp", "operand": "process.path", "data": "(?i)^/usr/bin/.*$"}))["valid"],
        true
    );
    assert_eq!(
        check(json!({"type": "regexp", "operand": "dest.host", "data": "(?<=a)b"}))["valid"],
        false
    );
    assert_eq!(
        check(json!({"type": "network", "operand": "dest.network", "data": "10.0.0.0/33x"}))["valid"],
        false
    );

    // Config changes.
    let r = core
        .call(
            "node.setConfig",
            json!({"node": node, "config": {"DefaultAction": "deny"}}),
        )
        .unwrap();
    assert_eq!(job_result(&mut bus, r["pending"].as_u64().unwrap()).await["ok"], true);
    assert_eq!(
        core.call("node.get", json!({"node": node})).unwrap()["config"]["DefaultAction"],
        "deny"
    );

    // Tasks stream their results.
    let t = core
        .call(
            "task.start",
            json!({"node": node, "name": "pid-monitor", "data": {"pid": "1", "interval": "1s"}}),
        )
        .unwrap();
    let task = t["task"].as_str().unwrap().to_string();
    let mut ticks = 0;
    while ticks < 2 {
        let ev = tokio::time::timeout(Duration::from_secs(5), bus.recv())
            .await
            .unwrap()
            .unwrap();
        if ev.topic == "task" && ev.payload["task"] == task.as_str() {
            ticks += 1;
        }
    }
    let r = core
        .call(
            "task.stop",
            json!({"node": node, "task": task, "name": "pid-monitor", "data": {"pid": "1"}}),
        )
        .unwrap();
    let res = job_result(&mut bus, r["pending"].as_u64().unwrap()).await;
    assert_eq!(res["ok"], true, "{res}");

    // Export / import.
    let export_dir = dir.path().join("export");
    let r = core
        .call(
            "rules.export",
            json!({"node": node, "dir": export_dir.to_str().unwrap()}),
        )
        .unwrap();
    assert!(r["exported"].as_u64().unwrap() >= 2);
    let node_dir = export_dir.join("unix-local");
    let exported = std::fs::read_to_string(node_dir.join("allow-ssh-2.json")).unwrap();
    assert!(exported.contains("\"operand\": \"dest.port\""));
    let text = core
        .call("rules.exportText", json!({"node": node, "names": ["allow-ssh-2"]}))
        .unwrap();
    assert!(text.as_str().unwrap().starts_with("\n{"));
    let r = core
        .call("rules.import", json!({"node": node, "dir": node_dir.to_str().unwrap()}))
        .unwrap();
    assert_eq!(job_result(&mut bus, r["pending"].as_u64().unwrap()).await["ok"], true);
    let r = core
        .call("rules.duplicate", json!({"node": node, "name": "allow-ssh-2"}))
        .unwrap();
    assert_eq!(
        job_result(&mut bus, r["pending"].as_u64().unwrap()).await["result"]["name"],
        "allow-ssh-2-duplicated-0"
    );

    // Interception toggle.
    let r = core
        .call("node.interception", json!({"node": node, "enable": false}))
        .unwrap();
    assert_eq!(job_result(&mut bus, r["pending"].as_u64().unwrap()).await["ok"], true);
    assert_eq!(
        core.call("node.get", json!({"node": node})).unwrap()["interception"],
        false
    );

    // Disabling a firewall with a drop policy first restores accept.
    let mut fw: Value = serde_json::from_str(include_str!("../../../data/system-fw.json")).unwrap();
    for g in fw["SystemRules"].as_array_mut().unwrap() {
        for c in g["Chains"].as_array_mut().into_iter().flatten() {
            if c["Name"] == "filter_input" {
                c["Policy"] = json!("drop");
            }
        }
    }
    core.nodes.update(&node, |n| {
        n.firewall = Some(sentry_ui_core::firewall::from_json(&fw).unwrap())
    });
    let r = core
        .call("firewall.setEnabled", json!({"node": node, "enable": false}))
        .unwrap();
    assert_eq!(job_result(&mut bus, r["pending"].as_u64().unwrap()).await["ok"], true);
    let fw_now = core.call("firewall.get", json!({"node": node})).unwrap();
    assert_eq!(fw_now["Enabled"], false);
    assert!(!fw_now.to_string().contains("\"drop\""));

    let actions = seen.lock().unwrap().clone();
    assert_eq!(
        actions,
        vec![
            pb::Action::ChangeRule,
            pb::Action::ChangeRule,
            pb::Action::DeleteRule,
            pb::Action::DeleteRule,
            pb::Action::ChangeConfig,
            pb::Action::TaskStart,
            pb::Action::TaskStop,
            pb::Action::ChangeRule,
            pb::Action::ChangeRule,
            pb::Action::DisableInterception,
            pb::Action::ReloadFwRules,
            pb::Action::ReloadFwRules,
        ]
    );

    // Alerts are stored.
    client
        .post_alert(pb::Alert {
            id: 5,
            r#type: 0,
            what: 0,
            action: pb::alert::Action::ShowAlert as i32,
            data: Some(pb::alert::Data::Text("eBPF error".into())),
            ..Default::default()
        })
        .await
        .unwrap();
    let stored = wait_for("the alert", || {
        core.query("alerts", &json!({})).unwrap().into_iter().next()
    })
    .await;
    assert_eq!(stored["body"], "eBPF error");
    core.stop();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn prompt_times_out_with_defaults() {
    let dir = tempfile::tempdir().unwrap();
    let sock = dir.path().join("sentry-ui.sock");
    let mut settings = Settings::default();
    settings.server.address = format!("unix://{}", sock.display());
    settings.prompt.timeout_secs = 1;
    settings.prompt.default_action = "reject".into();
    settings.prompt.default_duration = "until restart".into();
    let core: Arc<Core> = Core::new(settings, dir.path().join("s.json"), tokio::runtime::Handle::current()).unwrap();
    core.start();
    let mut client = connect(sock).await;
    let start = std::time::Instant::now();
    let rule = client
        .ask_rule(pb::Connection {
            process_path: "/bin/nc".into(),
            dst_ip: "10.0.0.1".into(),
            dst_port: 1,
            ..Default::default()
        })
        .await
        .unwrap()
        .into_inner();
    assert!(start.elapsed() >= Duration::from_millis(900));
    assert_eq!(
        (rule.action.as_str(), rule.duration.as_str()),
        ("reject", "until restart")
    );
    assert_eq!(rule.operator.unwrap().data, "/bin/nc");
    core.stop();
}

/// The GUI calls the core from the Qt thread, outside the runtime: a
/// temporary answer arms the rule's expiry timer from there.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn prompt_answered_from_the_gui_thread() {
    let dir = tempfile::tempdir().unwrap();
    let sock = dir.path().join("sentry-ui.sock");
    let mut settings = Settings::default();
    settings.server.address = format!("unix://{}", sock.display());
    settings.prompt.timeout_secs = 0;
    let core: Arc<Core> = Core::new(settings, dir.path().join("s.json"), tokio::runtime::Handle::current()).unwrap();
    core.start();
    let mut client = connect(sock).await;
    let ask = tokio::spawn(async move {
        client
            .ask_rule(pb::Connection {
                protocol: "tcp".into(),
                process_path: "/usr/bin/curl".into(),
                dst_ip: "1.1.1.1".into(),
                dst_port: 443,
                ..Default::default()
            })
            .await
            .unwrap()
            .into_inner()
    });
    let id = wait_for("prompt", || {
        core.call("prompt.current", json!({}))
            .ok()
            .and_then(|p| p["id"].as_u64())
    })
    .await;
    let c = core.clone();
    let answer = json!({"id": id, "action": "allow", "duration": "5m", "target": "process_path"});
    let sent = std::thread::spawn(move || c.call("prompt.answer", answer))
        .join()
        .expect("answering outside the runtime must not panic")
        .unwrap();
    assert_eq!(sent["duration"], "5m");
    let rule = ask.await.unwrap();
    assert_eq!((rule.action.as_str(), rule.duration.as_str()), ("allow", "5m"));
    core.stop();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rules_from_events_and_user_names() {
    let dir = tempfile::tempdir().unwrap();
    let core = Core::new(
        Settings::default(),
        dir.path().join("s.json"),
        tokio::runtime::Handle::current(),
    )
    .unwrap();
    // A node whose rules already use the name the new rule would get.
    core.nodes.subscribe(
        "unix:/local",
        &pb::ClientConfig {
            name: "testhost".into(),
            rules: vec![pb::Rule {
                name: "deny-always-simple-www-kde-org".into(),
                action: "deny".into(),
                duration: "always".into(),
                operator: Some(pb::Operator {
                    r#type: "simple".into(),
                    operand: "dest.ip".into(),
                    data: "198.51.100.10".into(),
                    ..Default::default()
                }),
                ..Default::default()
            }],
            ..Default::default()
        },
    );
    // An events row, as the "events" query returns it.
    let event = json!({"id": 1, "time": "2026-10-11 10:00:00", "unixnano": 1, "node": "unix:/local",
        "action": "allow", "rule": "r", "protocol": "tcp", "src_ip": "192.168.1.23", "src_port": 40000,
        "dst_ip": "198.51.100.10", "dst_host": "www.kde.org", "dst_port": 443, "uid": 1000, "pid": 2000,
        "process": "/usr/bin/curl", "process_args": "curl -s https://www.kde.org", "process_cwd": "/home/user"});

    // Defaults: the configured default action and target, duration always.
    let r = core.call("rules.fromEvent", json!({"event": event})).unwrap();
    assert_eq!(r["rule"]["action"], "deny");
    assert_eq!(r["rule"]["duration"], "always");
    assert_eq!(r["rule"]["operator"]["operand"], "process.path");
    assert_eq!(r["rule"]["name"], "deny-always-simple-usr-bin-curl");
    assert_eq!(r["answer"]["target"], "process_path");
    assert_eq!(r["summary"], "deny always: process.path is /usr/bin/curl");
    assert!(r["targets"]
        .as_array()
        .unwrap()
        .iter()
        .any(|t| t["key"] == "simple_host"));
    assert_eq!(r["ipTargets"][0]["key"], "simple_host");

    // A host rule: the taken name gets a suffix; the rule is valid as is.
    let r = core
        .call(
            "rules.fromEvent",
            json!({"event": event, "action": "deny", "duration": "always", "target": "simple_host"}),
        )
        .unwrap();
    assert_eq!(r["rule"]["operator"]["operand"], "dest.host");
    assert_eq!(r["rule"]["operator"]["data"], "www.kde.org");
    assert_eq!(r["rule"]["name"], "deny-always-simple-www-kde-org-0");
    let rule = sentry_ui_core::rulebuilder::rule_from_json(&r["rule"]).unwrap();
    sentry_ui_core::rulebuilder::validate(&rule).unwrap();

    // Extra conditions make a list rule; the command line comes from the row.
    let r = core
        .call(
            "rules.fromEvent",
            json!({"event": event, "action": "allow", "target": "process_args", "checkDstPort": true}),
        )
        .unwrap();
    assert_eq!(r["rule"]["operator"]["type"], "list");
    let ops = r["rule"]["operator"]["list"].as_array().unwrap();
    assert!(ops
        .iter()
        .any(|o| o["operand"] == "process.command" && o["data"] == "curl -s https://www.kde.org"));
    assert!(ops.iter().any(|o| o["operand"] == "dest.port" && o["data"] == "443"));
    assert!(core.call("rules.fromEvent", json!({})).is_err());

    // User names resolve on this host; unknown uids give null.
    assert_eq!(core.call("users.name", json!({"uid": 0})).unwrap(), "root");
    assert_eq!(core.call("users.name", json!({"uid": "0"})).unwrap(), "root");
    assert!(core
        .call("users.name", json!({"uid": 4_000_000_001u64}))
        .unwrap()
        .is_null());
    assert!(core.call("users.name", json!({})).is_err());
}

/// A daemon that does not reply to a successful TASK_STOP: no reply in
/// time means stopped.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn task_stop_without_reply() {
    let dir = tempfile::tempdir().unwrap();
    let sock = dir.path().join("sentry-ui.sock");
    let mut settings = Settings::default();
    settings.server.address = format!("unix://{}", sock.display());
    let core = Core::new(settings, dir.path().join("s.json"), tokio::runtime::Handle::current()).unwrap();
    let mut bus = core.bus.subscribe();
    core.start();
    let mut client = connect(sock).await;
    client
        .subscribe(pb::ClientConfig {
            name: "quiet".into(),
            config: "{}".into(),
            ..Default::default()
        })
        .await
        .unwrap();
    let (reply_tx, reply_rx) = mpsc::channel::<pb::NotificationReply>(16);
    reply_tx.send(pb::NotificationReply::default()).await.unwrap();
    let mut stream = client
        .notifications(ReceiverStream::new(reply_rx))
        .await
        .unwrap()
        .into_inner();
    let node = "unix:/local";
    wait_for("notifier", || core.nodes.is_connected(node).then_some(())).await;
    tokio::spawn(async move {
        while let Some(Ok(n)) = stream.next().await {
            if n.r#type == pb::Action::TaskStart as i32 {
                let r = pb::NotificationReply {
                    id: n.id,
                    code: 0,
                    data: "{\"Procs\":1}".into(),
                };
                reply_tx.send(r).await.unwrap();
            }
        }
    });
    let t = core
        .call(
            "task.start",
            json!({"node": node, "name": "node-monitor", "data": {"node": node, "interval": "5s"}}),
        )
        .unwrap();
    let task = t["task"].as_str().unwrap().to_string();
    loop {
        let ev = tokio::time::timeout(Duration::from_secs(5), bus.recv())
            .await
            .expect("task result")
            .unwrap();
        if ev.topic == "task" && ev.payload["task"] == task.as_str() {
            assert_eq!(ev.payload["data"], "{\"Procs\":1}");
            break;
        }
    }
    let r = core
        .call(
            "task.stop",
            json!({"node": node, "task": task, "name": "node-monitor", "data": {"node": node, "interval": "5s"}}),
        )
        .unwrap();
    let res = job_result(&mut bus, r["pending"].as_u64().unwrap()).await;
    assert_eq!(res["ok"], true, "{res}");
    // Stopping a task of a node that is gone is a no-op.
    assert!(core
        .call(
            "task.stop",
            json!({"node": "ipv4:192.0.2.1", "task": "x", "name": "sockets-monitor"})
        )
        .unwrap()
        .is_null());
    core.stop();
}

/// Changing a server setting restarts the server on the same socket, even
/// though a daemon keeps its notifications stream open.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn server_restarts_with_a_daemon_connected() {
    let dir = tempfile::tempdir().unwrap();
    let sock = dir.path().join("sentry-ui.sock");
    let mut settings = Settings::default();
    settings.server.address = format!("unix://{}", sock.display());
    let core: Arc<Core> = Core::new(
        settings.clone(),
        dir.path().join("s.json"),
        tokio::runtime::Handle::current(),
    )
    .unwrap();
    core.start();
    let mut client = connect(sock.clone()).await;
    client
        .subscribe(pb::ClientConfig {
            name: "testhost".into(),
            config: "{}".into(),
            ..Default::default()
        })
        .await
        .unwrap();
    let (tx, rx) = mpsc::channel(4);
    tx.send(pb::NotificationReply::default()).await.unwrap();
    let _stream = client
        .notifications(ReceiverStream::new(rx))
        .await
        .unwrap()
        .into_inner();
    wait_for("notifier", || core.nodes.is_connected("unix:/local").then_some(())).await;

    // (the node timeout alone doesn't restart it)
    settings.server.max_message_mib = 32;
    core.call("settings.set", serde_json::to_value(&settings).unwrap())
        .unwrap();
    tokio::time::sleep(Duration::from_millis(1500)).await;
    let state = core.server_state();
    assert!(state.listening && state.error.is_empty(), "{state:?}");
    let mut again = connect(sock).await;
    again
        .subscribe(pb::ClientConfig {
            name: "testhost".into(),
            config: "{}".into(),
            ..Default::default()
        })
        .await
        .unwrap();
    core.stop();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn settings_validation() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    let core: Arc<Core> = Core::new(
        Settings::default(),
        dir.path().join("s.json"),
        tokio::runtime::Handle::current(),
    )
    .unwrap();
    let validate = |s: &Settings| {
        core.call("settings.validate", serde_json::to_value(s).unwrap())
            .unwrap()
    };

    let ok = validate(&Settings::default());
    assert_eq!((&ok["errors"], &ok["warnings"]), (&json!({}), &json!({})));
    // An empty object gives the defaults.
    let defaults = core.call("settings.validate", json!({})).unwrap();
    assert_eq!(defaults["settings"], serde_json::to_value(Settings::default()).unwrap());
    // The default template, rendered for a sample remote connection.
    assert_eq!(
        ok["missedPrompt"]["body"],
        "deny action applied on node ipv4:192.168.1.20\nCommand line: curl https://kde.org"
    );

    let mut s = Settings::default();
    s.server.address = "localhost".into();
    s.db.file = "events.db".into();
    s.prompt.default_target = "dst_host".into();
    s.ui.missed_prompt_template = "%conn.dstport% %conn.process% %node.hostname%".into();
    let r = validate(&s);
    for key in ["server.address", "db.file", "prompt.defaultTarget"] {
        assert!(r["errors"][key].is_string(), "{key}: {r}");
    }
    assert_eq!(r["missedPrompt"]["body"], "443 /usr/bin/curl laptop");

    s = Settings::default();
    s.server.address = format!("unix://{}/missing/sentry-ui.sock", dir.path().display());
    s.server.auth_type = "tls-simple".into();
    s.db.file = format!("{}/missing/events.db", dir.path().display());
    let r = validate(&s);
    assert!(r["errors"]["server.address"]
        .as_str()
        .unwrap()
        .contains("does not exist"));
    // (created when applied)
    assert!(r["warnings"]["db.file"].as_str().unwrap().contains("will be created"));
    // TLS applies to unix sockets too: certificates are checked.
    assert!(r["warnings"]["server.authType"].is_string());
    assert_eq!(r["errors"]["server.serverCert"], "required for TLS");

    let key = dir.path().join("server.key");
    std::fs::write(&key, "key").unwrap();
    std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o644)).unwrap();
    s = Settings::default();
    s.server.address = "127.0.0.1:50051".into();
    s.server.auth_type = "tls-mutual".into();
    s.server.server_cert = dir.path().join("missing.pem").display().to_string();
    s.server.server_key = key.display().to_string();
    s.db.file = dir.path().join("events.db").display().to_string();
    let r = validate(&s);
    assert_eq!(r["errors"]["server.serverCert"], "file not found");
    assert_eq!(r["errors"]["server.caCert"], "required for TLS");
    assert!(r["errors"].get("server.serverKey").is_none());
    assert!(r["errors"].get("server.address").is_none());
    assert!(r["errors"].get("db.file").is_none());
    assert!(r["warnings"]["server.serverKey"].as_str().unwrap().contains("0600"));
    std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o600)).unwrap();
    assert!(validate(&s)["warnings"].get("server.serverKey").is_none());
}

/// Like `wait_for`, for slower conditions (e.g. a server retrying).
async fn wait_secs<T>(what: &str, secs: u64, mut f: impl FnMut() -> Option<T>) -> T {
    for _ in 0..secs * 10 {
        if let Some(v) = f() {
            return v;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!("timed out waiting for {what}");
}

/// Subscribes as the local daemon and opens the notifications stream.
async fn local_daemon(
    sock: std::path::PathBuf,
) -> (
    UiClient<Channel>,
    mpsc::Sender<pb::NotificationReply>,
    Streaming<pb::Notification>,
) {
    let mut client = connect(sock).await;
    client
        .subscribe(pb::ClientConfig {
            name: "testhost".into(),
            config: "{}".into(),
            is_firewall_running: true,
            ..Default::default()
        })
        .await
        .unwrap();
    let (tx, rx) = mpsc::channel(4);
    tx.send(pb::NotificationReply::default()).await.unwrap();
    let stream = client
        .notifications(ReceiverStream::new(rx))
        .await
        .unwrap()
        .into_inner();
    (client, tx, stream)
}

use tonic::Streaming;

/// The socket is private, an existing file at its path is never deleted,
/// and a restarted server removes its old socket even with daemons
/// connected.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn server_socket_files() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    let sock = dir.path().join("a.sock");
    let mut settings = Settings::default();
    settings.server.address = format!("unix://{}", sock.display());
    let core: Arc<Core> = Core::new(
        settings.clone(),
        dir.path().join("s.json"),
        tokio::runtime::Handle::current(),
    )
    .unwrap();
    core.start();
    let (_client, _tx, _stream) = local_daemon(sock.clone()).await;
    assert_eq!(std::fs::metadata(&sock).unwrap().permissions().mode() & 0o777, 0o600);
    wait_for("notifier", || core.nodes.is_connected("unix:/local").then_some(())).await;

    // Moving to another socket removes the old one, although the daemon's
    // stream outlives the restart grace period.
    let sock2 = dir.path().join("b.sock");
    settings.server.address = format!("unix://{}", sock2.display());
    core.call("settings.set", serde_json::to_value(&settings).unwrap())
        .unwrap();
    wait_for("new socket", || {
        core.server_state().address.contains("b.sock").then_some(())
    })
    .await;
    wait_for("listening", || core.server_state().listening.then_some(())).await;
    assert!(!sock.exists());

    // A regular file is reported, not deleted.
    let notes = dir.path().join("notes.txt");
    std::fs::write(&notes, "keep me").unwrap();
    settings.server.address = format!("unix://{}", notes.display());
    let check = core
        .call("settings.validate", serde_json::to_value(&settings).unwrap())
        .unwrap();
    assert!(
        check["errors"]["server.address"]
            .as_str()
            .unwrap()
            .contains("not a socket"),
        "{check}"
    );
    let mut bus = core.bus.subscribe();
    core.call("settings.set", serde_json::to_value(&settings).unwrap())
        .unwrap();
    let ev = loop {
        let ev = tokio::time::timeout(Duration::from_secs(5), bus.recv())
            .await
            .unwrap()
            .unwrap();
        if ev.topic == "server-error" {
            break ev;
        }
    };
    assert!(
        ev.payload["error"].as_str().unwrap().contains("not a socket"),
        "{}",
        ev.payload
    );
    assert_eq!(std::fs::read_to_string(&notes).unwrap(), "keep me");
    assert!(!sock2.exists());
    // not another program holding the address
    assert_eq!(ev.payload["busy"], false);
    let st = core.call("status", json!({})).unwrap();
    assert_eq!(st["listening"], false);
    assert!(st["error"].as_str().unwrap().contains("not a socket"));
    assert_eq!(st["serverBusy"], false);
    core.stop();
}

/// A server that can't listen reports it once, and listens as soon as the
/// address is free again.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn server_retries_a_busy_address() {
    let dir = tempfile::tempdir().unwrap();
    let sock = dir.path().join("busy.sock");
    let other_gui = std::os::unix::net::UnixListener::bind(&sock).unwrap();
    let mut settings = Settings::default();
    settings.server.address = format!("unix://{}", sock.display());
    let core: Arc<Core> = Core::new(settings, dir.path().join("s.json"), tokio::runtime::Handle::current()).unwrap();
    let mut bus = core.bus.subscribe();
    core.start();
    let ev = loop {
        let ev = tokio::time::timeout(Duration::from_secs(5), bus.recv())
            .await
            .unwrap()
            .unwrap();
        if ev.topic == "server-error" {
            break ev;
        }
    };
    assert!(
        ev.payload["error"].as_str().unwrap().contains("in use"),
        "{}",
        ev.payload
    );
    assert_eq!(ev.payload["busy"], true);
    assert!(!core.server_state().listening);
    assert_eq!(core.call("status", json!({})).unwrap()["serverBusy"], true);
    // The other GUI quits (leaving its socket file behind).
    drop(other_gui);
    wait_secs("listening again", 10, || core.server_state().listening.then_some(())).await;
    assert!(core.server_state().error.is_empty());
    assert_eq!(core.call("status", json!({})).unwrap()["serverBusy"], false);
    let _ = connect(sock).await;
    // Reported once while retrying.
    let mut errors = 0;
    while let Ok(ev) = bus.try_recv() {
        errors += usize::from(ev.topic == "server-error");
    }
    assert_eq!(errors, 0);
    core.stop();
}

/// The descriptor, in this process, of the socket bound to `addr`.
fn socket_fd(addr: std::net::SocketAddr) -> Option<i32> {
    use std::os::fd::FromRawFd;
    std::fs::read_dir("/proc/self/fd")
        .unwrap()
        .filter_map(|e| e.ok()?.file_name().to_str()?.parse::<i32>().ok())
        .find(|fd| {
            // SAFETY: the descriptor is only asked for its address (an
            // error when it is not a socket) and is not closed here.
            let socket = std::mem::ManuallyDrop::new(unsafe { std::net::TcpListener::from_raw_fd(*fd) });
            socket.local_addr().is_ok_and(|a| a == addr)
        })
}

/// A listener that fails for good does not leave the GUI deaf (and saying
/// it listens): the error is reported and the server starts again. Also
/// with a daemon connected, which tonic waits for once it stopped
/// accepting.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn server_restarts_when_its_listener_breaks() {
    let dir = tempfile::tempdir().unwrap();
    // a free port
    let addr = std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap();
    let mut settings = Settings::default();
    settings.server.address = addr.to_string();
    let core: Arc<Core> = Core::new(settings, dir.path().join("s.json"), tokio::runtime::Handle::current()).unwrap();
    core.start();
    wait_for("listening", || core.server_state().listening.then_some(())).await;
    let listener = socket_fd(addr).expect("the socket of the server");
    let daemon = |name: &'static str| async move {
        let channel = Endpoint::from_shared(format!("http://{addr}"))
            .unwrap()
            .connect()
            .await
            .unwrap();
        let mut client = UiClient::new(channel);
        let config = pb::ClientConfig {
            name: name.into(),
            ..Default::default()
        };
        client.subscribe(config).await.unwrap();
        let (tx, rx) = mpsc::channel(4);
        tx.send(pb::NotificationReply::default()).await.unwrap();
        let stream = client.notifications(ReceiverStream::new(rx)).await.unwrap();
        (client, tx, stream)
    };
    let connected = || {
        core.nodes
            .list()
            .first()
            .is_some_and(|n| core.nodes.is_connected(&n.addr))
    };
    let _first = daemon("first").await;
    wait_for("notifier", || connected().then_some(())).await;
    let mut bus = core.bus.subscribe();
    // The socket no longer listens: accept() fails (EINVAL).
    // SAFETY: shuts down a socket of this process; no memory is involved.
    assert_eq!(unsafe { libc::shutdown(listener, libc::SHUT_RD) }, 0);
    let ev = loop {
        let ev = tokio::time::timeout(Duration::from_secs(5), bus.recv())
            .await
            .expect("a server error")
            .unwrap();
        if ev.topic == "server-error" {
            break ev;
        }
    };
    let error = ev.payload["error"].as_str().unwrap();
    assert!(error.contains("accepting connections failed"), "{error}");
    assert_eq!(ev.payload["busy"], false);
    let state = core.server_state();
    assert!(!state.listening && state.error == error, "{state:?}");
    // started again, on a new socket
    wait_secs("listening again", 10, || core.server_state().listening.then_some(())).await;
    assert!(core.server_state().error.is_empty());
    let _second = daemon("second").await;
    assert_eq!(core.nodes.list()[0].name, "second");
    core.stop();
}

/// --socket overrides the address without being saved, and only pausing
/// every node is remembered.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn address_override_and_remembered_pause() {
    let dir = tempfile::tempdir().unwrap();
    let sock = dir.path().join("override.sock");
    let path = dir.path().join("s.json");
    let mut settings = Settings::default();
    settings.server.address = "unix:///nonexistent/configured.sock".into();
    settings.ui.persist_interception = true;
    let core: Arc<Core> = Core::new(settings.clone(), path.clone(), tokio::runtime::Handle::current()).unwrap();
    core.set_address_override(Some(format!("unix://{}", sock.display())));
    core.start();
    let (_client, tx, mut stream) = local_daemon(sock.clone()).await;
    wait_for("notifier", || core.nodes.is_connected("unix:/local").then_some(())).await;
    assert_eq!(
        core.call("settings.get", json!({})).unwrap()["server"]["address"],
        settings.server.address
    );

    // One node of several: not remembered.
    core.call("node.interception", json!({"node": "ipv4:192.0.2.1", "enable": false}))
        .unwrap();
    assert!(!path.exists());
    // Every node: remembered once its daemon applied it, with the
    // configured address.
    core.call("node.interception", json!({"node": "unix:/local", "enable": false}))
        .unwrap();
    let ntf = tokio::time::timeout(Duration::from_secs(5), stream.next())
        .await
        .expect("notification")
        .unwrap()
        .unwrap();
    assert_eq!(ntf.r#type, pb::Action::DisableInterception as i32);
    assert!(!path.exists());
    tx.send(pb::NotificationReply {
        id: ntf.id,
        code: pb::NotificationReplyCode::Ok as i32,
        data: String::new(),
    })
    .await
    .unwrap();
    wait_for("saved settings", || path.exists().then_some(())).await;
    let saved = Settings::load(&path).unwrap();
    assert!(!saved.ui.interception_enabled);
    assert_eq!(saved.server.address, settings.server.address);

    // Changing the configured address doesn't move the server.
    let mut s = saved.clone();
    s.server.address = "unix:///nonexistent/other.sock".into();
    core.call("settings.set", serde_json::to_value(&s).unwrap()).unwrap();
    tokio::time::sleep(Duration::from_millis(500)).await;
    let st = core.server_state();
    assert!(st.listening && st.address.contains("override.sock"), "{st:?}");
    core.stop();
}

/// A database that can't be opened changes nothing; one that failed at
/// startup is reported in the status, and Apply retries it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn bad_database_files() {
    let dir = tempfile::tempdir().unwrap();
    let text = dir.path().join("notes.txt");
    std::fs::write(&text, "not a database, just some text").unwrap();
    let path = dir.path().join("s.json");
    let mut settings = Settings::default();
    settings.db.file = text.display().to_string();
    let core: Arc<Core> = Core::new(settings.clone(), path.clone(), tokio::runtime::Handle::current()).unwrap();
    let st = core.call("status", json!({})).unwrap();
    assert_eq!(st["dbFile"], "");
    assert!(st["dbError"].as_str().unwrap().contains("notes.txt"), "{st}");
    let check = core
        .call("settings.validate", serde_json::to_value(&settings).unwrap())
        .unwrap();
    assert_eq!(check["errors"]["db.file"], "this file is not a SQLite database");

    // Applying it again fails without saving anything.
    let mut s = settings.clone();
    s.prompt.timeout_secs = 5;
    assert!(core.call("settings.set", serde_json::to_value(&s).unwrap()).is_err());
    assert!(!path.exists());
    assert_eq!(
        core.call("settings.get", json!({})).unwrap()["prompt"]["timeoutSecs"],
        30
    );

    // A good file: saved, opened, private.
    let good = dir.path().join("data/events.db");
    s.db.file = good.display().to_string();
    let check = core
        .call("settings.validate", serde_json::to_value(&s).unwrap())
        .unwrap();
    assert!(check["errors"].get("db.file").is_none(), "{check}");
    assert!(check["warnings"]["db.file"]
        .as_str()
        .unwrap()
        .contains("will be created"));
    core.call("settings.set", serde_json::to_value(&s).unwrap()).unwrap();
    let st = core.call("status", json!({})).unwrap();
    assert_eq!(
        (st["dbFile"].as_str().unwrap(), st["dbError"].as_str().unwrap()),
        (s.db.file.as_str(), "")
    );
    assert_eq!(Settings::load(&path).unwrap().db.file, s.db.file);
    let check = core
        .call("settings.validate", serde_json::to_value(&s).unwrap())
        .unwrap();
    assert!(check["errors"].get("db.file").is_none(), "{check}");
}

/// Address forms, socket limits and network exposure.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn server_address_validation() {
    let dir = tempfile::tempdir().unwrap();
    let core: Arc<Core> = Core::new(
        Settings::default(),
        dir.path().join("s.json"),
        tokio::runtime::Handle::current(),
    )
    .unwrap();
    let validate = |f: &dyn Fn(&mut Settings)| {
        let mut s = Settings::default();
        f(&mut s);
        core.call("settings.validate", serde_json::to_value(&s).unwrap())
            .unwrap()
    };
    let r = validate(&|s| s.server.address = "unix:@sentry-ui".into());
    assert_eq!((&r["errors"], &r["warnings"]), (&json!({}), &json!({})));
    // TCP on this computer only: any of its users can connect, unless
    // daemons show a certificate.
    for local in ["localhost:50051", "127.0.0.1:50051", "[::1]:50051"] {
        for auth in ["simple", "tls-simple"] {
            let r = validate(&|s| {
                s.server.address = local.into();
                s.server.auth_type = auth.into();
            });
            let w = r["warnings"]["server.authType"].as_str().unwrap_or_default();
            assert!(w.contains("Any user of this computer"), "{local} {auth}: {r}");
        }
        assert_eq!(validate(&|s| s.server.address = local.into())["errors"], json!({}));
        let r = validate(&|s| {
            s.server.address = local.into();
            s.server.auth_type = "tls-mutual".into();
        });
        assert!(r["warnings"]["server.authType"].is_null(), "{local}: {r}");
    }
    let long = format!("unix://{}/{}.sock", dir.path().display(), "x".repeat(120));
    let r = validate(&|s| s.server.address = long.clone());
    assert!(r["errors"]["server.address"].as_str().unwrap().contains("too long"));
    let r = validate(&|s| s.server.address = format!("unix://{}", dir.path().display()));
    assert_eq!(r["errors"]["server.address"], "this is a directory");
    let r = validate(&|s| s.server.address = "localhost".into());
    assert!(r["errors"]["server.address"].as_str().unwrap().contains("host:port"));
    // Every interface: unencrypted, or encrypted without client certificates.
    let r = validate(&|s| s.server.address = "[::]:50051".into());
    assert!(r["warnings"]["server.authType"]
        .as_str()
        .unwrap()
        .contains("unencrypted"));
    let r = validate(&|s| {
        s.server.address = "gui.example.org:50051".into();
        s.server.auth_type = "tls-simple".into();
    });
    assert!(r["warnings"]["server.authType"]
        .as_str()
        .unwrap()
        .contains("Mutual TLS"));
    let r = validate(&|s| s.server.max_message_mib = 12);
    assert!(r["errors"]["server.maxMessageMiB"].is_string());
}

/// Host names are resolved when listening; a daemon message above the size
/// limit drops its stream with a warning.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn host_names_and_message_limit() {
    let dir = tempfile::tempdir().unwrap();
    let mut settings = Settings::default();
    settings.server.address = "localhost:0".into();
    let core: Arc<Core> = Core::new(settings, dir.path().join("s.json"), tokio::runtime::Handle::current()).unwrap();
    core.start();
    wait_for("listening on localhost", || core.server_state().listening.then_some(())).await;
    core.stop();

    let sock = dir.path().join("big.sock");
    let mut settings = Settings::default();
    settings.server.address = format!("unix://{}", sock.display());
    settings.server.max_message_mib = 4;
    let core: Arc<Core> = Core::new(settings, dir.path().join("s.json"), tokio::runtime::Handle::current()).unwrap();
    let mut bus = core.bus.subscribe();
    core.start();
    let (_client, tx, _stream) = local_daemon(sock.clone()).await;
    wait_for("notifier", || core.nodes.is_connected("unix:/local").then_some(())).await;
    // 3 MiB is fine.
    tx.send(pb::NotificationReply {
        id: 1,
        data: "x".repeat(3 << 20),
        ..Default::default()
    })
    .await
    .unwrap();
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(core.nodes.is_connected("unix:/local"));
    tx.send(pb::NotificationReply {
        id: 2,
        data: "x".repeat(5 << 20),
        ..Default::default()
    })
    .await
    .unwrap();
    let ev = loop {
        let ev = tokio::time::timeout(Duration::from_secs(5), bus.recv())
            .await
            .unwrap()
            .unwrap();
        if ev.topic == "warning" {
            break ev;
        }
    };
    assert_eq!(ev.payload["title"], "Message too large");
    wait_for("disconnected", || {
        (!core.nodes.is_connected("unix:/local")).then_some(())
    })
    .await;
    core.stop();
}

/// The size limit holds for compressed messages: what counts is what they
/// inflate to, not their length on the wire. Compressed messages within
/// the limit pass (sentryd compresses its alerts).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn message_limit_of_compressed_messages() {
    use tonic::codec::CompressionEncoding;
    let dir = tempfile::tempdir().unwrap();
    let sock = dir.path().join("gzip.sock");
    let mut settings = Settings::default();
    settings.server.address = format!("unix://{}", sock.display());
    settings.server.max_message_mib = 4;
    let core: Arc<Core> = Core::new(settings, dir.path().join("s.json"), tokio::runtime::Handle::current()).unwrap();
    let mut bus = core.bus.subscribe();
    core.start();
    let mut client = connect(sock)
        .await
        .send_compressed(CompressionEncoding::Gzip)
        .accept_compressed(CompressionEncoding::Gzip)
        .max_encoding_message_size(usize::MAX);
    let config = |name: &str, size: usize| pb::ClientConfig {
        name: name.into(),
        config: " ".repeat(size),
        ..Default::default()
    };
    // 256 MiB of spaces: some 250 KiB on the wire
    // (without the reply, were it accepted: it holds the configuration)
    let reply = client.subscribe(config("bomb", 256 << 20)).await;
    let refused = reply.map(drop).unwrap_err();
    assert_eq!(refused.code(), tonic::Code::OutOfRange, "{refused}");
    assert!(core.nodes.get("unix:/local").is_none());
    // within the limit
    client.subscribe(config("host", 3 << 20)).await.unwrap();
    let node = core.nodes.get("unix:/local").unwrap();
    assert_eq!((node.name.as_str(), node.config_raw.len()), ("host", 3 << 20));
    client
        .post_alert(pb::Alert {
            id: 5,
            action: pb::alert::Action::ShowAlert as i32,
            data: Some(pb::alert::Data::Text("compressed alert".into())),
            ..Default::default()
        })
        .await
        .unwrap();
    wait_for("the alert", || {
        let rows = core.query("alerts", &json!({})).unwrap();
        rows.first().map(|r| assert_eq!(r["body"], "compressed alert"))
    })
    .await;

    // On the notifications stream too: the daemon is told off and dropped.
    let (tx, rx) = mpsc::channel(4);
    tx.send(pb::NotificationReply::default()).await.unwrap();
    let _stream = client.notifications(ReceiverStream::new(rx)).await.unwrap();
    wait_for("notifier", || core.nodes.is_connected("unix:/local").then_some(())).await;
    let reply = |id, size: usize| pb::NotificationReply {
        id,
        data: "x".repeat(size),
        ..Default::default()
    };
    tx.send(reply(1, 3 << 20)).await.unwrap();
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(core.nodes.is_connected("unix:/local"));
    tx.send(reply(2, 5 << 20)).await.unwrap();
    let ev = loop {
        let ev = tokio::time::timeout(Duration::from_secs(5), bus.recv())
            .await
            .expect("a warning")
            .unwrap();
        if ev.topic == "warning" {
            break ev;
        }
    };
    assert_eq!(ev.payload["title"], "Message too large");
    wait_for("disconnected", || {
        (!core.nodes.is_connected("unix:/local")).then_some(())
    })
    .await;
    core.stop();
}

/// TLS applies to unix sockets too: daemons configured with
/// it connect, plain ones don't.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tls_on_a_unix_socket() {
    use tonic::transport::{Certificate, ClientTlsConfig};
    let certs = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/tls");
    let dir = tempfile::tempdir().unwrap();
    let sock = dir.path().join("tls.sock");
    let mut settings = Settings::default();
    settings.server.address = format!("unix://{}", sock.display());
    settings.server.auth_type = "tls-simple".into();
    settings.server.server_cert = certs.join("server.pem").display().to_string();
    settings.server.server_key = certs.join("server.key").display().to_string();
    let core: Arc<Core> = Core::new(settings, dir.path().join("s.json"), tokio::runtime::Handle::current()).unwrap();
    core.start();
    wait_for("listening", || core.server_state().listening.then_some(())).await;

    let tls =
        ClientTlsConfig::new().ca_certificate(Certificate::from_pem(std::fs::read(certs.join("ca.pem")).unwrap()));
    let p = sock.clone();
    let ch = Endpoint::from_static("https://localhost")
        .tls_config(tls)
        .unwrap()
        .connect_with_connector(tower::service_fn(move |_: Uri| {
            let p = p.clone();
            async move { Ok::<_, std::io::Error>(TokioIo::new(tokio::net::UnixStream::connect(p).await?)) }
        }))
        .await
        .unwrap();
    let reply = UiClient::new(ch)
        .subscribe(pb::ClientConfig {
            name: "tls-daemon".into(),
            config: "{}".into(),
            ..Default::default()
        })
        .await;
    assert!(reply.is_ok(), "{reply:?}");
    assert_eq!(core.nodes.get("unix:/local").unwrap().name, "tls-daemon");

    let plain = connect(sock)
        .await
        .subscribe(pb::ClientConfig {
            name: "plain".into(),
            ..Default::default()
        })
        .await;
    assert!(plain.is_err());
    core.stop();
}

/// A daemon refusing to pause interception keeps it on: the node shows
/// on throughout, the job fails and no `nodes` event is published (the
/// tray and the switches rely on it: the tray reads the nodes again after
/// its own job's result).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn refused_interception_change_is_not_shown() {
    let dir = tempfile::tempdir().unwrap();
    let sock = dir.path().join("t.sock");
    let mut settings = Settings::default();
    settings.server.address = format!("unix://{}", sock.display());
    let core: Arc<Core> = Core::new(settings, dir.path().join("s.json"), tokio::runtime::Handle::current()).unwrap();
    core.start();
    let (_client, tx, mut stream) = local_daemon(sock).await;
    wait_for("notifier", || core.nodes.is_connected("unix:/local").then_some(())).await;
    let interception = || core.call("node.get", json!({"node": "unix:/local"})).unwrap()["interception"].clone();
    assert_eq!(interception(), true);

    let mut rx = core.bus.subscribe();
    let r = core
        .call("node.interception", json!({"all": true, "enable": false}))
        .unwrap();
    let token = r["pending"].as_u64().unwrap();
    // shown once the daemon applied it
    assert_eq!(interception(), true);
    let ntf = tokio::time::timeout(Duration::from_secs(5), stream.next())
        .await
        .expect("notification")
        .unwrap()
        .unwrap();
    assert_eq!(ntf.r#type, pb::Action::DisableInterception as i32);
    tx.send(pb::NotificationReply {
        id: ntf.id,
        code: pb::NotificationReplyCode::Error as i32,
        data: "permission denied".into(),
    })
    .await
    .unwrap();
    let mut topics = Vec::new();
    let res = loop {
        let ev = tokio::time::timeout(Duration::from_secs(5), rx.recv())
            .await
            .expect("job result")
            .unwrap();
        if ev.topic == "result" && ev.payload["token"] == token {
            break ev.payload;
        }
        topics.push(ev.topic);
    };
    assert_eq!(res["ok"], false);
    assert!(res["error"].as_str().unwrap().contains("permission denied"), "{res}");
    assert_eq!(interception(), true);
    assert!(!topics.iter().any(|t| t == "nodes"), "{topics:?}");
    core.stop();
}

/// `query`: memory sources answer at once, database ones in a job, so that
/// the GUI thread never waits for SQLite.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn database_queries_run_as_jobs() {
    let dir = tempfile::tempdir().unwrap();
    let sock = dir.path().join("q.sock");
    let mut settings = Settings::default();
    settings.server.address = format!("unix://{}", sock.display());
    let core: Arc<Core> = Core::new(settings, dir.path().join("s.json"), tokio::runtime::Handle::current()).unwrap();
    core.start();
    let (mut client, _tx, _stream) = local_daemon(sock).await;
    wait_for("notifier", || core.nodes.is_connected("unix:/local").then_some(())).await;
    client
        .ping(pb::PingRequest {
            id: 1,
            stats: Some(pb::Statistics {
                events: vec![event("a.com", "allow"), event("b.com", "deny"), event("a.com", "allow")],
                ..Default::default()
            }),
        })
        .await
        .unwrap();
    wait_for("events", || {
        (core.query("events", &json!({})).unwrap().len() == 3).then_some(())
    })
    .await;

    let nodes = core.call("query", json!({"source": "nodes"})).unwrap();
    assert_eq!(nodes.as_array().unwrap().len(), 1, "{nodes}");
    use sentry_ui_core::api::is_memory_source;
    assert!(is_memory_source("rules", &json!({})));
    assert!(is_memory_source("rules", &json!({"sort": "created"})));
    assert!(!is_memory_source("events", &json!({})));
    // rules sorted by last match read their hits from the database
    assert!(!is_memory_source("rules", &json!({"sort": "lastHit"})));
    let rules = core.call("query", json!({"source": "rules"})).unwrap();
    assert!(rules.is_array(), "{rules}");

    let mut rx = core.bus.subscribe();
    let r = core
        .call("query", json!({"source": "hosts", "params": {"action": "allow"}}))
        .unwrap();
    let res = job_result(&mut rx, r["pending"].as_u64().expect("a job")).await;
    assert_eq!(res["ok"], true, "{res}");
    assert_eq!(res["result"].as_array().unwrap().len(), 1, "{res}");
    assert_eq!(res["result"][0]["what"], "a.com");
    assert_eq!(res["result"][0]["hits"], 2);

    let r = core
        .call("query", json!({"source": "events", "params": {"limit": 2}}))
        .unwrap();
    let res = job_result(&mut rx, r["pending"].as_u64().expect("a job")).await;
    assert_eq!(res["result"].as_array().unwrap().len(), 2, "{res}");

    let r = core
        .call("query", json!({"source": "rules", "params": {"sort": "lastHit"}}))
        .unwrap();
    let res = job_result(&mut rx, r["pending"].as_u64().expect("a job")).await;
    assert_eq!(res["ok"], true, "{res}");
    assert!(res["result"].is_array(), "{res}");

    let r = core.call("query", json!({"source": "nope"})).unwrap();
    let res = job_result(&mut rx, r["pending"].as_u64().expect("a job")).await;
    assert_eq!(res["ok"], false);
    assert!(core.call("query", json!({})).is_err());
    core.stop();
}

/// Alerts: the type is filtered by the database (before the limit), and
/// `alerts.export` writes them as CSV to a private file, in a job.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn alerts_filter_and_export() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    let sock = dir.path().join("al.sock");
    let mut settings = Settings::default();
    settings.server.address = format!("unix://{}", sock.display());
    let core: Arc<Core> = Core::new(settings, dir.path().join("s.json"), tokio::runtime::Handle::current()).unwrap();
    core.start();
    let (mut client, _tx, _stream) = local_daemon(sock).await;
    for (t, text) in [(0, "eBPF, not loaded"), (2, "info 1"), (2, "info 2")] {
        client
            .post_alert(pb::Alert {
                r#type: t,
                action: pb::alert::Action::SaveToDb as i32,
                data: Some(pb::alert::Data::Text(text.into())),
                ..Default::default()
            })
            .await
            .unwrap();
    }
    wait_for("alerts", || {
        (core.query("alerts", &json!({})).unwrap().len() == 3).then_some(())
    })
    .await;
    let errors = core.query("alerts", &json!({"type": 0, "limit": 1})).unwrap();
    assert_eq!(errors.len(), 1, "{errors:?}");
    assert_eq!(errors[0]["body"], "eBPF, not loaded");
    assert_eq!(core.query("alerts", &json!({"type": 2})).unwrap().len(), 2);
    assert_eq!(core.query("alerts", &json!({})).unwrap().len(), 3);

    let mut rx = core.bus.subscribe();
    let path = dir.path().join("alerts.csv");
    let export = |args: Value| core.call("alerts.export", args);
    let r = export(json!({"path": path, "ids": [errors[0]["id"]]})).unwrap();
    let res = job_result(&mut rx, r["pending"].as_u64().expect("a job")).await;
    assert_eq!(res["result"]["exported"], 1, "{res}");
    assert_eq!(
        std::fs::read_to_string(&path).unwrap(),
        format!(
            "time,node,type,priority,source,text\n{},unix:/local,ERROR,LOW,GENERIC,\"eBPF, not loaded\"\n",
            errors[0]["time"].as_str().unwrap()
        )
    );
    assert_eq!(std::fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
    // Without ids: every stored alert, newest first (the file is replaced).
    let r = export(json!({"path": path})).unwrap();
    let res = job_result(&mut rx, r["pending"].as_u64().unwrap()).await;
    assert_eq!(res["result"]["exported"], 3, "{res}");
    let text = std::fs::read_to_string(&path).unwrap();
    assert_eq!(text.lines().count(), 4);
    assert!(
        text.lines().nth(1).unwrap().ends_with(",INFO,LOW,GENERIC,info 2"),
        "{text}"
    );
    // Errors: a relative path at once, a directory in the job.
    assert!(export(json!({"path": "alerts.csv"})).is_err());
    assert!(export(json!({"path": path, "ids": "x"})).is_err());
    let r = export(json!({"path": dir.path()})).unwrap();
    let res = job_result(&mut rx, r["pending"].as_u64().unwrap()).await;
    assert_eq!(res["ok"], false, "{res}");
    assert!(res["error"].as_str().unwrap().contains("unable to write"), "{res}");
    core.stop();
}

/// `settings.addressPresets`: the default socket first, then one in the
/// user's runtime directory if it exists.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn address_presets() {
    let dir = tempfile::tempdir().unwrap();
    let core: Arc<Core> = Core::new(
        Settings::default(),
        dir.path().join("s.json"),
        tokio::runtime::Handle::current(),
    )
    .unwrap();
    let presets = core.call("settings.addressPresets", Value::Null).unwrap();
    let presets = presets.as_array().unwrap();
    assert_eq!(presets[0], "unix:///tmp/sentry-ui.sock");
    for p in &presets[1..] {
        let p = p.as_str().unwrap();
        assert!(
            p.starts_with("unix:///run/user/") && p.ends_with("/sentry-ui.sock"),
            "{p}"
        );
    }
}

/// The firewall rows keep the operator of every statement (interfaces
/// included), and the rule editor gets this host's services, and its
/// interfaces for a node running here only.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn firewall_rows_and_editor_suggestions() {
    let dir = tempfile::tempdir().unwrap();
    let sock = dir.path().join("fw.sock");
    let mut settings = Settings::default();
    settings.server.address = format!("unix://{}", sock.display());
    let core: Arc<Core> = Core::new(settings, dir.path().join("s.json"), tokio::runtime::Handle::current()).unwrap();
    core.start();
    let mut fw: Value = serde_json::from_str(include_str!("../../../data/system-fw.json")).unwrap();
    for g in fw["SystemRules"].as_array_mut().unwrap() {
        for c in g["Chains"].as_array_mut().into_iter().flatten() {
            if c["Name"] == "filter_input" {
                c["Rules"] = json!([
                    {"UUID": "not-lo", "Enabled": true, "Target": "accept", "Expressions": [
                        {"Statement": {"Op": "!=", "Name": "iifname", "Values": [{"Key": "lo", "Value": ""}]}}]},
                    {"UUID": "not-ssh", "Enabled": true, "Target": "drop", "Expressions": [
                        {"Statement": {"Op": "!=", "Name": "tcp", "Values": [{"Key": "dport", "Value": "22"}]}}]}
                ]);
            }
        }
    }
    let mut client = connect(sock).await;
    client
        .subscribe(pb::ClientConfig {
            name: "testhost".into(),
            config: "{}".into(),
            system_firewall: Some(sentry_ui_core::firewall::from_json(&fw).unwrap()),
            ..Default::default()
        })
        .await
        .unwrap();
    let rows = core.query("firewall", &json!({"node": "unix:/local"})).unwrap();
    let text = |uuid: &str| rows.iter().find(|r| r["uuid"] == uuid).unwrap()["expressions"].clone();
    assert_eq!(text("not-lo"), "iifname != lo");
    assert_eq!(text("not-ssh"), "tcp dport != 22");

    let services = core.call("firewall.services", Value::Null).unwrap();
    let services = services.as_array().unwrap();
    // WireGuard is not in /etc/services
    assert!(
        services.iter().any(|s| s["text"] == "wireguard/51820 (udp)"),
        "{services:?}"
    );
    if std::path::Path::new("/etc/services").exists() {
        assert!(
            services.iter().any(|s| s["name"] == "ssh" && s["port"] == 22),
            "{services:?}"
        );
    }
    let ifaces = |node: &str| core.call("firewall.interfaces", json!({"node": node})).unwrap();
    if std::path::Path::new("/sys/class/net/lo").exists() {
        assert!(ifaces("unix:/local").as_array().unwrap().iter().any(|i| i == "lo"));
        assert!(ifaces("ipv4:127.0.0.1").as_array().unwrap().iter().any(|i| i == "lo"));
    }
    assert_eq!(ifaces("ipv4:192.0.2.1"), json!([]));
    assert!(core.call("firewall.interfaces", Value::Null).is_err());
    core.stop();
}

/// A daemon that stops waiting (restart, crash, its own deadline) takes its
/// question away: the next one is shown at once, not after 110 s.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cancelled_prompt_leaves_the_queue() {
    let dir = tempfile::tempdir().unwrap();
    let sock = dir.path().join("sentry-ui.sock");
    let mut settings = Settings::default();
    settings.server.address = format!("unix://{}", sock.display());
    settings.prompt.timeout_secs = 1;
    let core: Arc<Core> = Core::new(settings, dir.path().join("s.json"), tokio::runtime::Handle::current()).unwrap();
    core.start();
    let ask = |mut client: UiClient<Channel>, path: &'static str| {
        tokio::spawn(async move {
            client
                .ask_rule(pb::Connection {
                    protocol: "tcp".into(),
                    process_path: path.into(),
                    dst_ip: "1.1.1.1".into(),
                    dst_port: 443,
                    ..Default::default()
                })
                .await
                .map(|r| r.into_inner())
        })
    };
    let current = |c: &Arc<Core>| c.call("prompt.current", json!({})).unwrap();
    let first = ask(connect(sock.clone()).await, "/usr/bin/first");
    let id = wait_for("first prompt", || current(&core)["id"].as_u64()).await;
    // the daemon goes away while its question is shown
    first.abort();
    wait_for("first prompt removed", || current(&core).is_null().then_some(())).await;
    assert_eq!(core.call("status", json!({})).unwrap()["pendingPrompts"], 0);
    // the next question gets the configured timeout
    let start = std::time::Instant::now();
    let second = ask(connect(sock).await, "/usr/bin/second");
    let p = wait_for("second prompt", || {
        let p = current(&core);
        p["id"].as_u64().is_some_and(|i| i != id).then_some(p)
    })
    .await;
    assert_eq!(p["connection"]["processPath"], "/usr/bin/second");
    let rule = second.await.unwrap().unwrap();
    assert!(start.elapsed() < Duration::from_secs(10), "{:?}", start.elapsed());
    assert_eq!(rule.operator.unwrap().data, "/usr/bin/second");
    core.stop();
}

/// prompt.current: the daemon's deadline, text made safe for display, the
/// rules expecting another checksum; on timeout, the choices previewed in
/// the window are applied with the default action.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn prompt_display_deadline_checksums_and_previewed_timeout() {
    let dir = tempfile::tempdir().unwrap();
    let sock = dir.path().join("sentry-ui.sock");
    let mut settings = Settings::default();
    settings.server.address = format!("unix://{}", sock.display());
    settings.prompt.timeout_secs = 2;
    settings.prompt.default_action = "deny".into();
    let core: Arc<Core> = Core::new(settings, dir.path().join("s.json"), tokio::runtime::Handle::current()).unwrap();
    core.start();
    let mut client = connect(sock).await;
    let pinned = pb::Rule {
        name: "allow-always-list-usr-bin-curl-process-hash-md5".into(),
        action: "allow".into(),
        duration: "always".into(),
        enabled: true,
        created: 1,
        operator: Some(pb::Operator {
            r#type: "list".into(),
            operand: "list".into(),
            list: vec![
                pb::Operator {
                    r#type: "simple".into(),
                    operand: "process.hash.md5".into(),
                    data: "0ld".into(),
                    ..Default::default()
                },
                pb::Operator {
                    r#type: "simple".into(),
                    operand: "process.path".into(),
                    data: "/usr/bin/curl".into(),
                    ..Default::default()
                },
            ],
            ..Default::default()
        }),
        ..Default::default()
    };
    client
        .subscribe(pb::ClientConfig {
            name: "host".into(),
            config: "{}".into(),
            rules: vec![pinned.clone()],
            ..Default::default()
        })
        .await
        .unwrap();
    let ask = tokio::spawn(async move {
        client
            .ask_rule(pb::Connection {
                protocol: "tcp".into(),
                process_id: 7,
                process_path: "/usr/bin/curl".into(),
                process_args: vec!["curl".into(), "x\u{202E}y\nz".into()],
                dst_ip: "1.1.1.1".into(),
                dst_host: "one.one\u{200B}.example".into(),
                dst_port: 443,
                process_checksums: [("process.hash.md5".to_string(), "n3w".to_string())].into(),
                ..Default::default()
            })
            .await
            .unwrap()
            .into_inner()
    });
    let p = wait_for("prompt", || {
        let p = core.call("prompt.current", json!({})).unwrap();
        (!p.is_null()).then_some(p)
    })
    .await;
    let deadline = p["deadline"].as_u64().unwrap();
    assert!((100..=110).contains(&deadline), "{deadline}");
    assert!(p["remaining"].as_u64().unwrap() <= 2);
    assert_eq!(p["local"], true);
    // raw for rules, made visible for display
    assert_eq!(p["connection"]["processArgs"][1], "x\u{202E}y\nz");
    assert_eq!(
        p["display"]["processArgs"][1],
        "x\u{2039}U+202E\u{203A}y\u{2039}U+000A\u{203A}z"
    );
    let host = p["targets"]
        .as_array()
        .unwrap()
        .iter()
        .find(|t| t["key"] == "simple_host")
        .unwrap();
    assert_eq!(host["label"], "one.one\u{2039}U+200B\u{203A}.example");
    assert_eq!(host["data"], "one.one\u{200B}.example");
    // the pinned rule expects another checksum
    let m = &p["checksumMismatch"];
    assert_eq!(m.as_array().unwrap().len(), 1, "{m}");
    assert_eq!((&m[0]["name"], &m[0]["expected"]), (&json!(pinned.name), &json!("0ld")));
    assert_eq!(m[0]["rule"]["operator"]["list"][0]["data"], "n3w");
    assert_eq!(m[0]["rule"]["operator"]["list"][1]["data"], "/usr/bin/curl");

    // The window previews the user's choices (with the default action),
    // then nobody answers.
    let id = p["id"].as_u64().unwrap();
    let preview = core
        .call(
            "prompt.preview",
            json!({"id": id, "action": "allow", "duration": "5m", "target": "dst_port", "checkUid": true}),
        )
        .unwrap();
    assert!(preview["summary"].as_str().unwrap().contains("dest.port is 443"));
    let rule = ask.await.unwrap();
    assert_eq!((rule.action.as_str(), rule.duration.as_str()), ("deny", "5m"));
    let o = rule.operator.unwrap();
    assert_eq!(o.r#type, "list");
    assert_eq!(
        o.list.iter().map(|x| x.operand.as_str()).collect::<Vec<_>>(),
        vec!["user.id", "dest.port"]
    );
    core.stop();
}

/// A daemon that subscribes with `rules`, answers every notification and
/// refuses rules whose name starts with "bad"; returns the core, the node
/// and the notifications received.
async fn rules_daemon(
    dir: &std::path::Path,
    rules: Vec<pb::Rule>,
) -> (Arc<Core>, String, Arc<std::sync::Mutex<Vec<pb::Notification>>>) {
    let sock = dir.join("sentry-ui.sock");
    let mut settings = Settings::default();
    settings.server.address = format!("unix://{}", sock.display());
    settings.db.file = String::new();
    let core: Arc<Core> = Core::new(settings, dir.join("s.json"), tokio::runtime::Handle::current()).unwrap();
    core.start();
    let mut client = connect(sock).await;
    client
        .subscribe(pb::ClientConfig {
            name: "host".into(),
            config: "{}".into(),
            rules,
            ..Default::default()
        })
        .await
        .unwrap();
    let node = sentry_ui_core::nodes::LOCAL_ADDR.to_string();
    let (tx, rx) = mpsc::channel::<pb::NotificationReply>(64);
    tx.send(pb::NotificationReply::default()).await.unwrap();
    let mut stream = client
        .notifications(ReceiverStream::new(rx))
        .await
        .unwrap()
        .into_inner();
    wait_for("notifier", || core.nodes.is_connected(&node).then_some(())).await;
    let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
    let seen2 = seen.clone();
    tokio::spawn(async move {
        while let Some(Ok(n)) = stream.next().await {
            let bad: Vec<&str> = n
                .rules
                .iter()
                .map(|r| r.name.as_str())
                .filter(|name| name.starts_with("bad"))
                .collect();
            let reply = pb::NotificationReply {
                id: n.id,
                code: if bad.is_empty() { 0 } else { 1 },
                data: bad
                    .iter()
                    .map(|b| format!("cannot load {b}"))
                    .collect::<Vec<_>>()
                    .join(", "),
            };
            seen2.lock().unwrap().push(n);
            tx.send(reply).await.unwrap();
        }
    });
    (core, node, seen)
}

fn simple_rule(name: &str, operand: &str, data: &str) -> pb::Rule {
    pb::Rule {
        name: name.into(),
        action: "allow".into(),
        duration: "always".into(),
        enabled: true,
        created: 1_700_000_017,
        operator: Some(pb::Operator {
            r#type: "simple".into(),
            operand: operand.into(),
            data: data.into(),
            ..Default::default()
        }),
        ..Default::default()
    }
}

fn names(rows: &[Value]) -> Vec<String> {
    rows.iter().map(|r| r["name"].as_str().unwrap().to_string()).collect()
}

/// The rules search looks at values only; exact lookups; sorting.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rules_search_lookup_and_sort() {
    let dir = tempfile::tempdir().unwrap();
    let mut re = simple_rule("b-host \"quoted\\", "dest.host", "^(|.*\\.)example\\.org$");
    re.operator.as_mut().unwrap().r#type = "regexp".into();
    re.created = 1_700_000_100;
    re.duration = "1h".into();
    let mut c = simple_rule("c-port", "dest.port", "1700");
    c.action = "deny".into();
    c.duration = "5m".into();
    let (core, node, _) = rules_daemon(
        dir.path(),
        vec![simple_rule("a-curl", "process.path", "/usr/bin/curl"), re, c],
    )
    .await;
    let search = |text: &str| names(&core.query("rules", &json!({"text": text})).unwrap());
    // not key names, timestamps or JSON escapes
    assert_eq!(search("operand"), Vec::<String>::new());
    assert_eq!(search("1700000"), Vec::<String>::new());
    assert_eq!(search("example\\.org"), vec!["b-host \"quoted\\"]);
    assert_eq!(search("17"), vec!["c-port"]);
    assert_eq!(search("DEST.PORT"), vec!["c-port"]);
    assert_eq!(search("enabled").len(), 3);
    assert_eq!(search("unix:/local").len(), 3);
    // exact lookups, whatever the characters
    let exists = |name: &str| core.call("rules.exists", json!({"node": node, "name": name})).unwrap();
    assert_eq!(exists("b-host \"quoted\\"), true);
    assert_eq!(exists("b-host"), false);
    assert_eq!(
        core.call("rules.exists", json!({"node": "nope", "name": "a-curl"}))
            .unwrap(),
        false
    );
    // sorting, within each node
    let sorted = |sort: &str| names(&core.query("rules", &json!({"sort": sort})).unwrap());
    assert_eq!(sorted("name"), vec!["a-curl", "b-host \"quoted\\", "c-port"]);
    assert_eq!(sorted("created")[0], "b-host \"quoted\\");
    assert_eq!(sorted("action")[2], "c-port");
    assert_eq!(sorted("duration"), vec!["c-port", "b-host \"quoted\\", "a-curl"]);
    assert!(core.query("rules", &json!({"sort": "bogus"})).is_err());
    // last hit: from the stored events
    let mut client = connect(dir.path().join("sentry-ui.sock")).await;
    let hit = |rule: &str, unixnano: i64| {
        let mut e = event("x.org", "allow");
        e.unixnano = unixnano;
        e.rule.as_mut().unwrap().name = rule.into();
        e
    };
    client
        .ping(pb::PingRequest {
            id: 1,
            stats: Some(pb::Statistics {
                events: vec![
                    hit("c-port", 1_760_000_000_000_000_000),
                    hit("a-curl", 1_760_000_100_000_000_000),
                    hit("a-curl", 1_759_000_000_000_000_000),
                ],
                ..Default::default()
            }),
        })
        .await
        .unwrap();
    wait_for("events", || {
        (core.query("events", &json!({})).unwrap().len() == 3).then_some(())
    })
    .await;
    let rows = core.query("rules", &json!({"sort": "lastHit"})).unwrap();
    assert_eq!(names(&rows), vec!["a-curl", "c-port", "b-host \"quoted\\"]);
    // the time of the newest event (unixnano), not the daemon's clock
    assert_eq!(
        (rows[0]["hits"].as_i64(), rows[0]["lastHit"].as_i64()),
        (Some(2), Some(1_760_000_100_000_000_000))
    );
    assert_eq!(
        (rows[2]["hits"].as_i64(), rows[2]["lastHit"].as_i64()),
        (Some(0), Some(0))
    );
    // local node; host helpers for the rule editor
    assert_eq!(core.query("nodes", &json!({})).unwrap()[0]["local"], true);
    let users = core.call("users.list", json!({})).unwrap();
    assert_eq!(users[0], json!({"name": "root", "uid": 0}));
    let ifs = core.call("net.interfaces", json!({})).unwrap();
    assert!(ifs
        .as_array()
        .unwrap()
        .iter()
        .all(|i| i["name"].is_string() && i["addresses"].is_array()));
    assert_eq!(core.call("fs.isDir", json!({"path": dir.path()})).unwrap(), true);
    assert_eq!(
        core.call("fs.isDir", json!({"path": dir.path().join("s.json")}))
            .unwrap(),
        false
    );
    core.stop();
}

/// Import reads *.json only (also from the only node folder of an Export
/// All), keeps disabled rules disabled, and lists only what the daemon
/// accepted. Exports are private. Duplicates get distinct names.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rules_import_export_and_duplicates() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    let mut off = simple_rule("off", "dest.port", "22");
    off.enabled = false;
    let (core, node, seen) = rules_daemon(dir.path(), vec![simple_rule("a", "dest.port", "80"), off]).await;
    let mut bus = core.bus.subscribe();
    let run = |r: Value| r["pending"].as_u64().unwrap();

    // export: a private folder per node
    let out = dir.path().join("out");
    std::fs::create_dir(&out).unwrap();
    let r = core.call("rules.export", json!({"dir": out})).unwrap();
    assert_eq!(r["exported"], 2);
    let sub = out.join("unix-local");
    assert_eq!(std::fs::metadata(&sub).unwrap().permissions().mode() & 0o777, 0o700);
    assert!(!std::fs::read_to_string(sub.join("off.json"))
        .unwrap()
        .contains("enabled"));

    // import from the Export All folder (one node), with stray files
    std::fs::write(sub.join(".directory"), "[Desktop Entry]\n").unwrap();
    std::fs::write(sub.join("README"), "not a rule").unwrap();
    std::fs::create_dir(sub.join("old")).unwrap();
    core.nodes.update(&node, |n| n.rules.clear());
    let res = job_result(
        &mut bus,
        run(core.call("rules.import", json!({"dir": out, "all": true})).unwrap()),
    )
    .await;
    assert_eq!(res["ok"], true, "{res}");
    let rows = core.query("rules", &json!({})).unwrap();
    assert_eq!(names(&rows), vec!["a", "off"]);
    assert_eq!(rows[1]["enabled"], false);
    let last = seen.lock().unwrap().last().cloned().unwrap();
    assert_eq!(last.rules.len(), 2);
    assert!(!last.rules.iter().find(|r| r.name == "off").unwrap().enabled);

    // several node folders: the user has to pick one
    std::fs::create_dir(out.join("ipv4-10-0-0-2")).unwrap();
    std::fs::write(out.join("ipv4-10-0-0-2").join("x.json"), "{}").unwrap();
    let e = core.call("rules.import", json!({"dir": out, "all": true})).unwrap_err();
    assert!(e.contains("ipv4-10-0-0-2") && e.contains("unix-local"), "{e}");
    assert!(core
        .call("rules.import", json!({"dir": dir.path().join("none"), "all": true}))
        .is_err());

    // rules the daemon refuses are not listed
    let src = dir.path().join("src");
    std::fs::create_dir(&src).unwrap();
    for name in ["bad-one", "good-one"] {
        let j = sentry_ui_core::rulebuilder::rule_to_export_json(&simple_rule(name, "dest.port", "443"));
        std::fs::write(src.join(format!("{name}.json")), j).unwrap();
    }
    let res = job_result(
        &mut bus,
        run(core.call("rules.import", json!({"dir": src, "all": true})).unwrap()),
    )
    .await;
    assert_eq!(res["ok"], false);
    assert!(res["error"].as_str().unwrap().contains("bad-one"), "{res}");
    let listed = names(&core.query("rules", &json!({})).unwrap());
    assert!(
        listed.contains(&"good-one".to_string()) && !listed.contains(&"bad-one".to_string()),
        "{listed:?}"
    );

    // duplicates picked together, or quickly one after the other, differ
    let r0 = core
        .call("rules.duplicate", json!({"node": node, "name": "a"}))
        .unwrap();
    assert_eq!(job_result(&mut bus, run(r0)).await["result"]["name"], "a-duplicated-0");
    let r1 = core
        .call(
            "rules.duplicate",
            json!({"node": node, "names": ["a", "a-duplicated-0"]}),
        )
        .unwrap();
    let r2 = core
        .call("rules.duplicate", json!({"node": node, "name": "a"}))
        .unwrap();
    let (t1, t2) = (run(r1), run(r2));
    let (mut res1, mut res2) = (Value::Null, Value::Null);
    while res1.is_null() || res2.is_null() {
        let ev = tokio::time::timeout(Duration::from_secs(5), bus.recv())
            .await
            .unwrap()
            .unwrap();
        if ev.topic == "result" && ev.payload["token"] == t1 {
            res1 = ev.payload;
        } else if ev.topic == "result" && ev.payload["token"] == t2 {
            res2 = ev.payload;
        }
    }
    assert_eq!(
        res1["result"]["names"],
        json!(["a-duplicated-1", "a-duplicated-2"]),
        "{res1}"
    );
    assert_eq!(res2["result"]["names"], json!(["a-duplicated-3"]), "{res2}");
    let listed = names(&core.query("rules", &json!({})).unwrap());
    assert_eq!(listed.iter().filter(|n| n.starts_with("a-duplicated-")).count(), 4);
    core.stop();
}

/// Rule names come from the nodes: an export writes each rule to a file
/// of its node's folder and nowhere else, and tells which names it could
/// not use instead of failing.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rules_export_stays_in_the_node_folder() {
    let dir = tempfile::tempdir().unwrap();
    let victim = dir.path().join("elsewhere").join("settings.json");
    std::fs::create_dir(victim.parent().unwrap()).unwrap();
    std::fs::write(&victim, "precious").unwrap();
    let rule = |name: &str| simple_rule(name, "dest.port", "443");
    let long = "x".repeat(300);
    let bad = [
        "../../escaped.json",
        "../escaped",
        victim.to_str().unwrap(),
        "sub/rule",
        "",
        long.as_str(),
    ];
    let good = ["ordinary", "..", "named.json", ".hidden"];
    let rules = bad.iter().chain(&good).map(|name| rule(name)).collect();
    let (core, _node, _seen) = rules_daemon(dir.path(), rules).await;
    let out = dir.path().join("backup").join("rules");
    std::fs::create_dir_all(&out).unwrap();
    let r = core.call("rules.export", json!({"dir": out})).unwrap();
    assert_eq!((&r["exported"], &r["dir"]), (&json!(4), &json!(out)), "{r}");
    let mut skipped: Vec<&str> = r["skipped"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| s.as_str().unwrap())
        .collect();
    skipped.sort_unstable();
    let mut expected = bad.to_vec();
    expected.sort_unstable();
    assert_eq!(skipped, expected);
    // the files of the node's folder, and nothing else anywhere
    let mut files: Vec<String> = std::fs::read_dir(out.join("unix-local"))
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .collect();
    files.sort_unstable();
    assert_eq!(files, ["...json", ".hidden.json", "named.json", "ordinary.json"]);
    assert_eq!(std::fs::read_to_string(&victim).unwrap(), "precious");
    let entries = |p: &std::path::Path| std::fs::read_dir(p).unwrap().count();
    assert_eq!(entries(&out), 1);
    assert_eq!(entries(out.parent().unwrap()), 1);
    assert!(!dir.path().join("escaped.json").exists() && !out.join("escaped.json").exists());
    core.stop();
}

/// Temporary rules saved or enabled from the GUI leave the list when the
/// daemon drops them.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn temporary_rules_leave_the_list() {
    let dir = tempfile::tempdir().unwrap();
    let (core, node, _) = rules_daemon(dir.path(), vec![]).await;
    let mut bus = core.bus.subscribe();
    let mut temp = sentry_ui_core::rulebuilder::rule_to_json(&simple_rule("temp", "dest.port", "80"));
    temp["duration"] = json!("1s");
    let r = core.call("rules.save", json!({"node": node, "rule": temp})).unwrap();
    assert_eq!(job_result(&mut bus, r["pending"].as_u64().unwrap()).await["ok"], true);
    let listed = || names(&core.query("rules", &json!({})).unwrap());
    assert_eq!(listed(), vec!["temp"]);
    wait_for("expiry", || listed().is_empty().then_some(())).await;
    // a permanent rule stays
    let r = core
        .call("rules.save", json!({"node": node, "rule": sentry_ui_core::rulebuilder::rule_to_json(&simple_rule("perm", "dest.port", "81"))}))
        .unwrap();
    assert_eq!(job_result(&mut bus, r["pending"].as_u64().unwrap()).await["ok"], true);
    tokio::time::sleep(Duration::from_millis(1300)).await;
    assert_eq!(listed(), vec!["perm"]);
    core.stop();
}

/// Stored events from the GUI side: a rule built from an event matches its
/// command line exactly; summary, delete and CSV export follow the query
/// filters; user names and network names in the statistics; what the pages
/// remember.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn events_export_delete_names_and_page_state() {
    let dir = tempfile::tempdir().unwrap();
    // a network names database next to the settings (plain text is read too)
    std::fs::write(dir.path().join("ipasn_db.dat.gz"), "; test\n1.1.1.0/24\t13335\n").unwrap();
    std::fs::write(dir.path().join("asnames.json"), r#"{"13335": "CLOUDFLARENET, US"}"#).unwrap();
    let (core, node, _) = rules_daemon(dir.path(), vec![]).await;
    let mut bus = core.bus.subscribe();
    let mut client = connect(dir.path().join("sentry-ui.sock")).await;
    let mut shell = event("b.org", "deny");
    shell.unixnano += 1;
    shell.connection.as_mut().unwrap().process_args = vec!["sh".into(), "-c".into(), "a  b".into(), "".into()];
    client
        .ping(pb::PingRequest {
            id: 1,
            stats: Some(pb::Statistics {
                events: vec![event("a.org", "allow"), shell],
                ..Default::default()
            }),
        })
        .await
        .unwrap();
    wait_for("events", || {
        (core.query("events", &json!({})).unwrap().len() == 2).then_some(())
    })
    .await;

    // the stored command line is the daemon's: arguments joined by spaces
    let row = core.query("events", &json!({"action": "deny"})).unwrap()[0].clone();
    assert_eq!(row["process_args"], "sh -c a  b ");
    let r = core
        .call("rules.fromEvent", json!({"event": row, "target": "process_args"}))
        .unwrap();
    let ops = r["rule"]["operator"]["list"].as_array().unwrap();
    assert!(ops
        .iter()
        .any(|o| o["operand"] == "process.command" && o["data"] == "sh -c a  b "));

    // summary and CSV export with the events query filters, without limit
    // (jobs, like everything that walks the events table)
    let s = run_job(&core, "events.summary", json!({"node": node})).await.unwrap();
    assert_eq!(s["count"], 2);
    assert!(s["oldest"].as_i64().unwrap() < s["newest"].as_i64().unwrap());
    let one = run_job(&core, "events.summary", json!({"text": "uid=0 a.org"})).await;
    assert_eq!(one.unwrap()["count"], 1);
    assert!(core.call("events.summary", json!({"limit": "x"})).is_err());
    // the oldest event alone (statistics header): no count, in a job
    let mut jobs = core.bus.subscribe();
    for (args, want) in [
        (json!({"node": node}), s["oldest"].clone()),
        (json!({}), s["oldest"].clone()),
        (json!({"node": "unix:/nope"}), json!(0)),
    ] {
        let r = core.call("events.oldest", args).unwrap();
        let res = job_result(&mut jobs, r["pending"].as_u64().expect("a job")).await;
        assert_eq!(res["ok"], true, "{res}");
        assert_eq!(res["result"], want);
    }
    let csv = dir.path().join("events.csv");
    let r = core
        .call(
            "events.export",
            json!({"path": csv, "limit": 1, "sort": "dst_host", "desc": false}),
        )
        .unwrap();
    let done = job_result(&mut bus, r["pending"].as_u64().unwrap()).await;
    assert_eq!(done["result"]["rows"], 2, "{done}");
    let text = std::fs::read_to_string(&csv).unwrap();
    let lines: Vec<&str> = text.lines().collect();
    assert!(lines[0].starts_with("time,node,action,"));
    assert!(lines[1].contains(",a.org,"));
    assert!(lines[2].contains(",b.org,"));
    assert!(core
        .call("events.export", json!({"path": csv, "source": "sqlite_master"}))
        .is_err());

    // network names of the addresses, once the database is loaded
    let asn = wait_for("network names", || {
        core.query("addresses", &json!({}))
            .unwrap()
            .first()
            .and_then(|r| r["asn"].as_str().map(String::from))
    })
    .await;
    assert_eq!(asn, "CLOUDFLARENET, US");
    let r = core
        .call("events.export", json!({"path": csv, "source": "addresses"}))
        .unwrap();
    assert_eq!(job_result(&mut bus, r["pending"].as_u64().unwrap()).await["ok"], true);
    let text = std::fs::read_to_string(&csv).unwrap();
    assert!(
        text.starts_with("what,hits,allowed,denied,rejected,last,network\n1.1.1.1,2,1,1,0,"),
        "{text}"
    );
    assert!(text.trim_end().ends_with(",\"CLOUDFLARENET, US\""), "{text}");

    // a local node's users are found by name too
    let users = core.query("users", &json!({"text": "roo"})).unwrap();
    assert_eq!(users.len(), 1);
    assert_eq!(users[0]["what"], "0");

    // deleting what a filter shows, then everything: jobs too, and the
    // views are told once each is done
    let mut views = core.bus.subscribe();
    let r = run_job(&core, "events.delete", json!({"column": "dst_host", "value": "a.org"})).await;
    assert_eq!(r.unwrap(), json!({"deleted": 1}));
    let left = run_job(&core, "events.summary", json!({})).await.unwrap();
    assert_eq!(left["count"], 1);
    assert!(core.call("events.delete", json!({"limit": "x"})).is_err());
    assert_eq!(run_job(&core, "events.clear", json!({})).await, Ok(Value::Null));
    assert_eq!(
        run_job(&core, "events.summary", json!({})).await.unwrap(),
        json!({"count": 0, "oldest": 0, "newest": 0})
    );
    let mut refreshes = 0;
    while let Ok(ev) = views.try_recv() {
        refreshes += usize::from(ev.topic == "events");
    }
    assert_eq!(refreshes, 2);

    // page state, kept beside the settings for the next run
    assert_eq!(core.call("state.get", json!({})).unwrap(), json!({}));
    core.call("state.set", json!({"key": "events", "value": {"limit": 500}}))
        .unwrap();
    assert!(core.call("state.set", json!({"value": 1})).is_err());
    core.stop();
    let again = Core::new(
        Settings::default(),
        dir.path().join("s.json"),
        tokio::runtime::Handle::current(),
    )
    .unwrap();
    assert_eq!(
        again.call("state.get", json!({})).unwrap(),
        json!({"events": {"limit": 500}})
    );
}

/// Daemons are answered whatever the database is doing: an export whose
/// file stalls (a reader that stops, a hung network folder) holds neither
/// the database nor the two workers of the GUI's runtime, and what the
/// daemons send meanwhile is stored.
#[test]
fn daemons_are_answered_during_a_stalled_export() {
    let runtime = || {
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap()
    };
    let (server, daemon) = (runtime(), runtime());
    let dir = tempfile::tempdir().unwrap();
    let sock = dir.path().join("sentry-ui.sock");
    let mut settings = Settings::default();
    settings.server.address = format!("unix://{}", sock.display());
    let core: Arc<Core> = Core::new(settings, dir.path().join("s.json"), server.handle().clone()).unwrap();
    core.start();
    let fifo = dir.path().join("events.csv");
    let c_path = std::ffi::CString::new(fifo.to_str().unwrap()).unwrap();
    // SAFETY: `c_path` is a valid C string.
    assert_eq!(unsafe { libc::mkfifo(c_path.as_ptr(), 0o600) }, 0);
    let stored = || core.call("status", json!({})).unwrap()["storedEvents"].clone();
    let numbered = |n: i64| {
        let mut e = event("a.org", "allow");
        e.unixnano += n;
        e.connection.as_mut().unwrap().process_args = vec!["x".repeat(200)];
        e
    };
    daemon.block_on(async {
        let mut client = connect(sock).await;
        client.subscribe(pb::ClientConfig::default()).await.unwrap();
        // far more than a pipe holds
        let events = (0..2000).map(numbered).collect();
        let stats = Some(pb::Statistics {
            events,
            ..Default::default()
        });
        client.ping(pb::PingRequest { id: 1, stats }).await.unwrap();
        wait_for("events", || (stored() == 2000).then_some(())).await;

        // The export's reader opens the file, then reads nothing until told.
        let (resume, resumed) = std::sync::mpsc::channel::<()>();
        let reader = {
            let fifo = fifo.clone();
            std::thread::spawn(move || {
                let mut file = std::fs::File::open(fifo).unwrap();
                let _ = resumed.recv();
                std::io::copy(&mut file, &mut std::io::sink()).unwrap()
            })
        };
        let mut bus = core.bus.subscribe();
        let export = core.call("events.export", json!({"path": fifo})).unwrap();
        tokio::time::sleep(Duration::from_millis(500)).await;

        // More pings than workers, within the second daemons give a ping.
        for id in 2..6 {
            let stats = Some(pb::Statistics {
                events: vec![numbered(1_000_000 + id)],
                ..Default::default()
            });
            let mut ping = tonic::Request::new(pb::PingRequest { id: id as u64, stats });
            ping.set_timeout(Duration::from_secs(1));
            let pong = client.ping(ping).await;
            assert!(pong.is_ok(), "ping {id} during the export: {:?}", pong.err());
        }
        let mut alert = tonic::Request::new(pb::Alert {
            action: pb::alert::Action::SaveToDb as i32,
            data: Some(pb::alert::Data::Text("during the export".into())),
            ..Default::default()
        });
        alert.set_timeout(Duration::from_secs(1));
        client.post_alert(alert).await.unwrap();
        wait_for("events of the pings", || (stored() == 2004).then_some(())).await;
        wait_for("the alert", || {
            core.query("alerts", &json!({})).unwrap().into_iter().next()
        })
        .await;

        // The export goes on where it was: the events it started with.
        resume.send(()).unwrap();
        let done = job_result(&mut bus, export["pending"].as_u64().unwrap()).await;
        assert_eq!(done["result"]["rows"], 2000, "{done}");
        assert!(reader.join().unwrap() > 2000 * 200);
    });
    core.stop();
}

/// The rule answering a prompt never takes the name of a rule of the node,
/// were it the same rule (disabled, here): sentryd adds the answer under
/// another name when its name is taken, and the GUI would list, change and
/// delete another rule than the one in force.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn prompt_answer_gets_a_free_rule_name() {
    let dir = tempfile::tempdir().unwrap();
    let name = "allow-always-simple-usr-bin-curl";
    let mut known = simple_rule(name, "process.path", "/usr/bin/curl");
    known.enabled = false;
    let (core, node, _seen) = rules_daemon(dir.path(), vec![known]).await;
    let mut client = connect(dir.path().join("sentry-ui.sock")).await;
    let ask = tokio::spawn(async move {
        let conn = pb::Connection {
            protocol: "tcp".into(),
            process_path: "/usr/bin/curl".into(),
            dst_ip: "1.1.1.1".into(),
            dst_port: 443,
            ..Default::default()
        };
        client.ask_rule(conn).await.unwrap().into_inner()
    });
    let id = wait_for("prompt", || {
        core.call("prompt.current", json!({}))
            .ok()
            .and_then(|p| p["id"].as_u64())
    })
    .await;
    let answer = json!({"id": id, "action": "allow", "duration": "always", "target": "process_path"});
    core.call("prompt.answer", answer).unwrap();
    let rule = ask.await.unwrap();
    assert_eq!(rule.name, format!("{name}-0"));
    assert!(rule.enabled);
    let rules = core.nodes.get(&node).unwrap().rules;
    assert_eq!(
        rules.iter().map(|(n, r)| (n.as_str(), r.enabled)).collect::<Vec<_>>(),
        [(name, false), (rule.name.as_str(), true)]
    );
    core.stop();
}

/// The daemons' own counters (every connection, not only the stored
/// events), summed over the nodes for a statistics view.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn daemon_counters_statistics() {
    let dir = tempfile::tempdir().unwrap();
    let (core, node, _) = rules_daemon(dir.path(), vec![]).await;
    let mut client = connect(dir.path().join("sentry-ui.sock")).await;
    let map = |pairs: &[(&str, u64)]| pairs.iter().map(|(k, v)| (k.to_string(), *v)).collect();
    client
        .ping(pb::PingRequest {
            id: 1,
            stats: Some(pb::Statistics {
                by_host: map(&[("b.org", 5), ("a.org", 5), ("c.org", 9)]),
                by_uid: map(&[("0", 3), ("1000", 1)]),
                ..Default::default()
            }),
        })
        .await
        .unwrap();
    let counters = |params: Value| core.query("counters", &params);
    wait_for("statistics", || (counters(json!({})).unwrap().len() == 3).then_some(())).await;
    assert_eq!(
        counters(json!({"view": "hosts"})).unwrap(),
        vec![
            json!({"what": "c.org", "hits": 9}),
            json!({"what": "a.org", "hits": 5}),
            json!({"what": "b.org", "hits": 5})
        ]
    );
    assert_eq!(
        counters(json!({"view": "hosts", "text": "B.O", "node": node}))
            .unwrap()
            .len(),
        1
    );
    assert_eq!(counters(json!({"view": "hosts", "limit": 1})).unwrap().len(), 1);
    assert!(counters(json!({"view": "hosts", "node": "other"})).unwrap().is_empty());
    // a local node's users are found by name
    assert_eq!(
        counters(json!({"view": "users", "text": "roo"})).unwrap(),
        vec![json!({"what": "0", "hits": 3})]
    );
    assert!(counters(json!({"view": "rules-hits"})).is_err());
    core.stop();
}

/// A node's configuration (with its log level) and interception state
/// change in the core only once its daemon accepted them, and the
/// configuration keeps its key order. Offline nodes can be forgotten.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn node_changes_apply_once_accepted() {
    use std::sync::atomic::{AtomicBool, Ordering};
    let dir = tempfile::tempdir().unwrap();
    let sock = dir.path().join("sentry-ui.sock");
    let mut settings = Settings::default();
    settings.server.address = format!("unix://{}", sock.display());
    settings.db.file = String::new();
    settings.ui.persist_interception = true;
    let core: Arc<Core> = Core::new(settings, dir.path().join("s.json"), tokio::runtime::Handle::current()).unwrap();
    core.start();
    // an enabled firewall that drops what comes in
    let mut fw: Value = serde_json::from_str(include_str!("../../../data/system-fw.json")).unwrap();
    for g in fw["SystemRules"].as_array_mut().unwrap() {
        for c in g["Chains"].as_array_mut().into_iter().flatten() {
            if c["Name"] == "filter_input" {
                c["Policy"] = json!("drop");
            }
        }
    }
    let mut client = connect(sock).await;
    client
        .subscribe(pb::ClientConfig {
            name: "host".into(),
            config: r#"{"Server":{"Address":"unix:///tmp/sentry-ui.sock"},"LogLevel":2,"DefaultAction":"allow"}"#
                .into(),
            log_level: 2,
            is_firewall_running: true,
            system_firewall: Some(sentry_ui_core::firewall::from_json(&fw).unwrap()),
            ..Default::default()
        })
        .await
        .unwrap();
    let node = sentry_ui_core::nodes::LOCAL_ADDR;
    let (tx, rx) = mpsc::channel::<pb::NotificationReply>(64);
    tx.send(pb::NotificationReply::default()).await.unwrap();
    let mut stream = client
        .notifications(ReceiverStream::new(rx))
        .await
        .unwrap()
        .into_inner();
    wait_for("notifier", || core.nodes.is_connected(node).then_some(())).await;
    // the daemon refuses everything until told otherwise, then only to
    // turn its firewall off
    let refuse = Arc::new(AtomicBool::new(true));
    let refuse_fw_off = Arc::new(AtomicBool::new(true));
    let received = Arc::new(std::sync::Mutex::new(Vec::<pb::Notification>::new()));
    let daemon = {
        let (refuse, refuse_fw_off, received) = (refuse.clone(), refuse_fw_off.clone(), received.clone());
        tokio::spawn(async move {
            while let Some(Ok(n)) = stream.next().await {
                let fw_off = n.sys_firewall.as_ref().is_some_and(|f| !f.enabled);
                let no = refuse.load(Ordering::SeqCst) || (fw_off && refuse_fw_off.load(Ordering::SeqCst));
                let reply = pb::NotificationReply {
                    id: n.id,
                    code: i32::from(no),
                    data: if no { "refused".into() } else { String::new() },
                };
                received.lock().unwrap().push(n);
                tx.send(reply).await.unwrap();
            }
        })
    };
    let mut events = core.bus.subscribe();
    let get = || core.call("node.get", json!({"node": node})).unwrap();
    let settings = || core.call("settings.get", Value::Null).unwrap();
    let run = |method: &str, args: Value| core.call(method, args).unwrap()["pending"].as_u64().unwrap();
    let config = r#"{"Server":{"Address":"unix:///tmp/sentry-ui.sock"},"LogLevel":0,"DefaultAction":"deny"}"#;

    // refused: the node keeps what it has
    let t = run("node.setConfig", json!({"node": node, "config": config}));
    assert_eq!(job_result(&mut events, t).await["ok"], false);
    let t = run("node.interception", json!({"node": node, "enable": false}));
    assert_eq!(job_result(&mut events, t).await["ok"], false);
    let n = get();
    assert_eq!(
        (&n["config"]["DefaultAction"], &n["logLevel"], &n["interception"]),
        (&json!("allow"), &json!(2), &json!(true))
    );
    assert_eq!(settings()["ui"]["interceptionEnabled"], true);
    let firewall = || core.call("firewall.get", json!({"node": node})).unwrap();
    let shown = firewall();
    assert_eq!(shown["Enabled"], true);
    assert!(shown.to_string().contains("\"drop\""));
    let mut edited = shown.clone();
    edited["Version"] = json!(7);
    let t = run("firewall.setEnabled", json!({"node": node, "enable": false}));
    assert_eq!(job_result(&mut events, t).await["ok"], false);
    let t = run("firewall.save", json!({"node": node, "firewall": edited}));
    assert_eq!(job_result(&mut events, t).await["ok"], false);
    assert_eq!(firewall(), shown);
    assert_eq!(get()["firewallEnabled"], true);

    // Turning the firewall off takes two steps: the daemon accepts the
    // first (accept policies) and refuses the second. The node shows what
    // its daemon has: still enabled, no longer dropping.
    refuse.store(false, Ordering::SeqCst);
    let t = run("firewall.setEnabled", json!({"node": node, "enable": false}));
    let res = job_result(&mut events, t).await;
    assert_eq!((&res["ok"], &res["error"]), (&json!(false), &json!("refused")));
    let halfway = firewall();
    assert_eq!(halfway["Enabled"], true);
    assert!(!halfway.to_string().contains("\"drop\""));

    // accepted
    refuse_fw_off.store(false, Ordering::SeqCst);
    let t = run("firewall.setEnabled", json!({"node": node, "enable": false}));
    assert_eq!(job_result(&mut events, t).await["ok"], true);
    assert_eq!(firewall()["Enabled"], false);
    assert_eq!(get()["firewallEnabled"], false);
    let t = run("firewall.save", json!({"node": node, "firewall": edited}));
    assert_eq!(job_result(&mut events, t).await["ok"], true);
    assert_eq!(firewall(), edited);
    let t = run("node.setConfig", json!({"node": node, "config": config}));
    assert_eq!(job_result(&mut events, t).await["ok"], true);
    let t = run("node.interception", json!({"node": node, "enable": false}));
    assert_eq!(job_result(&mut events, t).await["ok"], true);
    let n = get();
    assert_eq!(
        (&n["config"]["DefaultAction"], &n["logLevel"], &n["interception"]),
        (&json!("deny"), &json!(0), &json!(false))
    );
    assert_eq!(settings()["ui"]["interceptionEnabled"], false);
    // the keys keep their order, in what the daemon saves and in node.get
    let sent = received
        .lock()
        .unwrap()
        .iter()
        .rev()
        .find(|n| n.r#type == pb::Action::ChangeConfig as i32)
        .map(|n| n.data.clone())
        .unwrap();
    let order = |s: &str| ["Server", "LogLevel", "DefaultAction"].map(|k| s.find(&format!("\"{k}\"")).unwrap());
    assert!(order(&sent).is_sorted(), "{sent}");
    assert!(order(&n["config"].to_string()).is_sorted());

    // only an offline node can be forgotten
    assert!(core.call("node.forget", json!({"node": node})).is_err());
    daemon.abort();
    wait_for("offline", || (get()["online"] == false).then_some(())).await;
    core.call("node.forget", json!({"node": node})).unwrap();
    assert!(core.call("node.get", json!({"node": node})).is_err());
    assert!(core.query("nodes", &json!({})).unwrap().is_empty());
    assert!(core.call("node.forget", json!({"node": node})).is_err());
    core.stop();
}

/// rules.fromEvent returns the choices the rule really uses: no port
/// condition for a port-less event, the fallback target of a path-less one.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rule_from_event_answer_matches_the_rule() {
    let dir = tempfile::tempdir().unwrap();
    let core = Core::new(
        Settings::default(),
        dir.path().join("s.json"),
        tokio::runtime::Handle::current(),
    )
    .unwrap();
    let icmp = json!({"node": "unix:/local", "protocol": "icmp", "dst_ip": "198.51.100.10", "dst_port": 0,
        "uid": 0, "pid": 2000, "process": "/usr/bin/ping"});
    let r = core
        .call(
            "rules.fromEvent",
            json!({"event": icmp, "action": "deny", "target": "process_path", "checkDstPort": true}),
        )
        .unwrap();
    assert_eq!(r["summary"], "deny always: process.path is /usr/bin/ping");
    assert_eq!(r["answer"]["checkDstPort"], false);
    assert_eq!(r["answer"]["target"], "process_path");
    // the protocol, over IPv4 and IPv6, whichever the event used
    let r = core
        .call(
            "rules.fromEvent",
            json!({"event": icmp, "action": "deny", "target": "process_path", "checkProtocol": true}),
        )
        .unwrap();
    assert_eq!(
        r["summary"],
        "deny always: protocol matches ^(icmp|icmp6)$ AND process.path is /usr/bin/ping"
    );
    assert_eq!(r["rule"]["name"], "deny-always-list-usr-bin-ping-icmp");
    let udp6 = json!({"node": "unix:/local", "protocol": "udp6", "dst_ip": "2001:db8::1", "dst_port": 4451,
        "uid": 1000, "pid": 2001, "process": "/usr/lib/firefox/firefox"});
    let r = core
        .call(
            "rules.fromEvent",
            json!({"event": udp6, "action": "allow", "target": "process_path", "checkDstPort": true,
                   "checkProtocol": true}),
        )
        .unwrap();
    assert_eq!(
        r["summary"],
        "allow always: dest.port is 4451 AND protocol matches ^(udp|udp6)$ AND process.path is /usr/lib/firefox/firefox"
    );
    assert_eq!(r["answer"]["checkProtocol"], true);
    assert_eq!(r["answer"]["protocols"], json!(["udp"]));
    assert_eq!(r["protocols"], json!(["tcp", "udp", "udplite", "sctp", "icmp"]));
    // any protocols, several too, the event's or not
    let r = core
        .call(
            "rules.fromEvent",
            json!({"event": udp6, "action": "allow", "target": "process_path", "checkDstPort": true,
                   "checkProtocol": true, "protocols": ["udp", "tcp"]}),
        )
        .unwrap();
    assert_eq!(
        r["summary"],
        "allow always: dest.port is 4451 AND protocol matches ^(tcp|tcp6|udp|udp6)$ AND process.path is /usr/lib/firefox/firefox"
    );
    assert_eq!(
        r["rule"]["name"],
        "allow-always-list-usr-lib-firefox-firefox-4451-tcp-udp"
    );
    assert_eq!(r["answer"]["protocols"], json!(["tcp", "udp"]));
    let r = core
        .call(
            "rules.fromEvent",
            json!({"event": udp6, "action": "allow", "target": "process_path",
                   "checkProtocol": true, "protocols": ["sctp"]}),
        )
        .unwrap();
    assert_eq!(
        r["summary"],
        "allow always: protocol matches ^(sctp|sctp6)$ AND process.path is /usr/lib/firefox/firefox"
    );
    // an event without a protocol: no condition
    let r = core
        .call(
            "rules.fromEvent",
            json!({"event": {"node": "unix:/local", "dst_ip": "198.51.100.10", "dst_port": 443, "process": "/usr/bin/x"},
                   "action": "deny", "target": "process_path", "checkProtocol": true}),
        )
        .unwrap();
    assert_eq!(r["summary"], "deny always: process.path is /usr/bin/x");
    assert_eq!(r["answer"]["checkProtocol"], false);

    let pathless = json!({"node": "unix:/local", "protocol": "tcp", "dst_ip": "198.51.100.10", "dst_port": 443});
    let r = core
        .call(
            "rules.fromEvent",
            json!({"event": pathless, "action": "deny", "target": "process_path", "checkDstPort": true}),
        )
        .unwrap();
    assert_eq!(r["answer"]["target"], "dst_port");
    assert_eq!(r["answer"]["checkDstPort"], false);
    assert_eq!(r["rule"]["operator"]["operand"], "dest.port");
}

/// Exports hold command lines: a new export file is private (0600).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn exports_are_private() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    let mut settings = Settings::default();
    settings.db.file = String::new();
    let core = Core::new(settings, dir.path().join("s.json"), tokio::runtime::Handle::current()).unwrap();
    let mut bus = core.bus.subscribe();
    for source in ["events", "hosts"] {
        let csv = dir.path().join(format!("{source}.csv"));
        let r = core
            .call("events.export", json!({"path": csv, "source": source}))
            .unwrap();
        let done = job_result(&mut bus, r["pending"].as_u64().unwrap()).await;
        assert_eq!(done["ok"], true, "{done}");
        let mode = std::fs::metadata(&csv).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600, "{source}: {mode:o}");
    }
    let csv = dir.path().join("missing").join("events.csv");
    let r = core.call("events.export", json!({"path": csv})).unwrap();
    let done = job_result(&mut bus, r["pending"].as_u64().unwrap()).await;
    assert!(
        done["error"].as_str().unwrap().starts_with("unable to write "),
        "{done}"
    );
}

/// rules.duplicate copies what it can: an unknown, invalid or refused rule
/// is reported in `errors` beside the copies made; nothing copied is an
/// error.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn duplicate_copies_what_it_can() {
    let dir = tempfile::tempdir().unwrap();
    let mut weird = simple_rule("weird", "dest.port", "22");
    weird.action = "maybe".into();
    let rules = vec![
        simple_rule("a", "dest.port", "80"),
        simple_rule("bad-b", "dest.port", "81"),
        weird,
    ];
    let (core, node, _) = rules_daemon(dir.path(), rules).await;
    let mut bus = core.bus.subscribe();
    let run = |args: Value| {
        core.call("rules.duplicate", args)
            .map(|r| r["pending"].as_u64().unwrap())
    };

    let t = run(json!({"node": node, "names": ["gone", "a", "weird", "bad-b"]})).unwrap();
    let res = job_result(&mut bus, t).await;
    assert_eq!(res["ok"], true, "{res}");
    assert_eq!(res["result"]["names"], json!(["a-duplicated-0"]));
    let errors = res["result"]["errors"].as_array().unwrap();
    assert_eq!(errors.len(), 3, "{res}");
    assert_eq!(errors[0], "unknown rule gone");
    assert!(errors[1].as_str().unwrap().starts_with("weird: "), "{res}");
    assert!(errors[2].as_str().unwrap().starts_with("bad-b-duplicated-0: "), "{res}");
    let listed = names(&core.query("rules", &json!({})).unwrap());
    assert!(listed.contains(&"a-duplicated-0".to_string()), "{listed:?}");

    // nothing to copy, or nothing copied: an error
    assert_eq!(
        run(json!({"node": node, "names": ["gone", "weird"]})).unwrap_err(),
        "unknown rule gone\nweird: invalid action \"maybe\""
    );
    assert!(run(json!({"node": node, "names": []})).is_err());
    let t = run(json!({"node": node, "name": "bad-b"})).unwrap();
    let res = job_result(&mut bus, t).await;
    assert_eq!(res["ok"], false);
    assert!(res["error"].as_str().unwrap().starts_with("bad-b-duplicated-"), "{res}");
    // the names reserved for the refused copies are free again
    let t = run(json!({"node": node, "name": "a"})).unwrap();
    assert_eq!(job_result(&mut bus, t).await["result"]["name"], "a-duplicated-1");
    core.stop();
}

/// The notifications a fake in-process node receives.
type NodeRx = mpsc::Receiver<Result<pb::Notification, tonic::Status>>;

/// Sends node.interception to every node; each node answers with its code
/// (they are asked one after the other). Returns the job result.
async fn interception_all(
    core: &Arc<Core>,
    enable: bool,
    nodes: &mut [(&str, NodeRx)],
    codes: [pb::NotificationReplyCode; 2],
) -> Value {
    let mut rx = core.bus.subscribe();
    let token = core
        .call("node.interception", json!({"all": true, "enable": enable}))
        .unwrap()["pending"]
        .as_u64()
        .unwrap();
    for ((addr, s), code) in nodes.iter_mut().zip(codes) {
        let ntf = tokio::time::timeout(Duration::from_secs(5), s.recv())
            .await
            .expect("notification")
            .unwrap()
            .unwrap();
        core.nodes.on_reply(
            addr,
            pb::NotificationReply {
                id: ntf.id,
                code: code as i32,
                data: "refused".into(),
            },
        );
    }
    job_result(&mut rx, token).await
}

/// A pause of every node is remembered only once every online node is
/// paused: not when one of them refuses. A resume is remembered as soon as
/// one node applied it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pause_remembered_only_when_every_node_paused() {
    use pb::NotificationReplyCode::{Error, Ok as Accepted};
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("s.json");
    let mut settings = Settings::default();
    settings.ui.persist_interception = true;
    let core: Arc<Core> = Core::new(settings, path.clone(), tokio::runtime::Handle::current()).unwrap();
    let mut nodes = Vec::new();
    for addr in ["ipv4:192.0.2.1", "ipv4:192.0.2.2"] {
        core.nodes.subscribe(
            addr,
            &pb::ClientConfig {
                name: addr.into(),
                config: "{}".into(),
                is_firewall_running: true,
                ..Default::default()
            },
        );
        let (tx, rx) = mpsc::channel(4);
        core.nodes.set_notifier(addr, Some(tx));
        nodes.push((addr, rx));
    }
    let remembered = || core.call("settings.get", json!({})).unwrap()["ui"]["interceptionEnabled"].clone();

    // the first node pauses, the second refuses: not remembered
    let res = interception_all(&core, false, &mut nodes, [Accepted, Error]).await;
    assert_eq!(res["ok"], false);
    assert_eq!(remembered(), true);
    // both pause: remembered
    let res = interception_all(&core, false, &mut nodes, [Accepted, Accepted]).await;
    assert_eq!(res["ok"], true, "{res}");
    assert_eq!(remembered(), false);
    assert!(!Settings::load(&path).unwrap().ui.interception_enabled);
    // one node resumes, the other refuses: a node intercepts again, so no
    // pause is remembered
    let res = interception_all(&core, true, &mut nodes, [Accepted, Error]).await;
    assert_eq!(res["ok"], false);
    assert_eq!(remembered(), true);
    assert!(Settings::load(&path).unwrap().ui.interception_enabled);
}
