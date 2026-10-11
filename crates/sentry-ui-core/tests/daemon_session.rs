//! A fake daemon talks to the GUI core over a unix socket, like sentryd or
//! opensnitchd would.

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
    let sock = dir.path().join("osui.sock");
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
                daemon_version: "1.9.0".into(),
                connections: 3,
                events: vec![event("a.com", "allow"), event("b.com", "deny"), event("a.com", "allow")],
                ..Default::default()
            }),
        })
        .await
        .unwrap();
    assert_eq!(pong.into_inner().id, 77);
    let events = core.query("events", &json!({})).unwrap();
    assert_eq!(events.len(), 3);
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
    assert_eq!(prompt["ipTargets"][0]["key"], "simple_host");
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
    assert!(core.call("rules.save", json!({"node": node, "rule": {"name": "x", "action": "allow", "duration": "once", "operator": {"type": "regexp", "operand": "dest.host", "data": "("}}})).is_err());
    // The editor validates as it goes, with the daemon's (RE2) regexp syntax.
    let check = |op: Value| {
        core.call(
            "rules.validate",
            json!({"rule": {"name": "x", "action": "allow", "duration": "once", "operator": op}}),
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

    // Export / import in the upstream format.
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
    assert_eq!(core.query("alerts", &json!({})).unwrap()[0]["body"], "eBPF error");
    core.stop();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn prompt_times_out_with_defaults() {
    let dir = tempfile::tempdir().unwrap();
    let sock = dir.path().join("osui.sock");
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
    let sock = dir.path().join("osui.sock");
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

/// OpenSnitch daemons reply to tasks only when the notification id is above
/// 10000, and never reply to a successful TASK_STOP.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn opensnitch_task_semantics() {
    let dir = tempfile::tempdir().unwrap();
    let sock = dir.path().join("osui.sock");
    let mut settings = Settings::default();
    settings.server.address = format!("unix://{}", sock.display());
    let core = Core::new(settings, dir.path().join("s.json"), tokio::runtime::Handle::current()).unwrap();
    let mut bus = core.bus.subscribe();
    core.start();
    let mut client = connect(sock).await;
    client
        .subscribe(pb::ClientConfig {
            name: "osnitch".into(),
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
            if n.r#type == pb::Action::TaskStart as i32 && n.id > 10000 {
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
    let sock = dir.path().join("osui.sock");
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

    settings.server.node_timeout_secs = 30;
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
    s.server.address = "localhost:50051".into();
    s.db.file = "events.db".into();
    s.prompt.default_target = "dst_host".into();
    s.ui.missed_prompt_template = "%conn.dstport% %conn.process% %node.hostname%".into();
    let r = validate(&s);
    for key in ["server.address", "db.file", "prompt.defaultTarget"] {
        assert!(r["errors"][key].is_string(), "{key}: {r}");
    }
    assert_eq!(r["missedPrompt"]["body"], "443 /usr/bin/curl laptop");

    s = Settings::default();
    s.server.address = format!("unix://{}/missing/osui.sock", dir.path().display());
    s.server.auth_type = "tls-simple".into();
    s.db.file = format!("{}/missing/events.db", dir.path().display());
    let r = validate(&s);
    assert!(r["errors"]["server.address"]
        .as_str()
        .unwrap()
        .contains("does not exist"));
    assert!(r["errors"]["db.file"].as_str().unwrap().contains("does not exist"));
    // TLS is ignored on unix sockets: a warning, no certificate checks.
    assert!(r["warnings"]["server.authType"].is_string());
    assert!(r["errors"].get("server.serverCert").is_none());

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

/// A daemon that stops waiting (restart, crash, its own deadline) takes its
/// question away: the next one is shown at once, not after 110 s.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cancelled_prompt_leaves_the_queue() {
    let dir = tempfile::tempdir().unwrap();
    let sock = dir.path().join("osui.sock");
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
    let sock = dir.path().join("osui.sock");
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
    let sock = dir.join("osui.sock");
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
    let mut client = connect(dir.path().join("osui.sock")).await;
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
    let mut client = connect(dir.path().join("osui.sock")).await;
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
    let s = core.call("events.summary", json!({"node": node})).unwrap();
    assert_eq!(s["count"], 2);
    assert!(s["oldest"].as_i64().unwrap() < s["newest"].as_i64().unwrap());
    assert_eq!(
        core.call("events.summary", json!({"text": "uid=0 a.org"})).unwrap()["count"],
        1
    );
    assert!(core.call("events.summary", json!({"limit": "x"})).is_err());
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

    // deleting what a filter shows
    let r = core
        .call("events.delete", json!({"column": "dst_host", "value": "a.org"}))
        .unwrap();
    assert_eq!(r["deleted"], 1);
    assert_eq!(core.call("events.summary", json!({})).unwrap()["count"], 1);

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

/// The daemons' own counters (every connection, not only the stored
/// events), summed over the nodes for a statistics view.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn daemon_counters_statistics() {
    let dir = tempfile::tempdir().unwrap();
    let (core, node, _) = rules_daemon(dir.path(), vec![]).await;
    let mut client = connect(dir.path().join("osui.sock")).await;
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
    let sock = dir.path().join("osui.sock");
    let mut settings = Settings::default();
    settings.server.address = format!("unix://{}", sock.display());
    settings.db.file = String::new();
    settings.ui.persist_interception = true;
    let core: Arc<Core> = Core::new(settings, dir.path().join("s.json"), tokio::runtime::Handle::current()).unwrap();
    core.start();
    let mut client = connect(sock).await;
    client
        .subscribe(pb::ClientConfig {
            name: "host".into(),
            config: r#"{"Server":{"Address":"unix:///tmp/osui.sock"},"LogLevel":2,"DefaultAction":"allow"}"#.into(),
            log_level: 2,
            is_firewall_running: true,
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
    // the daemon refuses everything until told otherwise
    let refuse = Arc::new(AtomicBool::new(true));
    let received = Arc::new(std::sync::Mutex::new(Vec::<pb::Notification>::new()));
    let daemon = {
        let (refuse, received) = (refuse.clone(), received.clone());
        tokio::spawn(async move {
            while let Some(Ok(n)) = stream.next().await {
                let no = refuse.load(Ordering::SeqCst);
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
    let config = r#"{"Server":{"Address":"unix:///tmp/osui.sock"},"LogLevel":0,"DefaultAction":"deny"}"#;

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

    // accepted
    refuse.store(false, Ordering::SeqCst);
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
