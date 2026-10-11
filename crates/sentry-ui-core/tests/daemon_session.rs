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
    s.server.address = format!("unix://{}/missing/osui.sock", dir.path().display());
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
    let st = core.call("status", json!({})).unwrap();
    assert_eq!(st["listening"], false);
    assert!(st["error"].as_str().unwrap().contains("not a socket"));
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
    assert!(!core.server_state().listening);
    // The other GUI quits (leaving its socket file behind).
    drop(other_gui);
    wait_secs("listening again", 10, || core.server_state().listening.then_some(())).await;
    assert!(core.server_state().error.is_empty());
    let _ = connect(sock).await;
    // Reported once while retrying.
    let mut errors = 0;
    while let Ok(ev) = bus.try_recv() {
        errors += usize::from(ev.topic == "server-error");
    }
    assert_eq!(errors, 0);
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
    let (_client, _tx, _stream) = local_daemon(sock.clone()).await;
    wait_for("notifier", || core.nodes.is_connected("unix:/local").then_some(())).await;
    assert_eq!(
        core.call("settings.get", json!({})).unwrap()["server"]["address"],
        settings.server.address
    );

    // One node of several: not remembered.
    core.call("node.interception", json!({"node": "ipv4:192.0.2.1", "enable": false}))
        .unwrap();
    assert!(!path.exists());
    // Every node: remembered, with the configured address.
    core.call("node.interception", json!({"node": "unix:/local", "enable": false}))
        .unwrap();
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

/// Upstream address forms, socket limits and network exposure.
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
    for ok in ["unix:@osui", "localhost:50051", "127.0.0.1:50051"] {
        let r = validate(&|s| s.server.address = ok.into());
        assert_eq!((&r["errors"], &r["warnings"]), (&json!({}), &json!({})), "{ok}");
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

/// TLS applies to unix sockets too (as OpenSnitch): daemons configured with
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
/// that again once the job fails (the tray relies on it).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn refused_interception_change_is_reverted() {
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
    assert_eq!(interception(), false);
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
    let res = job_result(&mut rx, token).await;
    assert_eq!(res["ok"], false);
    assert!(res["error"].as_str().unwrap().contains("permission denied"), "{res}");
    assert_eq!(interception(), true);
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

    let nodes = core.call("query", json!({"source": "nodes"})).unwrap();
    assert_eq!(nodes.as_array().unwrap().len(), 1, "{nodes}");
    assert!(sentry_ui_core::api::is_memory_source("rules"));
    assert!(!sentry_ui_core::api::is_memory_source("events"));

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

/// `settings.addressPresets`: the default socket first, then OpenSnitch's
/// per-user socket directories that exist.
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
    assert_eq!(presets[0], "unix:///tmp/osui.sock");
    for p in &presets[1..] {
        let p = p.as_str().unwrap();
        assert!(p.starts_with("unix:///") && p.ends_with("/opensnitch/osui.sock"), "{p}");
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
