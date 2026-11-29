//! End-to-end test of the GUI client against a fake UI gRPC server listening
//! on a unix socket.

use sentry_proto::protocol as pb;
use sentry_proto::protocol::ui_server::{Ui, UiServer};
use sentryd::config::Config;
use sentryd::conman::Connection;
use sentryd::loggers::LoggerManager;
use sentryd::procmon::Process;
use sentryd::rule::Loader;
use sentryd::rule::Rule;
use sentryd::statistics::Statistics;
use sentryd::ui::{Client, StartOptions};
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::mpsc;
use tokio_stream::wrappers::{ReceiverStream, UnixListenerStream};
use tokio_stream::{Stream, StreamExt};
use tonic::{Request, Response, Status, Streaming};

#[derive(Default)]
struct State {
    pings: usize,
    subscribed: Option<pb::ClientConfig>,
    subscriptions: usize,
    asked: Vec<pb::Connection>,
    replies: Vec<pb::NotificationReply>,
    alerts: Vec<pb::Alert>,
}

type NotificationTx = mpsc::Sender<Result<pb::Notification, Status>>;

#[derive(Clone, Default)]
struct FakeUi {
    state: Arc<Mutex<State>>,
    to_daemon: Arc<Mutex<Option<NotificationTx>>>,
    /// How long the user takes to answer.
    ask_delay: Arc<Mutex<Duration>>,
    /// How long the next ping takes to be answered.
    ping_delay: Arc<Mutex<Duration>>,
}

#[tonic::async_trait]
impl Ui for FakeUi {
    async fn ping(&self, req: Request<pb::PingRequest>) -> Result<Response<pb::PingReply>, Status> {
        self.state.lock().unwrap().pings += 1;
        let delay = std::mem::take(&mut *self.ping_delay.lock().unwrap());
        tokio::time::sleep(delay).await;
        Ok(Response::new(pb::PingReply { id: req.get_ref().id }))
    }

    async fn ask_rule(&self, req: Request<pb::Connection>) -> Result<Response<pb::Rule>, Status> {
        let con = req.into_inner();
        self.state.lock().unwrap().asked.push(con.clone());
        let delay = *self.ask_delay.lock().unwrap();
        tokio::time::sleep(delay).await;
        let rule = pb::Rule {
            name: format!("allow-{}", con.process_path.replace('/', "-")),
            enabled: true,
            action: "allow".into(),
            duration: "until restart".into(),
            operator: Some(pb::Operator {
                r#type: "simple".into(),
                operand: "process.path".into(),
                data: con.process_path.clone(),
                ..Default::default()
            }),
            ..Default::default()
        };
        Ok(Response::new(rule))
    }

    async fn subscribe(&self, req: Request<pb::ClientConfig>) -> Result<Response<pb::ClientConfig>, Status> {
        let mut s = self.state.lock().unwrap();
        s.subscribed = Some(req.into_inner());
        s.subscriptions += 1;
        drop(s);
        Ok(Response::new(pb::ClientConfig {
            config: r#"{"DefaultAction":"deny"}"#.into(),
            ..Default::default()
        }))
    }

    type NotificationsStream = Pin<Box<dyn Stream<Item = Result<pb::Notification, Status>> + Send>>;

    async fn notifications(
        &self,
        req: Request<Streaming<pb::NotificationReply>>,
    ) -> Result<Response<Self::NotificationsStream>, Status> {
        let mut incoming = req.into_inner();
        let state = self.state.clone();
        tokio::spawn(async move {
            while let Some(Ok(r)) = incoming.next().await {
                state.lock().unwrap().replies.push(r);
            }
        });
        let (tx, rx) = mpsc::channel(8);
        *self.to_daemon.lock().unwrap() = Some(tx);
        Ok(Response::new(Box::pin(ReceiverStream::new(rx))))
    }

    async fn post_alert(&self, req: Request<pb::Alert>) -> Result<Response<pb::MsgResponse>, Status> {
        let a = req.into_inner();
        let id = a.id;
        self.state.lock().unwrap().alerts.push(a);
        Ok(Response::new(pb::MsgResponse { id }))
    }
}

async fn wait_for(what: &str, mut f: impl FnMut() -> bool) {
    for _ in 0..100 {
        if f() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!("timed out waiting for {what}");
}

/// Serves `ui` on the unix socket `sock`.
fn serve(ui: &FakeUi, sock: &std::path::Path) {
    let listener = tokio::net::UnixListener::bind(sock).unwrap();
    let server = UiServer::new(ui.clone()).accept_compressed(tonic::codec::CompressionEncoding::Gzip);
    tokio::spawn(
        tonic::transport::Server::builder()
            .add_service(server)
            .serve_with_incoming(UnixListenerStream::new(listener)),
    );
}

/// A configuration with the GUI on the unix socket `sock`.
fn gui_config(sock: &std::path::Path, rules_dir: &std::path::Path) -> String {
    serde_json::json!({
        "Server": {"Address": format!("unix://{}", sock.display())},
        "DefaultAction": "allow",
        "DefaultDuration": "once",
        "ProcMonitorMethod": "proc",
        "LogLevel": 3,
        "Firewall": "none",
        "Rules": {"Path": rules_dir.to_str().unwrap()},
    })
    .to_string()
}

async fn start_client(cfg_file: &std::path::Path) -> (Arc<Client>, Arc<Loader>) {
    let rules = Loader::new(false);
    let loggers = Arc::new(LoggerManager::new());
    let stats = Arc::new(Statistics::new(rules.clone(), loggers.clone()));
    let handle = tokio::runtime::Handle::current();
    let cfg = cfg_file.to_str().unwrap().to_string();
    let r = rules.clone();
    let client =
        tokio::task::spawn_blocking(move || Client::new(handle, "", StartOptions::default(), &cfg, stats, r, loggers))
            .await
            .unwrap();
    (client, rules)
}

fn curl_connection() -> Connection {
    let mut p = Process::empty(4242, "curl");
    p.path = "/usr/bin/curl".into();
    Connection::new(
        "tcp",
        "10.0.0.2".parse().unwrap(),
        40000,
        "1.1.1.1".parse().unwrap(),
        443,
        Arc::new(p),
    )
}

fn change_rule(id: u64, name: &str) -> pb::Notification {
    pb::Notification {
        id,
        r#type: pb::Action::ChangeRule as i32,
        rules: vec![pb::Rule {
            name: name.into(),
            enabled: true,
            action: "allow".into(),
            duration: "always".into(),
            operator: Some(pb::Operator {
                r#type: "simple".into(),
                operand: "true".into(),
                ..Default::default()
            }),
            ..Default::default()
        }],
        ..Default::default()
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn client_talks_to_gui() {
    let dir = tempfile::tempdir().unwrap();
    let sock = dir.path().join("ui.sock");
    let rules_dir = dir.path().join("rules");
    std::fs::create_dir(&rules_dir).unwrap();
    let cfg_file = dir.path().join("default-config.json");
    std::fs::write(
        &cfg_file,
        serde_json::json!({
            "Server": {"Address": format!("unix://{}", sock.display()), "Authentication": {"Type": "simple"}},
            "DefaultAction": "allow",
            "DefaultDuration": "once",
            "ProcMonitorMethod": "proc",
            "LogLevel": 3,
            "Firewall": "none",
            "Rules": {"Path": rules_dir.to_str().unwrap()},
        })
        .to_string(),
    )
    .unwrap();

    let ui = FakeUi::default();
    let listener = tokio::net::UnixListener::bind(&sock).unwrap();
    let server = UiServer::new(ui.clone()).accept_compressed(tonic::codec::CompressionEncoding::Gzip);
    tokio::spawn(
        tonic::transport::Server::builder()
            .add_service(server)
            .serve_with_incoming(UnixListenerStream::new(listener)),
    );

    let rules = Loader::new(false);
    let loggers = Arc::new(LoggerManager::new());
    let stats = Arc::new(Statistics::new(rules.clone(), loggers.clone()));
    let handle = tokio::runtime::Handle::current();
    let client = {
        let (rules, stats) = (rules.clone(), stats.clone());
        let cfg = cfg_file.to_str().unwrap().to_string();
        let start = StartOptions::default();
        tokio::task::spawn_blocking(move || Client::new(handle, "", start, &cfg, stats, rules, loggers))
            .await
            .unwrap()
    };
    assert_eq!(client.default_action(), "allow");
    client.send_warning_alert("queued before connecting");
    client.connect();

    wait_for("subscription", || ui.state.lock().unwrap().subscribed.is_some()).await;
    wait_for("connected", || client.connected()).await;
    wait_for("pings", || ui.state.lock().unwrap().pings >= 2).await;
    wait_for("queued alert", || !ui.state.lock().unwrap().alerts.is_empty()).await;
    let sub = ui.state.lock().unwrap().subscribed.clone().unwrap();
    assert!(sub.config.contains("DefaultAction"));
    // connected: the GUI's default action applies
    assert_eq!(client.default_action(), "deny");

    // AskRule: the daemon blocks a worker thread while the user answers.
    let mut p = Process::empty(4242, "curl");
    p.path = "/usr/bin/curl".into();
    let con = Connection::new(
        "tcp",
        "10.0.0.2".parse().unwrap(),
        40000,
        "1.1.1.1".parse().unwrap(),
        443,
        Arc::new(p),
    );
    let c2 = client.clone();
    let rule = tokio::task::spawn_blocking(move || c2.ask(&con))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(rule.action, "allow");
    assert_eq!(rule.operator.data, "/usr/bin/curl");
    assert_eq!(ui.state.lock().unwrap().asked[0].dst_port, 443);

    // Notifications: add a rule, then delete it.
    wait_for("notification stream", || ui.to_daemon.lock().unwrap().is_some()).await;
    let tx = ui.to_daemon.lock().unwrap().clone().unwrap();
    let new_rule = pb::Rule {
        name: "000-from-gui".into(),
        enabled: true,
        action: "deny".into(),
        duration: "always".into(),
        operator: Some(pb::Operator {
            r#type: "simple".into(),
            operand: "dest.port".into(),
            data: "23".into(),
            ..Default::default()
        }),
        ..Default::default()
    };
    tx.send(Ok(pb::Notification {
        id: 11,
        r#type: pb::Action::ChangeRule as i32,
        rules: vec![new_rule.clone()],
        ..Default::default()
    }))
    .await
    .unwrap();
    wait_for("change rule reply", || {
        ui.state.lock().unwrap().replies.iter().any(|r| r.id == 11)
    })
    .await;
    assert!(rules.get("000-from-gui").is_some());
    assert!(rules_dir.join("000-from-gui.json").exists());

    tx.send(Ok(pb::Notification {
        id: 12,
        r#type: pb::Action::DeleteRule as i32,
        rules: vec![new_rule],
        ..Default::default()
    }))
    .await
    .unwrap();
    wait_for("delete rule reply", || {
        ui.state.lock().unwrap().replies.iter().any(|r| r.id == 12)
    })
    .await;
    assert!(rules.get("000-from-gui").is_none());
    assert!(!rules_dir.join("000-from-gui.json").exists());

    let replies = ui.state.lock().unwrap().replies.clone();
    assert!(replies
        .iter()
        .filter(|r| r.id >= 11)
        .all(|r| r.code == pb::NotificationReplyCode::Ok as i32));

    // Notifications are applied in the order they were sent: a burst of
    // changes to one rule ends with the last one, a rule deleted then added
    // again exists, and the replies come back in the same order.
    let ordered = |description: &str| pb::Rule {
        name: "ordered".into(),
        description: description.into(),
        enabled: true,
        action: "deny".into(),
        duration: "always".into(),
        operator: Some(pb::Operator {
            r#type: "simple".into(),
            operand: "dest.port".into(),
            data: "24".into(),
            ..Default::default()
        }),
        ..Default::default()
    };
    let burst: Vec<u64> = (100..130).collect();
    for id in &burst {
        let (action, rule) = match id % 3 {
            1 => (pb::Action::DeleteRule, ordered("")),
            _ => (pb::Action::ChangeRule, ordered(&id.to_string())),
        };
        tx.send(Ok(pb::Notification {
            id: *id,
            r#type: action as i32,
            rules: vec![rule],
            ..Default::default()
        }))
        .await
        .unwrap();
    }
    wait_for("the burst's replies", || {
        ui.state.lock().unwrap().replies.iter().any(|r| r.id == 129)
    })
    .await;
    let answered: Vec<u64> = ui
        .state
        .lock()
        .unwrap()
        .replies
        .iter()
        .map(|r| r.id)
        .filter(|id| burst.contains(id))
        .collect();
    assert_eq!(answered, burst);
    assert_eq!(
        rules.get("ordered").map(|r| r.description.clone()).as_deref(),
        Some("129")
    );
    let saved = std::fs::read_to_string(rules_dir.join("ordered.json")).unwrap();
    assert!(saved.contains("\"129\""), "{saved}");

    // CHANGE_CONFIG is applied and persisted.
    tx.send(Ok(pb::Notification {
        id: 13,
        r#type: pb::Action::ChangeConfig as i32,
        data: std::fs::read_to_string(&cfg_file)
            .unwrap()
            .replace("\"once\"", "\"until restart\""),
        ..Default::default()
    }))
    .await
    .unwrap();
    wait_for("change config reply", || {
        ui.state.lock().unwrap().replies.iter().any(|r| r.id == 13)
    })
    .await;
    assert!(std::fs::read_to_string(&cfg_file).unwrap().contains("until restart"));
    assert_eq!(client.default_duration(), "until restart");

    // An unsupported process monitor method (audit) is a warning: the
    // configuration is still applied and saved, also when the method is
    // left unchanged. (So is "ebpf" when its probes cannot be loaded, as
    // without root.)
    let change_config = |id: u64, find: &str, replace: &str| pb::Notification {
        id,
        r#type: pb::Action::ChangeConfig as i32,
        data: std::fs::read_to_string(&cfg_file).unwrap().replace(find, replace),
        ..Default::default()
    };
    for (id, find, replace) in [(16, "\"proc\"", "\"audit\""), (17, "\"until restart\"", "\"once\"")] {
        tx.send(Ok(change_config(id, find, replace))).await.unwrap();
        wait_for("change config reply", || {
            ui.state.lock().unwrap().replies.iter().any(|r| r.id == id)
        })
        .await;
        let ok = ui
            .state
            .lock()
            .unwrap()
            .replies
            .iter()
            .any(|r| r.id == id && r.code == pb::NotificationReplyCode::Ok as i32);
        assert!(ok, "CHANGE_CONFIG {id} refused");
    }
    let saved = std::fs::read_to_string(&cfg_file).unwrap();
    assert!(saved.contains("\"audit\"") && saved.contains("\"once\""), "{saved}");
    assert_eq!(client.default_duration(), "once");

    // A GUI cannot move the files the daemon writes: refused, not saved.
    let elsewhere = dir.path().join("elsewhere");
    let moved = |id: u64, key: &str, path: &str| {
        let mut cfg: serde_json::Value = serde_json::from_str(&saved).unwrap();
        let (section, key) = key.split_once('.').unwrap();
        cfg[section][key] = path.into();
        cfg["DefaultDuration"] = "always".into();
        pb::Notification {
            id,
            r#type: pb::Action::ChangeConfig as i32,
            data: cfg.to_string(),
            ..Default::default()
        }
    };
    for (id, key, path) in [
        (18, "Rules.Path", elsewhere.to_str().unwrap()),
        (19, "Server.LogFile", elsewhere.join("ld.so.preload").to_str().unwrap()),
    ] {
        tx.send(Ok(moved(id, key, path))).await.unwrap();
        wait_for("change config reply", || {
            ui.state.lock().unwrap().replies.iter().any(|r| r.id == id)
        })
        .await;
        let s = ui.state.lock().unwrap();
        let r = s.replies.iter().find(|r| r.id == id).unwrap();
        assert_eq!(r.code, pb::NotificationReplyCode::Error as i32, "{key} moved");
        assert!(r.data.contains(key), "{}", r.data);
    }
    assert_eq!(std::fs::read_to_string(&cfg_file).unwrap(), saved);
    assert_eq!(client.default_duration(), "once");
    assert!(!elsewhere.exists());
    // The GUI has the configurations it sent: saving them does not subscribe
    // again (an OpenSnitch GUI would re-add the node each time). An edit of
    // the file does, once, so the GUI edits a current copy.
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(ui.state.lock().unwrap().subscriptions, 1);
    std::fs::write(&cfg_file, saved.replace("\"once\"", "\"always\"")).unwrap();
    wait_for("subscription with the edited file", || {
        let s = ui.state.lock().unwrap();
        s.subscribed.as_ref().is_some_and(|c| c.config.contains("\"always\""))
    })
    .await;
    std::fs::set_permissions(&cfg_file, std::os::unix::fs::PermissionsExt::from_mode(0o600)).unwrap();
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(ui.state.lock().unwrap().subscriptions, 2);
    wait_for("monitor method warning", || {
        ui.state.lock().unwrap().alerts.iter().any(|a| match &a.data {
            Some(pb::alert::Data::Text(t)) => t.contains("audit"),
            _ => false,
        })
    })
    .await;

    // Tasks: node-monitor results stream back as replies to the TASK_START id.
    let task = r#"{"name":"node-monitor","data":{"node":"unix:/local","interval":"1s"}}"#;
    tx.send(Ok(pb::Notification {
        id: 14,
        r#type: pb::Action::TaskStart as i32,
        data: task.into(),
        ..Default::default()
    }))
    .await
    .unwrap();
    wait_for("node-monitor results", || {
        ui.state
            .lock()
            .unwrap()
            .replies
            .iter()
            .filter(|r| r.id == 14 && r.data.contains("Totalram"))
            .count()
            >= 2
    })
    .await;
    assert!(client.tasks.has_task("node-monitor-unix:/local"));
    tx.send(Ok(pb::Notification {
        id: 15,
        r#type: pb::Action::TaskStop as i32,
        data: task.into(),
        ..Default::default()
    }))
    .await
    .unwrap();
    wait_for("task stopped", || !client.tasks.has_task("node-monitor-unix:/local")).await;

    client.close();
}

/// A configuration change reloads the rules only when their directory
/// changes: not for a configuration without "Rules" (as OpenSnitch's before
/// 1.6), which would drop the temporary rules the user answered each time.
/// The command line's directory stays over the configuration's.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn config_changes_keep_the_rules() {
    let dir = tempfile::tempdir().unwrap();
    let rules_dir = dir.path().join("rules");
    std::fs::create_dir(&rules_dir).unwrap();
    let file_rule: Rule = serde_json::from_value(serde_json::json!({
        "name": "001-from-file", "enabled": true, "action": "deny", "duration": "always",
        "operator": {"type": "simple", "operand": "dest.port", "data": "23", "sensitive": false},
    }))
    .unwrap();
    Loader::save(&file_rule, &rules_dir.join("001-from-file.json")).unwrap();
    let cfg_file = dir.path().join("default-config.json");
    let config = |duration: &str| {
        serde_json::json!({
            "Server": {"Address": ""},
            "DefaultAction": "allow",
            "DefaultDuration": duration,
            "ProcMonitorMethod": "proc",
            "LogLevel": 3,
            "Firewall": "none",
        })
        .to_string()
    };
    std::fs::write(&cfg_file, config("once")).unwrap();

    let rules = Loader::new(false);
    let loggers = Arc::new(LoggerManager::new());
    let stats = Arc::new(Statistics::new(rules.clone(), loggers.clone()));
    let handle = tokio::runtime::Handle::current();
    let start = StartOptions {
        rules_path: rules_dir.to_str().unwrap().into(),
        ..Default::default()
    };
    let client = {
        let rules = rules.clone();
        let cfg = cfg_file.to_str().unwrap().to_string();
        tokio::task::spawn_blocking(move || Client::new(handle, "", start, &cfg, stats, rules, loggers))
            .await
            .unwrap()
    };
    let rules_path = std::fs::canonicalize(&rules_dir).unwrap();
    assert_eq!(rules.path(), rules_path.to_str().unwrap());
    let mut answered = file_rule.clone();
    answered.name = "002-answered".into();
    answered.duration = "until restart".into();
    rules.replace(answered, false).unwrap();
    let names = || rules.get_all().iter().map(|r| r.name.clone()).collect::<Vec<_>>();
    assert_eq!(names(), ["001-from-file", "002-answered"]);
    // (seen only if the directory is read again: no live reload here)
    let mut unseen = file_rule.clone();
    unseen.name = "003-unseen".into();
    Loader::save(&unseen, &rules_dir.join("003-unseen.json")).unwrap();

    // from the GUI, and from the file
    let (cfg, _) = Config::load(cfg_file.to_str().unwrap()).unwrap();
    client.apply_configuration(true, cfg).unwrap();
    std::fs::write(&cfg_file, config("until restart")).unwrap();
    wait_for("the edited configuration", || {
        client.default_duration() == "until restart"
    })
    .await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(names(), ["001-from-file", "002-answered"]);
    assert_eq!(rules.path(), rules_path.to_str().unwrap());

    // another directory in the configuration: the command line's stays
    let other = dir.path().join("other");
    std::fs::create_dir(&other).unwrap();
    let mut cfg: serde_json::Value = serde_json::from_str(&config("once")).unwrap();
    cfg["Rules"] = serde_json::json!({"Path": other.to_str().unwrap()});
    std::fs::write(&cfg_file, cfg.to_string()).unwrap();
    wait_for("the edited configuration", || client.default_duration() == "once").await;
    assert_eq!(names(), ["001-from-file", "002-answered"]);
    assert_eq!(rules.path(), rules_path.to_str().unwrap());

    client.close();
}

/// A GUI the daemon drops (here: the configuration moves the GUI elsewhere;
/// or no longer trusts its user, or wants another certificate) loses
/// control at once: no notification on its stream, still open, applies,
/// nor its answer to a question asked before.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_dropped_gui_loses_control() {
    let dir = tempfile::tempdir().unwrap();
    let sock = dir.path().join("ui.sock");
    let rules_dir = dir.path().join("rules");
    std::fs::create_dir(&rules_dir).unwrap();
    let cfg_file = dir.path().join("default-config.json");
    std::fs::write(&cfg_file, gui_config(&sock, &rules_dir)).unwrap();
    let ui = FakeUi::default();
    *ui.ask_delay.lock().unwrap() = Duration::from_secs(1);
    serve(&ui, &sock);
    let (client, rules) = start_client(&cfg_file).await;
    client.connect();
    wait_for("connected", || client.connected()).await;
    wait_for("notification stream", || ui.to_daemon.lock().unwrap().is_some()).await;
    let tx = ui.to_daemon.lock().unwrap().clone().unwrap();
    tx.send(Ok(change_rule(1, "000-while-connected"))).await.unwrap();
    wait_for("a rule from the GUI", || rules.get("000-while-connected").is_some()).await;

    let c = client.clone();
    let answer = tokio::task::spawn_blocking(move || c.ask(&curl_connection()));
    wait_for("the question", || !ui.state.lock().unwrap().asked.is_empty()).await;
    let moved = Config::parse(&gui_config(&dir.path().join("elsewhere.sock"), &rules_dir)).unwrap();
    client.apply_configuration(true, moved).unwrap();
    assert!(!client.connected());
    for id in 2..=4 {
        let _ = tx.send(Ok(change_rule(id, "000-after"))).await;
        tokio::time::sleep(Duration::from_millis(300)).await;
    }
    assert!(answer.await.unwrap().is_none(), "the answer of a GUI dropped");
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(rules.get("000-after").is_none());
    assert!(!rules_dir.join("000-after.json").exists());
    assert!(ui.state.lock().unwrap().replies.iter().all(|r| r.id < 2));
    client.close();
}

/// The configuration moves the GUI while the daemon is dialling it (the old
/// GUI is slow to answer): the daemon ends at the new address, not at the
/// one dialled with the previous settings.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_gui_moved_while_dialled() {
    let dir = tempfile::tempdir().unwrap();
    let (old_sock, new_sock) = (dir.path().join("old.sock"), dir.path().join("new.sock"));
    let rules_dir = dir.path().join("rules");
    std::fs::create_dir(&rules_dir).unwrap();
    let cfg_file = dir.path().join("default-config.json");
    std::fs::write(&cfg_file, gui_config(&old_sock, &rules_dir)).unwrap();
    let (old_gui, new_gui) = (FakeUi::default(), FakeUi::default());
    *old_gui.ping_delay.lock().unwrap() = Duration::from_millis(800);
    serve(&old_gui, &old_sock);
    serve(&new_gui, &new_sock);
    let (client, _rules) = start_client(&cfg_file).await;
    client.connect();
    wait_for("the old GUI dialled", || old_gui.state.lock().unwrap().pings > 0).await;
    let moved = Config::parse(&gui_config(&new_sock, &rules_dir)).unwrap();
    client.apply_configuration(true, moved).unwrap();
    wait_for("the new GUI", || new_gui.state.lock().unwrap().subscriptions == 1).await;
    tokio::time::sleep(Duration::from_millis(1500)).await;
    assert!(client.connected());
    assert_eq!(old_gui.state.lock().unwrap().subscriptions, 0);
    assert_eq!(new_gui.state.lock().unwrap().subscriptions, 1);
    client.close();
}

/// The configuration moves the GUI, with other settings (TLS, which that
/// GUI does not speak), and a step of the change is slow (here: the tasks
/// file is a pipe, read once written to). The new address is never dialled
/// with the previous settings: not during the change, nor after.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_gui_moved_with_other_settings() {
    let dir = tempfile::tempdir().unwrap();
    let (old_sock, new_sock) = (dir.path().join("old.sock"), dir.path().join("new.sock"));
    let rules_dir = dir.path().join("rules");
    std::fs::create_dir(&rules_dir).unwrap();
    let cfg_file = dir.path().join("default-config.json");
    std::fs::write(&cfg_file, gui_config(&old_sock, &rules_dir)).unwrap();
    let new_gui = FakeUi::default();
    serve(&new_gui, &new_sock);
    let (client, _rules) = start_client(&cfg_file).await;
    client.connect();

    let tasks = dir.path().join("tasks.json");
    let path = std::ffi::CString::new(tasks.to_str().unwrap()).unwrap();
    // SAFETY: a valid C string.
    assert_eq!(unsafe { libc::mkfifo(path.as_ptr(), 0o600) }, 0);
    let mut moved: serde_json::Value = serde_json::from_str(&gui_config(&new_sock, &rules_dir)).unwrap();
    moved["Server"]["Authentication"] = serde_json::json!({
        "Type": "tls-simple",
        "TLSOptions": {"CACert": dir.path().join("ca.pem").to_str().unwrap()},
    });
    moved["Tasks"] = serde_json::json!({"ConfigPath": tasks.to_str().unwrap()});
    let moved = Config::parse(&moved.to_string()).unwrap();
    let c = client.clone();
    let change = tokio::task::spawn_blocking(move || c.apply_configuration(true, moved));
    // (the daemon dials every second)
    tokio::time::sleep(Duration::from_millis(2500)).await;
    let during = new_gui.state.lock().unwrap().subscriptions;
    let t = tasks.clone();
    tokio::task::spawn_blocking(move || std::fs::write(t, "[]"))
        .await
        .unwrap()
        .unwrap();
    let _ = change.await.unwrap();
    assert_eq!(during, 0, "dialled during the change, with the previous settings");
    tokio::time::sleep(Duration::from_millis(1500)).await;
    assert_eq!(new_gui.state.lock().unwrap().subscriptions, 0);
    assert!(!client.connected());
    client.close();
}
