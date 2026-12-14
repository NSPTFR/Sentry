//! Subscription and the bidirectional notifications stream.

use super::Client;
use crate::config::Config;
use crate::rule::{Rule, ALWAYS};
use crate::{firewall, tasks};
use pb::Action;
use sentry_proto::protocol as pb;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::mpsc;
use tokio_stream::wrappers::ReceiverStream;
use tokio_stream::StreamExt;

type Replies = mpsc::Sender<pb::NotificationReply>;

fn reply(id: u64, data: String, err: Option<String>) -> pb::NotificationReply {
    match err {
        Some(e) => pb::NotificationReply {
            id,
            code: pb::NotificationReplyCode::Error as i32,
            data: e,
        },
        None => pb::NotificationReply {
            id,
            code: pb::NotificationReplyCode::Ok as i32,
            data,
        },
    }
}

async fn send(tx: &Replies, id: u64, err: Option<String>) {
    let _ = tx.send(reply(id, String::new(), err)).await;
}

/// The files the daemon writes as root stay where its configuration file
/// puts them: a GUI (any program of a user trusted to be one) cannot move
/// them, it would write anywhere (a rule in /etc/cron.d, a log line in
/// /etc/ld.so.preload). It may send the log to the standard output, or to
/// a .log file of /var/log (not wtmp, lastlog...).
fn gui_may_change(old: &Config, new: &Config, config_file: &str) -> Result<(), String> {
    let log_file = &new.server.log_file;
    let refused = if new.rules.path != old.rules.path {
        Some(("Rules.Path", &new.rules.path))
    } else if new.fw_options.config_path != old.fw_options.config_path {
        Some(("FwOptions.ConfigPath", &new.fw_options.config_path))
    } else if *log_file != old.server.log_file && !log_file_for_gui(log_file) {
        Some(("Server.LogFile", log_file))
    } else {
        None
    };
    match refused {
        Some((key, path)) => Err(format!(
            "{key} cannot be set to {path:?} from a GUI{}: edit {config_file} for that",
            if key == "Server.LogFile" {
                " (but to /dev/stdout or a .log file of /var/log)"
            } else {
                ""
            }
        )),
        None => Ok(()),
    }
}

/// A wrong systemd-resolved setting is refused before anything is applied
/// or saved: otherwise only sentryd-dns.service would find it, later.
fn resolved_settings(old: &Config, new: &Config) -> Result<(), String> {
    let r = &new.dns.resolved;
    if r.manage && *r != old.dns.resolved {
        crate::dns::manage::drop_in(r, new.dns.redirect_ipv6())?;
    }
    Ok(())
}

fn log_file_for_gui(path: &str) -> bool {
    path.is_empty()
        || path == crate::log::STDOUT_FILE
        || path
            .strip_prefix("/var/log/")
            .is_some_and(|name| name.ends_with(".log") && !name.contains('/') && !name.starts_with('.'))
}

impl Client {
    pub(super) fn current_generation(&self) -> u64 {
        *self.generation.lock()
    }

    pub(super) async fn subscribe(self: Arc<Self>, generation: u64) {
        // (the connection it was started for, not a later one: the
        // notifications of a stream of an older generation are ignored)
        let client = {
            let g = self.generation.lock();
            if *g != generation {
                return;
            }
            self.grpc()
        };
        let Some(client) = client else { return };
        if let Err(e) = self.clone().send_client_config(client.clone()).await {
            crate::error!("Subscribing to GUI {}", e);
            self.disconnect();
            return;
        }
        self.listen_for_notifications(client, generation).await;
    }

    /// Subscribe(): sends our configuration, rules and firewall to the GUI,
    /// and takes its default action from the reply.
    async fn send_client_config(
        self: Arc<Self>,
        mut client: pb::ui_client::UiClient<tonic::transport::Channel>,
    ) -> Result<(), Box<tonic::Status>> {
        let cfg = {
            let me = self.clone();
            tokio::task::spawn_blocking(move || me.client_config())
                .await
                .unwrap_or_default()
        };
        let mut req = tonic::Request::new(cfg);
        req.set_timeout(Duration::from_secs(10));
        let r = client.subscribe(req).await.map_err(Box::new)?;
        if let Ok(gui) = Config::parse(&r.get_ref().config) {
            if !gui.default_action.is_empty() {
                self.defaults.write().connected_action = gui.default_action;
            }
        }
        Ok(())
    }

    /// Subscribes again on the open connection, so that the GUI's copy of
    /// the configuration file is current (e.g. after it was edited). Unlike
    /// a reconnection, it does not open another notifications stream.
    pub(super) fn resubscribe(&self) {
        if !self.connected() {
            return;
        }
        let Some(client) = self.grpc() else { return };
        let me = self.arc();
        self.rt.spawn(async move {
            if let Err(e) = me.send_client_config(client).await {
                crate::warning!("Sending the configuration to the GUI: {}", e);
            }
        });
    }

    async fn listen_for_notifications(
        self: Arc<Self>,
        mut client: pb::ui_client::UiClient<tonic::transport::Channel>,
        generation: u64,
    ) {
        let (tx, rx) = mpsc::channel::<pb::NotificationReply>(64);
        let _ = tx.send(reply(0, String::new(), None)).await;
        let mut stream = match client.notifications(ReceiverStream::new(rx)).await {
            Ok(s) => s.into_inner(),
            Err(e) => {
                crate::error!("establishing notifications channel {}", e);
                return;
            }
        };
        crate::info!("Start receiving notifications");
        // Applied one at a time, in the order the GUI sent them: "change
        // this rule" then "delete it", or two configurations in a row, must
        // not end up the other way around. None once the GUI is dropped (no
        // longer trusted, or moved), though its stream may still be open.
        let (queue, mut queued) = mpsc::channel::<pb::Notification>(64);
        {
            let (me, tx) = (self.clone(), tx.clone());
            tokio::spawn(async move {
                while let Some(ntf) = queued.recv().await {
                    if me.current_generation() != generation {
                        break;
                    }
                    let id = ntf.id;
                    // (a task of its own: a panic costs one notification)
                    let handled = tokio::spawn(me.clone().handle_notification(ntf, tx.clone())).await;
                    if let Err(e) = handled {
                        crate::error!("[notification] {} not handled: {}", id, e);
                        send(&tx, id, Some(format!("internal error: {e}"))).await;
                    }
                }
            });
        }
        let mut shutdown = self.shutdown.subscribe();
        loop {
            let msg = tokio::select! {
                m = stream.next() => m,
                _ = shutdown.changed() => break,
                _ = tokio::time::sleep(Duration::from_secs(2)) => {
                    if self.current_generation() != generation {
                        break;
                    }
                    continue;
                }
            };
            match msg {
                None => {
                    crate::warning!("notification channel closed by the server");
                    break;
                }
                Some(Err(e)) => {
                    crate::error!("getting notifications: {}", e);
                    break;
                }
                Some(Ok(ntf)) => {
                    if self.current_generation() != generation {
                        crate::debug!("[notification] {} from a GUI disconnected, ignored", ntf.id);
                        break;
                    }
                    if ntf.r#type <= Action::None as i32 {
                        crate::debug!("Server ordered to close notifications");
                        break;
                    }
                    // (a full queue holds the stream back, not the shutdown)
                    tokio::select! {
                        sent = queue.send(ntf) => if sent.is_err() { break },
                        _ = shutdown.changed() => break,
                    }
                }
            }
        }
        crate::info!("Stop receiving notifications");
        if self.current_generation() == generation {
            self.disconnect();
        }
    }

    async fn handle_notification(self: Arc<Self>, ntf: pb::Notification, tx: Replies) {
        let id = ntf.id;
        let action = Action::try_from(ntf.r#type).unwrap_or(Action::None);
        crate::debug!("[notification] {:?}, id: {}", action, id);
        match action {
            Action::TaskStart => self.task_start(ntf, tx).await,
            Action::TaskStop => {
                let res = tasks::parse_notification(&ntf.data).map(|(name, data)| {
                    if let Some(key) = tasks::task_key_for_stop(&name, &data) {
                        self.tasks.remove_task(&key);
                    }
                });
                send(&tx, id, res.err().map(|e| format!("Error stopping task: {e}"))).await;
            }
            Action::ReloadFwRules => {
                crate::info!("[notification] reloading firewall");
                let res = match ntf.sys_firewall {
                    Some(fw) => tokio::task::spawn_blocking(move || firewall::save_configuration(&fw))
                        .await
                        .map_err(|e| anyhow::anyhow!(e))
                        .and_then(|r| r),
                    None => Err(anyhow::anyhow!("Error reloading firewall, invalid rules")),
                };
                send(&tx, id, res.err().map(|e| e.to_string())).await;
            }
            _ => {
                let me = self.clone();
                let err = tokio::task::spawn_blocking(move || me.handle_sync(action, &ntf))
                    .await
                    .unwrap_or_else(|e| Some(e.to_string()));
                send(&tx, id, err).await;
            }
        }
    }

    /// Notifications that only touch local state (may block on disk/fw).
    fn handle_sync(&self, action: Action, ntf: &pb::Notification) -> Option<String> {
        match action {
            Action::ChangeConfig => {
                crate::info!("[notification] Reloading configuration");
                let cfg = match Config::parse(&ntf.data) {
                    Ok(c) => c,
                    Err(e) => return Some(e.to_string()),
                };
                let checked = {
                    let old = self.config.read();
                    gui_may_change(&old, &cfg, &self.config_file).and_then(|()| resolved_settings(&old, &cfg))
                };
                if let Err(e) = checked {
                    crate::warning!("[notification] {}", e);
                    return Some(e);
                }
                if let Err(e) = self.apply_configuration(true, cfg) {
                    return Some(e);
                }
                // the GUI has this text already: saving it does not
                // subscribe again
                self.note_config_sent(&ntf.data);
                crate::config::save(&self.config_file, &ntf.data).err().map(|e| {
                    // the file may not hold it: the next reload resends it
                    self.last_config.lock().clear();
                    e.to_string()
                })
            }
            Action::EnableInterception => {
                crate::info!("[notification] starting interception");
                firewall::enable_interception().err().map(|e| e.to_string())
            }
            Action::DisableInterception => {
                crate::info!("[notification] stopping interception");
                firewall::disable_interception().err().map(|e| e.to_string())
            }
            Action::EnableRule | Action::DisableRule | Action::ChangeRule => {
                let mut err = None;
                for pr in &ntf.rules {
                    let mut r = match Rule::deserialize(pr) {
                        Ok(r) => r,
                        Err(e) => {
                            err = Some(format!("Invalid rule, {e}"));
                            continue;
                        }
                    };
                    match action {
                        Action::EnableRule => r.enabled = true,
                        Action::DisableRule => r.enabled = false,
                        _ => {}
                    }
                    crate::info!("[notification] {:?}: {}", action, r);
                    let save = r.duration == ALWAYS;
                    if let Err(e) = self.rules.replace(r, save) {
                        crate::warning!("[notification] Error changing rule: {}", e);
                        err = Some(e.to_string());
                    }
                }
                err
            }
            Action::DeleteRule => {
                let mut err = None;
                for r in &ntf.rules {
                    crate::info!("[notification] delete rule: {}", r.name);
                    if let Err(e) = self.rules.delete(&r.name) {
                        crate::error!("[notification] Error deleting rule: {}", e);
                        err = Some(e.to_string());
                    }
                }
                err
            }
            Action::LogLevel => match ntf.data.trim().parse::<i32>() {
                Ok(l) => {
                    crate::log::set_log_level(l);
                    None
                }
                Err(e) => Some(format!("invalid log level: {e}")),
            },
            _ => {
                crate::debug!("unhandled notification: {:?}", action);
                None
            }
        }
    }

    /// Starts a task. What it outputs afterwards is forwarded on its own,
    /// without holding back the notifications that follow.
    async fn task_start(&self, ntf: pb::Notification, tx: Replies) {
        let id = ntf.id;
        let started = tasks::parse_notification(&ntf.data)
            .and_then(|(name, data)| tasks::from_notification(&name, &data))
            .and_then(|(key, task)| self.tasks.add_task(key, task, true));
        let mut outputs = match started {
            Ok(rx) => rx,
            Err(e) => {
                crate::error!("TaskStart error: {}, {}", e, ntf.data);
                send(&tx, id, Some(e.to_string())).await;
                return;
            }
        };
        tokio::spawn(async move {
            while let Some(out) = outputs.recv().await {
                let r = match out {
                    tasks::TaskOutput::Data(d) => reply(id, d, None),
                    tasks::TaskOutput::Error(e) => reply(id, String::new(), Some(e)),
                };
                if tx.send(r).await.is_err() {
                    break;
                }
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gui_cannot_move_the_daemons_files() {
        let mut old = Config::default();
        old.rules.path = "/etc/sentryd/rules".into();
        old.fw_options.config_path = "/etc/sentryd/system-fw.json".into();
        old.server.log_file = "/srv/custom/sentryd.log".into();
        let file = "/etc/sentryd/default-config.json";
        let change = |f: &dyn Fn(&mut Config)| {
            let mut new = old.clone();
            f(&mut new);
            gui_may_change(&old, &new, file)
        };
        // the paths as they are (also one a GUI could not choose)
        assert!(change(&|c| c.default_action = "deny".into()).is_ok());
        let e = change(&|c| c.rules.path = "/etc/cron.d".into()).unwrap_err();
        assert!(
            e.starts_with("Rules.Path cannot be set to \"/etc/cron.d\" from a GUI") && e.contains(file),
            "{e}"
        );
        assert!(change(&|c| c.fw_options.config_path = "/etc/profile.d/x.sh".into()).is_err());
        for ok in ["", "/dev/stdout", "/var/log/sentryd.log", "/var/log/firewall.log"] {
            assert!(change(&|c| c.server.log_file = ok.into()).is_ok(), "{ok}");
        }
        for refused in [
            "/etc/ld.so.preload",
            "/var/log/../../etc/ld.so.preload",
            "/var/log/",
            "/var/log/..",
            "/var/log/apt/history.log",
            "/var/log/wtmp",
            "/var/log/.log",
            "/dev/sda",
            "var/log/x.log",
        ] {
            let e = change(&|c| c.server.log_file = refused.into()).unwrap_err();
            assert!(e.contains("/dev/stdout or a .log file of /var/log"), "{refused}: {e}");
        }
    }

    #[test]
    fn wrong_resolved_settings_are_refused() {
        let mut old = Config::default();
        old.dns.resolved.domains = vec!["a b".into()];
        let mut new = old.clone();
        // kept as it is while not managed
        new.dns.resolved.cache = "no".into();
        assert!(resolved_settings(&old, &new).is_ok());
        new.dns.resolved.manage = true;
        let e = resolved_settings(&old, &new).unwrap_err();
        assert!(e.starts_with("DNS.Resolved.Domains: "), "{e}");
        new.dns.resolved.domains = vec!["lan".into()];
        assert!(resolved_settings(&old, &new).is_ok());
        // unchanged: left to the unit, which says it
        old.dns.resolved = new.dns.resolved.clone();
        old.dns.resolved.cache = "x".into();
        new.dns.resolved.cache = "x".into();
        new.log_utc = true;
        assert!(resolved_settings(&old, &new).is_ok());
    }
}
