//! Alerts sent to the GUI (errors, warnings, kernel events).

use super::Client;
use sentry_proto::protocol as pb;
use std::collections::VecDeque;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::mpsc;

const MAX_PENDING: usize = 32;

pub enum AlertData {
    Text(String),
    Conn(pb::Connection),
    Proc(pb::Process),
}

pub fn new_alert(
    atype: pb::alert::Type,
    what: pb::alert::What,
    action: pb::alert::Action,
    prio: pb::alert::Priority,
    data: AlertData,
) -> pb::Alert {
    let data = match data {
        AlertData::Text(t) => pb::alert::Data::Text(t),
        AlertData::Conn(c) => pb::alert::Data::Conn(c),
        AlertData::Proc(p) => pb::alert::Data::Proc(p),
    };
    pb::Alert {
        id: crate::core::unix_nanos(),
        r#type: atype as i32,
        action: action as i32,
        priority: prio as i32,
        what: what as i32,
        data: Some(data),
    }
}

async fn dispatch(c: &Client, alert: pb::Alert) {
    let Some(client) = c.grpc() else { return };
    let mut client = client.send_compressed(tonic::codec::CompressionEncoding::Gzip);
    let mut req = tonic::Request::new(alert);
    req.set_timeout(Duration::from_secs(1));
    if let Err(e) = client.post_alert(req).await {
        crate::debug!("error posting alert: {}", e);
    }
}

/// Sends alerts while connected; keeps the latest ones queued otherwise.
pub async fn dispatcher(c: Arc<Client>, mut rx: mpsc::Receiver<pb::Alert>) {
    let mut connected = c.connected_tx.subscribe();
    let mut pending: VecDeque<pb::Alert> = VecDeque::new();
    loop {
        tokio::select! {
            alert = rx.recv() => {
                let Some(alert) = alert else { break };
                if c.connected() {
                    dispatch(&c, alert).await;
                } else {
                    if pending.len() >= MAX_PENDING {
                        pending.pop_front();
                    }
                    pending.push_back(alert);
                }
            }
            changed = connected.changed() => {
                if changed.is_err() {
                    break;
                }
                if *connected.borrow_and_update() {
                    crate::important!("UI connected, dispatching queued alerts: {}", pending.len());
                    while let Some(a) = pending.pop_front() {
                        dispatch(&c, a).await;
                    }
                }
            }
        }
    }
}
