//! The `UI` gRPC service daemons connect to.

use crate::api::Core;
use crate::bus;
use crate::nodes::node_key;
use sentry_proto::protocol as pb;
use sentry_proto::protocol::ui_server::{Ui, UiServer};
use serde_json::json;
use std::pin::Pin;
use std::sync::Arc;
use tokio::sync::mpsc;
use tokio_stream::wrappers::ReceiverStream;
use tokio_stream::{Stream, StreamExt};
use tonic::codec::CompressionEncoding;
use tonic::transport::{Certificate, Identity, Server, ServerTlsConfig};
use tonic::{Request, Response, Status, Streaming};

pub struct Service {
    core: Arc<Core>,
}

fn peer<T>(req: &Request<T>) -> String {
    node_key(req.remote_addr())
}

#[tonic::async_trait]
impl Ui for Service {
    async fn ping(&self, req: Request<pb::PingRequest>) -> Result<Response<pb::PingReply>, Status> {
        let addr = peer(&req);
        let r = req.into_inner();
        self.core.on_ping(&addr, r.stats);
        Ok(Response::new(pb::PingReply { id: r.id }))
    }

    async fn ask_rule(&self, req: Request<pb::Connection>) -> Result<Response<pb::Rule>, Status> {
        let addr = peer(&req);
        let rule = self.core.prompts.ask(&addr, req.into_inner()).await;
        Ok(Response::new(rule))
    }

    async fn subscribe(&self, req: Request<pb::ClientConfig>) -> Result<Response<pb::ClientConfig>, Status> {
        let addr = peer(&req);
        let cfg = req.into_inner();
        Ok(Response::new(self.core.on_subscribe(&addr, cfg)))
    }

    type NotificationsStream = Pin<Box<dyn Stream<Item = Result<pb::Notification, Status>> + Send>>;

    async fn notifications(
        &self,
        req: Request<Streaming<pb::NotificationReply>>,
    ) -> Result<Response<Self::NotificationsStream>, Status> {
        let addr = peer(&req);
        let mut incoming = req.into_inner();
        let (tx, rx) = mpsc::channel(64);
        self.core.nodes.set_notifier(&addr, Some(tx.clone()));
        self.core
            .bus
            .publish(bus::TOPIC_STATUS, json!({"node": addr, "event": "connected"}));
        let core = self.core.clone();
        tokio::spawn(async move {
            while let Some(msg) = incoming.next().await {
                match msg {
                    Ok(reply) => core.nodes.on_reply(&addr, reply),
                    Err(_) => break,
                }
            }
            // Only forget the stream if it wasn't replaced by a newer one.
            if core.nodes.drop_notifier(&addr, &tx) {
                core.bus
                    .publish(bus::TOPIC_STATUS, json!({"node": addr, "event": "disconnected"}));
            }
        });
        Ok(Response::new(Box::pin(ReceiverStream::new(rx))))
    }

    async fn post_alert(&self, req: Request<pb::Alert>) -> Result<Response<pb::MsgResponse>, Status> {
        let addr = peer(&req);
        let alert = req.into_inner();
        let id = alert.id;
        self.core.on_alert(&addr, alert);
        Ok(Response::new(pb::MsgResponse { id }))
    }
}

pub enum Listen {
    Unix(String),
    Abstract(String),
    Tcp(std::net::SocketAddr),
}

pub fn parse_address(addr: &str) -> anyhow::Result<Listen> {
    if let Some(p) = addr.strip_prefix("unix-abstract:") {
        return Ok(Listen::Abstract(p.to_string()));
    }
    if let Some(p) = addr.strip_prefix("unix://").or_else(|| addr.strip_prefix("unix:")) {
        return Ok(Listen::Unix(p.to_string()));
    }
    let a = addr.trim();
    let a = if a.starts_with(':') {
        format!("0.0.0.0{a}")
    } else {
        a.to_string()
    };
    Ok(Listen::Tcp(
        a.parse()
            .map_err(|e| anyhow::anyhow!("invalid server address {addr}: {e}"))?,
    ))
}

fn tls_config(core: &Core) -> anyhow::Result<Option<ServerTlsConfig>> {
    let s = core.settings.read().server.clone();
    if s.auth_type.is_empty() || s.auth_type == "simple" {
        return Ok(None);
    }
    let cert = std::fs::read(&s.server_cert)?;
    let key = std::fs::read(&s.server_key)?;
    let mut tls = ServerTlsConfig::new().identity(Identity::from_pem(cert, key));
    if s.auth_type == "tls-mutual" {
        tls = tls.client_ca_root(Certificate::from_pem(std::fs::read(&s.ca_cert)?));
    }
    Ok(Some(tls))
}

/// Serves the UI service until `shutdown` resolves.
pub async fn serve(
    core: Arc<Core>,
    shutdown: impl std::future::Future<Output = ()> + Send + 'static,
) -> anyhow::Result<()> {
    let addr = core.settings.read().server.address.clone();
    let svc = UiServer::new(Service { core: core.clone() })
        .accept_compressed(CompressionEncoding::Gzip)
        .send_compressed(CompressionEncoding::Gzip);
    let mut builder = Server::builder();
    match parse_address(&addr)? {
        Listen::Unix(path) => {
            if std::path::Path::new(&path).exists() {
                // A stale socket from a previous run; refuse to steal a live one.
                if std::os::unix::net::UnixStream::connect(&path).is_ok() {
                    anyhow::bail!("{path} is in use: is another GUI already running?");
                }
                std::fs::remove_file(&path)?;
            }
            let listener = tokio::net::UnixListener::bind(&path)?;
            use std::os::unix::fs::PermissionsExt;
            // Daemons run as root; the socket is owned by the GUI user.
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o666))?;
            core.set_listening(&addr, true);
            let res = builder
                .add_service(svc)
                .serve_with_incoming_shutdown(tokio_stream::wrappers::UnixListenerStream::new(listener), shutdown)
                .await;
            let _ = std::fs::remove_file(&path);
            core.set_listening(&addr, false);
            res?;
        }
        Listen::Abstract(name) => {
            use std::os::linux::net::SocketAddrExt;
            let sa = std::os::unix::net::SocketAddr::from_abstract_name(name.as_bytes())?;
            let std_listener = std::os::unix::net::UnixListener::bind_addr(&sa)?;
            std_listener.set_nonblocking(true)?;
            let listener = tokio::net::UnixListener::from_std(std_listener)?;
            core.set_listening(&addr, true);
            let res = builder
                .add_service(svc)
                .serve_with_incoming_shutdown(tokio_stream::wrappers::UnixListenerStream::new(listener), shutdown)
                .await;
            core.set_listening(&addr, false);
            res?;
        }
        Listen::Tcp(sa) => {
            if let Some(tls) = tls_config(&core)? {
                builder = builder.tls_config(tls)?;
            }
            let listener = tokio::net::TcpListener::bind(sa).await?;
            core.set_listening(&addr, true);
            let res = builder
                .add_service(svc)
                .serve_with_incoming_shutdown(tokio_stream::wrappers::TcpListenerStream::new(listener), shutdown)
                .await;
            core.set_listening(&addr, false);
            res?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn addresses() {
        assert!(matches!(parse_address("unix:///tmp/osui.sock").unwrap(), Listen::Unix(p) if p == "/tmp/osui.sock"));
        assert!(matches!(parse_address("unix-abstract:osui").unwrap(), Listen::Abstract(p) if p == "osui"));
        assert!(matches!(parse_address("127.0.0.1:50051").unwrap(), Listen::Tcp(_)));
        assert!(matches!(parse_address("[::]:50051").unwrap(), Listen::Tcp(_)));
        assert!(matches!(parse_address(":50051").unwrap(), Listen::Tcp(a) if a.port() == 50051));
        assert!(parse_address("nonsense").is_err());
    }
}
