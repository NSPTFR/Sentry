//! The `UI` gRPC service daemons connect to.

use crate::api::Core;
use crate::bus;
use crate::nodes::node_key;
use sentry_proto::protocol as pb;
use sentry_proto::protocol::ui_server::{Ui, UiServer};
use serde_json::json;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{mpsc, oneshot};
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
                    Err(e) => {
                        eprintln!("notifications stream of {addr}: {e}");
                        if e.code() == tonic::Code::OutOfRange {
                            core.bus.publish(
                                "warning",
                                json!({"title": "Message too large", "body": format!(
                                    "{addr} sent a message larger than the limit and was disconnected. \
                                     Raise the largest message size in Settings, Server. ({})", e.message())}),
                            );
                        }
                        break;
                    }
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
    /// `host:port` with a host name, resolved when the server starts.
    Host(String),
}

/// A DNS host name (labels of letters, digits and dashes), not an IPv4
/// address that failed to parse.
fn is_host_name(h: &str) -> bool {
    !h.is_empty()
        && h.len() <= 253
        && !h.chars().all(|c| c.is_ascii_digit() || c == '.')
        && h.split('.').all(|l| {
            !l.is_empty()
                && l.len() <= 63
                && !l.starts_with('-')
                && !l.ends_with('-')
                && l.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
        })
}

pub fn parse_address(addr: &str) -> anyhow::Result<Listen> {
    let a = addr.trim();
    if let Some(p) = a.strip_prefix("unix-abstract:") {
        return Ok(Listen::Abstract(p.to_string()));
    }
    // Upstream's spelling of an abstract socket (rewritten by its GUI).
    if let Some(p) = a.strip_prefix("unix:@") {
        return Ok(Listen::Abstract(p.to_string()));
    }
    if let Some(p) = a.strip_prefix("unix://").or_else(|| a.strip_prefix("unix:")) {
        return Ok(Listen::Unix(p.to_string()));
    }
    let a = if a.starts_with(':') {
        format!("0.0.0.0{a}")
    } else {
        a.to_string()
    };
    if let Ok(sa) = a.parse() {
        return Ok(Listen::Tcp(sa));
    }
    match a.rsplit_once(':') {
        Some((host, port)) if is_host_name(host) && port.parse::<u16>().is_ok() => Ok(Listen::Host(a)),
        _ => anyhow::bail!(
            "invalid server address {addr}: use unix:///path, unix-abstract:name, IP:port (e.g. 127.0.0.1:50051) or host:port"
        ),
    }
}

/// Whether a TCP address only accepts connections from this computer.
pub fn is_loopback(l: &Listen) -> bool {
    match l {
        Listen::Tcp(sa) => sa.ip().is_loopback(),
        Listen::Host(hp) => hp
            .rsplit_once(':')
            .is_some_and(|(h, _)| h.eq_ignore_ascii_case("localhost")),
        Listen::Unix(_) | Listen::Abstract(_) => true,
    }
}

fn tls_config(core: &Core) -> anyhow::Result<Option<ServerTlsConfig>> {
    let s = core.settings.read().server.clone();
    if s.auth_type.is_empty() || s.auth_type == "simple" {
        return Ok(None);
    }
    let read = |what: &str, p: &str| {
        if p.trim().is_empty() {
            anyhow::bail!("no {what} set for TLS");
        }
        std::fs::read(p.trim()).map_err(|e| anyhow::anyhow!("{what} {p}: {e}"))
    };
    let cert = read("server certificate", &s.server_cert)?;
    let key = read("server key", &s.server_key)?;
    let mut tls = ServerTlsConfig::new().identity(Identity::from_pem(cert, key));
    if s.auth_type == "tls-mutual" {
        tls = tls.client_ca_root(Certificate::from_pem(read("CA certificate", &s.ca_cert)?));
    }
    Ok(Some(tls))
}

/// Accepts unix connections only from root (daemons) and from this user:
/// a socket has no other protection against local users posing as the
/// local daemon (abstract sockets have no permissions at all).
fn trusted_peers(
    listener: tokio::net::UnixListener,
    addr: String,
) -> impl Stream<Item = std::io::Result<tokio::net::UnixStream>> {
    // SAFETY: getuid() cannot fail.
    let me = unsafe { libc::getuid() };
    tokio_stream::wrappers::UnixListenerStream::new(listener).filter(move |conn| match conn {
        Ok(stream) => match stream.peer_cred() {
            Ok(cred) if cred.uid() == 0 || cred.uid() == me => true,
            Ok(cred) => {
                eprintln!(
                    "{addr}: refused a connection from uid {} (only root and uid {me} may connect)",
                    cred.uid()
                );
                false
            }
            Err(e) => {
                eprintln!("{addr}: refused a connection with unknown credentials: {e}");
                false
            }
        },
        Err(_) => true,
    })
}

/// How long accepting waits when the system has nothing left to accept
/// with: the connection stays queued, and accept() would fail again at once.
const ACCEPT_PAUSE: Duration = Duration::from_secs(1);

/// The connections of a listener, whatever accept() fails with. tonic ends
/// its accept loop on the first error it does not know as transient, e.g.
/// EMFILE (no file descriptor left): nothing listens any more, while the
/// server goes on for the daemons that are connected. So no error reaches
/// it:
/// - an error of the connection that was pending is skipped;
/// - a shortage (descriptors, memory) is logged, and accepting goes on
///   after a pause;
/// - an error of the listener itself goes to `failed`, for [`serve`] to end
///   with it: the server is then started again.
///
/// `failed` is dropped with the stream: tonic gave up accepting by itself.
fn keep_accepting<IO>(
    incoming: impl Stream<Item = std::io::Result<IO>>,
    addr: String,
    failed: oneshot::Sender<std::io::Error>,
) -> impl Stream<Item = std::io::Result<IO>> {
    let mut failed = Some(failed);
    incoming
        .then(move |conn| {
            let broken = match &conn {
                // not (or no longer) a listening socket
                Err(e) if matches!(e.raw_os_error(), Some(libc::EBADF | libc::EINVAL | libc::ENOTSOCK)) => {
                    failed.take()
                }
                _ => None,
            };
            let addr = addr.clone();
            async move {
                let e = match conn {
                    Ok(io) => return Some(Ok(io)),
                    Err(e) => e,
                };
                if let Some(failed) = broken {
                    let _ = failed.send(e);
                    return None;
                }
                // accept(2): the network errors of the new connection are
                // reported too, and are to be handled like a retry.
                let pending = matches!(
                    e.raw_os_error(),
                    Some(
                        libc::ECONNABORTED
                            | libc::ECONNRESET
                            | libc::EINTR
                            | libc::EPERM
                            | libc::EPROTO
                            | libc::ETIMEDOUT
                            | libc::ENETDOWN
                            | libc::ENETUNREACH
                            | libc::EHOSTDOWN
                            | libc::EHOSTUNREACH
                            | libc::ENOPROTOOPT
                            | libc::ENONET
                            | libc::EOPNOTSUPP
                    )
                );
                if !pending {
                    eprintln!("{addr}: unable to accept a connection: {e}");
                    tokio::time::sleep(ACCEPT_PAUSE).await;
                }
                None
            }
        })
        .filter_map(|conn| conn)
}

/// Serves `router` on the connections of `incoming` until `shutdown`
/// resolves. Fails as soon as nothing accepts connections any more (see
/// [`keep_accepting`]), also while daemons are connected: tonic would wait
/// for them to leave.
async fn serve_incoming<IO>(
    router: tonic::transport::server::Router,
    incoming: impl Stream<Item = std::io::Result<IO>>,
    addr: &str,
    shutdown: impl std::future::Future<Output = ()>,
) -> anyhow::Result<()>
where
    IO: tokio::io::AsyncRead + tokio::io::AsyncWrite + tonic::transport::server::Connected + Unpin + Send + 'static,
    IO::ConnectInfo: Clone + Send + Sync + 'static,
{
    let (failed, accepting) = oneshot::channel();
    let incoming = keep_accepting(incoming, addr.to_string(), failed);
    tokio::select! {
        biased;
        res = router.serve_with_incoming_shutdown(incoming, shutdown) => Ok(res?),
        end = accepting => Err(match end {
            Ok(e) => anyhow::anyhow!("accepting connections failed: {e}"),
            Err(_) => anyhow::anyhow!("the server stopped accepting connections"),
        }),
    }
}

/// While the server runs: removes its socket file and reports it stopped
/// when dropped, also when the server future itself is dropped (after the
/// restart grace period, or at exit with daemons connected).
struct Listening {
    core: Arc<Core>,
    addr: String,
    /// The socket file and its (device, inode), removed only if unchanged.
    socket: Option<(String, (u64, u64))>,
}

impl Listening {
    fn new(core: &Arc<Core>, addr: &str, socket: Option<&str>) -> Listening {
        use std::os::unix::fs::MetadataExt;
        let socket = socket.and_then(|p| {
            let m = std::fs::symlink_metadata(p).ok()?;
            Some((p.to_string(), (m.dev(), m.ino())))
        });
        core.set_listening(addr, true);
        Listening {
            core: core.clone(),
            addr: addr.to_string(),
            socket,
        }
    }
}

impl Drop for Listening {
    fn drop(&mut self) {
        use std::os::unix::fs::{FileTypeExt, MetadataExt};
        if let Some((path, id)) = &self.socket {
            if std::fs::symlink_metadata(path).is_ok_and(|m| m.file_type().is_socket() && (m.dev(), m.ino()) == *id) {
                let _ = std::fs::remove_file(path);
            }
        }
        self.core.set_listening(&self.addr, false);
    }
}

/// Prepares a unix socket path: removes a stale socket, refuses to steal a
/// live one or to delete anything that isn't a socket.
fn clear_socket_path(path: &str) -> anyhow::Result<()> {
    use std::os::unix::fs::FileTypeExt;
    match std::fs::symlink_metadata(path) {
        Ok(m) if m.file_type().is_socket() => match std::os::unix::net::UnixStream::connect(path) {
            // AddrInUse: the address is busy (see ServerState::busy)
            Ok(_) => Err(std::io::Error::new(
                std::io::ErrorKind::AddrInUse,
                format!("{path} is in use: is another GUI already running?"),
            )
            .into()),
            Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => Err(std::io::Error::new(
                std::io::ErrorKind::AddrInUse,
                format!("{path} belongs to another user: is another user running a GUI?"),
            )
            .into()),
            // A stale socket from a previous run.
            Err(_) => std::fs::remove_file(path).map_err(|e| anyhow::anyhow!("unable to remove {path}: {e}")),
        },
        Ok(_) => anyhow::bail!("{path} exists and is not a socket"),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(anyhow::anyhow!("{path}: {e}")),
    }
}

/// Listens on every address `host_port` resolves to (like upstream's
/// grpc; e.g. both 127.0.0.1 and ::1 for localhost), not just the first.
/// An address another program holds fails it (AddrInUse); one that can't
/// be used here (e.g. IPv6 turned off) is skipped while another binds.
async fn bind_host(host_port: &str) -> anyhow::Result<Vec<tokio::net::TcpListener>> {
    let mut addrs: Vec<std::net::SocketAddr> = Vec::new();
    for a in tokio::net::lookup_host(host_port).await? {
        if !addrs.contains(&a) {
            addrs.push(a);
        }
    }
    let mut listeners = Vec::new();
    let mut error = None;
    for a in addrs {
        match tokio::net::TcpListener::bind(a).await {
            Ok(l) => listeners.push(l),
            Err(e) if e.kind() == std::io::ErrorKind::AddrInUse => {
                return Err(std::io::Error::new(e.kind(), format!("{a}: {e}")).into())
            }
            Err(e) => error = Some(std::io::Error::new(e.kind(), format!("{a}: {e}"))),
        }
    }
    match error {
        Some(e) if listeners.is_empty() => Err(e.into()),
        _ if listeners.is_empty() => anyhow::bail!("{host_port}: no address found"),
        _ => Ok(listeners),
    }
}

/// Serves the UI service until `shutdown` resolves.
pub async fn serve(
    core: Arc<Core>,
    shutdown: impl std::future::Future<Output = ()> + Send + 'static,
) -> anyhow::Result<()> {
    let addr = core.listen_address();
    let max_message = (core.settings.read().server.max_message_mib.clamp(1, 1024) as usize) << 20;
    let svc = UiServer::new(Service { core: core.clone() })
        .max_decoding_message_size(max_message)
        .accept_compressed(CompressionEncoding::Gzip)
        .send_compressed(CompressionEncoding::Gzip);
    // (tonic applies the limit to a compressed message before inflating it)
    let svc = crate::inflate_limit::LimitInflated::new(svc, max_message);
    // Like upstream: ping idle daemons every 5s, drop them after 20s
    // without an answer (a vanished remote daemon is shown offline).
    let mut builder = Server::builder()
        .http2_keepalive_interval(Some(Duration::from_secs(5)))
        .http2_keepalive_timeout(Some(Duration::from_secs(20)));
    // Upstream serves TLS on any address, unix sockets included.
    if let Some(tls) = tls_config(&core)? {
        builder = builder.tls_config(tls)?;
    }
    let router = builder.add_service(svc);
    match parse_address(&addr)? {
        Listen::Unix(path) => {
            use std::os::unix::fs::PermissionsExt;
            clear_socket_path(&path)?;
            let listener = tokio::net::UnixListener::bind(&path)?;
            let _listening = Listening::new(&core, &addr, Some(&path));
            // Only this user may connect. Daemons run as root, which
            // bypasses the mode; peers are also checked on each connection.
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))?;
            serve_incoming(router, trusted_peers(listener, addr.clone()), &addr, shutdown).await?;
        }
        Listen::Abstract(name) => {
            use std::os::linux::net::SocketAddrExt;
            let sa = std::os::unix::net::SocketAddr::from_abstract_name(name.as_bytes())?;
            let std_listener = std::os::unix::net::UnixListener::bind_addr(&sa)?;
            std_listener.set_nonblocking(true)?;
            let listener = tokio::net::UnixListener::from_std(std_listener)?;
            let _listening = Listening::new(&core, &addr, None);
            serve_incoming(router, trusted_peers(listener, addr.clone()), &addr, shutdown).await?;
        }
        Listen::Tcp(sa) => {
            let listener = tokio::net::TcpListener::bind(sa).await?;
            let _listening = Listening::new(&core, &addr, None);
            let incoming = tokio_stream::wrappers::TcpListenerStream::new(listener);
            serve_incoming(router, incoming, &addr, shutdown).await?;
        }
        Listen::Host(host_port) => {
            let mut incoming = tokio_stream::StreamMap::new();
            for (i, l) in bind_host(&host_port).await?.into_iter().enumerate() {
                incoming.insert(i, tokio_stream::wrappers::TcpListenerStream::new(l));
            }
            let _listening = Listening::new(&core, &addr, None);
            serve_incoming(router, incoming.map(|(_, conn)| conn), &addr, shutdown).await?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Accept errors never reach tonic (which would stop accepting): the
    /// connections after them are served, and an error of the listener is
    /// reported.
    #[tokio::test]
    async fn accept_errors_do_not_end_the_listener() {
        let os = std::io::Error::from_raw_os_error;
        let (failed, mut accepting) = oneshot::channel();
        let conns = tokio_stream::iter(vec![
            Ok(1),
            Err(os(libc::ECONNABORTED)),
            Ok(2),
            Err(os(libc::EMFILE)),
            Ok(3),
            Err(os(libc::EINVAL)),
            Ok(4),
        ]);
        let incoming = keep_accepting(conns, "test".into(), failed).map(|conn| conn.unwrap());
        let mut incoming = std::pin::pin!(incoming);
        let start = std::time::Instant::now();
        assert_eq!(incoming.next().await, Some(1));
        assert_eq!(incoming.next().await, Some(2));
        assert!(start.elapsed() < ACCEPT_PAUSE);
        // out of descriptors: later
        assert_eq!(incoming.next().await, Some(3));
        assert!(start.elapsed() >= ACCEPT_PAUSE);
        // the listener is broken: reported, for the server to end
        assert!(accepting.try_recv().is_err());
        assert_eq!(incoming.next().await, Some(4));
        assert_eq!(accepting.try_recv().unwrap().raw_os_error(), Some(libc::EINVAL));
        assert_eq!(incoming.next().await, None);
    }

    #[tokio::test]
    async fn host_names_listen_on_every_address() {
        let port = std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let host = format!("localhost:{port}");
        let resolved: Vec<_> = tokio::net::lookup_host(host.as_str()).await.unwrap().collect();
        let listeners = bind_host(&host).await.unwrap();
        assert!(!listeners.is_empty());
        for l in &listeners {
            let a = l.local_addr().unwrap();
            assert!(resolved.contains(&a), "{a} {resolved:?}");
        }
        // every IPv4 address resolved is listened on
        for a in resolved.iter().filter(|a| a.is_ipv4()) {
            assert!(listeners.iter().any(|l| l.local_addr().unwrap() == *a), "{a}");
        }
        drop(listeners);
        // another program holding one of them: busy
        let _other = std::net::TcpListener::bind(("127.0.0.1", port)).unwrap();
        let e = bind_host(&host).await.unwrap_err();
        assert!(
            e.chain().any(|c| c
                .downcast_ref::<std::io::Error>()
                .is_some_and(|io| io.kind() == std::io::ErrorKind::AddrInUse)),
            "{e}"
        );
    }

    #[test]
    fn addresses() {
        assert!(
            matches!(parse_address("unix:///tmp/sentry-ui.sock").unwrap(), Listen::Unix(p) if p == "/tmp/sentry-ui.sock")
        );
        assert!(matches!(parse_address("unix-abstract:sentry-ui").unwrap(), Listen::Abstract(p) if p == "sentry-ui"));
        assert!(matches!(parse_address("127.0.0.1:50051").unwrap(), Listen::Tcp(_)));
        assert!(matches!(parse_address("[::]:50051").unwrap(), Listen::Tcp(_)));
        assert!(matches!(parse_address(":50051").unwrap(), Listen::Tcp(a) if a.port() == 50051));
        assert!(parse_address("nonsense").is_err());
        // upstream's abstract socket spelling, host names
        assert!(matches!(parse_address("unix:@sentry-ui").unwrap(), Listen::Abstract(p) if p == "sentry-ui"));
        assert!(matches!(parse_address(" localhost:50051").unwrap(), Listen::Host(h) if h == "localhost:50051"));
        assert!(matches!(
            parse_address("gui.example.org:50051").unwrap(),
            Listen::Host(_)
        ));
        for bad in [
            "localhost",
            "localhost:port",
            "1.2.3:50051",
            "-bad-:1",
            "::1:50051",
            "host:99999",
        ] {
            assert!(parse_address(bad).is_err(), "{bad}");
        }
        assert!(is_loopback(&parse_address("127.0.0.1:1").unwrap()));
        assert!(is_loopback(&parse_address("[::1]:1").unwrap()));
        assert!(is_loopback(&parse_address("LocalHost:1").unwrap()));
        assert!(!is_loopback(&parse_address("[::]:1").unwrap()));
        assert!(!is_loopback(&parse_address("gui.lan:1").unwrap()));
    }

    #[test]
    fn socket_paths() {
        use std::os::unix::fs::FileTypeExt;
        let dir = tempfile::tempdir().unwrap();
        // A regular file or a directory is never deleted.
        let file = dir.path().join("notes.txt");
        std::fs::write(&file, "keep me").unwrap();
        let e = clear_socket_path(file.to_str().unwrap()).unwrap_err();
        assert!(e.to_string().contains("not a socket"), "{e}");
        assert_eq!(std::fs::read_to_string(&file).unwrap(), "keep me");
        assert!(clear_socket_path(dir.path().to_str().unwrap()).is_err());
        // A live socket is kept, a stale one removed.
        let sock = dir.path().join("s.sock");
        let live = std::os::unix::net::UnixListener::bind(&sock).unwrap();
        assert!(clear_socket_path(sock.to_str().unwrap())
            .unwrap_err()
            .to_string()
            .contains("in use"));
        drop(live);
        assert!(std::fs::symlink_metadata(&sock).unwrap().file_type().is_socket());
        clear_socket_path(sock.to_str().unwrap()).unwrap();
        assert!(!sock.exists());
        clear_socket_path(sock.to_str().unwrap()).unwrap();
    }
}
