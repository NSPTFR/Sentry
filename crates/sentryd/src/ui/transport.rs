//! Builds the gRPC channel to the GUI: `unix:///path`, `unix-abstract:name`
//! (also upstream's `unix:@name`) or `host:port`, optionally over TLS. On a
//! local socket (unix, abstract, or TCP to this machine), the user that
//! listens must be trusted (see [`super::trust`]).

use super::trust::Trust;
use crate::config::ServerAuth;
use hyper_util::rt::TokioIo;
use std::net::SocketAddr;
use std::time::Duration;
use tonic::transport::{Certificate, Channel, ClientTlsConfig, Endpoint, Identity, Uri};

pub const AUTH_SIMPLE: &str = "simple";
pub const AUTH_TLS_SIMPLE: &str = "tls-simple";
pub const AUTH_TLS_MUTUAL: &str = "tls-mutual";

#[derive(Debug, PartialEq, Eq)]
pub enum Address {
    Unix(String),
    Abstract(String),
    Tcp(String),
}

pub fn parse_address(addr: &str) -> Address {
    if let Some(p) = addr.strip_prefix("unix-abstract:") {
        Address::Abstract(p.to_string())
    } else if let Some(p) = addr.strip_prefix("unix:@") {
        // Go (upstream's daemon) dials a leading '@' as an abstract socket
        Address::Abstract(p.to_string())
    } else if let Some(p) = addr.strip_prefix("unix://") {
        Address::Unix(p.to_string())
    } else if let Some(p) = addr.strip_prefix("unix:") {
        Address::Unix(p.to_string())
    } else {
        Address::Tcp(addr.to_string())
    }
}

fn tls_config(auth: &ServerAuth) -> anyhow::Result<Option<ClientTlsConfig>> {
    if auth.auth_type.is_empty() || auth.auth_type == AUTH_SIMPLE {
        return Ok(None);
    }
    let o = &auth.tls_options;
    let mut tls = ClientTlsConfig::new();
    for pem in [&o.ca_cert, &o.server_cert].into_iter().filter(|p| !p.is_empty()) {
        match std::fs::read(pem) {
            Ok(data) => tls = tls.ca_certificate(Certificate::from_pem(data)),
            Err(e) => crate::warning!("reading UI auth certificate ({}): {}", pem, e),
        }
    }
    if o.skip_verify {
        crate::warning!("UI auth: SkipVerify is not supported, the server certificate will be verified");
    }
    if auth.auth_type == AUTH_TLS_MUTUAL {
        let cert = std::fs::read(&o.client_cert)?;
        let key = std::fs::read(&o.client_key)?;
        tls = tls.identity(Identity::from_pem(cert, key));
    }
    Ok(Some(tls))
}

/// The GUI's address is served by a user the daemon does not trust.
#[derive(Debug)]
pub struct Untrusted {
    pub address: String,
    /// None when the owner of a local TCP socket could not be found.
    pub uid: Option<u32>,
    pub trusted: String,
}

impl std::fmt::Display for Untrusted {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.uid {
            Some(uid) => write!(
                f,
                "not connecting to the GUI on {}: uid {uid} listens there, and only {} are trusted. \
                 If that GUI is yours, add {uid} to \"AllowedUIDs\" in the \"Server\" section of the configuration",
                self.address, self.trusted
            ),
            None => write!(
                f,
                "not connecting to the GUI on {}: the user that listens there is unknown",
                self.address
            ),
        }
    }
}

impl std::error::Error for Untrusted {}

impl Untrusted {
    fn error(address: &str, uid: Option<u32>, trust: &Trust) -> std::io::Error {
        std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            Untrusted {
                address: address.to_string(),
                uid,
                trusted: trust.describe(),
            },
        )
    }
}

/// The refusal behind a failed [`connect`], if that is why it failed.
pub fn untrusted(e: &anyhow::Error) -> Option<&Untrusted> {
    e.chain().find_map(|c| {
        c.downcast_ref::<Untrusted>().or_else(|| {
            c.downcast_ref::<std::io::Error>()?
                .get_ref()?
                .downcast_ref::<Untrusted>()
        })
    })
}

fn check_uid(address: &str, uid: Option<u32>, trust: &Trust) -> std::io::Result<()> {
    match uid {
        Some(uid) if trust.trusts(uid) => Ok(()),
        _ => Err(Untrusted::error(address, uid, trust)),
    }
}

/// The user that listens on a unix socket is the one its credentials give.
fn check_unix(stream: &tokio::net::UnixStream, address: &str, trust: &Trust) -> std::io::Result<()> {
    check_uid(address, Some(stream.peer_cred()?.uid()), trust)
}

/// How long the server's end of a local TCP connection may take to show up
/// (the kernel makes it when our ACK arrives, maybe after connect returns).
const SERVER_SOCKET_WAIT: Duration = Duration::from_millis(200);

/// A TCP connection to this machine: the user that listens is the owner of
/// the server's end, once established (from sock_diag, else
/// /proc/net/tcp). Until the listener takes the connection (later with
/// TCP_DEFER_ACCEPT, which any listener may set: when data arrives), that
/// end is a request socket, which sock_diag gives uid 0, root, and
/// /proc/net/tcp the listener's uid.
async fn check_tcp(local: SocketAddr, peer: SocketAddr, address: &str, trust: &Trust) -> std::io::Result<()> {
    use crate::netlink::sock::{self, TCP_ESTABLISHED, TCP_SYN_RECV};
    let started = std::time::Instant::now();
    let uid = loop {
        let (ip, port) = (peer.ip(), peer.port());
        let owner = sock::tcp_owner(&ip, port, &local.ip(), local.port()).or_else(|| {
            crate::netstat::find_entry("tcp", &ip, port, &local.ip(), local.port())
                .filter(|e| e.state == TCP_ESTABLISHED || e.state == TCP_SYN_RECV)
                .and_then(|e| u32::try_from(e.user_id).ok())
        });
        if owner.is_some() || started.elapsed() > SERVER_SOCKET_WAIT {
            break owner;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    };
    check_uid(address, uid, trust)
}

pub async fn connect(address: &str, auth: &ServerAuth, trust: &Trust) -> anyhow::Result<Channel> {
    let tls = tls_config(auth)?;
    let trust = trust.clone();
    let checked_as = address.to_string();
    match parse_address(address) {
        Address::Tcp(hostport) => {
            let scheme = if tls.is_some() { "https" } else { "http" };
            let mut ep = Endpoint::from_shared(format!("{scheme}://{hostport}"))?
                .connect_timeout(Duration::from_secs(3))
                .http2_keep_alive_interval(Duration::from_secs(5))
                .keep_alive_timeout(Duration::from_secs(22))
                .keep_alive_while_idle(true);
            if let Some(tls) = tls {
                ep = ep.tls_config(tls)?;
            }
            let ch = ep
                .connect_with_connector(tower::service_fn(move |_: Uri| {
                    let (hostport, address, trust) = (hostport.clone(), checked_as.clone(), trust.clone());
                    async move {
                        let stream = tokio::net::TcpStream::connect(hostport.as_str()).await?;
                        stream.set_nodelay(true)?;
                        let (local, peer) = (stream.local_addr()?, stream.peer_addr()?);
                        // This machine: a loopback address, or one of its own
                        // (then the source too). A GUI on another machine is
                        // authenticated by TLS, if at all.
                        let (to, from) = (peer.ip().to_canonical(), local.ip().to_canonical());
                        if to.is_loopback() || to == from {
                            check_tcp(local, peer, &address, &trust).await?;
                        }
                        Ok::<_, std::io::Error>(TokioIo::new(stream))
                    }
                }))
                .await?;
            Ok(ch)
        }
        addr => {
            // TLS applies to local sockets too: the server
            // certificate must be valid for "localhost".
            let mut ep = Endpoint::from_static(if tls.is_some() {
                "https://localhost"
            } else {
                "http://[::]:50051"
            })
            .connect_timeout(Duration::from_secs(3));
            if let Some(tls) = tls {
                ep = ep.tls_config(tls)?;
            }
            let ch = ep
                .connect_with_connector(tower::service_fn(move |_: Uri| {
                    let addr = match &addr {
                        Address::Unix(p) => Address::Unix(p.clone()),
                        Address::Abstract(p) => Address::Abstract(p.clone()),
                        Address::Tcp(p) => Address::Tcp(p.clone()),
                    };
                    let (address, trust) = (checked_as.clone(), trust.clone());
                    async move {
                        let stream = match addr {
                            Address::Unix(p) => tokio::net::UnixStream::connect(p).await?,
                            Address::Abstract(name) => {
                                // (not std's connect, which blocks: on a
                                // listener that takes no connection, for
                                // ever, the connect timeout cannot stop it)
                                use std::os::linux::net::SocketAddrExt;
                                let sa = std::os::unix::net::SocketAddr::from_abstract_name(name.as_bytes())?;
                                tokio::net::UnixStream::connect_addr(&sa.into()).await?
                            }
                            Address::Tcp(_) => unreachable!(),
                        };
                        check_unix(&stream, &address, &trust)?;
                        Ok::<_, std::io::Error>(TokioIo::new(stream))
                    }
                }))
                .await?;
            Ok(ch)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn addresses() {
        assert_eq!(
            parse_address("unix:///tmp/sentry-ui.sock"),
            Address::Unix("/tmp/sentry-ui.sock".into())
        );
        assert_eq!(
            parse_address("unix:/tmp/sentry-ui.sock"),
            Address::Unix("/tmp/sentry-ui.sock".into())
        );
        assert_eq!(
            parse_address("unix-abstract:sentry-ui"),
            Address::Abstract("sentry-ui".into())
        );
        assert_eq!(parse_address("unix:@sentry-ui"), Address::Abstract("sentry-ui".into()));
        assert_eq!(parse_address("127.0.0.1:50051"), Address::Tcp("127.0.0.1:50051".into()));
    }

    fn me() -> u32 {
        // SAFETY: getuid() cannot fail.
        unsafe { libc::getuid() }
    }

    /// Trusts this user, or only root (and a daemon of another uid).
    fn trust(me_too: bool) -> Trust {
        let users = if me_too { me()..=me() } else { 0..=0 };
        Trust::with(&[], me().wrapping_add(1), users)
    }

    #[tokio::test]
    async fn unix_peer_credentials() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("gui.sock");
        let _gui = tokio::net::UnixListener::bind(&path).unwrap();
        let stream = tokio::net::UnixStream::connect(&path).await.unwrap();
        assert!(check_unix(&stream, "unix", &trust(true)).is_ok());
        if me() == 0 {
            return; // root is always trusted
        }
        let e = check_unix(&stream, "unix", &trust(false)).unwrap_err();
        let refused = e.get_ref().and_then(|e| e.downcast_ref::<Untrusted>()).unwrap();
        assert_eq!(refused.uid, Some(me()));
        assert!(
            refused
                .to_string()
                .contains(&format!("add {} to \"AllowedUIDs\"", me())),
            "{refused}"
        );
    }

    #[tokio::test]
    async fn local_tcp_owner() {
        let gui = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let stream = tokio::net::TcpStream::connect(gui.local_addr().unwrap()).await.unwrap();
        let (local, peer) = (stream.local_addr().unwrap(), stream.peer_addr().unwrap());
        assert!(check_tcp(local, peer, "tcp", &trust(true)).await.is_ok());
        if me() == 0 {
            return;
        }
        let e = check_tcp(local, peer, "tcp", &trust(false)).await.unwrap_err();
        let refused = e.get_ref().and_then(|e| e.downcast_ref::<Untrusted>()).unwrap();
        assert_eq!(refused.uid, Some(me()), "the owner of the GUI's end");
        // no such connection: no owner, refused
        let nowhere: SocketAddr = "127.0.0.1:9".parse().unwrap();
        let e = check_tcp(local, nowhere, "tcp", &trust(true)).await.unwrap_err();
        assert!(e
            .get_ref()
            .and_then(|e| e.downcast_ref::<Untrusted>())
            .unwrap()
            .uid
            .is_none());
    }

    /// A listener with TCP_DEFER_ACCEPT takes a connection only once data
    /// arrives: until then the server's end is a request socket, which is
    /// its listener's, not root's.
    #[tokio::test]
    async fn deferred_accept() {
        use std::os::fd::AsRawFd;
        let gui = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let secs: libc::c_int = 30;
        // SAFETY: a valid socket, and an option value of the size given.
        let set = unsafe {
            libc::setsockopt(
                gui.as_raw_fd(),
                libc::IPPROTO_TCP,
                libc::TCP_DEFER_ACCEPT,
                (&secs as *const libc::c_int).cast(),
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            )
        };
        assert_eq!(set, 0, "{}", std::io::Error::last_os_error());
        let stream = tokio::net::TcpStream::connect(gui.local_addr().unwrap()).await.unwrap();
        let (local, peer) = (stream.local_addr().unwrap(), stream.peer_addr().unwrap());
        assert!(check_tcp(local, peer, "tcp", &trust(true)).await.is_ok());
        if me() == 0 {
            return;
        }
        let e = check_tcp(local, peer, "tcp", &trust(false)).await.unwrap_err();
        let refused = e.get_ref().and_then(|e| e.downcast_ref::<Untrusted>()).unwrap();
        assert_eq!(refused.uid, Some(me()), "the listener's user");
    }

    /// A listener on an abstract socket that takes no connection (its
    /// backlog full) does not hold the daemon: the connection fails.
    #[test]
    fn abstract_listener_taking_nothing() {
        use std::os::fd::AsRawFd;
        use std::os::linux::net::SocketAddrExt;
        let name = format!("sentryd-test-{}-{}", std::process::id(), crate::core::unix_nanos());
        let sa = std::os::unix::net::SocketAddr::from_abstract_name(name.as_bytes()).unwrap();
        let gui = std::os::unix::net::UnixListener::bind_addr(&sa).unwrap();
        // SAFETY: a valid listening socket.
        assert_eq!(unsafe { libc::listen(gui.as_raw_fd(), 0) }, 0);
        let _waiting = std::os::unix::net::UnixStream::connect_addr(&sa).unwrap();
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            let address = format!("unix-abstract:{name}");
            let _ = tx.send(
                rt.block_on(connect(&address, &ServerAuth::default(), &trust(true)))
                    .is_ok(),
            );
        });
        let connected = rx.recv_timeout(Duration::from_secs(10)).expect("connect still blocked");
        assert!(!connected);
    }

    /// The refusal is told apart from other failures through tonic's errors.
    #[tokio::test]
    async fn refusal_through_connect() {
        if me() == 0 {
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("gui.sock");
        let _gui = tokio::net::UnixListener::bind(&path).unwrap();
        let address = format!("unix://{}", path.display());
        let e = connect(&address, &ServerAuth::default(), &trust(false))
            .await
            .unwrap_err();
        let refused = untrusted(&e).unwrap_or_else(|| panic!("not a refusal: {e:?}"));
        assert_eq!((refused.address.as_str(), refused.uid), (address.as_str(), Some(me())));
        let gui = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = gui.local_addr().unwrap().to_string();
        let e = connect(&address, &ServerAuth::default(), &trust(false))
            .await
            .unwrap_err();
        assert_eq!(untrusted(&e).map(|r| r.uid), Some(Some(me())), "{e:?}");
        // an address of this machine that is not a loopback one, if it has
        // one (the source a route gives; nothing is sent)
        let probe = std::net::UdpSocket::bind("0.0.0.0:0").unwrap();
        let own = probe.connect("192.0.2.1:9").and_then(|_| probe.local_addr());
        if let Some(ip) = own.ok().map(|a| a.ip()).filter(|ip| !ip.is_unspecified()) {
            let gui = tokio::net::TcpListener::bind((ip, 0)).await.unwrap();
            let address = gui.local_addr().unwrap().to_string();
            let e = connect(&address, &ServerAuth::default(), &trust(false))
                .await
                .unwrap_err();
            assert_eq!(untrusted(&e).map(|r| r.uid), Some(Some(me())), "{address}: {e:?}");
        }
        let gone = connect("unix:///nonexistent/gui.sock", &ServerAuth::default(), &trust(true))
            .await
            .unwrap_err();
        assert!(untrusted(&gone).is_none());
    }
}
