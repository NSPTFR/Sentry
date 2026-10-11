//! Builds the gRPC channel to the GUI: `unix:///path`, `unix-abstract:name`
//! (also upstream's `unix:@name`) or `host:port`, optionally over TLS.

use crate::config::ServerAuth;
use hyper_util::rt::TokioIo;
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

pub async fn connect(address: &str, auth: &ServerAuth) -> anyhow::Result<Channel> {
    let tls = tls_config(auth)?;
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
            Ok(ep.connect().await?)
        }
        addr => {
            // TLS applies to local sockets too (as OpenSnitch): the server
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
                    async move {
                        let stream = match addr {
                            Address::Unix(p) => tokio::net::UnixStream::connect(p).await?,
                            Address::Abstract(name) => {
                                use std::os::linux::net::SocketAddrExt;
                                let sa = std::os::unix::net::SocketAddr::from_abstract_name(name.as_bytes())?;
                                let s = std::os::unix::net::UnixStream::connect_addr(&sa)?;
                                s.set_nonblocking(true)?;
                                tokio::net::UnixStream::from_std(s)?
                            }
                            Address::Tcp(_) => unreachable!(),
                        };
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
            parse_address("unix:///tmp/osui.sock"),
            Address::Unix("/tmp/osui.sock".into())
        );
        assert_eq!(
            parse_address("unix:/tmp/osui.sock"),
            Address::Unix("/tmp/osui.sock".into())
        );
        assert_eq!(parse_address("unix-abstract:osui"), Address::Abstract("osui".into()));
        assert_eq!(parse_address("unix:@osui"), Address::Abstract("osui".into()));
        assert_eq!(parse_address("127.0.0.1:50051"), Address::Tcp("127.0.0.1:50051".into()));
    }
}
