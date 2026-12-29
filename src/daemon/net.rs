//! Connections from this device to the NetBird servers.

use crate::dns;
use rand::Rng;
use std::io;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpStream;
use tokio::sync::watch;
use tokio::time::timeout;
use tokio_rustls::rustls::crypto::{ring, CryptoProvider};
use tokio_rustls::rustls::{pki_types::ServerName, ClientConfig, RootCertStore};
use tokio_rustls::TlsConnector;
use tonic::transport::{Channel, Endpoint, Uri};

const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const HTTP2_KEEPALIVE: Duration = Duration::from_secs(30);

pub trait Io: AsyncRead + AsyncWrite + Send + Unpin {}
impl<T: AsyncRead + AsyncWrite + Send + Unpin> Io for T {}
pub type Stream = Box<dyn Io>;

#[derive(Clone, Debug, PartialEq)]
pub struct Server {
    pub host: String,
    pub port: u16,
    pub tls: bool,
}

impl Server {
    pub fn authority(&self) -> String {
        format!("{}:{}", self.host, self.port)
    }
}

pub struct Dialer {
    roots: Arc<RootCertStore>,
    provider: Arc<CryptoProvider>,
}

impl Dialer {
    /// Trusts the certificates in SSL_CERT_FILE, or the bundled Mozilla set without it.
    pub fn new() -> Result<Self, String> {
        let mut roots = RootCertStore::empty();
        match std::env::var_os("SSL_CERT_FILE") {
            Some(path) => {
                let fail = |e: &dyn std::fmt::Display| {
                    format!("read certificates from {}: {e}", path.to_string_lossy())
                };
                let file = std::fs::File::open(&path).map_err(|e| fail(&e))?;
                for cert in rustls_pemfile::certs(&mut io::BufReader::new(file)) {
                    // One unusable root must not disable the others.
                    let _ = roots.add(cert.map_err(|e| fail(&e))?);
                }
                if roots.is_empty() {
                    return Err(fail(&"no usable certificate"));
                }
            }
            None => roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned()),
        }
        // The provider rustls prefers needs a full C toolchain for each ARM target.
        #[allow(deprecated)]
        let provider = ring::default_provider();
        Ok(Self {
            roots: roots.into(),
            provider: provider.into(),
        })
    }

    pub async fn dial(&self, server: &Server, alpn: &[u8]) -> io::Result<Stream> {
        let addresses = dns::resolve_host(&server.host).await?;
        let mut last = io::Error::other("no address");
        for ip in addresses {
            match timeout(CONNECT_TIMEOUT, TcpStream::connect((ip, server.port))).await {
                Ok(Ok(tcp)) => {
                    tcp.set_nodelay(true)?;
                    if !server.tls {
                        return Ok(Box::new(tcp));
                    }
                    return timeout(CONNECT_TIMEOUT, self.secure(tcp, &server.host, alpn)).await?;
                }
                Ok(Err(error)) => last = error,
                Err(elapsed) => last = elapsed.into(),
            }
        }
        Err(last)
    }

    async fn secure(&self, tcp: TcpStream, host: &str, alpn: &[u8]) -> io::Result<Stream> {
        let mut config = ClientConfig::builder_with_provider(self.provider.clone())
            .with_safe_default_protocol_versions()
            .map_err(io::Error::other)?
            .with_root_certificates(self.roots.clone())
            .with_no_client_auth();
        config.alpn_protocols = vec![alpn.to_vec()];
        let name = ServerName::try_from(host.trim_matches(['[', ']']).to_string())
            .map_err(io::Error::other)?;
        let stream = TlsConnector::from(Arc::new(config))
            .connect(name, tcp)
            .await?;
        Ok(Box::new(stream))
    }

    pub async fn grpc(self: &Arc<Self>, server: &Server) -> Result<Channel, tonic::Status> {
        let scheme = if server.tls { "https" } else { "http" };
        let origin: Uri = format!("{scheme}://{}", server.authority())
            .parse()
            .map_err(|_| tonic::Status::invalid_argument("the server address is not valid"))?;
        let (dialer, target) = (self.clone(), server.clone());
        // TLS happens in the connector, so the endpoint itself speaks plain HTTP/2.
        Endpoint::from_static("http://netbird")
            .origin(origin)
            .http2_keep_alive_interval(HTTP2_KEEPALIVE)
            .keep_alive_timeout(CONNECT_TIMEOUT)
            .keep_alive_while_idle(true)
            .connect_with_connector(tower::service_fn(move |_: Uri| {
                let (dialer, target) = (dialer.clone(), target.clone());
                async move {
                    dialer
                        .dial(&target, b"h2")
                        .await
                        .map(hyper_util::rt::TokioIo::new)
                }
            }))
            .await
            .map_err(|e| {
                tonic::Status::unavailable(format!(
                    "connect to {}: {}",
                    server.authority(),
                    innermost(&e)
                ))
            })
    }
}

fn innermost(error: &dyn std::error::Error) -> String {
    let mut current = error;
    while let Some(source) = current.source() {
        current = source;
    }
    current.to_string()
}

/// Exponential retry delays with jitter, so a fleet does not reconnect in step.
pub struct Backoff {
    first: Duration,
    max: Duration,
    next: Duration,
}

impl Backoff {
    pub fn new(first: Duration, max: Duration) -> Self {
        Self {
            first,
            max,
            next: first,
        }
    }

    pub fn reset(&mut self) {
        self.next = self.first;
    }

    /// Waits before the next attempt, but not once the device moved to another network.
    pub async fn wait(&mut self, moves: &mut watch::Receiver<u64>) {
        tokio::select! {
            _ = tokio::time::sleep(self.delay()) => {}
            Ok(()) = moves.changed() => self.reset(),
        }
    }

    pub fn delay(&mut self) -> Duration {
        let delay = self.next;
        self.next = (delay * 2).min(self.max);
        delay.mul_f64(rand::thread_rng().gen_range(0.8..1.2))
    }
}
