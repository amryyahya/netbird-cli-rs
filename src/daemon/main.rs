//! A NetBird daemon that needs neither root nor a TUN device, made for Termux.
//!
//! It reaches peers through relays and offers their network to local apps as a SOCKS5
//! proxy. Peers that the access policies allow can ping it and use its TCP servers.

// tonic fixes the size of the Status type its traits return.
#![allow(clippy::result_large_err)]

mod config;
mod crypto;
mod dns;
mod engine;
mod inbound;
mod log;
mod management;
mod net;
mod oauth;
mod relay;
mod routes;
mod service;
mod signal;
mod socks;
mod stack;

// Generated from the whole NetBird APIs, of which this daemon uses a part.
#[allow(clippy::all, dead_code, deprecated)]
mod proto {
    pub mod daemon {
        tonic::include_proto!("daemon");
    }
    pub mod management {
        tonic::include_proto!("management");
    }
    pub mod signalexchange {
        tonic::include_proto!("signalexchange");
    }
}

use log::{info, warning};
use std::os::unix::fs::{FileTypeExt, MetadataExt};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
use tokio::net::{UnixListener, UnixStream};
use tokio::signal::unix::{signal, SignalKind};
use tonic::transport::Server;

const DEFAULT_PROXY_PORT: u16 = 1080;
const ROOT: u32 = 0;

struct Settings {
    socket: PathBuf,
    state: PathBuf,
    proxy_port: u16,
}

impl Settings {
    /// Uses the variables of the official daemon, with defaults that suit Termux.
    fn from_env() -> Result<Self, String> {
        let var = |name: &str| std::env::var(name).ok().filter(|v| !v.is_empty());
        let prefix = var("PREFIX").unwrap_or_default();
        let socket = match var("NB_DAEMON_ADDR") {
            Some(address) => address
                .strip_prefix("unix://")
                .ok_or("NB_DAEMON_ADDR must look like unix:///path/to/netbird.sock")?
                .into(),
            None => format!("{prefix}/var/run/netbird.sock").into(),
        };
        let proxy_port = match var("NB_SOCKS5_LISTENER_PORT") {
            Some(port) => port
                .parse()
                .map_err(|_| "NB_SOCKS5_LISTENER_PORT is not a port number")?,
            None => DEFAULT_PROXY_PORT,
        };
        Ok(Self {
            socket,
            state: var("NB_STATE_DIR")
                .unwrap_or(format!("{prefix}/var/lib/netbird"))
                .into(),
            proxy_port,
        })
    }
}

#[tokio::main(worker_threads = 2)]
async fn main() -> ExitCode {
    match std::env::args().nth(1).as_deref() {
        None => {}
        Some("--version") => {
            println!("{}", management::VERSION);
            return ExitCode::SUCCESS;
        }
        Some(_) => {
            eprintln!("usage: nb-daemon [--version]");
            return ExitCode::FAILURE;
        }
    }
    // Keeps the socket and the settings private to this user. Changing the mode of the
    // socket afterwards is no option: 32-bit Android kills apps that call chmod.
    unsafe { libc::umask(0o077) };
    match run().await {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("Error: {error}");
            ExitCode::FAILURE
        }
    }
}

async fn run() -> Result<(), String> {
    let settings = Settings::from_env()?;
    // First, since holding the socket also means holding the settings.
    let listener = listen(&settings.socket).await?;
    let store = config::Store::open(&settings.state)?;
    let dialer = Arc::new(net::Dialer::new()?);
    let service = Arc::new(service::Service::new(store, dialer, settings.proxy_port));
    info!("listening on {}", settings.socket.display());

    let starting = service.clone();
    tokio::spawn(async move { starting.auto_connect().await });

    let api = proto::daemon::daemon_service_server::DaemonServiceServer::from_arc(service.clone());
    let mut interrupt = signal(SignalKind::interrupt()).map_err(|e| e.to_string())?;
    let mut terminate = signal(SignalKind::terminate()).map_err(|e| e.to_string())?;
    let mut hangup = signal(SignalKind::hangup()).map_err(|e| e.to_string())?;
    let result = tokio::select! {
        result = Server::builder().add_service(api).serve_with_incoming(accept(listener)) => {
            result.map_err(|e| e.to_string())
        }
        _ = interrupt.recv() => Ok(()),
        _ = terminate.recv() => Ok(()),
        _ = hangup.recv() => Ok(()),
    };
    info!("stopping");
    service.shut_down().await;
    let _ = std::fs::remove_file(&settings.socket);
    result
}

async fn listen(path: &Path) -> Result<UnixListener, String> {
    let fail = |e: std::io::Error| format!("listen on {}: {e}", path.display());
    if let Some(directory) = path.parent() {
        std::fs::create_dir_all(directory).map_err(fail)?;
    }
    if UnixStream::connect(path).await.is_ok() {
        return Err(format!("a daemon already runs on {}", path.display()));
    }
    // Left over from a daemon that was killed. Anything but a socket stays, and bind fails.
    if std::fs::symlink_metadata(path).is_ok_and(|found| found.file_type().is_socket()) {
        std::fs::remove_file(path).map_err(fail)?;
    }
    UnixListener::bind(path).map_err(fail)
}

/// Yields the connections of the user running the daemon, and of root. The kernel names
/// the caller, and one it cannot name is refused.
fn accept(listener: UnixListener) -> impl tokio_stream::Stream<Item = std::io::Result<UnixStream>> {
    futures_util::stream::unfold(listener, |listener| async move {
        loop {
            let stream = match listener.accept().await {
                Ok((stream, _)) => stream,
                Err(error) => {
                    warning!("cannot accept a connection: {error}");
                    tokio::time::sleep(std::time::Duration::from_secs(1)).await;
                    continue;
                }
            };
            let owner = std::fs::metadata("/proc/self").map(|m| m.uid());
            match (stream.peer_cred(), owner) {
                (Ok(peer), Ok(owner)) if peer.uid() == owner || peer.uid() == ROOT => {
                    return Some((Ok(stream), listener));
                }
                _ => warning!("refused a connection from another user"),
            }
        }
    })
}
