//! A NetBird daemon made for Termux, which reaches peers through relays.
//!
//! By default it needs neither root nor a TUN device, and offers the overlay to local apps
//! as a SOCKS5 proxy. Peers that the access policies allow can ping it and use its TCP
//! servers. In tun mode, which needs root, all apps use the overlay like any network.

// tonic fixes the size of the Status type its traits return.
#![allow(clippy::result_large_err)]

mod config;
mod crypto;
mod direct;
mod dns;
mod engine;
mod firewall;
mod ice;
mod inbound;
mod lock;
mod log;
mod management;
mod net;
mod netlink;
mod oauth;
mod privileges;
mod relay;
mod routes;
mod service;
mod signal;
mod socks;
mod stack;
mod tun;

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
use std::fs::File;
use std::io::Write;
use std::os::unix::fs::FileTypeExt;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::{UnixListener, UnixStream};
use tokio::signal::unix::{signal, SignalKind};
use tonic::transport::Server;

const DEFAULT_PROXY_PORT: u16 = 1080;
const ROOT: u32 = 0;
const STOP_LIMIT: Duration = Duration::from_millis(1500);

struct Settings {
    socket: PathBuf,
    state: PathBuf,
    proxy_port: u16,
    tun: bool,
    /// Its owner becomes the user of the daemon when that was started as root.
    home: PathBuf,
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
        let tun = match var("NB_MODE").as_deref() {
            None | Some("netstack") => false,
            Some("tun") => true,
            Some(_) => return Err("NB_MODE must be netstack or tun".into()),
        };
        let state: PathBuf = var("NB_STATE_DIR")
            .unwrap_or(format!("{prefix}/var/lib/netbird"))
            .into();
        Ok(Self {
            socket,
            home: match prefix.as_str() {
                "" => state.clone(),
                prefix => prefix.into(),
            },
            state,
            proxy_port,
            tun,
        })
    }
}

enum Command {
    Run,
    Stop,
}

fn main() -> ExitCode {
    let command = match std::env::args().nth(1).as_deref() {
        None => Command::Run,
        Some("--stop") => Command::Stop,
        Some("--version") => {
            println!("{}", management::VERSION);
            return ExitCode::SUCCESS;
        }
        Some(_) => {
            eprintln!("usage: nb-daemon [--version | --stop]");
            return ExitCode::FAILURE;
        }
    };
    // Keeps the socket and the settings private to this user. Changing the mode of the
    // socket afterwards is no option: 32-bit Android kills apps that call chmod.
    unsafe { libc::umask(0o077) };
    let result = match command {
        Command::Run => start(),
        Command::Stop => stop(),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            // The terminal may be gone by now, which must not end in a panic.
            let _ = writeln!(std::io::stderr(), "Error: {error}");
            ExitCode::FAILURE
        }
    }
}

fn stop() -> Result<(), String> {
    let settings = Settings::from_env()?;
    if privileges::is_root() {
        privileges::drop_to(
            &privileges::owner_of(&settings.home)?,
            privileges::Keep::Nothing,
        )?;
    }
    match lock::stop_holder(&settings.state)? {
        true => println!("Stopped"),
        false => println!("No daemon is running"),
    }
    Ok(())
}

fn start() -> Result<(), String> {
    let settings = Settings::from_env()?;
    // Before any thread starts, see the privileges module.
    let device = settings.tun.then(|| prepare_tun(&settings)).transpose()?;
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .map_err(|e| format!("start the runtime: {e}"))?;
    let result = runtime.block_on(run(settings, device));
    runtime.shutdown_background();
    result
}

fn prepare_tun(settings: &Settings) -> Result<File, String> {
    if !privileges::is_root() {
        return Err("NB_MODE=tun needs root, for example through su".into());
    }
    let device = tun::open_device()?;
    let owner = privileges::owner_of(&settings.home)?;
    privileges::drop_to(&owner, privileges::Keep::NetworkAdministration)?;
    Ok(device)
}

async fn run(settings: Settings, device: Option<File>) -> Result<(), String> {
    let mut interrupt = signal(SignalKind::interrupt()).map_err(|e| e.to_string())?;
    let mut terminate = signal(SignalKind::terminate()).map_err(|e| e.to_string())?;
    let mut hangup = signal(SignalKind::hangup()).map_err(|e| e.to_string())?;

    config::create_directory(&settings.state)?;
    // First, since holding the lock also means holding the settings and the interface.
    let _lock = lock::Lock::acquire(&settings.state)?;
    let listener = listen(&settings.socket).await?;
    let interface = device.map(tun::Interface::create).transpose()?;
    let mode = match &interface {
        Some(interface) => service::Mode::Tun(interface.clone()),
        None => service::Mode::Netstack {
            proxy_port: settings.proxy_port,
        },
    };
    let store = config::Store::open(&settings.state)?;
    let dialer = Arc::new(net::Dialer::new()?);
    let service = Arc::new(service::Service::new(store, dialer, mode));
    info!("listening on {}", settings.socket.display());

    let starting = service.clone();
    tokio::spawn(async move { starting.auto_connect().await });

    let api = proto::daemon::daemon_service_server::DaemonServiceServer::from_arc(service.clone());
    let result = tokio::select! {
        result = Server::builder().add_service(api).serve_with_incoming(accept(listener)) => {
            result.map_err(|e| e.to_string())
        }
        reason = failure(interface.as_deref()) => Err(reason),
        _ = interrupt.recv() => Ok(()),
        _ = terminate.recv() => Ok(()),
        _ = hangup.recv() => Ok(()),
    };
    info!("stopping");
    let _ = tokio::time::timeout(STOP_LIMIT, service.shut_down()).await;
    // Also when a task of the session did not end in time.
    if let Some(interface) = interface {
        if let Err(error) = interface.configure(None) {
            warning!("{error}");
        }
    }
    let _ = std::fs::remove_file(&settings.socket);
    result
}

/// Returns once the interface is of no more use. Without one, that never happens.
async fn failure(interface: Option<&tun::Interface>) -> String {
    let Some(interface) = interface else {
        return std::future::pending().await;
    };
    tokio::select! {
        reason = interface.failed() => reason,
        Err(reason) = interface.watch() => reason,
    }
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
            let owner = unsafe { libc::geteuid() };
            match stream.peer_cred() {
                Ok(peer) if peer.uid() == owner || peer.uid() == ROOT => {
                    return Some((Ok(stream), listener));
                }
                _ => warning!("refused a connection from another user"),
            }
        }
    })
}
