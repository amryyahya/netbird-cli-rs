//! Connection to the daemon.

use crate::error::{err, Error, Result};
use hyper_util::rt::TokioIo;
use std::time::Duration;
use tokio::net::UnixStream;
use tonic::transport::{Channel, Endpoint, Uri};

// Generated from the whole daemon API, of which this client uses a part.
#[allow(clippy::all, dead_code)]
pub mod proto {
    tonic::include_proto!("daemon");
}

pub type Client = proto::daemon_service_client::DaemonServiceClient<Channel>;

const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const DEFAULT_SOCKET: &str = "/var/run/netbird.sock";

/// Returns the Termux prefix when running inside Termux, where /var/run does not exist.
pub fn termux_prefix() -> Option<String> {
    std::env::var("PREFIX")
        .ok()
        .filter(|p| p.contains("com.termux"))
}

fn default_addr(termux_prefix: Option<&str>) -> String {
    format!(
        "unix://{}{DEFAULT_SOCKET}",
        termux_prefix.unwrap_or_default()
    )
}

pub async fn connect(addr: Option<&str>) -> Result<Client> {
    let addr = match addr {
        Some(addr) => addr.to_string(),
        None => default_addr(termux_prefix().as_deref()),
    };

    let connecting = async {
        match addr.split_once("://") {
            Some(("unix", path)) if !path.is_empty() => dial_unix(path.to_string()).await,
            Some(("tcp", host)) if !host.is_empty() => {
                Endpoint::from_shared(format!("http://{host}"))
                    .map_err(|e| e.to_string())?
                    .connect()
                    .await
                    .map_err(|e| source_message(&e))
            }
            _ => Err("the address must look like unix:///path/to/netbird.sock".into()),
        }
    };

    match tokio::time::timeout(CONNECT_TIMEOUT, connecting).await {
        Ok(Ok(channel)) => Ok(Client::new(channel)),
        Ok(Err(reason)) => Err(connect_error(&addr, &reason)),
        Err(_) => err(format!(
            "timed out connecting to the NetBird daemon at {addr}"
        )),
    }
}

async fn dial_unix(path: String) -> std::result::Result<Channel, String> {
    // The URI is required by the API but unused: the connector always dials the socket.
    Endpoint::from_static("http://localhost")
        .connect_with_connector(tower::service_fn(move |_: Uri| {
            let path = path.clone();
            async move { UnixStream::connect(path).await.map(TokioIo::new) }
        }))
        .await
        .map_err(|e| source_message(&e))
}

/// Returns the innermost cause: tonic's own message is only "transport error".
fn source_message(error: &dyn std::error::Error) -> String {
    let mut current = error;
    while let Some(source) = current.source() {
        current = source;
    }
    current.to_string()
}

fn connect_error(addr: &str, reason: &str) -> Error {
    let hint = match termux_prefix() {
        Some(_) => "Start it in another Termux session with: netbird-termux",
        None => "Start it with: sudo netbird service start",
    };
    Error(format!(
        "cannot reach the NetBird daemon at {addr}: {reason}\n{hint}"
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_address_follows_the_termux_prefix() {
        assert_eq!(default_addr(None), "unix:///var/run/netbird.sock");
        assert_eq!(
            default_addr(Some("/data/data/com.termux/files/usr")),
            "unix:///data/data/com.termux/files/usr/var/run/netbird.sock"
        );
    }
}
