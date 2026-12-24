//! The SOCKS5 proxy (RFC 1928) through which apps reach the overlay. It offers CONNECT
//! only, without a login, on the loopback address.

use crate::engine::{DialError, Session};
use crate::log::{debug, info};
use std::io;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::Semaphore;
use tokio::time::timeout;

const VERSION: u8 = 5;
const NO_LOGIN: u8 = 0;
const NO_ACCEPTABLE_METHOD: u8 = 0xff;
const CONNECT: u8 = 1;
const IPV4: u8 = 1;
const NAME: u8 = 3;
const IPV6: u8 = 4;

const GRANTED: u8 = 0;
const NETWORK_UNREACHABLE: u8 = 3;
const HOST_UNREACHABLE: u8 = 4;
const CONNECTION_REFUSED: u8 = 5;
const TTL_EXPIRED: u8 = 6;
const COMMAND_NOT_SUPPORTED: u8 = 7;
const ADDRESS_NOT_SUPPORTED: u8 = 8;

const REQUEST_TIMEOUT: Duration = Duration::from_secs(15);
const COPY_BUFFER: usize = 32 * 1024;
/// Bounds the memory for connection buffers.
const MAX_CONNECTIONS: usize = 256;

pub async fn serve(listener: TcpListener, session: Arc<Session>) {
    let slots = Arc::new(Semaphore::new(MAX_CONNECTIONS));
    loop {
        let slot = slots.clone().acquire_owned().await;
        match listener.accept().await {
            Ok((stream, _)) => {
                let s = session.clone();
                session.spawn(async move {
                    let _slot = slot;
                    if let Err(error) = handle(stream, &s).await {
                        debug!("proxy connection: {error}");
                    }
                });
            }
            Err(error) => {
                // Out of file descriptors, usually. Waiting lets some close.
                info!("cannot accept a proxy connection: {error}");
                tokio::time::sleep(Duration::from_secs(1)).await;
            }
        }
    }
}

async fn handle(mut app: tokio::net::TcpStream, session: &Session) -> io::Result<()> {
    app.set_nodelay(true)?;
    let request = timeout(REQUEST_TIMEOUT, read_request(&mut app)).await??;
    let (host, port) = match request {
        Ok(target) => target,
        Err(code) => return reply(&mut app, code).await,
    };
    let mut remote = match session.dial(&host, port).await {
        Ok(remote) => remote,
        Err(error) => {
            debug!("connect to {host}:{port}: {error:?}");
            return reply(&mut app, reply_code(&error)).await;
        }
    };
    reply(&mut app, GRANTED).await?;
    tokio::io::copy_bidirectional_with_sizes(&mut app, &mut remote, COPY_BUFFER, COPY_BUFFER)
        .await
        .map(drop)
}

fn reply_code(error: &DialError) -> u8 {
    match error {
        DialError::NoRoute => NETWORK_UNREACHABLE,
        DialError::UnknownName => HOST_UNREACHABLE,
        DialError::Refused => CONNECTION_REFUSED,
        DialError::TimedOut => TTL_EXPIRED,
    }
}

/// Returns the requested target, or the code to refuse the request with.
async fn read_request<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
) -> io::Result<Result<(String, u16), u8>> {
    if stream.read_u8().await? != VERSION {
        return Err(io::Error::other("not a SOCKS5 client"));
    }
    let mut methods = vec![0; stream.read_u8().await?.into()];
    stream.read_exact(&mut methods).await?;
    if !methods.contains(&NO_LOGIN) {
        stream.write_all(&[VERSION, NO_ACCEPTABLE_METHOD]).await?;
        return Err(io::Error::other("the client insists on a login"));
    }
    stream.write_all(&[VERSION, NO_LOGIN]).await?;

    let mut head = [0; 4];
    stream.read_exact(&mut head).await?;
    let [version, command, _, kind] = head;
    if version != VERSION {
        return Err(io::Error::other("malformed request"));
    }
    let host = match kind {
        IPV4 => Ipv4Addr::from(stream.read_u32().await?).to_string(),
        IPV6 => Ipv6Addr::from(stream.read_u128().await?).to_string(),
        NAME => {
            let mut name = vec![0; stream.read_u8().await?.into()];
            stream.read_exact(&mut name).await?;
            String::from_utf8(name).map_err(io::Error::other)?
        }
        _ => return Ok(Err(ADDRESS_NOT_SUPPORTED)),
    };
    let port = stream.read_u16().await?;
    Ok(match (command, kind) {
        (CONNECT, IPV6) => Err(ADDRESS_NOT_SUPPORTED),
        (CONNECT, _) => Ok((host, port)),
        _ => Err(COMMAND_NOT_SUPPORTED),
    })
}

async fn reply(stream: &mut (impl AsyncWrite + Unpin), code: u8) -> io::Result<()> {
    // The bound address is of no use to clients of CONNECT, so it stays zero.
    stream
        .write_all(&[VERSION, code, 0, IPV4, 0, 0, 0, 0, 0, 0])
        .await?;
    stream.flush().await
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn request(bytes: &[u8]) -> io::Result<Result<(String, u16), u8>> {
        let (mut client, mut server) = tokio::io::duplex(1024);
        client.write_all(bytes).await.unwrap();
        client.shutdown().await.unwrap();
        read_request(&mut server).await
    }

    #[tokio::test]
    async fn requests_name_their_target() {
        let v4 = request(&[5, 1, 0, 5, 1, 0, 1, 100, 64, 0, 1, 0, 80]).await;
        assert_eq!(v4.unwrap(), Ok(("100.64.0.1".into(), 80)));
        let name = request(b"\x05\x02\x02\x00\x05\x01\x00\x03\x04a.nb\x01\xbb").await;
        assert_eq!(name.unwrap(), Ok(("a.nb".into(), 443)));
    }

    #[tokio::test]
    async fn unsupported_requests_are_refused() {
        let bind = request(&[5, 1, 0, 5, 2, 0, 1, 1, 1, 1, 1, 0, 80]).await;
        assert_eq!(bind.unwrap(), Err(COMMAND_NOT_SUPPORTED));
        assert_eq!(
            request(&[5, 1, 0, 5, 1, 0, 9]).await.unwrap(),
            Err(ADDRESS_NOT_SUPPORTED)
        );
        assert!(request(&[4, 1, 0]).await.is_err());
        assert!(request(&[5, 1, 2]).await.is_err());
        assert!(request(&[5, 1, 0, 5]).await.is_err());
    }
}
