//! Relay connections, which carry the encrypted WireGuard packets over a WebSocket.

use crate::crypto::Key;
use crate::log::{debug, info};
use crate::net::{Backoff, Dialer, Server};
use base64::{engine::general_purpose::STANDARD, Engine};
use bytes::{BufMut, Bytes, BytesMut};
use futures_util::{SinkExt, StreamExt};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex, Weak};
use std::time::Duration;
use tokio::sync::{mpsc, watch};
use tokio::time::timeout;
use tokio_tungstenite::tungstenite::Message;
use tokio_util::sync::CancellationToken;
use url::Url;

const VERSION: u8 = 1;
const TRANSPORT: u8 = 3;
const CLOSE: u8 = 4;
const HEALTH_CHECK: u8 = 5;
const AUTH: u8 = 6;
const AUTH_RESPONSE: u8 = 7;
const SUBSCRIBE_PEER_STATE: u8 = 8;
const PEERS_ONLINE: u8 = 10;
const PEERS_WENT_OFFLINE: u8 = 11;
const MAGIC: [u8; 4] = [0x21, 0x12, 0xA4, 0x42];
const TOKEN_HMAC_SHA256: u8 = 1;

const PEER_ID_LEN: usize = 36;
const HEADER_LEN: usize = 2;
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
/// The server sends a health check every 25 seconds.
const SILENCE_LIMIT: Duration = Duration::from_secs(40);
const ONLINE_TIMEOUT: Duration = Duration::from_secs(20);
const SEND_QUEUE: usize = 1024;

pub type PeerId = [u8; PEER_ID_LEN];

pub fn peer_id(key: Key) -> PeerId {
    let mut id = [0; PEER_ID_LEN];
    id[..4].copy_from_slice(b"sha-");
    id[4..].copy_from_slice(&Sha256::digest(key.to_string()));
    id
}

pub struct Packet {
    pub from: PeerId,
    pub data: Bytes,
}

/// What Management hands out for reaching the relays. The token expires and is renewed.
#[derive(Clone, Default, PartialEq)]
pub struct RelayAccess {
    pub urls: Vec<String>,
    token: Vec<u8>,
}

impl RelayAccess {
    pub fn new(urls: Vec<String>, payload: &str, signature: &str) -> Result<Self, &'static str> {
        let signature = STANDARD
            .decode(signature)
            .map_err(|_| "the relay token signature is not valid")?;
        let mut token = vec![TOKEN_HMAC_SHA256];
        token.extend(signature);
        token.extend(payload.as_bytes());
        Ok(Self { urls, token })
    }
}

pub struct RelayConn {
    /// The address other peers use to meet this one here.
    pub address: String,
    out: mpsc::Sender<Message>,
    online: watch::Sender<HashSet<PeerId>>,
    closed: CancellationToken,
}

impl Drop for RelayConn {
    fn drop(&mut self) {
        self.closed.cancel();
    }
}

impl RelayConn {
    #[cfg(test)]
    pub fn unconnected(address: &str) -> Self {
        Self {
            address: address.into(),
            out: mpsc::channel(1).0,
            online: watch::Sender::default(),
            closed: CancellationToken::new(),
        }
    }

    /// Drops the packet when the connection is congested, as a network would.
    pub fn send(&self, to: &PeerId, packet: &[u8]) {
        let mut message = BytesMut::with_capacity(HEADER_LEN + PEER_ID_LEN + packet.len());
        message.put_slice(&[VERSION, TRANSPORT]);
        message.put_slice(to);
        message.put_slice(packet);
        let _ = self.out.try_send(Message::Binary(message.freeze()));
    }

    /// Asks the server about a peer and waits for it to be there.
    pub async fn wait_online(&self, peer: &PeerId) -> Result<(), &'static str> {
        let mut message = vec![VERSION, SUBSCRIBE_PEER_STATE];
        message.extend(peer);
        self.out
            .send(Message::Binary(message.into()))
            .await
            .map_err(|_| "the relay connection is closed")?;
        let mut online = self.online.subscribe();
        tokio::select! {
            _ = self.closed.cancelled() => Err("the relay connection is closed"),
            found = timeout(ONLINE_TIMEOUT, online.wait_for(|set| set.contains(peer))) => {
                found.map(|_| ()).map_err(|_| "the peer is not connected to the relay")
            }
        }
    }

    /// Returns once the peer has left the relay or the connection has ended.
    pub async fn lost(&self, peer: &PeerId) {
        let mut online = self.online.subscribe();
        tokio::select! {
            _ = self.closed.cancelled() => {}
            _ = online.wait_for(|set| !set.contains(peer)) => {}
        }
    }

    pub fn is_closed(&self) -> bool {
        self.closed.is_cancelled()
    }
}

/// Keeps one home relay connected, and opens others where peers ask to be met there.
pub struct Relays {
    dialer: Arc<Dialer>,
    id: PeerId,
    access: watch::Sender<RelayAccess>,
    home: watch::Sender<Option<Arc<RelayConn>>>,
    foreign: Mutex<HashMap<String, ForeignSlot>>,
    packets: mpsc::Sender<Packet>,
}

/// Held while connecting, so that peers meeting at one relay share a connection.
type ForeignSlot = Arc<tokio::sync::Mutex<Weak<RelayConn>>>;

impl Relays {
    pub fn new(dialer: Arc<Dialer>, key: Key, packets: mpsc::Sender<Packet>) -> Self {
        Self {
            dialer,
            id: peer_id(key),
            access: watch::Sender::default(),
            home: watch::Sender::new(None),
            foreign: Mutex::default(),
            packets,
        }
    }

    pub fn set_access(&self, access: RelayAccess) {
        self.access.send_if_modified(|current| {
            let changed = *current != access;
            *current = access;
            changed
        });
    }

    pub fn home(&self) -> Option<Arc<RelayConn>> {
        self.home.borrow().clone()
    }

    pub fn urls(&self) -> Vec<String> {
        self.access.borrow().urls.clone()
    }

    /// Keeps the home relay connected for as long as it is polled.
    pub async fn run(&self, mut moves: watch::Receiver<u64>) {
        let mut access = self.access.subscribe();
        let mut backoff = Backoff::new(Duration::from_secs(1), Duration::from_secs(30));
        loop {
            let current = access.borrow_and_update().clone();
            if current.urls.is_empty() {
                if access.changed().await.is_err() {
                    return;
                }
                continue;
            }
            moves.mark_unchanged();
            let connected = tokio::select! {
                result = self.connect_any(&current) => result,
                Ok(()) = moves.changed() => continue,
            };
            match connected {
                Ok(conn) => {
                    info!("connected to the relay");
                    backoff.reset();
                    let closed = conn.closed.clone();
                    self.home.send_replace(Some(Arc::new(conn)));
                    tokio::select! {
                        _ = closed.cancelled() => {}
                        Ok(()) = moves.changed() => {
                            closed.cancel();
                            self.close_foreign();
                            self.home.send_replace(None);
                            continue;
                        }
                    }
                    self.home.send_replace(None);
                    info!("lost the relay connection");
                }
                Err(error) => info!("cannot connect to a relay: {error}"),
            }
            backoff.wait(&mut moves).await;
        }
    }

    fn close_foreign(&self) {
        for slot in self.foreign.lock().expect("relay lock").values() {
            // One that is locked is still being connected.
            if let Some(conn) = slot.try_lock().ok().and_then(|conn| conn.upgrade()) {
                conn.closed.cancel();
            }
        }
    }

    /// Races the offered relays, which picks one that is close.
    async fn connect_any(&self, access: &RelayAccess) -> Result<RelayConn, String> {
        let attempts = access
            .urls
            .iter()
            .map(|url| Box::pin(self.connect(url, &access.token)));
        futures_util::future::select_ok(attempts)
            .await
            .map(|(conn, _)| conn)
    }

    /// Returns the connection for an address taken from a peer's offer or answer.
    pub async fn at(&self, address: &str) -> Result<Arc<RelayConn>, String> {
        if let Some(home) = self.home().filter(|home| home.address == address) {
            return Ok(home);
        }
        let slot = {
            let mut foreign = self.foreign.lock().expect("relay lock");
            foreign.retain(|_, slot| slot.try_lock().map_or(true, |conn| conn.strong_count() > 0));
            foreign.entry(address.to_string()).or_default().clone()
        };
        let mut slot = slot.lock().await;
        if let Some(conn) = slot.upgrade().filter(|conn| !conn.is_closed()) {
            return Ok(conn);
        }
        let token = self.access.borrow().token.clone();
        let conn = Arc::new(self.connect(address, &token).await?);
        *slot = Arc::downgrade(&conn);
        Ok(conn)
    }

    async fn connect(&self, url: &str, token: &[u8]) -> Result<RelayConn, String> {
        let server = parse_url(url).ok_or_else(|| format!("the relay URL {url} is not valid"))?;
        timeout(HANDSHAKE_TIMEOUT * 2, self.handshake(&server, token))
            .await
            .map_err(|_| format!("connecting to {url} timed out"))?
            .map_err(|e| format!("{url}: {e}"))
    }

    async fn handshake(&self, server: &Server, token: &[u8]) -> Result<RelayConn, String> {
        let stream = self
            .dialer
            .dial(server, b"http/1.1")
            .await
            .map_err(|e| e.to_string())?;
        let scheme = if server.tls { "wss" } else { "ws" };
        let request = format!("{scheme}://{}/relay", server.authority());
        let (mut socket, _) = tokio_tungstenite::client_async(request, stream)
            .await
            .map_err(|e| e.to_string())?;

        let mut auth = vec![VERSION, AUTH];
        auth.extend(MAGIC);
        auth.extend(self.id);
        auth.extend(token);
        socket
            .send(Message::Binary(auth.into()))
            .await
            .map_err(|e| e.to_string())?;
        let address = loop {
            match socket.next().await {
                Some(Ok(Message::Binary(reply))) => break parse_auth_response(&reply)?,
                Some(Ok(Message::Ping(_) | Message::Pong(_))) => {}
                _ => return Err("the relay refused the login".into()),
            }
        };

        let (out, queue) = mpsc::channel(SEND_QUEUE);
        let conn = RelayConn {
            address,
            out: out.clone(),
            online: watch::Sender::default(),
            closed: CancellationToken::new(),
        };
        let (sink, source) = socket.split();
        let closed = conn.closed.clone();
        let read = read_loop(source, out, conn.online.clone(), self.packets.clone());
        tokio::spawn(async move {
            tokio::select! {
                _ = closed.cancelled() => {}
                _ = read => {}
                _ = write_loop(sink, queue) => {}
            }
            closed.cancel();
        });
        Ok(conn)
    }
}

async fn write_loop(
    mut sink: impl futures_util::Sink<Message> + Unpin,
    mut queue: mpsc::Receiver<Message>,
) {
    while let Some(message) = queue.recv().await {
        if sink.feed(message).await.is_err() {
            return;
        }
        // Flush once per burst, which saves system calls and TLS records.
        while let Ok(message) = queue.try_recv() {
            if sink.feed(message).await.is_err() {
                return;
            }
        }
        if sink.flush().await.is_err() {
            return;
        }
    }
}

async fn read_loop<E>(
    mut source: impl futures_util::Stream<Item = Result<Message, E>> + Unpin,
    out: mpsc::Sender<Message>,
    online: watch::Sender<HashSet<PeerId>>,
    packets: mpsc::Sender<Packet>,
) {
    while let Ok(Some(Ok(message))) = timeout(SILENCE_LIMIT, source.next()).await {
        let Message::Binary(message) = message else {
            continue;
        };
        if message.len() < HEADER_LEN || message[0] != VERSION {
            debug!("ignoring a relay message of another version");
            continue;
        }
        let body = message.slice(HEADER_LEN..);
        match message[1] {
            TRANSPORT if body.len() > PEER_ID_LEN => {
                let from = body[..PEER_ID_LEN].try_into().expect("checked length");
                let data = body.slice(PEER_ID_LEN..);
                if packets.send(Packet { from, data }).await.is_err() {
                    return;
                }
            }
            HEALTH_CHECK => {
                let reply = Bytes::from_static(&[VERSION, HEALTH_CHECK]);
                if out.send(Message::Binary(reply)).await.is_err() {
                    return;
                }
            }
            PEERS_ONLINE => online.send_modify(|set| set.extend(peer_ids(&body))),
            PEERS_WENT_OFFLINE => online.send_modify(|set| {
                for id in peer_ids(&body) {
                    set.remove(&id);
                }
            }),
            CLOSE => return,
            _ => {}
        }
    }
}

fn peer_ids(body: &[u8]) -> impl Iterator<Item = PeerId> + '_ {
    body.as_chunks::<PEER_ID_LEN>().0.iter().copied()
}

fn parse_auth_response(reply: &[u8]) -> Result<String, String> {
    match reply {
        [VERSION, AUTH_RESPONSE, address @ ..] if !address.is_empty() => {
            String::from_utf8(address.to_vec())
                .map_err(|_| "the relay sent a malformed address".into())
        }
        _ => Err("the relay refused the login".into()),
    }
}

fn parse_url(text: &str) -> Option<Server> {
    let url = Url::parse(text).ok()?;
    let (tls, default_port) = match url.scheme() {
        "rels" => (true, 443),
        "rel" => (false, 80),
        _ => return None,
    };
    Some(Server {
        host: url.host_str().filter(|h| !h.is_empty())?.to_string(),
        port: url.port().unwrap_or(default_port),
        tls,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn peer_ids_hash_the_encoded_key() {
        let id = peer_id(Key([0; 32]));
        assert_eq!(&id[..4], b"sha-");
        let expected = Sha256::digest("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=");
        assert_eq!(id[4..], expected[..]);
    }

    #[test]
    fn urls_need_a_relay_scheme() {
        let server = parse_url("rels://relay.example:33443").unwrap();
        assert_eq!(server.authority(), "relay.example:33443");
        assert!(server.tls);
        assert_eq!(parse_url("rel://relay.example").unwrap().port, 80);
        assert_eq!(parse_url("rels://relay.example").unwrap().port, 443);
        assert!(parse_url("https://relay.example").is_none());
    }

    #[test]
    fn auth_replies_are_checked() {
        assert_eq!(parse_auth_response(b"\x01\x07rel://a").unwrap(), "rel://a");
        assert!(parse_auth_response(b"\x01\x04").is_err());
        assert!(parse_auth_response(b"\x01\x07").is_err());
        assert!(parse_auth_response(b"").is_err());
    }

    #[tokio::test]
    async fn the_read_loop_tracks_peers_and_answers_health_checks() {
        let peer = peer_id(Key([1; 32]));
        let with_peer = |kind: u8| [&[VERSION, kind][..], &peer, b"data"].concat();
        let messages = [
            vec![VERSION, HEALTH_CHECK],
            [&[VERSION, PEERS_ONLINE][..], &peer].concat(),
            with_peer(TRANSPORT),
            vec![VERSION, TRANSPORT, 1, 2],
            vec![9, TRANSPORT],
            vec![],
        ]
        .map(|m| Ok::<_, ()>(Message::Binary(m.into())));
        let (out, mut replies) = mpsc::channel(4);
        let (packets, mut received) = mpsc::channel(4);
        let online = watch::Sender::default();
        read_loop(
            futures_util::stream::iter(messages),
            out,
            online.clone(),
            packets,
        )
        .await;
        assert!(online.borrow().contains(&peer));
        let packet = received.recv().await.unwrap();
        assert!(packet.from == peer && packet.data == "data");
        assert!(received.recv().await.is_none());
        assert_eq!(
            replies.recv().await.unwrap().into_data(),
            vec![VERSION, HEALTH_CHECK]
        );
    }
}
