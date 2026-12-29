//! The UDP socket that direct paths share, and the public address STUN servers see it at.

use crate::dns;
use crate::ice::Overlay;
use crate::log::{debug, info};
use crate::net::Server;
use futures_util::future::join_all;
use std::collections::HashMap;
use std::hash::Hash;
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4, UdpSocket as StdSocket};
use std::os::fd::AsRawFd;
use std::sync::{Mutex, RwLock};
use std::time::Duration;
use tokio::net::UdpSocket;
use tokio::sync::{oneshot, watch, Notify};
use tokio::time::{timeout, Instant};

/// The usual port of WireGuard, which routers may forward to this device.
const PREFERRED_PORT: u16 = 51820;
const DEFAULT_STUN_PORT: u16 = 3478;
const MAX_STUN_SERVERS: usize = 4;
/// Room for bursts while a slow device is busy. The kernel may grant less.
const SOCKET_BUFFER: libc::c_int = 1 << 20;
/// Routers forget an unused mapping after 30 seconds or more.
const FRESH: Duration = Duration::from_secs(20);
const STUN_TRIES: [Duration; 3] = [
    Duration::from_millis(500),
    Duration::from_millis(1000),
    Duration::from_millis(1500),
];
const RESOLVE_LIMIT: Duration = Duration::from_secs(3);
const DISCOVERY_LIMIT: Duration = Duration::from_secs(6);
/// Never contacted, only used to ask the kernel which address packets leave from.
const OUTSIDE: (Ipv4Addr, u16) = (Ipv4Addr::new(1, 1, 1, 1), 53);

const STUN_HEADER: usize = 20;
const STUN_COOKIE: [u8; 4] = [0x21, 0x12, 0xa4, 0x42];
const BINDING_REQUEST: [u8; 2] = [0, 1];
const BINDING_SUCCESS: [u8; 2] = [1, 1];
const XOR_MAPPED_ADDRESS: u16 = 0x20;
const SMALLEST_WIREGUARD: usize = 32;
/// Enough for the current and the previous negotiation with a peer.
const MAX_SOURCES_PER_PEER: usize = 64;

type Transaction = [u8; 12];

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Incoming {
    Tunnel,
    Stun,
    Other,
}

/// Tells tunnel packets from STUN messages, which share the socket.
pub fn classify(packet: &[u8]) -> Incoming {
    let is_tunnel =
        packet.len() >= SMALLEST_WIREGUARD && matches!(packet[0], 1..=4) && packet[1..4] == [0; 3];
    if is_tunnel {
        Incoming::Tunnel
    } else if packet.len() >= STUN_HEADER && packet[0] < 4 && packet[4..8] == STUN_COOKIE {
        Incoming::Stun
    } else {
        Incoming::Other
    }
}

#[derive(Clone)]
pub struct StunStatus {
    pub url: String,
    pub error: Option<&'static str>,
}

struct StunServer {
    server: Server,
    status: StunStatus,
}

#[derive(Clone, Copy, Default)]
struct Mapping {
    address: Option<SocketAddrV4>,
    checked: Option<Instant>,
}

impl Mapping {
    fn is_fresh(&self) -> bool {
        self.checked.is_some_and(|at| at.elapsed() < FRESH)
    }
}

pub struct Direct {
    socket: UdpSocket,
    port: u16,
    servers: Mutex<Vec<StunServer>>,
    waiting: Mutex<HashMap<Transaction, (SocketAddr, oneshot::Sender<SocketAddrV4>)>>,
    mapping: watch::Sender<Mapping>,
    wanted: Notify,
}

impl Direct {
    /// Needs to run inside the runtime.
    pub fn open() -> io::Result<Self> {
        let bind = |port| StdSocket::bind((Ipv4Addr::UNSPECIFIED, port));
        let socket = bind(PREFERRED_PORT).or_else(|_| bind(0))?;
        socket.set_nonblocking(true)?;
        for option in [libc::SO_RCVBUF, libc::SO_SNDBUF] {
            // Safety: the descriptor is open and the pointer and length describe an integer.
            // A smaller buffer still works, so the result does not matter.
            unsafe {
                libc::setsockopt(
                    socket.as_raw_fd(),
                    libc::SOL_SOCKET,
                    option,
                    std::ptr::from_ref(&SOCKET_BUFFER).cast(),
                    size_of::<libc::c_int>() as libc::socklen_t,
                );
            }
        }
        let port = socket.local_addr()?.port();
        Ok(Self {
            socket: UdpSocket::from_std(socket)?,
            port,
            servers: Mutex::default(),
            waiting: Mutex::default(),
            mapping: watch::Sender::default(),
            wanted: Notify::new(),
        })
    }

    pub fn port(&self) -> u16 {
        self.port
    }

    /// Returns the address of this device on the network it uses now.
    pub fn host(&self, overlay: Overlay) -> Option<SocketAddrV4> {
        let probe = StdSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).ok()?;
        probe.connect(OUTSIDE).ok()?;
        let IpAddr::V4(ip) = probe.local_addr().ok()?.ip() else {
            return None;
        };
        let host = SocketAddrV4::new(ip, self.port);
        overlay.is_outside(host).then_some(host)
    }

    /// Never waits. When the socket is busy the packet is lost, as in any network.
    /// Returns whether there was a way to the address.
    pub fn send(&self, packet: &[u8], to: SocketAddrV4) -> bool {
        match self.socket.try_send_to(packet, to.into()) {
            Ok(_) => true,
            Err(error) => error.kind() == io::ErrorKind::WouldBlock,
        }
    }

    pub async fn receive(&self, buffer: &mut [u8]) -> io::Result<(usize, SocketAddrV4)> {
        loop {
            if let (length, SocketAddr::V4(from)) = self.socket.recv_from(buffer).await? {
                return Ok((length, from));
            }
        }
    }

    pub fn set_servers(&self, urls: impl Iterator<Item = String>) {
        let mut servers = self.servers.lock().expect("stun lock");
        let mut new: Vec<_> = urls
            .filter_map(|url| Some((parse_url(&url)?, url)))
            .take(MAX_STUN_SERVERS)
            .map(|(server, url)| StunServer {
                server,
                status: StunStatus {
                    url,
                    error: Some("not checked yet"),
                },
            })
            .collect();
        let unchanged = |new: &[StunServer]| {
            new.len() == servers.len()
                && new.iter().zip(&*servers).all(|(a, b)| a.server == b.server)
        };
        if !unchanged(&new) {
            std::mem::swap(&mut *servers, &mut new);
            drop(servers);
            self.forget_public();
            self.wanted.notify_one();
        }
    }

    pub fn statuses(&self) -> Vec<StunStatus> {
        let servers = self.servers.lock().expect("stun lock");
        servers.iter().map(|s| s.status.clone()).collect()
    }

    /// The device moved, so its public address is no longer known.
    pub fn forget_public(&self) {
        self.mapping.send_replace(Mapping::default());
    }

    /// Returns the address and port that others see, if a STUN server could tell it.
    pub async fn public(&self) -> Option<SocketAddrV4> {
        let mut mapping = self.mapping.subscribe();
        if !mapping.borrow().is_fresh() {
            self.wanted.notify_one();
        }
        let found = timeout(DISCOVERY_LIMIT, mapping.wait_for(Mapping::is_fresh)).await;
        let Ok(Ok(fresh)) = found else { return None };
        fresh.address
    }

    /// Asks the STUN servers whenever someone needs the public address.
    pub async fn discover(&self) {
        loop {
            self.wanted.notified().await;
            if self.mapping.borrow().is_fresh() {
                continue;
            }
            let servers: Vec<_> = {
                let servers = self.servers.lock().expect("stun lock");
                servers.iter().map(|s| s.server.clone()).collect()
            };
            if servers.is_empty() {
                continue;
            }
            join_all(servers.iter().map(|server| self.ask(server))).await;
            // Without this, everyone who waits would ask again at once.
            self.mapping.send_if_modified(|mapping| {
                let failed = !mapping.is_fresh();
                if failed {
                    *mapping = Mapping {
                        address: None,
                        checked: Some(Instant::now()),
                    };
                }
                failed
            });
        }
    }

    async fn ask(&self, server: &Server) {
        let result = self.ask_for_address(server).await;
        let error = result.as_ref().err().copied();
        {
            let mut servers = self.servers.lock().expect("stun lock");
            if let Some(entry) = servers.iter_mut().find(|s| s.server == *server) {
                if error.is_some() && entry.status.error != error {
                    info!("STUN server {}: {}", server.host, error.unwrap_or_default());
                }
                entry.status.error = error;
            }
        }
        if let Ok(address) = result {
            debug!("the public address is {address}");
            self.mapping.send_if_modified(|mapping| {
                let first = !mapping.is_fresh();
                if first {
                    *mapping = Mapping {
                        address: Some(address),
                        checked: Some(Instant::now()),
                    };
                }
                first
            });
        }
    }

    async fn ask_for_address(&self, server: &Server) -> Result<SocketAddrV4, &'static str> {
        let addresses = timeout(RESOLVE_LIMIT, dns::resolve_host(&server.host)).await;
        let address = addresses
            .ok()
            .and_then(Result::ok)
            .and_then(|all| all.into_iter().find(IpAddr::is_ipv4))
            .ok_or("its name has no IPv4 address")?;
        let target = SocketAddr::new(address, server.port);
        for limit in STUN_TRIES {
            let id: Transaction = rand::random();
            let (answer, answered) = oneshot::channel();
            let waiting = || self.waiting.lock().expect("stun lock");
            waiting().insert(id, (target, answer));
            let _ = self.socket.try_send_to(&binding_request(id), target);
            let result = timeout(limit, answered).await;
            waiting().remove(&id);
            if let Ok(Ok(address)) = result {
                return Ok(address);
            }
        }
        Err("no answer")
    }

    /// Takes a STUN message and returns whether it was an answer of a STUN server.
    pub fn take_answer(&self, message: &[u8], from: SocketAddrV4) -> bool {
        let Some(id) = message.get(8..20).and_then(|id| id.try_into().ok()) else {
            return false;
        };
        let mut waiting = self.waiting.lock().expect("stun lock");
        let id: Transaction = id;
        if waiting.get(&id).map(|(server, _)| *server) != Some(from.into()) {
            return false;
        }
        if let (Some(address), Some((_, answer))) = (mapped_address(message), waiting.remove(&id)) {
            let _ = answer.send(address);
        }
        true
    }
}

/// Which peers valid messages came from. An address may lead to several, since a peer can
/// forge the source of its messages, so only the tunnel decides whom a packet is from.
pub struct Sources<T>(RwLock<HashMap<SocketAddrV4, Vec<T>>>);

impl<T> Default for Sources<T> {
    fn default() -> Self {
        Self(RwLock::default())
    }
}

impl<T: Copy + Eq + Hash> Sources<T> {
    pub fn nth(&self, address: SocketAddrV4, n: usize) -> Option<T> {
        let sources = self.0.read().expect("sources lock");
        sources.get(&address)?.get(n).copied()
    }

    pub fn add(&self, address: SocketAddrV4, peer: T) {
        let mut sources = self.0.write().expect("sources lock");
        if sources.get(&address).is_some_and(|p| p.contains(&peer)) {
            return;
        }
        // A peer that keeps starting over could fill the memory. Addresses still in use
        // come back with their next check.
        if sources.values().filter(|p| p.contains(&peer)).count() >= MAX_SOURCES_PER_PEER {
            Self::retain(&mut sources, peer, |_| false);
        }
        sources.entry(address).or_default().push(peer);
    }

    pub fn remove_unless(&self, peer: T, keep: impl Fn(&SocketAddrV4) -> bool) {
        Self::retain(&mut self.0.write().expect("sources lock"), peer, keep);
    }

    fn retain(
        sources: &mut HashMap<SocketAddrV4, Vec<T>>,
        peer: T,
        keep: impl Fn(&SocketAddrV4) -> bool,
    ) {
        sources.retain(|address, peers| {
            peers.retain(|p| *p != peer || keep(address));
            !peers.is_empty()
        });
    }
}

fn parse_url(url: &str) -> Option<Server> {
    let bare = url.strip_prefix("stun:").unwrap_or(url);
    let bare = bare.strip_prefix("//").unwrap_or(bare);
    let bare = bare.split('?').next()?;
    let (host, port) = match bare.rsplit_once(':') {
        Some((host, port)) => (host, port.parse().ok().filter(|port| *port != 0)?),
        None => (bare, DEFAULT_STUN_PORT),
    };
    let valid = !host.is_empty() && !host.contains([':', '/', '@']);
    valid.then(|| Server {
        host: host.into(),
        port,
        tls: false,
    })
}

fn binding_request(id: Transaction) -> [u8; STUN_HEADER] {
    let mut request = [0; STUN_HEADER];
    request[..2].copy_from_slice(&BINDING_REQUEST);
    request[4..8].copy_from_slice(&STUN_COOKIE);
    request[8..].copy_from_slice(&id);
    request
}

/// Reads the address from an answer, as in section 14.2 of RFC 8489.
fn mapped_address(message: &[u8]) -> Option<SocketAddrV4> {
    if message.get(..2)? != BINDING_SUCCESS {
        return None;
    }
    let mut rest = message.get(STUN_HEADER..)?;
    loop {
        let kind = u16::from_be_bytes(rest.get(..2)?.try_into().ok()?);
        let length = usize::from(u16::from_be_bytes(rest.get(2..4)?.try_into().ok()?));
        let value = rest.get(4..4 + length)?;
        if kind == XOR_MAPPED_ADDRESS {
            let [_, 1, port @ .., a, b, c, d] = <[u8; 8]>::try_from(value).ok()? else {
                return None;
            };
            let cookie = u32::from_be_bytes(STUN_COOKIE);
            let ip = u32::from_be_bytes([a, b, c, d]) ^ cookie;
            let port = u16::from_be_bytes(port) ^ (cookie >> 16) as u16;
            return Some(SocketAddrV4::new(ip.into(), port));
        }
        rest = rest.get(4 + length.next_multiple_of(4)..)?;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn answer(id: Transaction, attributes: &[u8]) -> Vec<u8> {
        let mut message = binding_request(id).to_vec();
        message[..2].copy_from_slice(&BINDING_SUCCESS);
        message[3] = attributes.len() as u8;
        message.extend(attributes);
        message
    }

    /// 192.0.2.1:32853, from section 2.2 of RFC 5769, behind a software name.
    const ATTRIBUTES: [u8; 20] = [
        0x80, 0x22, 0, 3, b'a', b'b', b'c', 0x20, 0, 0x20, 0, 8, 0, 1, 0xa1, 0x47, 0xe1, 0x12,
        0xa6, 0x43,
    ];

    #[test]
    fn public_addresses_are_read() {
        let message = answer([7; 12], &ATTRIBUTES);
        let expected = "192.0.2.1:32853".parse().unwrap();
        assert_eq!(mapped_address(&message), Some(expected));
        for length in 0..message.len() {
            assert_eq!(mapped_address(&message[..length]), None, "{length} bytes");
        }
        let mut ipv6 = message.clone();
        ipv6[33] = 2;
        assert_eq!(mapped_address(&ipv6), None);
        let mut request = message;
        request[..2].copy_from_slice(&BINDING_REQUEST);
        assert_eq!(mapped_address(&request), None);
    }

    #[test]
    fn tunnel_packets_and_stun_are_told_apart() {
        let mut handshake = [0u8; 148];
        handshake[0] = 1;
        assert_eq!(classify(&handshake), Incoming::Tunnel);
        // A receiver index that happens to equal the cookie of STUN.
        let mut data = [0u8; 32];
        data[0] = 4;
        data[4..8].copy_from_slice(&STUN_COOKIE);
        assert_eq!(classify(&data), Incoming::Tunnel);
        assert_eq!(classify(&binding_request([1; 12])), Incoming::Stun);
        assert_eq!(classify(&answer([1; 12], &ATTRIBUTES)), Incoming::Stun);
        for other in [&b"nb"[..], &[], &[4; 40], &[0; 40]] {
            assert_eq!(classify(other), Incoming::Other);
        }
    }

    #[tokio::test]
    async fn only_the_server_that_was_asked_can_answer() {
        let direct = Direct::open().unwrap();
        let server: SocketAddrV4 = "192.0.2.9:3478".parse().unwrap();
        let (sender, mut receiver) = oneshot::channel();
        let waiting = (server.into(), sender);
        direct.waiting.lock().unwrap().insert([7; 12], waiting);
        let message = answer([7; 12], &ATTRIBUTES);
        let other = "192.0.2.8:3478".parse().unwrap();
        assert!(!direct.take_answer(&message, other));
        assert!(!direct.take_answer(&answer([8; 12], &ATTRIBUTES), server));
        assert!(receiver.try_recv().is_err());
        assert!(direct.take_answer(&message, server));
        assert_eq!(receiver.try_recv().unwrap().port(), 32853);
    }

    #[test]
    fn stun_urls_have_a_host_and_maybe_a_port() {
        let parse = |url| parse_url(url).map(|s| (s.host, s.port));
        let expected = |port| Some(("stun.example".to_string(), port));
        assert_eq!(parse("stun:stun.example:443"), expected(443));
        assert_eq!(parse("stun:stun.example"), expected(3478));
        assert_eq!(parse("stun.example:5555"), expected(5555));
        for bad in [
            "",
            "stun:",
            "stun:a:b",
            "stun:a:0",
            "stun:[::1]:3478",
            "stun:a/b:1",
        ] {
            assert_eq!(parse(bad), None, "{bad}");
        }
    }

    #[test]
    fn an_address_can_lead_to_several_peers() {
        let sources = Sources::default();
        let [a, b] = ["10.0.0.1:1", "10.0.0.1:2"].map(|a| a.parse().unwrap());
        for peer in ["x", "y", "x"] {
            sources.add(a, peer);
        }
        sources.add(b, "x");
        assert_eq!(
            [0, 1, 2].map(|n| sources.nth(a, n)),
            [Some("x"), Some("y"), None]
        );
        sources.remove_unless("x", |address| *address == b);
        assert_eq!(sources.nth(a, 0), Some("y"));
        assert_eq!(sources.nth(b, 0), Some("x"));
        sources.remove_unless("x", |_| false);
        assert_eq!(sources.nth(b, 0), None);
    }

    #[test]
    fn a_peer_cannot_fill_the_sources() {
        let sources = Sources::default();
        let at = |n: u32| SocketAddrV4::new(Ipv4Addr::from(0x0a00_0000 + n), 1);
        sources.add(at(0), 2);
        for n in 0..10_000 {
            sources.add(at(n), 1);
        }
        assert!(sources.0.read().unwrap().len() <= MAX_SOURCES_PER_PEER + 1);
        assert_eq!(sources.nth(at(9_999), 0), Some(1), "the newest is known");
        assert_eq!(sources.nth(at(0), 0), Some(2), "other peers keep theirs");
    }
}
