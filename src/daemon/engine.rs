//! One connected session: the peers, their tunnels, and the paths between them.

use crate::config::Profile;
use crate::crypto::{Key, SealedChannel};
use crate::direct::{Direct, Sources, StunStatus};
use crate::dns::{self, Family};
use crate::firewall::{Ends, Firewall};
use crate::ice::{is_controlling, DirectPath, Terms};
use crate::inbound::{self, Access, Kind};
use crate::log::{debug, info, warning};
use crate::management::{needs_login, Management, VERSION};
use crate::net::{Backoff, Dialer, Server};
use crate::proto::management::{
    host_config::Protocol, NetbirdConfig, NetworkMap, PeerConfig, RemotePeerConfig, SyncResponse,
};
use crate::proto::signalexchange::{body::Type, Body};
use crate::relay::{peer_id, Packet, PeerId, RelayAccess, RelayConn, Relays};
use crate::routes::{overlay_ip, Lookup, Routes};
use crate::signal::Signal;
use crate::socks;
use crate::stack::{OverlayStream, Stack, DEFAULT_MTU};
use crate::tun::{self, Interface};
use boringtun::noise::{Tunn, TunnResult};
use futures_util::future::{BoxFuture, FutureExt};
use paths::{PeerIce, Way};
use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4};
use std::sync::{Arc, Mutex, RwLock, Weak};
use std::time::{Duration, SystemTime};
use tokio::net::TcpListener;
use tokio::sync::{mpsc, watch, Notify, Semaphore};
use tokio::time::{sleep_until, timeout, Instant};
use tokio_util::{sync::CancellationToken, task::TaskTracker};
use tonic::Status;

mod paths;

const ENV_FORCE_RELAY: &str = "NB_FORCE_RELAY";
const KEEPALIVE_SECS: u16 = 25;
const TIMER_TICK: Duration = Duration::from_secs(1);
/// Twice the longest WireGuard handshake interval, less a margin: the path is dead.
const HANDSHAKE_LIMIT: Duration = Duration::from_secs(210);
const FIRST_HANDSHAKE_LIMIT: Duration = Duration::from_secs(60);
/// The peer may still be setting up its side when the first handshake arrives, and
/// WireGuard would wait five seconds to repeat it.
const EAGER_HANDSHAKES: Duration = Duration::from_secs(5);
const MIN_OFFER_INTERVAL: Duration = Duration::from_secs(2);
/// How long to wait before looking for a direct path again, after losing one and after not
/// finding any.
const LOST_RETRY: Duration = Duration::from_secs(1);
const FIRST_DIRECT_RETRY: Duration = Duration::from_secs(5);
const LAST_DIRECT_RETRY: Duration = Duration::from_secs(3600);
const RESOLVE_TIMEOUT: Duration = Duration::from_secs(10);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(30);
const STOP_TIMEOUT: Duration = Duration::from_secs(5);
const PACKET_QUEUE: usize = 1024;
/// Room for a full packet with its WireGuard framing, or a handshake message.
const TUNNEL_BUFFER: usize = 2048;

/// How a session offers the overlay to the apps on this device.
pub enum Transport {
    /// As a proxy, with a TCP/IP stack inside this process.
    Netstack { proxy: TcpListener, proxy_port: u16 },
    /// As a network interface.
    Tun(Arc<Interface>),
}

enum Overlay {
    Netstack {
        stack: Stack,
        /// Never offered to peers, since the proxy has no login.
        proxy_port: u16,
    },
    Tun {
        interface: Arc<Interface>,
        firewall: Mutex<Firewall>,
    },
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Phase {
    Idle,
    Connecting,
    Connected,
    NeedsLogin,
    LoginFailed,
}

/// The state of a connection to one of the servers, as shown to the user.
#[derive(Clone, Default)]
pub struct Link {
    pub url: String,
    pub connected: bool,
    pub error: String,
}

/// What a peer says through the Signal service.
pub enum PeerMessage {
    Offer(Invitation),
    Answer(Invitation),
    /// An address where the peer may be reachable.
    Candidate(String),
    WentIdle,
}

pub struct Invitation {
    /// The relay address the peer can be met at, if it has one.
    pub relay: Option<String>,
    /// Missing if the peer does not look for a direct path.
    pub terms: Option<Terms>,
}

enum PeerEvent {
    /// With the relay address of the peer.
    Offer(Option<String>),
    Answer(Option<String>),
    WentIdle,
    /// There is traffic for a peer without a path.
    Wanted,
    Stale,
}

pub struct Peer {
    pub key: Key,
    id: PeerId,
    pub channel: SealedChannel,
    tunnel: Mutex<Tunn>,
    path: Mutex<PeerPath>,
    pub about: Mutex<PeerAbout>,
    events: mpsc::Sender<PeerEvent>,
    direct: Option<Arc<Direct>>,
    ice: Mutex<PeerIce>,
    /// Tells the task of this peer that its direct path changed.
    direct_changed: Notify,
    removed: CancellationToken,
}

struct PeerPath {
    way: Way,
    /// Since when there is a way, or none.
    changed: Instant,
    changed_at: SystemTime,
    idle: bool,
}

#[derive(Clone)]
pub struct PeerAbout {
    pub name: String,
    pub ip: Ipv4Addr,
}

/// A snapshot for the status display.
pub struct PeerStatus {
    pub key: Key,
    pub about: PeerAbout,
    pub state: &'static str,
    pub changed_at: SystemTime,
    pub relay: Option<String>,
    pub direct: Option<DirectPath>,
    pub handshake_age: Option<Duration>,
    pub sent: usize,
    pub received: usize,
}

impl Peer {
    fn new(
        profile: &Profile,
        direct: Option<Arc<Direct>>,
        key: Key,
        about: PeerAbout,
    ) -> Option<(Arc<Self>, mpsc::Receiver<PeerEvent>)> {
        let secret = profile.secret();
        let channel = SealedChannel::new(&secret, key)?;
        let tunnel = Tunn::new(
            secret,
            key.0.into(),
            profile.preshared(),
            Some(KEEPALIVE_SECS),
            // boringtun keeps the low 8 bits for its sessions.
            rand::random::<u32>() >> 8,
            None,
        );
        let (events, receiver) = mpsc::channel(8);
        let peer = Self {
            key,
            id: peer_id(key),
            channel,
            tunnel: Mutex::new(tunnel),
            path: Mutex::new(PeerPath {
                way: Way::default(),
                changed: Instant::now(),
                changed_at: SystemTime::now(),
                idle: false,
            }),
            about: Mutex::new(about),
            events,
            direct,
            ice: Mutex::default(),
            direct_changed: Notify::new(),
            removed: CancellationToken::new(),
        };
        Some((Arc::new(peer), receiver))
    }

    fn notify(&self, event: PeerEvent) {
        // A full queue means the task is already busy with this peer.
        let _ = self.events.try_send(event);
    }

    fn way(&self) -> Way {
        self.path.lock().expect("path lock").way.clone()
    }

    fn relay(&self) -> Option<Arc<RelayConn>> {
        self.path.lock().expect("path lock").way.relay.clone()
    }

    fn direct_path(&self) -> Option<DirectPath> {
        self.path.lock().expect("path lock").way.direct.clone()
    }

    /// Changes the path and returns whether it is the first one to the peer.
    fn change_path(&self, change: impl FnOnce(&mut PeerPath)) -> bool {
        let mut path = self.path.lock().expect("path lock");
        let before = path.way.exists();
        change(&mut path);
        let exists = path.way.exists();
        path.changed_at = SystemTime::now();
        if exists != before {
            path.changed = Instant::now();
        }
        exists && !before
    }

    fn set_relay(&self, relay: Option<Arc<RelayConn>>, idle: bool) {
        let replaces = relay.is_some();
        let first = self.change_path(|path| {
            path.way.relay = relay;
            path.idle = idle;
            if replaces && path.way.direct.is_none() {
                path.changed = Instant::now();
            }
        });
        if first {
            self.start_handshake();
        }
    }

    fn set_direct(&self, direct: Option<DirectPath>) {
        if self.direct_path() == direct {
            return;
        }
        if self.change_path(|path| path.way.direct = direct) {
            self.start_handshake();
        }
        self.direct_changed.notify_one();
    }

    fn transmit(&self, packet: &[u8]) {
        let way = self.way();
        if let (Some(path), Some(direct)) = (&way.direct, &self.direct) {
            if direct.send(packet, path.remote) {
                return;
            }
        }
        match way.relay {
            Some(relay) => relay.send(&self.id, packet),
            None if way.direct.is_some() => {}
            None => self.notify(PeerEvent::Wanted),
        }
    }

    fn send(&self, packet: &[u8]) {
        let mut buffer = [0u8; TUNNEL_BUFFER];
        let mut tunnel = self.tunnel.lock().expect("tunnel lock");
        if let TunnResult::WriteToNetwork(sealed) = tunnel.encapsulate(packet, &mut buffer) {
            self.transmit(sealed);
        }
    }

    fn start_handshake(&self) {
        let mut buffer = [0u8; TUNNEL_BUFFER];
        let mut tunnel = self.tunnel.lock().expect("tunnel lock");
        if let TunnResult::WriteToNetwork(sealed) =
            tunnel.format_handshake_initiation(&mut buffer, true)
        {
            self.transmit(sealed);
        }
    }

    fn run_timers(&self) {
        let mut buffer = [0u8; TUNNEL_BUFFER];
        let since = {
            let path = self.path.lock().expect("path lock");
            if !path.way.exists() {
                return;
            }
            path.changed.elapsed()
        };
        let mut tunnel = self.tunnel.lock().expect("tunnel lock");
        let handshake_age = tunnel.stats().0;
        let shaken = handshake_age.is_some_and(|age| age <= since);
        let result = match !shaken && since < EAGER_HANDSHAKES {
            true => tunnel.format_handshake_initiation(&mut buffer, true),
            false => tunnel.update_timers(&mut buffer),
        };
        if let TunnResult::WriteToNetwork(sealed) = result {
            self.transmit(sealed);
        }
        let stale = match handshake_age {
            Some(age) => age > HANDSHAKE_LIMIT && since > HANDSHAKE_LIMIT,
            None => since > FIRST_HANDSHAKE_LIMIT,
        };
        if stale {
            self.notify(PeerEvent::Stale);
        }
    }

    fn status(&self) -> PeerStatus {
        let (handshake_age, sent, received, _, _) =
            self.tunnel.lock().expect("tunnel lock").stats();
        let path = self.path.lock().expect("path lock");
        PeerStatus {
            key: self.key,
            about: self.about.lock().expect("about lock").clone(),
            state: match (path.way.exists(), path.idle) {
                (true, _) => "Connected",
                (false, true) => "Idle",
                (false, false) => "Connecting",
            },
            changed_at: path.changed_at,
            relay: path.way.relay.as_ref().map(|r| r.address.clone()),
            direct: path.way.direct.clone(),
            handshake_age,
            sent,
            received,
        }
    }
}

#[derive(Default)]
struct Peers {
    by_key: HashMap<Key, Arc<Peer>>,
    by_id: HashMap<PeerId, Arc<Peer>>,
}

pub struct Session {
    /// For handing the session to the tasks it starts.
    me: Weak<Session>,
    pub profile: Profile,
    pub public: Key,
    dialer: Arc<Dialer>,
    phase: watch::Sender<Phase>,
    overlay: Overlay,
    /// Counts how often the device moved to another network, as far as that is noticed.
    moves: watch::Sender<u64>,
    relays: Relays,
    /// Missing if this device only uses relays.
    direct: Option<Arc<Direct>>,
    /// Which peers the packets from an address may belong to.
    sources: Sources<Key>,
    /// Set when the checks of a negotiation may be due earlier than planned.
    ice_changed: Notify,
    pub signal: Signal,
    peers: RwLock<Peers>,
    routes: RwLock<Routes>,
    access: RwLock<Access>,
    inbound_slots: Arc<Semaphore>,
    local: Mutex<Local>,
    pub management: Mutex<Link>,
    token: CancellationToken,
    tasks: TaskTracker,
}

#[derive(Clone, Default)]
pub struct Local {
    pub ip: Option<Ipv4Addr>,
    /// The address with its prefix length, as Management writes it.
    pub address: String,
    pub name: String,
    serial: Option<u64>,
}

#[derive(Debug, PartialEq)]
pub enum DialError {
    /// No peer carries the address. It is never tried outside the overlay instead.
    NoRoute,
    UnknownName,
    Refused,
    TimedOut,
}

impl Session {
    pub fn start(
        profile: Profile,
        dialer: Arc<Dialer>,
        phase: watch::Sender<Phase>,
        transport: Transport,
    ) -> Arc<Self> {
        let (packets, incoming) = mpsc::channel(PACKET_QUEUE);
        let public = profile.public_key();
        let (overlay, proxy) = match transport {
            Transport::Netstack { proxy, proxy_port } => {
                let stack = Stack::new(profile.mtu.map_or(DEFAULT_MTU, usize::from));
                (Overlay::Netstack { stack, proxy_port }, Some(proxy))
            }
            Transport::Tun(interface) => {
                let firewall = Mutex::default();
                let overlay = Overlay::Tun {
                    interface,
                    firewall,
                };
                (overlay, None)
            }
        };
        let session = Arc::new_cyclic(|me| Self {
            me: me.clone(),
            public,
            overlay,
            moves: watch::Sender::new(0),
            relays: Relays::new(dialer.clone(), public, packets),
            direct: open_direct(&profile),
            sources: Sources::default(),
            ice_changed: Notify::new(),
            signal: Signal::new(dialer.clone(), &profile),
            peers: RwLock::default(),
            routes: RwLock::new(Routes::new(profile.selection.clone())),
            access: RwLock::default(),
            inbound_slots: Arc::new(Semaphore::new(inbound::MAX_CONNECTIONS)),
            local: Mutex::default(),
            management: Mutex::new(Link {
                url: profile.management_url.clone(),
                ..Default::default()
            }),
            token: CancellationToken::new(),
            tasks: TaskTracker::new(),
            profile,
            dialer,
            phase,
        });
        session.set_phase(Phase::Connecting);

        let s = session.clone();
        session.spawn(async move { s.follow_management().await });
        let s = session.clone();
        session.spawn(async move { s.signal.run(&s, s.moves.subscribe()).await });
        let s = session.clone();
        session.spawn(async move { s.relays.run(s.moves.subscribe()).await });
        let s = session.clone();
        session.spawn(async move { s.receive_packets(incoming).await });
        let s = session.clone();
        session.spawn(async move { s.send_packets().await });
        let s = session.clone();
        session.spawn(async move { s.run_timers().await });
        if let Some(direct) = session.direct.clone() {
            session.spawn(async move { direct.discover().await });
            let s = session.clone();
            session.spawn(async move { s.receive_direct().await });
            let s = session.clone();
            session.spawn(async move { s.run_checks().await });
        }
        if let Some(proxy) = proxy {
            let s = session.clone();
            session.spawn(async move { socks::serve(proxy, s).await });
        }
        let s = session.clone();
        session.spawn(async move { s.follow_moves().await });
        session
    }

    /// Runs a task that ends with the session.
    pub fn spawn(&self, task: impl std::future::Future<Output = ()> + Send + 'static) {
        self.tasks
            .spawn(self.token.clone().run_until_cancelled_owned(task));
    }

    pub async fn stop(&self) {
        self.token.cancel();
        self.tasks.close();
        let _ = timeout(STOP_TIMEOUT, self.tasks.wait()).await;
        self.release_interface();
    }

    fn release_interface(&self) {
        if let Overlay::Tun { interface, .. } = &self.overlay {
            if let Err(error) = interface.configure(None) {
                info!("{error}");
            }
        }
    }

    /// Passes on that the device moved, which only tun mode can notice.
    async fn follow_moves(&self) {
        if let Overlay::Tun { interface, .. } = &self.overlay {
            let mut moves = interface.moves();
            while moves.changed().await.is_ok() {
                self.forget_directions();
                self.moves.send_modify(|count| *count += 1);
            }
        }
    }

    pub fn is_stopped(&self) -> bool {
        self.token.is_cancelled()
    }

    /// A stopped session must not overwrite what came after it. The check runs under the
    /// lock of the phase, and stopping always precedes setting the next phase.
    fn set_phase(&self, phase: Phase) {
        self.phase.send_if_modified(|current| {
            if self.token.is_cancelled() || *current == phase {
                return false;
            }
            *current = phase;
            true
        });
    }

    /// Reports the session as connected once peers are known and can be signaled.
    pub fn check_ready(&self) {
        let known = self.local.lock().expect("local lock").serial.is_some();
        if known && self.signal.link().connected {
            self.set_phase(Phase::Connected);
        }
    }

    async fn follow_management(&self) {
        let mut backoff = Backoff::new(Duration::from_secs(1), Duration::from_secs(30));
        let mut moves = self.moves.subscribe();
        loop {
            moves.mark_unchanged();
            let mut moved = false;
            let error = tokio::select! {
                result = self.sync(&mut backoff) => match result {
                    Ok(()) => Status::unavailable("the server closed the connection"),
                    Err(error) => error,
                },
                Ok(()) = moves.changed() => {
                    moved = true;
                    Status::unavailable("the network changed")
                }
            };
            info!("management connection: {}", error.message());
            {
                let mut link = self.management.lock().expect("management lock");
                link.connected = false;
                link.error = error.message().to_string();
            }
            if needs_login(&error) {
                self.set_phase(Phase::NeedsLogin);
                // Management withdrew the registration, so the tunnels end too.
                self.token.cancel();
                self.release_interface();
                return;
            }
            if !moved {
                backoff.wait(&mut moves).await;
            }
        }
    }

    async fn sync(&self, backoff: &mut Backoff) -> Result<(), Status> {
        let mut management = Management::connect(&self.dialer, &self.profile).await?;
        management.login(String::new(), String::new()).await?;
        let mut updates = management.sync().await?;
        while let Some(update) = updates.message().await? {
            let update = management.open_update(update)?;
            backoff.reset();
            {
                let mut link = self.management.lock().expect("management lock");
                link.connected = true;
                link.error.clear();
            }
            self.apply(update);
        }
        Ok(())
    }

    fn apply(&self, update: SyncResponse) {
        if let Some(config) = &update.netbird_config {
            self.apply_servers(config);
        }
        if let Some(map) = &update.network_map {
            self.apply_map(map);
            self.check_ready();
        }
    }

    fn apply_servers(&self, config: &NetbirdConfig) {
        if let Some(relay) = &config.relay {
            match RelayAccess::new(
                relay.urls.clone(),
                &relay.token_payload,
                &relay.token_signature,
            ) {
                Ok(access) => self.relays.set_access(access),
                Err(error) => info!("ignoring the relay settings: {error}"),
            }
        }
        if let Some(direct) = self.direct.as_ref().filter(|_| !config.stuns.is_empty()) {
            direct.set_servers(config.stuns.iter().map(|stun| stun.uri.clone()));
        }
        if let Some(signal) = &config.signal {
            let tls = signal.protocol() == Protocol::Https;
            match parse_authority(&signal.uri, tls) {
                Some(server) => self.signal.set_server(server),
                None => info!("ignoring an invalid signal address"),
            }
        }
    }

    fn apply_map(&self, map: &NetworkMap) {
        let name = {
            let mut local = self.local.lock().expect("local lock");
            if local.serial.is_some_and(|serial| serial > map.serial) {
                return;
            }
            local.serial = Some(map.serial);
            if let Some(config) = &map.peer_config {
                local.name = config.fqdn.clone();
                local.address = config.address.clone();
                let ip = config
                    .address
                    .split('/')
                    .next()
                    .and_then(|ip| ip.parse().ok());
                let changed = local.ip != ip;
                local.ip = ip;
                self.set_address(config, ip.filter(|_| changed));
            }
            local.name.clone()
        };
        *self.access.write().expect("access lock") = Access::new(map);
        self.routes.write().expect("routes lock").update(
            map,
            self.public,
            &name,
            // Only the overlay itself is routed to the interface.
            !self.profile.disable_client_routes && !self.is_tun(),
        );
        self.update_peers(&map.remote_peers);
    }

    /// `changed` is the address, if it differs from the one before.
    fn set_address(&self, config: &PeerConfig, changed: Option<Ipv4Addr>) {
        match &self.overlay {
            Overlay::Netstack { stack, .. } => {
                if let Some(ip) = changed {
                    stack.set_address(ip);
                }
            }
            Overlay::Tun { interface, .. } => {
                let settings = tun::Settings::new(&config.address, self.profile.mtu, config.mtu);
                let result = settings.and_then(|settings| interface.configure(Some(settings)));
                if let Err(error) = result {
                    interface.fail(error);
                }
            }
        }
    }

    fn update_peers(&self, remote: &[RemotePeerConfig]) {
        let mut wanted = HashMap::new();
        for config in remote {
            if let (Some(key), Some(ip)) = (
                Key::parse(&config.wg_pub_key),
                overlay_ip(&config.allowed_ips),
            ) {
                let name = config.fqdn.clone();
                wanted.insert(key, PeerAbout { name, ip });
            }
        }

        let mut added = Vec::new();
        {
            let mut peers = self.peers.write().expect("peers lock");
            peers.by_id.retain(|_, peer| wanted.contains_key(&peer.key));
            peers.by_key.retain(|key, peer| {
                let keep = wanted.contains_key(key);
                if !keep {
                    peer.removed.cancel();
                }
                keep
            });
            for (key, about) in wanted {
                if let Some(peer) = peers.by_key.get(&key) {
                    *peer.about.lock().expect("about lock") = about;
                    continue;
                }
                let Some((peer, events)) =
                    Peer::new(&self.profile, self.direct.clone(), key, about)
                else {
                    info!("ignoring a peer with an unusable key");
                    continue;
                };
                peers.by_id.insert(peer.id, peer.clone());
                peers.by_key.insert(key, peer.clone());
                added.push((peer, events));
            }
        }
        for (peer, events) in added {
            let Some(session) = self.me.upgrade() else {
                return;
            };
            self.spawn(async move {
                let removed = peer.removed.clone();
                removed
                    .run_until_cancelled(session.maintain_peer(&peer, events))
                    .await;
                peer.end_negotiation();
                peer.set_relay(None, false);
                session.forget_sources(peer.key);
            });
        }
    }

    pub fn peer(&self, key: Key) -> Option<Arc<Peer>> {
        self.peers
            .read()
            .expect("peers lock")
            .by_key
            .get(&key)
            .cloned()
    }

    fn is_connected(&self, key: Key) -> bool {
        self.peer(key).is_some_and(|peer| peer.way().exists())
    }

    /// Takes a message of the Signal service. Candidates only make sense after the offer
    /// or answer before them, so those have to be handled here and in order.
    pub fn receive_signal(&self, peer: &Arc<Peer>, message: PeerMessage) {
        match message {
            PeerMessage::Offer(invitation) => {
                self.negotiate(peer, invitation.terms.as_ref());
                peer.notify(PeerEvent::Offer(invitation.relay));
            }
            PeerMessage::Answer(invitation) => {
                self.negotiate(peer, invitation.terms.as_ref());
                peer.notify(PeerEvent::Answer(invitation.relay));
            }
            PeerMessage::Candidate(text) => self.add_candidate(peer, &text),
            PeerMessage::WentIdle => peer.notify(PeerEvent::WentIdle),
        }
    }

    /// Keeps a path to one peer: offers to meet at a relay until it answers, and starts
    /// over when the path breaks. Offers also ask for a direct path, so while there is none
    /// they go on at a slower pace.
    async fn maintain_peer(&self, peer: &Peer, mut events: mpsc::Receiver<PeerEvent>) {
        let mut backoff = Backoff::new(Duration::from_secs(1), Duration::from_secs(45));
        let mut direct_backoff = Backoff::new(FIRST_DIRECT_RETRY, LAST_DIRECT_RETRY);
        let mut moves = self.moves.subscribe();
        let mut idle = false;
        let mut last_offer = None::<Instant>;
        let mut next_offer = Instant::now();
        let mut next_direct = None::<Instant>;
        let mut was_direct = false;
        // Meeting takes a while if the peer is not at the relay yet.
        let mut meeting: BoxFuture<()> = std::future::pending().boxed();
        let mut meeting_at = None::<String>;
        loop {
            let way = peer.way();
            let (has_relay, is_direct) = (way.relay.is_some(), way.direct.is_some());
            if has_relay {
                backoff.reset();
            }
            if is_direct {
                direct_backoff.reset();
                next_direct = None;
            } else if was_direct {
                next_direct = Some(Instant::now() + LOST_RETRY);
            }
            was_direct = is_direct;
            let wants_direct = has_relay && !is_direct && peer.needs_negotiation();
            if wants_direct && next_direct.is_none() {
                next_direct = Some(Instant::now() + direct_backoff.delay());
            }
            let due = match (has_relay, next_direct.filter(|_| wants_direct)) {
                (true, due) => due,
                (false, _) => Some(next_offer),
            };
            let lost = async {
                match &way.relay {
                    Some(relay) => relay.lost(&peer.id).await,
                    None => std::future::pending().await,
                }
            };
            tokio::select! {
                event = events.recv() => match event {
                    None => return,
                    Some(PeerEvent::Offer(address)) => {
                        idle = false;
                        if let Err(error) = self.signal_peer(peer, Type::Answer).await {
                            debug!("answer {}: {error}", peer.key);
                        }
                        if meeting_at.is_none() || meeting_at != address {
                            meeting_at.clone_from(&address);
                            meeting = self.meet(peer, address).boxed();
                        }
                        next_offer = Instant::now() + backoff.delay();
                    }
                    Some(PeerEvent::Answer(address)) => {
                        idle = false;
                        if meeting_at.is_none() || meeting_at != address {
                            meeting_at.clone_from(&address);
                            meeting = self.meet(peer, address).boxed();
                        }
                    }
                    Some(PeerEvent::WentIdle) => {
                        idle = true;
                        meeting = std::future::pending().boxed();
                        meeting_at = None;
                        peer.end_negotiation();
                        peer.set_relay(None, true);
                    }
                    Some(PeerEvent::Wanted) => {
                        if !way.exists() {
                            idle = false;
                            let earliest = last_offer.map(|at| at + MIN_OFFER_INTERVAL);
                            let earliest = earliest.unwrap_or(next_offer);
                            next_offer = next_offer.min(earliest);
                        }
                    }
                    Some(PeerEvent::Stale) => {
                        debug!("no handshake with {}, reconnecting", peer.key);
                        peer.end_negotiation();
                        peer.set_relay(None, false);
                        next_offer = Instant::now();
                    }
                },
                _ = &mut meeting => {
                    meeting = std::future::pending().boxed();
                    meeting_at = None;
                }
                _ = peer.direct_changed.notified() => {}
                Ok(()) = moves.changed() => {
                    direct_backoff.reset();
                    next_direct = Some(Instant::now() + LOST_RETRY);
                }
                _ = lost => {
                    debug!("lost {}", peer.key);
                    peer.set_relay(None, false);
                    // The network may have changed, which only tun mode notices itself.
                    direct_backoff.reset();
                    next_offer = Instant::now() + backoff.delay();
                }
                _ = sleep_until(due.unwrap_or(next_offer)), if due.is_some() && !idle => {
                    last_offer = Some(Instant::now());
                    match self.signal_peer(peer, Type::Offer).await {
                        Ok(()) => {
                            next_offer = Instant::now() + backoff.delay();
                            next_direct = Some(Instant::now() + direct_backoff.delay());
                        }
                        // Signal or the relay is still starting.
                        Err(_) => {
                            next_offer = Instant::now() + MIN_OFFER_INTERVAL / 2;
                            next_direct = Some(next_offer);
                        }
                    }
                }
            }
        }
    }

    async fn signal_peer(&self, peer: &Peer, kind: Type) -> Result<(), String> {
        let home = self.relays.home().ok_or("not connected to a relay")?;
        let (payload, session_id, port) = match &self.direct {
            Some(direct) => {
                let terms = peer.terms();
                let session = terms.session.map(Vec::from);
                (terms.payload(), session, direct.port())
            }
            // Empty credentials ask the peer to use the relay only.
            None => (":".into(), None, 0),
        };
        let body = Body {
            r#type: kind.into(),
            payload,
            session_id,
            wg_listen_port: port.into(),
            net_bird_version: VERSION.into(),
            relay_server_address: Some(home.address.clone()),
            sender_key: Some(self.public.0.to_vec()),
            ..Default::default()
        };
        self.signal.send(peer, &body).await
    }

    async fn meet(&self, peer: &Peer, address: Option<String>) {
        match self.try_meet(peer, address).await {
            Ok(()) => {}
            Err(error) => debug!("meet {}: {error}", peer.key),
        }
    }

    async fn try_meet(&self, peer: &Peer, address: Option<String>) -> Result<(), String> {
        let address = address
            .filter(|a| !a.is_empty())
            .ok_or("the peer has no relay")?;
        // Both sides have to choose the same relay: the one of the peer whose encoded key
        // sorts higher.
        let address = if is_controlling(self.public, peer.key) {
            self.relays
                .home()
                .ok_or("not connected to a relay")?
                .address
                .clone()
        } else {
            address
        };
        if peer
            .relay()
            .is_some_and(|r| r.address == address && !r.is_closed())
        {
            return Ok(());
        }
        let relay = self.relays.at(&address).await?;
        relay.wait_online(&peer.id).await?;
        peer.set_relay(Some(relay), false);
        Ok(())
    }

    async fn receive_packets(&self, mut incoming: mpsc::Receiver<Packet>) {
        while let Some(packet) = incoming.recv().await {
            let peers = self.peers.read().expect("peers lock");
            let peer = peers.by_id.get(&packet.from).cloned();
            drop(peers);
            if let Some(peer) = peer {
                self.receive_packet(&peer, None, &packet.data);
            }
        }
    }

    /// Returns whether the packet belongs to the tunnel of this peer.
    fn receive_packet(&self, peer: &Peer, from: Option<IpAddr>, data: &[u8]) -> bool {
        let mut buffer = vec![0u8; TUNNEL_BUFFER.max(data.len())];
        let mut tunnel = peer.tunnel.lock().expect("tunnel lock");
        let mut input = data;
        loop {
            match tunnel.decapsulate(from, input, &mut buffer) {
                TunnResult::WriteToNetwork(reply) => {
                    peer.transmit(reply);
                    // Packets that waited for the handshake come out one at a time.
                    input = &[];
                }
                TunnResult::WriteToTunnelV4(packet, source) => {
                    self.accept_packet(peer, source, packet);
                    return true;
                }
                TunnResult::Err(_) => return false,
                _ => return true,
            }
        }
    }

    fn accept_packet(&self, peer: &Peer, source: Ipv4Addr, packet: &[u8]) {
        match &self.overlay {
            Overlay::Netstack { stack, proxy_port } => {
                self.accept_in_netstack(stack, *proxy_port, peer, source, packet);
            }
            Overlay::Tun {
                interface,
                firewall,
            } => self.accept_in_tun(interface, firewall, peer, packet),
        }
    }

    fn accept_in_tun(
        &self,
        interface: &Interface,
        firewall: &Mutex<Firewall>,
        peer: &Peer,
        packet: &[u8],
    ) {
        let Some(own) = self.own_ip() else { return };
        let peer = peer.about.lock().expect("about lock").ip;
        let access = self.access.read().expect("access lock");
        let admitted = firewall.lock().expect("firewall lock").admits(
            packet,
            Ends { peer, own },
            std::time::Instant::now(),
            |protocol, port| {
                !self.profile.block_inbound && access.allows_traffic(peer, protocol, port)
            },
        );
        drop(access);
        if !admitted {
            debug!("refusing a packet from {peer}");
        } else if let Err(error) = interface.send(packet) {
            debug!("deliver a packet: {error}");
        }
    }

    fn accept_in_netstack(
        &self,
        stack: &Stack,
        proxy_port: u16,
        peer: &Peer,
        source: Ipv4Addr,
        packet: &[u8],
    ) {
        let Some(kind) = inbound::classify(packet) else {
            return;
        };
        if kind == Kind::Reply {
            let routes = self.routes.read().expect("routes lock");
            if routes.may_send_from(peer.key, source) {
                stack.receive(packet);
            }
            return;
        }
        // Checked for each packet, so withdrawing access also ends open connections.
        let is_peer = peer.about.lock().expect("about lock").ip == source;
        let access = self.access.read().expect("access lock");
        if self.profile.block_inbound || !is_peer || !access.allows(source, kind) {
            debug!("refusing {kind:?} from {source}");
            return;
        }
        match kind {
            Kind::Opening(port) | Kind::Service(port)
                if inbound::local_port(port) == proxy_port => {}
            Kind::Opening(port) => self.connect_peer(stack, port, packet),
            Kind::Service(_) => stack.receive(packet),
            Kind::Ping => self.answer_ping(stack, packet),
            Kind::Reply => {}
        }
    }

    fn answer_ping(&self, stack: &Stack, packet: &[u8]) {
        let here = self.own_ip().map(|ip| ip.octets());
        if packet.get(16..20) == here.as_ref().map(|ip| &ip[..]) {
            if let Some(reply) = inbound::answer_ping(packet) {
                stack.send(reply);
            }
        }
    }

    fn connect_peer(&self, stack: &Stack, port: u16, opening: &[u8]) {
        let Ok(slot) = self.inbound_slots.clone().try_acquire_owned() else {
            info!("too many incoming connections, refusing another");
            return;
        };
        let (stack, opening) = (stack.clone(), opening.to_vec());
        self.spawn(async move {
            let _slot = slot;
            if let Err(error) = inbound::connect_peer(&stack, port, &opening).await {
                debug!("incoming connection to port {port}: {error}");
            }
        });
    }

    async fn send_packets(&self) {
        match &self.overlay {
            Overlay::Netstack { stack, .. } => self.send_from_netstack(stack).await,
            Overlay::Tun {
                interface,
                firewall,
            } => {
                let error = self.send_from_tun(interface, firewall).await;
                interface.fail(format!("read from {}: {error}", tun::NAME));
            }
        }
    }

    async fn send_from_netstack(&self, stack: &Stack) {
        loop {
            let (packets, delay) = stack.poll();
            for packet in packets {
                let Some(target) = packet.get(16..20) else {
                    continue;
                };
                let target = <[u8; 4]>::try_from(target).expect("four bytes").into();
                self.send_to(target, &packet);
            }
            stack.wait(delay).await;
        }
    }

    async fn send_from_tun(&self, interface: &Interface, firewall: &Mutex<Firewall>) -> io::Error {
        let mut buffer = [0u8; TUNNEL_BUFFER];
        loop {
            let packet = match interface.receive(&mut buffer).await {
                // Someone raised the MTU of the interface. Peers cannot take such packets.
                Ok(length) if length > usize::from(*tun::MTU_RANGE.end()) => continue,
                Ok(length) => &buffer[..length],
                Err(error) => return error,
            };
            let Some(own) = self.own_ip() else { continue };
            let now = std::time::Instant::now();
            let target = firewall
                .lock()
                .expect("firewall lock")
                .outgoing(packet, own, now);
            if let Some(target) = target {
                self.send_to(target, packet);
            }
        }
    }

    fn send_to(&self, target: Ipv4Addr, packet: &[u8]) {
        if let Some(peer) = self.route(target).and_then(|key| self.peer(key)) {
            peer.send(packet);
        }
    }

    async fn run_timers(&self) {
        let mut tick = tokio::time::interval(TIMER_TICK);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tick.tick().await;
            let peers: Vec<_> = self.all_peers();
            for peer in peers {
                peer.run_timers();
            }
        }
    }

    fn all_peers(&self) -> Vec<Arc<Peer>> {
        let peers = self.peers.read().expect("peers lock");
        peers.by_key.values().cloned().collect()
    }

    fn route(&self, ip: Ipv4Addr) -> Option<Key> {
        let routes = self.routes.read().expect("routes lock");
        routes.peer_for(ip, |key| self.is_connected(key))
    }

    /// Opens a connection through the overlay.
    pub async fn dial(&self, host: &str, port: u16) -> Result<OverlayStream, DialError> {
        let ip = match host.parse::<IpAddr>() {
            Ok(IpAddr::V4(ip)) => ip,
            Ok(IpAddr::V6(_)) => return Err(DialError::NoRoute),
            Err(_) => self.resolve(host).await?,
        };
        self.dial_ip(SocketAddrV4::new(ip, port), CONNECT_TIMEOUT)
            .await
    }

    async fn dial_ip(
        &self,
        target: SocketAddrV4,
        limit: Duration,
    ) -> Result<OverlayStream, DialError> {
        if self.route(*target.ip()).is_none() {
            return Err(DialError::NoRoute);
        }
        // Only the proxy opens connections, and tun mode has none.
        let Overlay::Netstack { stack, .. } = &self.overlay else {
            return Err(DialError::NoRoute);
        };
        match timeout(limit, stack.connect(target)).await {
            Ok(Ok(stream)) => Ok(stream),
            Ok(Err(error)) if error.kind() == io::ErrorKind::ConnectionRefused => {
                Err(DialError::Refused)
            }
            Ok(Err(_)) => Err(DialError::NoRoute),
            Err(_) => Err(DialError::TimedOut),
        }
    }

    async fn resolve(&self, name: &str) -> Result<Ipv4Addr, DialError> {
        let lookup = self.routes.read().expect("routes lock").lookup(name);
        match lookup {
            Lookup::Address(ip) => Ok(ip),
            Lookup::Unknown => Err(DialError::UnknownName),
            Lookup::RoutingPeers(peers, port) => {
                for key in peers {
                    let Some(peer) = self.peer(key) else { continue };
                    let ip = peer.about.lock().expect("about lock").ip;
                    let Ok(found) = self.ask_overlay(SocketAddrV4::new(ip, port), name).await
                    else {
                        continue;
                    };
                    let mut routes = self.routes.write().expect("routes lock");
                    for ip in &found {
                        routes.remember_resolved(*ip, key);
                    }
                    if let Some(ip) = found.first() {
                        return Ok(*ip);
                    }
                }
                Err(DialError::UnknownName)
            }
            Lookup::Servers(servers) => {
                for server in servers {
                    let found = match server {
                        SocketAddr::V4(server) if self.route(*server.ip()).is_some() => {
                            self.ask_overlay(server, name).await
                        }
                        _ => dns::ask_host(server, name, Family::V4).await.map(ipv4_only),
                    };
                    if let Some(ip) = found.ok().and_then(|found| found.first().copied()) {
                        return Ok(ip);
                    }
                }
                Err(DialError::UnknownName)
            }
            Lookup::Host => {
                let found = dns::resolve_host(name).await.map(ipv4_only);
                found
                    .ok()
                    .and_then(|found| found.first().copied())
                    .ok_or(DialError::UnknownName)
            }
        }
    }

    /// Asks a DNS server inside the overlay, over TCP since the stack has no UDP.
    async fn ask_overlay(&self, server: SocketAddrV4, name: &str) -> io::Result<Vec<Ipv4Addr>> {
        let stream = self
            .dial_ip(server, RESOLVE_TIMEOUT)
            .await
            .map_err(|_| io::Error::from(io::ErrorKind::NotConnected))?;
        timeout(RESOLVE_TIMEOUT, dns::ask_stream(stream, name, Family::V4))
            .await?
            .map(ipv4_only)
    }

    pub fn is_tun(&self) -> bool {
        matches!(self.overlay, Overlay::Tun { .. })
    }

    fn own_ip(&self) -> Option<Ipv4Addr> {
        self.local.lock().expect("local lock").ip
    }

    pub fn local(&self) -> Local {
        self.local.lock().expect("local lock").clone()
    }

    pub fn peer_statuses(&self) -> Vec<PeerStatus> {
        self.all_peers().iter().map(|peer| peer.status()).collect()
    }

    /// Returns each relay with whether this device is connected to it.
    pub fn relay_statuses(&self) -> Vec<(String, bool)> {
        match self.relays.home() {
            Some(home) => vec![(home.address.clone(), true)],
            None => self.relays.urls().into_iter().map(|u| (u, false)).collect(),
        }
    }

    pub fn stun_statuses(&self) -> Vec<StunStatus> {
        self.direct
            .as_ref()
            .map(|d| d.statuses())
            .unwrap_or_default()
    }

    pub fn with_routes<T>(&self, f: impl FnOnce(&Routes) -> T) -> T {
        f(&self.routes.read().expect("routes lock"))
    }

    pub fn with_routes_mut<T>(&self, f: impl FnOnce(&mut Routes) -> T) -> T {
        f(&mut self.routes.write().expect("routes lock"))
    }
}

/// Opens the socket for direct paths, unless the user wants relays only. Relays still work
/// if that fails, so it is no reason to stay offline.
fn open_direct(profile: &Profile) -> Option<Arc<Direct>> {
    if profile.force_relay || is_relay_forced() {
        return None;
    }
    match Direct::open() {
        Ok(direct) => Some(Arc::new(direct)),
        Err(error) => {
            warning!("only relays can be used: open a UDP socket: {error}");
            None
        }
    }
}

fn is_relay_forced() -> bool {
    let value = std::env::var(ENV_FORCE_RELAY).unwrap_or_default();
    match value.to_ascii_lowercase().as_str() {
        "" | "0" | "f" | "false" => false,
        "1" | "t" | "true" => true,
        _ => {
            warning!("{ENV_FORCE_RELAY} must be true or false");
            false
        }
    }
}

fn ipv4_only(addresses: Vec<IpAddr>) -> Vec<Ipv4Addr> {
    let v4 = addresses.into_iter().filter_map(|ip| match ip {
        IpAddr::V4(ip) => Some(ip),
        IpAddr::V6(_) => None,
    });
    v4.collect()
}

fn parse_authority(text: &str, tls: bool) -> Option<Server> {
    let bare = text.split_once("://").map_or(text, |(_, rest)| rest);
    let scheme = if tls { "https" } else { "http" };
    crate::management::parse_server(&format!("{scheme}://{bare}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_peer_keeps_its_tunnel_when_the_path_changes() {
        let profile = Profile::new("a".into(), "a".into());
        let about = PeerAbout {
            name: String::new(),
            ip: Ipv4Addr::new(100, 64, 0, 2),
        };
        let other = Profile::new("b".into(), "b".into()).public_key();
        let (peer, mut events) = Peer::new(&profile, None, other, about).unwrap();
        let direct = DirectPath {
            remote: "192.168.1.4:51820".parse().unwrap(),
            remote_kind: "host",
            local: "192.168.1.3:51820".parse().unwrap(),
            local_kind: "host",
        };
        let relay = Arc::new(RelayConn::unconnected("rel://r"));
        let since = |peer: &Peer| peer.path.lock().unwrap().changed;
        assert_eq!(peer.status().state, "Connecting");
        peer.transmit(b"x");
        assert!(matches!(events.try_recv(), Ok(PeerEvent::Wanted)));

        peer.set_relay(Some(relay.clone()), false);
        let start = since(&peer);
        peer.set_direct(Some(direct.clone()));
        assert!(peer.status().direct.is_some() && peer.status().relay.is_some());
        peer.set_direct(None);
        assert_eq!(peer.status().state, "Connected", "the relay takes over");
        assert_eq!(since(&peer), start, "the tunnel does not start over");

        peer.set_direct(Some(direct));
        peer.set_relay(None, false);
        assert_eq!(peer.status().state, "Connected", "the direct path stays");
        peer.transmit(b"x");
        assert!(events.try_recv().is_err(), "nothing is missing");
        assert_eq!(since(&peer), start);

        peer.set_direct(None);
        assert_eq!(peer.status().state, "Connecting");
        assert!(since(&peer) > start);
    }

    #[test]
    fn signal_addresses_come_with_and_without_a_scheme() {
        let plain = parse_authority("signal.example:10000", false).unwrap();
        assert_eq!(
            (plain.authority().as_str(), plain.tls),
            ("signal.example:10000", false)
        );
        let tls = parse_authority("https://signal.example", true).unwrap();
        assert_eq!(
            (tls.authority().as_str(), tls.tls),
            ("signal.example:443", true)
        );
        assert!(parse_authority("", true).is_none());
    }
}
