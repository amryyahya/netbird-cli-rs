//! Negotiates a direct path to one peer with ICE (RFC 8445), without doing any I/O.

use crate::crypto::Key;
use crate::proto::signalexchange::Body;
use is::stun::{StunMessage, StunPacket};
use is::{Candidate, CandidateKind, IceAgent, IceAgentEvent, IceCreds, Protocol, Sha1HmacProvider};
use rand::distributions::{Alphanumeric, DistString};
use ring::hmac;
use std::collections::HashSet;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::time::{Duration, Instant};

const USER_LENGTH: usize = 16;
const PASSWORD_LENGTH: usize = 32;
/// Longest user name or password taken from a peer, as in RFC 8839.
const LONGEST_SECRET: usize = 256;
const LONGEST_CANDIDATE: usize = 512;
const MAX_CANDIDATES: usize = 16;
/// Addresses a peer may send from. Each one costs memory for as long as the path lasts.
const MAX_SOURCES: usize = 32;
/// The official client gives up after 12 seconds as well.
const CHECKING_LIMIT: Duration = Duration::from_secs(12);
/// Checks run every three seconds, and more often once an answer is overdue.
const LOSS_LIMIT: Duration = Duration::from_secs(8);

pub type SessionId = [u8; 5];

/// What one side sends in an offer or answer, so the other can check paths to it.
#[derive(Clone, PartialEq)]
pub struct Terms {
    pub user: String,
    password: String,
    /// Changes whenever that side starts over. Old clients do not send one.
    pub session: Option<SessionId>,
}

impl Terms {
    pub fn random() -> Self {
        let mut random = rand::thread_rng();
        Self {
            user: Alphanumeric.sample_string(&mut random, USER_LENGTH),
            password: Alphanumeric.sample_string(&mut random, PASSWORD_LENGTH),
            session: Some(rand::random()),
        }
    }

    /// Returns nothing for a peer that only wants to meet at the relay.
    pub fn read(body: &Body) -> Option<Self> {
        let (user, password) = body.payload.split_once(':')?;
        let valid = |text: &str| {
            let allowed = |b: u8| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/');
            (1..=LONGEST_SECRET).contains(&text.len()) && text.bytes().all(allowed)
        };
        (valid(user) && valid(password)).then(|| Self {
            user: user.into(),
            password: password.into(),
            session: body.session_id.as_deref().and_then(|id| id.try_into().ok()),
        })
    }

    pub fn payload(&self) -> String {
        format!("{}:{}", self.user, self.password)
    }

    fn credentials(&self) -> IceCreds {
        IceCreds {
            ufrag: self.user.clone(),
            pass: self.password.clone(),
        }
    }
}

/// Authenticates STUN messages, for which RFC 8489 still asks for SHA-1.
#[derive(Debug)]
struct Hmac;

impl Sha1HmacProvider for Hmac {
    fn sha1_hmac(&self, key: &[u8], parts: &[&[u8]]) -> [u8; 20] {
        let key = hmac::Key::new(hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, key);
        let mut context = hmac::Context::with_key(&key);
        parts.iter().for_each(|part| context.update(part));
        let tag = context.sign();
        tag.as_ref().try_into().expect("SHA-1 has 20 bytes")
    }
}

/// Both sides have to choose different roles.
pub fn is_controlling(own: Key, peer: Key) -> bool {
    own.to_string() > peer.to_string()
}

/// The addresses of the overlay, which must never carry the tunnels it consists of.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Overlay {
    network: u32,
    mask: u32,
}

impl Overlay {
    /// Parses an address with its prefix length, as Management writes it.
    pub fn parse(address: &str) -> Option<Self> {
        let (ip, length) = address.split_once('/')?;
        let ip: Ipv4Addr = ip.parse().ok()?;
        let length: u32 = length.parse().ok().filter(|l| (1..=32).contains(l))?;
        let mask = u32::MAX << (32 - length);
        Some(Self {
            network: u32::from(ip) & mask,
            mask,
        })
    }

    pub fn contains(&self, ip: Ipv4Addr) -> bool {
        u32::from(ip) & self.mask == self.network
    }

    /// Whether a peer may be sent packets at this address outside the overlay.
    pub fn is_outside(&self, address: SocketAddrV4) -> bool {
        let ip = address.ip();
        address.port() != 0
            && !ip.is_unspecified()
            && !ip.is_loopback()
            && !ip.is_multicast()
            && !ip.is_broadcast()
            && !self.contains(*ip)
    }
}

/// A checked way to reach a peer without a relay.
#[derive(Clone, Debug, PartialEq)]
pub struct DirectPath {
    pub remote: SocketAddrV4,
    pub remote_kind: &'static str,
    /// How the peer sees this device.
    pub local: SocketAddrV4,
    pub local_kind: &'static str,
}

#[derive(Clone, Debug, PartialEq)]
pub enum Outcome {
    Checking,
    Found(DirectPath),
    /// The path stopped working, or there never was one.
    Over,
}

pub struct Negotiation {
    /// Tells this negotiation from later ones with the same peer.
    pub id: u64,
    agent: IceAgent,
    remote_session: Option<SessionId>,
    overlay: Overlay,
    host: SocketAddrV4,
    public: Option<SocketAddrV4>,
    started: Instant,
    candidates: usize,
    sources: HashSet<SocketAddrV4>,
    chosen: Option<SocketAddrV4>,
    seen_as: SocketAddrV4,
    confirmed: Instant,
}

impl Negotiation {
    /// `host` is the address of the shared socket on the local network.
    pub fn new(
        local: &Terms,
        remote: &Terms,
        controlling: bool,
        overlay: Overlay,
        host: SocketAddrV4,
        now: Instant,
    ) -> Option<Self> {
        let mut agent = IceAgent::with_hmac(local.credentials(), &Hmac);
        agent.set_controlling(controlling);
        agent.set_remote_credentials(remote.credentials());
        agent.set_max_candidate_pairs(MAX_SOURCES + MAX_CANDIDATES);
        agent.add_local_candidate(Candidate::host(host.into(), Protocol::Udp).ok()?)?;
        Some(Self {
            id: rand::random(),
            agent,
            remote_session: remote.session,
            overlay,
            host,
            public: None,
            started: now,
            candidates: 0,
            sources: HashSet::new(),
            chosen: None,
            seen_as: host,
            confirmed: now,
        })
    }

    /// Whether an offer or answer belongs to this negotiation rather than a new one.
    pub fn is_with(&self, remote: &Terms) -> bool {
        remote.session.is_none() || remote.session == self.remote_session
    }

    /// Describes the local address to the peer, in the format of the official client.
    pub fn host_candidate(&self) -> Option<String> {
        let host = Candidate::host(self.host.into(), Protocol::Udp).ok()?;
        let (ip, port) = (self.host.ip(), self.host.port());
        Some(format!("1 1 udp {} {ip} {port} typ host", host.prio()))
    }

    /// Describes the address a STUN server saw. There is nothing to add without a NAT.
    pub fn public_candidate(&mut self, public: SocketAddrV4) -> Option<String> {
        if public == self.host || !self.overlay.is_outside(public) {
            return None;
        }
        self.public = Some(public);
        let candidate =
            Candidate::server_reflexive(public.into(), self.host.into(), Protocol::Udp).ok()?;
        Some(format!(
            "2 1 udp {} {} {} typ srflx raddr {} rport {}",
            candidate.prio(),
            public.ip(),
            public.port(),
            self.host.ip(),
            self.host.port()
        ))
    }

    /// Takes an address where the peer may be reachable.
    pub fn add_candidate(&mut self, text: &str) -> Result<(), &'static str> {
        if text.len() > LONGEST_CANDIDATE {
            return Err("it is too long");
        }
        let bare = text.strip_prefix("candidate:").unwrap_or(text);
        let candidate = Candidate::from_sdp_string(&format!("candidate:{bare}"))
            .map_err(|_| "it is not valid")?;
        let kind = candidate.kind();
        // The relays of NetBird already do what a TURN server would.
        if !matches!(kind, CandidateKind::Host | CandidateKind::ServerReflexive) {
            return Err("its type is not used");
        }
        let SocketAddr::V4(address) = candidate.addr() else {
            return Err("only IPv4 is supported");
        };
        if candidate.proto() != Protocol::Udp || !self.overlay.is_outside(address) {
            return Err("its address cannot be used");
        }
        self.add_remote(candidate)?;
        // The router of the peer may forward the port that the peer listens on.
        if let Some(port) = related_port(bare).filter(|port| *port != address.port()) {
            let forwarded = SocketAddrV4::new(*address.ip(), port);
            if kind == CandidateKind::ServerReflexive && self.overlay.is_outside(forwarded) {
                let base = SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0);
                let extra =
                    Candidate::server_reflexive(forwarded.into(), base.into(), Protocol::Udp);
                self.add_remote(extra.map_err(|_| "it is not valid")?)?;
            }
        }
        Ok(())
    }

    fn add_remote(&mut self, candidate: Candidate) -> Result<(), &'static str> {
        // The peer sends each one twice, in case the first came too early.
        let known = |c: Candidate| c.addr() == candidate.addr() && c.kind() == candidate.kind();
        if self.agent.remote_candidates().any(known) {
            return Ok(());
        }
        if self.candidates == MAX_CANDIDATES {
            return Err("the peer sent too many");
        }
        self.candidates += 1;
        self.agent.add_remote_candidate(candidate);
        Ok(())
    }

    /// Takes a STUN message and returns whether it belongs here. The agent checks that it
    /// was made with the password of this negotiation.
    pub fn receive(
        &mut self,
        message: StunMessage<'_>,
        source: SocketAddrV4,
        now: Instant,
    ) -> bool {
        if !self.agent.accepts_message(&message) {
            return false;
        }
        let full = self.sources.len() >= MAX_SOURCES && !self.sources.contains(&source);
        if full || !self.overlay.is_outside(source) {
            return true;
        }
        self.sources.insert(source);
        let answered = message.is_successful_binding_response();
        let seen_as = message.mapped_address();
        self.agent.handle_packet(
            now,
            StunPacket {
                proto: Protocol::Udp,
                source: source.into(),
                destination: self.host.into(),
                message,
            },
        );
        self.follow_events(now);
        if answered && self.chosen == Some(source) {
            self.confirmed = now;
            if let Some(SocketAddr::V4(seen_as)) = seen_as {
                self.seen_as = seen_as;
            }
        }
        true
    }

    pub fn tick(&mut self, now: Instant) {
        self.agent.handle_timeout(now);
        self.follow_events(now);
    }

    fn follow_events(&mut self, now: Instant) {
        while let Some(event) = self.agent.poll_event() {
            if let IceAgentEvent::NominatedSend {
                destination: SocketAddr::V4(to),
                ..
            } = event
            {
                if self.chosen != Some(to) {
                    self.chosen = Some(to);
                    self.confirmed = now;
                }
            }
        }
    }

    pub fn next_tick(&mut self, now: Instant) -> Instant {
        let limit = self.limit();
        let next = self.agent.poll_timeout().unwrap_or(now);
        next.min(limit)
    }

    fn limit(&self) -> Instant {
        match self.chosen {
            Some(_) => self.confirmed + LOSS_LIMIT,
            None => self.started + CHECKING_LIMIT,
        }
    }

    pub fn next_packet(&mut self) -> Option<(SocketAddrV4, Vec<u8>)> {
        loop {
            let packet = self.agent.poll_transmit()?;
            if let SocketAddr::V4(to) = packet.destination {
                return Some((to, packet.contents.into()));
            }
        }
    }

    pub fn outcome(&self, now: Instant) -> Outcome {
        if now >= self.limit() {
            return Outcome::Over;
        }
        let Some(remote) = self.chosen else {
            return Outcome::Checking;
        };
        let known = self
            .agent
            .remote_candidates()
            .filter(|c| c.addr() == remote.into())
            .max_by_key(Candidate::prio);
        Outcome::Found(DirectPath {
            remote,
            remote_kind: known.map_or("prflx", |c| kind_name(c.kind())),
            local: self.seen_as,
            local_kind: match self.seen_as {
                seen if seen == self.host => "host",
                seen if Some(seen) == self.public => "srflx",
                _ => "prflx",
            },
        })
    }

    /// Where valid messages of the peer came from.
    pub fn sources(&self) -> &HashSet<SocketAddrV4> {
        &self.sources
    }
}

fn kind_name(kind: CandidateKind) -> &'static str {
    match kind {
        CandidateKind::Host => "host",
        CandidateKind::ServerReflexive => "srflx",
        CandidateKind::PeerReflexive => "prflx",
        CandidateKind::Relayed => "relay",
    }
}

fn related_port(candidate: &str) -> Option<u16> {
    let mut words = candidate.split_whitespace();
    words.find(|word| *word == "rport")?;
    words.next()?.parse().ok().filter(|port| *port != 0)
}

#[cfg(test)]
mod tests {
    use super::*;

    const A: SocketAddrV4 = SocketAddrV4::new(Ipv4Addr::new(192, 168, 1, 11), 51820);
    const B: SocketAddrV4 = SocketAddrV4::new(Ipv4Addr::new(192, 168, 1, 4), 4000);

    fn overlay() -> Overlay {
        Overlay::parse("100.100.7.7/16").unwrap()
    }

    struct Pair {
        a: Negotiation,
        b: Negotiation,
        now: Instant,
    }

    impl Pair {
        fn new() -> Self {
            let (a, b, now) = (Terms::random(), Terms::random(), Instant::now());
            Self {
                a: Negotiation::new(&a, &b, true, overlay(), A, now).unwrap(),
                b: Negotiation::new(&b, &a, false, overlay(), B, now).unwrap(),
                now,
            }
        }

        fn exchange_candidates(&mut self) {
            let (a, b) = (self.a.host_candidate(), self.b.host_candidate());
            self.a.add_candidate(&b.unwrap()).unwrap();
            self.b.add_candidate(&a.unwrap()).unwrap();
        }

        /// Runs both sides for a while. `works` decides whether packets arrive.
        fn run(&mut self, time: Duration, works: bool) {
            let end = self.now + time;
            while self.now < end {
                self.now += Duration::from_millis(50);
                self.a.tick(self.now);
                self.b.tick(self.now);
                for _ in 0..4 {
                    while let Some((to, packet)) = self.a.next_packet() {
                        if works && to == B {
                            let message = StunMessage::parse(&packet).unwrap();
                            assert!(self.b.receive(message, A, self.now));
                        }
                    }
                    while let Some((to, packet)) = self.b.next_packet() {
                        if works && to == A {
                            let message = StunMessage::parse(&packet).unwrap();
                            assert!(self.a.receive(message, B, self.now));
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn two_peers_find_each_other_and_notice_a_loss() {
        let mut pair = Pair::new();
        pair.exchange_candidates();
        pair.run(Duration::from_secs(1), true);
        let expected = Outcome::Found(DirectPath {
            remote: B,
            remote_kind: "host",
            local: A,
            local_kind: "host",
        });
        assert_eq!(pair.a.outcome(pair.now), expected);
        assert!(matches!(pair.b.outcome(pair.now), Outcome::Found(p) if p.remote == A));

        pair.run(Duration::from_secs(60), true);
        assert_eq!(pair.a.outcome(pair.now), expected, "an idle path stays");

        pair.run(Duration::from_secs(4), false);
        assert_eq!(pair.a.outcome(pair.now), expected, "a short gap is no loss");
        pair.run(Duration::from_secs(2), true);
        pair.run(Duration::from_secs(9), false);
        assert_eq!(pair.a.outcome(pair.now), Outcome::Over);
        assert_eq!(pair.b.outcome(pair.now), Outcome::Over);
    }

    #[test]
    fn it_ends_without_an_answer() {
        let mut pair = Pair::new();
        pair.exchange_candidates();
        pair.run(Duration::from_secs(11), false);
        assert_eq!(pair.a.outcome(pair.now), Outcome::Checking);
        pair.run(Duration::from_secs(2), false);
        assert_eq!(pair.a.outcome(pair.now), Outcome::Over);
    }

    #[test]
    fn a_peer_is_found_from_its_checks_alone() {
        let mut pair = Pair::new();
        let b = pair.b.host_candidate().unwrap();
        pair.a.add_candidate(&b).unwrap();
        pair.run(Duration::from_secs(2), true);
        assert!(matches!(pair.b.outcome(pair.now),
            Outcome::Found(p) if p.remote == A && p.remote_kind == "prflx"));
    }

    #[test]
    fn messages_of_others_do_not_count() {
        let mut pair = Pair::new();
        let mut stranger = Pair::new();
        stranger.exchange_candidates();
        stranger.a.tick(stranger.now);
        let (_, packet) = stranger.a.next_packet().unwrap();
        let message = StunMessage::parse(&packet).unwrap();
        assert!(!pair.b.receive(message, A, pair.now));
        assert!(pair.b.sources().is_empty());
    }

    #[test]
    fn candidates_of_the_official_client_are_read() {
        let mut a = Pair::new().a;
        let host = "3230312133 1 udp 2130706431 192.168.1.4 51820 typ host cid 1";
        let public = "233 1 udp 1694498815 203.0.113.7 40001 typ srflx raddr 0.0.0.0 rport 51820";
        a.add_candidate(host).unwrap();
        a.add_candidate(host).unwrap();
        a.add_candidate(public).unwrap();
        let known: Vec<_> = a.agent.remote_candidates().map(|c| c.addr()).collect();
        let expected = [
            "192.168.1.4:51820",
            "203.0.113.7:40001",
            "203.0.113.7:51820",
        ];
        assert_eq!(known, expected.map(|a| a.parse().unwrap()));
    }

    #[test]
    fn unusable_candidates_are_refused() {
        let mut a = Pair::new().a;
        for (address, reason) in [
            ("100.100.1.2 51820", "inside the overlay"),
            ("127.0.0.1 22", "this device"),
            ("0.0.0.0 22", "no address"),
            ("224.0.0.1 22", "a group"),
            ("255.255.255.255 22", "everyone"),
            ("192.168.1.4 0", "no port"),
            ("fe80::1 22", "IPv6"),
        ] {
            let text = format!("1 1 udp 2130706431 {address} typ host");
            assert!(a.add_candidate(&text).is_err(), "{reason}");
        }
        for text in ["", "1 1 udp", "1 1 tcp 1 192.168.1.4 9 typ host", "x\u{0}y"] {
            assert!(a.add_candidate(text).is_err(), "{text:?}");
        }
        assert!(a
            .add_candidate("1 1 udp 1 192.168.1.4 9 typ relay raddr 1.2.3.4 rport 9")
            .is_err());
        assert!(a.add_candidate(&"1 ".repeat(400)).is_err());
        assert_eq!(a.agent.remote_candidates().count(), 0);
    }

    #[test]
    fn a_peer_cannot_send_candidates_without_end() {
        let mut a = Pair::new().a;
        let results = (1..=100).map(|port| {
            let text = format!("1 1 udp 2130706431 192.168.1.4 {port} typ host");
            a.add_candidate(&text)
        });
        assert_eq!(results.filter(Result::is_ok).count(), MAX_CANDIDATES);
    }

    #[test]
    fn terms_survive_the_way_through_signal() {
        let terms = Terms::random();
        let body = |payload: &str, session: Option<Vec<u8>>| Body {
            payload: payload.into(),
            session_id: session,
            ..Default::default()
        };
        let session = terms.session.map(Vec::from);
        assert!(Terms::read(&body(&terms.payload(), session)) == Some(terms));
        let old = Terms::read(&body("user:password", None)).unwrap();
        assert_eq!(old.session, None);
        let odd = Terms::read(&body("user:password", Some(vec![1; 9]))).unwrap();
        assert_eq!(odd.session, None);
        let long = format!("{}:b", "a".repeat(300));
        for payload in ["", ":", "a:", ":b", "a:b:c", "a b:c", "a:\n", &long] {
            assert!(Terms::read(&body(payload, None)).is_none(), "{payload:?}");
        }
    }

    #[test]
    fn a_new_session_of_the_peer_is_noticed() {
        let (own, mut peer) = (Terms::random(), Terms::random());
        let now = Instant::now();
        let running = Negotiation::new(&own, &peer, true, overlay(), A, now).unwrap();
        assert!(running.is_with(&peer));
        peer.session = Some([9; 5]);
        assert!(!running.is_with(&peer));
        peer.session = None;
        assert!(running.is_with(&peer), "old clients repeat their offers");
    }

    #[test]
    fn overlays_need_a_prefix() {
        for bad in ["100.100.1.2", "100.100.1.2/0", "100.100.1.2/33", "x/16"] {
            assert_eq!(Overlay::parse(bad), None, "{bad}");
        }
        assert!(overlay().contains(Ipv4Addr::new(100, 100, 255, 1)));
        assert!(!overlay().contains(Ipv4Addr::new(100, 101, 0, 1)));
    }
}
