//! Direct paths of a session: when they are negotiated, and which peer a packet is from.

use super::{Peer, Session, TUNNEL_BUFFER};
use crate::crypto::Key;
use crate::direct::{classify, Direct, Incoming};
use crate::ice::{is_controlling, DirectPath, Negotiation, Outcome, Overlay, Terms};
use crate::log::{debug, info};
use crate::proto::signalexchange::{body::Type, Body};
use crate::relay::RelayConn;
use is::stun::StunMessage;
use std::net::SocketAddrV4;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::time::{sleep, sleep_until};

/// The official client drops candidates that arrive before it has handled the offer.
const CANDIDATE_DELAY: Duration = Duration::from_millis(200);
const CANDIDATE_REPEAT: Duration = Duration::from_millis(1500);
const RECEIVE_PAUSE: Duration = Duration::from_millis(100);

/// The state of ICE with one peer.
pub(super) struct PeerIce {
    /// What this side offers. They change after each negotiation, so the peer starts over.
    terms: Terms,
    negotiation: Option<Negotiation>,
}

impl Default for PeerIce {
    fn default() -> Self {
        Self {
            terms: Terms::random(),
            negotiation: None,
        }
    }
}

impl Peer {
    /// Whether to ask the peer for a direct path. That includes peers that wanted none,
    /// since official clients say so until they hear that this side looks for one.
    pub(super) fn needs_negotiation(&self) -> bool {
        let ice = self.ice.lock().expect("ice lock");
        self.direct.is_some() && ice.negotiation.is_none()
    }

    pub(super) fn terms(&self) -> Terms {
        self.ice.lock().expect("ice lock").terms.clone()
    }

    /// Gives up the direct path, or the search for one.
    pub(super) fn end_negotiation(&self) {
        self.abandon(&mut self.ice.lock().expect("ice lock"));
    }

    fn abandon(&self, ice: &mut PeerIce) {
        if ice.negotiation.take().is_some() {
            ice.terms = Terms::random();
        }
        self.set_direct(None);
    }

    /// Runs `action` if the negotiation is still the one with this number.
    fn with_negotiation<T>(
        &self,
        id: u64,
        action: impl FnOnce(&mut Negotiation) -> Option<T>,
    ) -> Option<T> {
        let mut ice = self.ice.lock().expect("ice lock");
        ice.negotiation
            .as_mut()
            .filter(|negotiation| negotiation.id == id)
            .and_then(action)
    }
}

impl Session {
    /// Starts looking for a direct path on an offer or answer, unless it belongs to the
    /// negotiation in progress.
    pub(super) fn negotiate(&self, peer: &Arc<Peer>, terms: Option<&Terms>) {
        let (Some(direct), Some(terms)) = (&self.direct, terms) else {
            return;
        };
        let mut ice = peer.ice.lock().expect("ice lock");
        if ice.negotiation.as_ref().is_some_and(|n| n.is_with(terms)) {
            return;
        }
        if ice.negotiation.take().is_some() {
            // The peer started over. Changing our terms as well would never end.
            peer.set_direct(None);
        }
        let Some(overlay) = Overlay::parse(&self.local().address) else {
            return;
        };
        let Some(host) = direct.host(overlay) else {
            debug!("no direct path to {}: no usable network", peer.key);
            return;
        };
        let controlling = is_controlling(self.public, peer.key);
        let now = Instant::now();
        ice.negotiation = Negotiation::new(&ice.terms, terms, controlling, overlay, host, now);
        let Some(id) = ice.negotiation.as_ref().map(|n| n.id) else {
            return;
        };
        self.ice_changed.notify_one();
        if let Some(session) = self.me.upgrade() {
            let peer = peer.clone();
            self.spawn(async move { session.send_candidates(&peer, id).await });
        }
    }

    async fn send_candidates(&self, peer: &Peer, id: u64) {
        let Some(direct) = &self.direct else { return };
        sleep(CANDIDATE_DELAY).await;
        let host = peer.with_negotiation(id, |n| n.host_candidate());
        self.send_candidate(peer, host.as_ref()).await;
        let public = match direct.public().await {
            Some(public) => peer.with_negotiation(id, |n| n.public_candidate(public)),
            None => None,
        };
        self.send_candidate(peer, public.as_ref()).await;
        sleep(CANDIDATE_REPEAT).await;
        let unfinished =
            |n: &mut Negotiation| (n.outcome(Instant::now()) == Outcome::Checking).then_some(());
        if peer.with_negotiation(id, unfinished).is_some() {
            self.send_candidate(peer, host.as_ref()).await;
            self.send_candidate(peer, public.as_ref()).await;
        }
    }

    async fn send_candidate(&self, peer: &Peer, candidate: Option<&String>) {
        let Some(candidate) = candidate else { return };
        let body = Body {
            r#type: Type::Candidate.into(),
            payload: candidate.clone(),
            sender_key: Some(self.public.0.to_vec()),
            ..Default::default()
        };
        if let Err(error) = self.signal.send(peer, &body).await {
            debug!("send a candidate to {}: {error}", peer.key);
        }
    }

    pub(super) fn add_candidate(&self, peer: &Peer, text: &str) {
        let mut ice = peer.ice.lock().expect("ice lock");
        let Some(negotiation) = &mut ice.negotiation else {
            return;
        };
        match negotiation.add_candidate(text) {
            Ok(()) => self.ice_changed.notify_one(),
            Err(error) => debug!("ignoring a candidate of {}: {error}", peer.key),
        }
    }

    /// Runs the checks of all negotiations when they are due.
    pub(super) async fn run_checks(&self) {
        let Some(direct) = &self.direct else { return };
        loop {
            let mut next = None::<Instant>;
            for peer in self.all_peers() {
                let mut ice = peer.ice.lock().expect("ice lock");
                let now = Instant::now();
                if let Some(negotiation) = &mut ice.negotiation {
                    if negotiation.next_tick(now) <= now {
                        negotiation.tick(now);
                    }
                }
                self.settle(direct, &peer, &mut ice, now);
                if let Some(negotiation) = &mut ice.negotiation {
                    let tick = negotiation.next_tick(now);
                    next = Some(next.map_or(tick, |next| next.min(tick)));
                }
            }
            let due = async {
                match next {
                    Some(next) => sleep_until(next.into()).await,
                    None => std::future::pending().await,
                }
            };
            tokio::select! {
                _ = due => {}
                _ = self.ice_changed.notified() => {}
            }
        }
    }

    /// Sends what a negotiation has to say, and follows its outcome.
    fn settle(&self, direct: &Direct, peer: &Peer, ice: &mut PeerIce, now: Instant) {
        let Some(negotiation) = &mut ice.negotiation else {
            return;
        };
        while let Some((to, packet)) = negotiation.next_packet() {
            direct.send(&packet, to);
        }
        match negotiation.outcome(now) {
            Outcome::Checking => {}
            Outcome::Found(path) => {
                let before = peer.direct_path();
                if before.as_ref() == Some(&path) {
                    return;
                }
                if before.is_none() {
                    let sources = negotiation.sources();
                    self.sources
                        .remove_unless(peer.key, |address| sources.contains(address));
                }
                debug!("direct path to {}: {path:?}", peer.key);
                peer.set_direct(Some(path));
            }
            Outcome::Over => {
                debug!("no direct path to {}", peer.key);
                peer.abandon(ice);
            }
        }
    }

    pub(super) async fn receive_direct(&self) {
        let Some(direct) = &self.direct else { return };
        let mut buffer = [0u8; TUNNEL_BUFFER];
        loop {
            let (length, from) = match direct.receive(&mut buffer).await {
                Ok(received) => received,
                Err(error) => {
                    info!("receive from peers: {error}");
                    sleep(RECEIVE_PAUSE).await;
                    continue;
                }
            };
            let packet = &buffer[..length];
            match classify(packet) {
                Incoming::Tunnel => self.receive_from(from, packet),
                Incoming::Stun if direct.take_answer(packet, from) => {}
                Incoming::Stun => self.receive_check(direct, from, packet),
                Incoming::Other => {}
            }
        }
    }

    /// Passes a packet to the tunnel it belongs to. Only addresses that passed a check of
    /// ICE get this far, so strangers cannot make this device do costly work.
    fn receive_from(&self, from: SocketAddrV4, packet: &[u8]) {
        for n in 0.. {
            let Some(key) = self.sources.nth(from, n) else {
                return;
            };
            if let Some(peer) = self.peer(key) {
                if self.receive_packet(&peer, Some((*from.ip()).into()), packet) {
                    return;
                }
            }
        }
    }

    fn receive_check(&self, direct: &Direct, from: SocketAddrV4, packet: &[u8]) {
        for peer in self.all_peers() {
            let Ok(message) = StunMessage::parse(packet) else {
                return;
            };
            let mut ice = peer.ice.lock().expect("ice lock");
            let now = Instant::now();
            let Some(negotiation) = &mut ice.negotiation else {
                continue;
            };
            if !negotiation.receive(message, from, now) {
                continue;
            }
            if negotiation.sources().contains(&from) {
                self.sources.add(from, peer.key);
            }
            self.settle(direct, &peer, &mut ice, now);
            self.ice_changed.notify_one();
            return;
        }
    }

    /// Starts over on another network, where the old addresses mean nothing.
    pub(super) fn forget_directions(&self) {
        if let Some(direct) = &self.direct {
            direct.forget_public();
            for peer in self.all_peers() {
                peer.end_negotiation();
            }
        }
    }

    pub(super) fn forget_sources(&self, peer: Key) {
        self.sources.remove_unless(peer, |_| false);
    }
}

/// How packets to a peer travel.
#[derive(Clone, Default)]
pub(super) struct Way {
    pub relay: Option<Arc<RelayConn>>,
    pub direct: Option<DirectPath>,
}

impl Way {
    pub fn exists(&self) -> bool {
        self.relay.is_some() || self.direct.is_some()
    }
}
