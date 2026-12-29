//! Client of the Signal service, which passes encrypted messages between peers that have
//! no path to each other yet.

use crate::config::Profile;
use crate::crypto::{Key, SealedChannel};
use crate::engine::{Invitation, Link, Peer, PeerMessage, Session};
use crate::ice::Terms;
use crate::log::{debug, info};
use crate::net::{Backoff, Dialer, Server};
use crate::proto::signalexchange::{
    body::Type, signal_exchange_client::SignalExchangeClient, Body, EncryptedMessage,
};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::{mpsc, watch};
use tokio::time::{interval_at, timeout, Instant};
use tokio_stream::wrappers::ReceiverStream;
use tonic::{transport::Channel, Request, Status, Streaming};

const HEADER_ID: &str = "x-wiretrustee-peer-id";
const HEADER_REGISTERED: &str = "x-wiretrustee-peer-registered";
const REGISTRATION_TIMEOUT: Duration = Duration::from_secs(10);
const PROBE_INTERVAL: Duration = Duration::from_secs(3);
/// After this much silence the stream is tested with a message to ourselves.
const SILENCE_LIMIT: Duration = Duration::from_secs(60);
const PROBE_TIMEOUT: Duration = Duration::from_secs(10);
const SEND_TIMEOUT: Duration = Duration::from_secs(10);

pub struct Signal {
    dialer: Arc<Dialer>,
    own: Key,
    to_self: SealedChannel,
    server: watch::Sender<Option<Server>>,
    client: Mutex<Option<SignalExchangeClient<Channel>>>,
    link: Mutex<Link>,
}

impl Signal {
    pub fn new(dialer: Arc<Dialer>, profile: &Profile) -> Self {
        let own = profile.public_key();
        Self {
            dialer,
            own,
            to_self: SealedChannel::new(&profile.secret(), own)
                .expect("a generated key is never of low order"),
            server: watch::Sender::new(None),
            client: Mutex::new(None),
            link: Mutex::default(),
        }
    }

    pub fn set_server(&self, server: Server) {
        let scheme = if server.tls { "https" } else { "http" };
        self.link.lock().expect("signal lock").url = format!("{scheme}://{}", server.authority());
        self.server.send_if_modified(|current| {
            let changed = current.as_ref() != Some(&server);
            *current = Some(server);
            changed
        });
    }

    pub fn link(&self) -> Link {
        self.link.lock().expect("signal lock").clone()
    }

    /// Stays connected for as long as it is polled.
    pub async fn run(&self, session: &Session, mut moves: watch::Receiver<u64>) {
        let mut server = self.server.subscribe();
        let mut backoff = Backoff::new(Duration::from_secs(1), Duration::from_secs(15));
        loop {
            let Ok(target) = server.wait_for(Option::is_some).await.map(|s| s.clone()) else {
                return;
            };
            let target = target.expect("waited for a server");
            moves.mark_unchanged();
            let mut moved = false;
            let error = tokio::select! {
                result = self.connect(&target, session, &mut backoff) => match result {
                    Ok(()) => Status::unavailable("the server closed the connection"),
                    Err(error) => error,
                },
                _ = server.changed() => Status::unavailable("the server address changed"),
                Ok(()) = moves.changed() => {
                    moved = true;
                    Status::unavailable("the network changed")
                }
            };
            info!("signal connection: {}", error.message());
            *self.client.lock().expect("signal lock") = None;
            {
                let mut link = self.link.lock().expect("signal lock");
                link.connected = false;
                link.error = error.message().to_string();
            }
            if !moved {
                backoff.wait(&mut moves).await;
            }
        }
    }

    async fn connect(
        &self,
        server: &Server,
        session: &Session,
        backoff: &mut Backoff,
    ) -> Result<(), Status> {
        let client = SignalExchangeClient::new(self.dialer.grpc(server).await?);
        // The server only listens on this stream, but closing our half would end it.
        let (_keep_open, outgoing) = mpsc::channel(1);
        let mut stream = timeout(REGISTRATION_TIMEOUT, self.register(&client, outgoing))
            .await
            .map_err(|_| Status::unavailable("the signal server did not answer in time"))??;

        *self.client.lock().expect("signal lock") = Some(client.clone());
        {
            let mut link = self.link.lock().expect("signal lock");
            link.connected = true;
            link.error.clear();
        }
        backoff.reset();
        session.check_ready();

        loop {
            let message = match timeout(SILENCE_LIMIT, stream.message()).await {
                Ok(message) => message?,
                Err(_) => {
                    self.probe(&client).await?;
                    timeout(PROBE_TIMEOUT, stream.message())
                        .await
                        .map_err(|_| Status::unavailable("the signal stream has stalled"))??
                }
            };
            match message {
                Some(message) => self.receive(&message, session),
                None => return Ok(()),
            }
        }
    }

    /// Opens the stream and waits for the server to know this peer. Some proxies hold the
    /// reply headers back until there is data, so messages to ourselves provide some.
    async fn register(
        &self,
        client: &SignalExchangeClient<Channel>,
        outgoing: mpsc::Receiver<EncryptedMessage>,
    ) -> Result<Streaming<EncryptedMessage>, Status> {
        let mut request = Request::new(ReceiverStream::new(outgoing));
        let id = self.own.to_string().parse().expect("base64 is valid ASCII");
        request.metadata_mut().insert(HEADER_ID, id);
        let mut opening_client = client.clone();
        let opening = opening_client.connect_stream(request);
        tokio::pin!(opening);
        let mut probes = interval_at(Instant::now() + PROBE_INTERVAL, PROBE_INTERVAL);
        let response = loop {
            tokio::select! {
                response = &mut opening => break response?,
                _ = probes.tick() => {
                    let _ = self.probe(client).await;
                }
            }
        };
        if response.metadata().get(HEADER_REGISTERED).is_none() {
            return Err(Status::unavailable("the signal server did not register us"));
        }
        Ok(response.into_inner())
    }

    async fn probe(&self, client: &SignalExchangeClient<Channel>) -> Result<(), Status> {
        let body = Body {
            r#type: Type::Heartbeat.into(),
            sender_key: Some(self.own.0.to_vec()),
            ..Default::default()
        };
        self.deliver(client.clone(), self.own, self.to_self.seal(&body))
            .await
    }

    async fn deliver(
        &self,
        mut client: SignalExchangeClient<Channel>,
        to: Key,
        body: Vec<u8>,
    ) -> Result<(), Status> {
        let message = EncryptedMessage {
            key: self.own.to_string(),
            remote_key: to.to_string(),
            body,
            ..Default::default()
        };
        timeout(SEND_TIMEOUT, client.send(message))
            .await
            .map_err(|_| Status::deadline_exceeded("the signal server did not answer in time"))?
            .map(drop)
    }

    pub async fn send(&self, peer: &Peer, body: &Body) -> Result<(), String> {
        let client = self.client.lock().expect("signal lock").clone();
        let client = client.ok_or("not connected to the signal server")?;
        self.deliver(client, peer.key, peer.channel.seal(body))
            .await
            .map_err(|e| e.message().to_string())
    }

    fn receive(&self, message: &EncryptedMessage, session: &Session) {
        let Some(from) = Key::parse(&message.key) else {
            return;
        };
        // Also skips our own probes: this device is not among its peers.
        let Some(peer) = session.peer(from) else {
            return;
        };
        match open(&peer.channel, from, &message.body) {
            Ok(message) => message
                .into_iter()
                .for_each(|m| session.receive_signal(&peer, m)),
            Err(error) => debug!("dropping a signal message from {from}: {error}"),
        }
    }
}

fn open(
    channel: &SealedChannel,
    from: Key,
    body: &[u8],
) -> Result<Option<PeerMessage>, &'static str> {
    let body: Body = channel.open(body)?;
    // Both sides share one key, so a message of ours could be sent back to us.
    if body.sender_key.as_ref().is_some_and(|key| *key != from.0) {
        return Err("it was written by someone else");
    }
    let kind = Type::try_from(body.r#type).map_err(|_| "its type is unknown")?;
    Ok(match kind {
        Type::Offer => Some(PeerMessage::Offer(invitation(body))),
        Type::Answer => Some(PeerMessage::Answer(invitation(body))),
        Type::Candidate => Some(PeerMessage::Candidate(body.payload)),
        Type::GoIdle => Some(PeerMessage::WentIdle),
        Type::Mode | Type::Heartbeat => None,
    })
}

fn invitation(body: Body) -> Invitation {
    Invitation {
        terms: Terms::read(&body),
        relay: body.relay_server_address,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::{generate_private_key, public_key};
    use x25519_dalek::StaticSecret;

    #[test]
    fn reflected_and_unknown_messages_are_dropped() {
        let [a, b] = [0; 2].map(|_| StaticSecret::from(generate_private_key().0));
        let (a_key, b_key) = (public_key(&a), public_key(&b));
        let at_a = SealedChannel::new(&a, b_key).unwrap();
        let body = |sender: Key, kind: i32| Body {
            r#type: kind,
            relay_server_address: Some("rel://r".into()),
            sender_key: Some(sender.0.to_vec()),
            ..Default::default()
        };
        let offer = open(&at_a, b_key, &at_a.seal(&body(b_key, 0)));
        assert!(
            matches!(offer, Ok(Some(PeerMessage::Offer(Invitation { relay: Some(a), terms: None }))) if a == "rel://r")
        );
        assert!(open(&at_a, b_key, &at_a.seal(&body(a_key, 0))).is_err());
        assert!(open(&at_a, b_key, &at_a.seal(&body(b_key, 99))).is_err());
    }
}
