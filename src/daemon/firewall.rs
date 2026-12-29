//! Decides which packets may enter the device in tun mode.
//!
//! The kernel would hand them to any server that listens on all addresses, so everything
//! is refused unless an access policy allows it, or it answers something sent from here.

use crate::proto::management::RuleProtocol;
use std::collections::HashMap;
use std::net::Ipv4Addr;
use std::time::{Duration, Instant};

const MAX_FLOWS: usize = 4096;
const MAX_FRAGMENTED: usize = 64;

const OPENING: Duration = Duration::from_secs(60);
/// Longer than the two hours after which systems probe idle connections.
const ESTABLISHED: Duration = Duration::from_secs(3 * 3600);
const CLOSING: Duration = Duration::from_secs(120);
const DATAGRAMS: Duration = Duration::from_secs(180);
const PINGS: Duration = Duration::from_secs(60);
const FRAGMENTS: Duration = Duration::from_secs(30);
const CLEANING: Duration = Duration::from_secs(60);

const ICMP: u8 = 1;
const TCP: u8 = 6;
const UDP: u8 = 17;
const FIN: u8 = 0x01;
const SYN: u8 = 0x02;
const RST: u8 = 0x04;
const ACK: u8 = 0x10;

const ECHO_REPLY: u8 = 0;
const UNREACHABLE: u8 = 3;
const ECHO_REQUEST: u8 = 8;
const TIME_EXCEEDED: u8 = 11;
const PARAMETER_PROBLEM: u8 = 12;

const IP_HEADER: usize = 20;
const TCP_HEADER: usize = 20;
/// Of UDP and ICMP.
const SHORT_HEADER: usize = 8;

#[derive(Clone, Copy, Debug, PartialEq)]
enum Position {
    Whole,
    First,
    /// With the offset in units of eight bytes.
    Later(u16),
}

struct Packet<'a> {
    source: Ipv4Addr,
    target: Ipv4Addr,
    protocol: u8,
    id: u16,
    position: Position,
    payload: &'a [u8],
}

impl<'a> Packet<'a> {
    fn parse(data: &'a [u8]) -> Option<Self> {
        let total = usize::from(number(data, 2)?);
        Self::parse_header(data, data.get(..total)?)
    }

    /// Reads the start of a packet that an ICMP error quotes. The rest may be missing.
    fn parse_quoted(data: &'a [u8]) -> Option<Self> {
        Self::parse_header(data, data)
    }

    fn parse_header(header: &'a [u8], data: &'a [u8]) -> Option<Self> {
        // IPv4 without options. Nothing in an overlay needs those, and some of them
        // redirect packets.
        if *header.first()? != 0x45 {
            return None;
        }
        let fragment = number(header, 6)?;
        let (more, offset) = (fragment & 0x2000 != 0, fragment & 0x1fff);
        Some(Self {
            source: address(header, 12)?,
            target: address(header, 16)?,
            protocol: *header.get(9)?,
            id: number(header, 4)?,
            position: match (more, offset) {
                (false, 0) => Position::Whole,
                (true, 0) => Position::First,
                (_, offset) => Position::Later(offset),
            },
            payload: data.get(IP_HEADER..)?,
        })
    }

    /// The ports that a TCP or UDP packet comes from and goes to.
    fn ports(&self) -> Option<(u16, u16)> {
        Some((number(self.payload, 0)?, number(self.payload, 2)?))
    }
}

fn number(data: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_be_bytes(data.get(at..at + 2)?.try_into().ok()?))
}

fn address(data: &[u8], at: usize) -> Option<Ipv4Addr> {
    Some(<[u8; 4]>::try_from(data.get(at..at + 4)?).ok()?.into())
}

/// One conversation with a peer. Pings use their identifier as the local port.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
struct Flow {
    protocol: u8,
    peer: Ipv4Addr,
    peer_port: u16,
    local_port: u16,
}

#[derive(Clone, Copy)]
struct Entry {
    /// Whether this device sent the first packet, which is what lets answers in.
    opened_here: bool,
    seen: Instant,
    lifetime: Duration,
}

impl Entry {
    fn is_alive(&self, now: Instant) -> bool {
        now.saturating_duration_since(self.seen) < self.lifetime
    }
}

type FragmentKey = (Ipv4Addr, u16, u8);

#[derive(Default)]
pub struct Firewall {
    flows: HashMap<Flow, Entry>,
    /// Packets whose first fragment was let in.
    fragmented: HashMap<FragmentKey, Instant>,
    cleaned: Option<Instant>,
}

/// Who an incoming packet is from, according to its tunnel, and who it has to be for.
#[derive(Clone, Copy)]
pub struct Ends {
    pub peer: Ipv4Addr,
    pub own: Ipv4Addr,
}

impl Firewall {
    /// Takes note of a packet that leaves the device. Returns where it goes, or nothing
    /// if it does not come from the device's overlay address.
    pub fn outgoing(&mut self, data: &[u8], own: Ipv4Addr, now: Instant) -> Option<Ipv4Addr> {
        let packet = Packet::parse(data)?;
        if packet.source != own || packet.target == own {
            return None;
        }
        if matches!(packet.position, Position::Later(_)) {
            return Some(packet.target);
        }
        match packet.protocol {
            TCP => {
                let (local_port, peer_port) = packet.ports()?;
                let flow = flow(TCP, packet.target, peer_port, local_port);
                let flags = *packet.payload.get(13)?;
                // Only the opening packet counts. Any other may belong to a connection
                // that the peer opened, and access to that can be withdrawn.
                if flags & (SYN | ACK) == SYN {
                    self.remember(flow, true, OPENING, now);
                } else {
                    self.follow_tcp(flow, flags, now);
                }
            }
            UDP => {
                let (local_port, peer_port) = packet.ports()?;
                let flow = flow(UDP, packet.target, peer_port, local_port);
                if self.refresh(flow, now).is_none() {
                    self.remember(flow, true, DATAGRAMS, now);
                }
            }
            ICMP if *packet.payload.first()? == ECHO_REQUEST => {
                let flow = flow(ICMP, packet.target, 0, number(packet.payload, 4)?);
                self.remember(flow, true, PINGS, now);
            }
            _ => {}
        }
        Some(packet.target)
    }

    /// Decides about a packet from a peer. `allows` tells what the access policies say
    /// about new traffic of a protocol to a port.
    pub fn admits(
        &mut self,
        data: &[u8],
        ends: Ends,
        now: Instant,
        allows: impl Fn(RuleProtocol, Option<u16>) -> bool,
    ) -> bool {
        self.decide(data, ends, now, allows).unwrap_or(false)
    }

    /// Returns nothing for packets that make no sense.
    fn decide(
        &mut self,
        data: &[u8],
        ends: Ends,
        now: Instant,
        allows: impl Fn(RuleProtocol, Option<u16>) -> bool,
    ) -> Option<bool> {
        let packet = Packet::parse(data)?;
        if packet.source != ends.peer || packet.target != ends.own {
            return None;
        }
        let key = (packet.source, packet.id, packet.protocol);
        if let Position::Later(offset) = packet.position {
            // Offset 1 could replace the TCP flags after they were checked (RFC 1858).
            let harmless = packet.protocol != TCP || offset > 1;
            let started = self.fragmented.get(&key);
            let fresh = started.is_some_and(|at| now.saturating_duration_since(*at) < FRAGMENTS);
            return Some(harmless && fresh);
        }
        let admitted = match packet.protocol {
            TCP => self.admits_tcp(&packet, now, allows)?,
            UDP => self.admits_udp(&packet, now, allows)?,
            ICMP => self.admits_icmp(&packet, ends, now, allows)?,
            _ => false,
        };
        if admitted && packet.position == Position::First {
            self.remember_fragments(key, now);
        }
        Some(admitted)
    }

    fn admits_tcp(
        &mut self,
        packet: &Packet,
        now: Instant,
        allows: impl Fn(RuleProtocol, Option<u16>) -> bool,
    ) -> Option<bool> {
        let flags = packet.payload.get(..TCP_HEADER)?[13];
        let (peer_port, local_port) = packet.ports()?;
        let flow = flow(TCP, packet.source, peer_port, local_port);
        let opens = flags & (SYN | ACK) == SYN;
        if !opens && self.follow_tcp(flow, flags, now) {
            return Some(true);
        }
        Some(allows(RuleProtocol::Tcp, Some(local_port)))
    }

    fn admits_udp(
        &mut self,
        packet: &Packet,
        now: Instant,
        allows: impl Fn(RuleProtocol, Option<u16>) -> bool,
    ) -> Option<bool> {
        packet.payload.get(..SHORT_HEADER)?;
        let (peer_port, local_port) = packet.ports()?;
        let flow = flow(UDP, packet.source, peer_port, local_port);
        let opened_here = self.flows.get(&flow).filter(|e| e.is_alive(now));
        if opened_here.is_some_and(|e| e.opened_here) {
            self.refresh(flow, now);
            return Some(true);
        }
        let allowed = allows(RuleProtocol::Udp, Some(local_port));
        if allowed {
            // So that the answer does not count as a conversation opened from here.
            self.remember(flow, false, DATAGRAMS, now);
        }
        Some(allowed)
    }

    fn admits_icmp(
        &mut self,
        packet: &Packet,
        ends: Ends,
        now: Instant,
        allows: impl Fn(RuleProtocol, Option<u16>) -> bool,
    ) -> Option<bool> {
        let message = packet.payload;
        message.get(..SHORT_HEADER)?;
        Some(match message[0] {
            ECHO_REQUEST => allows(RuleProtocol::Icmp, None),
            ECHO_REPLY => {
                let flow = flow(ICMP, packet.source, 0, number(message, 4)?);
                self.refresh(flow, now) == Some(true)
            }
            UNREACHABLE | TIME_EXCEEDED | PARAMETER_PROBLEM => {
                let quoted = Packet::parse_quoted(&message[SHORT_HEADER..])?;
                self.concerns_us(&quoted, ends, now, allows)?
            }
            _ => false,
        })
    }

    /// Whether an error quotes a packet that this device had reason to send.
    fn concerns_us(
        &self,
        quoted: &Packet,
        ends: Ends,
        now: Instant,
        allows: impl Fn(RuleProtocol, Option<u16>) -> bool,
    ) -> Option<bool> {
        if quoted.source != ends.own || quoted.target != ends.peer {
            return None;
        }
        let (flow, protocol) = match quoted.protocol {
            ICMP => {
                let id = number(quoted.payload, 4)?;
                (flow(ICMP, ends.peer, 0, id), None)
            }
            TCP | UDP => {
                let (local_port, peer_port) = quoted.ports()?;
                let protocol = match quoted.protocol {
                    TCP => RuleProtocol::Tcp,
                    _ => RuleProtocol::Udp,
                };
                let flow = flow(quoted.protocol, ends.peer, peer_port, local_port);
                (flow, Some(protocol))
            }
            _ => return None,
        };
        let entry = self.flows.get(&flow).filter(|e| e.is_alive(now));
        let opened_here = entry.is_some_and(|e| e.opened_here);
        Some(opened_here || protocol.is_some_and(|p| allows(p, Some(flow.local_port))))
    }

    /// Updates a TCP connection that was opened from here. Returns whether there is one.
    fn follow_tcp(&mut self, flow: Flow, flags: u8, now: Instant) -> bool {
        let Some(entry) = self.flows.get_mut(&flow).filter(|e| e.is_alive(now)) else {
            return false;
        };
        entry.seen = now;
        if flags & (FIN | RST) != 0 {
            entry.lifetime = CLOSING;
        } else if entry.lifetime == OPENING {
            entry.lifetime = ESTABLISHED;
        }
        true
    }

    /// Keeps a conversation alive. Returns whether it was opened from here.
    fn refresh(&mut self, flow: Flow, now: Instant) -> Option<bool> {
        let entry = self.flows.get_mut(&flow).filter(|e| e.is_alive(now))?;
        entry.seen = now;
        Some(entry.opened_here)
    }

    fn remember(&mut self, flow: Flow, opened_here: bool, lifetime: Duration, now: Instant) {
        self.clean(now);
        if self.flows.len() >= MAX_FLOWS && !self.flows.contains_key(&flow) {
            // What a peer opened goes first, so that no peer can push out our own.
            let oldest = self
                .flows
                .iter()
                .min_by_key(|(_, e)| (e.opened_here, e.seen));
            if let Some(oldest) = oldest.map(|(flow, _)| *flow) {
                self.flows.remove(&oldest);
            }
        }
        let entry = Entry {
            opened_here,
            seen: now,
            lifetime,
        };
        self.flows.insert(flow, entry);
    }

    fn remember_fragments(&mut self, key: FragmentKey, now: Instant) {
        if self.fragmented.len() >= MAX_FRAGMENTED {
            let oldest = self.fragmented.iter().min_by_key(|(_, at)| **at);
            if let Some(oldest) = oldest.map(|(key, _)| *key) {
                self.fragmented.remove(&oldest);
            }
        }
        self.fragmented.insert(key, now);
    }

    fn clean(&mut self, now: Instant) {
        let recent = |at: Instant| now.saturating_duration_since(at) < CLEANING;
        if self.cleaned.is_some_and(recent) {
            return;
        }
        self.cleaned = Some(now);
        self.flows.retain(|_, entry| entry.is_alive(now));
        self.fragmented
            .retain(|_, at| now.saturating_duration_since(*at) < FRAGMENTS);
        self.flows.shrink_to(self.flows.len() * 2);
    }
}

fn flow(protocol: u8, peer: Ipv4Addr, peer_port: u16, local_port: u16) -> Flow {
    Flow {
        protocol,
        peer,
        peer_port,
        local_port,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const OWN: Ipv4Addr = Ipv4Addr::new(100, 82, 0, 1);
    const PEER: Ipv4Addr = Ipv4Addr::new(100, 82, 0, 9);
    const OTHER: Ipv4Addr = Ipv4Addr::new(100, 82, 0, 10);
    const ENDS: Ends = Ends {
        peer: PEER,
        own: OWN,
    };

    fn ip(protocol: u8, from: Ipv4Addr, to: Ipv4Addr, payload: &[u8]) -> Vec<u8> {
        let mut packet = vec![0u8; IP_HEADER];
        packet[0] = 0x45;
        packet[2..4].copy_from_slice(&((IP_HEADER + payload.len()) as u16).to_be_bytes());
        packet[4..6].copy_from_slice(&77u16.to_be_bytes());
        packet[9] = protocol;
        packet[12..16].copy_from_slice(&from.octets());
        packet[16..20].copy_from_slice(&to.octets());
        packet.extend_from_slice(payload);
        packet
    }

    fn segment(from: u16, to: u16, flags: u8) -> Vec<u8> {
        let mut data = vec![0u8; TCP_HEADER];
        data[..2].copy_from_slice(&from.to_be_bytes());
        data[2..4].copy_from_slice(&to.to_be_bytes());
        data[13] = flags;
        data
    }

    fn tcp_in(from: u16, to: u16, flags: u8) -> Vec<u8> {
        ip(TCP, PEER, OWN, &segment(from, to, flags))
    }

    fn tcp_out(from: u16, to: u16, flags: u8) -> Vec<u8> {
        ip(TCP, OWN, PEER, &segment(from, to, flags))
    }

    fn datagram(from: u16, to: u16) -> Vec<u8> {
        segment(from, to, 0)[..12].to_vec()
    }

    fn udp_in(from: u16, to: u16) -> Vec<u8> {
        ip(UDP, PEER, OWN, &datagram(from, to))
    }

    fn udp_out(from: u16, to: u16) -> Vec<u8> {
        ip(UDP, OWN, PEER, &datagram(from, to))
    }

    fn echo(kind: u8, id: u16) -> Vec<u8> {
        let mut data = vec![kind, 0, 0, 0, 0, 0, 0, 1];
        data[4..6].copy_from_slice(&id.to_be_bytes());
        data
    }

    fn nothing(_: RuleProtocol, _: Option<u16>) -> bool {
        false
    }

    fn everything(_: RuleProtocol, _: Option<u16>) -> bool {
        true
    }

    struct Test {
        firewall: Firewall,
        now: Instant,
    }

    impl Test {
        fn new() -> Self {
            Self {
                firewall: Firewall::default(),
                now: Instant::now(),
            }
        }

        fn out(&mut self, packet: &[u8]) -> Option<Ipv4Addr> {
            self.firewall.outgoing(packet, OWN, self.now)
        }

        fn admits(
            &mut self,
            packet: &[u8],
            allows: impl Fn(RuleProtocol, Option<u16>) -> bool,
        ) -> bool {
            self.firewall.admits(packet, ENDS, self.now, allows)
        }
    }

    #[test]
    fn nothing_unasked_gets_in_without_a_policy() {
        let mut t = Test::new();
        for packet in [
            tcp_in(5000, 22, SYN),
            tcp_in(5000, 22, ACK),
            tcp_in(5000, 22, SYN | ACK),
            tcp_in(5000, 22, RST),
            udp_in(5000, 53),
            ip(ICMP, PEER, OWN, &echo(ECHO_REQUEST, 1)),
            ip(ICMP, PEER, OWN, &echo(ECHO_REPLY, 1)),
        ] {
            assert!(!t.admits(&packet, nothing));
        }
    }

    #[test]
    fn policies_are_asked_about_the_protocol_and_the_local_port() {
        let mut t = Test::new();
        let web = |protocol, port| (protocol, port) == (RuleProtocol::Tcp, Some(8080));
        assert!(t.admits(&tcp_in(5000, 8080, SYN), web));
        assert!(t.admits(&tcp_in(5000, 8080, ACK), web));
        assert!(!t.admits(&tcp_in(8080, 22, SYN), web));
        assert!(!t.admits(&udp_in(5000, 8080), web));
        let ping = |protocol, port| (protocol, port) == (RuleProtocol::Icmp, None);
        assert!(t.admits(&ip(ICMP, PEER, OWN, &echo(ECHO_REQUEST, 1)), ping));
        assert!(!t.admits(&tcp_in(5000, 8080, SYN), ping));
    }

    #[test]
    fn protocols_without_rules_never_get_in() {
        let mut t = Test::new();
        for protocol in [0, 2, 4, 41, 47, 50, 132, 255] {
            let packet = ip(protocol, PEER, OWN, &[0; 40]);
            assert!(!t.admits(&packet, everything), "{protocol}");
        }
        for kind in [5, 9, 10, 13, 17] {
            let packet = ip(ICMP, PEER, OWN, &echo(kind, 1));
            assert!(!t.admits(&packet, everything), "ICMP {kind}");
        }
    }

    #[test]
    fn answers_to_connections_from_here_get_in() {
        let mut t = Test::new();
        assert_eq!(t.out(&tcp_out(40000, 443, SYN)), Some(PEER));
        assert!(t.admits(&tcp_in(443, 40000, SYN | ACK), nothing));
        assert!(t.admits(&tcp_in(443, 40000, ACK), nothing));
        assert!(!t.admits(&tcp_in(443, 40001, ACK), nothing), "other port");
        assert!(!t.admits(&tcp_in(444, 40000, ACK), nothing), "other port");
        assert!(
            !t.admits(&tcp_in(443, 40000, SYN), nothing),
            "a connection of the peer's own"
        );
        let other = ip(TCP, OTHER, OWN, &segment(443, 40000, ACK));
        let ends = Ends {
            peer: OTHER,
            own: OWN,
        };
        assert!(!t.firewall.admits(&other, ends, t.now, nothing));
    }

    #[test]
    fn answering_a_peer_does_not_open_a_way_for_it() {
        let mut t = Test::new();
        assert!(t.admits(&tcp_in(5000, 22, SYN), everything));
        t.out(&tcp_out(22, 5000, SYN | ACK));
        t.out(&tcp_out(22, 5000, ACK));
        assert!(!t.admits(&tcp_in(5000, 22, ACK), nothing), "withdrawn");

        assert!(t.admits(&udp_in(5000, 53), everything));
        t.out(&udp_out(53, 5000));
        t.now += DATAGRAMS / 2;
        t.out(&udp_out(53, 5000));
        assert!(!t.admits(&udp_in(5000, 53), nothing), "withdrawn");
    }

    #[test]
    fn answers_to_datagrams_and_pings_get_in_for_a_while() {
        let mut t = Test::new();
        t.out(&udp_out(40000, 53));
        t.out(&ip(ICMP, OWN, PEER, &echo(ECHO_REQUEST, 7)));
        let pong = ip(ICMP, PEER, OWN, &echo(ECHO_REPLY, 7));
        assert!(t.admits(&udp_in(53, 40000), nothing) && t.admits(&pong, nothing));
        let stray = ip(ICMP, PEER, OWN, &echo(ECHO_REPLY, 8));
        assert!(!t.admits(&stray, nothing));
        assert!(!t.admits(&udp_in(54, 40000), nothing));
        t.now += DATAGRAMS;
        assert!(!t.admits(&udp_in(53, 40000), nothing));
        assert!(!t.admits(&pong, nothing));
    }

    #[test]
    fn connections_last_while_idle_and_end_when_closed() {
        let mut t = Test::new();
        t.out(&tcp_out(40000, 443, SYN));
        assert!(t.admits(&tcp_in(443, 40000, SYN | ACK), nothing));
        t.now += Duration::from_secs(2 * 3600 + 60);
        assert!(t.admits(&tcp_in(443, 40000, ACK), nothing));
        assert!(t.admits(&tcp_in(443, 40000, FIN | ACK), nothing));
        t.out(&tcp_out(40000, 443, ACK));
        t.now += CLOSING;
        assert!(!t.admits(&tcp_in(443, 40000, ACK), nothing));

        t.out(&tcp_out(40001, 443, SYN));
        t.now += OPENING;
        assert!(
            !t.admits(&tcp_in(443, 40001, SYN | ACK), nothing),
            "too late"
        );
    }

    #[test]
    fn packets_have_to_come_from_the_peer_and_go_to_this_device() {
        let mut t = Test::new();
        let data = segment(5000, 22, SYN);
        assert!(!t.admits(&ip(TCP, OTHER, OWN, &data), everything));
        assert!(!t.admits(&ip(TCP, OWN, OWN, &data), everything));
        assert!(!t.admits(&ip(TCP, PEER, OTHER, &data), everything));
        let broadcast = Ipv4Addr::new(100, 82, 255, 255);
        assert!(!t.admits(&ip(TCP, PEER, broadcast, &data), everything));
        assert_eq!(t.out(&ip(TCP, OTHER, PEER, &data)), None);
        assert_eq!(t.out(&ip(TCP, OWN, OWN, &data)), None);
    }

    #[test]
    fn malformed_packets_are_refused() {
        let mut t = Test::new();
        let good = tcp_in(5000, 22, SYN);
        assert!(t.admits(&good, everything));
        for length in 0..good.len() {
            assert!(!t.admits(&good[..length], everything), "{length} bytes");
            // Also when the header admits to the length.
            let mut short = good[..length].to_vec();
            if length >= 4 {
                short[2..4].copy_from_slice(&(length as u16).to_be_bytes());
            }
            assert!(!t.admits(&short, everything), "{length} bytes, declared");
        }
        for first in [0x46, 0x44, 0x65, 0x05] {
            let mut bad = good.clone();
            bad[0] = first;
            assert!(!t.admits(&bad, everything), "{first:#x}");
        }
        let mut long = good;
        long[2..4].copy_from_slice(&1000u16.to_be_bytes());
        assert!(!t.admits(&long, everything));
    }

    fn fragment(mut packet: Vec<u8>, more: bool, offset: u16) -> Vec<u8> {
        let field = u16::from(more) << 13 | offset;
        packet[6..8].copy_from_slice(&field.to_be_bytes());
        packet
    }

    #[test]
    fn fragments_follow_their_first_one() {
        let mut t = Test::new();
        let first = fragment(udp_in(5000, 53), true, 0);
        let later = fragment(ip(UDP, PEER, OWN, &[1; 16]), false, 2);
        assert!(!t.admits(&later, everything), "nothing known yet");
        assert!(!t.admits(&first, nothing));
        assert!(!t.admits(&later, everything), "the first one was refused");
        assert!(t.admits(&first, everything));
        assert!(t.admits(&later, nothing));
        let mut other = later.clone();
        other[5] = 78;
        assert!(!t.admits(&other, everything), "of another packet");
        t.now += FRAGMENTS;
        assert!(!t.admits(&later, everything));

        assert!(t.admits(&fragment(tcp_in(5000, 22, SYN), true, 0), everything));
        let flags = fragment(ip(TCP, PEER, OWN, &[1; 16]), false, 1);
        assert!(!t.admits(&flags, everything), "replaces the TCP flags");
    }

    #[test]
    fn errors_get_in_only_about_our_own_packets() {
        let mut t = Test::new();
        let error = |kind: u8, quoted: &[u8]| {
            let data = [&[kind, 4, 0, 0, 0, 0, 5, 0][..], &quoted[..28]].concat();
            ip(ICMP, PEER, OWN, &data)
        };
        let sent = tcp_out(40000, 443, SYN);
        assert!(!t.admits(&error(UNREACHABLE, &sent), nothing));
        t.out(&sent);
        assert!(t.admits(&error(UNREACHABLE, &sent), nothing));
        assert!(t.admits(&error(TIME_EXCEEDED, &sent), nothing));
        assert!(!t.admits(&error(5, &sent), nothing), "a redirect");
        let elsewhere = ip(TCP, OWN, OTHER, &segment(40000, 443, SYN));
        assert!(!t.admits(&error(UNREACHABLE, &elsewhere), everything));
        // About an answer from a server that the peer may use.
        let served = tcp_out(22, 5000, ACK);
        let ssh = |protocol, port| (protocol, port) == (RuleProtocol::Tcp, Some(22));
        assert!(t.admits(&error(UNREACHABLE, &served), ssh));
        assert!(!t.admits(&error(UNREACHABLE, &served), nothing));
    }

    #[test]
    fn memory_is_bounded_and_peers_cannot_push_out_our_flows() {
        let mut t = Test::new();
        t.out(&tcp_out(40000, 443, SYN));
        for port in 0..=u16::MAX {
            t.now += Duration::from_micros(1);
            assert!(t.admits(&udp_in(port, 53), everything));
        }
        assert_eq!(t.firewall.flows.len(), MAX_FLOWS);
        assert!(t.admits(&tcp_in(443, 40000, SYN | ACK), nothing));
        for id in 0..1000u16 {
            let mut first = fragment(udp_in(5000, 53), true, 0);
            first[4..6].copy_from_slice(&id.to_be_bytes());
            assert!(t.admits(&first, everything));
        }
        assert_eq!(t.firewall.fragmented.len(), MAX_FRAGMENTED);
        t.now += ESTABLISHED;
        t.out(&udp_out(1, 1));
        assert_eq!(t.firewall.flows.len(), 1, "expired ones are forgotten");
    }
}
