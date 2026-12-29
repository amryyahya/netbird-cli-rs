//! What peers may reach on this device: a ping, and the TCP servers running on it. The
//! access policies of the NetBird network decide which peer may do so, and doubt means no.

use crate::log::{debug, info};
use crate::proto::management::{
    port_info::PortSelection, FirewallRule, NetworkMap, RuleAction, RuleDirection, RuleProtocol,
};
use crate::stack::{Stack, FIRST_LOCAL_PORT};
use std::io;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::ops::RangeInclusive;
use std::time::Duration;
use tokio::net::TcpStream;
use tokio::time::timeout;

/// Apps cannot listen on ports this low, so Termux moved its SSH server.
const SSH_PORT: u16 = 22;
const TERMUX_SSH_PORT: u16 = 8022;
const OPENING_TIMEOUT: Duration = Duration::from_secs(30);
/// Bounds the memory for connection buffers.
pub const MAX_CONNECTIONS: usize = 128;

const COPY_BUFFER: usize = 32 * 1024;
const PROTOCOL_ICMP: u8 = 1;
const PROTOCOL_TCP: u8 = 6;
const TCP_SYN: u8 = 0x02;
const TCP_ACK: u8 = 0x10;
const ECHO_REQUEST: [u8; 2] = [8, 0];
const REPLY_TTL: u8 = 64;
const IP_HEADER: usize = 20;
const ICMP_HEADER: usize = 8;

/// A packet from a peer that this device has a use for.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Kind {
    /// Part of a connection that was opened from here.
    Reply,
    /// The first packet of a connection to a port of this device.
    Opening(u16),
    /// Any other packet of such a connection.
    Service(u16),
    Ping,
}

pub fn classify(packet: &[u8]) -> Option<Kind> {
    let first = *packet.first()?;
    if first >> 4 != 4 {
        return None;
    }
    let header = usize::from(first & 0xf) * 4;
    // Only the first fragment names a port, so none are taken. The mask leaves out "do
    // not fragment".
    let fragment = u16::from_be_bytes([*packet.get(6)?, *packet.get(7)?]) & 0x3fff;
    if header < IP_HEADER || fragment != 0 {
        return None;
    }
    let payload = packet.get(header..)?;
    match *packet.get(9)? {
        PROTOCOL_TCP => {
            let port = u16::from_be_bytes([*payload.get(2)?, *payload.get(3)?]);
            let flags = *payload.get(13)?;
            let opens = flags & TCP_SYN != 0 && flags & TCP_ACK == 0;
            match (port >= FIRST_LOCAL_PORT, opens) {
                (true, true) => None,
                (true, false) => Some(Kind::Reply),
                (false, true) => Some(Kind::Opening(port)),
                (false, false) => Some(Kind::Service(port)),
            }
        }
        PROTOCOL_ICMP => (payload.get(..2)? == ECHO_REQUEST).then_some(Kind::Ping),
        _ => None,
    }
}

/// The access policies that apply to this device. The default allows nothing.
#[derive(Debug, Default)]
pub struct Access {
    rules: Vec<Rule>,
    /// Management denied something this version cannot express, so everything is denied.
    unclear: bool,
}

#[derive(Debug)]
struct Rule {
    allow: bool,
    sources: Vec<Source>,
    /// None stands for all protocols.
    protocol: Option<RuleProtocol>,
    ports: Option<RangeInclusive<u16>>,
}

#[derive(Debug)]
struct Source {
    address: Ipv4Addr,
    prefix: u8,
}

impl Source {
    /// Five bytes: an address and the length of its prefix.
    fn decode(raw: &[u8]) -> Option<Self> {
        let [a, b, c, d, prefix] = *raw else {
            return None;
        };
        (prefix <= 32).then_some(Self {
            address: Ipv4Addr::new(a, b, c, d),
            prefix,
        })
    }

    fn contains(&self, ip: Ipv4Addr) -> bool {
        let mask = u32::MAX.checked_shl(32 - u32::from(self.prefix));
        let mask = mask.unwrap_or(0);
        u32::from(ip) & mask == u32::from(self.address) & mask
    }
}

impl Rule {
    fn decode(rule: &FirewallRule) -> Option<Self> {
        let allow = match RuleAction::try_from(rule.action).ok()? {
            RuleAction::Accept => true,
            RuleAction::Drop => false,
        };
        let protocol = match RuleProtocol::try_from(rule.protocol).ok()? {
            RuleProtocol::Unknown => return None,
            RuleProtocol::All => None,
            RuleProtocol::Custom => Some(match rule.custom_protocol {
                1 => RuleProtocol::Icmp,
                6 => RuleProtocol::Tcp,
                17 => RuleProtocol::Udp,
                // Such packets are never let in, so the rule matches nothing.
                _ => RuleProtocol::Custom,
            }),
            protocol => Some(protocol),
        };
        let selected = rule.port_info.as_ref().and_then(|info| info.port_selection);
        let ports = match selected {
            Some(PortSelection::Port(port)) if port != 0 => {
                let port = u16::try_from(port).ok()?;
                Some(port..=port)
            }
            Some(PortSelection::Range(range)) if range.start != 0 || range.end != 0 => {
                Some(u16::try_from(range.start).ok()?..=u16::try_from(range.end).ok()?)
            }
            _ if !rule.port.is_empty() => {
                let port = rule.port.parse().ok()?;
                Some(port..=port)
            }
            _ => None,
        };
        Some(Self {
            allow,
            sources: sources(rule)?,
            protocol,
            ports,
        })
    }

    fn matches(&self, source: Ipv4Addr, protocol: RuleProtocol, port: Option<u16>) -> bool {
        let port_matches = match (&self.ports, port) {
            (Some(ports), Some(port)) => ports.contains(&port),
            // A ping has no port. Of a rule about ports, only a denial covers it.
            (Some(_), None) => !self.allow,
            (None, _) => true,
        };
        port_matches
            && self.protocol.is_none_or(|p| p == protocol)
            && self.sources.iter().any(|s| s.contains(source))
    }
}

fn sources(rule: &FirewallRule) -> Option<Vec<Source>> {
    if rule.source_prefixes.is_empty() {
        // How servers before source prefixes put it. All zeros stands for any peer.
        #[allow(deprecated)]
        let address: Ipv4Addr = rule.peer_ip.parse().ok()?;
        let prefix = if address.is_unspecified() { 0 } else { 32 };
        return Some(vec![Source { address, prefix }]);
    }
    // IPv6 sources, of 17 bytes, cannot reach this device.
    let v4 = rule.source_prefixes.iter().filter(|raw| raw.len() != 17);
    v4.map(|raw| Source::decode(raw)).collect()
}

impl Access {
    pub fn new(map: &NetworkMap) -> Self {
        let mut access = Self::default();
        for rule in &map.firewall_rules {
            if rule.direction != i32::from(RuleDirection::In) {
                continue;
            }
            match Rule::decode(rule) {
                Some(rule) => access.rules.push(rule),
                None if rule.action == i32::from(RuleAction::Accept) => {
                    debug!("skipping an access rule that is not understood");
                }
                None => {
                    info!("an access rule is not understood, blocking all incoming traffic");
                    access.unclear = true;
                }
            }
        }
        access
    }

    pub fn allows(&self, source: Ipv4Addr, kind: Kind) -> bool {
        match kind {
            Kind::Reply => false,
            Kind::Opening(port) | Kind::Service(port) => {
                self.allows_traffic(source, RuleProtocol::Tcp, Some(port))
            }
            Kind::Ping => self.allows_traffic(source, RuleProtocol::Icmp, None),
        }
    }

    /// Whether a peer may send new traffic of a protocol to a port of this device.
    pub fn allows_traffic(
        &self,
        source: Ipv4Addr,
        protocol: RuleProtocol,
        port: Option<u16>,
    ) -> bool {
        let matching = self.rules.iter();
        let mut matching = matching.filter(|r| r.matches(source, protocol, port));
        let Some(first) = matching.next() else {
            return false;
        };
        !self.unclear && first.allow && matching.all(|rule| rule.allow)
    }
}

/// Builds the answer to a packet that was classified as a ping.
pub fn answer_ping(request: &[u8]) -> Option<Vec<u8>> {
    let header = usize::from(request.first()? & 0xf) * 4;
    let total = usize::from(u16::from_be_bytes([*request.get(2)?, *request.get(3)?]));
    let message = request.get(header..total)?;
    if message.len() < ICMP_HEADER || checksum(message) != 0 {
        return None;
    }
    let length = u16::try_from(IP_HEADER + message.len()).ok()?;

    let mut reply = vec![0u8; IP_HEADER];
    reply[0] = 0x45;
    reply[2..4].copy_from_slice(&length.to_be_bytes());
    reply[8] = REPLY_TTL;
    reply[9] = PROTOCOL_ICMP;
    reply[12..16].copy_from_slice(&request[16..20]);
    reply[16..20].copy_from_slice(&request[12..16]);
    let sum = checksum(&reply);
    reply[10..12].copy_from_slice(&sum.to_be_bytes());

    reply.extend_from_slice(message);
    let echo = &mut reply[IP_HEADER..];
    // The type of an echo reply is zero, and the checksum counts as zero for itself.
    echo[..4].fill(0);
    let sum = checksum(echo);
    echo[2..4].copy_from_slice(&sum.to_be_bytes());
    Some(reply)
}

/// The Internet checksum (RFC 1071). It is zero for data that includes a right one.
fn checksum(data: &[u8]) -> u16 {
    let mut sum: u32 = data
        .chunks(2)
        .map(|pair| u32::from(u16::from_be_bytes([pair[0], *pair.get(1).unwrap_or(&0)])))
        .sum();
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

/// The port in Termux that serves a port of this device.
pub fn local_port(port: u16) -> u16 {
    match port {
        SSH_PORT => TERMUX_SSH_PORT,
        port => port,
    }
}

/// Connects a peer to the server that listens on the port in Termux.
pub async fn connect_peer(stack: &Stack, port: u16, opening: &[u8]) -> io::Result<()> {
    let local_port = local_port(port);
    // Servers that listen on "localhost" may have picked either address.
    let targets = [
        SocketAddr::from((Ipv4Addr::LOCALHOST, local_port)),
        SocketAddr::from((Ipv6Addr::LOCALHOST, local_port)),
    ];
    let mut local = match TcpStream::connect(&targets[..]).await {
        Ok(local) => local,
        Err(error) => {
            info!("a peer tried port {local_port}, but nothing listens there");
            // Without a listening socket the stack answers that the port is closed.
            stack.receive(opening);
            return Err(error);
        }
    };
    local.set_nodelay(true)?;
    let mut remote = timeout(OPENING_TIMEOUT, stack.accept(port, opening)).await??;
    tokio::io::copy_bidirectional_with_sizes(&mut local, &mut remote, COPY_BUFFER, COPY_BUFFER)
        .await
        .map(drop)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proto::management::PortInfo;

    const PEER: Ipv4Addr = Ipv4Addr::new(100, 64, 0, 9);
    const OTHER: Ipv4Addr = Ipv4Addr::new(100, 64, 0, 10);
    const SSH: Kind = Kind::Service(22);

    fn packet(protocol: u8, port: u16, flags: u8) -> Vec<u8> {
        let mut packet = vec![0u8; 40];
        packet[0] = 0x45;
        packet[9] = protocol;
        packet[22..24].copy_from_slice(&port.to_be_bytes());
        packet[33] = flags;
        packet
    }

    #[test]
    fn packets_are_told_apart() {
        let tcp = |port, flags| classify(&packet(PROTOCOL_TCP, port, flags));
        assert_eq!(tcp(61000, TCP_SYN | TCP_ACK), Some(Kind::Reply));
        assert_eq!(tcp(65535, TCP_ACK), Some(Kind::Reply));
        assert_eq!(tcp(61000, TCP_SYN), None);
        assert_eq!(tcp(22, TCP_SYN), Some(Kind::Opening(22)));
        assert_eq!(tcp(60999, TCP_SYN), Some(Kind::Opening(60999)));
        assert_eq!(tcp(8022, TCP_ACK), Some(Kind::Service(8022)));
        assert_eq!(classify(&packet(17, 22, 0)), None);
        assert_eq!(classify(&[0x4f; 20]), None);
        assert_eq!(classify(&[]), None);

        let mut ping = packet(PROTOCOL_ICMP, 0, 0);
        assert_eq!(classify(&ping), None);
        ping[20] = 8;
        assert_eq!(classify(&ping), Some(Kind::Ping));
        ping[6] = 0x40;
        assert_eq!(classify(&ping), Some(Kind::Ping), "do not fragment");
        ping[6] = 0x20;
        assert_eq!(classify(&ping), None, "first fragment");
        ping[6..8].copy_from_slice(&[0, 1]);
        assert_eq!(classify(&ping), None, "later fragment");
    }

    fn rule(action: RuleAction, protocol: RuleProtocol, port: u32) -> FirewallRule {
        FirewallRule {
            action: action.into(),
            protocol: protocol.into(),
            source_prefixes: vec![[&PEER.octets()[..], &[32]].concat()],
            port_info: (port != 0).then_some(PortInfo {
                port_selection: Some(PortSelection::Port(port)),
            }),
            ..Default::default()
        }
    }

    fn access(rules: Vec<FirewallRule>) -> Access {
        Access::new(&NetworkMap {
            firewall_rules: rules,
            ..Default::default()
        })
    }

    #[test]
    fn nothing_is_allowed_without_a_matching_rule() {
        assert!(!access(vec![]).allows(PEER, SSH));
        let ssh = access(vec![rule(RuleAction::Accept, RuleProtocol::Tcp, 22)]);
        assert!(ssh.allows(PEER, SSH) && ssh.allows(PEER, Kind::Opening(22)));
        assert!(!ssh.allows(PEER, Kind::Opening(8080)));
        assert!(!ssh.allows(OTHER, SSH));
        assert!(!ssh.allows(PEER, Kind::Service(8022)));
        assert!(!ssh.allows(PEER, Kind::Ping));

        let mut outgoing = rule(RuleAction::Accept, RuleProtocol::All, 0);
        outgoing.direction = RuleDirection::Out.into();
        assert!(!access(vec![outgoing]).allows(PEER, SSH));

        let all = access(vec![rule(RuleAction::Accept, RuleProtocol::All, 0)]);
        assert!(all.allows(PEER, SSH) && all.allows(PEER, Kind::Ping));
        let udp = access(vec![rule(RuleAction::Accept, RuleProtocol::Udp, 0)]);
        assert!(!udp.allows(PEER, SSH));
    }

    #[test]
    fn datagrams_have_rules_of_their_own() {
        let dns = access(vec![rule(RuleAction::Accept, RuleProtocol::Udp, 53)]);
        assert!(dns.allows_traffic(PEER, RuleProtocol::Udp, Some(53)));
        assert!(!dns.allows_traffic(PEER, RuleProtocol::Udp, Some(54)));
        assert!(!dns.allows_traffic(PEER, RuleProtocol::Tcp, Some(53)));
        assert!(!dns.allows_traffic(OTHER, RuleProtocol::Udp, Some(53)));
        let mut numbered = rule(RuleAction::Drop, RuleProtocol::Custom, 0);
        numbered.custom_protocol = 17;
        let all = rule(RuleAction::Accept, RuleProtocol::All, 0);
        let access = access(vec![all, numbered]);
        assert!(!access.allows_traffic(PEER, RuleProtocol::Udp, Some(53)));
        assert!(access.allows_traffic(PEER, RuleProtocol::Tcp, Some(53)));
    }

    #[test]
    fn a_denial_wins_in_any_order() {
        let allow = rule(RuleAction::Accept, RuleProtocol::All, 0);
        let deny = rule(RuleAction::Drop, RuleProtocol::Tcp, 22);
        for rules in [
            vec![allow.clone(), deny.clone()],
            vec![deny.clone(), allow.clone()],
        ] {
            let access = access(rules);
            assert!(!access.allows(PEER, SSH));
            assert!(access.allows(PEER, Kind::Ping));
        }
    }

    #[test]
    fn a_denial_that_is_not_understood_blocks_everything() {
        let allow = rule(RuleAction::Accept, RuleProtocol::All, 0);
        let mut bad = rule(RuleAction::Drop, RuleProtocol::Udp, 0);
        bad.source_prefixes = vec![vec![1, 2, 3]];
        assert!(!access(vec![allow.clone(), bad.clone()]).allows(PEER, SSH));
        let mut unknown = allow.clone();
        unknown.action = 99;
        assert!(!access(vec![allow.clone(), unknown]).allows(PEER, SSH));
        // Without an allowance that is not understood, the others still hold.
        bad.action = RuleAction::Accept.into();
        assert!(access(vec![allow, bad]).allows(PEER, SSH));
    }

    #[test]
    #[allow(deprecated)]
    fn sources_come_as_prefixes_or_as_an_address() {
        let mut any = rule(RuleAction::Accept, RuleProtocol::All, 0);
        any.source_prefixes = vec![vec![0; 5]];
        assert!(access(vec![any.clone()]).allows(OTHER, SSH));
        any.source_prefixes = vec![vec![0; 17]];
        assert!(!access(vec![any.clone()]).allows(OTHER, SSH));
        any.source_prefixes.clear();
        assert!(!access(vec![any.clone()]).allows(OTHER, SSH));
        any.peer_ip = PEER.to_string();
        let one = access(vec![any.clone()]);
        assert!(one.allows(PEER, SSH) && !one.allows(OTHER, SSH));
        any.peer_ip = "0.0.0.0".into();
        assert!(access(vec![any]).allows(OTHER, SSH));
    }

    #[test]
    fn pings_are_answered_with_their_own_data() {
        let mut ping = packet(PROTOCOL_ICMP, 0, 0);
        ping[2..4].copy_from_slice(&39u16.to_be_bytes());
        ping[12..16].copy_from_slice(&PEER.octets());
        ping[16..20].copy_from_slice(&OTHER.octets());
        ping[20..28].copy_from_slice(&[8, 0, 0, 0, 1, 2, 3, 4]);
        ping[28..39].copy_from_slice(b"hello there");
        assert_eq!(answer_ping(&ping), None, "wrong checksum");
        let sum = checksum(&ping[20..39]);
        ping[22..24].copy_from_slice(&sum.to_be_bytes());

        let reply = answer_ping(&ping).unwrap();
        assert_eq!(reply.len(), 39, "padding is left out");
        assert_eq!(reply[12..16], OTHER.octets());
        assert_eq!(reply[16..20], PEER.octets());
        assert_eq!(reply[20..22], [0, 0]);
        assert_eq!(reply[24..], ping[24..39]);
        assert_eq!((checksum(&reply[..20]), checksum(&reply[20..])), (0, 0));

        ping[2..4].copy_from_slice(&2000u16.to_be_bytes());
        assert_eq!(answer_ping(&ping), None, "longer than the packet");
    }
}
