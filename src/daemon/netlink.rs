//! The few requests to the kernel's routing tables that tun mode needs. Android has no
//! library for them that a static binary could use, and its `ip` tool may be missing.

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

const RECEIVE_BUFFER: usize = 32 * 1024;
const ANSWER_SECONDS: u8 = 2;
const HEADER: usize = 16;

// Values from linux/fib_rules.h and linux/if_link.h that libc does not have everywhere.
const FRA_DST: u16 = 1;
const FRA_PRIORITY: u16 = 6;
const FRA_TABLE: u16 = 15;
const FRA_PROTOCOL: u16 = 21;
/// Attributes that never narrow a rule: the "no suppression" default and padding.
const FRA_SUPPRESS_PREFIXLEN: u16 = 14;
const FRA_PAD: u16 = 18;
const ACTION_LOOK_UP_TABLE: u8 = 1;
const IFA_FLAGS: u16 = 8;
const IFA_F_NOPREFIXROUTE: u32 = 0x200;
/// Stands for "see the attribute", since the header has room for small numbers only.
const TABLE_IN_ATTRIBUTE: u8 = 0;

/// The multicast groups for changes to links, addresses, routes and rules.
pub const CHANGES: u32 = group(1) | group(5) | group(7) | group(8) | group(9) | group(11);

const fn group(number: u32) -> u32 {
    1 << (number - 1)
}

/// `to <address>/<bits> lookup <table>`, tagged with the protocol of its creator.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Rule {
    pub address: Ipv4Addr,
    pub bits: u8,
    pub priority: u32,
    pub table: u32,
    pub protocol: u8,
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Route {
    pub address: Ipv4Addr,
    pub bits: u8,
    pub table: u32,
    pub protocol: u8,
    pub interface: u32,
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Link {
    pub up: bool,
    pub mtu: u32,
}

/// How the kernel would send a packet: through which interface, from which address.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Way {
    pub interface: u32,
    pub source: Option<IpAddr>,
}

struct Request(Vec<u8>);

impl Request {
    fn new(kind: u16, flags: i32, body: &[u8]) -> Self {
        let mut data = vec![0u8; HEADER];
        data[4..6].copy_from_slice(&kind.to_ne_bytes());
        let flags = (libc::NLM_F_REQUEST | flags) as u16;
        data[6..8].copy_from_slice(&flags.to_ne_bytes());
        data.extend_from_slice(body);
        data.resize(aligned(data.len()), 0);
        Self(data)
    }

    fn attribute(mut self, kind: u16, value: &[u8]) -> Self {
        let length = (4 + value.len()) as u16;
        self.0.extend_from_slice(&length.to_ne_bytes());
        self.0.extend_from_slice(&kind.to_ne_bytes());
        self.0.extend_from_slice(value);
        self.0.resize(aligned(self.0.len()), 0);
        self
    }

    fn finish(mut self, sequence: u32) -> Vec<u8> {
        let length = self.0.len() as u32;
        self.0[..4].copy_from_slice(&length.to_ne_bytes());
        self.0[8..12].copy_from_slice(&sequence.to_ne_bytes());
        self.0
    }
}

fn aligned(length: usize) -> usize {
    length.next_multiple_of(4)
}

struct Answer<'a> {
    kind: u16,
    sequence: u32,
    body: &'a [u8],
}

/// Splits what the kernel sent into messages. Stops at anything malformed.
fn answers(mut data: &[u8]) -> impl Iterator<Item = Answer<'_>> {
    std::iter::from_fn(move || {
        let length = read_u32(data, 0)? as usize;
        let body = data.get(HEADER..length)?;
        let answer = Answer {
            kind: read_u16(data, 4)?,
            sequence: read_u32(data, 8)?,
            body,
        };
        data = data.get(aligned(length)..).unwrap_or_default();
        Some(answer)
    })
}

fn attributes(mut data: &[u8]) -> impl Iterator<Item = (u16, &[u8])> {
    std::iter::from_fn(move || {
        let length = usize::from(read_u16(data, 0)?);
        // The top two bits are flags.
        let kind = read_u16(data, 2)? & 0x3fff;
        let value = data.get(4..length)?;
        data = data.get(aligned(length)..).unwrap_or_default();
        Some((kind, value))
    })
}

fn read_u16(data: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_ne_bytes(data.get(at..at + 2)?.try_into().ok()?))
}

fn read_u32(data: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_ne_bytes(data.get(at..at + 4)?.try_into().ok()?))
}

fn read_v4(data: &[u8]) -> Option<Ipv4Addr> {
    Some(<[u8; 4]>::try_from(data).ok()?.into())
}

fn read_address(data: &[u8]) -> Option<IpAddr> {
    match <[u8; 16]>::try_from(data) {
        Ok(v6) => Some(Ipv6Addr::from(v6).into()),
        Err(_) => read_v4(data).map(IpAddr::from),
    }
}

/// Reads a rule, but only one that does exactly what a `Rule` can express.
fn parse_rule(body: &[u8]) -> Option<Rule> {
    let [family, bits, source_bits, tos, table, _, _, action, flags @ ..] = body.get(..12)? else {
        return None;
    };
    let plain = i32::from(*family) == libc::AF_INET
        && *source_bits == 0
        && *tos == 0
        && *action == ACTION_LOOK_UP_TABLE
        && flags.iter().all(|f| *f == 0);
    if !plain {
        return None;
    }
    let mut rule = Rule {
        address: Ipv4Addr::UNSPECIFIED,
        bits: *bits,
        priority: 0,
        table: u32::from(*table),
        protocol: 0,
    };
    for (kind, value) in attributes(&body[12..]) {
        match kind {
            FRA_DST => rule.address = read_v4(value)?,
            FRA_PRIORITY => rule.priority = read_u32(value, 0)?,
            FRA_TABLE => rule.table = read_u32(value, 0)?,
            FRA_PROTOCOL => rule.protocol = *value.first()?,
            FRA_SUPPRESS_PREFIXLEN | FRA_PAD => {}
            _ => return None,
        }
    }
    Some(rule)
}

fn rule_request(kind: u16, flags: i32, rule: &Rule) -> Request {
    let mut body = [0u8; 12];
    body[0] = libc::AF_INET as u8;
    body[1] = rule.bits;
    body[4] = TABLE_IN_ATTRIBUTE;
    body[7] = ACTION_LOOK_UP_TABLE;
    Request::new(kind, flags, &body)
        .attribute(FRA_DST, &rule.address.octets())
        .attribute(FRA_PRIORITY, &rule.priority.to_ne_bytes())
        .attribute(FRA_TABLE, &rule.table.to_ne_bytes())
        .attribute(FRA_PROTOCOL, &[rule.protocol])
}

fn parse_route(body: &[u8]) -> Option<Route> {
    let header = body.get(..12)?;
    if i32::from(header[0]) != libc::AF_INET || header[7] != libc::RTN_UNICAST {
        return None;
    }
    let mut route = Route {
        address: Ipv4Addr::UNSPECIFIED,
        bits: header[1],
        table: u32::from(header[4]),
        protocol: header[5],
        interface: 0,
    };
    for (kind, value) in attributes(&body[12..]) {
        match kind {
            libc::RTA_DST => route.address = read_v4(value)?,
            libc::RTA_TABLE => route.table = read_u32(value, 0)?,
            libc::RTA_OIF => route.interface = read_u32(value, 0)?,
            _ => {}
        }
    }
    Some(route)
}

fn route_request(kind: u16, flags: i32, route: &Route, source: Option<Ipv4Addr>) -> Request {
    let mut body = [0u8; 12];
    body[0] = libc::AF_INET as u8;
    body[1] = route.bits;
    body[4] = TABLE_IN_ATTRIBUTE;
    body[5] = route.protocol;
    body[6] = libc::RT_SCOPE_LINK;
    body[7] = libc::RTN_UNICAST;
    let request = Request::new(kind, flags, &body)
        .attribute(libc::RTA_DST, &route.address.octets())
        .attribute(libc::RTA_TABLE, &route.table.to_ne_bytes())
        .attribute(libc::RTA_OIF, &route.interface.to_ne_bytes());
    match source {
        Some(source) => request.attribute(libc::RTA_PREFSRC, &source.octets()),
        None => request,
    }
}

fn address_request(kind: u16, flags: i32, interface: u32, ip: Ipv4Addr, bits: u8) -> Request {
    let mut body = [0u8; 8];
    body[0] = libc::AF_INET as u8;
    body[1] = bits;
    body[4..].copy_from_slice(&interface.to_ne_bytes());
    Request::new(kind, flags, &body)
        .attribute(libc::IFA_LOCAL, &ip.octets())
        .attribute(libc::IFA_ADDRESS, &ip.octets())
        // Otherwise the kernel adds a route to the main table.
        .attribute(IFA_FLAGS, &IFA_F_NOPREFIXROUTE.to_ne_bytes())
}

fn parse_address(body: &[u8]) -> Option<(u32, Ipv4Addr, u8)> {
    let interface = read_u32(body, 4)?;
    let (_, ip) = attributes(body.get(8..)?).find(|(kind, _)| *kind == libc::IFA_LOCAL)?;
    Some((interface, read_v4(ip)?, body[1]))
}

pub struct Socket {
    fd: OwnedFd,
    sequence: u32,
}

impl From<Socket> for OwnedFd {
    fn from(socket: Socket) -> Self {
        socket.fd
    }
}

impl AsRawFd for Socket {
    fn as_raw_fd(&self) -> std::os::fd::RawFd {
        self.fd.as_raw_fd()
    }
}

impl Socket {
    /// A socket for requests.
    pub fn open() -> io::Result<Self> {
        let socket = Self::create(0, 0)?;
        let limit = libc::timeval {
            tv_sec: ANSWER_SECONDS.into(),
            tv_usec: 0,
        };
        check(unsafe {
            libc::setsockopt(
                socket.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_RCVTIMEO,
                (&raw const limit).cast(),
                size_of::<libc::timeval>() as _,
            )
        })?;
        Ok(socket)
    }

    /// A socket that never blocks and becomes readable when something changes.
    pub fn listen(groups: u32) -> io::Result<Self> {
        Self::create(libc::SOCK_NONBLOCK, groups)
    }

    fn create(flags: i32, groups: u32) -> io::Result<Self> {
        let kind = libc::SOCK_RAW | libc::SOCK_CLOEXEC | flags;
        let fd = check(unsafe { libc::socket(libc::AF_NETLINK, kind, libc::NETLINK_ROUTE) })?;
        let fd = unsafe { OwnedFd::from_raw_fd(fd) };
        let mut address: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
        address.nl_family = libc::AF_NETLINK as _;
        address.nl_groups = groups;
        check(unsafe {
            libc::bind(
                fd.as_raw_fd(),
                (&raw const address).cast(),
                size_of::<libc::sockaddr_nl>() as _,
            )
        })?;
        Ok(Self { fd, sequence: 0 })
    }

    fn receive(&self, buffer: &mut [u8]) -> io::Result<usize> {
        let length = unsafe {
            libc::recv(
                self.as_raw_fd(),
                buffer.as_mut_ptr().cast(),
                buffer.len(),
                0,
            )
        };
        usize::try_from(length).map_err(|_| io::Error::last_os_error())
    }

    /// Forgets all notifications that arrived so far.
    pub fn drain(&self) -> io::Result<()> {
        let mut buffer = [0u8; 4096];
        loop {
            match self.receive(&mut buffer) {
                Ok(_) => {}
                // The queue overflowed. What was lost matters no more than the rest.
                Err(e) if e.raw_os_error() == Some(libc::ENOBUFS) => {}
                Err(e) => return Err(e),
            }
        }
    }

    /// Sends a request and hands each part of the answer to `visit`.
    fn request(&mut self, request: Request, mut visit: impl FnMut(&[u8])) -> io::Result<()> {
        self.sequence = self.sequence.wrapping_add(1);
        let data = request.finish(self.sequence);
        let sent = unsafe { libc::send(self.as_raw_fd(), data.as_ptr().cast(), data.len(), 0) };
        if sent < 0 {
            return Err(io::Error::last_os_error());
        }
        let mut buffer = vec![0u8; RECEIVE_BUFFER];
        loop {
            let length = match self.receive(&mut buffer) {
                Ok(length) => length,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e),
            };
            for answer in answers(&buffer[..length]) {
                // Left over from a request that timed out.
                if answer.sequence != self.sequence {
                    continue;
                }
                match i32::from(answer.kind) {
                    libc::NLMSG_ERROR => {
                        let code = read_u32(answer.body, 0).unwrap_or_default() as i32;
                        return match code {
                            0 => Ok(()),
                            code => Err(io::Error::from_raw_os_error(-code)),
                        };
                    }
                    libc::NLMSG_DONE => return Ok(()),
                    _ => visit(answer.body),
                }
            }
        }
    }

    fn change(&mut self, request: Request) -> io::Result<()> {
        self.request(request, |_| {})
    }

    pub fn link(&mut self, interface: u32) -> io::Result<Link> {
        let mut body = [0u8; 16];
        body[4..8].copy_from_slice(&interface.to_ne_bytes());
        let mut link = None;
        let request = Request::new(libc::RTM_GETLINK, libc::NLM_F_ACK, &body);
        self.request(request, |answer| {
            let mtu = attributes(answer.get(16..).unwrap_or_default())
                .find(|(kind, _)| *kind == libc::IFLA_MTU)
                .and_then(|(_, value)| read_u32(value, 0));
            if let (Some(flags), Some(mtu)) = (read_u32(answer, 8), mtu) {
                let up = flags & libc::IFF_UP as u32 != 0;
                link = Some(Link { up, mtu });
            }
        })?;
        link.ok_or_else(|| io::ErrorKind::NotFound.into())
    }

    pub fn set_link(&mut self, interface: u32, link: Link) -> io::Result<()> {
        let mut body = [0u8; 16];
        body[4..8].copy_from_slice(&interface.to_ne_bytes());
        let up = libc::IFF_UP as u32;
        body[8..12].copy_from_slice(&(if link.up { up } else { 0 }).to_ne_bytes());
        // Which of the flags to change.
        body[12..].copy_from_slice(&up.to_ne_bytes());
        self.change(
            Request::new(libc::RTM_NEWLINK, libc::NLM_F_ACK, &body)
                .attribute(libc::IFLA_MTU, &link.mtu.to_ne_bytes()),
        )
    }

    pub fn addresses(&mut self, interface: u32) -> io::Result<Vec<(Ipv4Addr, u8)>> {
        let mut body = [0u8; 8];
        body[0] = libc::AF_INET as u8;
        let mut found = Vec::new();
        self.request(
            Request::new(libc::RTM_GETADDR, libc::NLM_F_DUMP, &body),
            |answer| {
                if let Some((index, ip, bits)) = parse_address(answer) {
                    if index == interface {
                        found.push((ip, bits));
                    }
                }
            },
        )?;
        Ok(found)
    }

    pub fn add_address(&mut self, interface: u32, ip: Ipv4Addr, bits: u8) -> io::Result<()> {
        let flags = libc::NLM_F_ACK | libc::NLM_F_CREATE | libc::NLM_F_REPLACE;
        self.change(address_request(
            libc::RTM_NEWADDR,
            flags,
            interface,
            ip,
            bits,
        ))
    }

    pub fn remove_address(&mut self, interface: u32, ip: Ipv4Addr, bits: u8) -> io::Result<()> {
        self.change(address_request(
            libc::RTM_DELADDR,
            libc::NLM_F_ACK,
            interface,
            ip,
            bits,
        ))
    }

    pub fn routes(&mut self, table: u32) -> io::Result<Vec<Route>> {
        let mut body = [0u8; 12];
        body[0] = libc::AF_INET as u8;
        let mut found = Vec::new();
        // The kernel sends all tables unless asked in a way that older ones ignore.
        self.request(
            Request::new(libc::RTM_GETROUTE, libc::NLM_F_DUMP, &body),
            |answer| found.extend(parse_route(answer).filter(|route| route.table == table)),
        )?;
        Ok(found)
    }

    pub fn add_route(&mut self, route: &Route, source: Ipv4Addr) -> io::Result<()> {
        let flags = libc::NLM_F_ACK | libc::NLM_F_CREATE | libc::NLM_F_EXCL;
        self.change(route_request(
            libc::RTM_NEWROUTE,
            flags,
            route,
            Some(source),
        ))
    }

    pub fn remove_route(&mut self, route: &Route) -> io::Result<()> {
        let request = route_request(libc::RTM_DELROUTE, libc::NLM_F_ACK, route, None);
        self.change(request)
    }

    pub fn rules(&mut self) -> io::Result<Vec<Rule>> {
        let mut body = [0u8; 12];
        body[0] = libc::AF_INET as u8;
        let mut found = Vec::new();
        self.request(
            Request::new(libc::RTM_GETRULE, libc::NLM_F_DUMP, &body),
            |answer| found.extend(parse_rule(answer)),
        )?;
        Ok(found)
    }

    pub fn add_rule(&mut self, rule: &Rule) -> io::Result<()> {
        let flags = libc::NLM_F_ACK | libc::NLM_F_CREATE | libc::NLM_F_EXCL;
        self.change(rule_request(libc::RTM_NEWRULE, flags, rule))
    }

    pub fn remove_rule(&mut self, rule: &Rule) -> io::Result<()> {
        self.change(rule_request(libc::RTM_DELRULE, libc::NLM_F_ACK, rule))
    }

    /// Asks how this process would reach an address. Nothing is sent there.
    pub fn way_to(&mut self, target: IpAddr) -> io::Result<Way> {
        let (family, octets) = match target {
            IpAddr::V4(ip) => (libc::AF_INET, ip.octets().to_vec()),
            IpAddr::V6(ip) => (libc::AF_INET6, ip.octets().to_vec()),
        };
        let mut body = [0u8; 12];
        body[0] = family as u8;
        body[1] = (octets.len() * 8) as u8;
        let mut way = None;
        let request = Request::new(libc::RTM_GETROUTE, libc::NLM_F_ACK, &body)
            .attribute(libc::RTA_DST, &octets);
        self.request(request, |answer| {
            let mut found = Way {
                interface: 0,
                source: None,
            };
            for (kind, value) in attributes(answer.get(12..).unwrap_or_default()) {
                match kind {
                    libc::RTA_OIF => found.interface = read_u32(value, 0).unwrap_or_default(),
                    libc::RTA_PREFSRC => found.source = read_address(value),
                    _ => {}
                }
            }
            way = Some(found);
        })?;
        way.ok_or_else(|| io::ErrorKind::NetworkUnreachable.into())
    }
}

fn check(result: i32) -> io::Result<i32> {
    match result {
        -1 => Err(io::Error::last_os_error()),
        result => Ok(result),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const RULE: Rule = Rule {
        address: Ipv4Addr::new(100, 82, 0, 0),
        bits: 16,
        priority: 9000,
        table: 900,
        protocol: 142,
    };

    fn body(request: Request) -> Vec<u8> {
        let data = request.finish(7);
        let parsed: Vec<_> = answers(&data).collect();
        assert_eq!((parsed.len(), parsed[0].sequence), (1, 7));
        parsed[0].body.to_vec()
    }

    #[test]
    fn a_rule_survives_being_written_and_read() {
        let request = rule_request(libc::RTM_NEWRULE, 0, &RULE);
        assert_eq!(parse_rule(&body(request)), Some(RULE));
    }

    #[test]
    fn rules_that_do_more_are_not_taken_for_ours() {
        let marked = rule_request(libc::RTM_NEWRULE, 0, &RULE).attribute(10, &[1, 0, 0, 0]);
        assert_eq!(parse_rule(&body(marked)), None, "matches a firewall mark");
        for (at, value) in [(0, 10), (2, 8), (3, 4), (7, 6), (8, 2)] {
            let mut changed = body(rule_request(libc::RTM_NEWRULE, 0, &RULE));
            changed[at] = value;
            assert_eq!(parse_rule(&changed), None, "byte {at}");
        }
    }

    #[test]
    fn a_route_survives_being_written_and_read() {
        let route = Route {
            address: RULE.address,
            bits: 16,
            table: 900,
            protocol: 142,
            interface: 12,
        };
        let source = Some(Ipv4Addr::new(100, 82, 1, 2));
        let request = route_request(libc::RTM_NEWROUTE, 0, &route, source);
        assert_eq!(parse_route(&body(request)), Some(route));
    }

    #[test]
    fn an_address_never_asks_for_a_route_in_the_main_table() {
        let ip = Ipv4Addr::new(100, 82, 1, 2);
        let data = body(address_request(libc::RTM_NEWADDR, 0, 12, ip, 16));
        assert_eq!(parse_address(&data), Some((12, ip, 16)));
        let flags = attributes(&data[8..]).find(|(kind, _)| *kind == IFA_FLAGS);
        assert_eq!(flags.unwrap().1, IFA_F_NOPREFIXROUTE.to_ne_bytes());
    }

    #[test]
    fn malformed_messages_end_the_parsing() {
        assert_eq!(answers(&[]).count(), 0);
        assert_eq!(answers(&[0; 32]).count(), 0, "a length of zero");
        assert_eq!(answers(&[0xff; 20]).count(), 0, "a length past the end");
        assert_eq!(attributes(&[2, 0, 1, 0]).count(), 0);
        assert_eq!(attributes(&[9, 0, 1, 0, 1]).count(), 0);
        for length in 0..12 {
            assert_eq!(parse_rule(&vec![2; length]), None);
            assert_eq!(parse_route(&vec![2; length]), None);
        }
    }
}
