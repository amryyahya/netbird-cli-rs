//! The network interface of tun mode, and the routing that leads apps to it.
//!
//! Android keeps a routing table for each network and never consults the main one for
//! apps. So the overlay gets a table of its own and one rule, placed before Android's.
//! Nothing else in the routing of the device is ever changed.

use crate::log::{info, warning};
use crate::netlink::{self, Link, Route, Rule, Socket, Way};
use std::fs::File;
use std::io::{self, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::os::fd::{AsRawFd, OwnedFd};
use std::os::unix::fs::OpenOptionsExt;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::unix::AsyncFd;
use tokio::io::Interest;
use tokio::sync::watch;
use tokio::time::{sleep, sleep_until, Instant};

pub const NAME: &str = "nb0";
pub const DEFAULT_MTU: u16 = 1280;
pub const MTU_RANGE: std::ops::RangeInclusive<u16> = 576..=1420;

const DEVICES: [&str; 2] = ["/dev/net/tun", "/dev/tun"];
/// Android 14 uses tables 97 to 99, and from 1000 upwards one for each interface.
const TABLE: u32 = 900;
/// Android's own rules start at 10000.
const PRIORITY: u32 = 9000;
/// Marks the rule and the route as made by this program.
const PROTOCOL: u8 = 142;
/// A wider range could swallow much of the Internet.
const WIDEST_OVERLAY: u8 = 8;

const SET_INTERFACE: u32 = 0x4004_54ca;
const FLAG_TUN: u16 = 0x0001;
const FLAG_NO_PACKET_INFO: u16 = 0x1000;
/// Fails if the interface exists, instead of joining it.
const FLAG_EXCLUSIVE: u16 = 0x8000;
const INTERFACE_REQUEST: usize = 40;
const NAME_LENGTH: usize = 16;

/// Changes come in bursts, so wait for the end of one.
const SETTLE: Duration = Duration::from_millis(300);
const LONGEST_PAUSE: Duration = Duration::from_secs(30);
/// After this long without a repair, the next one is prompt again.
const CALM: Duration = Duration::from_secs(60);

/// Addresses outside any private network, to ask which way the Internet is.
const OUTSIDE: [IpAddr; 2] = [
    IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)),
    IpAddr::V6(Ipv6Addr::new(0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1111)),
];

/// Opens the TUN device, which only root may do.
pub fn open_device() -> Result<File, String> {
    let mut last = String::new();
    for path in DEVICES {
        let opened = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .custom_flags(libc::O_NONBLOCK)
            .open(path);
        match opened {
            Ok(file) => return Ok(file),
            Err(error) => last = format!("open {path}: {error}"),
        }
    }
    Err(last)
}

/// What Management assigned to this device.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Settings {
    ip: Ipv4Addr,
    bits: u8,
    mtu: u16,
}

impl Settings {
    /// `chosen` is the MTU the user set, `offered` the one from Management.
    pub fn new(address: &str, chosen: Option<u16>, offered: i32) -> Result<Self, String> {
        let invalid = || format!("the server assigned an unusable address: {address:?}");
        let (ip, bits) = address.split_once('/').ok_or_else(invalid)?;
        let ip: Ipv4Addr = ip.parse().map_err(|_| invalid())?;
        let bits: u8 = bits.parse().map_err(|_| invalid())?;
        let usable = !(ip.is_unspecified()
            || ip.is_loopback()
            || ip.is_multicast()
            || ip.is_broadcast()
            || ip.is_link_local());
        if !usable || !(WIDEST_OVERLAY..=32).contains(&bits) {
            return Err(invalid());
        }
        let offered = u16::try_from(offered).ok();
        let mtu = chosen
            .or(offered)
            .filter(|mtu| MTU_RANGE.contains(mtu))
            .unwrap_or(DEFAULT_MTU);
        Ok(Self { ip, bits, mtu })
    }

    fn network(&self) -> Ipv4Addr {
        let mask = u32::MAX << (32 - u32::from(self.bits));
        Ipv4Addr::from(u32::from(self.ip) & mask)
    }

    fn rule(&self) -> Rule {
        Rule {
            address: self.network(),
            bits: self.bits,
            priority: PRIORITY,
            table: TABLE,
            protocol: PROTOCOL,
        }
    }

    fn route(&self, interface: u32) -> Route {
        Route {
            address: self.network(),
            bits: self.bits,
            table: TABLE,
            protocol: PROTOCOL,
            interface,
        }
    }

    fn link(&self) -> Link {
        Link {
            up: true,
            mtu: self.mtu.into(),
        }
    }
}

fn is_ours(rule: &Rule) -> bool {
    (rule.priority, rule.table, rule.protocol) == (PRIORITY, TABLE, PROTOCOL)
}

/// What the kernel has at the moment.
#[derive(Debug)]
struct Present {
    link: Link,
    addresses: Vec<(Ipv4Addr, u8)>,
    routes: Vec<Route>,
    rules: Vec<Rule>,
}

#[derive(Debug, PartialEq)]
enum Step {
    RemoveRule(Rule),
    RemoveRoute(Route),
    RemoveAddress(Ipv4Addr, u8),
    SetLink(Link),
    AddAddress(Ipv4Addr, u8),
    AddRoute(Route, Ipv4Addr),
    AddRule(Rule),
}

/// Lists what is missing between the present state and the wanted one, in the order the
/// kernel accepts it. The rule comes last, so it never leads nowhere.
fn plan(present: &Present, wanted: Option<&Settings>, interface: u32) -> Vec<Step> {
    let rule = wanted.map(Settings::rule);
    let route = wanted.map(|w| w.route(interface));
    let address = wanted.map(|w| (w.ip, w.bits));
    let mut steps = Vec::new();

    let ours = present.rules.iter().filter(|r| is_ours(r));
    let old = ours.filter(|r| Some(**r) != rule);
    steps.extend(old.map(|r| Step::RemoveRule(*r)));
    let ours = present
        .routes
        .iter()
        .filter(|r| r.interface == interface && r.protocol == PROTOCOL);
    let old = ours.filter(|r| Some(**r) != route);
    steps.extend(old.map(|r| Step::RemoveRoute(*r)));
    let old = present.addresses.iter().filter(|a| Some(**a) != address);
    steps.extend(old.map(|(ip, bits)| Step::RemoveAddress(*ip, *bits)));

    let Some(wanted) = wanted else {
        if present.link.up {
            let link = Link {
                up: false,
                ..present.link
            };
            steps.push(Step::SetLink(link));
        }
        return steps;
    };
    if present.link != wanted.link() {
        steps.push(Step::SetLink(wanted.link()));
    }
    let has_address = present.addresses.contains(&(wanted.ip, wanted.bits));
    if !has_address {
        steps.push(Step::AddAddress(wanted.ip, wanted.bits));
    }
    // The kernel drops the route with its address, or when the interface goes down.
    let route = wanted.route(interface);
    if !present.routes.contains(&route) {
        steps.push(Step::AddRoute(route, wanted.ip));
    }
    if !present.rules.contains(&wanted.rule()) {
        steps.push(Step::AddRule(wanted.rule()));
    }
    steps
}

struct Routing {
    netlink: Socket,
    interface: u32,
    wanted: Option<Settings>,
}

impl Routing {
    fn present(&mut self) -> io::Result<Present> {
        Ok(Present {
            link: self.netlink.link(self.interface)?,
            addresses: self.netlink.addresses(self.interface)?,
            routes: self.netlink.routes(TABLE)?,
            rules: self.netlink.rules()?,
        })
    }

    /// Brings the kernel in line with what is wanted. Returns whether anything was amiss.
    fn settle(&mut self) -> Result<bool, String> {
        let present = self
            .present()
            .map_err(|e| format!("read the routing of {NAME}: {e}"))?;
        let steps = plan(&present, self.wanted.as_ref(), self.interface);
        for step in &steps {
            self.take(step)?;
        }
        Ok(!steps.is_empty())
    }

    fn take(&mut self, step: &Step) -> Result<(), String> {
        let netlink = &mut self.netlink;
        let interface = self.interface;
        let (what, result) = match step {
            Step::RemoveRule(rule) => ("remove the routing rule", netlink.remove_rule(rule)),
            Step::RemoveRoute(route) => ("remove the route", netlink.remove_route(route)),
            Step::RemoveAddress(ip, bits) => (
                "remove the address",
                netlink.remove_address(interface, *ip, *bits),
            ),
            Step::SetLink(link) => ("set up the interface", netlink.set_link(interface, *link)),
            Step::AddAddress(ip, bits) => (
                "set the address",
                netlink.add_address(interface, *ip, *bits),
            ),
            Step::AddRoute(route, source) => ("add the route", netlink.add_route(route, *source)),
            Step::AddRule(rule) => ("add the routing rule", netlink.add_rule(rule)),
        };
        let removes = matches!(
            step,
            Step::RemoveRule(_) | Step::RemoveRoute(_) | Step::RemoveAddress(..)
        );
        match result {
            Ok(()) => Ok(()),
            // Someone else was faster, with the same outcome.
            Err(e) if removes && is_absent(&e) => Ok(()),
            Err(e) if !removes && e.raw_os_error() == Some(libc::EEXIST) => Ok(()),
            Err(e) => Err(format!("{what} of {NAME}: {e}")),
        }
    }

    /// Whether the rule of a fresh setup can be recognized as ours later on. Kernels
    /// before 4.17 do not store the mark.
    fn confirm(&mut self) -> Result<(), String> {
        let Some(rule) = self.wanted.map(|w| w.rule()) else {
            return Ok(());
        };
        let rules = self.netlink.rules().map_err(|e| e.to_string())?;
        if rules.contains(&rule) {
            return Ok(());
        }
        let _ = self.netlink.remove_rule(&rule);
        Err("the kernel did not keep the routing rule".into())
    }
}

fn is_absent(error: &io::Error) -> bool {
    matches!(
        error.raw_os_error(),
        Some(libc::ENOENT | libc::ESRCH | libc::EADDRNOTAVAIL)
    )
}

pub struct Interface {
    device: AsyncFd<File>,
    routing: Mutex<Routing>,
    failure: watch::Sender<Option<String>>,
    /// Counts how often the device moved to another network.
    moves: watch::Sender<u64>,
}

impl Interface {
    /// Creates the interface, without an address yet, and removes what a killed daemon
    /// left behind. Nobody else may be using it, which the lock makes sure of.
    pub fn create(device: File) -> Result<Arc<Self>, String> {
        attach(&device).map_err(|e| match e.raw_os_error() {
            Some(libc::EBUSY) => format!("create {NAME}: another program already uses this name"),
            _ => format!("create {NAME}: {e}"),
        })?;
        let fail = |e: io::Error| format!("prepare {NAME}: {e}");
        let mut routing = Routing {
            netlink: Socket::open().map_err(fail)?,
            interface: index().map_err(fail)?,
            wanted: None,
        };
        let foreign = routing.netlink.routes(TABLE).map_err(fail)?;
        if foreign.iter().any(|route| route.protocol != PROTOCOL) {
            return Err(format!(
                "another program already uses routing table {TABLE}"
            ));
        }
        if routing.settle()? {
            info!("removed what an earlier daemon left behind");
        }
        Ok(Arc::new(Self {
            device: readable(device).map_err(fail)?,
            routing: Mutex::new(routing),
            failure: watch::Sender::new(None),
            moves: watch::Sender::new(0),
        }))
    }

    /// Gives the interface its address and routing, or takes them away again.
    pub fn configure(&self, wanted: Option<Settings>) -> Result<(), String> {
        let mut routing = self.routing.lock().expect("routing lock");
        if routing.wanted == wanted {
            return Ok(());
        }
        routing.wanted = wanted;
        let result = routing.settle().and_then(|_| routing.confirm());
        if result.is_err() {
            routing.wanted = None;
            let _ = routing.settle();
        }
        result
    }

    /// Reports that the interface is of no more use, which ends the daemon.
    pub fn fail(&self, reason: String) {
        self.failure.send_if_modified(|failure| {
            let first = failure.is_none();
            if first {
                *failure = Some(reason);
            }
            first
        });
    }

    /// Waits until the interface fails.
    pub async fn failed(&self) -> String {
        let mut failure = self.failure.subscribe();
        let reason = failure.wait_for(Option::is_some).await;
        let reason = reason.expect("the interface keeps the sender");
        reason.clone().unwrap_or_default()
    }

    pub fn moves(&self) -> watch::Receiver<u64> {
        self.moves.subscribe()
    }

    /// Reads one packet that an app sent into the overlay.
    pub async fn receive(&self, buffer: &mut [u8]) -> io::Result<usize> {
        self.device
            .async_io(Interest::READABLE, |mut device| device.read(buffer))
            .await
    }

    /// Hands a packet to the kernel. One that does not fit is lost, as on any network.
    pub fn send(&self, packet: &[u8]) -> io::Result<()> {
        self.device.get_ref().write(packet).map(drop)
    }

    /// Restores the routing whenever something else removes it, and notices when the
    /// device moves to another network.
    pub async fn watch(&self) -> Result<(), String> {
        let fail = |e: io::Error| format!("watch the network: {e}");
        let changes = Socket::listen(netlink::CHANGES).map_err(fail)?;
        let changes = readable(changes).map_err(fail)?;
        let mut way = self.way_out();
        let mut pace = Pace::default();
        let mut due = None;
        loop {
            tokio::select! {
                ready = changes.readable() => {
                    sleep(SETTLE).await;
                    let mut ready = ready.map_err(fail)?;
                    let _ = ready.try_io(|changes| changes.get_ref().drain());
                    let now = self.way_out();
                    if now != way && now.iter().any(Option::is_some) {
                        info!("the network of the device changed, reconnecting");
                        self.moves.send_modify(|moves| *moves += 1);
                    }
                    way = now;
                    due = due.or(Some(pace.next(Instant::now())));
                }
                _ = sleep_until(due.unwrap_or_else(Instant::now)), if due.is_some() => {
                    due = None;
                    let result = self.routing.lock().expect("routing lock").settle();
                    match result {
                        Ok(false) => {}
                        Ok(true) => {
                            pace.repaired(Instant::now());
                            warning!("restored the routing of {NAME}, which something had changed");
                        }
                        Err(error) if index().is_err() => {
                            return Err(format!("{NAME} is gone: {error}"));
                        }
                        Err(error) => {
                            warning!("cannot restore the routing yet: {error}");
                            pace.repaired(Instant::now());
                            due = Some(pace.next(Instant::now()));
                        }
                    }
                }
            }
        }
    }

    /// Returns how connections to the Internet leave the device. IPv6 source addresses
    /// change by design, so they say nothing about the network.
    fn way_out(&self) -> [Option<Way>; 2] {
        let mut routing = self.routing.lock().expect("routing lock");
        OUTSIDE.map(|target| {
            let way = routing.netlink.way_to(target).ok()?;
            Some(Way {
                source: way.source.filter(IpAddr::is_ipv4),
                ..way
            })
        })
    }
}

impl Drop for Interface {
    fn drop(&mut self) {
        let _ = self.configure(None);
    }
}

/// Spaces out repairs, so that this program never fights another in a tight loop.
#[derive(Default)]
struct Pace {
    pause: Duration,
    last: Option<Instant>,
}

impl Pace {
    fn next(&self, now: Instant) -> Instant {
        self.last.map_or(now, |last| now.max(last + self.pause))
    }

    fn repaired(&mut self, now: Instant) {
        let calm = self.last.is_none_or(|last| now - last > CALM);
        self.pause = match calm {
            true => Duration::from_secs(1),
            false => (self.pause * 2).min(LONGEST_PAUSE),
        };
        self.last = Some(now);
    }
}

fn readable<T: AsRawFd + Into<OwnedFd>>(source: T) -> io::Result<AsyncFd<T>> {
    // Safety: the source owns its descriptor, which stays open for as long as it exists.
    let registered = unsafe { AsyncFd::register_with_interest(source, Interest::READABLE) };
    registered.map_err(io::Error::from)
}

fn attach(device: &File) -> io::Result<()> {
    let mut request = [0u8; INTERFACE_REQUEST];
    request[..NAME.len()].copy_from_slice(NAME.as_bytes());
    let flags = FLAG_TUN | FLAG_NO_PACKET_INFO | FLAG_EXCLUSIVE;
    request[NAME_LENGTH..NAME_LENGTH + 2].copy_from_slice(&flags.to_ne_bytes());
    match unsafe { libc::ioctl(device.as_raw_fd(), SET_INTERFACE as _, &mut request) } {
        -1 => Err(io::Error::last_os_error()),
        _ => Ok(()),
    }
}

fn index() -> io::Result<u32> {
    let name = std::ffi::CString::new(NAME)?;
    match unsafe { libc::if_nametoindex(name.as_ptr()) } {
        0 => Err(io::Error::last_os_error()),
        index => Ok(index),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const INDEX: u32 = 12;

    fn settings() -> Settings {
        Settings::new("100.82.1.2/16", None, 0).unwrap()
    }

    fn complete() -> Present {
        let wanted = settings();
        Present {
            link: wanted.link(),
            addresses: vec![(wanted.ip, wanted.bits)],
            routes: vec![wanted.route(INDEX)],
            rules: vec![wanted.rule()],
        }
    }

    fn fresh() -> Present {
        Present {
            link: Link {
                up: false,
                mtu: 1500,
            },
            addresses: vec![],
            routes: vec![],
            rules: vec![],
        }
    }

    #[test]
    fn the_overlay_never_covers_the_internet() {
        for address in ["100.82.1.2/0", "100.82.1.2/7", "100.82.1.2/33"] {
            assert!(Settings::new(address, None, 0).is_err(), "{address}");
        }
        for address in [
            "",
            "100.82.1.2",
            "0.0.0.0/16",
            "127.0.0.1/8",
            "224.0.0.1/8",
            "255.255.255.255/32",
            "169.254.0.1/16",
            "fd00::1/64",
            "a/b",
        ] {
            assert!(Settings::new(address, None, 0).is_err(), "{address}");
        }
        assert_eq!(settings().network(), Ipv4Addr::new(100, 82, 0, 0));
        let single = Settings::new("10.1.2.3/32", None, 0).unwrap();
        assert_eq!(single.network(), Ipv4Addr::new(10, 1, 2, 3));
    }

    #[test]
    fn the_mtu_is_the_users_then_the_servers_then_a_safe_one() {
        let mtu = |chosen, offered| {
            let settings = Settings::new("100.82.1.2/16", chosen, offered);
            settings.unwrap().mtu
        };
        assert_eq!(mtu(Some(1400), 1300), 1400);
        assert_eq!(mtu(None, 1300), 1300);
        for offered in [0, -1, 575, 1421, 9000, i32::MAX] {
            assert_eq!(mtu(None, offered), DEFAULT_MTU, "{offered}");
        }
    }

    #[test]
    fn a_fresh_interface_is_set_up_with_the_rule_last() {
        let wanted = settings();
        assert_eq!(
            plan(&fresh(), Some(&wanted), INDEX),
            [
                Step::SetLink(wanted.link()),
                Step::AddAddress(wanted.ip, 16),
                Step::AddRoute(wanted.route(INDEX), wanted.ip),
                Step::AddRule(wanted.rule()),
            ]
        );
        assert_eq!(plan(&complete(), Some(&wanted), INDEX), []);
    }

    #[test]
    fn only_what_is_missing_is_restored() {
        let wanted = settings();
        let mut present = complete();
        present.rules.clear();
        assert_eq!(
            plan(&present, Some(&wanted), INDEX),
            [Step::AddRule(wanted.rule())]
        );
        let mut present = complete();
        present.routes.clear();
        assert_eq!(
            plan(&present, Some(&wanted), INDEX),
            [Step::AddRoute(wanted.route(INDEX), wanted.ip)]
        );
    }

    #[test]
    fn everything_goes_when_disconnected() {
        let wanted = settings();
        let down = Link {
            up: false,
            mtu: wanted.mtu.into(),
        };
        assert_eq!(
            plan(&complete(), None, INDEX),
            [
                Step::RemoveRule(wanted.rule()),
                Step::RemoveRoute(wanted.route(INDEX)),
                Step::RemoveAddress(wanted.ip, 16),
                Step::SetLink(down),
            ]
        );
        assert_eq!(plan(&fresh(), None, INDEX), []);
    }

    #[test]
    fn a_new_address_replaces_the_old_one() {
        let old = settings();
        let new = Settings::new("10.9.0.1/24", None, 0).unwrap();
        let steps = plan(&complete(), Some(&new), INDEX);
        assert!(steps.contains(&Step::RemoveRule(old.rule())));
        assert!(steps.contains(&Step::RemoveAddress(old.ip, 16)));
        assert_eq!(steps.last(), Some(&Step::AddRule(new.rule())));
    }

    #[test]
    fn rules_and_routes_of_others_stay() {
        let ours = settings().rule();
        let mut present = fresh();
        present.rules = vec![
            Rule {
                protocol: 0,
                ..ours
            },
            Rule {
                priority: 10000,
                ..ours
            },
            Rule {
                table: 1012,
                ..ours
            },
        ];
        let route = settings().route(INDEX);
        present.routes = vec![
            Route {
                protocol: 4,
                ..route
            },
            Route {
                interface: 3,
                ..route
            },
        ];
        assert_eq!(plan(&present, None, INDEX), []);
        // A rule that a killed daemon left behind, for another network.
        let stale = Settings::new("10.9.0.1/24", None, 0).unwrap().rule();
        present.rules.push(stale);
        assert_eq!(plan(&present, None, INDEX), [Step::RemoveRule(stale)]);
    }

    #[test]
    fn repairs_slow_down_when_they_do_not_last() {
        let start = Instant::now();
        let mut pace = Pace::default();
        assert_eq!(pace.next(start), start);
        let mut pauses = Vec::new();
        let mut now = start;
        for _ in 0..8 {
            pace.repaired(now);
            let next = pace.next(now);
            pauses.push((next - now).as_secs());
            now = next;
        }
        assert_eq!(pauses, [1, 2, 4, 8, 16, 30, 30, 30]);
        now += CALM * 2;
        assert_eq!(pace.next(now), now);
        pace.repaired(now);
        assert_eq!((pace.next(now) - now).as_secs(), 1);
    }
}
