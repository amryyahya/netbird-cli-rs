//! Which peer carries which address, and what overlay names mean.

use crate::crypto::Key;
use crate::proto::management::{NetworkMap, Route};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};

const RECORD_A: i64 = 1;
const RECORD_CNAME: i64 = 5;
const DNS_PORT: u16 = 53;
/// Where routing peers answer for the domains they route.
const DEFAULT_FORWARDER_PORT: u16 = 5353;
const MAX_ALIASES: usize = 8;

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Network {
    address: u32,
    bits: u8,
}

impl Network {
    pub fn parse(text: &str) -> Option<Self> {
        let (ip, bits) = text.split_once('/')?;
        let bits: u8 = bits.parse().ok().filter(|b| *b <= 32)?;
        let address = u32::from(ip.parse::<Ipv4Addr>().ok()?) & Self::mask(bits);
        Some(Self { address, bits })
    }

    fn mask(bits: u8) -> u32 {
        u32::MAX.checked_shl(32 - u32::from(bits)).unwrap_or(0)
    }

    pub fn contains(&self, ip: Ipv4Addr) -> bool {
        u32::from(ip) & Self::mask(self.bits) == self.address
    }
}

/// The user's choice of networks. Without one, everything but opt-in exit nodes is used.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Selection {
    selected: BTreeSet<String>,
    deselected: BTreeSet<String>,
    deselect_all: bool,
}

impl Selection {
    fn allows(&self, route: &RouteEntry) -> bool {
        if self.deselect_all || self.deselected.contains(&route.id) {
            return false;
        }
        let opt_in = route.skip_auto_apply && route.is_exit_node();
        !opt_in || self.selected.contains(&route.id)
    }

    pub fn select_all(&mut self) {
        *self = Self::default();
    }

    pub fn deselect_all(&mut self) {
        *self = Self {
            deselect_all: true,
            ..Default::default()
        };
    }

    pub fn select(&mut self, ids: &[String], append: bool, known: &BTreeSet<String>) {
        if !append || self.deselect_all {
            *self = Self {
                deselected: known.clone(),
                ..Default::default()
            };
        }
        for id in ids {
            self.deselected.remove(id);
            self.selected.insert(id.clone());
        }
    }

    pub fn deselect(&mut self, ids: &[String]) {
        for id in ids {
            self.selected.remove(id);
            self.deselected.insert(id.clone());
        }
    }
}

#[derive(Clone, Debug)]
struct RouteEntry {
    id: String,
    network: Option<Network>,
    range: String,
    domains: Vec<String>,
    peer: Key,
    metric: i64,
    skip_auto_apply: bool,
}

impl RouteEntry {
    fn parse(route: &Route, own: Key) -> Option<Self> {
        let peer = Key::parse(&route.peer).filter(|peer| *peer != own)?;
        let network = Network::parse(&route.network);
        // Neither names nor an IPv4 range: an IPv6 network, which this client cannot use.
        if route.domains.is_empty() && network.is_none() {
            return None;
        }
        Some(Self {
            id: route.net_id.clone(),
            network: network.filter(|_| route.domains.is_empty()),
            range: route.network.clone(),
            domains: route.domains.iter().map(|d| normalize(d)).collect(),
            peer,
            metric: route.metric,
            skip_auto_apply: route.skip_auto_apply,
        })
    }

    fn is_exit_node(&self) -> bool {
        self.network.is_some_and(|n| n.bits == 0)
    }
}

/// One network as the user sees it. Several peers may offer the same one.
#[derive(Debug, PartialEq)]
pub struct NetworkInfo {
    pub id: String,
    pub range: String,
    pub domains: Vec<String>,
    pub selected: bool,
}

#[derive(Default)]
pub struct Routes {
    peers: HashMap<Ipv4Addr, Key>,
    routes: Vec<RouteEntry>,
    selection: Selection,
    /// Addresses a routing peer resolved for a routed domain.
    resolved: HashMap<Ipv4Addr, Key>,
    records: HashMap<String, (i64, Vec<String>)>,
    zones: Vec<String>,
    search_domain: String,
    name_servers: Vec<(Vec<String>, Vec<SocketAddr>)>,
    forwarder_port: u16,
}

/// How to turn a host name into an address.
#[derive(Debug, PartialEq)]
pub enum Lookup {
    Address(Ipv4Addr),
    /// The name belongs to the overlay, and nothing is known by it.
    Unknown,
    /// Ask these peers' forwarders, in order.
    RoutingPeers(Vec<Key>, u16),
    Servers(Vec<SocketAddr>),
    Host,
}

impl Routes {
    pub fn new(selection: Selection) -> Self {
        Self {
            selection,
            ..Default::default()
        }
    }

    pub fn update(&mut self, map: &NetworkMap, own: Key, own_name: &str, use_routes: bool) {
        self.peers.clear();
        self.records.clear();
        for peer in map.remote_peers.iter().chain(&map.offline_peers) {
            let (Some(key), Some(ip)) =
                (Key::parse(&peer.wg_pub_key), overlay_ip(&peer.allowed_ips))
            else {
                continue;
            };
            self.peers.insert(ip, key);
            if !peer.fqdn.is_empty() {
                self.records
                    .insert(normalize(&peer.fqdn), (RECORD_A, vec![ip.to_string()]));
            }
        }

        self.routes = map
            .routes
            .iter()
            .filter(|_| use_routes)
            .filter_map(|route| RouteEntry::parse(route, own))
            .collect();
        // Order decides between peers offering the same network, so it must not vary.
        self.routes.sort_by_key(|r| (r.metric, r.peer));
        let routers: BTreeSet<Key> = self.routes.iter().map(|r| r.peer).collect();
        self.resolved.retain(|_, peer| routers.contains(peer));

        self.search_domain = own_name
            .split_once('.')
            .map(|(_, domain)| normalize(domain))
            .unwrap_or_default();
        self.update_names(map);
    }

    fn update_names(&mut self, map: &NetworkMap) {
        self.zones.clear();
        self.name_servers.clear();
        self.forwarder_port = DEFAULT_FORWARDER_PORT;
        let Some(dns) = &map.dns_config else {
            return;
        };
        #[allow(deprecated)]
        if let Some(port) = u16::try_from(dns.forwarder_port).ok().filter(|p| *p != 0) {
            self.forwarder_port = port;
        }
        for zone in &dns.custom_zones {
            if !zone.non_authoritative {
                self.zones.push(normalize(&zone.domain));
            }
            let mut records: HashMap<String, (i64, Vec<String>)> = HashMap::new();
            for record in &zone.records {
                if matches!(record.r#type, RECORD_A | RECORD_CNAME) {
                    records
                        .entry(normalize(&record.name))
                        .or_insert((record.r#type, Vec::new()))
                        .1
                        .push(record.r_data.clone());
                }
            }
            self.records.extend(records);
        }
        for group in dns.name_server_groups.iter().filter(|_| dns.service_enable) {
            let servers: Vec<_> = group
                .name_servers
                .iter()
                .filter_map(|server| {
                    let port = u16::try_from(server.port).ok().filter(|p| *p != 0);
                    Some((server.ip.parse::<IpAddr>().ok()?, port.unwrap_or(DNS_PORT)).into())
                })
                .collect();
            if servers.is_empty() {
                continue;
            }
            // An empty domain matches everything, which is what a primary group is for.
            let domains = match group.primary {
                true => vec![String::new()],
                false => group.domains.iter().map(|d| normalize(d)).collect(),
            };
            self.name_servers.push((domains, servers));
        }
    }

    fn active(&self) -> impl Iterator<Item = &RouteEntry> {
        self.routes.iter().filter(|r| self.selection.allows(r))
    }

    /// Returns the peer that carries packets for an address: the most specific route,
    /// preferring peers for which `connected` holds.
    pub fn peer_for(&self, ip: Ipv4Addr, connected: impl Fn(Key) -> bool) -> Option<Key> {
        if let Some(peer) = self.peers.get(&ip).or_else(|| self.resolved.get(&ip)) {
            return Some(*peer);
        }
        self.active()
            .filter_map(|r| Some((r, r.network.filter(|n| n.contains(ip))?)))
            // min_by_key keeps the first of equals, and the list is sorted by metric.
            .min_by_key(|(r, n)| (std::cmp::Reverse(n.bits), !connected(r.peer)))
            .map(|(r, _)| r.peer)
    }

    /// Whether a peer may send packets from an address. Peers offering the same network
    /// can take over from each other, so any of them may.
    pub fn may_send_from(&self, peer: Key, ip: Ipv4Addr) -> bool {
        match self.peers.get(&ip) {
            Some(owner) => *owner == peer,
            None => {
                self.resolved.get(&ip) == Some(&peer)
                    || self
                        .active()
                        .any(|r| r.peer == peer && r.network.is_some_and(|n| n.contains(ip)))
            }
        }
    }

    pub fn remember_resolved(&mut self, ip: Ipv4Addr, peer: Key) {
        self.resolved.insert(ip, peer);
    }

    pub fn lookup(&self, name: &str) -> Lookup {
        let name = normalize(name);
        if let Some(ip) = self.record(&name) {
            return Lookup::Address(ip);
        }
        if !name.contains('.') && !self.search_domain.is_empty() {
            if let Some(ip) = self.record(&format!("{name}.{}", self.search_domain)) {
                return Lookup::Address(ip);
            }
        }
        // Asking a public server about these would reveal internal names.
        if self.zones.iter().any(|zone| is_under(&name, zone)) {
            return Lookup::Unknown;
        }
        let routers: Vec<Key> = self
            .active()
            .filter(|r| r.domains.iter().any(|d| domain_matches(d, &name)))
            .map(|r| r.peer)
            .collect();
        if !routers.is_empty() {
            return Lookup::RoutingPeers(routers, self.forwarder_port);
        }
        self.name_servers
            .iter()
            .filter_map(|(domains, servers)| {
                let best = domains.iter().filter(|d| is_under(&name, d));
                Some((best.map(|d| d.len()).max()?, servers))
            })
            .max_by_key(|(length, _)| *length)
            .map_or(Lookup::Host, |(_, servers)| {
                Lookup::Servers(servers.clone())
            })
    }

    fn record(&self, name: &str) -> Option<Ipv4Addr> {
        let mut name = name.to_string();
        for _ in 0..MAX_ALIASES {
            let (kind, data) = self.records.get(&name)?;
            let first = data.first()?;
            if *kind == RECORD_A {
                return first.parse().ok();
            }
            name = normalize(first);
        }
        None
    }

    pub fn networks(&self) -> Vec<NetworkInfo> {
        let mut networks = BTreeMap::new();
        for route in &self.routes {
            networks.entry(&route.id).or_insert_with(|| NetworkInfo {
                id: route.id.clone(),
                range: route.range.clone(),
                domains: route.domains.clone(),
                selected: self.selection.allows(route),
            });
        }
        networks.into_values().collect()
    }

    /// Returns the networks a peer carries, for the status display.
    pub fn networks_of(&self, peer: Key) -> Vec<String> {
        self.active()
            .filter(|r| r.peer == peer)
            .map(|r| match r.domains.is_empty() {
                true => r.range.clone(),
                false => r.domains.join(", "),
            })
            .collect()
    }

    /// Changes the selection and returns the new one for storing.
    pub fn change_selection(&mut self, change: impl FnOnce(&mut Selection)) -> Selection {
        change(&mut self.selection);
        self.selection.clone()
    }
}

/// Returns the first IPv4 host address of a peer.
pub fn overlay_ip(allowed_ips: &[String]) -> Option<Ipv4Addr> {
    allowed_ips
        .iter()
        .find_map(|ip| ip.strip_suffix("/32")?.parse().ok())
}

fn normalize(name: &str) -> String {
    name.trim_end_matches('.').to_ascii_lowercase()
}

/// Whether a name is a domain or below it. Everything is below the empty domain.
fn is_under(name: &str, domain: &str) -> bool {
    match name.strip_suffix(domain) {
        Some(rest) => domain.is_empty() || rest.is_empty() || rest.ends_with('.'),
        None => false,
    }
}

fn domain_matches(pattern: &str, name: &str) -> bool {
    match pattern.strip_prefix("*.") {
        Some(parent) => name != parent && is_under(name, parent),
        None => name == pattern,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proto::management::{
        CustomZone, DnsConfig, NameServer, NameServerGroup, RemotePeerConfig, SimpleRecord,
    };

    const OWN: Key = Key([9; 32]);
    const A: Key = Key([1; 32]);
    const B: Key = Key([2; 32]);

    fn ip(text: &str) -> Ipv4Addr {
        text.parse().unwrap()
    }

    fn route(id: &str, network: &str, peer: Key, metric: i64) -> Route {
        Route {
            net_id: id.into(),
            network: network.into(),
            peer: peer.to_string(),
            metric,
            ..Default::default()
        }
    }

    fn sample() -> Routes {
        let peer = |key: Key, ip: &str, fqdn: &str| RemotePeerConfig {
            wg_pub_key: key.to_string(),
            allowed_ips: vec![format!("{ip}/32"), "fd00::1/128".into()],
            fqdn: fqdn.into(),
            ..Default::default()
        };
        let map = NetworkMap {
            remote_peers: vec![
                peer(A, "100.64.0.1", "a.nb.net"),
                peer(B, "100.64.0.2", "b.nb.net"),
            ],
            routes: vec![
                route("lan", "10.0.0.0/16", A, 9999),
                route("lan", "10.0.0.0/16", B, 100),
                route("own", "10.9.0.0/16", OWN, 1),
                route("sub", "10.0.5.0/24", A, 9999),
                Route {
                    skip_auto_apply: true,
                    ..route("exit", "0.0.0.0/0", B, 1)
                },
                route("six", "fd00::/8", A, 1),
                Route {
                    domains: vec!["*.corp.example".into(), "one.example".into()],
                    ..route("web", "192.0.2.0/32", A, 1)
                },
            ],
            dns_config: Some(DnsConfig {
                service_enable: true,
                custom_zones: vec![CustomZone {
                    domain: "nb.net.".into(),
                    records: vec![
                        SimpleRecord {
                            name: "www.nb.net.".into(),
                            r#type: RECORD_CNAME,
                            r_data: "a.nb.net.".into(),
                            ..Default::default()
                        },
                        SimpleRecord {
                            name: "loop.nb.net.".into(),
                            r#type: RECORD_CNAME,
                            r_data: "loop.nb.net.".into(),
                            ..Default::default()
                        },
                    ],
                    ..Default::default()
                }],
                name_server_groups: vec![NameServerGroup {
                    name_servers: vec![NameServer {
                        ip: "10.0.0.53".into(),
                        ns_type: 1,
                        port: 0,
                    }],
                    domains: vec!["lan.example".into()],
                    ..Default::default()
                }],
                ..Default::default()
            }),
            ..Default::default()
        };
        let mut routes = Routes::new(Selection::default());
        routes.update(&map, OWN, "me.nb.net", true);
        routes
    }

    #[test]
    fn the_most_specific_connected_route_wins() {
        let routes = sample();
        let all = |_| true;
        assert_eq!(routes.peer_for(ip("100.64.0.1"), all), Some(A));
        assert_eq!(routes.peer_for(ip("10.0.1.1"), all), Some(B));
        assert_eq!(routes.peer_for(ip("10.0.1.1"), |p| p == A), Some(A));
        assert_eq!(routes.peer_for(ip("10.0.5.1"), |p| p == B), Some(A));
        assert_eq!(routes.peer_for(ip("10.9.0.1"), all), None);
        assert_eq!(
            routes.peer_for(ip("8.8.8.8"), all),
            None,
            "opt-in exit node"
        );
    }

    #[test]
    fn peers_may_only_send_from_what_they_carry() {
        let mut routes = sample();
        assert!(routes.may_send_from(A, ip("100.64.0.1")));
        assert!(!routes.may_send_from(B, ip("100.64.0.1")));
        assert!(routes.may_send_from(A, ip("10.0.1.1")));
        assert!(!routes.may_send_from(B, ip("8.8.8.8")));
        routes.change_selection(|s| s.select(&["exit".into()], true, &BTreeSet::new()));
        assert!(routes.may_send_from(B, ip("8.8.8.8")));
        assert!(
            !routes.may_send_from(B, ip("100.64.0.1")),
            "an exit node must not speak for another peer"
        );
    }

    #[test]
    fn selections_follow_the_official_rules() {
        let mut routes = sample();
        let known: BTreeSet<String> = routes.networks().into_iter().map(|n| n.id).collect();
        let selected = |routes: &Routes| -> Vec<String> {
            let networks = routes.networks().into_iter();
            networks.filter(|n| n.selected).map(|n| n.id).collect()
        };
        assert_eq!(
            known.iter().collect::<Vec<_>>(),
            ["exit", "lan", "sub", "web"]
        );
        assert_eq!(selected(&routes), ["lan", "sub", "web"]);
        routes.change_selection(|s| s.select(&["exit".into()], false, &known));
        assert_eq!(selected(&routes), ["exit"]);
        assert_eq!(routes.peer_for(ip("8.8.8.8"), |_| true), Some(B));
        routes.change_selection(|s| s.select(&["sub".into()], true, &known));
        assert_eq!(selected(&routes), ["exit", "sub"]);
        routes.change_selection(Selection::deselect_all);
        assert!(selected(&routes).is_empty());
        assert_eq!(routes.peer_for(ip("10.0.1.1"), |_| true), None);
        routes.change_selection(Selection::select_all);
        assert_eq!(selected(&routes), ["lan", "sub", "web"]);
    }

    #[test]
    fn names_are_looked_up_where_they_belong() {
        let routes = sample();
        let a = Lookup::Address(ip("100.64.0.1"));
        assert_eq!(routes.lookup("A.nb.net."), a);
        assert_eq!(routes.lookup("a"), a);
        assert_eq!(routes.lookup("www.nb.net"), a);
        assert_eq!(routes.lookup("loop.nb.net"), Lookup::Unknown);
        assert_eq!(routes.lookup("gone.nb.net"), Lookup::Unknown);
        let via_a = Lookup::RoutingPeers(vec![A], DEFAULT_FORWARDER_PORT);
        assert_eq!(routes.lookup("x.corp.example"), via_a);
        assert_eq!(routes.lookup("one.example"), via_a);
        assert_eq!(routes.lookup("corp.example"), Lookup::Host);
        let lan = Lookup::Servers(vec!["10.0.0.53:53".parse().unwrap()]);
        assert_eq!(routes.lookup("nas.lan.example"), lan);
        assert_eq!(routes.lookup("notlan.example"), Lookup::Host);
    }

    #[test]
    fn networks_parse_strictly() {
        assert!(Network::parse("0.0.0.0/0").unwrap().contains(ip("1.2.3.4")));
        assert!(!Network::parse("10.0.0.7/32")
            .unwrap()
            .contains(ip("10.0.0.8")));
        assert_eq!(Network::parse("10.0.0.0/33"), None);
        assert_eq!(Network::parse("fd00::/8"), None);
    }
}
