//! Rendering of the daemon status as text and JSON.

use crate::cli::Check;
use crate::daemon::proto::{self, system_event, FullStatus, PeerState, StatusResponse};
use crate::error::{err, printable, Result};
use prost_types::Timestamp;
use serde_json::{json, Value};
use std::time::{SystemTime, UNIX_EPOCH};
use time::{format_description::well_known::Rfc3339, OffsetDateTime};

const CLI_VERSION: &str = env!("CARGO_PKG_VERSION");
const MINUTE: i64 = 60;
const HOUR: i64 = 60 * MINUTE;
const DAY: i64 = 24 * HOUR;

/// Runs a health check with the rules of `netbird status --check`.
pub fn check(check: Check, response: &StatusResponse) -> Result<()> {
    match check {
        Check::Live => Ok(()),
        Check::Ready => match response.status.as_str() {
            "Idle" | "Connecting" | "Connected" => Ok(()),
            other => err(format!(
                "readiness check: daemon status is {}",
                printable(other)
            )),
        },
        Check::Startup => check_startup(response.full_status.as_ref()),
    }
}

fn check_startup(full: Option<&FullStatus>) -> Result<()> {
    let Some(full) = full else {
        return err("startup check: no full status available");
    };
    if !full.management_state.as_ref().is_some_and(|s| s.connected) {
        return err("startup check: management not connected");
    }
    if !full.signal_state.as_ref().is_some_and(|s| s.connected) {
        return err("startup check: signal not connected");
    }
    // STUN and TURN probes share this list but do not carry traffic for the check.
    let mut relays = full
        .relays
        .iter()
        .filter(|r| r.uri.starts_with("rel://") || r.uri.starts_with("rels://"))
        .peekable();
    if relays.peek().is_some() && !relays.any(|r| r.available) {
        return err("startup check: no relay servers available");
    }
    Ok(())
}

/// How the daemon offers the overlay to apps. Only `nb-daemon` says so.
#[derive(Default)]
pub struct Mode {
    name: Option<String>,
    interface: Option<String>,
}

impl Mode {
    pub fn from_metadata(headers: &tonic::metadata::MetadataMap) -> Self {
        let read = |name: &str| Some(headers.get(name)?.to_str().ok()?.to_string());
        Self {
            name: read("nb-rs-mode"),
            interface: read("nb-rs-interface"),
        }
    }
}

pub fn text(response: &StatusResponse, profile: &str, mode: &Mode, detail: bool) -> String {
    let status = response.status.as_str();
    if matches!(status, "NeedsLogin" | "LoginFailed" | "SessionExpired") {
        return format!(
            "Daemon status: {status}\n\nLog in with SSO:\n\n    nb up\n\nor with a setup key:\n\n    \
             nb up --setup-key-file <FILE>\n\nSelf-hosted servers also need --management-url <URL>.\n"
        );
    }
    let Some(full) = &response.full_status else {
        return printable(&format!(
            "Daemon status: {status}\nDaemon version: {}\nCLI version: {CLI_VERSION}\n\n\
             Detailed status is unavailable: the connection belongs to another user.\n",
            response.daemon_version
        ));
    };

    let mut out = String::new();
    if detail {
        out += "Peers detail:";
        for peer in sorted_peers(full) {
            out += &peer_text(peer);
        }
        out += "\nEvents:";
        out += &events_text(full);
        out.push('\n');
    }
    out += &summary(response, full, profile, mode, detail);
    printable(&out)
}

fn summary(
    response: &StatusResponse,
    full: &FullStatus,
    profile: &str,
    mode: &Mode,
    detail: bool,
) -> String {
    let local = full.local_peer_state.clone().unwrap_or_default();
    let management = full.management_state.clone().unwrap_or_default();
    let signal = full.signal_state.clone().unwrap_or_default();
    let interface = match (local.kernel_interface, local.ip.is_empty()) {
        (true, _) => "Kernel",
        (false, true) => "N/A",
        (false, false) => "Userspace",
    };
    let connected = full.peers.iter().filter(|p| is_connected(p)).count();

    let mut lines = vec![
        ("Daemon status", response.status.clone()),
        (
            "OS",
            format!("{}/{}", std::env::consts::OS, std::env::consts::ARCH),
        ),
        ("Daemon version", or(&response.daemon_version, "N/A")),
        ("CLI version", CLI_VERSION.into()),
        ("Profile", or(profile, "-")),
        (
            "Management",
            connection(
                management.connected,
                &management.url,
                &management.error,
                detail,
            ),
        ),
        (
            "Signal",
            connection(signal.connected, &signal.url, &signal.error, detail),
        ),
        ("Relays", relays_text(full, detail)),
        ("Nameservers", nameservers_text(full, detail)),
        ("FQDN", or(&local.fqdn, "-")),
        ("NetBird IP", or(&local.ip, "N/A")),
    ];
    if !local.ipv6.is_empty() {
        lines.push(("NetBird IPv6", local.ipv6.clone()));
    }
    lines.push(("Interface type", interface.into()));
    if let Some(name) = &mode.name {
        lines.push(("Mode", name.clone()));
    }
    if let Some(interface) = &mode.interface {
        lines.push(("Interface", interface.clone()));
    }
    lines.push(("Quantum resistance", quantum_mechanism(&local).into()));
    lines.push(("Networks", list(&local.networks)));
    if let Some(expiry) = &response.session_expires_at {
        lines.push(("Session expires", expiry_text(expiry, now())));
    }
    lines.push((
        "Peers count",
        format!("{connected}/{} Connected", full.peers.len()),
    ));
    lines
        .iter()
        .map(|(name, value)| format!("{name}: {value}\n"))
        .collect()
}

fn peer_text(peer: &PeerState) -> String {
    let ipv6 = match peer.ipv6.as_str() {
        "" => String::new(),
        ip => format!("  NetBird IPv6: {ip}\n"),
    };
    format!(
        "\n {}:\n  NetBird IP: {}\n{ipv6}  Public key: {}\n  Status: {}\n  -- detail --\n  \
         Connection type: {}\n  ICE candidate (Local/Remote): {}/{}\n  \
         ICE candidate endpoints (Local/Remote): {}/{}\n  Relay server address: {}\n  \
         Last connection update: {}\n  Last WireGuard handshake: {}\n  \
         Transfer status (received/sent) {}/{}\n  Quantum resistance: {}\n  Networks: {}\n  Latency: {}\n",
        peer.fqdn,
        peer.ip,
        peer.pub_key,
        peer.conn_status,
        connection_type(peer),
        or(&peer.local_ice_candidate_type, "-"),
        or(&peer.remote_ice_candidate_type, "-"),
        or(&peer.local_ice_candidate_endpoint, "-"),
        or(&peer.remote_ice_candidate_endpoint, "-"),
        or(&peer.relay_address, "-"),
        time_ago(peer.conn_status_update.as_ref(), now()),
        time_ago(peer.last_wireguard_handshake.as_ref(), now()),
        iec(peer.bytes_rx),
        iec(peer.bytes_tx),
        peer.rosenpass_enabled,
        list(&peer.networks),
        latency_text(peer.latency.as_ref()),
    )
}

fn events_text(full: &FullStatus) -> String {
    if full.events.is_empty() {
        return " No events recorded".into();
    }
    let mut out = String::new();
    for event in &full.events {
        out += &format!(
            "\n  [{}] {} ({})\n    Message: {}\n    Time: {}",
            severity(event),
            category(event),
            event.id,
            event.message,
            time_ago(event.timestamp.as_ref(), now()),
        );
        if !event.metadata.is_empty() {
            let mut pairs: Vec<_> = event
                .metadata
                .iter()
                .map(|(k, v)| format!("{k}: {v}"))
                .collect();
            pairs.sort();
            out += &format!("\n    Metadata: {}", pairs.join(", "));
        }
    }
    out
}

fn relays_text(full: &FullStatus, detail: bool) -> String {
    if !detail {
        let available = full.relays.iter().filter(|r| r.available).count();
        return format!("{available}/{} Available", full.relays.len());
    }
    let line = |relay: &proto::RelayState| {
        let state = match (relay.available, relay.transport.as_str()) {
            (false, _) => format!("Unavailable, reason: {}", one_line(&relay.error)),
            (true, "") => "Available".into(),
            (true, transport) => format!("Available via {transport}"),
        };
        format!("\n  [{}] is {state}", relay.uri)
    };
    full.relays.iter().map(line).collect()
}

fn nameservers_text(full: &FullStatus, detail: bool) -> String {
    if !detail {
        let enabled = full.dns_servers.iter().filter(|g| g.enabled).count();
        return format!("{enabled}/{} Available", full.dns_servers.len());
    }
    let line = |group: &proto::NsGroupState| {
        let state = if group.enabled {
            "Available"
        } else {
            "Unavailable"
        };
        let reason = match group.error.as_str() {
            "" => String::new(),
            error => format!(", reason: {error}"),
        };
        let domains = or(&group.domains.join(", "), ".");
        format!(
            "\n  [{}] for [{domains}] is {state}{reason}",
            group.servers.join(", ")
        )
    };
    full.dns_servers.iter().map(line).collect()
}

/// Uses the field names of `netbird status --json`, so scripts can read either.
pub fn json(response: &StatusResponse, profile: &str, mode: &Mode) -> Value {
    let full = response.full_status.clone().unwrap_or_default();
    let local = full.local_peer_state.clone().unwrap_or_default();
    let management = full.management_state.clone().unwrap_or_default();
    let signal = full.signal_state.clone().unwrap_or_default();
    let relay = |r: &proto::RelayState| json!({"uri": r.uri, "available": r.available, "error": one_line(&r.error), "transport": r.transport});
    let nameserver = |g: &proto::NsGroupState| json!({"servers": g.servers, "domains": g.domains, "enabled": g.enabled, "error": g.error});
    let event = |e: &proto::SystemEvent| {
        json!({
            "id": e.id, "severity": severity(e), "category": category(e), "message": e.message,
            "userMessage": e.user_message, "timestamp": rfc3339(e.timestamp.as_ref()), "metadata": e.metadata,
        })
    };

    let mut value = json!({
        "peers": {
            "total": full.peers.len(),
            "connected": full.peers.iter().filter(|p| is_connected(p)).count(),
            "details": sorted_peers(&full).into_iter().map(peer_json).collect::<Vec<_>>(),
        },
        "cliVersion": CLI_VERSION,
        "daemonVersion": response.daemon_version,
        "daemonStatus": response.status,
        "management": {"url": management.url, "connected": management.connected, "error": management.error},
        "signal": {"url": signal.url, "connected": signal.connected, "error": signal.error},
        "relays": {
            "total": full.relays.len(),
            "available": full.relays.iter().filter(|r| r.available).count(),
            "details": full.relays.iter().map(relay).collect::<Vec<_>>(),
        },
        "netbirdIp": local.ip,
        "netbirdIpv6": local.ipv6,
        "publicKey": local.pub_key,
        "usesKernelInterface": local.kernel_interface,
        "wireguardPort": local.wg_port,
        "fqdn": local.fqdn,
        "quantumResistance": local.rosenpass_enabled,
        "quantumResistancePermissive": local.rosenpass_permissive,
        "mlkemEnabled": local.mlkem_enabled,
        "mlkemStrict": local.mlkem_strict,
        "networks": local.networks,
        "dnsServers": full.dns_servers.iter().map(nameserver).collect::<Vec<_>>(),
        "events": full.events.iter().map(event).collect::<Vec<_>>(),
        "lazyConnectionEnabled": full.lazy_connection_enabled,
        "profileName": profile,
        "sshServer": ssh_json(&full.ssh_server_state.clone().unwrap_or_default()),
        "vncServer": vnc_json(&full.vnc_server_state.clone().unwrap_or_default()),
    });
    if let Some(name) = &mode.name {
        value["mode"] = json!(name);
        value["interface"] = json!(mode.interface);
    }
    if response.session_expires_at.is_some() {
        value["sessionExpiresAt"] = rfc3339(response.session_expires_at.as_ref());
    }
    value
}

fn ssh_json(state: &proto::SshServerState) -> Value {
    let session = |s: &proto::SshSessionInfo| {
        json!({
            "username": s.username, "remoteAddress": s.remote_address, "command": s.command,
            "jwtUsername": s.jwt_username, "portForwards": s.port_forwards,
        })
    };
    let sessions: Vec<_> = state.sessions.iter().map(session).collect();
    json!({"enabled": state.enabled, "sessions": sessions})
}

fn vnc_json(state: &proto::VncServerState) -> Value {
    let session = |s: &proto::VncSessionInfo| {
        json!({
            "remoteAddress": s.remote_address, "mode": s.mode, "username": s.username,
            "userID": s.user_id, "initiator": s.initiator,
        })
    };
    let sessions: Vec<_> = state.sessions.iter().map(session).collect();
    json!({"enabled": state.enabled, "sessions": sessions})
}

/// Joins the lines of a multi-part error, as the official CLI does.
fn one_line(error: &str) -> String {
    error.lines().collect::<Vec<_>>().join("; ")
}

fn peer_json(peer: &PeerState) -> Value {
    json!({
        "fqdn": peer.fqdn,
        "netbirdIp": peer.ip,
        "netbirdIpv6": peer.ipv6,
        "publicKey": peer.pub_key,
        "status": peer.conn_status,
        "lastStatusUpdate": rfc3339(peer.conn_status_update.as_ref()),
        "connectionType": connection_type(peer),
        "iceCandidateType": {"local": peer.local_ice_candidate_type, "remote": peer.remote_ice_candidate_type},
        "iceCandidateEndpoint": {
            "local": peer.local_ice_candidate_endpoint, "remote": peer.remote_ice_candidate_endpoint,
        },
        "relayAddress": peer.relay_address,
        "lastWireguardHandshake": rfc3339(peer.last_wireguard_handshake.as_ref()),
        "transferReceived": peer.bytes_rx,
        "transferSent": peer.bytes_tx,
        "latency": latency_nanos(peer.latency.as_ref()),
        "quantumResistance": peer.rosenpass_enabled,
        "networks": peer.networks,
    })
}

fn sorted_peers(full: &FullStatus) -> Vec<&PeerState> {
    let mut peers: Vec<_> = full.peers.iter().collect();
    peers.sort_by_key(|p| p.ip.parse::<std::net::IpAddr>().ok());
    peers
}

fn is_connected(peer: &PeerState) -> bool {
    peer.conn_status == "Connected"
}

fn connection_type(peer: &PeerState) -> &'static str {
    match (is_connected(peer), peer.relayed) {
        (false, _) => "-",
        (true, true) => "Relayed",
        (true, false) => "P2P",
    }
}

fn connection(connected: bool, url: &str, error: &str, detail: bool) -> String {
    match (connected, error) {
        (true, _) if detail => format!("Connected to {url}"),
        (true, _) => "Connected".into(),
        (false, "") => "Disconnected".into(),
        (false, error) => format!("Disconnected, reason: {error}"),
    }
}

fn quantum_mechanism(local: &proto::LocalPeerState) -> &'static str {
    match (
        local.mlkem_enabled,
        local.mlkem_strict,
        local.rosenpass_enabled,
        local.rosenpass_permissive,
    ) {
        (true, true, _, _) => "ML-KEM strict",
        (true, false, _, _) => "ML-KEM permissive",
        (_, _, true, false) => "Rosenpass strict",
        (_, _, true, true) => "Rosenpass permissive",
        _ => "false",
    }
}

fn severity(event: &proto::SystemEvent) -> &'static str {
    system_event::Severity::try_from(event.severity).map_or("UNKNOWN", |s| s.as_str_name())
}

fn category(event: &proto::SystemEvent) -> &'static str {
    system_event::Category::try_from(event.category).map_or("UNKNOWN", |c| c.as_str_name())
}

fn or(value: &str, fallback: &str) -> String {
    if value.is_empty() { fallback } else { value }.to_string()
}

fn list(values: &[String]) -> String {
    let mut values = values.to_vec();
    values.sort();
    or(&values.join(", "), "-")
}

fn iec(bytes: i64) -> String {
    let mut value = bytes as f64;
    let mut unit = "B";
    for next in ["KiB", "MiB", "GiB", "TiB", "PiB", "EiB"] {
        if value < 1024.0 {
            break;
        }
        value /= 1024.0;
        unit = next;
    }
    if unit == "B" {
        format!("{bytes} B")
    } else {
        format!("{value:.1} {unit}")
    }
}

fn latency_nanos(latency: Option<&prost_types::Duration>) -> i64 {
    latency.map_or(0, |d| {
        d.seconds
            .saturating_mul(1_000_000_000)
            .saturating_add(d.nanos.into())
    })
}

fn latency_text(latency: Option<&prost_types::Duration>) -> String {
    match latency_nanos(latency) {
        0 => "-".into(),
        nanos => format!("{:.2}ms", nanos as f64 / 1e6),
    }
}

fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() as i64)
}

/// Go sends its zero time, year 1, for "never", so anything up to the epoch is unset.
fn is_unset(timestamp: Option<&Timestamp>) -> bool {
    timestamp.is_none_or(|t| t.seconds <= 0)
}

fn rfc3339(timestamp: Option<&Timestamp>) -> Value {
    if is_unset(timestamp) {
        return Value::Null;
    }
    timestamp
        .and_then(|t| {
            OffsetDateTime::from_unix_timestamp(t.seconds)
                .ok()?
                .replace_nanosecond(t.nanos.try_into().ok()?)
                .ok()
        })
        .and_then(|t| t.format(&Rfc3339).ok())
        .map_or(Value::Null, Value::String)
}

fn time_ago(timestamp: Option<&Timestamp>, now: i64) -> String {
    match timestamp {
        Some(t) if !is_unset(timestamp) => match now - t.seconds {
            age if age < 1 => "Now".into(),
            age => format!("{} ago", humanise(age)),
        },
        _ => "-".into(),
    }
}

fn expiry_text(expiry: &Timestamp, now: i64) -> String {
    let at = rfc3339(Some(expiry));
    let at = at.as_str().unwrap_or("-");
    match expiry.seconds - now {
        left if left > 0 => format!("{at} (in {})", humanise(left)),
        left => format!("{at} (expired {} ago)", humanise(-left)),
    }
}

/// Renders a duration with its two largest units, such as "2h 15m".
fn humanise(seconds: i64) -> String {
    let (large, small) = match seconds {
        s if s < MINUTE => return format!("{s}s"),
        s if s < HOUR => ((s / MINUTE, "m"), (s % MINUTE, "s")),
        s if s < DAY => ((s / HOUR, "h"), (s % HOUR / MINUTE, "m")),
        s => ((s / DAY, "d"), (s % DAY / HOUR, "h")),
    };
    match small {
        (0, _) => format!("{}{}", large.0, large.1),
        _ => format!("{}{} {}{}", large.0, large.1, small.0, small.1),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn peer(ip: &str, status: &str) -> PeerState {
        PeerState {
            ip: ip.into(),
            conn_status: status.into(),
            ..Default::default()
        }
    }

    fn response(status: &str, full: Option<FullStatus>) -> StatusResponse {
        StatusResponse {
            status: status.into(),
            full_status: full,
            ..Default::default()
        }
    }

    fn healthy() -> FullStatus {
        FullStatus {
            management_state: Some(proto::ManagementState {
                connected: true,
                ..Default::default()
            }),
            signal_state: Some(proto::SignalState {
                connected: true,
                ..Default::default()
            }),
            ..Default::default()
        }
    }

    #[test]
    fn units() {
        assert_eq!(iec(1023), "1023 B");
        assert_eq!(iec(1536), "1.5 KiB");
        assert_eq!(humanise(59), "59s");
        assert_eq!(humanise(2 * HOUR + 15 * MINUTE), "2h 15m");
        assert_eq!(humanise(3 * DAY), "3d");
    }

    #[test]
    fn go_zero_time_is_unset() {
        let zero = Timestamp {
            seconds: -62_135_596_800,
            nanos: 0,
        };
        assert_eq!(time_ago(Some(&zero), 100), "-");
        assert_eq!(rfc3339(Some(&zero)), Value::Null);
        assert_eq!(
            time_ago(
                Some(&Timestamp {
                    seconds: 10,
                    nanos: 0
                }),
                100
            ),
            "1m 30s ago"
        );
    }

    #[test]
    fn readiness_denies_unknown_states() {
        assert!(check(Check::Ready, &response("Idle", None)).is_ok());
        assert!(check(Check::Ready, &response("NeedsLogin", None)).is_err());
        assert!(check(Check::Ready, &response("Surprise", None)).is_err());
    }

    #[test]
    fn startup_needs_one_working_relay() {
        let mut full = healthy();
        assert!(check_startup(Some(&full)).is_ok(), "no relays configured");
        full.relays = vec![proto::RelayState {
            uri: "rels://a".into(),
            ..Default::default()
        }];
        assert!(check_startup(Some(&full)).is_err());
        full.relays.push(proto::RelayState {
            uri: "rels://b".into(),
            available: true,
            ..Default::default()
        });
        assert!(check_startup(Some(&full)).is_ok());
        assert!(check_startup(None).is_err());
    }

    #[test]
    fn peers_sort_numerically_and_count() {
        let mut full = healthy();
        full.peers = vec![peer("100.64.0.10", "Connected"), peer("100.64.0.9", "Idle")];
        let value = json(
            &response("Connected", Some(full)),
            "default",
            &Mode::default(),
        );
        assert_eq!(value["peers"]["details"][0]["netbirdIp"], "100.64.0.9");
        assert_eq!(value["peers"]["connected"], 1);
        assert_eq!(value["peers"]["details"][1]["connectionType"], "P2P");
    }

    #[test]
    fn the_mode_shows_only_if_the_daemon_tells() {
        let connected = response("Connected", Some(healthy()));
        let official = Mode::default();
        assert!(!text(&connected, "", &official, false).contains("Mode"));
        assert!(json(&connected, "", &official).get("mode").is_none());
        let mut headers = tonic::metadata::MetadataMap::new();
        headers.insert("nb-rs-mode", "tun".parse().unwrap());
        headers.insert("nb-rs-interface", "nb0".parse().unwrap());
        let ours = Mode::from_metadata(&headers);
        let shown = text(&connected, "", &ours, false);
        assert!(shown.contains("Mode: tun") && shown.contains("Interface: nb0"));
        assert_eq!(json(&connected, "", &ours)["interface"], "nb0");
    }

    #[test]
    fn hidden_details_are_reported_as_such() {
        assert!(
            text(&response("Connected", None), "", &Mode::default(), false)
                .contains("belongs to another user")
        );
    }
}
