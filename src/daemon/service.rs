//! The daemon API that `nb` talks to. Only what `nb` uses is implemented.

use crate::config::{Profile, Store};
use crate::crypto::Key;
use crate::engine::{Phase, Session, Transport};
use crate::ice::DirectPath;
use crate::log::info;
use crate::management::{needs_login, parse_server, Management, VERSION};
use crate::net::Dialer;
use crate::oauth::DeviceLogin;
use crate::proto::daemon::{self as pb, daemon_service_server::DaemonService};
use crate::routes::Selection;
use crate::tun::{self, Interface};
use std::collections::BTreeSet;
use std::net::Ipv4Addr;
use std::pin::Pin;
use std::sync::Arc;
use std::time::{Duration, SystemTime};
use tokio::net::TcpListener;
use tokio::sync::{watch, Mutex};
use tokio::time::timeout;
use tokio_util::sync::CancellationToken;
use tonic::{metadata::MetadataValue, Code, Request, Response, Status};

const UP_TIMEOUT: Duration = Duration::from_secs(50);
const READY_TIMEOUT: Duration = Duration::from_secs(10);
/// Tell `nb` how this daemon works. The official status message has no fields for it.
const HEADER_MODE: &str = "nb-rs-mode";
const HEADER_INTERFACE: &str = "nb-rs-interface";

type Reply<T> = Result<Response<T>, Status>;

/// How the overlay is offered to apps, which stays the same while the daemon runs.
pub enum Mode {
    Netstack { proxy_port: u16 },
    Tun(Arc<Interface>),
}

impl Mode {
    async fn transport(&self) -> Result<Transport, Status> {
        let proxy_port = match self {
            Self::Netstack { proxy_port } => *proxy_port,
            Self::Tun(interface) => return Ok(Transport::Tun(interface.clone())),
        };
        let proxy = TcpListener::bind((Ipv4Addr::LOCALHOST, proxy_port))
            .await
            .map_err(|e| {
                Status::failed_precondition(format!(
                    "listen for the SOCKS5 proxy on port {proxy_port}: {e}"
                ))
            })?;
        Ok(Transport::Netstack { proxy, proxy_port })
    }

    fn describe<T>(&self, response: &mut Response<T>) {
        let (mode, interface) = match self {
            Self::Netstack { .. } => ("netstack", "none"),
            Self::Tun(_) => ("tun", tun::NAME),
        };
        let headers = response.metadata_mut();
        headers.insert(HEADER_MODE, MetadataValue::from_static(mode));
        headers.insert(HEADER_INTERFACE, MetadataValue::from_static(interface));
    }
}

pub struct Service {
    dialer: Arc<Dialer>,
    phase: watch::Sender<Phase>,
    mode: Mode,
    /// Set once the daemon ends, after which no session starts.
    stopping: CancellationToken,
    /// Held for the whole of every operation that changes something, so they cannot mix.
    control: Mutex<Control>,
    /// The running session, which status requests read while an operation is in progress.
    session: std::sync::Mutex<Option<Arc<Session>>>,
}

struct Control {
    store: Store,
    login: Option<PendingLogin>,
}

/// A single sign-on that waits for the user.
#[derive(Clone)]
struct PendingLogin {
    profile: String,
    device: Arc<DeviceLogin>,
}

impl Service {
    pub fn new(store: Store, dialer: Arc<Dialer>, mode: Mode) -> Self {
        Self {
            dialer,
            phase: watch::Sender::new(Phase::Idle),
            mode,
            stopping: CancellationToken::new(),
            control: Mutex::new(Control { store, login: None }),
            session: std::sync::Mutex::new(None),
        }
    }

    /// Reconnects at startup if this device was registered before.
    pub async fn auto_connect(&self) {
        let control = self.control.lock().await;
        let profile = control.store.active();
        if !profile.registered || profile.disable_auto_connect {
            return;
        }
        if let Err(error) = self.start_session(&control).await {
            info!("cannot connect: {}", error.message());
        }
    }

    /// Ends the session at once, without waiting for an operation in progress. That one
    /// ends with the process, and settings are only ever replaced as a whole.
    pub async fn shut_down(&self) {
        self.stopping.cancel();
        self.stop_session(Phase::Idle).await;
    }

    fn session(&self) -> Option<Arc<Session>> {
        let session = self.session.lock().expect("session lock").clone();
        session.filter(|s| !s.is_stopped())
    }

    async fn start_session(&self, control: &Control) -> Result<(), Status> {
        self.stop_session(Phase::Idle).await;
        let transport = self.mode.transport().await?;
        let mut current = self.session.lock().expect("session lock");
        // Checked under the lock, so that shutting down finds every session.
        if self.stopping.is_cancelled() {
            return Err(Status::unavailable("the daemon is stopping"));
        }
        *current = Some(Session::start(
            control.store.active().clone(),
            self.dialer.clone(),
            self.phase.clone(),
            transport,
        ));
        Ok(())
    }

    async fn stop_session(&self, next: Phase) {
        let session = self.session.lock().expect("session lock").take();
        if let Some(session) = session {
            session.stop().await;
        }
        self.phase.send_replace(next);
    }

    /// Makes a profile the active one, ending a session of another.
    async fn switch_to(&self, control: &mut Control, handle: &str) -> Result<String, Status> {
        let id = control.store.resolve(handle)?.id.clone();
        if control.store.active().id != id {
            self.stop_session(Phase::Idle).await;
            control.login = None;
            control.store.activate(&id)?;
        }
        Ok(id)
    }

    async fn log_in(
        &self,
        control: &mut Control,
        request: pb::LoginRequest,
    ) -> Result<pb::LoginResponse, Status> {
        if let Some(handle) = &request.profile_name {
            self.switch_to(control, handle).await?;
        }
        if self.session().is_some() && *self.phase.borrow() == Phase::Connected {
            return Ok(pb::LoginResponse::default());
        }
        self.stop_session(Phase::Idle).await;

        let id = control.store.active().id.clone();
        let changes = Changes {
            management_url: request.management_url,
            preshared_key: request.optional_pre_shared_key,
            hostname: request.hostname,
            ..Default::default()
        };
        changes.apply(&mut control.store, &id)?;

        let profile = control.store.active().clone();
        let mut management = Management::connect(&self.dialer, &profile).await?;
        match management.login(String::new(), String::new()).await {
            Ok(_) => {
                control.store.update(&id, |p| p.registered = true)?;
                return Ok(pb::LoginResponse::default());
            }
            Err(error) if !needs_login(&error) => return Err(error),
            Err(_) => {}
        }
        if !request.setup_key.is_empty() {
            management.login(request.setup_key, String::new()).await?;
            control.store.update(&id, |p| p.registered = true)?;
            return Ok(pb::LoginResponse::default());
        }
        self.start_sso(control, &mut management, &profile).await
    }

    async fn start_sso(
        &self,
        control: &mut Control,
        management: &mut Management,
        profile: &Profile,
    ) -> Result<pb::LoginResponse, Status> {
        let flow = management
            .device_flow()
            .await
            .map_err(|error| match error.code() {
                Code::NotFound | Code::Unimplemented => Status::failed_precondition(
                    "this server offers no device login, use a setup key instead",
                ),
                _ => error,
            })?;
        let provider = flow
            .provider_config
            .ok_or_else(|| Status::internal("the server sent no login settings"))?;
        let allow_http = parse_server(&profile.management_url).is_some_and(|s| !s.tls);
        let device = DeviceLogin::start(&self.dialer, provider, allow_http)
            .await
            .map_err(|e| Status::unavailable(format!("start the login: {e}")))?;
        let code = device.code().clone();
        control.login = Some(PendingLogin {
            profile: profile.id.clone(),
            device: Arc::new(device),
        });
        self.phase.send_replace(Phase::NeedsLogin);
        Ok(pb::LoginResponse {
            needs_sso_login: true,
            user_code: code.user_code,
            verification_uri: code.verification_uri,
            verification_uri_complete: code.verification_uri_complete,
        })
    }

    async fn finish_sso(&self, user_code: &str) -> Result<(), Status> {
        let pending = self.control.lock().await.login.clone();
        let pending = pending
            .filter(|p| p.device.code().user_code == user_code)
            .ok_or_else(|| Status::invalid_argument("no login with this code is in progress"))?;
        // The user may take minutes, so nothing is locked meanwhile.
        let token = pending
            .device
            .wait(&self.dialer)
            .await
            .map_err(Status::permission_denied)?;

        let mut control = self.control.lock().await;
        let current = control.login.as_ref();
        if !current.is_some_and(|c| Arc::ptr_eq(&c.device, &pending.device)) {
            return Err(Status::aborted("the login was replaced by a newer one"));
        }
        control.login = None;
        let profile = control
            .store
            .get(&pending.profile)
            .ok_or_else(|| Status::aborted("the profile no longer exists"))?;
        let mut management = Management::connect(&self.dialer, profile).await?;
        management.login(String::new(), token).await?;
        control
            .store
            .update(&pending.profile, |p| p.registered = true)?;
        self.phase.send_replace(Phase::Idle);
        Ok(())
    }

    /// Waits for a session that is starting to connect or fail.
    #[allow(clippy::let_and_return)] // The borrow has to end before the receiver does.
    async fn settled(&self) -> Phase {
        let mut phase = self.phase.subscribe();
        let settled = phase.wait_for(|p| *p != Phase::Connecting).await;
        let phase = *settled.expect("the service keeps the sender");
        phase
    }

    fn require_networks(&self) -> Result<(), Status> {
        match self.mode {
            Mode::Netstack { .. } => Ok(()),
            Mode::Tun(_) => Err(Status::failed_precondition(
                "networks behind other peers are not available in tun mode",
            )),
        }
    }

    fn change_networks(
        &self,
        control: &mut Control,
        request: pb::SelectNetworksRequest,
        select: bool,
    ) -> Result<(), Status> {
        self.require_networks()?;
        let session = self.session().ok_or_else(not_connected)?;
        let ids = request.network_i_ds;
        let known: BTreeSet<String> =
            session.with_routes(|r| r.networks().into_iter().map(|n| n.id).collect());
        if !request.all {
            if let Some(unknown) = ids.iter().find(|id| !known.contains(*id)) {
                return Err(Status::not_found(format!(
                    "network {unknown:?} is not available"
                )));
            }
        }
        let selection = session.with_routes_mut(|routes| {
            routes.change_selection(|selection: &mut Selection| match (select, request.all) {
                (true, true) => selection.select_all(),
                (true, false) => selection.select(&ids, request.append, &known),
                (false, true) => selection.deselect_all(),
                (false, false) => selection.deselect(&ids),
            })
        });
        control
            .store
            .update(&session.profile.id, |p| p.selection = selection)
    }
}

/// Settings from a request. Empty or absent ones stay as they are.
#[derive(Default)]
struct Changes {
    management_url: String,
    preshared_key: Option<String>,
    hostname: String,
    disable_auto_connect: Option<bool>,
    disable_client_routes: Option<bool>,
    block_inbound: Option<bool>,
    force_relay: Option<bool>,
    mtu: Option<i64>,
}

impl Changes {
    fn apply(self, store: &mut Store, id: &str) -> Result<(), Status> {
        if !self.management_url.is_empty() && parse_server(&self.management_url).is_none() {
            return Err(Status::invalid_argument(
                "the management URL must look like https://netbird.example.com",
            ));
        }
        let preshared_key = self.preshared_key.as_deref().filter(|key| !key.is_empty());
        if preshared_key.is_some_and(|key| Key::parse(key).is_none()) {
            return Err(Status::invalid_argument(
                "the pre-shared key must be 32 bytes in base64",
            ));
        }
        let mtu = match self.mtu {
            Some(mtu) if !u16::try_from(mtu).is_ok_and(|m| tun::MTU_RANGE.contains(&m)) => {
                return Err(Status::invalid_argument(format!(
                    "the MTU must be between {} and {}",
                    tun::MTU_RANGE.start(),
                    tun::MTU_RANGE.end()
                )));
            }
            mtu => mtu.and_then(|mtu| u16::try_from(mtu).ok()),
        };
        store.update(id, |profile| {
            if !self.management_url.is_empty() {
                profile.management_url = self.management_url;
            }
            if !self.hostname.is_empty() {
                profile.hostname = self.hostname;
            }
            if self.preshared_key.is_some() {
                // An empty key clears the stored one.
                profile.preshared_key = self.preshared_key.filter(|key| !key.is_empty());
            }
            if let Some(value) = self.disable_auto_connect {
                profile.disable_auto_connect = value;
            }
            if let Some(value) = self.disable_client_routes {
                profile.disable_client_routes = value;
            }
            if let Some(value) = self.block_inbound {
                profile.block_inbound = value;
            }
            if let Some(value) = self.force_relay {
                profile.force_relay = value;
            }
            if mtu.is_some() {
                profile.mtu = mtu;
            }
        })
    }
}

/// Names the first setting this daemon cannot honor, so that it is not silently ignored.
fn unsupported(request: &pb::SetConfigRequest) -> Option<&'static str> {
    let on = Some(true);
    let off = Some(false);
    let checks = [
        (request.block_lan_access == off, "sharing the local network"),
        (
            request.disable_server_routes == off,
            "routing for other peers",
        ),
        (request.disable_ipv6 == off, "IPv6"),
        (request.disable_dns == off, "changing the system DNS"),
        (request.wireguard_port.is_some(), "a WireGuard port"),
        (request.interface_name.is_some(), "a network interface"),
        (request.rosenpass_enabled == on, "Rosenpass"),
        (request.pq_mlkem_enabled == on, "ML-KEM"),
        (request.server_ssh_allowed == on, "the SSH server"),
        (request.server_vnc_allowed == on, "the VNC server"),
        (!request.dns_labels.is_empty(), "extra DNS labels"),
    ];
    checks
        .iter()
        .find(|(asked, _)| *asked)
        .map(|(_, name)| *name)
}

fn not_connected() -> Status {
    Status::failed_precondition("not connected")
}

fn phase_name(phase: Phase) -> &'static str {
    match phase {
        Phase::Idle => "Idle",
        Phase::Connecting => "Connecting",
        Phase::Connected => "Connected",
        Phase::NeedsLogin => "NeedsLogin",
        Phase::LoginFailed => "LoginFailed",
    }
}

fn full_status(session: &Session) -> pb::FullStatus {
    let local = session.local();
    let management = session.management.lock().expect("management lock").clone();
    let signal = session.signal.link();
    let mut peers: Vec<pb::PeerState> = session
        .peer_statuses()
        .into_iter()
        .map(|peer| {
            let path = peer.direct.as_ref();
            let direct = |read: fn(&DirectPath) -> String| path.map(read).unwrap_or_default();
            pb::PeerState {
                ip: peer.about.ip.to_string(),
                pub_key: peer.key.to_string(),
                fqdn: peer.about.name,
                conn_status: peer.state.into(),
                conn_status_update: Some(peer.changed_at.into()),
                relayed: peer.direct.is_none() && peer.relay.is_some(),
                local_ice_candidate_type: direct(|path| path.local_kind.into()),
                remote_ice_candidate_type: direct(|path| path.remote_kind.into()),
                local_ice_candidate_endpoint: direct(|path| path.local.to_string()),
                remote_ice_candidate_endpoint: direct(|path| path.remote.to_string()),
                relay_address: peer.relay.unwrap_or_default(),
                last_wireguard_handshake: peer
                    .handshake_age
                    .and_then(|age| SystemTime::now().checked_sub(age))
                    .map(Into::into),
                bytes_rx: peer.received as i64,
                bytes_tx: peer.sent as i64,
                networks: session.with_routes(|r| r.networks_of(peer.key)),
                ..Default::default()
            }
        })
        .collect();
    peers.sort_by(|a, b| a.fqdn.cmp(&b.fqdn));
    let relays = session.relay_statuses().into_iter();
    // The official client lists STUN servers among the relays too.
    let stuns = session.stun_statuses().into_iter();
    let stuns = stuns.map(|stun| pb::RelayState {
        uri: stun.url,
        available: stun.error.is_none(),
        error: stun.error.unwrap_or_default().into(),
        ..Default::default()
    });
    pb::FullStatus {
        management_state: Some(pb::ManagementState {
            url: management.url,
            connected: management.connected,
            error: management.error,
        }),
        signal_state: Some(pb::SignalState {
            url: signal.url,
            connected: signal.connected,
            error: signal.error,
        }),
        local_peer_state: Some(pb::LocalPeerState {
            ip: local.address,
            pub_key: session.public.to_string(),
            fqdn: local.name,
            ..Default::default()
        }),
        relays: relays
            .map(|(uri, available)| pb::RelayState {
                uri,
                available,
                error: if available { "" } else { "not connected" }.into(),
                transport: if available { "ws" } else { "" }.into(),
            })
            .chain(stuns)
            .collect(),
        peers,
        ..Default::default()
    }
}

type Events<T> = Pin<Box<dyn tokio_stream::Stream<Item = Result<T, Status>> + Send>>;

macro_rules! unimplemented_calls {
    ($($name:ident($request:ident) -> $response:ty;)*) => {
        // The trait is defined with async_trait, whose signatures these spell out.
        $(fn $name<'a, 'b>(
            &'a self,
            _: Request<pb::$request>,
        ) -> Pin<Box<dyn std::future::Future<Output = Reply<$response>> + Send + 'b>>
        where
            'a: 'b,
            Self: 'b,
        {
            Box::pin(async {
                Err(Status::unimplemented("this daemon does not support the operation"))
            })
        })*
    };
}

#[tonic::async_trait]
impl DaemonService for Service {
    async fn login(&self, request: Request<pb::LoginRequest>) -> Reply<pb::LoginResponse> {
        let mut control = self.control.lock().await;
        let result = self.log_in(&mut control, request.into_inner()).await;
        if let Err(error) = &result {
            info!("login failed: {}", error.message());
            if needs_login(error) && self.session().is_none() {
                self.phase.send_replace(Phase::LoginFailed);
            }
        }
        result.map(Response::new)
    }

    async fn wait_sso_login(
        &self,
        request: Request<pb::WaitSsoLoginRequest>,
    ) -> Reply<pb::WaitSsoLoginResponse> {
        self.finish_sso(&request.into_inner().user_code).await?;
        Ok(Response::new(Default::default()))
    }

    async fn up(&self, request: Request<pb::UpRequest>) -> Reply<pb::UpResponse> {
        let request = request.into_inner();
        {
            let mut control = self.control.lock().await;
            if let Some(handle) = &request.profile_name {
                self.switch_to(&mut control, handle).await?;
            }
            if self.session().is_none() {
                self.start_session(&control).await?;
            }
        }
        if !request.r#async {
            match timeout(UP_TIMEOUT, self.settled()).await {
                Ok(Phase::Connected) => {}
                Ok(Phase::NeedsLogin) => {
                    return Err(Status::permission_denied("this device has to log in first"));
                }
                Ok(_) => return Err(Status::aborted("the connection was stopped")),
                Err(_) => {
                    let reason = self.session().map(|session| {
                        let link = session.management.lock().expect("management lock").clone();
                        [link.error, session.signal.link().error]
                            .join(" ")
                            .trim()
                            .to_string()
                    });
                    return Err(Status::deadline_exceeded(format!(
                        "still not connected, the daemon keeps trying. {}",
                        reason.unwrap_or_default()
                    )));
                }
            }
        }
        Ok(Response::new(Default::default()))
    }

    async fn down(&self, _: Request<pb::DownRequest>) -> Reply<pb::DownResponse> {
        let mut control = self.control.lock().await;
        control.login = None;
        self.stop_session(Phase::Idle).await;
        Ok(Response::new(Default::default()))
    }

    async fn status(&self, request: Request<pb::StatusRequest>) -> Reply<pb::StatusResponse> {
        let request = request.into_inner();
        if request.wait_for_ready == Some(true) {
            let _ = timeout(READY_TIMEOUT, self.settled()).await;
        }
        let session = self.session();
        let phase = *self.phase.borrow();
        let full = request.get_full_peer_status;
        let mut response = Response::new(pb::StatusResponse {
            status: phase_name(phase).into(),
            daemon_version: VERSION.into(),
            full_status: full.then(|| session.map(|s| full_status(&s)).unwrap_or_default()),
            ..Default::default()
        });
        self.mode.describe(&mut response);
        Ok(response)
    }

    async fn set_config(
        &self,
        request: Request<pb::SetConfigRequest>,
    ) -> Reply<pb::SetConfigResponse> {
        let request = request.into_inner();
        if let Some(feature) = unsupported(&request) {
            return Err(Status::invalid_argument(format!(
                "this daemon does not support {feature}"
            )));
        }
        let mut control = self.control.lock().await;
        let id = match request.profile_name.as_str() {
            "" => control.store.active().id.clone(),
            handle => control.store.resolve(handle)?.id.clone(),
        };
        let changes = Changes {
            management_url: request.management_url,
            preshared_key: request.optional_pre_shared_key,
            hostname: String::new(),
            disable_auto_connect: request.disable_auto_connect,
            disable_client_routes: request.disable_client_routes,
            block_inbound: request.block_inbound,
            force_relay: request.force_relay,
            mtu: request.mtu,
        };
        changes.apply(&mut control.store, &id)?;
        Ok(Response::new(Default::default()))
    }

    async fn logout(&self, request: Request<pb::LogoutRequest>) -> Reply<pb::LogoutResponse> {
        let mut control = self.control.lock().await;
        let profile = match &request.into_inner().profile_name {
            Some(handle) => control.store.resolve(handle)?.clone(),
            None => control.store.active().clone(),
        };
        let mut management = Management::connect(&self.dialer, &profile).await?;
        match management.logout().await {
            Ok(()) => {}
            // The server does not know this device any more, which is what was asked for.
            Err(error) if matches!(error.code(), Code::NotFound | Code::PermissionDenied) => {}
            Err(error) => return Err(error),
        }
        if control.store.active().id == profile.id {
            self.stop_session(Phase::NeedsLogin).await;
        }
        control
            .store
            .update(&profile.id, |p| p.registered = false)?;
        Ok(Response::new(Default::default()))
    }

    async fn list_networks(
        &self,
        _: Request<pb::ListNetworksRequest>,
    ) -> Reply<pb::ListNetworksResponse> {
        self.require_networks()?;
        let session = self.session().ok_or_else(not_connected)?;
        let networks = session.with_routes(|routes| routes.networks());
        let routes = networks
            .into_iter()
            .map(|network| pb::Network {
                id: network.id,
                range: network.range,
                domains: network.domains,
                selected: network.selected,
                ..Default::default()
            })
            .collect();
        Ok(Response::new(pb::ListNetworksResponse { routes }))
    }

    async fn select_networks(
        &self,
        request: Request<pb::SelectNetworksRequest>,
    ) -> Reply<pb::SelectNetworksResponse> {
        let mut control = self.control.lock().await;
        self.change_networks(&mut control, request.into_inner(), true)?;
        Ok(Response::new(Default::default()))
    }

    async fn deselect_networks(
        &self,
        request: Request<pb::SelectNetworksRequest>,
    ) -> Reply<pb::SelectNetworksResponse> {
        let mut control = self.control.lock().await;
        self.change_networks(&mut control, request.into_inner(), false)?;
        Ok(Response::new(Default::default()))
    }

    async fn list_profiles(
        &self,
        _: Request<pb::ListProfilesRequest>,
    ) -> Reply<pb::ListProfilesResponse> {
        let control = self.control.lock().await;
        let active = &control.store.active().id;
        let profiles = control.store.profiles().iter();
        Ok(Response::new(pb::ListProfilesResponse {
            profiles: profiles
                .map(|profile| pb::Profile {
                    name: profile.name.clone(),
                    is_active: profile.id == *active,
                    id: profile.id.clone(),
                    ..Default::default()
                })
                .collect(),
        }))
    }

    async fn get_active_profile(
        &self,
        _: Request<pb::GetActiveProfileRequest>,
    ) -> Reply<pb::GetActiveProfileResponse> {
        let control = self.control.lock().await;
        let active = control.store.active();
        Ok(Response::new(pb::GetActiveProfileResponse {
            profile_name: active.name.clone(),
            username: String::new(),
            id: active.id.clone(),
        }))
    }

    async fn add_profile(
        &self,
        request: Request<pb::AddProfileRequest>,
    ) -> Reply<pb::AddProfileResponse> {
        let mut control = self.control.lock().await;
        let id = control.store.add(&request.into_inner().profile_name)?;
        Ok(Response::new(pb::AddProfileResponse { id }))
    }

    async fn rename_profile(
        &self,
        request: Request<pb::RenameProfileRequest>,
    ) -> Reply<pb::RenameProfileResponse> {
        let request = request.into_inner();
        let mut control = self.control.lock().await;
        let id = control.store.resolve(&request.handle)?.id.clone();
        let old_profile_name = control.store.rename(&id, &request.new_profile_name)?;
        Ok(Response::new(pb::RenameProfileResponse {
            old_profile_name,
        }))
    }

    async fn remove_profile(
        &self,
        request: Request<pb::RemoveProfileRequest>,
    ) -> Reply<pb::RemoveProfileResponse> {
        let mut control = self.control.lock().await;
        let id = control
            .store
            .resolve(&request.into_inner().profile_name)?
            .id
            .clone();
        control.store.remove(&id)?;
        Ok(Response::new(pb::RemoveProfileResponse { id }))
    }

    async fn switch_profile(
        &self,
        request: Request<pb::SwitchProfileRequest>,
    ) -> Reply<pb::SwitchProfileResponse> {
        let mut control = self.control.lock().await;
        let id = match &request.into_inner().profile_name {
            Some(handle) => self.switch_to(&mut control, handle).await?,
            None => control.store.active().id.clone(),
        };
        Ok(Response::new(pb::SwitchProfileResponse { id }))
    }

    async fn get_features(
        &self,
        _: Request<pb::GetFeaturesRequest>,
    ) -> Reply<pb::GetFeaturesResponse> {
        Ok(Response::new(Default::default()))
    }

    type SubscribeStatusStream = Events<pb::StatusResponse>;
    type StartCaptureStream = Events<pb::CapturePacket>;
    type SubscribeEventsStream = Events<pb::SystemEvent>;
    type ExposeServiceStream = Events<pb::ExposeServiceEvent>;

    unimplemented_calls! {
        subscribe_status(StatusRequest) -> Self::SubscribeStatusStream;
        get_config(GetConfigRequest) -> pb::GetConfigResponse;
        forwarding_rules(EmptyRequest) -> pb::ForwardingRulesResponse;
        debug_bundle(DebugBundleRequest) -> pb::DebugBundleResponse;
        get_log_level(GetLogLevelRequest) -> pb::GetLogLevelResponse;
        set_log_level(SetLogLevelRequest) -> pb::SetLogLevelResponse;
        list_states(ListStatesRequest) -> pb::ListStatesResponse;
        clean_state(CleanStateRequest) -> pb::CleanStateResponse;
        delete_state(DeleteStateRequest) -> pb::DeleteStateResponse;
        set_sync_response_persistence(SetSyncResponsePersistenceRequest)
            -> pb::SetSyncResponsePersistenceResponse;
        trace_packet(TracePacketRequest) -> pb::TracePacketResponse;
        start_capture(StartCaptureRequest) -> Self::StartCaptureStream;
        start_bundle_capture(StartBundleCaptureRequest) -> pb::StartBundleCaptureResponse;
        stop_bundle_capture(StopBundleCaptureRequest) -> pb::StopBundleCaptureResponse;
        subscribe_events(SubscribeRequest) -> Self::SubscribeEventsStream;
        get_events(GetEventsRequest) -> pb::GetEventsResponse;
        register_ui_log(RegisterUiLogRequest) -> pb::RegisterUiLogResponse;
        claim_profile(ClaimProfileRequest) -> pb::ClaimProfileResponse;
        trigger_update(TriggerUpdateRequest) -> pb::TriggerUpdateResponse;
        get_peer_ssh_host_key(GetPeerSshHostKeyRequest) -> pb::GetPeerSshHostKeyResponse;
        request_jwt_auth(RequestJwtAuthRequest) -> pb::RequestJwtAuthResponse;
        wait_jwt_token(WaitJwtTokenRequest) -> pb::WaitJwtTokenResponse;
        request_extend_auth_session(RequestExtendAuthSessionRequest)
            -> pb::RequestExtendAuthSessionResponse;
        wait_extend_auth_session(WaitExtendAuthSessionRequest)
            -> pb::WaitExtendAuthSessionResponse;
        dismiss_session_warning(DismissSessionWarningRequest)
            -> pb::DismissSessionWarningResponse;
        start_cpu_profile(StartCpuProfileRequest) -> pb::StartCpuProfileResponse;
        stop_cpu_profile(StopCpuProfileRequest) -> pb::StopCpuProfileResponse;
        get_installer_result(InstallerResultRequest) -> pb::InstallerResultResponse;
        expose_service(ExposeServiceRequest) -> Self::ExposeServiceStream;
        respond_approval(RespondApprovalRequest) -> pb::RespondApprovalResponse;
        wails_ui_ready(WailsUiReadyRequest) -> pb::WailsUiReadyResponse;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn settings_that_cannot_be_honored_are_refused() {
        let harmless = pb::SetConfigRequest {
            block_inbound: Some(true),
            force_relay: Some(true),
            disable_dns: Some(true),
            mtu: Some(1280),
            ..Default::default()
        };
        assert_eq!(unsupported(&harmless), None);
        let direct = pb::SetConfigRequest {
            force_relay: Some(false),
            ..Default::default()
        };
        assert_eq!(unsupported(&direct), None);
        let sharing = pb::SetConfigRequest {
            block_lan_access: Some(false),
            ..Default::default()
        };
        assert!(unsupported(&sharing).is_some());
    }
}
