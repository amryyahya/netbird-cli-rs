//! Client of the Management service: login, the update stream, logout.

use crate::config::Profile;
use crate::crypto::{Key, SealedChannel};
use crate::net::{Dialer, Server};
use crate::proto::management::{
    management_service_client::ManagementServiceClient, DeviceAuthorizationFlow,
    DeviceAuthorizationFlowRequest, Empty, EncryptedMessage, Flags, LoginRequest, LoginResponse,
    PeerCapability, PeerKeys, PeerSystemMeta, SyncRequest, SyncResponse,
};
use prost::Message;
use std::sync::Arc;
use std::time::Duration;
use tonic::{transport::Channel, Code, Request, Status, Streaming};
use url::Url;

/// The official release this client was written against, marked as another build of it.
pub const VERSION: &str = concat!("0.85.2+nb-rs.", env!("CARGO_PKG_VERSION"));
const CALL_TIMEOUT: Duration = Duration::from_secs(15);
/// Large accounts exceed the gRPC default of 4 MiB.
const MAX_MESSAGE: usize = 64 * 1024 * 1024;

pub struct Management {
    client: ManagementServiceClient<Channel>,
    channel: SealedChannel,
    public: Key,
    meta: PeerSystemMeta,
}

pub fn parse_server(url: &str) -> Option<Server> {
    let url = Url::parse(url).ok()?;
    let tls = match url.scheme() {
        "https" => true,
        "http" => false,
        _ => return None,
    };
    Some(Server {
        host: url.host_str()?.to_string(),
        port: url.port_or_known_default()?,
        tls,
    })
}

/// Whether Management wants this device to authenticate, rather than being out of order.
pub fn needs_login(status: &Status) -> bool {
    matches!(
        status.code(),
        Code::PermissionDenied | Code::InvalidArgument
    )
}

impl Management {
    pub async fn connect(dialer: &Arc<Dialer>, profile: &Profile) -> Result<Self, Status> {
        let server = parse_server(&profile.management_url)
            .ok_or_else(|| Status::invalid_argument("the management URL is not valid"))?;
        let mut client = ManagementServiceClient::new(dialer.grpc(&server).await?)
            .max_decoding_message_size(MAX_MESSAGE);
        let key = client
            .get_server_key(timed(Empty {}))
            .await?
            .into_inner()
            .key;
        let channel = Key::parse(&key)
            .and_then(|key| SealedChannel::new(&profile.secret(), key))
            .ok_or_else(|| Status::internal("the management server sent an unusable key"))?;
        Ok(Self {
            client,
            channel,
            public: profile.public_key(),
            meta: system_meta(profile),
        })
    }

    fn seal(&self, message: &impl Message) -> EncryptedMessage {
        EncryptedMessage {
            wg_pub_key: self.public.to_string(),
            body: self.channel.seal(message),
            version: 0,
        }
    }

    fn open<M: Message + Default>(&self, message: EncryptedMessage) -> Result<M, Status> {
        self.channel
            .open(&message.body)
            .map_err(|e| Status::internal(format!("management reply: {e}")))
    }

    /// Without credentials this checks an existing registration.
    pub async fn login(
        &mut self,
        setup_key: String,
        jwt_token: String,
    ) -> Result<LoginResponse, Status> {
        let request = self.seal(&LoginRequest {
            setup_key,
            jwt_token,
            meta: Some(self.meta.clone()),
            peer_keys: Some(PeerKeys {
                wg_pub_key: self.public.to_string().into_bytes(),
                ..Default::default()
            }),
            ..Default::default()
        });
        let reply = self.client.login(timed(request)).await?.into_inner();
        self.open(reply)
    }

    pub async fn sync(&mut self) -> Result<Streaming<EncryptedMessage>, Status> {
        let request = self.seal(&SyncRequest {
            meta: Some(self.meta.clone()),
            ..Default::default()
        });
        Ok(self.client.sync(request).await?.into_inner())
    }

    pub fn open_update(&self, message: EncryptedMessage) -> Result<SyncResponse, Status> {
        self.open(message)
    }

    pub async fn device_flow(&mut self) -> Result<DeviceAuthorizationFlow, Status> {
        let request = self.seal(&DeviceAuthorizationFlowRequest {});
        let reply = self
            .client
            .get_device_authorization_flow(timed(request))
            .await?
            .into_inner();
        self.open(reply)
    }

    pub async fn logout(&mut self) -> Result<(), Status> {
        let request = self.seal(&Empty {});
        self.client.logout(timed(request)).await.map(drop)
    }
}

fn timed<T>(message: T) -> Request<T> {
    let mut request = Request::new(message);
    request.set_timeout(CALL_TIMEOUT);
    request
}

fn system_meta(profile: &Profile) -> PeerSystemMeta {
    let kernel = std::fs::read_to_string("/proc/sys/kernel/osrelease").unwrap_or_default();
    let android = android_property("ro.build.version.release");
    let (go_os, os) = match android {
        Some(_) => ("android", "Android"),
        None => ("linux", "Linux"),
    };
    let os_version = android.unwrap_or_default();
    PeerSystemMeta {
        hostname: match profile.hostname.as_str() {
            "" => device_name(),
            name => name.to_string(),
        },
        go_os: go_os.into(),
        os: os.into(),
        kernel: "Linux".into(),
        core: os_version.clone(),
        os_version,
        kernel_version: kernel.trim().into(),
        platform: std::env::consts::ARCH.into(),
        netbird_version: VERSION.into(),
        // Tell the administrators what this client never does.
        flags: Some(Flags {
            block_inbound: profile.block_inbound,
            block_lan_access: true,
            disable_server_routes: true,
            disable_client_routes: profile.disable_client_routes,
            disable_dns: true,
            disable_i_pv6: true,
            ..Default::default()
        }),
        capabilities: vec![PeerCapability::SourcePrefixes.into()],
        ..Default::default()
    }
}

fn android_property(name: &str) -> Option<String> {
    let output = std::process::Command::new("/system/bin/getprop")
        .arg(name)
        .output()
        .ok()?;
    let value = String::from_utf8(output.stdout).ok()?.trim().to_string();
    (!value.is_empty()).then_some(value)
}

/// Android calls every device "localhost", so fall back to its model name there.
fn device_name() -> String {
    let hostname = std::fs::read_to_string("/proc/sys/kernel/hostname").unwrap_or_default();
    match hostname.trim() {
        "" | "localhost" => android_property("ro.product.model")
            .map(|model| host_label(&model))
            .filter(|label| !label.is_empty())
            .unwrap_or_else(|| "android".into()),
        name => name.to_string(),
    }
}

fn host_label(text: &str) -> String {
    let dashed: String = text
        .chars()
        .map(|c| match c {
            c if c.is_ascii_alphanumeric() => c.to_ascii_lowercase(),
            _ => '-',
        })
        .collect();
    dashed.trim_matches('-').chars().take(63).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn management_urls_carry_scheme_and_port() {
        let server = parse_server("https://api.netbird.io:443").unwrap();
        assert_eq!(server.authority(), "api.netbird.io:443");
        assert!(server.tls);
        assert!(!parse_server("http://nb.lan").unwrap().tls);
        assert!(parse_server("ftp://nb.lan").is_none());
        assert!(parse_server("nb.lan").is_none());
    }

    #[test]
    fn model_names_become_host_labels() {
        assert_eq!(host_label("itel P10001L (Wi-Fi)"), "itel-p10001l--wi-fi");
    }
}
