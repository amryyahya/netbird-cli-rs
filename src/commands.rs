//! Command implementations. Call order follows the official CLI.

use crate::cli::{Check, LoginArgs, NetworksCommand, ProfileCommand, StatusArgs, UpArgs};
use crate::daemon::{proto, termux_prefix, Client};
use crate::error::{err, printable, rpc, Error, Result};
use crate::status::{self, Mode};
use crate::user::invoking_user;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};
use tonic::Code;

/// Keeps the status code, for callers that branch on it.
type RpcResult<T> = std::result::Result<T, Box<tonic::Status>>;

const CONNECTED: &str = "Connected";
const LOGIN_RETRY_WINDOW: Duration = Duration::from_secs(30);
const MAX_RETRY_DELAY: Duration = Duration::from_secs(10);
const DOWN_TIMEOUT: Duration = Duration::from_secs(20);
/// Length of the profile IDs the official CLI displays.
const SHORT_ID_LEN: usize = 8;

pub async fn up(client: &mut Client, args: UpArgs) -> Result<()> {
    let setup_key = setup_key(&args.login)?;
    let (profile, switched) = match &args.login.profile {
        Some(handle) => (switch_or_create_profile(client, handle).await?, true),
        None => (active_profile_id(client).await?, false),
    };

    let current = fetch_status(client, true, true).await?;
    if current.status == CONNECTED {
        // The daemon withholds the details from anyone who does not hold the session.
        if current.full_status.is_none() {
            return err("already connected, and the connection belongs to another user");
        }
        if !switched {
            println!("Already connected");
            return Ok(());
        }
        disconnect(client).await?;
    }

    // An older daemon without SetConfig still takes the settings from Login.
    match client.set_config(config_request(&args, &profile)).await {
        Err(status) if matches!(status.code(), Code::Unavailable | Code::Unimplemented) => {
            eprintln!(
                "Warning: the daemon did not apply the settings: {}",
                printable(status.message())
            );
        }
        result => {
            result.map_err(rpc("apply settings"))?;
        }
    }

    authenticate(
        client,
        login_request(&args.login, setup_key, &profile),
        &args.login,
    )
    .await?;
    client
        .up(proto::UpRequest {
            profile_name: Some(profile),
            username: Some(invoking_user()),
            r#async: false,
        })
        .await
        .map_err(rpc("connect"))?;
    println!("Connected");
    Ok(())
}

pub async fn login(client: &mut Client, args: LoginArgs) -> Result<()> {
    let setup_key = setup_key(&args)?;
    let profile = match &args.profile {
        Some(handle) => {
            let id = switch_profile(client, handle)
                .await
                .map_err(|s| profile_error("switch profile")(*s))?;
            disconnect_if_connected(client).await?;
            id
        }
        None => active_profile_id(client).await?,
    };
    authenticate(client, login_request(&args, setup_key, &profile), &args).await?;
    println!("Login successful");
    Ok(())
}

pub async fn down(client: &mut Client) -> Result<()> {
    disconnect(client).await?;
    println!("Disconnected");
    Ok(())
}

pub async fn logout(client: &mut Client, profile: Option<String>) -> Result<()> {
    let username = profile.is_some().then(invoking_user);
    client
        .logout(proto::LogoutRequest {
            profile_name: profile,
            username,
        })
        .await
        .map_err(rpc("deregister"))?;
    println!("Deregistered successfully");
    Ok(())
}

pub async fn status(client: &mut Client, args: StatusArgs) -> Result<()> {
    if let Some(check) = args.check {
        let full = matches!(check, Check::Startup);
        return status::check(check, &fetch_status(client, full, false).await?);
    }

    let (response, mode) = fetch_status_and_mode(client, true, false).await?;
    if args.ipv4 || args.ipv6 {
        let local = response
            .full_status
            .and_then(|s| s.local_peer_state)
            .unwrap_or_default();
        let address = if args.ipv4 { local.ip } else { local.ipv6 };
        return match address.split('/').next() {
            Some(ip) if !ip.is_empty() => {
                println!("{ip}");
                Ok(())
            }
            _ => err("this device has no such NetBird address right now"),
        };
    }

    // Cosmetic only, so an older daemon without the call is fine.
    let profile = match client
        .get_active_profile(proto::GetActiveProfileRequest {})
        .await
    {
        Ok(response) => printable(&response.into_inner().profile_name),
        Err(_) => String::new(),
    };
    if args.json {
        show(&format!("{:#}\n", status::json(&response, &profile, &mode)))?;
    } else {
        show(&status::text(&response, &profile, &mode, args.detail))?;
    }
    Ok(())
}

pub async fn networks(client: &mut Client, command: NetworksCommand) -> Result<()> {
    match command {
        NetworksCommand::List => {
            let response = client
                .list_networks(proto::ListNetworksRequest {})
                .await
                .map_err(rpc("list networks"))?;
            show(&networks_text(&response.into_inner().routes))?;
        }
        NetworksCommand::Select { networks, append } => {
            let all = networks == ["all"];
            client
                .select_networks(proto::SelectNetworksRequest {
                    network_i_ds: networks,
                    append: append && !all,
                    all,
                })
                .await
                .map_err(rpc("select networks"))?;
            println!("Networks selected successfully.");
        }
        NetworksCommand::Deselect { networks } => {
            let all = networks == ["all"];
            client
                .deselect_networks(proto::SelectNetworksRequest {
                    network_i_ds: networks,
                    append: false,
                    all,
                })
                .await
                .map_err(rpc("deselect networks"))?;
            println!("Networks deselected successfully.");
        }
    }
    Ok(())
}

pub async fn profile(client: &mut Client, command: ProfileCommand) -> Result<()> {
    let username = invoking_user();
    match command {
        ProfileCommand::List => {
            let response = client
                .list_profiles(proto::ListProfilesRequest { username })
                .await
                .map_err(rpc("list profiles"))?;
            show(&profiles_text(&response.into_inner().profiles))?;
        }
        ProfileCommand::Add { name } => {
            let id = add_profile(client, &name)
                .await
                .map_err(|s| rpc("add profile")(*s))?;
            println!("Profile added: {}  {}", short_id(&id), printable(&name));
        }
        ProfileCommand::Rename { profile, new_name } => {
            let response = client
                .rename_profile(proto::RenameProfileRequest {
                    username,
                    handle: profile,
                    new_profile_name: new_name.clone(),
                })
                .await
                .map_err(profile_error("rename profile"))?;
            let old_name = response.into_inner().old_profile_name;
            println!(
                "Profile renamed from {} to {}",
                printable(&old_name),
                printable(&new_name)
            );
        }
        ProfileCommand::Remove { profile } => {
            let response = client
                .remove_profile(proto::RemoveProfileRequest {
                    username,
                    profile_name: profile,
                })
                .await
                .map_err(profile_error("remove profile"))?;
            println!("Profile removed: {}", response.into_inner().id);
        }
        ProfileCommand::Select { profile } => {
            let id = switch_profile(client, &profile)
                .await
                .map_err(|s| profile_error("select profile")(*s))?;
            disconnect_if_connected(client).await?;
            println!("Profile switched to: {}", short_id(&id));
        }
    }
    Ok(())
}

/// Logs in, retrying transient failures, and completes SSO when the daemon asks for it.
async fn authenticate(
    client: &mut Client,
    request: proto::LoginRequest,
    args: &LoginArgs,
) -> Result<()> {
    let deadline = Instant::now() + LOGIN_RETRY_WINDOW;
    let mut delay = Duration::from_secs(1);
    let response = loop {
        match client.login(request.clone()).await {
            Ok(response) => break response.into_inner(),
            Err(status) if is_final(status.code()) || Instant::now() + delay > deadline => {
                return Err(rpc("login failed")(status));
            }
            Err(status) => {
                eprintln!(
                    "Login failed, retrying in {}s: {}",
                    delay.as_secs(),
                    printable(status.message())
                );
                tokio::time::sleep(delay).await;
                delay = (delay * 2).min(MAX_RETRY_DELAY);
            }
        }
    };
    if !response.needs_sso_login {
        return Ok(());
    }

    show_login_url(&response, args.no_browser);
    client
        .wait_sso_login(proto::WaitSsoLoginRequest {
            user_code: response.user_code,
            hostname: args.hostname.clone().unwrap_or_default(),
        })
        .await
        .map_err(rpc("SSO login failed"))?;
    Ok(())
}

/// Reports the login failures that a retry cannot change.
fn is_final(code: Code) -> bool {
    matches!(
        code,
        Code::InvalidArgument
            | Code::PermissionDenied
            | Code::NotFound
            | Code::FailedPrecondition
            | Code::Unimplemented
    )
}

fn show_login_url(response: &proto::LoginResponse, no_browser: bool) {
    let url = match response.verification_uri_complete.as_str() {
        "" => &response.verification_uri,
        complete => complete,
    };
    println!("Open this URL to log in:\n\n{}\n", printable(url));
    if !response.user_code.is_empty() && !url.contains(&response.user_code) {
        println!("and enter the code {}\n", printable(&response.user_code));
    }
    // The URL is handed to another program, so only let web addresses through.
    if !no_browser && (url.starts_with("https://") || url.starts_with("http://")) {
        open_browser(url);
    }
}

/// Best effort: the URL is already on screen when no opener is available.
fn open_browser(url: &str) {
    let opener = if termux_prefix().is_some() {
        "termux-open-url"
    } else {
        "xdg-open"
    };
    let _ = Command::new(opener)
        .arg(url)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn();
}

fn setup_key(args: &LoginArgs) -> Result<String> {
    match &args.setup_key_file {
        Some(path) => std::fs::read_to_string(path)
            .map(|key| key.trim().to_string())
            .map_err(|e| Error(format!("read setup key file {}: {e}", path.display()))),
        None => Ok(args.setup_key.clone().unwrap_or_default()),
    }
}

fn login_request(args: &LoginArgs, setup_key: String, profile: &str) -> proto::LoginRequest {
    proto::LoginRequest {
        setup_key,
        management_url: args.management_url.clone().unwrap_or_default(),
        hostname: args.hostname.clone().unwrap_or_default(),
        optional_pre_shared_key: args.preshared_key.clone(),
        is_unix_desktop_client: has_graphical_session(),
        profile_name: Some(profile.to_string()),
        username: Some(invoking_user()),
        ..Default::default()
    }
}

/// Lets the daemon choose between a browser redirect and a device code for SSO.
fn has_graphical_session() -> bool {
    ["DISPLAY", "WAYLAND_DISPLAY"]
        .iter()
        .any(|name| std::env::var_os(name).is_some_and(|value| !value.is_empty()))
}

fn config_request(args: &UpArgs, profile: &str) -> proto::SetConfigRequest {
    let settings = &args.settings;
    proto::SetConfigRequest {
        username: invoking_user(),
        profile_name: profile.to_string(),
        management_url: args.login.management_url.clone().unwrap_or_default(),
        optional_pre_shared_key: args.login.preshared_key.clone(),
        disable_auto_connect: settings.disable_auto_connect,
        disable_dns: settings.disable_dns,
        disable_client_routes: settings.disable_client_routes,
        disable_server_routes: settings.disable_server_routes,
        block_lan_access: settings.block_lan_access,
        block_inbound: settings.block_inbound,
        disable_ipv6: settings.disable_ipv6,
        force_relay: settings.force_relay,
        network_monitor: settings.network_monitor,
        mtu: settings.mtu.map(i64::from),
        wireguard_port: settings.wireguard_port.map(i64::from),
        ..Default::default()
    }
}

async fn fetch_status(
    client: &mut Client,
    full: bool,
    wait: bool,
) -> Result<proto::StatusResponse> {
    let (response, _) = fetch_status_and_mode(client, full, wait).await?;
    Ok(response)
}

async fn fetch_status_and_mode(
    client: &mut Client,
    full: bool,
    wait: bool,
) -> Result<(proto::StatusResponse, Mode)> {
    let response = client
        .status(proto::StatusRequest {
            get_full_peer_status: full,
            should_run_probes: false,
            wait_for_ready: wait.then_some(true),
        })
        .await
        .map_err(rpc("get status"))?;
    let mode = Mode::from_metadata(response.metadata());
    Ok((response.into_inner(), mode))
}

async fn disconnect(client: &mut Client) -> Result<()> {
    match tokio::time::timeout(DOWN_TIMEOUT, client.down(proto::DownRequest {})).await {
        Ok(result) => result.map(drop).map_err(rpc("disconnect")),
        Err(_) => err("timed out waiting for the daemon to disconnect"),
    }
}

async fn disconnect_if_connected(client: &mut Client) -> Result<()> {
    if fetch_status(client, false, false).await?.status == CONNECTED {
        disconnect(client).await?;
    }
    Ok(())
}

/// Asks the daemon rather than the official CLI's per-user state file, which goes stale.
async fn active_profile_id(client: &mut Client) -> Result<String> {
    let active = client
        .get_active_profile(proto::GetActiveProfileRequest {})
        .await
        .map_err(rpc("get active profile"))?
        .into_inner();
    if active.id.is_empty() {
        return err("the daemon reported no active profile, choose one with --profile");
    }
    Ok(active.id)
}

async fn switch_or_create_profile(client: &mut Client, handle: &str) -> Result<String> {
    match switch_profile(client, handle).await {
        Err(status) if status.code() == Code::NotFound => {
            add_profile(client, handle)
                .await
                .map_err(|s| rpc("create profile")(*s))?;
            switch_profile(client, handle)
                .await
                .map_err(|s| profile_error("switch profile")(*s))
        }
        result => result.map_err(|s| profile_error("switch profile")(*s)),
    }
}

async fn switch_profile(client: &mut Client, handle: &str) -> RpcResult<String> {
    let request = proto::SwitchProfileRequest {
        profile_name: Some(handle.to_string()),
        username: Some(invoking_user()),
    };
    Ok(client
        .switch_profile(request)
        .await
        .map_err(Box::new)?
        .into_inner()
        .id)
}

async fn add_profile(client: &mut Client, name: &str) -> RpcResult<String> {
    let request = proto::AddProfileRequest {
        username: invoking_user(),
        profile_name: name.to_string(),
    };
    Ok(client
        .add_profile(request)
        .await
        .map_err(Box::new)?
        .into_inner()
        .id)
}

/// Like `rpc`, but points at the IDs when a profile name is ambiguous.
fn profile_error(action: &'static str) -> impl Fn(tonic::Status) -> Error {
    move |status| {
        let ambiguous =
            status.code() == Code::InvalidArgument && status.message().contains("ambiguous");
        let Error(text) = rpc(action)(status);
        Error(if ambiguous {
            format!("{text}\nRetry with one of the IDs above.")
        } else {
            text
        })
    }
}

fn short_id(id: &str) -> String {
    printable(id).chars().take(SHORT_ID_LEN).collect()
}

fn networks_text(networks: &[proto::Network]) -> String {
    if networks.is_empty() {
        return "No networks available.\n".into();
    }
    let mut out = String::from("Available Networks:\n");
    for network in networks {
        let selected = if network.selected {
            "Selected"
        } else {
            "Not Selected"
        };
        out += &format!("\n  - ID: {}\n", network.id);
        if network.domains.is_empty() {
            out += &format!("    Network: {}\n    Status: {selected}\n", network.range);
            continue;
        }
        out += &format!(
            "    Domains: {}\n    Status: {selected}\n",
            network.domains.join(", ")
        );
        if network.resolved_i_ps.is_empty() {
            out += "    Resolved IPs: -\n";
            continue;
        }
        out += "    Resolved IPs:\n";
        let mut resolved: Vec<_> = network.resolved_i_ps.iter().collect();
        resolved.sort_by_key(|(domain, _)| *domain);
        for (domain, list) in resolved {
            out += &format!("      [{domain}]: {}\n", list.ips.join(", "));
        }
    }
    printable(&out)
}

fn profiles_text(profiles: &[proto::Profile]) -> String {
    let names: Vec<String> = profiles
        .iter()
        .map(|p| printable(&p.name).replace('\n', " "))
        .collect();
    let width = names
        .iter()
        .map(|n| n.chars().count())
        .max()
        .unwrap_or(0)
        .max("NAME".len());
    let mut out = format!("{:<SHORT_ID_LEN$}  {:<width$}  ACTIVE\n", "ID", "NAME");
    for (profile, name) in profiles.iter().zip(&names) {
        let row = format!(
            "{:<SHORT_ID_LEN$}  {name:<width$}  {}",
            short_id(&profile.id),
            if profile.is_active { "*" } else { "" }
        );
        out += row.trim_end();
        out.push('\n');
    }
    out
}

/// Prints a longer text. A reader that has seen enough, such as `head`, is no error.
fn show(text: &str) -> Result<()> {
    match std::io::Write::write_all(&mut std::io::stdout(), text.as_bytes()) {
        Err(e) if e.kind() != std::io::ErrorKind::BrokenPipe => {
            err(format!("write the output: {e}"))
        }
        _ => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn config_carries_only_what_was_asked_for() {
        let mut args = UpArgs {
            login: LoginArgs::default(),
            settings: Default::default(),
        };
        args.settings.disable_dns = Some(false);
        let request = config_request(&args, "id1");
        assert_eq!(request.disable_dns, Some(false));
        assert_eq!(request.block_inbound, None);
        assert_eq!(request.optional_pre_shared_key, None);
        assert_eq!(request.profile_name, "id1");
    }

    #[test]
    fn refusals_are_final_and_outages_are_not() {
        assert!(is_final(Code::PermissionDenied));
        assert!(!is_final(Code::Unavailable));
    }

    #[test]
    fn networks_show_ranges_and_domains() {
        let list = [
            proto::Network {
                id: "lan".into(),
                range: "10.0.0.0/24".into(),
                selected: true,
                ..Default::default()
            },
            proto::Network {
                id: "web".into(),
                domains: vec!["a.example".into()],
                ..Default::default()
            },
        ];
        assert_eq!(
            networks_text(&list),
            "Available Networks:\n\n  - ID: lan\n    Network: 10.0.0.0/24\n    Status: Selected\n\
             \n  - ID: web\n    Domains: a.example\n    Status: Not Selected\n    Resolved IPs: -\n"
        );
    }

    #[test]
    fn profiles_are_aligned() {
        let list = [
            proto::Profile {
                id: "default".into(),
                name: "default".into(),
                is_active: true,
                ..Default::default()
            },
            proto::Profile {
                id: "0123456789ab".into(),
                name: "work".into(),
                ..Default::default()
            },
        ];
        assert_eq!(
            profiles_text(&list),
            "ID        NAME     ACTIVE\ndefault   default  *\n01234567  work\n"
        );
    }
}
