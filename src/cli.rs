//! Command line definition. Flag names follow the official netbird CLI.

use clap::{Args, Parser, Subcommand};

#[derive(Parser)]
#[command(
    name = "nb",
    version,
    about = "Unofficial Rust command line client for the NetBird daemon"
)]
pub struct Cli {
    /// Daemon address: unix:///path/to.sock (tcp:// works only with older daemons)
    #[arg(long, global = true, env = "NB_DAEMON_ADDR")]
    pub daemon_addr: Option<String>,

    #[command(subcommand)]
    pub command: Command,
}

#[derive(Subcommand)]
pub enum Command {
    /// Connect to the NetBird network
    Up(Box<UpArgs>),
    /// Disconnect from the NetBird network
    Down,
    /// Show connection status
    Status(StatusArgs),
    /// Log in with a setup key or SSO, without connecting
    Login(LoginArgs),
    /// Deregister: delete this peer from the management service
    #[command(visible_alias = "deregister")]
    Logout {
        /// Profile to deregister (default: the active one)
        #[arg(long)]
        profile: Option<String>,
    },
    /// List, select or deselect networks
    #[command(visible_alias = "routes")]
    Networks {
        #[command(subcommand)]
        command: NetworksCommand,
    },
    /// Manage profiles
    Profile {
        #[command(subcommand)]
        command: ProfileCommand,
    },
    /// Print the version of this client
    Version,
}

#[derive(Args, Default)]
pub struct LoginArgs {
    /// Management service URL (default: the one stored in the profile)
    #[arg(short, long, env = "NB_MANAGEMENT_URL")]
    pub management_url: Option<String>,
    /// Setup key. Prefer --setup-key-file: arguments are visible in the process list
    #[arg(
        short = 'k',
        long,
        env = "NB_SETUP_KEY",
        hide_env_values = true,
        conflicts_with = "setup_key_file"
    )]
    pub setup_key: Option<String>,
    /// File holding the setup key
    #[arg(long, env = "NB_SETUP_KEY_FILE")]
    pub setup_key_file: Option<std::path::PathBuf>,
    /// WireGuard pre-shared key; an empty string clears it
    #[arg(long, env = "NB_PRESHARED_KEY", hide_env_values = true)]
    pub preshared_key: Option<String>,
    /// Custom hostname for this device
    #[arg(short = 'n', long, env = "NB_HOSTNAME")]
    pub hostname: Option<String>,
    /// Profile to use (default: the active one)
    #[arg(long, env = "NB_PROFILE")]
    pub profile: Option<String>,
    /// Print the SSO URL without opening a browser
    #[arg(long)]
    pub no_browser: bool,
}

/// Declares an optional boolean flag: absent keeps the stored setting, `--x` is
/// true and `--x=false` is false.
macro_rules! settings {
    ($($(#[$doc:meta])* $field:ident = $env:literal),* $(,)?) => {
        #[derive(Args, Default)]
        pub struct Settings {
            $(
                $(#[$doc])*
                #[arg(long, env = $env, num_args = 0..=1, require_equals = true,
                      default_missing_value = "true", value_name = "BOOL", value_parser = parse_bool)]
                pub $field: Option<bool>,
            )*
            /// MTU of the NetBird interface
            #[arg(long, env = "NB_MTU", value_parser = clap::value_parser!(u16).range(576..=8192))]
            pub mtu: Option<u16>,
            /// WireGuard listening port
            #[arg(long, env = "NB_WIREGUARD_PORT")]
            pub wireguard_port: Option<u16>,
        }
    };
}

settings! {
    /// Do not connect automatically when the daemon starts
    disable_auto_connect = "NB_DISABLE_AUTO_CONNECT",
    /// Do not let NetBird manage DNS
    disable_dns = "NB_DISABLE_DNS",
    /// Do not use network routes received from management
    disable_client_routes = "NB_DISABLE_CLIENT_ROUTES",
    /// Do not act as a router for other peers
    disable_server_routes = "NB_DISABLE_SERVER_ROUTES",
    /// Block peers from reaching this device's LAN when it is a router
    block_lan_access = "NB_BLOCK_LAN_ACCESS",
    /// Block all inbound connections from peers
    block_inbound = "NB_BLOCK_INBOUND",
    /// Do not use IPv6 on the overlay
    disable_ipv6 = "NB_DISABLE_IPV6",
    /// Always connect through a relay
    force_relay = "NB_FORCE_RELAY",
    /// Restart the connection when the underlying network changes
    network_monitor = "NB_NETWORK_MONITOR",
}

/// Accepts the spellings Go's strconv.ParseBool does, as the official CLI would.
fn parse_bool(value: &str) -> Result<bool, String> {
    match value {
        "1" | "t" | "T" | "true" | "TRUE" | "True" => Ok(true),
        "0" | "f" | "F" | "false" | "FALSE" | "False" => Ok(false),
        _ => Err("expected true or false".into()),
    }
}

#[derive(Args)]
pub struct UpArgs {
    #[command(flatten)]
    pub login: LoginArgs,
    #[command(flatten)]
    pub settings: Settings,
}

#[derive(Args)]
pub struct StatusArgs {
    /// Show peers and events
    #[arg(short, long, group = "format")]
    pub detail: bool,
    /// Print JSON
    #[arg(short, long, group = "format")]
    pub json: bool,
    /// Print only this device's NetBird IPv4
    #[arg(short = '4', long, group = "format")]
    pub ipv4: bool,
    /// Print only this device's NetBird IPv6
    #[arg(short = '6', long, group = "format")]
    pub ipv6: bool,
    /// Health check: exit 0 on success and 1 on failure
    #[arg(short = 'C', long, value_enum, group = "format")]
    pub check: Option<Check>,
}

#[derive(Clone, Copy, clap::ValueEnum)]
pub enum Check {
    /// The daemon answers
    Live,
    /// The daemon answers and does not need a login
    Ready,
    /// Management, signal and at least one relay are connected
    Startup,
}

#[derive(Subcommand)]
pub enum NetworksCommand {
    /// List available networks
    #[command(visible_alias = "ls")]
    List,
    /// Select networks by ID, or "all"
    Select {
        #[arg(required = true)]
        networks: Vec<String>,
        /// Add to the current selection instead of replacing it
        #[arg(short, long)]
        append: bool,
    },
    /// Deselect networks by ID, or "all"
    Deselect {
        #[arg(required = true)]
        networks: Vec<String>,
    },
}

#[derive(Subcommand)]
pub enum ProfileCommand {
    /// List profiles
    #[command(visible_alias = "ls")]
    List,
    /// Add a profile
    Add { name: String },
    /// Rename a profile
    Rename { profile: String, new_name: String },
    /// Remove a profile
    #[command(visible_alias = "rm")]
    Remove { profile: String },
    /// Make a profile active; disconnects first if connected
    Select { profile: String },
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::CommandFactory;

    fn up(args: &[&str]) -> UpArgs {
        match Cli::try_parse_from([&["nb", "up"], args].concat())
            .unwrap()
            .command
        {
            Command::Up(up) => *up,
            _ => panic!("expected up"),
        }
    }

    #[test]
    fn definition_is_valid() {
        Cli::command().debug_assert();
    }

    #[test]
    fn unset_settings_stay_unset() {
        let up = up(&["--disable-dns", "--block-inbound=false"]);
        assert_eq!(up.settings.disable_dns, Some(true));
        assert_eq!(up.settings.block_inbound, Some(false));
        assert_eq!(up.settings.force_relay, None);
    }

    #[test]
    fn setup_key_sources_conflict() {
        assert!(Cli::try_parse_from(["nb", "up", "-k", "x", "--setup-key-file", "y"]).is_err());
    }
}
