mod cli;
mod commands;
mod daemon;
mod error;
mod status;
mod user;

use clap::Parser;
use cli::{Cli, Command};
use std::process::ExitCode;

#[tokio::main(flavor = "current_thread")]
async fn main() -> ExitCode {
    match run(Cli::parse()).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("Error: {error}");
            ExitCode::FAILURE
        }
    }
}

async fn run(cli: Cli) -> error::Result<()> {
    if let Command::Version = cli.command {
        println!("{}", env!("CARGO_PKG_VERSION"));
        return Ok(());
    }

    let mut client = daemon::connect(cli.daemon_addr.as_deref()).await?;
    match cli.command {
        Command::Up(args) => commands::up(&mut client, *args).await,
        Command::Down => commands::down(&mut client).await,
        Command::Status(args) => commands::status(&mut client, args).await,
        Command::Login(args) => commands::login(&mut client, args).await,
        Command::Logout { profile } => commands::logout(&mut client, profile).await,
        Command::Networks { command } => commands::networks(&mut client, command).await,
        Command::Profile { command } => commands::profile(&mut client, command).await,
        Command::Version => Ok(()),
    }
}
