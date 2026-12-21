//! raetiactl — thin command-line wrapper over the Raetia HTTP API.
//!
//! Config precedence (highest wins):
//!   1. CLI flags (--url / --write-key)
//!   2. Environment variables (RAETIA_URL / RAETIA_WRITE_KEY)
//!   3. ~/.raetiactl/config.toml

mod cli;
mod client;
mod commands;
mod config;
mod output;

use anyhow::Result;
use clap::Parser;

use crate::cli::{Cli, Command};

#[tokio::main]
async fn main() -> Result<()> {
    let args = Cli::parse();
    let cfg = config::resolve(&args)?;
    let client = client::Client::new(cfg.clone())?;
    let out = output::Format::from_flag(args.json);

    match args.command {
        Command::Config(c) => commands::config::run(c, &cfg, out).await,
        Command::Health => commands::health::run(&client, out).await,
        Command::Tenant(c) => commands::tenant::run(c, &client, out).await,
        Command::Key(c) => commands::key::run(c, &client, out).await,
        Command::Sign(c) => commands::sign::run(c, &client, out).await,
        Command::Verify(c) => commands::verify::run(c, &client, out).await,
        Command::Events(c) => commands::events::run(c, &client, out).await,
        Command::Lei(c) => commands::lei::run(c, out).await,
        Command::Ca(c) => commands::ca::run(c, &client, out).await,
    }
}
