//! Config file resolution. Three-tier precedence: flags > env > file.

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::path::PathBuf;

use crate::cli::Cli;

const DEFAULT_URL: &str = "https://api.raetia.swiss";

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct FileConfig {
    pub url: Option<String>,
    pub write_key: Option<String>,
}

#[derive(Debug, Clone)]
pub struct Config {
    pub url: String,
    pub write_key: Option<String>,
    pub config_path: PathBuf,
}

pub fn default_path() -> Result<PathBuf> {
    let home = dirs::home_dir().context("could not resolve $HOME")?;
    Ok(home.join(".raetiactl").join("config.toml"))
}

pub fn resolve(args: &Cli) -> Result<Config> {
    let path = match &args.config {
        Some(p) => PathBuf::from(p),
        None => default_path()?,
    };

    let file_cfg: FileConfig = if path.exists() {
        let raw = std::fs::read_to_string(&path)
            .with_context(|| format!("reading {}", path.display()))?;
        toml::from_str(&raw).with_context(|| format!("parsing {}", path.display()))?
    } else {
        FileConfig::default()
    };

    let url = args
        .url
        .clone()
        .or(file_cfg.url)
        .unwrap_or_else(|| DEFAULT_URL.to_string());

    let write_key = args.write_key.clone().or(file_cfg.write_key);

    Ok(Config {
        url,
        write_key,
        config_path: path,
    })
}

pub fn write(path: &std::path::Path, cfg: &FileConfig) -> Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).with_context(|| format!("mkdir {}", parent.display()))?;
    }
    let body = toml::to_string_pretty(cfg).context("serializing config")?;
    std::fs::write(path, body).with_context(|| format!("writing {}", path.display()))?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mut perms = std::fs::metadata(path)?.permissions();
        perms.set_mode(0o600);
        std::fs::set_permissions(path, perms)?;
    }
    Ok(())
}

pub fn mask(secret: &str) -> String {
    if secret.len() <= 8 {
        "*".repeat(secret.len())
    } else {
        format!("{}…{}", &secret[..4], &secret[secret.len() - 4..])
    }
}
