//! Service configuration — read from environment variables.

use serde::Deserialize;

#[allow(dead_code)]
#[derive(Debug, Clone, Deserialize)]
pub struct Config {
    #[serde(default = "default_bind")]
    pub bind_address: String,
    pub database_url: String,
    #[serde(default = "default_db_max")]
    pub db_max_connections: u32,
    // OpenBao — wired in week 1
    #[serde(default = "default_openbao_url")]
    pub openbao_url: String,
    pub openbao_token: Option<String>,
    // KERI sidecar — wired in week 5
    #[serde(default = "default_sidecar_url")]
    pub keri_sidecar_url: String,
    // OpenCorporates — wired in week 4
    pub opencorporates_api_key: Option<String>,
}

fn default_bind() -> String {
    "0.0.0.0:8080".into()
}
fn default_db_max() -> u32 {
    10
}
fn default_openbao_url() -> String {
    "http://openbao:8200".into()
}
fn default_sidecar_url() -> String {
    "http://keri-sidecar:50051".into()
}

impl Config {
    pub fn from_env() -> anyhow::Result<Self> {
        let cfg: Self = ::config::Config::builder()
            .add_source(::config::Environment::with_prefix("RAETIA").separator("__"))
            .build()?
            .try_deserialize()?;
        Ok(cfg)
    }
}
