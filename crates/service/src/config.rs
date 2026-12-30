//! Service configuration — read from environment variables.
//!
//! Required:
//!   DATABASE_URL
//!   RAETIA_WRITE_KEY           (shared secret for POST/PUT/PATCH/DELETE)
//! Optional (with sensible defaults):
//!   BIND, DB_MAX_CONNECTIONS, OPENBAO_ADDR, OPENBAO_TOKEN,
//!   KERI_SIDECAR_URL, OPENCORPORATES_API_KEY

use anyhow::Context;

#[allow(dead_code)]
#[derive(Debug, Clone)]
pub struct Config {
    pub bind_address: String,
    pub database_url: String,
    pub db_max_connections: u32,
    pub openbao_url: String,
    pub openbao_token: Option<String>,
    pub keri_sidecar_url: String,
    pub opencorporates_api_key: Option<String>,
    pub write_key: Option<String>,
    pub max_body_bytes: usize,
    pub request_timeout_secs: u64,
    /// Path to the Raetia Root CA PEM — served at
    /// `GET /.well-known/raetia-ca-root.pem`. Defaults to the on-VPS
    /// path produced by `raetia-deploy/scripts/ca-init.sh`.
    pub ca_cert_path: String,
    /// Public base URL of the service, used to build absolute `@context`
    /// URLs in the NGSI-LD envelope (Track N·N1). Defaults to the
    /// production API host.
    pub public_base_url: String,
    /// Sandbox caps — enforced only on tenants with `is_sandbox=true`
    /// (i.e. demo-site sandboxes). Real tenants bypass the checks
    /// entirely. Phase C·P1: added so demo.raetia.swiss can safely go
    /// public without turning into a free signing farm. The 429 response
    /// points the caller at `/v1/demo/sandbox/reset` to recover.
    pub sandbox_max_keys: i64,
    pub sandbox_max_signs_per_key: i64,
}

fn var(key: &str) -> Option<String> {
    std::env::var(key).ok().filter(|s| !s.is_empty())
}

impl Config {
    pub fn from_env() -> anyhow::Result<Self> {
        Ok(Self {
            bind_address: var("BIND").unwrap_or_else(|| "0.0.0.0:8080".into()),
            database_url: var("DATABASE_URL").context("DATABASE_URL is required")?,
            db_max_connections: var("DB_MAX_CONNECTIONS")
                .and_then(|s| s.parse().ok())
                .unwrap_or(10),
            openbao_url: var("OPENBAO_ADDR").unwrap_or_else(|| "http://openbao:8200".into()),
            openbao_token: var("OPENBAO_TOKEN"),
            keri_sidecar_url: var("KERI_SIDECAR_URL")
                .unwrap_or_else(|| "http://keri-sidecar:50051".into()),
            opencorporates_api_key: var("OPENCORPORATES_API_KEY"),
            write_key: var("RAETIA_WRITE_KEY"),
            max_body_bytes: var("MAX_BODY_BYTES")
                .and_then(|s| s.parse().ok())
                .unwrap_or(64 * 1024),
            request_timeout_secs: var("REQUEST_TIMEOUT_SECS")
                .and_then(|s| s.parse().ok())
                .unwrap_or(10),
            ca_cert_path: var("RAETIA_CA_PATH")
                .unwrap_or_else(|| "/opt/raetia-deploy/data/pki/raetia-ca-root.pem".into()),
            public_base_url: var("RAETIA_PUBLIC_BASE_URL")
                .unwrap_or_else(|| "https://api.raetia.swiss".into())
                .trim_end_matches('/')
                .to_string(),
            sandbox_max_keys: var("SANDBOX_MAX_KEYS")
                .and_then(|s| s.parse().ok())
                .unwrap_or(20),
            sandbox_max_signs_per_key: var("SANDBOX_MAX_SIGNS_PER_KEY")
                .and_then(|s| s.parse().ok())
                .unwrap_or(200),
        })
    }
}
