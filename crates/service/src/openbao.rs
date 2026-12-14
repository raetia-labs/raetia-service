//! OpenBao client wrapper — custody substrate.
//!
//! OpenBao (MPL 2.0 fork of HashiCorp Vault) is the key store. Private key
//! material never leaves it; the Raetia service only ever holds references
//! and public keys.
//!
//! Phase A uses the `transit` secrets engine for Ed25519 keys.
//! Phase B will add raft storage, unseal keys, and HSM backing.

use anyhow::Context;
use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use vaultrs::client::{VaultClient, VaultClientSettingsBuilder};

const TRANSIT_MOUNT: &str = "transit";

#[derive(Debug, thiserror::Error)]
pub enum OpenBaoError {
    #[error("openbao client error: {0}")]
    Client(String),
    #[error("openbao call failed: {0}")]
    Api(String),
    #[error("openbao returned no public key for {0}")]
    MissingPublicKey(String),
    #[error("openbao returned an unexpected shape: {0}")]
    Shape(&'static str),
}

/// Thin facade over vaultrs so routes don't depend on it directly.
pub struct OpenBao {
    client: VaultClient,
}

impl OpenBao {
    pub fn new(addr: &str, token: &str) -> Result<Arc<Self>, OpenBaoError> {
        let settings = VaultClientSettingsBuilder::default()
            .address(addr)
            .token(token)
            .build()
            .map_err(|e| OpenBaoError::Client(e.to_string()))?;
        let client = VaultClient::new(settings).map_err(|e| OpenBaoError::Client(e.to_string()))?;
        Ok(Arc::new(Self { client }))
    }

    /// Mount the transit engine at `transit/` if it isn't mounted yet.
    /// Idempotent — ignores the "already exists" error from OpenBao.
    pub async fn ensure_transit_mounted(&self) -> Result<(), OpenBaoError> {
        use vaultrs::api::sys::requests::EnableEngineDataConfigBuilder;
        use vaultrs::sys::mount;

        let cfg = EnableEngineDataConfigBuilder::default()
            .build()
            .map_err(|e| OpenBaoError::Client(e.to_string()))?;

        let opts = vaultrs::api::sys::requests::EnableEngineRequestBuilder::default()
            .config(cfg)
            .build()
            .map_err(|e| OpenBaoError::Client(e.to_string()))?;

        match mount::enable(&self.client, TRANSIT_MOUNT, "transit", Some(opts)).await {
            Ok(_) => Ok(()),
            Err(e) => {
                let msg = e.to_string();
                if msg.contains("path is already in use")
                    || msg.contains("existing mount")
                    || msg.contains("already in use")
                {
                    Ok(())
                } else {
                    Err(OpenBaoError::Api(msg))
                }
            }
        }
    }

    /// Create a new Ed25519 key in the transit engine.
    pub async fn create_ed25519(&self, name: &str) -> Result<KeyInfo, OpenBaoError> {
        use vaultrs::api::transit::requests::CreateKeyRequestBuilder;
        use vaultrs::transit::key;

        let opts = CreateKeyRequestBuilder::default()
            .key_type("ed25519")
            .exportable(false)
            .allow_plaintext_backup(false)
            .build()
            .map_err(|e| OpenBaoError::Client(e.to_string()))?;

        key::create(&self.client, TRANSIT_MOUNT, name, Some(opts))
            .await
            .map_err(|e| OpenBaoError::Api(e.to_string()))?;

        self.read_latest(name).await
    }

    /// Read the latest version of a transit key; returns public key bytes.
    pub async fn read_latest(&self, name: &str) -> Result<KeyInfo, OpenBaoError> {
        use vaultrs::transit::key;

        let data = key::read(&self.client, TRANSIT_MOUNT, name)
            .await
            .map_err(|e| OpenBaoError::Api(e.to_string()))?;

        let latest = data.latest_version as u64;
        let versions = data.keys;
        let version_data = versions
            .get(&latest.to_string())
            .or_else(|| versions.values().next())
            .ok_or(OpenBaoError::Shape("no key versions returned"))?;

        let public_key = version_data
            .get("public_key")
            .and_then(|v| v.as_str())
            .ok_or_else(|| OpenBaoError::MissingPublicKey(name.to_string()))?
            .to_string();

        Ok(KeyInfo {
            name: name.to_string(),
            key_type: data.key_type,
            version: latest,
            public_key_b64: public_key,
        })
    }

    /// Sign arbitrary bytes with the given transit key.
    /// Returns the raw signature bytes.
    pub async fn sign(&self, name: &str, input: &[u8]) -> Result<Vec<u8>, OpenBaoError> {
        use vaultrs::api::transit::requests::SignDataRequestBuilder;
        use vaultrs::transit::data;

        let opts = SignDataRequestBuilder::default()
            .prehashed(false)
            .marshaling_algorithm("asn1")
            .build()
            .map_err(|e| OpenBaoError::Client(e.to_string()))?;

        let input_b64 = B64.encode(input);
        let resp = data::sign(&self.client, TRANSIT_MOUNT, name, &input_b64, Some(opts))
            .await
            .map_err(|e| OpenBaoError::Api(e.to_string()))?;

        // transit returns signatures as "vault:v1:<b64>" (prefix by convention).
        let sig_str = resp.signature;
        let (_prefix, b64) = sig_str
            .rsplit_once(':')
            .ok_or(OpenBaoError::Shape("signature not in vault:v1:... form"))?;
        B64.decode(b64).map_err(|e| OpenBaoError::Shape(
            Box::leak(format!("signature base64 decode: {e}").into_boxed_str()),
        ))
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KeyInfo {
    pub name: String,
    pub key_type: String,
    pub version: u64,
    pub public_key_b64: String,
}

/// Convenience: build an opinionated transit key name for a (tenant, key) pair.
pub fn key_name(tenant_id: uuid::Uuid, key_id: uuid::Uuid) -> String {
    format!("tenant-{tenant_id}-key-{key_id}")
}

#[allow(dead_code)]
pub fn transit_mount() -> &'static str {
    TRANSIT_MOUNT
}

#[cfg(test)]
mod tests {
    use super::*;
    use uuid::Uuid;

    #[test]
    fn key_name_shape() {
        let t = Uuid::nil();
        let k = Uuid::nil();
        assert_eq!(
            key_name(t, k),
            "tenant-00000000-0000-0000-0000-000000000000-key-00000000-0000-0000-0000-000000000000"
        );
    }

    #[test]
    fn transit_mount_const() {
        assert_eq!(transit_mount(), "transit");
    }

    // Anyhow trait usage just to keep the dep touched:
    #[allow(dead_code)]
    fn _unused_context(_e: anyhow::Error) -> anyhow::Result<()> {
        Err(anyhow::anyhow!("x")).context("y")
    }
}
