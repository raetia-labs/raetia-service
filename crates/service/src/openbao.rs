//! OpenBao client wrapper — custody substrate.
//!
//! OpenBao (MPL 2.0 fork of HashiCorp Vault) is the key store. Private key
//! material never leaves it; the Raetia service only ever holds references
//! and public keys.
//!
//! Phase A uses the `transit` secrets engine for Ed25519 keys.
//! Phase B will add raft storage, unseal keys, and HSM backing.

use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use vaultrs::api::transit::responses::ReadKeyData;
use vaultrs::api::transit::KeyType;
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
    /// Idempotent — ignores "already in use".
    pub async fn ensure_transit_mounted(&self) -> Result<(), OpenBaoError> {
        use vaultrs::sys::mount;

        match mount::enable(&self.client, TRANSIT_MOUNT, "transit", None).await {
            Ok(_) => Ok(()),
            Err(e) => {
                // "path is already in use" (dev mode / previous run) and
                // "permission denied" (hardened token that operator provisioned
                // transit with instead) are both benign for the service.
                let debug = format!("{e:?}");
                let display = e.to_string();
                let benign = debug.contains("already in use")
                    || debug.contains("existing mount")
                    || debug.contains("permission denied")
                    || debug.contains("status code 403");
                if benign {
                    tracing::info!("transit mount skipped: {display}");
                    Ok(())
                } else {
                    Err(OpenBaoError::Api(format!("{display}; {debug}")))
                }
            }
        }
    }

    /// Create a new Ed25519 key in the transit engine.
    pub async fn create_ed25519(&self, name: &str) -> Result<KeyInfo, OpenBaoError> {
        use vaultrs::api::transit::requests::CreateKeyRequestBuilder;
        use vaultrs::transit::key;

        let mut opts = CreateKeyRequestBuilder::default();
        opts.key_type(KeyType::Ed25519)
            .exportable(false)
            .allow_plaintext_backup(false);

        key::create(&self.client, TRANSIT_MOUNT, name, Some(&mut opts))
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

        let (version, public_key) = match &data.keys {
            ReadKeyData::Asymmetric(m) => {
                let (v_str, ad) = m
                    .iter()
                    .max_by_key(|(k, _)| k.parse::<u64>().unwrap_or(0))
                    .ok_or(OpenBaoError::Shape("no asymmetric key versions"))?;
                let v = v_str.parse::<u64>().unwrap_or(0);
                let pk = ad.public_key.clone();
                if pk.is_empty() {
                    return Err(OpenBaoError::MissingPublicKey(name.to_string()));
                }
                (v, pk)
            }
            ReadKeyData::Symmetric(_) => {
                return Err(OpenBaoError::Shape(
                    "transit key is symmetric; expected asymmetric Ed25519",
                ));
            }
        };

        Ok(KeyInfo {
            name: name.to_string(),
            key_type: key_type_slug(&data.key_type),
            version,
            public_key_b64: public_key,
        })
    }

    /// Sign arbitrary bytes with the given transit key. Returns raw sig bytes.
    pub async fn sign(&self, name: &str, input: &[u8]) -> Result<Vec<u8>, OpenBaoError> {
        use vaultrs::transit::data;

        let input_b64 = B64.encode(input);
        let resp = data::sign(&self.client, TRANSIT_MOUNT, name, &input_b64, None)
            .await
            .map_err(|e| OpenBaoError::Api(e.to_string()))?;

        // transit returns "vault:v1:<b64>"
        let sig_str = resp.signature;
        let (_prefix, b64) = sig_str
            .rsplit_once(':')
            .ok_or(OpenBaoError::Shape("signature not in vault:vN:... form"))?;
        B64.decode(b64)
            .map_err(|_| OpenBaoError::Shape("signature base64 decode failed"))
    }
}

fn key_type_slug(k: &KeyType) -> String {
    // KeyType's variant set differs across vaultrs versions; lean on Debug
    // to keep this future-proof and lowercase-ish (good enough for a slug).
    let s = format!("{k:?}").to_ascii_lowercase();
    // "aes128gcm96" → "aes128-gcm96" is cosmetic; skip and ship raw.
    s
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KeyInfo {
    pub name: String,
    pub key_type: String,
    pub version: u64,
    pub public_key_b64: String,
}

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
}
