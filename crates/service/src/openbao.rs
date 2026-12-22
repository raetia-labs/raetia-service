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
use std::time::Duration;
use vaultrs::api::transit::responses::ReadKeyData;
use vaultrs::api::transit::KeyType;
use vaultrs::client::{VaultClient, VaultClientSettingsBuilder};

const TRANSIT_MOUNT: &str = "transit";
/// OpenBao PKI engine mount path. Must match scripts/openbao-pki-init.sh.
const PKI_MOUNT: &str = "pki";
/// Role name configured by scripts/openbao-pki-init.sh. All tenant certs
/// are issued through this single role.
const PKI_TENANT_ROLE: &str = "tenant-signer";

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
    /// Secondary http path used for endpoints vaultrs doesn't expose
    /// typed helpers for — notably the pki secrets engine's
    /// POST /pki/sign/<role>. We prefer vaultrs where possible so the
    /// client's retry/backoff behaviour applies; this is a narrow
    /// escape hatch.
    http: reqwest::Client,
    addr: String,
    token: String,
}

impl OpenBao {
    pub fn new(addr: &str, token: &str) -> Result<Arc<Self>, OpenBaoError> {
        let settings = VaultClientSettingsBuilder::default()
            .address(addr)
            .token(token)
            .build()
            .map_err(|e| OpenBaoError::Client(e.to_string()))?;
        let client = VaultClient::new(settings).map_err(|e| OpenBaoError::Client(e.to_string()))?;

        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(10))
            .user_agent("raetia-service/0.1")
            .build()
            .map_err(|e| OpenBaoError::Client(e.to_string()))?;

        Ok(Arc::new(Self {
            client,
            http,
            addr: addr.trim_end_matches('/').to_string(),
            token: token.to_string(),
        }))
    }

    /// Mount the transit engine at `transit/` if it isn't mounted yet.
    /// Idempotent — ignores "already in use".
    pub async fn ensure_transit_mounted(&self) -> Result<(), OpenBaoError> {
        // Retry loop for "Vault is sealed" errors (Phase B·O #12). Prior
        // behaviour was to fail hard, which turned a routine OpenBao
        // restart into a service crash-loop and a 502 pager fire. Now the
        // service waits — up to ~15 minutes with exponential backoff —
        // for an operator to unseal, and self-recovers when they do. Any
        // OTHER error path is still fatal; we don't want to mask a
        // legitimately broken token or URL.
        //
        // Cap at 15 min total because longer than that suggests something
        // bigger is wrong (operator missing, OpenBao data corruption,
        // wrong unseal keys) and we'd rather fail loud for an external
        // alerting path (openbao-renew-check + health probe) to pick up.
        use std::time::Duration;

        let mut delay = Duration::from_secs(5);
        let max_delay = Duration::from_secs(60);
        let total_budget = Duration::from_secs(15 * 60);
        let started = std::time::Instant::now();

        loop {
            match self.try_mount_transit_once().await {
                Ok(()) => return Ok(()),
                Err(OpenBaoError::Api(msg)) if is_sealed_error(&msg) => {
                    if started.elapsed() >= total_budget {
                        return Err(OpenBaoError::Api(format!(
                            "openbao still sealed after {}s — giving up so external \
                             alerting can wake someone (last error: {msg})",
                            total_budget.as_secs()
                        )));
                    }
                    tracing::warn!(
                        reason = %msg,
                        retry_in_secs = delay.as_secs(),
                        elapsed_secs = started.elapsed().as_secs(),
                        "openbao is sealed — waiting to retry (unseal with \
                         `docker exec -it raetia-openbao-1 sh /openbao/scripts/openbao-unseal.sh`)"
                    );
                    tokio::time::sleep(delay).await;
                    delay = (delay * 2).min(max_delay);
                }
                Err(e) => return Err(e),
            }
        }
    }

    /// Single attempt at mounting the transit engine. Returns Ok even on
    /// benign "already mounted" / "permission denied" paths so callers
    /// can treat success as "transit is usable."
    async fn try_mount_transit_once(&self) -> Result<(), OpenBaoError> {
        use vaultrs::sys::mount;

        match mount::enable(&self.client, TRANSIT_MOUNT, "transit", None).await {
            Ok(_) => Ok(()),
            Err(e) => {
                // "path is already in use" (dev mode / previous run) and
                // "permission denied" (hardened token that operator provisioned
                // transit with instead) are both benign for the service.
                let dbg = format!("{e:?}");
                let msg = e.to_string();
                let benign = dbg.contains("already in use")
                    || dbg.contains("existing mount")
                    || dbg.contains("permission denied")
                    || dbg.contains("status code 403");
                if benign {
                    tracing::info!(reason = %msg, "transit mount skipped");
                    Ok(())
                } else {
                    Err(OpenBaoError::Api(format!("{msg}; {dbg}")))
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

    /// Submit a PEM-encoded PKCS#10 CSR to OpenBao PKI's tenant-signer role,
    /// which is configured by scripts/openbao-pki-init.sh. OpenBao verifies
    /// the CSR signature matches the embedded public key, then issues a
    /// certificate chained to the Raetia Root CA. Returns the cert PEM.
    ///
    /// Caller-supplied inputs:
    ///   * csr_pem   — PEM output of pki::assemble_tenant_csr
    ///   * common_name — legal_name. Required by the role template
    ///     (require_cn=true); we pass it explicitly even though it is
    ///     also in the CSR so OpenBao doesn't have to re-parse the CSR
    ///     to validate the role.
    pub async fn pki_sign_csr(
        &self,
        csr_pem: &str,
        common_name: &str,
    ) -> Result<String, OpenBaoError> {
        #[derive(Serialize)]
        struct Req<'a> {
            csr: &'a str,
            common_name: &'a str,
            format: &'static str,
        }
        #[derive(Deserialize)]
        struct Resp {
            data: RespData,
        }
        #[derive(Deserialize)]
        struct RespData {
            certificate: String,
            #[serde(default)]
            issuing_ca: Option<String>,
            #[serde(default)]
            serial_number: Option<String>,
            #[serde(default)]
            expiration: Option<i64>,
        }

        let url = format!("{}/v1/{}/sign/{}", self.addr, PKI_MOUNT, PKI_TENANT_ROLE);
        let body = Req {
            csr: csr_pem,
            common_name,
            format: "pem",
        };

        let resp = self
            .http
            .post(&url)
            .header("X-Vault-Token", &self.token)
            .json(&body)
            .send()
            .await
            .map_err(|e| OpenBaoError::Api(format!("pki sign request: {e}")))?;

        let status = resp.status();
        let text = resp
            .text()
            .await
            .map_err(|e| OpenBaoError::Api(format!("pki sign body read: {e}")))?;

        if !status.is_success() {
            return Err(OpenBaoError::Api(format!(
                "pki sign {}: {}",
                status.as_u16(),
                text
            )));
        }

        let parsed: Resp = serde_json::from_str(&text).map_err(|e| {
            tracing::error!(error = %e, body = %text, "pki sign response parse failed");
            OpenBaoError::Shape("pki sign response is not JSON with .data.certificate")
        })?;

        // Trace the expiration so we can spot role-template drift without
        // waiting for a verifier to see a mid-life cert.
        tracing::info!(
            serial = ?parsed.data.serial_number,
            expires_unix = ?parsed.data.expiration,
            "tenant cert issued"
        );
        let _ = parsed.data.issuing_ca; // fetched separately via /pki/cert/ca
        Ok(parsed.data.certificate)
    }

    /// Renew the service's own OpenBao token against `auth/token/renew-self`.
    /// The service token is created `-period=72h` by the provisioning script;
    /// each successful renew resets that clock. `spawn_renew_loop` below is
    /// what keeps the token alive in a running service — this method is the
    /// one HTTP call that does the work, factored out so operator tools or a
    /// future manual-renew command can reuse it.
    pub async fn renew_self(&self) -> Result<(), OpenBaoError> {
        let url = format!("{}/v1/auth/token/renew-self", self.addr);
        let resp = self
            .http
            .post(&url)
            .header("X-Vault-Token", &self.token)
            .send()
            .await
            .map_err(|e| OpenBaoError::Api(format!("renew-self request: {e}")))?;
        let status = resp.status();
        if !status.is_success() {
            let body = resp.text().await.unwrap_or_default();
            return Err(OpenBaoError::Api(format!(
                "renew-self failed: {} {}",
                status.as_u16(),
                body
            )));
        }
        Ok(())
    }

    /// Background task: renew the service token on a fixed cadence that
    /// fits inside the token's period with a lot of headroom. The product
    /// story is that credentials inside the service never live long enough
    /// to need a human rotation; this loop is what makes that claim true.
    ///
    /// Cadence: every 6 hours, well inside the 72h period. One missed
    /// renewal (transient OpenBao hiccup, network blip) still leaves ~66h
    /// before the token expires, so the operator has a full working day to
    /// notice the ERROR log line and act before a real outage.
    ///
    /// Any renewal failure is logged at ERROR with a distinctive message
    /// (`openbao token renewal FAILED`) so alerting can grep for it; see
    /// task #11 for the alert-wiring work that lifts this from "a log
    /// line" to "a page."
    pub fn spawn_renew_loop(self: Arc<Self>) {
        tokio::spawn(async move {
            // Skip the immediate fire so startup logs aren't noisy and the
            // first renew lands 6h in (matching the cadence the operator
            // sees after that).
            let mut tick = tokio::time::interval(Duration::from_secs(6 * 3600));
            tick.tick().await;
            loop {
                tick.tick().await;
                match self.renew_self().await {
                    Ok(()) => tracing::info!("openbao token renewed"),
                    Err(e) => tracing::error!(
                        error = %e,
                        "openbao token renewal FAILED — token will expire within 72h"
                    ),
                }
            }
        });
    }
}

/// Does the error message from OpenBao indicate the vault is sealed?
/// The string comes back inside a vaultrs APIError with status 503; we
/// match the user-facing phrase since that's stable across OpenBao
/// versions and matches what `bao status` prints.
fn is_sealed_error(msg: &str) -> bool {
    let m = msg.to_ascii_lowercase();
    m.contains("vault is sealed") || m.contains("\"vault is sealed\"")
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
    fn key_name_exact_shape_for_nil_uuids() {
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

    #[test]
    fn key_name_is_deterministic_for_same_uuids() {
        let t = Uuid::parse_str("01a27a63-4581-738f-aefe-d879343997f0").unwrap();
        let k = Uuid::parse_str("01a27a63-4625-76ce-9ad5-2cd8f6f7f426").unwrap();
        let a = key_name(t, k);
        let b = key_name(t, k);
        assert_eq!(a, b);
    }

    #[test]
    fn key_name_has_expected_shape() {
        // Format is load-bearing: the OpenBao policy uses a glob against
        // `transit/keys/tenant-*` and `transit/sign/tenant-*`. If this
        // prefix drifts, every tenant sign operation gets denied.
        let t = Uuid::parse_str("01a27a63-4581-738f-aefe-d879343997f0").unwrap();
        let k = Uuid::parse_str("01a27a63-4625-76ce-9ad5-2cd8f6f7f426").unwrap();
        let name = key_name(t, k);
        assert!(name.starts_with("tenant-"));
        assert!(name.contains("-key-"));
        assert!(name.ends_with(&k.to_string()));
    }

    #[test]
    fn key_name_differs_across_tenants() {
        let t1 = Uuid::parse_str("01a27a63-4581-738f-aefe-d879343997f0").unwrap();
        let t2 = Uuid::parse_str("01a27f67-36b6-7127-9fd2-17069adb45bd").unwrap();
        let k = Uuid::parse_str("01a27a63-4625-76ce-9ad5-2cd8f6f7f426").unwrap();
        assert_ne!(key_name(t1, k), key_name(t2, k));
    }
}
