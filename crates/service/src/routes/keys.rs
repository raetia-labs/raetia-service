//! Key endpoints — custody via OpenBao transit engine.
//!
//! A key is created inside OpenBao; Raetia only ever stores its reference
//! (openbao_ref), public half, and metadata. Private material never leaves
//! the vault.

use axum::{
    extract::{Path, Query, State},
    http::StatusCode,
    Json,
};
use serde::{Deserialize, Serialize};
use sqlx::types::Json as SqlxJson;
use utoipa::{IntoParams, ToSchema};
use uuid::Uuid;

use base64::{engine::general_purpose::STANDARD as B64, Engine as _};

use crate::openbao::{key_name, KeyInfo, OpenBaoError};
use crate::pki::{self, TenantCsrIdentity};
use crate::AppState;

#[derive(Debug, Deserialize, ToSchema)]
pub struct CreateKeyRequest {
    pub tenant_id: Uuid,
    /// Only "ed25519" is supported in Phase A.
    #[serde(default = "default_kty")]
    pub kty: String,
    /// "sign" | "wrap" | "attest" — Phase A uses "sign".
    #[serde(default = "default_purpose")]
    pub purpose: String,
}

fn default_kty() -> String {
    "ed25519".into()
}
fn default_purpose() -> String {
    "sign".into()
}

#[derive(Debug, Serialize, ToSchema)]
pub struct KeyResponse {
    pub key_id: Uuid,
    pub tenant_id: Uuid,
    pub kty: String,
    pub purpose: String,
    pub status: String,
    pub openbao_ref: String,
    pub public_key_b64: String,
    pub version: u64,
    pub created_at: chrono::DateTime<chrono::Utc>,
    /// PEM-encoded X.509 cert issued by the Raetia Root CA. Present when
    /// OpenBao PKI is configured AND issuance succeeded; null otherwise
    /// (the key itself is still usable — cert issuance is best-effort).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cert_pem: Option<String>,
    /// SHA-256 hex (upper, no separators) serial of the issued cert.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cert_serial_hex: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cert_not_after: Option<chrono::DateTime<chrono::Utc>>,
}

#[derive(Debug, thiserror::Error)]
pub enum KeyError {
    #[error("unsupported kty: {0} (only ed25519 in Phase A)")]
    UnsupportedKty(String),
    #[error("tenant {0} not found")]
    TenantNotFound(Uuid),
    #[error("key {0} not found")]
    KeyNotFound(Uuid),
    #[error(
        "sandbox tenant {tenant_id} has reached the per-sandbox key cap ({cap}). \
         Reuse an existing key under this tenant to continue signing, or create \
         a real tenant via POST /v1/tenants. Note: POST /v1/demo/sandbox/reset \
         clears signing events but keeps the keys, so it does not lift this cap."
    )]
    SandboxKeyCapExceeded { tenant_id: Uuid, cap: i64 },
    #[error("openbao error: {0}")]
    OpenBao(#[from] OpenBaoError),
    #[error("database error")]
    Db(#[from] sqlx::Error),
}

impl axum::response::IntoResponse for KeyError {
    fn into_response(self) -> axum::response::Response {
        let (status, msg) = match &self {
            KeyError::UnsupportedKty(_) => (StatusCode::BAD_REQUEST, self.to_string()),
            KeyError::TenantNotFound(_) => (StatusCode::NOT_FOUND, self.to_string()),
            KeyError::KeyNotFound(_) => (StatusCode::NOT_FOUND, self.to_string()),
            KeyError::SandboxKeyCapExceeded { .. } => {
                (StatusCode::TOO_MANY_REQUESTS, self.to_string())
            }
            KeyError::OpenBao(e) => {
                tracing::error!(error = ?e, "openbao error");
                (StatusCode::BAD_GATEWAY, "openbao error".into())
            }
            KeyError::Db(e) => {
                tracing::error!(error = ?e, "key db error");
                (StatusCode::INTERNAL_SERVER_ERROR, "database error".into())
            }
        };
        (status, Json(serde_json::json!({ "error": msg }))).into_response()
    }
}

#[utoipa::path(
    post,
    path = "/v1/keys",
    tag = "keys",
    request_body = CreateKeyRequest,
    responses(
        (status = 201, description = "Ed25519 key generated inside OpenBao; the public half is returned", body = KeyResponse),
        (status = 400, description = "Unsupported `kty` (only ed25519 in Phase A)"),
        (status = 401, description = "Missing or invalid X-Raetia-Key"),
        (status = 404, description = "Tenant does not exist"),
        (status = 429, description = "Sandbox tenant has reached the per-sandbox key cap (SANDBOX_MAX_KEYS)"),
        (status = 502, description = "OpenBao error"),
    )
)]
pub async fn create(
    State(state): State<AppState>,
    Json(req): Json<CreateKeyRequest>,
) -> Result<(StatusCode, Json<KeyResponse>), KeyError> {
    if req.kty != "ed25519" {
        return Err(KeyError::UnsupportedKty(req.kty));
    }

    // tenant must exist; also pick up is_sandbox so we can enforce the
    // per-sandbox key cap (Phase C·P1) — real tenants bypass entirely.
    let tenant_row: Option<(Uuid, bool)> =
        sqlx::query_as("SELECT tenant_id, is_sandbox FROM tenants WHERE tenant_id = $1")
            .bind(req.tenant_id)
            .fetch_optional(&state.db)
            .await?;
    let (_, is_sandbox) = tenant_row.ok_or(KeyError::TenantNotFound(req.tenant_id))?;

    if is_sandbox {
        let cap = state.config.sandbox_max_keys;
        let (existing,): (i64,) =
            sqlx::query_as("SELECT COUNT(*) FROM keys WHERE tenant_id = $1")
                .bind(req.tenant_id)
                .fetch_one(&state.db)
                .await?;
        if existing >= cap {
            tracing::info!(
                tenant_id = %req.tenant_id,
                existing,
                cap,
                "sandbox key-cap hit — returning 429"
            );
            return Err(KeyError::SandboxKeyCapExceeded {
                tenant_id: req.tenant_id,
                cap,
            });
        }
    }

    let key_id = Uuid::now_v7();
    let bao_name = key_name(req.tenant_id, key_id);
    let openbao_ref = format!("transit/keys/{bao_name}");

    let info: KeyInfo = state.openbao.create_ed25519(&bao_name).await?;

    sqlx::query(
        "INSERT INTO keys
            (key_id, tenant_id, openbao_ref, kty, purpose, status, public_jwk, metadata)
         VALUES ($1, $2, $3, $4, $5, 'active', $6, $7)",
    )
    .bind(key_id)
    .bind(req.tenant_id)
    .bind(&openbao_ref)
    .bind("ed25519")
    .bind(&req.purpose)
    .bind(SqlxJson(serde_json::json!({
        "kty": "OKP",
        "crv": "Ed25519",
        "x": &info.public_key_b64,
        "key_ops": ["verify"],
    })))
    .bind(SqlxJson(serde_json::json!({
        "openbao_version": info.version,
    })))
    .execute(&state.db)
    .await?;

    tracing::info!(%key_id, tenant_id = %req.tenant_id, "key created");

    // Best-effort cert issuance via OpenBao PKI. Failures are logged and
    // the key creation still succeeds — a tenant with a key but no cert
    // is a valid state (the service token may lack pki/sign/*
    // permissions during Stage 8A rollout, or the PKI mount may not be
    // initialised yet on a fresh deployment).
    let cert_fields = try_issue_cert_and_persist(
        &state,
        req.tenant_id,
        key_id,
        &bao_name,
        &info.public_key_b64,
    )
    .await;

    Ok((
        StatusCode::CREATED,
        Json(KeyResponse {
            key_id,
            tenant_id: req.tenant_id,
            kty: "ed25519".into(),
            purpose: req.purpose,
            status: "active".into(),
            openbao_ref,
            public_key_b64: info.public_key_b64,
            version: info.version,
            created_at: chrono::Utc::now(),
            cert_pem: cert_fields.as_ref().map(|c| c.pem.clone()),
            cert_serial_hex: cert_fields.as_ref().map(|c| c.serial_hex.clone()),
            cert_not_after: cert_fields.as_ref().map(|c| c.not_after),
        }),
    ))
}

/// Builds the identity for a tenant cert (legal_name + country + LEI +
/// raw Ed25519 public key), then issues via `pki::issue_cert_for_key` and
/// persists the cert fields on the `keys` row. On any failure returns None
/// and logs a warning — this is intentionally non-fatal.
async fn try_issue_cert_and_persist(
    state: &AppState,
    tenant_id: Uuid,
    key_id: Uuid,
    bao_name: &str,
    public_key_b64: &str,
) -> Option<pki::IssuedCert> {
    match issue_cert_inner(state, tenant_id, key_id, bao_name, public_key_b64).await {
        Ok(cert) => Some(cert),
        Err(e) => {
            tracing::warn!(
                %tenant_id,
                %key_id,
                error = %e,
                "cert issuance failed — key persisted without a cert (will be retried by startup backfill)"
            );
            None
        }
    }
}

async fn issue_cert_inner(
    state: &AppState,
    tenant_id: Uuid,
    key_id: Uuid,
    bao_name: &str,
    public_key_b64: &str,
) -> anyhow::Result<pki::IssuedCert> {
    // Resolve legal_name + country + LEI from the tenant row + its GLEIF
    // metadata (stored at tenant creation).
    let row: Option<(String, Option<String>, serde_json::Value)> =
        sqlx::query_as("SELECT legal_name, v_lei, metadata FROM tenants WHERE tenant_id = $1")
            .bind(tenant_id)
            .fetch_optional(&state.db)
            .await?;
    let (legal_name, v_lei, metadata) = row
        .ok_or_else(|| anyhow::anyhow!("tenant {tenant_id} vanished between INSERT and SELECT"))?;

    if legal_name.is_empty() {
        anyhow::bail!("tenant has no legal_name — run legal_name backfill first");
    }

    let country = metadata
        .get("gleif")
        .and_then(|g| g.get("country"))
        .and_then(|c| c.as_str())
        .map(|s| s.to_string())
        .unwrap_or_else(|| "CH".into());

    // The caller gives us public_key_b64 as base64 of the raw 32-byte
    // Ed25519 public key (OpenBao transit returns it that way).
    let pk_bytes = B64
        .decode(public_key_b64)
        .map_err(|e| anyhow::anyhow!("public_key_b64 decode: {e}"))?;
    let pk: [u8; 32] = pk_bytes.as_slice().try_into().map_err(|_| {
        anyhow::anyhow!(
            "expected 32-byte Ed25519 public key, got {}",
            pk_bytes.len()
        )
    })?;

    let identity = TenantCsrIdentity {
        legal_name,
        country,
        lei: v_lei,
        ed25519_public_key: pk,
    };

    let cert = pki::issue_cert_for_key(&state.openbao, &identity, bao_name).await?;

    sqlx::query(
        "UPDATE keys
         SET cert_pem = $1,
             cert_der = $2,
             cert_serial_hex = $3,
             cert_not_before = $4,
             cert_not_after = $5,
             cert_issuer_kind = 'raetia-root'
         WHERE key_id = $6",
    )
    .bind(&cert.pem)
    .bind(&cert.der)
    .bind(&cert.serial_hex)
    .bind(cert.not_before)
    .bind(cert.not_after)
    .bind(key_id)
    .execute(&state.db)
    .await?;

    tracing::info!(
        %tenant_id,
        %key_id,
        serial = %cert.serial_hex,
        not_after = %cert.not_after,
        "cert issued and persisted"
    );
    Ok(cert)
}

#[derive(Debug, Deserialize, IntoParams)]
pub struct ListKeysQuery {
    pub tenant_id: Option<Uuid>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct KeySummary {
    pub key_id: Uuid,
    pub tenant_id: Uuid,
    pub kty: String,
    pub purpose: String,
    pub status: String,
    pub openbao_ref: String,
    pub created_at: chrono::DateTime<chrono::Utc>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cert_pem: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cert_serial_hex: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cert_not_after: Option<chrono::DateTime<chrono::Utc>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cert_issuer_kind: Option<String>,
    /// Parsed view of `cert_pem`, when present and parseable. Lets any
    /// client (the demo UI, a pilot's JS) render subject / issuer / LEI /
    /// validity / fingerprint without implementing X.509 itself.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(value_type = Option<Object>)]
    pub cert_info: Option<crate::pki::CertInspection>,
}

/// Parse `cert_pem` into a `CertInspection` if present; swallow parse errors
/// as `None` so a historical malformed row never 500s the list endpoint.
fn maybe_parse_cert_info(cert_pem: Option<&str>) -> Option<crate::pki::CertInspection> {
    let pem = cert_pem?;
    match crate::pki::inspect_cert_pem(pem) {
        Ok(info) => Some(info),
        Err(e) => {
            tracing::warn!(error = %e, "attached cert_pem failed to parse — cert_info omitted");
            None
        }
    }
}

type KeyRow = (
    Uuid,
    Uuid,
    String,                                // kty
    String,                                // purpose
    String,                                // status
    String,                                // openbao_ref
    chrono::DateTime<chrono::Utc>,         // created_at
    Option<String>,                        // cert_pem
    Option<String>,                        // cert_serial_hex
    Option<chrono::DateTime<chrono::Utc>>, // cert_not_after
    Option<String>,                        // cert_issuer_kind
);

#[utoipa::path(
    get,
    path = "/v1/keys",
    tag = "keys",
    params(ListKeysQuery),
    responses(
        (status = 200, description = "List of keys (optionally filtered to one tenant). Capped at 200 rows.", body = Vec<KeySummary>),
    )
)]
pub async fn list(
    State(state): State<AppState>,
    Query(q): Query<ListKeysQuery>,
) -> Result<Json<Vec<KeySummary>>, KeyError> {
    let sql_all = "SELECT key_id, tenant_id, kty, purpose, status, openbao_ref, created_at,
                          cert_pem, cert_serial_hex, cert_not_after, cert_issuer_kind
                   FROM keys";
    let rows: Vec<KeyRow> = if let Some(t) = q.tenant_id {
        sqlx::query_as(&format!(
            "{sql_all} WHERE tenant_id = $1 ORDER BY created_at DESC LIMIT 200"
        ))
        .bind(t)
        .fetch_all(&state.db)
        .await?
    } else {
        sqlx::query_as(&format!("{sql_all} ORDER BY created_at DESC LIMIT 200"))
            .fetch_all(&state.db)
            .await?
    };

    Ok(Json(
        rows.into_iter()
            .map(
                |(
                    key_id,
                    tenant_id,
                    kty,
                    purpose,
                    status,
                    openbao_ref,
                    created_at,
                    cert_pem,
                    cert_serial_hex,
                    cert_not_after,
                    cert_issuer_kind,
                )| KeySummary {
                    key_id,
                    tenant_id,
                    kty,
                    purpose,
                    status,
                    openbao_ref,
                    created_at,
                    cert_info: maybe_parse_cert_info(cert_pem.as_deref()),
                    cert_pem,
                    cert_serial_hex,
                    cert_not_after,
                    cert_issuer_kind,
                },
            )
            .collect(),
    ))
}

/// GET /v1/keys/{key_id} — fetch a single key by its UUID. Returns the
/// same `KeySummary` shape as the list endpoint, including the optional
/// cert_* fields. Public (read-only), consistent with GET /v1/keys and
/// GET /v1/verify. The canonical caller is `raetiactl key cert <id>`,
/// which pulls the row to extract `cert_pem` for inspection or chain
/// verification.
#[utoipa::path(
    get,
    path = "/v1/keys/{key_id}",
    tag = "keys",
    params(("key_id" = Uuid, Path, description = "Key UUID")),
    responses(
        (status = 200, description = "Single key summary, including the tenant cert_pem and parsed cert_info when available", body = KeySummary),
        (status = 404, description = "No key with this id"),
    )
)]
pub async fn get_one(
    State(state): State<AppState>,
    Path(key_id): Path<Uuid>,
) -> Result<Json<KeySummary>, KeyError> {
    let row: Option<KeyRow> = sqlx::query_as(
        "SELECT key_id, tenant_id, kty, purpose, status, openbao_ref, created_at,
                cert_pem, cert_serial_hex, cert_not_after, cert_issuer_kind
         FROM keys
         WHERE key_id = $1",
    )
    .bind(key_id)
    .fetch_optional(&state.db)
    .await?;

    let (
        key_id,
        tenant_id,
        kty,
        purpose,
        status,
        openbao_ref,
        created_at,
        cert_pem,
        cert_serial_hex,
        cert_not_after,
        cert_issuer_kind,
    ) = row.ok_or(KeyError::KeyNotFound(key_id))?;

    Ok(Json(KeySummary {
        key_id,
        tenant_id,
        kty,
        purpose,
        status,
        openbao_ref,
        created_at,
        cert_info: maybe_parse_cert_info(cert_pem.as_deref()),
        cert_pem,
        cert_serial_hex,
        cert_not_after,
        cert_issuer_kind,
    }))
}
