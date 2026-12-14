//! Key endpoints — custody via OpenBao transit engine.
//!
//! A key is created inside OpenBao; Raetia only ever stores its reference
//! (openbao_ref), public half, and metadata. Private material never leaves
//! the vault.

use axum::{
    extract::{Query, State},
    http::StatusCode,
    Json,
};
use serde::{Deserialize, Serialize};
use sqlx::types::Json as SqlxJson;
use uuid::Uuid;

use crate::openbao::{key_name, KeyInfo, OpenBaoError};
use crate::AppState;

#[derive(Debug, Deserialize)]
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

#[derive(Debug, Serialize)]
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
}

#[derive(Debug, thiserror::Error)]
pub enum KeyError {
    #[error("unsupported kty: {0} (only ed25519 in Phase A)")]
    UnsupportedKty(String),
    #[error("tenant {0} not found")]
    TenantNotFound(Uuid),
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

pub async fn create(
    State(state): State<AppState>,
    Json(req): Json<CreateKeyRequest>,
) -> Result<(StatusCode, Json<KeyResponse>), KeyError> {
    if req.kty != "ed25519" {
        return Err(KeyError::UnsupportedKty(req.kty));
    }

    // tenant must exist
    let exists: Option<(Uuid,)> =
        sqlx::query_as("SELECT tenant_id FROM tenants WHERE tenant_id = $1")
            .bind(req.tenant_id)
            .fetch_optional(&state.db)
            .await?;
    if exists.is_none() {
        return Err(KeyError::TenantNotFound(req.tenant_id));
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
        }),
    ))
}

#[derive(Debug, Deserialize)]
pub struct ListKeysQuery {
    pub tenant_id: Option<Uuid>,
}

#[derive(Debug, Serialize)]
pub struct KeySummary {
    pub key_id: Uuid,
    pub tenant_id: Uuid,
    pub kty: String,
    pub purpose: String,
    pub status: String,
    pub openbao_ref: String,
    pub created_at: chrono::DateTime<chrono::Utc>,
}

pub async fn list(
    State(state): State<AppState>,
    Query(q): Query<ListKeysQuery>,
) -> Result<Json<Vec<KeySummary>>, KeyError> {
    let rows: Vec<(Uuid, Uuid, String, String, String, String, chrono::DateTime<chrono::Utc>)> =
        if let Some(t) = q.tenant_id {
            sqlx::query_as(
                "SELECT key_id, tenant_id, kty, purpose, status, openbao_ref, created_at
                 FROM keys WHERE tenant_id = $1 ORDER BY created_at DESC LIMIT 200",
            )
            .bind(t)
            .fetch_all(&state.db)
            .await?
        } else {
            sqlx::query_as(
                "SELECT key_id, tenant_id, kty, purpose, status, openbao_ref, created_at
                 FROM keys ORDER BY created_at DESC LIMIT 200",
            )
            .fetch_all(&state.db)
            .await?
        };

    Ok(Json(
        rows.into_iter()
            .map(|(key_id, tenant_id, kty, purpose, status, openbao_ref, created_at)| KeySummary {
                key_id,
                tenant_id,
                kty,
                purpose,
                status,
                openbao_ref,
                created_at,
            })
            .collect(),
    ))
}
