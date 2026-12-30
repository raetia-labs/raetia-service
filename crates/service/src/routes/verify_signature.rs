//! Signature verification endpoint.
//!
//! Verifies an Ed25519 signature **locally**, using the public key stored
//! alongside the key metadata. The pitch property is that no OpenBao round-trip
//! and no trust in Raetia's custody path is required to check a signature —
//! a counterparty with the stored public key can run the same verification
//! themselves. Raetia is therefore neutral to the verification result.
//!
//! The endpoint also returns the tenant's authority binding (GLEIF LEI /
//! OpenCorporates P-LEI) so a caller can confirm *who* the valid signature
//! was issued by, as a verified legal entity.
//!
//! No `X-Raetia-Key` is required; verification is intentionally open so
//! independent verifiers (auditors, counterparties, regulators) can use it.

use axum::{extract::State, http::StatusCode, Json};
use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;
use uuid::Uuid;

use crate::AppState;

#[derive(Debug, Deserialize, ToSchema)]
pub struct VerifyRequest {
    pub key_id: Uuid,
    /// The original payload that was signed, base64-encoded (pre-Track-N
    /// shape).  Exactly one of `payload_b64` / `payload_json` must be set.
    #[serde(default)]
    pub payload_b64: Option<String>,
    /// The JSON payload that was signed. The server RFC 8785 JCS-canonicalises
    /// it to the exact bytes `POST /v1/sign` signed when the caller used
    /// `payload_json` there (Track N·N1).
    #[serde(default)]
    #[schema(value_type = Option<Object>)]
    pub payload_json: Option<serde_json::Value>,
    /// The signature returned by `POST /v1/sign`, base64-encoded.
    pub signature_b64: String,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct TenantAuthority {
    pub tenant_id: Uuid,
    pub legal_name: String,
    pub lei: Option<String>,
    pub p_lei: Option<String>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct VerifyResponse {
    pub valid: bool,
    pub reason: Option<String>,
    pub key_id: Uuid,
    pub tenant_id: Uuid,
    pub public_key_b64: String,
    pub tenant_authority: TenantAuthority,
}

#[derive(Debug, thiserror::Error)]
pub enum VerifyError {
    #[error("key {0} not found")]
    KeyNotFound(Uuid),
    #[error("stored key is missing a public_jwk record")]
    NoPublicKey,
    #[error("payload is not valid base64")]
    BadPayloadB64,
    #[error("exactly one of payload_b64 or payload_json is required")]
    PayloadRequired,
    #[error("payload_b64 and payload_json are mutually exclusive")]
    PayloadAmbiguous,
    #[error("JCS canonicalisation of payload_json failed: {0}")]
    JcsFailed(String),
    #[error("signature is not valid base64")]
    BadSignatureB64,
    #[error("signature is not 64 bytes")]
    BadSignatureLength,
    #[error("public key is not 32 bytes")]
    BadPublicKeyLength,
    #[error("public key is not a valid Ed25519 key")]
    BadPublicKey,
    #[error("database error")]
    Db(#[from] sqlx::Error),
}

impl axum::response::IntoResponse for VerifyError {
    fn into_response(self) -> axum::response::Response {
        let status = match &self {
            VerifyError::KeyNotFound(_) | VerifyError::NoPublicKey => StatusCode::NOT_FOUND,
            VerifyError::BadPayloadB64
            | VerifyError::BadSignatureB64
            | VerifyError::BadSignatureLength
            | VerifyError::BadPublicKeyLength
            | VerifyError::BadPublicKey
            | VerifyError::PayloadRequired
            | VerifyError::PayloadAmbiguous
            | VerifyError::JcsFailed(_) => StatusCode::BAD_REQUEST,
            VerifyError::Db(e) => {
                tracing::error!(error = ?e, "verify db error");
                StatusCode::INTERNAL_SERVER_ERROR
            }
        };
        (
            status,
            Json(serde_json::json!({ "error": self.to_string() })),
        )
            .into_response()
    }
}

/// Re-verify an Ed25519 signature locally.
///
/// Pass the `key_id`, the payload (either as `payload_b64` for raw bytes
/// or as `payload_json` for a JSON object that will be RFC 8785
/// JCS-canonicalised server-side), and the base64 signature. Raetia
/// looks up the stored public key and the tenant authority binding
/// (GLEIF LEI + OpenCorporates P-LEI + legal name) and returns the
/// verification result plus the tenant's identity.
///
/// No `X-Raetia-Key` is required — verification is deliberately open so
/// third-party verifiers (auditors, counterparties, regulators) can call
/// it directly or run the equivalent offline from the returned public
/// key.
#[utoipa::path(
    post,
    path = "/v1/verify-signature",
    tag = "verify",
    request_body = VerifyRequest,
    responses(
        (status = 200, description = "Verification completed; see `valid` on the response for the result", body = VerifyResponse),
        (status = 400, description = "Payload or signature could not be parsed"),
        (status = 404, description = "key_id is not known to this service"),
        (status = 500, description = "Database error")
    )
)]
pub async fn verify(
    State(state): State<AppState>,
    Json(req): Json<VerifyRequest>,
) -> Result<Json<VerifyResponse>, VerifyError> {
    // Load key + tenant metadata.
    #[allow(clippy::type_complexity)]
    let row: Option<(
        Uuid,
        Uuid,
        serde_json::Value,
        String,
        Option<String>,
        Option<String>,
    )> = sqlx::query_as(
        "SELECT k.key_id, k.tenant_id, k.public_jwk, t.display, t.v_lei, t.p_lei
         FROM keys k
         JOIN tenants t ON t.tenant_id = k.tenant_id
         WHERE k.key_id = $1",
    )
    .bind(req.key_id)
    .fetch_optional(&state.db)
    .await?;

    let (key_id, tenant_id, public_jwk, display, v_lei, p_lei) =
        row.ok_or(VerifyError::KeyNotFound(req.key_id))?;

    // Public key lives in the JWK's `x` field (base64 of the raw Ed25519 32 bytes).
    let public_key_b64 = public_jwk
        .get("x")
        .and_then(|v| v.as_str())
        .ok_or(VerifyError::NoPublicKey)?
        .to_string();

    let pk_bytes = B64
        .decode(public_key_b64.as_bytes())
        .map_err(|_| VerifyError::BadPublicKey)?;
    let pk_array: [u8; 32] = pk_bytes
        .as_slice()
        .try_into()
        .map_err(|_| VerifyError::BadPublicKeyLength)?;
    let verifying_key =
        VerifyingKey::from_bytes(&pk_array).map_err(|_| VerifyError::BadPublicKey)?;

    // Resolve payload bytes: exactly one of payload_b64 / payload_json.
    // payload_json takes the same JCS path /v1/sign uses, so a counterparty
    // can verify a Track-N signed entity without reproducing JCS locally.
    let payload: Vec<u8> = match (req.payload_b64.as_deref(), req.payload_json.as_ref()) {
        (Some(b64), None) => B64
            .decode(b64.as_bytes())
            .map_err(|_| VerifyError::BadPayloadB64)?,
        (None, Some(json)) => {
            serde_jcs::to_vec(json).map_err(|e| VerifyError::JcsFailed(e.to_string()))?
        }
        (None, None) => return Err(VerifyError::PayloadRequired),
        (Some(_), Some(_)) => return Err(VerifyError::PayloadAmbiguous),
    };

    let sig_bytes = B64
        .decode(req.signature_b64.as_bytes())
        .map_err(|_| VerifyError::BadSignatureB64)?;
    let sig_array: [u8; 64] = sig_bytes
        .as_slice()
        .try_into()
        .map_err(|_| VerifyError::BadSignatureLength)?;
    let signature = Signature::from_bytes(&sig_array);

    let (valid, reason) = match verifying_key.verify(&payload, &signature) {
        Ok(_) => (true, None),
        Err(_) => (
            false,
            Some("ed25519 signature does not verify against the stored public key".to_string()),
        ),
    };

    tracing::info!(
        %key_id,
        %tenant_id,
        valid,
        "signature verify"
    );

    Ok(Json(VerifyResponse {
        valid,
        reason,
        key_id,
        tenant_id,
        public_key_b64,
        tenant_authority: TenantAuthority {
            tenant_id,
            legal_name: display,
            lei: v_lei,
            p_lei,
        },
    }))
}
