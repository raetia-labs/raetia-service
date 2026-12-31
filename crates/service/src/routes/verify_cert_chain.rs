//! POST /v1/verify-cert-chain — public, unauthenticated chain-verify.
//!
//! Phase B·E1a Stage 4: the HTTP sibling of `raetiactl ca verify`. The
//! canonical caller is the demo UI's counterparty modal, which presents a
//! leaf cert (the signer's tenant cert) and wants a server-side confirmation
//! that it chains to the Raetia Root — same answer the CLI would give.
//!
//! Public endpoint by design. An outside verifier calling this must still
//! trust that this server's `state.ca` is the real Raetia Root, which they
//! can establish via the pinned fingerprint on `/.well-known/raetia-ca-root.pem`.
//! For stronger assurance, the CLI's `ca verify --cert-file` does the same
//! check locally with the CA fetched (or pinned) by the caller.

use axum::{extract::State, http::StatusCode, Json};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use crate::pki::VerifyChainOutcome;
use crate::AppState;

#[derive(Debug, Deserialize, ToSchema)]
pub struct VerifyCertChainRequest {
    /// PEM-encoded leaf X.509 certificate to verify against the Raetia Root.
    pub cert_pem: String,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct VerifyCertChainResponse {
    /// Flattened VerifyChainOutcome. Fields vary — see the pki module and
    /// the live swagger document on a successor release.
    #[serde(flatten)]
    #[schema(value_type = Object)]
    pub outcome: VerifyChainOutcome,
}

#[derive(Debug, thiserror::Error)]
pub enum VerifyCertChainError {
    #[error("Raetia Root CA is not loaded on this instance")]
    CaNotLoaded,
    #[error("cert chain verification failed: {0}")]
    Parse(String),
}

impl axum::response::IntoResponse for VerifyCertChainError {
    fn into_response(self) -> axum::response::Response {
        let (status, msg) = match &self {
            VerifyCertChainError::CaNotLoaded => {
                (StatusCode::SERVICE_UNAVAILABLE, self.to_string())
            }
            VerifyCertChainError::Parse(_) => (StatusCode::BAD_REQUEST, self.to_string()),
        };
        (status, Json(serde_json::json!({ "error": msg }))).into_response()
    }
}

#[utoipa::path(
    post,
    path = "/v1/verify-cert-chain",
    tag = "verify",
    request_body = VerifyCertChainRequest,
    responses(
        (status = 200, description = "Chain-verification outcome against the Raetia Root CA", body = VerifyCertChainResponse),
        (status = 400, description = "PEM could not be parsed as a valid X.509 cert"),
        (status = 503, description = "This instance did not load a Raetia Root CA at startup"),
    )
)]
pub async fn verify(
    State(state): State<AppState>,
    Json(req): Json<VerifyCertChainRequest>,
) -> Result<Json<VerifyCertChainResponse>, VerifyCertChainError> {
    let ca = state
        .ca
        .as_deref()
        .ok_or(VerifyCertChainError::CaNotLoaded)?;

    let outcome = crate::pki::verify_leaf_against_ca(&req.cert_pem, ca)
        .map_err(|e| VerifyCertChainError::Parse(e.to_string()))?;

    Ok(Json(VerifyCertChainResponse { outcome }))
}
