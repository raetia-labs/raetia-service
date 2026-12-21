//! Simple shared-secret auth for write endpoints.
//!
//! Phase A only. All POST/PUT/PATCH/DELETE under `/v1/*` must present
//! `X-Raetia-Key: <value>` matching the service's `RAETIA_WRITE_KEY`
//! env var. Reads (GET) are unauthenticated. A small allow-list of POST
//! endpoints is exempted — notably `/v1/verify-signature`, which must be
//! callable by independent verifiers who do not hold a Raetia-issued secret.
//!
//! Replace with per-tenant API keys once tenants exist (Phase A+).

use axum::{
    body::Body,
    extract::State,
    http::{HeaderValue, Method, Request, StatusCode},
    middleware::Next,
    response::{IntoResponse, Response},
    Json,
};
use subtle::ConstantTimeEq;

use crate::AppState;

const HEADER: &str = "X-Raetia-Key";

/// Paths that are intentionally unauthenticated even for POST, because they
/// must be usable by independent callers (verifiers, auditors, counterparties).
const PUBLIC_POST_PATHS: &[&str] = &["/v1/verify-signature", "/v1/verify-cert-chain"];

pub async fn require_write_key(
    State(state): State<AppState>,
    req: Request<Body>,
    next: Next,
) -> Response {
    // Only guard mutating methods.
    if matches!(*req.method(), Method::GET | Method::HEAD | Method::OPTIONS) {
        return next.run(req).await;
    }

    // Public verify endpoints: no key required.
    let path = req.uri().path();
    if PUBLIC_POST_PATHS.contains(&path) {
        return next.run(req).await;
    }

    let expected = match state.config.write_key.as_deref() {
        Some(k) if !k.is_empty() => k,
        _ => {
            tracing::error!("RAETIA_WRITE_KEY not set; refusing all writes");
            return reject(
                StatusCode::SERVICE_UNAVAILABLE,
                "server write key not configured",
            );
        }
    };

    let presented = req
        .headers()
        .get(HEADER)
        .and_then(|v: &HeaderValue| v.to_str().ok())
        .unwrap_or("");

    if expected.as_bytes().ct_eq(presented.as_bytes()).into() {
        next.run(req).await
    } else {
        reject(StatusCode::UNAUTHORIZED, "missing or invalid X-Raetia-Key")
    }
}

fn reject(status: StatusCode, msg: &str) -> Response {
    (status, Json(serde_json::json!({ "error": msg }))).into_response()
}
