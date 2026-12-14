//! Simple shared-secret auth for write endpoints.
//!
//! Phase A only. All POST/PUT/PATCH/DELETE under `/v1/*` must present
//! `X-Raetia-Key: <value>` matching the service's `RAETIA_WRITE_KEY`
//! env var. Reads (GET) are unauthenticated.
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

pub async fn require_write_key(
    State(state): State<AppState>,
    req: Request<Body>,
    next: Next,
) -> Response {
    // Only guard mutating methods.
    if matches!(
        *req.method(),
        Method::GET | Method::HEAD | Method::OPTIONS
    ) {
        return next.run(req).await;
    }

    let expected = match state.config.write_key.as_deref() {
        Some(k) if !k.is_empty() => k,
        _ => {
            // No key configured on the server — reject all writes. This is a
            // safety fallback, not a deployment mode we want in prod.
            tracing::error!("RAETIA_WRITE_KEY not set; refusing all writes");
            return reject(StatusCode::SERVICE_UNAVAILABLE, "server write key not configured");
        }
    };

    let presented = req
        .headers()
        .get(HEADER)
        .and_then(|v: &HeaderValue| v.to_str().ok())
        .unwrap_or("");

    // Constant-time comparison to avoid byte-timing oracles on the key.
    if expected.as_bytes().ct_eq(presented.as_bytes()).into() {
        next.run(req).await
    } else {
        reject(StatusCode::UNAUTHORIZED, "missing or invalid X-Raetia-Key")
    }
}

fn reject(status: StatusCode, msg: &str) -> Response {
    (status, Json(serde_json::json!({ "error": msg }))).into_response()
}
