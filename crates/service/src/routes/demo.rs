//! Demo-site endpoints.
//!
//! These endpoints exist to support the concurrent-viewer sandbox UX on
//! demo.raetia.swiss. Every basic-auth viewer on the demo site gets their
//! own isolated set of sandbox tenants + keys, bound to the same scenario
//! LEIs as the shared public tenants. The user identity comes from an
//! `X-Demo-User` HTTP header set by Caddy (the trusted ingress) from the
//! Caddy basic_auth principal.
//!
//! Sandbox tenants are hidden from the default `GET /v1/tenants` listing
//! so they don't pollute real-world tenant reporting.
//!
//! When a demo user says "reset", we delete their sandbox events but keep
//! the tenants + keys around — faster next time, and the hash-chain restarts
//! cleanly from an empty state.

use axum::{
    extract::State,
    http::{HeaderMap, StatusCode},
    Json,
};
use serde::{Deserialize, Serialize};
use sqlx::types::Json as SqlxJson;
use uuid::Uuid;

use crate::openbao::{key_name, OpenBaoError};
use crate::AppState;

const DEMO_USER_HEADER: &str = "X-Demo-User";
const MAX_USERNAME_LEN: usize = 64;

#[derive(Debug, thiserror::Error)]
pub enum DemoError {
    #[error("missing X-Demo-User header — this endpoint is only callable via the demo gateway")]
    NoUser,
    #[error("X-Demo-User contains disallowed characters (allowed: a-z, 0-9, -, _, .)")]
    BadUser,
    #[error("no public tenant exists for LEI {0} — can't create a sandbox against it")]
    NoAnchor(String),
    #[error("openbao error: {0}")]
    OpenBao(#[from] OpenBaoError),
    #[error("database error")]
    Db(#[from] sqlx::Error),
}

impl axum::response::IntoResponse for DemoError {
    fn into_response(self) -> axum::response::Response {
        let (status, msg) = match &self {
            DemoError::NoUser | DemoError::BadUser => (StatusCode::BAD_REQUEST, self.to_string()),
            DemoError::NoAnchor(_) => (StatusCode::UNPROCESSABLE_ENTITY, self.to_string()),
            DemoError::OpenBao(e) => {
                tracing::error!(error = ?e, "openbao error in demo endpoint");
                (StatusCode::BAD_GATEWAY, "openbao error".into())
            }
            DemoError::Db(e) => {
                tracing::error!(error = ?e, "db error in demo endpoint");
                (StatusCode::INTERNAL_SERVER_ERROR, "database error".into())
            }
        };
        (status, Json(serde_json::json!({ "error": msg }))).into_response()
    }
}

/// Extracts and validates the demo user from the request headers.
/// Lowercases, trims, caps length. Rejects anything that isn't basic
/// identifier characters so it's safe to persist and to name-munge later.
fn demo_user(headers: &HeaderMap) -> Result<String, DemoError> {
    let raw = headers
        .get(DEMO_USER_HEADER)
        .and_then(|v| v.to_str().ok())
        .ok_or(DemoError::NoUser)?
        .trim()
        .to_lowercase();
    if raw.is_empty() {
        return Err(DemoError::NoUser);
    }
    if raw.len() > MAX_USERNAME_LEN {
        return Err(DemoError::BadUser);
    }
    if !raw
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
    {
        return Err(DemoError::BadUser);
    }
    Ok(raw)
}

// --- provision -------------------------------------------------------------

#[derive(Debug, Deserialize)]
pub struct ProvisionRequest {
    /// One entry per scenario the caller wants a sandbox for.
    pub scenarios: Vec<ProvisionScenario>,
}

#[derive(Debug, Deserialize)]
pub struct ProvisionScenario {
    /// Opaque id chosen by the caller (e.g. "treasury") — echoed in response.
    pub id: String,
    /// GLEIF LEI of the real tenant this sandbox mirrors.
    pub lei: String,
}

#[derive(Debug, Serialize)]
pub struct ProvisionResponse {
    pub user: String,
    pub sandboxes: Vec<SandboxOut>,
}

#[derive(Debug, Serialize)]
pub struct SandboxOut {
    pub scenario_id: String,
    pub tenant_id: Uuid,
    pub key_id: Uuid,
    pub public_key_b64: String,
    pub legal_name: String,
    pub v_lei: String,
}

pub async fn provision(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<ProvisionRequest>,
) -> Result<Json<ProvisionResponse>, DemoError> {
    let user = demo_user(&headers)?;

    let mut out: Vec<SandboxOut> = Vec::with_capacity(req.scenarios.len());
    for sc in &req.scenarios {
        let lei = sc.lei.trim().to_uppercase();
        if lei.is_empty() {
            continue;
        }

        // Anchor must exist — sandbox mirrors a real tenant bound to the same LEI.
        // We also pull the public tenant's legal_name so the sandbox carries it.
        let anchor: Option<(String,)> = sqlx::query_as(
            "SELECT legal_name FROM tenants
             WHERE v_lei = $1 AND is_sandbox = FALSE LIMIT 1",
        )
        .bind(&lei)
        .fetch_optional(&state.db)
        .await?;
        let legal_name = match anchor {
            Some((n,)) if !n.is_empty() => n,
            _ => return Err(DemoError::NoAnchor(lei.clone())),
        };

        // Find-or-create the sandbox tenant for (user, lei).
        let existing: Option<(Uuid,)> = sqlx::query_as(
            "SELECT tenant_id FROM tenants
             WHERE is_sandbox = TRUE AND sandbox_owner = $1 AND v_lei = $2",
        )
        .bind(&user)
        .bind(&lei)
        .fetch_optional(&state.db)
        .await?;

        let tenant_id = if let Some((tid,)) = existing {
            tid
        } else {
            let tid = Uuid::now_v7();
            let display = format!("sandbox/{user}/{}", sc.id);
            sqlx::query(
                "INSERT INTO tenants
                    (tenant_id, v_lei, display, legal_name, is_sandbox, sandbox_owner, metadata)
                 VALUES ($1, $2, $3, $4, TRUE, $5, $6)",
            )
            .bind(tid)
            .bind(&lei)
            .bind(&display)
            .bind(&legal_name)
            .bind(&user)
            .bind(SqlxJson(serde_json::json!({
                "sandbox": true,
                "owner": user,
                "scenario_id": sc.id,
                "mirrors_lei": lei,
                "created_at": chrono::Utc::now(),
            })))
            .execute(&state.db)
            .await?;
            tracing::info!(user = %user, lei = %lei, %tid, scenario = %sc.id, "sandbox tenant provisioned");
            tid
        };

        // Find-or-create the sandbox key under that tenant.
        let existing_key: Option<(Uuid, serde_json::Value)> = sqlx::query_as(
            "SELECT key_id, public_jwk FROM keys
             WHERE tenant_id = $1 AND status = 'active'
             ORDER BY created_at ASC LIMIT 1",
        )
        .bind(tenant_id)
        .fetch_optional(&state.db)
        .await?;

        let (key_id, public_key_b64) = if let Some((kid, pjwk)) = existing_key {
            let pk = pjwk
                .get("x")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            (kid, pk)
        } else {
            let kid = Uuid::now_v7();
            let bao_name = key_name(tenant_id, kid);
            let openbao_ref = format!("transit/keys/{bao_name}");
            let info = state.openbao.create_ed25519(&bao_name).await?;

            sqlx::query(
                "INSERT INTO keys
                    (key_id, tenant_id, openbao_ref, kty, purpose, status, public_jwk, metadata)
                 VALUES ($1, $2, $3, 'ed25519', 'sign', 'active', $4, $5)",
            )
            .bind(kid)
            .bind(tenant_id)
            .bind(&openbao_ref)
            .bind(SqlxJson(serde_json::json!({
                "kty": "OKP",
                "crv": "Ed25519",
                "x": &info.public_key_b64,
                "key_ops": ["verify"],
            })))
            .bind(SqlxJson(serde_json::json!({
                "sandbox": true,
                "sandbox_owner": user,
                "openbao_version": info.version,
            })))
            .execute(&state.db)
            .await?;
            tracing::info!(user = %user, %kid, %tenant_id, "sandbox key provisioned");
            (kid, info.public_key_b64)
        };

        out.push(SandboxOut {
            scenario_id: sc.id.clone(),
            tenant_id,
            key_id,
            public_key_b64,
            legal_name,
            v_lei: lei,
        });
    }

    Ok(Json(ProvisionResponse {
        user,
        sandboxes: out,
    }))
}

// --- reset -----------------------------------------------------------------

#[derive(Debug, Serialize)]
pub struct ResetResponse {
    pub user: String,
    pub cleared_events: u64,
    pub tenant_ids: Vec<Uuid>,
}

pub async fn reset(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<ResetResponse>, DemoError> {
    let user = demo_user(&headers)?;

    let tenants: Vec<(Uuid,)> = sqlx::query_as(
        "SELECT tenant_id FROM tenants
         WHERE is_sandbox = TRUE AND sandbox_owner = $1",
    )
    .bind(&user)
    .fetch_all(&state.db)
    .await?;
    let tenant_ids: Vec<Uuid> = tenants.into_iter().map(|(t,)| t).collect();

    if tenant_ids.is_empty() {
        return Ok(Json(ResetResponse {
            user,
            cleared_events: 0,
            tenant_ids,
        }));
    }

    let result = sqlx::query("DELETE FROM events WHERE tenant_id = ANY($1)")
        .bind(&tenant_ids)
        .execute(&state.db)
        .await?;

    tracing::info!(
        user = %user,
        cleared = result.rows_affected(),
        tenants = tenant_ids.len(),
        "sandbox reset"
    );

    Ok(Json(ResetResponse {
        user,
        cleared_events: result.rows_affected(),
        tenant_ids,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::HeaderMap;

    fn hm_with(user: &str) -> HeaderMap {
        let mut h = HeaderMap::new();
        h.insert(DEMO_USER_HEADER, user.parse().unwrap());
        h
    }

    #[test]
    fn demo_user_accepts_typical_basic_auth_principals() {
        assert_eq!(demo_user(&hm_with("chandra")).unwrap(), "chandra");
        assert_eq!(demo_user(&hm_with("demo-viewer")).unwrap(), "demo-viewer");
        assert_eq!(demo_user(&hm_with("user_1")).unwrap(), "user_1");
        assert_eq!(demo_user(&hm_with("a.b.c")).unwrap(), "a.b.c");
    }

    #[test]
    fn demo_user_lowercases_and_trims() {
        // Caddy forwards the principal verbatim; we normalise so the same
        // principal can't end up with two sandboxes via a case difference.
        assert_eq!(demo_user(&hm_with("CHANDRA")).unwrap(), "chandra");
        assert_eq!(demo_user(&hm_with("  chandra  ")).unwrap(), "chandra");
        assert_eq!(demo_user(&hm_with("Demo-Viewer")).unwrap(), "demo-viewer");
    }

    #[test]
    fn demo_user_rejects_missing_or_empty() {
        let empty = HeaderMap::new();
        assert!(matches!(demo_user(&empty), Err(DemoError::NoUser)));
        assert!(matches!(demo_user(&hm_with("")), Err(DemoError::NoUser)));
        assert!(matches!(demo_user(&hm_with("   ")), Err(DemoError::NoUser)));
    }

    #[test]
    fn demo_user_rejects_bad_chars() {
        // Anything outside [a-z0-9-_.] after lowercasing is rejected so the
        // user slug can be safely used as a sandbox owner string and later as
        // part of a tenant display label.
        assert!(matches!(
            demo_user(&hm_with("bad user")),
            Err(DemoError::BadUser)
        )); // space
        assert!(matches!(
            demo_user(&hm_with("bad!user")),
            Err(DemoError::BadUser)
        )); // punctuation
        assert!(matches!(
            demo_user(&hm_with("bad/user")),
            Err(DemoError::BadUser)
        )); // slash
        assert!(matches!(
            demo_user(&hm_with("us<script>")),
            Err(DemoError::BadUser)
        )); // XSS-ish
    }

    #[test]
    fn demo_user_rejects_overlong() {
        let long = "a".repeat(MAX_USERNAME_LEN + 1);
        assert!(matches!(
            demo_user(&hm_with(&long)),
            Err(DemoError::BadUser)
        ));

        let edge = "a".repeat(MAX_USERNAME_LEN);
        assert_eq!(demo_user(&hm_with(&edge)).unwrap(), edge);
    }
}
