//! Liveness + readiness endpoint.

use crate::AppState;
use axum::{extract::State, Json};
use serde_json::{json, Value};

pub async fn root() -> Json<Value> {
    Json(json!({
        "service": "raetia-service",
        "version": env!("CARGO_PKG_VERSION"),
        "docs": "https://github.com/raetia-labs/raetia-service"
    }))
}

/// Returns `{"status": "healthy", "db": true}` when the service can reach
/// Postgres, `"degraded"` otherwise. The `/openbao-seal-watch` cron (see
/// `.github/workflows/openbao-seal-watch.yml`) probes this and fans out
/// to kChat on non-200 so an operator sees sealed vaults within the
/// 5-minute cron window instead of 26 minutes (observed 2026-12-24).
#[utoipa::path(
    get,
    path = "/health",
    tag = "health",
    responses(
        (status = 200, description = "Service is healthy; Postgres reachable", body = serde_json::Value,
            example = json!({"status": "healthy", "db": true})
        )
    )
)]
pub async fn health(State(state): State<AppState>) -> Json<Value> {
    let db_ok = sqlx::query_scalar::<_, i32>("SELECT 1")
        .fetch_one(&state.db)
        .await
        .is_ok();
    Json(json!({
        "status": if db_ok { "healthy" } else { "degraded" },
        "db": db_ok,
        // Checks added as modules come online:
        // "openbao": ...,   (week 1)
        // "keri_sidecar": ...,   (week 5)
    }))
}
