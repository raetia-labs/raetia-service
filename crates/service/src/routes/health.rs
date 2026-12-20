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
