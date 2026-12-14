//! HTTP route composition.

mod health;
mod tenants;
// Added as Phase A fills in:
// mod keys;
// mod sign;
// mod events;

use crate::AppState;
use axum::{
    routing::{get, post},
    Router,
};

pub fn router(state: AppState) -> Router {
    Router::new()
        .route("/health", get(health::health))
        .route("/", get(health::root))
        .route("/v1/tenants", post(tenants::create).get(tenants::list))
        .with_state(state)
}
