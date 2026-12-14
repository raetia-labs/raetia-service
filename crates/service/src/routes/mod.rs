//! HTTP route composition.

mod health;
mod keys;
mod sign;
mod tenants;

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
        .route("/v1/keys", post(keys::create).get(keys::list))
        .route("/v1/sign", post(sign::create))
        .route("/v1/events", get(sign::list))
        .route("/v1/verify", get(sign::verify))
        .with_state(state)
}
