//! HTTP route composition.

mod health;
// Added week 2+:
// mod tenants;
// mod keys;
// mod credentials;
// mod delegations;
// mod events;

use axum::{routing::get, Router};
use crate::AppState;

pub fn router(state: AppState) -> Router {
    Router::new()
        .route("/health", get(health::health))
        .route("/", get(health::root))
        .with_state(state)
}
