//! HTTP route composition.
//!
//! The `demo` module and its routes are gated behind the `demo` Cargo
//! feature. Production/pilot builds compile without it so the demo-only
//! endpoints are not present in the binary. See `crates/service/Cargo.toml`
//! for the extraction-path rationale.

#[cfg(feature = "demo")]
mod demo;
// Every route module touched by `crate::openapi::ApiDoc` must be `pub mod`
// so the derive-OpenApi macro can name its handler functions and schema
// types from the openapi.rs crate root. Nothing public inside these
// modules changes beyond the module declaration — the handler + struct
// items were already pub. `ngsi_ld_context` and `demo` stay private
// because they're intentionally omitted from the spec (static @context
// documents and feature-gated demo endpoints).
pub mod health;
pub mod keys;
mod ngsi_ld_context;
pub mod sign;
pub mod tenants;
pub mod verify_cert_chain;
pub mod verify_signature;
pub mod well_known;

use crate::AppState;
use axum::{
    routing::{get, post},
    Router,
};

pub fn router(state: AppState) -> Router {
    #[allow(unused_mut)] // mut needed only when the `demo` feature is on
    let mut r = Router::new()
        .route("/health", get(health::health))
        .route("/", get(health::root))
        .route("/v1/tenants", post(tenants::create).get(tenants::list))
        .route("/v1/keys", post(keys::create).get(keys::list))
        // Axum 0.7 path-param syntax is `:name`, not `{name}` (the latter
        // becomes a literal string match and silently 404s every real UUID).
        // Stage 3B shipped with `{key_id}`; cli-smoke's `raetiactl key cert`
        // step was coded as skip-on-fail, so the broken route rode through
        // green CI unnoticed. Task #10 (smoke.sh observability) covers the
        // underlying "silent 404" class of bug.
        .route("/v1/keys/:key_id", get(keys::get_one))
        .route("/v1/sign", post(sign::create))
        .route("/v1/events", get(sign::list))
        .route("/v1/verify", get(sign::verify))
        .route("/v1/verify-signature", post(verify_signature::verify))
        .route("/v1/verify-cert-chain", post(verify_cert_chain::verify))
        .route(
            "/.well-known/raetia-ca-root.pem",
            get(well_known::raetia_ca_root),
        )
        .route("/ngsi-ld/context/v1", get(ngsi_ld_context::context))
        .route(
            "/ngsi-ld/context/:model/v1",
            get(ngsi_ld_context::scenario_context),
        );

    #[cfg(feature = "demo")]
    {
        tracing::info!("compiled with `demo` feature — /v1/demo/* endpoints enabled");
        r = r
            .route("/v1/demo/sandbox/provision", post(demo::provision))
            .route("/v1/demo/sandbox/reset", post(demo::reset));
    }

    r.with_state(state)
}
