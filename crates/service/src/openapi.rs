//! OpenAPI 3.1 specification — Phase C·P1 scaffold.
//!
//! The spec is published at `GET /openapi.json` and the Swagger UI at
//! `GET /docs`. See the wiring in `crates/service/src/main.rs`.
//!
//! This is a **scaffold**: only two handlers are annotated so far
//! (health and verify-signature). The remaining public routes
//! (tenants, keys, sign, events, verify, verify-cert-chain,
//! well-known, ngsi-ld contexts) are annotated in follow-up PRs on
//! this branch's successors. The annotations are additive — each
//! handler gets its own `#[utoipa::path(...)]` and each struct gets a
//! `ToSchema` derive — so the spec grows incrementally without any
//! structural refactor.
//!
//! The demo endpoints (`/v1/demo/*`) are deliberately NOT part of the
//! public spec. They are feature-gated on `--features demo` and exist
//! only to support the demo site; a pilot/production binary will not
//! compile them in. Keeping them out of the OpenAPI document matches
//! that intent.

use utoipa::OpenApi;

use crate::routes::{health, verify_signature};

#[derive(OpenApi)]
#[openapi(
    info(
        title = "Raetia Service API",
        version = env!("CARGO_PKG_VERSION"),
        description = "\
GLEIF-LEI-anchored signing fabric for verifiable trade data.

Every signing event is Ed25519 over the RFC 8785 JCS canonicalisation of the \
signed object, chained in a per-signer hash-chained event log. A consumer \
re-verifies an event with the signer's public key and the canonicalisation \
routine alone — no Raetia-side dependency in the trust path.

Compatibility note: this document is a scaffold. Not every public route is \
annotated yet; successive releases will fill it out. The `/v1/demo/*` routes \
are feature-gated for the demo site and are deliberately omitted.",
        license(name = "Apache-2.0", url = "https://www.apache.org/licenses/LICENSE-2.0"),
        contact(
            name = "Chayus Holdings GmbH",
            email = "developer@chayus.com",
            url = "https://raetia.swiss"
        )
    ),
    servers(
        (url = "https://api.raetia.swiss", description = "Production"),
    ),
    paths(
        health::health,
        verify_signature::verify,
    ),
    components(
        schemas(
            verify_signature::VerifyRequest,
            verify_signature::VerifyResponse,
            verify_signature::TenantAuthority,
        )
    ),
    tags(
        (name = "health", description = "Service liveness + readiness"),
        (name = "verify", description = "Independent signature re-verification")
    )
)]
pub struct ApiDoc;
