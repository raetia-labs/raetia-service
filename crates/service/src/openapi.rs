//! OpenAPI 3.1 specification.
//!
//! The spec is published at `GET /openapi.json` and the Swagger UI at
//! `GET /docs`. See the wiring in `crates/service/src/main.rs`.
//!
//! As of 2026-12-31 every public route is annotated:
//!
//!   - `health::health`                      — liveness
//!   - `tenants::create` + `tenants::list`   — tenant CRUD
//!   - `keys::create` + `keys::list` + `keys::get_one` — key CRUD
//!   - `sign::create`                        — sign + append to the chain
//!   - `sign::list`                          — GET /v1/events
//!   - `sign::verify`                        — GET /v1/verify (chain replay)
//!   - `verify_signature::verify`            — independent signature re-verify
//!   - `verify_cert_chain::verify`           — cert-chain re-verify against Raetia Root
//!   - `well_known::raetia_ca_root`          — trust-anchor discovery
//!
//! Deliberately excluded:
//!
//!   - The demo endpoints (`/v1/demo/*`). They are feature-gated on
//!     `--features demo` and exist only to support the demo site; a
//!     pilot/production binary will not compile them in.
//!   - The NGSI-LD `@context` documents (`/ngsi-ld/context/...`). They
//!     are static JSON-LD files served over HTTP, not an API callers
//!     invoke in the usual CRUD sense.

use axum::response::{Html, Json};
use utoipa::OpenApi;

use crate::routes::{
    health, keys, sign, tenants, verify_cert_chain, verify_signature, well_known,
};

#[derive(OpenApi)]
#[openapi(
    info(
        title = "Raetia Service API",
        // utoipa 4's derive macro requires a literal here, not an
        // env!() expansion (the attribute is parsed before Cargo
        // substitutes the version). Keep this in step with the
        // workspace.package.version in the root Cargo.toml.
        version = "0.1.0",
        description = "\
GLEIF-LEI-anchored signing fabric for verifiable trade data.

Every signing event is Ed25519 over the RFC 8785 JCS canonicalisation of the \
signed object, chained in a per-signer hash-chained event log. A consumer \
re-verifies an event with the signer's public key and the canonicalisation \
routine alone — no Raetia-side dependency in the trust path.

Write endpoints (`POST /v1/tenants`, `POST /v1/keys`, `POST /v1/sign`) require \
an `X-Raetia-Key` header. Verify and read endpoints (`POST /v1/verify-signature`, \
`POST /v1/verify-cert-chain`, `GET /v1/events`, `GET /v1/verify`, \
`GET /.well-known/raetia-ca-root.pem`) are public, so a counterparty or \
auditor can confirm what they received without holding a Raetia credential.\n\
\n\
The `/v1/demo/*` sandbox endpoints are feature-gated for the demo site and \
are deliberately omitted from this document.",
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
        tenants::create,
        tenants::list,
        keys::create,
        keys::list,
        keys::get_one,
        sign::create,
        sign::list,
        sign::verify,
        verify_signature::verify,
        verify_cert_chain::verify,
        well_known::raetia_ca_root,
    ),
    components(
        schemas(
            tenants::CreateTenantRequest,
            tenants::CreateTenantResponse,
            tenants::TenantSummary,
            keys::CreateKeyRequest,
            keys::KeyResponse,
            keys::KeySummary,
            sign::SignRequest,
            sign::SignFormat,
            sign::SignResponse,
            sign::EventOut,
            sign::VerifyResponse,
            verify_signature::VerifyRequest,
            verify_signature::VerifyResponse,
            verify_signature::TenantAuthority,
            verify_cert_chain::VerifyCertChainRequest,
            verify_cert_chain::VerifyCertChainResponse,
        )
    ),
    tags(
        (name = "health",     description = "Service liveness + readiness"),
        (name = "tenants",    description = "Tenant lifecycle — bind to a verified legal entity (GLEIF LEI, OpenCorporates P-LEI)"),
        (name = "keys",       description = "Ed25519 signing keys — custody inside OpenBao transit; optional X.509 cert from the Raetia Root CA"),
        (name = "sign",       description = "Sign a payload and append the signing event to the tenant's hash-chained event log"),
        (name = "events",     description = "Export the hash-chained event log in signing order"),
        (name = "verify",     description = "Independent re-verification — signature (POST /v1/verify-signature), chain (GET /v1/verify), cert chain (POST /v1/verify-cert-chain). All public."),
        (name = "well-known", description = "Trust-anchor discovery — the Raetia Root CA in PEM form"),
    )
)]
pub struct ApiDoc;

/// JSON handler for `GET /openapi.json`. Returns the Raetia OpenAPI
/// 3.1 document. The body is generated once per call via the derive
/// macro's `openapi()` method; it is small enough (<50 KB) that
/// in-memory serialisation is cheaper than caching.
pub async fn openapi_json() -> Json<utoipa::openapi::OpenApi> {
    Json(ApiDoc::openapi())
}

/// HTML handler for `GET /docs`. Serves a hand-written 15-line page
/// that loads swagger-ui from the public cdn.jsdelivr.net, pointed at
/// our `/openapi.json`. This replaces the `utoipa-swagger-ui` crate,
/// which bundles swagger-ui as a build-time `.zip` and transitively
/// pulled in the `zip` crate with 7 CVEs. We get the same UX with
/// zero extra dependencies.
pub async fn docs() -> Html<&'static str> {
    Html(DOCS_HTML)
}

const DOCS_HTML: &str = r#"<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>Raetia API — Swagger UI</title>
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <link rel="stylesheet" href="https://cdn.jsdelivr.net/npm/swagger-ui-dist@5/swagger-ui.css">
  <style>body { margin: 0; } #swagger-ui { min-height: 100vh; }</style>
</head>
<body>
  <div id="swagger-ui"></div>
  <script src="https://cdn.jsdelivr.net/npm/swagger-ui-dist@5/swagger-ui-bundle.js" crossorigin></script>
  <script>
    window.addEventListener('load', function () {
      window.ui = SwaggerUIBundle({
        url: '/openapi.json',
        dom_id: '#swagger-ui',
        deepLinking: true,
        layout: 'BaseLayout'
      });
    });
  </script>
</body>
</html>"#;
