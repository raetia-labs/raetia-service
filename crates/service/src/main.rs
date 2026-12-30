//! Raetia Service entrypoint.
//!
//! Secrets and key management for application providers. MVP scaffold.
//!   - axum HTTP server
//!   - structured logging via tracing-subscriber
//!   - Postgres connection via sqlx
//!   - GLEIF public LEI lookup (identity binding, Phase A)
//!   - OpenCorporates P-LEI binding (identity binding, Phase A)
//!   - OpenBao transit engine for Ed25519 custody (Phase A)
//!   - KERI sidecar via gRPC/tonic (Phase A+/B)

mod auth;
mod config;
mod error;
mod identity;
mod openapi;
mod openbao;
mod pki;
mod routes;

use anyhow::Context;
use axum::{middleware, Router};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tower_http::{limit::RequestBodyLimitLayer, timeout::TimeoutLayer, trace::TraceLayer};
use tracing::info;
use tracing_subscriber::EnvFilter;

use axum::routing::get;

use crate::identity::gleif::GleifClient;
use crate::identity::opencorporates::OpenCorporatesClient;
use crate::openbao::OpenBao;

#[derive(Clone)]
pub struct AppState {
    pub db: sqlx::PgPool,
    pub config: Arc<config::Config>,
    pub gleif: Arc<GleifClient>,
    pub opencorporates: Arc<OpenCorporatesClient>,
    pub openbao: Arc<OpenBao>,
    /// Raetia Root CA loaded at startup from `config.ca_cert_path`.
    /// `None` if the file was missing or unparseable — the service still
    /// boots (verify and sign don't need it), but
    /// `GET /.well-known/raetia-ca-root.pem` will return 503 until the
    /// CA file is available and the service is restarted.
    pub ca: Option<Arc<crate::pki::RaetiaCa>>,
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    // Load .env if present (dev convenience; production uses real env vars)
    let _ = dotenvy::dotenv();

    // Structured logging — JSON in prod, pretty in dev
    let filter = EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| EnvFilter::new("raetia_service=debug,tower_http=info,sqlx=warn"));

    if std::env::var("LOG_FORMAT").as_deref() == Ok("json") {
        tracing_subscriber::fmt()
            .json()
            .with_env_filter(filter)
            .init();
    } else {
        tracing_subscriber::fmt().with_env_filter(filter).init();
    }

    let cfg = Arc::new(config::Config::from_env()?);
    info!(bind = %cfg.bind_address, "starting Raetia service");

    if cfg.write_key.is_none() {
        tracing::warn!("RAETIA_WRITE_KEY is not set — write endpoints will refuse ALL requests");
    }

    // Postgres pool
    let db = sqlx::postgres::PgPoolOptions::new()
        .max_connections(cfg.db_max_connections)
        .acquire_timeout(std::time::Duration::from_secs(5))
        .connect(&cfg.database_url)
        .await?;
    info!("database connected");

    // Run migrations automatically on startup (dev / small-deploy convenience)
    sqlx::migrate!("./migrations").run(&db).await?;
    info!("migrations applied");

    // Identity clients (shared, connection-pooled).
    let gleif = Arc::new(GleifClient::new()?);
    let opencorporates = Arc::new(OpenCorporatesClient::new(
        cfg.opencorporates_api_key.clone(),
    )?);
    info!("identity clients ready");

    // OpenBao client + transit engine mount.
    let bao_token = cfg
        .openbao_token
        .clone()
        .context("OPENBAO_TOKEN is required")?;
    let openbao = OpenBao::new(&cfg.openbao_url, &bao_token)?;
    openbao
        .ensure_transit_mounted()
        .await
        .context("could not mount OpenBao transit engine")?;
    info!("openbao transit engine ready");

    // Keep the service's OpenBao token alive forever. The token is minted
    // `-period=72h` by `openbao-provision.sh`, and each `renew-self` call
    // resets that clock; this loop fires every 6h, well inside the period.
    // Zero manual rotation under normal operation — if an operator ever
    // sees `openbao token renewal FAILED` in the logs they have ~66h to
    // act before signing starts failing.
    openbao.clone().spawn_renew_loop();
    info!("openbao token renewal loop started (every 6h)");

    // Raetia Root CA — the trust anchor served at
    // /.well-known/raetia-ca-root.pem. Non-fatal if missing: the service
    // still runs for signing/verification; the well-known endpoint 503s
    // until the CA file is in place.
    let ca = match crate::pki::RaetiaCa::load_from_file(std::path::Path::new(&cfg.ca_cert_path)) {
        Ok(ca) => {
            info!(
                path = %cfg.ca_cert_path,
                fingerprint = %ca.fingerprint_sha256(),
                "Raetia Root CA loaded"
            );
            Some(Arc::new(ca))
        }
        Err(e) => {
            tracing::warn!(
                path = %cfg.ca_cert_path,
                error = %e,
                "Raetia Root CA not loaded; /.well-known/raetia-ca-root.pem will 503"
            );
            None
        }
    };

    let state = AppState {
        db,
        config: cfg.clone(),
        gleif,
        opencorporates,
        openbao,
        ca,
    };

    // One-time backfill: for any tenant that lacks a legal_name (because it
    // was created before the 0002 migration), re-fetch its GLEIF record and
    // populate. Non-fatal: logs and moves on if the lookup fails so a cold
    // Postgres doesn't hold up startup.
    backfill_legal_names(&state).await;
    backfill_tenant_certs(&state).await;

    // OpenAPI spec + hand-written Swagger UI page (Phase C·P1). Two
    // public, unauthenticated routes:
    //   - GET /openapi.json  — serialised OpenAPI 3.1 document
    //   - GET /docs          — 15-line HTML that loads swagger-ui-dist
    //                          from cdn.jsdelivr.net, pointed at
    //                          /openapi.json. Chosen over
    //                          utoipa-swagger-ui to avoid its
    //                          bundled-zip dependency (7 CVEs).
    let openapi_router = Router::new()
        .route("/openapi.json", get(openapi::openapi_json))
        .route("/docs", get(openapi::docs));

    let app = Router::new()
        .merge(routes::router(state.clone()))
        // Auth: require X-Raetia-Key on all mutating methods.
        .layer(middleware::from_fn_with_state(
            state.clone(),
            auth::require_write_key,
        ))
        // Public, unauthenticated OpenAPI + /docs. Merged AFTER the
        // auth layer so these routes do not inherit the middleware.
        .merge(openapi_router)
        // Safety defaults: body size and per-request timeout.
        // `with_status_code` lets us return a standards-compliant 504 on
        // server-side timeout (rather than the default 408, which is for
        // *client*-side slow send). 408 vs 504 matters when a caller is
        // debugging a stuck upstream like GLEIF or OpenCorporates.
        .layer(RequestBodyLimitLayer::new(cfg.max_body_bytes))
        .layer(TimeoutLayer::with_status_code(
            axum::http::StatusCode::GATEWAY_TIMEOUT,
            Duration::from_secs(cfg.request_timeout_secs),
        ))
        .layer(TraceLayer::new_for_http());

    let addr: SocketAddr = cfg.bind_address.parse()?;
    let listener = tokio::net::TcpListener::bind(addr).await?;
    info!(%addr, "Raetia listening");

    axum::serve(listener, app).await?;
    Ok(())
}

/// Fills `legal_name` for any tenant row where it is empty by looking up
/// the GLEIF record. Runs once at startup. Failures are logged and skipped
/// so a flaky GLEIF cannot stop the service from booting.
async fn backfill_legal_names(state: &AppState) {
    let candidates: Result<Vec<(uuid::Uuid, String)>, _> = sqlx::query_as(
        "SELECT tenant_id, v_lei FROM tenants
         WHERE (legal_name IS NULL OR legal_name = '') AND v_lei IS NOT NULL",
    )
    .fetch_all(&state.db)
    .await;

    let rows = match candidates {
        Ok(r) => r,
        Err(e) => {
            tracing::warn!(error = ?e, "legal_name backfill query failed; skipping");
            return;
        }
    };

    if rows.is_empty() {
        tracing::info!("legal_name backfill: nothing to do");
        return;
    }
    tracing::info!(count = rows.len(), "legal_name backfill: starting");

    for (tenant_id, lei) in rows {
        match state.gleif.lookup(&lei).await {
            Ok(rec) => {
                if let Err(e) =
                    sqlx::query("UPDATE tenants SET legal_name = $1 WHERE tenant_id = $2")
                        .bind(&rec.legal_name)
                        .bind(tenant_id)
                        .execute(&state.db)
                        .await
                {
                    tracing::warn!(%tenant_id, lei = %lei, error = ?e, "legal_name backfill UPDATE failed");
                } else {
                    tracing::info!(%tenant_id, lei = %lei, legal_name = %rec.legal_name, "legal_name backfilled");
                }
            }
            Err(e) => {
                tracing::warn!(%tenant_id, lei = %lei, error = ?e, "GLEIF lookup failed during backfill; leaving legal_name empty");
            }
        }
    }
}

/// Issues a cert for every key where cert_pem is NULL, via OpenBao PKI.
/// Non-fatal end-to-end: any one key's failure is logged + skipped. Runs
/// once per service start.
///
/// Expected to be a no-op on every boot except the first one after
/// Stage 8C ships (and after a fresh tenant/key was created before
/// OpenBao PKI was configured).
async fn backfill_tenant_certs(state: &AppState) {
    use base64::{engine::general_purpose::STANDARD as B64, Engine as _};

    #[derive(sqlx::FromRow)]
    struct Row {
        key_id: uuid::Uuid,
        tenant_id: uuid::Uuid,
        openbao_ref: String,
        public_jwk: serde_json::Value,
    }

    let candidates: Result<Vec<Row>, _> = sqlx::query_as(
        "SELECT key_id, tenant_id, openbao_ref, public_jwk FROM keys
         WHERE cert_pem IS NULL
           AND status = 'active'
           AND public_jwk IS NOT NULL",
    )
    .fetch_all(&state.db)
    .await;

    let rows = match candidates {
        Ok(r) => r,
        Err(e) => {
            tracing::warn!(error = ?e, "cert backfill query failed; skipping");
            return;
        }
    };

    if rows.is_empty() {
        tracing::info!("cert backfill: nothing to do");
        return;
    }
    tracing::info!(count = rows.len(), "cert backfill: starting");

    for r in rows {
        // Pull the tenant identity + the Ed25519 pubkey (base64 "x" in the JWK).
        let tenant_info: Result<(String, Option<String>, serde_json::Value), _> =
            sqlx::query_as("SELECT legal_name, v_lei, metadata FROM tenants WHERE tenant_id = $1")
                .bind(r.tenant_id)
                .fetch_one(&state.db)
                .await;
        let (legal_name, v_lei, metadata) = match tenant_info {
            Ok(t) => t,
            Err(e) => {
                tracing::warn!(key_id = %r.key_id, error = ?e, "cert backfill tenant fetch failed; skipping");
                continue;
            }
        };
        if legal_name.is_empty() {
            tracing::warn!(key_id = %r.key_id, "cert backfill: tenant has no legal_name — skipping");
            continue;
        }
        let country = metadata
            .get("gleif")
            .and_then(|g| g.get("country"))
            .and_then(|c| c.as_str())
            .map(|s| s.to_string())
            .unwrap_or_else(|| "CH".into());

        let pk_b64 = r.public_jwk.get("x").and_then(|v| v.as_str()).unwrap_or("");
        let pk_bytes = match B64.decode(pk_b64) {
            Ok(b) => b,
            Err(e) => {
                tracing::warn!(key_id = %r.key_id, error = %e, "cert backfill pubkey decode failed; skipping");
                continue;
            }
        };
        let pk: [u8; 32] = match pk_bytes.as_slice().try_into() {
            Ok(p) => p,
            Err(_) => {
                tracing::warn!(key_id = %r.key_id, len = pk_bytes.len(), "cert backfill: pubkey not 32 bytes; skipping");
                continue;
            }
        };

        // OpenBao transit key name lives at the tail of openbao_ref
        // ("transit/keys/<name>"); fall back to deriving it if the prefix drifts.
        let bao_name = r
            .openbao_ref
            .strip_prefix("transit/keys/")
            .map(String::from)
            .unwrap_or_else(|| crate::openbao::key_name(r.tenant_id, r.key_id));

        let identity = crate::pki::TenantCsrIdentity {
            legal_name,
            country,
            lei: v_lei,
            ed25519_public_key: pk,
        };

        let cert = match crate::pki::issue_cert_for_key(&state.openbao, &identity, &bao_name).await
        {
            Ok(c) => c,
            Err(e) => {
                tracing::warn!(key_id = %r.key_id, error = %e, "cert backfill issuance failed; skipping");
                continue;
            }
        };

        if let Err(e) = sqlx::query(
            "UPDATE keys
             SET cert_pem = $1, cert_der = $2, cert_serial_hex = $3,
                 cert_not_before = $4, cert_not_after = $5,
                 cert_issuer_kind = 'raetia-root'
             WHERE key_id = $6",
        )
        .bind(&cert.pem)
        .bind(&cert.der)
        .bind(&cert.serial_hex)
        .bind(cert.not_before)
        .bind(cert.not_after)
        .bind(r.key_id)
        .execute(&state.db)
        .await
        {
            tracing::warn!(key_id = %r.key_id, error = ?e, "cert backfill UPDATE failed");
        } else {
            tracing::info!(key_id = %r.key_id, serial = %cert.serial_hex, "cert backfilled");
        }
    }
}
