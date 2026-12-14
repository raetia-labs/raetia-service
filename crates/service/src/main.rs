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
mod openbao;
mod routes;

use anyhow::Context;
use axum::{middleware, Router};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tower_http::{
    limit::RequestBodyLimitLayer, timeout::TimeoutLayer, trace::TraceLayer,
};
use tracing::info;
use tracing_subscriber::EnvFilter;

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
        tracing::warn!(
            "RAETIA_WRITE_KEY is not set — write endpoints will refuse ALL requests"
        );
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
    let opencorporates =
        Arc::new(OpenCorporatesClient::new(cfg.opencorporates_api_key.clone())?);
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

    let state = AppState {
        db,
        config: cfg.clone(),
        gleif,
        opencorporates,
        openbao,
    };

    let app = Router::new()
        .merge(routes::router(state.clone()))
        // Auth: require X-Raetia-Key on all mutating methods.
        .layer(middleware::from_fn_with_state(
            state.clone(),
            auth::require_write_key,
        ))
        // Safety defaults: body size and per-request timeout.
        .layer(RequestBodyLimitLayer::new(cfg.max_body_bytes))
        .layer(TimeoutLayer::new(Duration::from_secs(cfg.request_timeout_secs)))
        .layer(TraceLayer::new_for_http());

    let addr: SocketAddr = cfg.bind_address.parse()?;
    let listener = tokio::net::TcpListener::bind(addr).await?;
    info!(%addr, "Raetia listening");

    axum::serve(listener, app).await?;
    Ok(())
}
