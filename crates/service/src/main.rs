//! Raetia Service entrypoint.
//!
//! Secrets and key management for application providers. MVP scaffold.
//!   - axum HTTP server
//!   - structured logging via tracing-subscriber
//!   - Postgres connection via sqlx
//!   - OpenBao client via vaultrs (added week 1)
//!   - KERI sidecar via gRPC/tonic (added week 5)

mod config;
mod error;
mod routes;

use axum::Router;
use std::net::SocketAddr;
use std::sync::Arc;
use tower_http::trace::TraceLayer;
use tracing::info;
use tracing_subscriber::EnvFilter;

#[derive(Clone)]
pub struct AppState {
    pub db: sqlx::PgPool,
    #[allow(dead_code)]
    pub config: Arc<config::Config>,
    // pub openbao: Arc<vaultrs::client::VaultClient>,  // enabled in week 1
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
        tracing_subscriber::fmt()
            .with_env_filter(filter)
            .init();
    }

    let cfg = Arc::new(config::Config::from_env()?);
    info!(bind = %cfg.bind_address, "starting Raetia service");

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

    let state = AppState {
        db,
        config: cfg.clone(),
    };

    let app = Router::new()
        .merge(routes::router(state.clone()))
        .layer(TraceLayer::new_for_http());

    let addr: SocketAddr = cfg.bind_address.parse()?;
    let listener = tokio::net::TcpListener::bind(addr).await?;
    info!(%addr, "Raetia listening");

    axum::serve(listener, app).await?;
    Ok(())
}
