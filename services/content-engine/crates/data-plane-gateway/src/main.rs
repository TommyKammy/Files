use files_data_plane_gateway::app::{build_gateway_router, GatewayState};
use files_data_plane_gateway::config::GatewayConfig;
use files_data_plane_gateway::object_store::FsObjectStore;
use files_data_plane_gateway::reauthz::HttpReauthzClient;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::TcpListener;
use tokio::sync::Semaphore;

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    #[cfg(unix)]
    let terminate = async {
        if let Ok(mut sig) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            sig.recv().await;
        }
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => {},
        _ = terminate => {},
    }
}

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .json()
        .init();

    let cfg = match GatewayConfig::from_env() {
        Ok(c) => c,
        Err(err) => {
            eprintln!("[files-data-plane-gateway] invalid config: {err}");
            std::process::exit(1);
        }
    };

    let object_store = match FsObjectStore::new(&cfg.object_store_dir) {
        Ok(s) => Arc::new(s),
        Err(err) => {
            eprintln!("[files-data-plane-gateway] invalid object store dir: {err}");
            std::process::exit(1);
        }
    };

    let reauthz = match HttpReauthzClient::new(
        &cfg.reauthz_url,
        cfg.internal_token.clone(),
        Duration::from_millis(cfg.reauthz_timeout_ms),
        cfg.allow_non_loopback,
    ) {
        Ok(c) => Arc::new(c),
        Err(err) => {
            eprintln!("[files-data-plane-gateway] invalid reauthz client config: {err}");
            std::process::exit(1);
        }
    };

    let state = GatewayState {
        ticket_secret: Arc::new(cfg.ticket_secret.into_bytes()),
        max_object_bytes: cfg.max_object_bytes,
        reauthz,
        object_store,
        concurrency: Arc::new(Semaphore::new(cfg.max_concurrency)),
    };

    let app = build_gateway_router(state);
    let listener = TcpListener::bind(cfg.bind_addr)
        .await
        .expect("bind data plane gateway listener");
    let local_addr = listener.local_addr().expect("read local addr");
    tracing::info!(bind_addr = %local_addr, "files-data-plane-gateway listening");

    axum::serve(listener, app)
        .with_graceful_shutdown(shutdown_signal())
        .await
        .expect("serve data plane gateway");
}
