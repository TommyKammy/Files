use files_content_engine_server::app::{build_router, AppState};
use files_content_engine_server::config::{BindTarget, ServerConfig};
use files_content_engine_server::server::serve_tcp;
use files_object_store::build_object_store;
use std::process::ExitCode;
use tokio::net::TcpListener;
use tracing_subscriber::EnvFilter;

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };

    #[cfg(unix)]
    let terminate = async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut sig) => {
                sig.recv().await;
            }
            Err(_) => std::future::pending::<()>().await,
        }
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        () = ctrl_c => {},
        () = terminate => {},
    }
}

#[tokio::main]
async fn main() -> ExitCode {
    tracing_subscriber::fmt()
        .json()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .init();

    let config = match ServerConfig::from_env() {
        Ok(cfg) => cfg,
        Err(err) => {
            tracing::error!(error = %err, "invalid content-engine configuration");
            return ExitCode::from(2);
        }
    };

    let bind_target = config.bind.clone();
    let app_state = match config.object_store {
        Some(ref store_cfg) => match build_object_store(store_cfg) {
            Ok(store) => AppState::with_object_store(config, store),
            Err(err) => {
                tracing::error!(error = %err, "failed to initialize content-engine object store");
                return ExitCode::from(2);
            }
        },
        None => AppState::new(config),
    };
    let app = build_router(app_state);

    let serve_result = match bind_target {
        BindTarget::Tcp(addr) => match TcpListener::bind(addr).await {
            Ok(listener) => {
                tracing::info!(%addr, "files-content-engine listening over TCP");
                serve_tcp(listener, app, shutdown_signal()).await
            }
            Err(err) => Err(err),
        },
        BindTarget::UnixSocket(path) => {
            #[cfg(unix)]
            {
                tracing::info!(socket = %path.display(), "files-content-engine listening over UDS");
                files_content_engine_server::server::serve_unix(&path, app, shutdown_signal()).await
            }
            #[cfg(not(unix))]
            {
                let _ = path;
                Err(std::io::Error::new(
                    std::io::ErrorKind::Unsupported,
                    "unix domain sockets are not supported on this platform",
                ))
            }
        }
    };

    if let Err(err) = serve_result {
        tracing::error!(error = %err, "files-content-engine server failed");
        return ExitCode::from(1);
    }

    ExitCode::SUCCESS
}
