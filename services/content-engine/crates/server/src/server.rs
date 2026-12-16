use axum::Router;
use std::future::Future;
use std::io;
use std::path::Path;
use tokio::net::TcpListener;

pub async fn serve_tcp<F>(listener: TcpListener, app: Router, shutdown: F) -> io::Result<()>
where
    F: Future<Output = ()> + Send + 'static,
{
    axum::serve(listener, app)
        .with_graceful_shutdown(shutdown)
        .await
}

#[cfg(unix)]
pub async fn serve_unix<F>(socket_path: &Path, app: Router, shutdown: F) -> io::Result<()>
where
    F: Future<Output = ()> + Send + 'static,
{
    use std::os::unix::fs::PermissionsExt;
    use tokio::net::UnixListener;

    match std::fs::remove_file(socket_path) {
        Ok(()) => {}
        Err(err) if err.kind() == io::ErrorKind::NotFound => {}
        Err(err) => return Err(err),
    }

    let listener = UnixListener::bind(socket_path)?;
    std::fs::set_permissions(socket_path, std::fs::Permissions::from_mode(0o600))?;

    let result = axum::serve(listener, app)
        .with_graceful_shutdown(shutdown)
        .await;

    let _ = std::fs::remove_file(socket_path);
    result
}
