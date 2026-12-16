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
    use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
    use std::os::unix::net::UnixStream as StdUnixStream;
    use tokio::net::UnixListener;

    match std::fs::symlink_metadata(socket_path) {
        Ok(meta) => {
            if !meta.file_type().is_socket() {
                return Err(io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    "refusing to overwrite non-socket entry at unix socket path",
                ));
            }
            match StdUnixStream::connect(socket_path) {
                Ok(_stream) => {
                    return Err(io::Error::new(
                        io::ErrorKind::AddrInUse,
                        "unix socket is already in use by an active listener",
                    ));
                }
                Err(err) if err.kind() == io::ErrorKind::ConnectionRefused => {
                    std::fs::remove_file(socket_path)?;
                }
                Err(err) => return Err(err),
            }
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => {}
        Err(err) => return Err(err),
    }

    let listener = UnixListener::bind(socket_path)?;
    std::fs::set_permissions(socket_path, std::fs::Permissions::from_mode(0o600))?;
    let bound_meta = std::fs::symlink_metadata(socket_path)?;
    let bound_id = (bound_meta.dev(), bound_meta.ino());

    let result = axum::serve(listener, app)
        .with_graceful_shutdown(shutdown)
        .await;

    if let Ok(current_meta) = std::fs::symlink_metadata(socket_path) {
        if current_meta.file_type().is_socket()
            && (current_meta.dev(), current_meta.ino()) == bound_id
        {
            let _ = std::fs::remove_file(socket_path);
        }
    }
    result
}
