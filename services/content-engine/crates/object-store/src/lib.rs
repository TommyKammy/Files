//! Shared bounded object store abstractions (local FS & SigV4 S3/R2 HTTP/1.1 streaming)
//! with strict traversal, symlink-escape, and tenant-prefix guards.

pub mod fs;
pub mod s3;
pub mod sigv4;

pub use fs::FsObjectStore;
pub use s3::{S3Config, S3ObjectStore};

use std::future::Future;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::atomic::AtomicBool;
use std::sync::Arc;
use thiserror::Error;
use tokio::sync::mpsc;

pub const MAX_OBJECT_KEY_BYTES: usize = 1024;
pub const STREAM_CHUNK_BYTES: usize = 64 * 1024;
pub const STREAM_CHANNEL_CAPACITY: usize = 4;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredObject {
    pub bytes: Vec<u8>,
    pub sha256_hex: String,
    pub size_bytes: u64,
    pub etag: Option<String>,
}

#[derive(Debug, Error)]
pub enum ObjectStoreError {
    #[error("invalid object key")]
    InvalidKey,
    #[error("object key does not belong to tenant")]
    TenantMismatch,
    #[error("object not found")]
    NotFound,
    #[error("object exceeds maximum allowed size ({0} bytes)")]
    TooLarge(u64),
    #[error("object read cancelled")]
    Cancelled,
    #[error("object store access denied")]
    AccessDenied,
    #[error("object store I/O error: {0}")]
    Io(String),
}

pub type BoxStoreFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Incremental bounded stream of object bytes (`<= 64 KiB` chunks).
pub struct ObjectStream {
    rx: mpsc::Receiver<Result<Vec<u8>, ObjectStoreError>>,
    etag: Option<String>,
    _task: Option<tokio::task::JoinHandle<()>>,
}

impl ObjectStream {
    pub fn new(
        rx: mpsc::Receiver<Result<Vec<u8>, ObjectStoreError>>,
        task: Option<tokio::task::JoinHandle<()>>,
    ) -> Self {
        Self {
            rx,
            etag: None,
            _task: task,
        }
    }

    pub fn with_etag(mut self, etag: Option<String>) -> Self {
        self.etag = etag;
        self
    }

    pub fn etag(&self) -> Option<&str> {
        self.etag.as_deref()
    }

    pub async fn next_chunk(&mut self) -> Option<Result<Vec<u8>, ObjectStoreError>> {
        self.rx.recv().await
    }

    pub fn blocking_recv(&mut self) -> Option<Result<Vec<u8>, ObjectStoreError>> {
        self.rx.blocking_recv()
    }
}

impl Drop for ObjectStream {
    fn drop(&mut self) {
        self.rx.close();
        if let Some(handle) = self._task.take() {
            handle.abort();
        }
    }
}

pub trait ObjectStore: Send + Sync {
    fn read_object<'a>(
        &'a self,
        object_key: &'a str,
        max_bytes: u64,
    ) -> BoxStoreFuture<'a, Result<StoredObject, ObjectStoreError>>;

    fn open_object_stream<'a>(
        &'a self,
        object_key: &'a str,
        max_bytes: u64,
        cancel: Option<Arc<AtomicBool>>,
    ) -> BoxStoreFuture<'a, Result<ObjectStream, ObjectStoreError>>;
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ObjectStoreBackendConfig {
    Fs { root_dir: PathBuf },
    S3(S3Config),
}

pub fn build_object_store(
    config: &ObjectStoreBackendConfig,
) -> Result<Arc<dyn ObjectStore>, ObjectStoreError> {
    match config {
        ObjectStoreBackendConfig::Fs { root_dir } => Ok(Arc::new(FsObjectStore::new(root_dir)?)),
        ObjectStoreBackendConfig::S3(s3_cfg) => Ok(Arc::new(S3ObjectStore::new(s3_cfg.clone())?)),
    }
}

pub fn hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

pub fn validate_object_key(object_key: &str) -> Result<Vec<&str>, ObjectStoreError> {
    if object_key.is_empty() || object_key.len() > MAX_OBJECT_KEY_BYTES {
        return Err(ObjectStoreError::InvalidKey);
    }
    if object_key.starts_with('/')
        || object_key.contains('\\')
        || object_key.bytes().any(|b| b < 0x20 || b == 0x7f)
    {
        return Err(ObjectStoreError::InvalidKey);
    }
    let mut segments = Vec::new();
    for seg in object_key.split('/') {
        if seg.is_empty() || seg == "." || seg == ".." {
            return Err(ObjectStoreError::InvalidKey);
        }
        segments.push(seg);
    }
    Ok(segments)
}

/// Validates an object key AND enforces tenant prefix ownership (`SEC-01`).
/// Accepts either `tenants/<tenant_id>/...` or `<tenant_id>/...`.
/// Blocks cross-tenant keys and internal `_chunks/...` staging keys.
pub fn validate_tenant_object_key<'a>(
    tenant_id: &str,
    object_key: &'a str,
) -> Result<Vec<&'a str>, ObjectStoreError> {
    if tenant_id.is_empty()
        || tenant_id == "."
        || tenant_id == ".."
        || tenant_id.eq_ignore_ascii_case("tenants")
        || tenant_id.eq_ignore_ascii_case("_chunks")
        || tenant_id.contains('/')
        || tenant_id.contains('\\')
        || tenant_id.bytes().any(|b| b <= 0x20 || b == 0x7f)
    {
        return Err(ObjectStoreError::TenantMismatch);
    }

    let segments = validate_object_key(object_key)?;
    if segments[0].eq_ignore_ascii_case("_chunks") {
        return Err(ObjectStoreError::TenantMismatch);
    }
    let is_tenants_prefixed =
        segments.len() >= 3 && segments[0] == "tenants" && segments[1] == tenant_id;
    let is_direct_prefixed = segments.len() >= 2
        && !segments[0].eq_ignore_ascii_case("tenants")
        && segments[0] == tenant_id;

    if !is_tenants_prefixed && !is_direct_prefixed {
        return Err(ObjectStoreError::TenantMismatch);
    }

    Ok(segments)
}
