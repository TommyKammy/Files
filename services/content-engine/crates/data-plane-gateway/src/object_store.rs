//! Bounded object store reader with strict traversal & symlink-escape guards.

use sha2::{Digest, Sha256};
use std::future::Future;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use thiserror::Error;

pub const MAX_OBJECT_KEY_BYTES: usize = 1024;
const READ_CHUNK_BYTES: usize = 64 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredObject {
    pub bytes: Vec<u8>,
    pub sha256_hex: String,
    pub size_bytes: u64,
}

#[derive(Debug, Error)]
pub enum ObjectStoreError {
    #[error("invalid object key")]
    InvalidKey,
    #[error("object not found")]
    NotFound,
    #[error("object exceeds maximum allowed size ({0} bytes)")]
    TooLarge(u64),
    #[error("object store I/O error: {0}")]
    Io(String),
}

pub type BoxStoreFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

pub trait ObjectStore: Send + Sync {
    fn read_object<'a>(
        &'a self,
        object_key: &'a str,
        max_bytes: u64,
    ) -> BoxStoreFuture<'a, Result<StoredObject, ObjectStoreError>>;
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

#[derive(Debug, Clone)]
pub struct FsObjectStore {
    root_dir: PathBuf,
}

impl FsObjectStore {
    pub fn new(root_dir: impl AsRef<Path>) -> Result<Self, ObjectStoreError> {
        let canonical = std::fs::canonicalize(root_dir.as_ref())
            .map_err(|e| ObjectStoreError::Io(e.to_string()))?;
        if !canonical.is_dir() {
            return Err(ObjectStoreError::Io(
                "object store root path is not a directory".to_string(),
            ));
        }
        Ok(Self {
            root_dir: canonical,
        })
    }

    pub fn root_dir(&self) -> &Path {
        &self.root_dir
    }
}

fn hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

impl ObjectStore for FsObjectStore {
    fn read_object<'a>(
        &'a self,
        object_key: &'a str,
        max_bytes: u64,
    ) -> BoxStoreFuture<'a, Result<StoredObject, ObjectStoreError>> {
        Box::pin(async move {
            let segments: Vec<String> = validate_object_key(object_key)?
                .into_iter()
                .map(|s| s.to_string())
                .collect();
            let root_dir = self.root_dir.clone();

            tokio::task::spawn_blocking(move || {
                let mut candidate = root_dir.clone();
                for seg in segments {
                    candidate.push(seg);
                }

                let canonical = match std::fs::canonicalize(&candidate) {
                    Ok(path) => path,
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                        return Err(ObjectStoreError::NotFound);
                    }
                    Err(e) => return Err(ObjectStoreError::Io(e.to_string())),
                };

                if !canonical.starts_with(&root_dir) {
                    return Err(ObjectStoreError::InvalidKey);
                }

                let meta = std::fs::metadata(&canonical)
                    .map_err(|e| ObjectStoreError::Io(e.to_string()))?;
                if !meta.is_file() {
                    return Err(ObjectStoreError::NotFound);
                }
                if meta.len() > max_bytes {
                    return Err(ObjectStoreError::TooLarge(max_bytes));
                }

                let mut file = std::fs::File::open(&canonical)
                    .map_err(|e| ObjectStoreError::Io(e.to_string()))?;
                let mut buf = Vec::with_capacity(meta.len().min(READ_CHUNK_BYTES as u64) as usize);
                let mut chunk = vec![0u8; READ_CHUNK_BYTES];
                let mut hasher = Sha256::new();
                let mut total: u64 = 0;

                loop {
                    let n = file
                        .read(&mut chunk)
                        .map_err(|e| ObjectStoreError::Io(e.to_string()))?;
                    if n == 0 {
                        break;
                    }
                    total = total
                        .checked_add(n as u64)
                        .ok_or(ObjectStoreError::TooLarge(max_bytes))?;
                    if total > max_bytes {
                        return Err(ObjectStoreError::TooLarge(max_bytes));
                    }
                    hasher.update(&chunk[..n]);
                    buf.extend_from_slice(&chunk[..n]);
                }

                Ok(StoredObject {
                    bytes: buf,
                    sha256_hex: hex_lower(&hasher.finalize()),
                    size_bytes: total,
                })
            })
            .await
            .map_err(|e| ObjectStoreError::Io(e.to_string()))?
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn reads_valid_object_and_blocks_traversal_symlink_and_oversize() {
        let dir = tempfile::tempdir().expect("tempdir");
        let outside = tempfile::tempdir().expect("outside");
        let store = FsObjectStore::new(dir.path()).expect("store");

        let obj_dir = dir.path().join("tenants/t1/files");
        std::fs::create_dir_all(&obj_dir).unwrap();
        let file_path = obj_dir.join("doc.txt");
        std::fs::write(&file_path, b"hello gateway").unwrap();

        let obj = store
            .read_object("tenants/t1/files/doc.txt", 1024)
            .await
            .expect("read");
        assert_eq!(obj.bytes, b"hello gateway");
        assert_eq!(obj.size_bytes, 13);
        assert_eq!(obj.sha256_hex.len(), 64);

        // Oversize rejected before returning bytes
        assert!(matches!(
            store.read_object("tenants/t1/files/doc.txt", 5).await,
            Err(ObjectStoreError::TooLarge(5))
        ));

        // Traversal keys rejected
        for bad in [
            "",
            "/etc/passwd",
            "../secret",
            "tenants/../secret",
            "tenants\\t1\\doc.txt",
            "tenants/t1/./doc.txt",
            "tenants/t1/bad\0key",
        ] {
            assert!(
                matches!(
                    store.read_object(bad, 1024).await,
                    Err(ObjectStoreError::InvalidKey)
                ),
                "expected InvalidKey for {bad:?}"
            );
        }

        // Symlink escape rejected
        #[cfg(unix)]
        {
            let secret_path = outside.path().join("secret.txt");
            std::fs::write(&secret_path, b"top-secret").unwrap();
            let link_path = dir.path().join("tenants/t1/escape.txt");
            std::os::unix::fs::symlink(&secret_path, &link_path).unwrap();
            assert!(matches!(
                store.read_object("tenants/t1/escape.txt", 1024).await,
                Err(ObjectStoreError::InvalidKey)
            ));
        }
    }
}
