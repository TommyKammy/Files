//! Bounded local filesystem object store with symlink-escape prevention.

use crate::{
    hex_lower, validate_object_key, BoxStoreFuture, ObjectStore, ObjectStoreError, ObjectStream,
    StoredObject, STREAM_CHANNEL_CAPACITY, STREAM_CHUNK_BYTES,
};
use sha2::{Digest, Sha256};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use tokio::sync::mpsc;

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

fn open_validated_file(
    root_dir: &Path,
    segments: &[String],
    max_bytes: u64,
) -> Result<(std::fs::File, u64), ObjectStoreError> {
    let mut candidate = root_dir.to_path_buf();
    for seg in segments {
        candidate.push(seg);
        let seg_meta = match std::fs::symlink_metadata(&candidate) {
            Ok(meta) => meta,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return Err(ObjectStoreError::NotFound);
            }
            Err(e) => return Err(ObjectStoreError::Io(e.to_string())),
        };
        if seg_meta.file_type().is_symlink() {
            return Err(ObjectStoreError::InvalidKey);
        }
    }

    let canonical = match std::fs::canonicalize(&candidate) {
        Ok(path) => path,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Err(ObjectStoreError::NotFound);
        }
        Err(e) => return Err(ObjectStoreError::Io(e.to_string())),
    };

    if !canonical.starts_with(root_dir) {
        return Err(ObjectStoreError::InvalidKey);
    }

    let pre_meta =
        std::fs::symlink_metadata(&canonical).map_err(|e| ObjectStoreError::Io(e.to_string()))?;
    if pre_meta.file_type().is_symlink() {
        return Err(ObjectStoreError::InvalidKey);
    }
    if !pre_meta.is_file() {
        return Err(ObjectStoreError::NotFound);
    }
    if pre_meta.len() > max_bytes {
        return Err(ObjectStoreError::TooLarge(max_bytes));
    }

    let file = std::fs::File::open(&canonical).map_err(|e| ObjectStoreError::Io(e.to_string()))?;
    let meta = file
        .metadata()
        .map_err(|e| ObjectStoreError::Io(e.to_string()))?;
    if !meta.is_file() {
        return Err(ObjectStoreError::NotFound);
    }
    if meta.len() > max_bytes {
        return Err(ObjectStoreError::TooLarge(max_bytes));
    }
    Ok((file, meta.len()))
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
                let (mut file, initial_len) = open_validated_file(&root_dir, &segments, max_bytes)?;
                let mut buf =
                    Vec::with_capacity(initial_len.min(STREAM_CHUNK_BYTES as u64) as usize);
                let mut chunk = vec![0u8; STREAM_CHUNK_BYTES];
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

                let sha256_hex = hex_lower(&hasher.finalize());
                let etag = Some(format!("\"{sha256_hex}\""));
                Ok(StoredObject {
                    bytes: buf,
                    sha256_hex,
                    size_bytes: total,
                    etag,
                })
            })
            .await
            .map_err(|e| ObjectStoreError::Io(e.to_string()))?
        })
    }

    fn open_object_stream<'a>(
        &'a self,
        object_key: &'a str,
        max_bytes: u64,
        cancel: Option<Arc<AtomicBool>>,
    ) -> BoxStoreFuture<'a, Result<ObjectStream, ObjectStoreError>> {
        Box::pin(async move {
            if cancel.as_ref().is_some_and(|c| c.load(Ordering::Relaxed)) {
                return Err(ObjectStoreError::Cancelled);
            }

            let segments: Vec<String> = validate_object_key(object_key)?
                .into_iter()
                .map(|s| s.to_string())
                .collect();
            let root_dir = self.root_dir.clone();

            let (mut file, _len) = tokio::task::spawn_blocking(move || {
                open_validated_file(&root_dir, &segments, max_bytes)
            })
            .await
            .map_err(|e| ObjectStoreError::Io(e.to_string()))??;

            let (tx, rx) = mpsc::channel(STREAM_CHANNEL_CAPACITY);
            let task = tokio::task::spawn_blocking(move || {
                let mut chunk = vec![0u8; STREAM_CHUNK_BYTES];
                let mut total: u64 = 0;

                loop {
                    if cancel.as_ref().is_some_and(|c| c.load(Ordering::Relaxed)) {
                        let _ = tx.blocking_send(Err(ObjectStoreError::Cancelled));
                        break;
                    }
                    match file.read(&mut chunk) {
                        Ok(0) => break,
                        Ok(n) => {
                            total = match total.checked_add(n as u64) {
                                Some(v) if v <= max_bytes => v,
                                _ => {
                                    let _ = tx
                                        .blocking_send(Err(ObjectStoreError::TooLarge(max_bytes)));
                                    break;
                                }
                            };
                            if tx.blocking_send(Ok(chunk[..n].to_vec())).is_err() {
                                break;
                            }
                        }
                        Err(e) => {
                            let _ = tx.blocking_send(Err(ObjectStoreError::Io(e.to_string())));
                            break;
                        }
                    }
                }
            });

            Ok(ObjectStream::new(rx, Some(task)))
        })
    }
}
