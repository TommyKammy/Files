//! Parallel chunked upload and download with per-chunk and full-file SHA-256 verification.

use crate::client::{CommitUploadResponse, InitUploadRequest, InitUploadResponse, SyncClient};
use crate::config::MAX_SYNC_FILE_BYTES;
use crate::manifest::{create_private_file, next_tmp_name};
use crate::paths::{
    conflict_copy_relative_path, ensure_parent_dirs_no_symlink, infer_mime_type,
    resolve_safe_local_path, sha256_bytes_hex, sha256_eq_ct, sha256_file_hex,
};
use crate::SyncError;
use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::Path;
use std::sync::Arc;
use tokio::sync::Semaphore;
use tokio::task::JoinSet;

pub enum UploadOutcome {
    Committed(CommitUploadResponse),
    AlreadySynced {
        file_id: String,
        version: String,
        sha256: String,
    },
    Conflict {
        file_id: String,
        current_version: String,
        current_sha256: Option<String>,
    },
}

pub struct UploadParams<'a> {
    pub folder_id: &'a str,
    pub relative_path: &'a str,
    pub local_path: &'a Path,
    pub expected_version: Option<&'a str>,
    pub expected_sha256: &'a str,
    pub total_size_bytes: u64,
    pub chunk_size_bytes: usize,
    pub concurrency: usize,
}

pub async fn upload_file_parallel(
    client: &SyncClient,
    params: UploadParams<'_>,
) -> Result<UploadOutcome, SyncError> {
    if params.total_size_bytes > MAX_SYNC_FILE_BYTES {
        return Err(SyncError::InvalidInput(format!(
            "file '{}' exceeds max sync size {MAX_SYNC_FILE_BYTES}",
            params.relative_path
        )));
    }
    let chunk_size = params.chunk_size_bytes;
    let chunk_count = if params.total_size_bytes == 0 {
        1usize
    } else {
        params.total_size_bytes.div_ceil(chunk_size as u64) as usize
    };

    let init = client
        .init_upload(&InitUploadRequest {
            folder_id: params.folder_id.to_string(),
            relative_path: params.relative_path.to_string(),
            mime_type: infer_mime_type(params.relative_path).to_string(),
            expected_version: params.expected_version.map(|s| s.to_string()),
            expected_sha256: params.expected_sha256.to_string(),
            total_size_bytes: params.total_size_bytes,
            chunk_size_bytes: chunk_size,
            chunk_count,
        })
        .await?;

    let (session_id, server_chunk_size, server_chunk_count) = match init {
        InitUploadResponse::AlreadySynced {
            file_id,
            version,
            sha256,
        } => {
            return Ok(UploadOutcome::AlreadySynced {
                file_id,
                version,
                sha256,
            });
        }
        InitUploadResponse::Conflict {
            file_id,
            current_version,
            current_sha256,
        } => {
            return Ok(UploadOutcome::Conflict {
                file_id,
                current_version,
                current_sha256,
            });
        }
        InitUploadResponse::Open {
            session_id,
            chunk_size_bytes,
            chunk_count,
            ..
        } => (session_id, chunk_size_bytes, chunk_count),
    };

    let sem = Arc::new(Semaphore::new(params.concurrency.max(1)));
    let mut set = JoinSet::new();
    let local_path = params.local_path.to_path_buf();

    for idx in 0..server_chunk_count {
        let permit = Arc::clone(&sem)
            .acquire_owned()
            .await
            .map_err(|_| SyncError::Protocol("upload semaphore closed".to_string()))?;
        let client_clone = client.clone();
        let session_id_clone = session_id.clone();
        let path_clone = local_path.clone();
        let total_size = params.total_size_bytes;

        set.spawn(async move {
            let _permit = permit;
            let offset = (idx as u64) * (server_chunk_size as u64);
            let len = if total_size == 0 {
                0usize
            } else {
                total_size
                    .saturating_sub(offset)
                    .min(server_chunk_size as u64) as usize
            };

            let chunk_bytes = tokio::task::spawn_blocking(move || -> Result<Vec<u8>, SyncError> {
                if len == 0 {
                    return Ok(Vec::new());
                }
                let mut f = File::open(&path_clone)
                    .map_err(|e| SyncError::Io(format!("failed to open upload file: {e}")))?;
                f.seek(SeekFrom::Start(offset))
                    .map_err(|e| SyncError::Io(format!("failed to seek upload file: {e}")))?;
                let mut buf = vec![0u8; len];
                f.read_exact(&mut buf)
                    .map_err(|e| SyncError::Io(format!("failed to read upload chunk: {e}")))?;
                Ok(buf)
            })
            .await
            .map_err(|e| SyncError::Protocol(format!("chunk read task panicked: {e}")))??;

            let chunk_sha = sha256_bytes_hex(&chunk_bytes);
            client_clone
                .upload_chunk(&session_id_clone, idx, &chunk_bytes, &chunk_sha)
                .await
        });
    }

    while let Some(res) = set.join_next().await {
        match res {
            Ok(Ok(())) => {}
            Ok(Err(err)) => {
                set.abort_all();
                return Err(err);
            }
            Err(join_err) => {
                set.abort_all();
                return Err(SyncError::Protocol(format!(
                    "upload worker failed: {join_err}"
                )));
            }
        }
    }

    match client.commit_upload(&session_id).await {
        Ok(committed) => Ok(UploadOutcome::Committed(committed)),
        Err(SyncError::Conflict {
            file_id,
            current_version,
            current_sha256,
            ..
        }) => {
            if let (Some(fid), Some(ver)) = (file_id, current_version) {
                Ok(UploadOutcome::Conflict {
                    file_id: fid,
                    current_version: ver,
                    current_sha256,
                })
            } else {
                Err(SyncError::Conflict {
                    status: 409,
                    message: "upload commit conflict".to_string(),
                    file_id: None,
                    current_version: None,
                    current_sha256,
                })
            }
        }
        Err(err) => Err(err),
    }
}

pub struct DownloadOutcome {
    pub preserved_conflict: bool,
}

pub struct DownloadParams<'a> {
    pub root_real: &'a Path,
    pub file_id: &'a str,
    pub relative_path: &'a str,
    pub expected_version: &'a str,
    pub expected_sha256: &'a str,
    pub expected_pre_download_sha256: Option<&'a str>,
    pub total_size_bytes: u64,
    pub chunk_size_bytes: usize,
    pub concurrency: usize,
}

pub async fn download_file_parallel(
    client: &SyncClient,
    params: DownloadParams<'_>,
) -> Result<DownloadOutcome, SyncError> {
    if params.total_size_bytes > MAX_SYNC_FILE_BYTES {
        return Err(SyncError::Integrity(format!(
            "remote file '{}' exceeds max sync size {MAX_SYNC_FILE_BYTES}",
            params.relative_path
        )));
    }
    let root_real = params.root_real.to_path_buf();
    let rel_path = params.relative_path.to_string();
    let target_path = resolve_safe_local_path(&root_real, &rel_path)?;
    ensure_parent_dirs_no_symlink(&root_real, &target_path)?;

    let tmp_path = root_real.join(next_tmp_name("dl"));
    let tmp_for_create = tmp_path.clone();
    let total_size = params.total_size_bytes;
    tokio::task::spawn_blocking(move || -> Result<(), SyncError> {
        let f = create_private_file(&tmp_for_create)?;
        if total_size > 0 {
            f.set_len(total_size)
                .map_err(|e| SyncError::Io(format!("failed to preallocate temp file: {e}")))?;
        }
        Ok(())
    })
    .await
    .map_err(|e| SyncError::Protocol(format!("temp create panicked: {e}")))??;

    let result = download_into_temp(client, &params, &tmp_path).await;
    if let Err(err) = result {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }

    let tmp_verify = tmp_path.clone();
    let expected_sha = params.expected_sha256.to_string();
    let verify_res = tokio::task::spawn_blocking(move || -> Result<(), SyncError> {
        let (actual_sha, actual_size) = sha256_file_hex(&tmp_verify)?;
        if actual_size != total_size {
            return Err(SyncError::Integrity(format!(
                "downloaded size mismatch: expected {total_size}, got {actual_size}"
            )));
        }
        if !sha256_eq_ct(&actual_sha, &expected_sha) {
            return Err(SyncError::Integrity(
                "downloaded full-file SHA-256 mismatch".to_string(),
            ));
        }
        let f = File::open(&tmp_verify)
            .map_err(|e| SyncError::Io(format!("failed to reopen temp file for fsync: {e}")))?;
        f.sync_all()
            .map_err(|e| SyncError::Io(format!("failed to fsync downloaded temp file: {e}")))?;
        Ok(())
    })
    .await
    .map_err(|e| SyncError::Protocol(format!("verify task panicked: {e}")))?;

    if let Err(err) = verify_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }

    // Re-check target immediately before replacement so edits written while chunks were
    // downloading are preserved as a conflict copy instead of being silently overwritten.
    let mut preserved_conflict = false;
    if target_path.exists() {
        let target_check = target_path.clone();
        let cur_sha_res = tokio::task::spawn_blocking(move || sha256_file_hex(&target_check)).await;
        let (cur_sha, _) = match cur_sha_res {
            Ok(Ok(pair)) => pair,
            Ok(Err(e)) => {
                let _ = fs::remove_file(&tmp_path);
                return Err(e);
            }
            Err(e) => {
                let _ = fs::remove_file(&tmp_path);
                return Err(SyncError::Protocol(format!(
                    "pre-rename hash panicked: {e}"
                )));
            }
        };
        let modified_during_download = match params.expected_pre_download_sha256 {
            Some(pre_sha) => {
                !sha256_eq_ct(&cur_sha, pre_sha) && !sha256_eq_ct(&cur_sha, params.expected_sha256)
            }
            None => !sha256_eq_ct(&cur_sha, params.expected_sha256),
        };
        if modified_during_download {
            let conflict_rel = match conflict_copy_relative_path(&rel_path, &cur_sha) {
                Ok(c) => c,
                Err(e) => {
                    let _ = fs::remove_file(&tmp_path);
                    return Err(e);
                }
            };
            let conflict_abs = match resolve_safe_local_path(&root_real, &conflict_rel) {
                Ok(p) => p,
                Err(e) => {
                    let _ = fs::remove_file(&tmp_path);
                    return Err(e);
                }
            };
            if !conflict_abs.exists() {
                if let Err(e) = fs::rename(&target_path, &conflict_abs) {
                    let _ = fs::remove_file(&tmp_path);
                    return Err(SyncError::Io(format!(
                        "failed to preserve mid-download conflict copy: {e}"
                    )));
                }
            }
            preserved_conflict = true;
        }
    }

    if let Err(e) = fs::rename(&tmp_path, &target_path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(SyncError::Io(format!(
            "failed to atomically move downloaded file into place: {e}"
        )));
    }
    Ok(DownloadOutcome { preserved_conflict })
}

async fn download_into_temp(
    client: &SyncClient,
    params: &DownloadParams<'_>,
    tmp_path: &Path,
) -> Result<(), SyncError> {
    let chunk_size = params.chunk_size_bytes;
    let total_size = params.total_size_bytes;
    let chunk_count = if total_size == 0 {
        1usize
    } else {
        total_size.div_ceil(chunk_size as u64) as usize
    };

    let sem = Arc::new(Semaphore::new(params.concurrency.max(1)));
    let mut set = JoinSet::new();

    for idx in 0..chunk_count {
        let permit = Arc::clone(&sem)
            .acquire_owned()
            .await
            .map_err(|_| SyncError::Protocol("download semaphore closed".to_string()))?;
        let client_clone = client.clone();
        let file_id = params.file_id.to_string();
        let expected_version = params.expected_version.to_string();
        let expected_file_sha = params.expected_sha256.to_string();
        let tmp_clone = tmp_path.to_path_buf();

        set.spawn(async move {
            let _permit = permit;
            let offset = (idx as u64) * (chunk_size as u64);
            let len = if total_size == 0 {
                0usize
            } else {
                total_size.saturating_sub(offset).min(chunk_size as u64) as usize
            };

            let dl = client_clone
                .download_chunk(&file_id, Some(&expected_version), offset, len)
                .await?;
            if dl.total_size_bytes != total_size {
                return Err(SyncError::Integrity(
                    "remote total size changed during download".to_string(),
                ));
            }
            if dl.file_version != expected_version {
                return Err(SyncError::Conflict {
                    status: 409,
                    message: "remote file version changed during download".to_string(),
                    file_id: Some(file_id),
                    current_version: Some(dl.file_version),
                    current_sha256: Some(dl.file_sha256),
                });
            }
            if !sha256_eq_ct(&dl.file_sha256, &expected_file_sha) {
                return Err(SyncError::Integrity(
                    "remote file SHA-256 header mismatch".to_string(),
                ));
            }
            if dl.bytes.len() != len {
                return Err(SyncError::Integrity(format!(
                    "chunk {idx} length mismatch: expected {len}, got {}",
                    dl.bytes.len()
                )));
            }
            let actual_chunk_sha = sha256_bytes_hex(&dl.bytes);
            if !sha256_eq_ct(&actual_chunk_sha, &dl.chunk_sha256) {
                return Err(SyncError::Integrity(format!(
                    "chunk {idx} SHA-256 verification failed"
                )));
            }

            if len > 0 {
                let bytes = dl.bytes;
                tokio::task::spawn_blocking(move || -> Result<(), SyncError> {
                    let mut f = fs::OpenOptions::new()
                        .write(true)
                        .open(&tmp_clone)
                        .map_err(|e| SyncError::Io(format!("failed to open temp file: {e}")))?;
                    f.seek(SeekFrom::Start(offset))
                        .map_err(|e| SyncError::Io(format!("failed to seek temp file: {e}")))?;
                    f.write_all(&bytes)
                        .map_err(|e| SyncError::Io(format!("failed to write temp chunk: {e}")))?;
                    Ok(())
                })
                .await
                .map_err(|e| SyncError::Protocol(format!("chunk write panicked: {e}")))??;
            }
            Ok(())
        });
    }

    while let Some(res) = set.join_next().await {
        match res {
            Ok(Ok(())) => {}
            Ok(Err(err)) => {
                set.abort_all();
                return Err(err);
            }
            Err(join_err) => {
                set.abort_all();
                return Err(SyncError::Protocol(format!(
                    "download worker failed: {join_err}"
                )));
            }
        }
    }
    Ok(())
}
