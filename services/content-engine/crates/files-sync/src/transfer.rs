//! Parallel chunked upload and download with per-chunk and full-file SHA-256 verification.

use crate::client::{CommitUploadResponse, InitUploadRequest, InitUploadResponse, SyncClient};
use crate::config::{effective_upload_chunk_size, MAX_SYNC_FILE_BYTES};
use crate::manifest::{
    create_private_file, file_mtime_ms, metadata_mtime_ms, next_tmp_name, non_racy_mtime_ms,
};
use crate::paths::{
    ensure_parent_dirs_no_symlink, infer_mime_type, preserve_local_conflict_copy,
    resolve_safe_local_path, sha256_bytes_hex, sha256_eq_ct, sha256_file_hex,
};
use crate::SyncError;
use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::sync::watch;
use tokio::task::JoinSet;

fn is_shutdown(shutdown_rx: &Option<watch::Receiver<bool>>) -> bool {
    shutdown_rx.as_ref().is_some_and(|rx| *rx.borrow())
}

async fn run_cancellable<F, T>(
    shutdown_rx: &mut Option<watch::Receiver<bool>>,
    fut: F,
) -> Result<T, SyncError>
where
    F: std::future::Future<Output = Result<T, SyncError>>,
{
    let Some(rx) = shutdown_rx.as_mut() else {
        return fut.await;
    };
    if *rx.borrow() {
        return Err(SyncError::Cancelled);
    }
    tokio::pin!(fut);
    loop {
        tokio::select! {
            biased;
            changed = rx.changed() => {
                if changed.is_err() || *rx.borrow() {
                    return Err(SyncError::Cancelled);
                }
            }
            out = &mut fut => return out,
        }
    }
}

async fn join_next_cancellable(
    set: &mut JoinSet<Result<(), SyncError>>,
    shutdown_rx: &mut Option<watch::Receiver<bool>>,
    worker_label: &str,
) -> Result<(), SyncError> {
    let Some(rx) = shutdown_rx.as_mut() else {
        if let Some(res) = set.join_next().await {
            return match res {
                Ok(Ok(())) => Ok(()),
                Ok(Err(err)) => {
                    set.abort_all();
                    Err(err)
                }
                Err(join_err) => {
                    set.abort_all();
                    Err(SyncError::Protocol(format!(
                        "{worker_label} failed: {join_err}"
                    )))
                }
            };
        }
        return Ok(());
    };
    if *rx.borrow() {
        set.abort_all();
        return Err(SyncError::Cancelled);
    }
    loop {
        tokio::select! {
            biased;
            changed = rx.changed() => {
                if changed.is_err() || *rx.borrow() {
                    set.abort_all();
                    return Err(SyncError::Cancelled);
                }
            }
            maybe_res = set.join_next() => {
                if let Some(res) = maybe_res {
                    return match res {
                        Ok(Ok(())) => Ok(()),
                        Ok(Err(err)) => {
                            set.abort_all();
                            Err(err)
                        }
                        Err(join_err) => {
                            set.abort_all();
                            Err(SyncError::Protocol(format!("{worker_label} failed: {join_err}")))
                        }
                    };
                }
                return Ok(());
            }
        }
    }
}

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
    pub expected_file_id: Option<&'a str>,
    pub expected_version: Option<&'a str>,
    pub expected_sha256: &'a str,
    pub total_size_bytes: u64,
    pub chunk_size_bytes: usize,
    pub concurrency: usize,
    pub shutdown_rx: Option<watch::Receiver<bool>>,
}

pub async fn upload_file_parallel(
    client: &SyncClient,
    params: UploadParams<'_>,
) -> Result<UploadOutcome, SyncError> {
    let mut shutdown_rx = params.shutdown_rx;
    if is_shutdown(&shutdown_rx) {
        return Err(SyncError::Cancelled);
    }
    if params.total_size_bytes > MAX_SYNC_FILE_BYTES {
        return Err(SyncError::InvalidInput(format!(
            "file '{}' exceeds max sync size {MAX_SYNC_FILE_BYTES}",
            params.relative_path
        )));
    }
    let chunk_size = effective_upload_chunk_size(params.total_size_bytes, params.chunk_size_bytes);
    let chunk_count = if params.total_size_bytes == 0 {
        1usize
    } else {
        params.total_size_bytes.div_ceil(chunk_size as u64) as usize
    };

    let init = run_cancellable(
        &mut shutdown_rx,
        client.init_upload(&InitUploadRequest {
            folder_id: params.folder_id.to_string(),
            relative_path: params.relative_path.to_string(),
            mime_type: infer_mime_type(params.relative_path).to_string(),
            expected_file_id: params.expected_file_id.map(|s| s.to_string()),
            expected_version: params.expected_version.map(|s| s.to_string()),
            expected_sha256: params.expected_sha256.to_string(),
            total_size_bytes: params.total_size_bytes,
            chunk_size_bytes: chunk_size,
            chunk_count,
        }),
    )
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

    let max_in_flight = params.concurrency.max(1);
    let mut set = JoinSet::new();
    let local_path = params.local_path.to_path_buf();
    let mut next_idx = 0usize;

    while next_idx < server_chunk_count || !set.is_empty() {
        if is_shutdown(&shutdown_rx) {
            set.abort_all();
            return Err(SyncError::Cancelled);
        }
        while next_idx < server_chunk_count && set.len() < max_in_flight {
            if is_shutdown(&shutdown_rx) {
                set.abort_all();
                return Err(SyncError::Cancelled);
            }
            let idx = next_idx;
            next_idx += 1;
            let client_clone = client.clone();
            let session_id_clone = session_id.clone();
            let path_clone = local_path.clone();
            let total_size = params.total_size_bytes;

            set.spawn(async move {
                let offset = (idx as u64) * (server_chunk_size as u64);
                let len = if total_size == 0 {
                    0usize
                } else {
                    total_size
                        .saturating_sub(offset)
                        .min(server_chunk_size as u64) as usize
                };

                let chunk_bytes =
                    tokio::task::spawn_blocking(move || -> Result<Vec<u8>, SyncError> {
                        if len == 0 {
                            return Ok(Vec::new());
                        }
                        let mut f = File::open(&path_clone).map_err(|e| {
                            SyncError::Io(format!("failed to open upload file: {e}"))
                        })?;
                        f.seek(SeekFrom::Start(offset)).map_err(|e| {
                            SyncError::Io(format!("failed to seek upload file: {e}"))
                        })?;
                        let mut buf = vec![0u8; len];
                        f.read_exact(&mut buf).map_err(|e| {
                            SyncError::Io(format!("failed to read upload chunk: {e}"))
                        })?;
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

        if !set.is_empty() {
            join_next_cancellable(&mut set, &mut shutdown_rx, "upload worker").await?;
        }
    }

    match run_cancellable(&mut shutdown_rx, client.commit_upload(&session_id)).await {
        Ok(committed) => Ok(UploadOutcome::Committed(committed)),
        Err(SyncError::Conflict {
            message,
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
                    message,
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
    pub preserved_conflict_path: Option<String>,
    pub installed_mtime_ms: i64,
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
    pub shutdown_rx: Option<watch::Receiver<bool>>,
}

pub async fn download_file_parallel(
    client: &SyncClient,
    params: DownloadParams<'_>,
) -> Result<DownloadOutcome, SyncError> {
    if is_shutdown(&params.shutdown_rx) {
        return Err(SyncError::Cancelled);
    }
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
    let verify_res = tokio::task::spawn_blocking(move || -> Result<i64, SyncError> {
        let pre_verify_now_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis() as i64)
            .unwrap_or(0);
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
        let raw_mtime_ms = f
            .metadata()
            .ok()
            .map(|m| metadata_mtime_ms(&m))
            .unwrap_or(0);
        Ok(non_racy_mtime_ms(raw_mtime_ms, pre_verify_now_ms))
    })
    .await
    .map_err(|e| SyncError::Protocol(format!("verify task panicked: {e}")))?;

    let verified_mtime_ms = match verify_res {
        Ok(ms) => ms,
        Err(err) => {
            let _ = fs::remove_file(&tmp_path);
            return Err(err);
        }
    };

    // Re-check target immediately before replacement so edits written while chunks were
    // downloading are preserved as a conflict copy instead of being silently overwritten.
    let mut preserved_conflict_path: Option<String> = None;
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
            match preserve_local_conflict_copy(&root_real, &rel_path, &target_path, &cur_sha) {
                Ok(conflict_rel) => {
                    preserved_conflict_path = Some(conflict_rel);
                }
                Err(e) => {
                    let _ = fs::remove_file(&tmp_path);
                    return Err(e);
                }
            }
        }
    }

    if let Err(e) = fs::rename(&tmp_path, &target_path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(SyncError::Io(format!(
            "failed to atomically move downloaded file into place: {e}"
        )));
    }
    // Bind installed mtime strictly to the verified temp file metadata captured before rename;
    // if the destination changed after rename (size or mtime mismatch), return 0 to disable
    // fast-skip until the next cycle re-hashes the file.
    let installed_mtime_ms = if verified_mtime_ms > 0
        && file_mtime_ms(&target_path) == verified_mtime_ms
        && fs::symlink_metadata(&target_path).ok().map(|m| m.len()) == Some(total_size)
    {
        verified_mtime_ms
    } else {
        0
    };
    Ok(DownloadOutcome {
        preserved_conflict_path,
        installed_mtime_ms,
    })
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

    let mut shutdown_rx = params.shutdown_rx.clone();
    let max_in_flight = params.concurrency.max(1);
    let mut set = JoinSet::new();
    let mut next_idx = 0usize;

    while next_idx < chunk_count || !set.is_empty() {
        if is_shutdown(&shutdown_rx) {
            set.abort_all();
            return Err(SyncError::Cancelled);
        }
        while next_idx < chunk_count && set.len() < max_in_flight {
            if is_shutdown(&shutdown_rx) {
                set.abort_all();
                return Err(SyncError::Cancelled);
            }
            let idx = next_idx;
            next_idx += 1;
            let client_clone = client.clone();
            let file_id = params.file_id.to_string();
            let expected_version = params.expected_version.to_string();
            let expected_file_sha = params.expected_sha256.to_string();
            let tmp_clone = tmp_path.to_path_buf();

            set.spawn(async move {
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
                        f.write_all(&bytes).map_err(|e| {
                            SyncError::Io(format!("failed to write temp chunk: {e}"))
                        })?;
                        Ok(())
                    })
                    .await
                    .map_err(|e| SyncError::Protocol(format!("chunk write panicked: {e}")))??;
                }
                Ok(())
            });
        }

        if !set.is_empty() {
            join_next_cancellable(&mut set, &mut shutdown_rx, "download worker").await?;
        }
    }
    Ok(())
}
