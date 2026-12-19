//! Sync engine orchestration: bootstrap, delta, 3-way conflict handling, revocation purge, and watch loop.

use crate::client::{BootstrapEntry, DeltaChange, SyncClient};
use crate::config::{AuthConfig, SyncConfig, MAX_SYNC_FILE_BYTES};
use crate::manifest::{
    acquire_root_lock, clear_manifest_and_journal, file_mtime_ms, load_manifest, load_manifest_raw,
    non_racy_mtime_ms, remove_empty_parent_dirs, save_manifest, ManifestEntry, ManifestJournalOp,
    ManifestJournalTracker, PendingDownload, SyncManifest, RACY_CLEAN_WINDOW_MS,
};
use crate::paths::{
    ensure_root_dir_real, is_reserved_name, preserve_local_conflict_copy, resolve_safe_local_path,
    sha256_eq_ct, sha256_file_hex, validate_relative_path, RESERVED_JOURNAL_NAME,
    RESERVED_MANIFEST_NAME, RESERVED_TMP_PREFIX,
};
use crate::transfer::{
    download_file_parallel, upload_file_parallel, DownloadParams, UploadOutcome, UploadParams,
};
use crate::SyncError;
use serde::Serialize;
use std::collections::{BTreeSet, HashMap, HashSet};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::sync::watch;

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SyncSummary {
    pub mode: String,
    pub reset_required: bool,
    pub downloaded: usize,
    pub uploaded: usize,
    pub deleted_local: usize,
    pub conflicts: usize,
    pub skipped: usize,
    pub cursor_seq: u64,
    pub authz_epoch: String,
    pub elapsed_ms: u64,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SyncStatusReport {
    pub folder_id: String,
    pub server_origin: Option<String>,
    pub tenant_id: Option<String>,
    pub principal_id: Option<String>,
    pub authz_epoch: Option<String>,
    pub cursor_seq: u64,
    pub tracked_files: usize,
}

struct ScannedFile {
    relative_path: String,
    abs_path: PathBuf,
}

struct ScannedRoot {
    files: Vec<ScannedFile>,
    skipped_unsupported: usize,
}

fn scan_local_files_blocking(root_real: &Path) -> Result<ScannedRoot, SyncError> {
    let mut out = Vec::new();
    let mut skipped_unsupported = 0usize;
    let mut stack = vec![(root_real.to_path_buf(), String::new())];
    while let Some((dir, prefix)) = stack.pop() {
        let entries = fs::read_dir(&dir)
            .map_err(|e| SyncError::Io(format!("failed to read directory: {e}")))?;
        for entry in entries {
            let entry =
                entry.map_err(|e| SyncError::Io(format!("failed to read dir entry: {e}")))?;
            let name_os = entry.file_name();
            let path = entry.path();
            let meta = fs::symlink_metadata(&path)
                .map_err(|e| SyncError::Io(format!("failed to stat local entry: {e}")))?;
            if meta.file_type().is_symlink() {
                return Err(SyncError::InvalidInput(format!(
                    "symlink disallowed in sync root: {}",
                    name_os.to_string_lossy()
                )));
            }
            let Some(name) = name_os.to_str() else {
                tracing::warn!(
                    entry = %name_os.to_string_lossy(),
                    "skipping local entry with non-UTF8 filename; continuing sync"
                );
                skipped_unsupported += 1;
                continue;
            };
            if is_reserved_name(name) {
                continue;
            }
            let rel = if prefix.is_empty() {
                name.to_string()
            } else {
                format!("{prefix}/{name}")
            };
            if meta.is_dir() {
                match validate_relative_path(&rel) {
                    Ok(safe_rel) => stack.push((path, safe_rel)),
                    Err(err) => {
                        tracing::warn!(
                            relative_path = %rel,
                            detail = %err,
                            "skipping unsupported local directory subtree; continuing sync"
                        );
                        skipped_unsupported += 1;
                    }
                }
            } else if meta.is_file() {
                match validate_relative_path(&rel) {
                    Ok(safe_rel) => out.push(ScannedFile {
                        relative_path: safe_rel,
                        abs_path: path,
                    }),
                    Err(err) => {
                        tracing::warn!(
                            relative_path = %rel,
                            detail = %err,
                            "skipping unsupported local filename; continuing sync"
                        );
                        skipped_unsupported += 1;
                    }
                }
            }
        }
    }
    out.sort_by(|a, b| a.relative_path.cmp(&b.relative_path));
    Ok(ScannedRoot {
        files: out,
        skipped_unsupported,
    })
}

fn preserve_conflict_copy(
    root_real: &Path,
    relative_path: &str,
    local_abs: &Path,
    local_sha256: &str,
) -> Result<String, SyncError> {
    preserve_local_conflict_copy(root_real, relative_path, local_abs, local_sha256)
}

fn is_root_403_bound_to_manifest(
    config: &SyncConfig,
    manifest: &SyncManifest,
    err_tenant: Option<&str>,
    err_principal: Option<&str>,
) -> bool {
    let (Some(bound_t), Some(bound_p)) = (
        manifest.tenant_id.as_deref(),
        manifest.principal_id.as_deref(),
    ) else {
        return false;
    };
    if let (Some(et), Some(ep)) = (err_tenant, err_principal) {
        return et == bound_t && ep == bound_p;
    }
    if let AuthConfig::TestHeaders { tenant_id, user_id } = &config.auth {
        return tenant_id == bound_t && user_id == bound_p;
    }
    false
}

fn handle_root_revocation_err(
    config: &SyncConfig,
    root_real: &Path,
    manifest: &mut SyncManifest,
    err: SyncError,
) -> SyncError {
    let (status_label, tenant_id, principal_id) = match err {
        SyncError::Unauthorized {
            status: 403,
            ref tenant_id,
            ref principal_id,
            ..
        } => ("403", tenant_id.as_deref(), principal_id.as_deref()),
        SyncError::NotFound {
            status: 404,
            ref tenant_id,
            ref principal_id,
            ..
        } => ("404", tenant_id.as_deref(), principal_id.as_deref()),
        _ => return err,
    };
    if is_root_403_bound_to_manifest(config, manifest, tenant_id, principal_id) {
        if let Err(purge_err) = purge_all_tracked_on_root_revocation(root_real, manifest) {
            tracing::error!(error = %purge_err, status = status_label, "failed to purge local files on root revocation");
        }
    } else {
        tracing::warn!(
            status = status_label,
            "refusing destructive root purge because caller identity does not match bound manifest"
        );
    }
    err
}

fn sweep_stale_temp_files(root_real: &Path) {
    let Ok(entries) = fs::read_dir(root_real) else {
        return;
    };
    for entry in entries.flatten() {
        let name_os = entry.file_name();
        let Some(name) = name_os.to_str() else {
            continue;
        };
        if !name.starts_with(RESERVED_TMP_PREFIX) {
            continue;
        }
        let path = entry.path();
        if let Ok(meta) = fs::symlink_metadata(&path) {
            if meta.is_file() {
                let _ = fs::remove_file(&path);
            }
        }
    }
}

fn now_unix_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

fn check_shutdown(shutdown_rx: &Option<watch::Receiver<bool>>) -> Result<(), SyncError> {
    if shutdown_rx.as_ref().is_some_and(|rx| *rx.borrow()) {
        return Err(SyncError::Cancelled);
    }
    Ok(())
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

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum PhysicalFileId {
    #[cfg(unix)]
    Unix { dev: u64, ino: u64 },
    #[cfg(not(unix))]
    Canonical(PathBuf),
}

fn physical_file_id(path: &Path) -> Option<PhysicalFileId> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let meta = fs::symlink_metadata(path).ok()?;
        Some(PhysicalFileId::Unix {
            dev: meta.dev(),
            ino: meta.ino(),
        })
    }
    #[cfg(not(unix))]
    {
        fs::canonicalize(path).ok().map(PhysicalFileId::Canonical)
    }
}

fn is_same_physical_file(a: &Path, b: &Path) -> bool {
    match (physical_file_id(a), physical_file_id(b)) {
        (Some(pa), Some(pb)) => pa == pb,
        _ => false,
    }
}

fn is_case_insensitive_dir(root_real: &Path) -> bool {
    // Probe the lock file first (always present before bootstrap downloads begin),
    // falling back to the manifest file if needed.
    for probe in [
        crate::paths::RESERVED_LOCK_NAME,
        crate::paths::RESERVED_MANIFEST_NAME,
    ] {
        let lower_path = root_real.join(probe);
        if lower_path.exists() {
            let upper_path = root_real.join(probe.to_ascii_uppercase());
            return is_same_physical_file(&lower_path, &upper_path);
        }
    }
    false
}

fn aliases_reserved_metadata(root_real: &Path, candidate: &Path) -> bool {
    let Some(cand_id) = physical_file_id(candidate) else {
        return false;
    };
    for reserved in [
        crate::paths::RESERVED_MANIFEST_NAME,
        crate::paths::RESERVED_JOURNAL_NAME,
        crate::paths::RESERVED_LOCK_NAME,
    ] {
        if physical_file_id(&root_real.join(reserved)).as_ref() == Some(&cand_id) {
            return true;
        }
    }
    false
}

/// Per-cycle O(1) index of tracked manifest entries by file ID, case-folded path,
/// and physical filesystem identity so bootstrap/delta/upload conflict checks stay O(N)
/// instead of rescanning the manifest in Θ(N²).
struct TrackedPathIndex {
    case_insensitive: bool,
    by_file_id: HashMap<String, String>,
    file_id_by_path: HashMap<String, String>,
    by_lower_path: HashMap<String, String>,
    by_physical_id: HashMap<PhysicalFileId, String>,
    physical_by_path: HashMap<String, PhysicalFileId>,
}

impl TrackedPathIndex {
    fn build(root_real: &Path, manifest: &SyncManifest) -> Self {
        let case_insensitive = is_case_insensitive_dir(root_real);
        let cap = manifest.files.len();
        let mut idx = Self {
            case_insensitive,
            by_file_id: HashMap::with_capacity(cap),
            file_id_by_path: HashMap::with_capacity(cap),
            by_lower_path: HashMap::with_capacity(cap),
            by_physical_id: HashMap::with_capacity(cap),
            physical_by_path: HashMap::with_capacity(cap),
        };
        for (rel, entry) in &manifest.files {
            idx.by_file_id.insert(entry.file_id.clone(), rel.clone());
            idx.file_id_by_path
                .insert(rel.clone(), entry.file_id.clone());
            if case_insensitive {
                idx.by_lower_path.insert(rel.to_lowercase(), rel.clone());
            }
            if let Ok(abs) = resolve_safe_local_path(root_real, rel) {
                if let Some(pid) = physical_file_id(&abs) {
                    idx.by_physical_id.insert(pid.clone(), rel.clone());
                    idx.physical_by_path.insert(rel.clone(), pid);
                }
            }
        }
        idx
    }

    fn path_for_file_id(&self, file_id: &str) -> Option<&str> {
        self.by_file_id.get(file_id).map(|s| s.as_str())
    }

    fn upsert(&mut self, rel: &str, file_id: &str, abs_path: &Path) {
        self.remove(rel);
        if let Some(old_rel) = self.by_file_id.insert(file_id.to_string(), rel.to_string()) {
            if old_rel != rel {
                self.remove(&old_rel);
                self.by_file_id.insert(file_id.to_string(), rel.to_string());
            }
        }
        self.file_id_by_path
            .insert(rel.to_string(), file_id.to_string());
        if self.case_insensitive {
            self.by_lower_path
                .insert(rel.to_lowercase(), rel.to_string());
        }
        if let Some(pid) = physical_file_id(abs_path) {
            self.by_physical_id.insert(pid.clone(), rel.to_string());
            self.physical_by_path.insert(rel.to_string(), pid);
        }
    }

    fn remove(&mut self, rel: &str) {
        if let Some(old_fid) = self.file_id_by_path.remove(rel) {
            if self.by_file_id.get(&old_fid).map(|s| s.as_str()) == Some(rel) {
                self.by_file_id.remove(&old_fid);
            }
        }
        if self.case_insensitive {
            let lower = rel.to_lowercase();
            if self.by_lower_path.get(&lower).map(|s| s.as_str()) == Some(rel) {
                self.by_lower_path.remove(&lower);
            }
        }
        if let Some(old_pid) = self.physical_by_path.remove(rel) {
            if self.by_physical_id.get(&old_pid).map(|s| s.as_str()) == Some(rel) {
                self.by_physical_id.remove(&old_pid);
            }
        }
    }

    /// Returns the conflicting tracked relative path if `safe_rel` / `local_abs` collides with
    /// an already-tracked file owned by a *different* `file_id`:
    /// 1. Exact same relative path owned by another file ID (e.g. duplicate server names).
    /// 2. Same physical inode / hardlink on disk.
    /// 3. Case-folded path collision on a case-insensitive filesystem.
    fn find_conflict(
        &self,
        manifest: &SyncManifest,
        file_id: &str,
        safe_rel: &str,
        local_abs: &Path,
    ) -> Option<String> {
        if let Some(existing) = manifest.files.get(safe_rel) {
            if existing.file_id != file_id {
                return Some(safe_rel.to_string());
            }
        }
        if let Some(pid) = physical_file_id(local_abs) {
            if let Some(tracked_rel) = self.by_physical_id.get(&pid) {
                if let Some(entry) = manifest.files.get(tracked_rel) {
                    if entry.file_id != file_id {
                        return Some(tracked_rel.clone());
                    }
                }
            }
        }
        if self.case_insensitive {
            let lower = safe_rel.to_lowercase();
            if let Some(tracked_rel) = self.by_lower_path.get(&lower) {
                if tracked_rel != safe_rel {
                    if let Some(entry) = manifest.files.get(tracked_rel) {
                        if entry.file_id != file_id {
                            return Some(tracked_rel.clone());
                        }
                    }
                }
            }
        }
        None
    }
}

struct FullBootstrap {
    tenant_id: Option<String>,
    principal_id: Option<String>,
    authz_epoch: String,
    current_seq: u64,
    entries: Vec<BootstrapEntry>,
    unsupported_file_ids: Vec<String>,
}

async fn fetch_all_bootstrap_pages(
    client: &SyncClient,
    config: &SyncConfig,
    root_real: &Path,
    manifest: &mut SyncManifest,
    shutdown_rx: &mut Option<watch::Receiver<bool>>,
) -> Result<FullBootstrap, SyncError> {
    let mut after_id: Option<String> = None;
    let mut all_entries: Vec<BootstrapEntry> = Vec::new();
    let mut all_unsupported: Vec<String> = Vec::new();
    let mut tenant_id: Option<String> = None;
    let mut principal_id: Option<String> = None;
    let mut authz_epoch = String::new();
    let mut current_seq: Option<u64> = None;

    loop {
        check_shutdown(shutdown_rx)?;
        let page = match run_cancellable(
            shutdown_rx,
            client.bootstrap(&config.folder_id, after_id.as_deref(), 500),
        )
        .await
        {
            Ok(p) => p,
            Err(err @ SyncError::Unauthorized { status: 403, .. })
            | Err(err @ SyncError::NotFound { status: 404, .. }) => {
                return Err(handle_root_revocation_err(config, root_real, manifest, err));
            }
            Err(err) => return Err(err),
        };
        if let (Some(bound_t), Some(resp_t)) =
            (manifest.tenant_id.as_deref(), page.tenant_id.as_deref())
        {
            if bound_t != resp_t {
                return Err(SyncError::InvalidInput(
                    "sync root is bound to a different tenant".to_string(),
                ));
            }
        }
        if let (Some(bound_p), Some(resp_p)) = (
            manifest.principal_id.as_deref(),
            page.principal_id.as_deref(),
        ) {
            if bound_p != resp_p {
                return Err(SyncError::InvalidInput(
                    "sync root is bound to a different authenticated principal".to_string(),
                ));
            }
        }
        if tenant_id.is_none() {
            tenant_id = page.tenant_id;
        }
        if principal_id.is_none() {
            principal_id = page.principal_id;
        }
        if authz_epoch.is_empty() {
            authz_epoch = page.authz_epoch;
        }
        // Keep the first page's watermark so any change committed to an earlier page
        // while subsequent pages are fetched is still replayed on the next delta cycle.
        if current_seq.is_none() {
            current_seq = Some(page.current_seq);
        }
        all_entries.extend(page.entries);
        all_unsupported.extend(page.unsupported_file_ids);
        if !page.has_more {
            break;
        }
        match page.next_cursor {
            Some(c) if !c.is_empty() => after_id = Some(c),
            _ => break,
        }
    }

    Ok(FullBootstrap {
        tenant_id,
        principal_id,
        authz_epoch,
        current_seq: current_seq.unwrap_or(0),
        entries: all_entries,
        unsupported_file_ids: all_unsupported,
    })
}

struct PurgeOutcome {
    deleted: usize,
    removed_paths: Vec<String>,
    first_err: Option<SyncError>,
}

fn purge_tracked_paths(
    root_real: &Path,
    manifest: &mut SyncManifest,
    paths: Vec<String>,
) -> PurgeOutcome {
    let mut deleted = 0usize;
    let mut removed_paths = Vec::new();
    let mut first_err: Option<SyncError> = None;

    for rel in paths {
        let abs = match resolve_safe_local_path(root_real, &rel) {
            Ok(p) => p,
            Err(err @ SyncError::PathCollision(_)) => {
                tracing::warn!(
                    relative_path = %rel,
                    error = %err,
                    "obstructing local entry prevented revocation purge; preserving obstruction and retaining entry for retry"
                );
                if first_err.is_none() {
                    first_err = Some(err);
                }
                continue;
            }
            Err(err) => {
                tracing::error!(
                    relative_path = %rel,
                    error = %err,
                    "failed to resolve local path during revocation purge; retaining entry for retry"
                );
                if first_err.is_none() {
                    first_err = Some(err);
                }
                continue;
            }
        };

        match fs::symlink_metadata(&abs) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                if manifest.files.remove(&rel).is_some() {
                    removed_paths.push(rel);
                }
            }
            Ok(meta) if meta.is_dir() => {
                let err = SyncError::PathCollision(format!(
                    "obstructing directory prevents purging revoked file '{rel}'"
                ));
                tracing::warn!(
                    relative_path = %rel,
                    "preserving obstructing directory during revocation purge and retaining entry for retry"
                );
                if first_err.is_none() {
                    first_err = Some(err);
                }
            }
            Ok(_) => match fs::remove_file(&abs) {
                Ok(()) => {
                    remove_empty_parent_dirs(root_real, &abs);
                    if manifest.files.remove(&rel).is_some() {
                        removed_paths.push(rel);
                    }
                    deleted += 1;
                }
                Err(e) => {
                    let err = SyncError::Io(format!("failed to purge local file '{rel}': {e}"));
                    tracing::error!(
                        relative_path = %rel,
                        error = %err,
                        "failed to remove revoked local file; retaining entry for retry"
                    );
                    if first_err.is_none() {
                        first_err = Some(err);
                    }
                }
            },
            Err(e) => {
                let err = SyncError::Io(format!("failed to stat local file '{rel}': {e}"));
                tracing::error!(
                    relative_path = %rel,
                    error = %err,
                    "failed to inspect revoked local file; retaining entry for retry"
                );
                if first_err.is_none() {
                    first_err = Some(err);
                }
            }
        }
    }

    PurgeOutcome {
        deleted,
        removed_paths,
        first_err,
    }
}

fn purge_all_tracked_on_root_revocation(
    root_real: &Path,
    manifest: &mut SyncManifest,
) -> Result<(), SyncError> {
    let paths: Vec<String> = manifest.files.keys().cloned().collect();
    let purge = purge_tracked_paths(root_real, manifest, paths);
    sweep_stale_temp_files(root_real);

    manifest.pending_downloads.clear();
    manifest.unsupported_file_ids.clear();
    manifest.cursor_seq = 0;
    manifest.authz_epoch = None;
    if manifest.files.is_empty() {
        clear_manifest_and_journal(root_real)?;
        return Ok(());
    }

    save_manifest(root_real, manifest)?;
    Err(purge
        .first_err
        .unwrap_or_else(|| SyncError::Io("partial revocation cleanup failed".to_string())))
}

fn remove_local_tracked_file(root_real: &Path, relative_path: &str) -> Result<bool, SyncError> {
    let abs = resolve_safe_local_path(root_real, relative_path)?;
    if abs.exists() {
        fs::remove_file(&abs)
            .map_err(|e| SyncError::Io(format!("failed to purge local file: {e}")))?;
        remove_empty_parent_dirs(root_real, &abs);
        return Ok(true);
    }
    Ok(false)
}

struct RemoteUpsert<'a> {
    file_id: &'a str,
    relative_path: &'a str,
    version: &'a str,
    sha256: &'a str,
    size_bytes: u64,
}

/// Phase-1 relocation reconciliation: before applying a batch of upserts (bootstrap,
/// delta page, or pending retries), release obsolete source paths for files whose
/// destinations are either free or owned by another relocating file in the same batch
/// (e.g. cyclic swaps `a <-> b` or chains `a -> b -> c`). Preserves unsynced local edits
/// as tracked conflict copies before removing each obsolete source path.
async fn release_obsolete_relocations(
    root_real: &Path,
    manifest: &mut SyncManifest,
    tracked_index: &mut TrackedPathIndex,
    journal: &mut ManifestJournalTracker,
    batch: &[(String, String)],
    summary: &mut SyncSummary,
    shutdown_rx: &Option<watch::Receiver<bool>>,
) -> Result<(), SyncError> {
    if batch.is_empty() || manifest.files.is_empty() {
        return Ok(());
    }

    // Keep the final target relative path per file ID in this batch.
    let mut target_by_id: HashMap<&str, String> = HashMap::new();
    for (file_id, raw_rel) in batch {
        if let Ok(safe_rel) = validate_relative_path(raw_rel) {
            target_by_id.insert(file_id.as_str(), safe_rel);
        }
    }

    // Count distinct incoming file IDs targeting each normalized destination so genuinely
    // colliding duplicate targets are not released prematurely.
    let mut dest_counts: HashMap<String, usize> = HashMap::new();
    for target in target_by_id.values() {
        let key = if tracked_index.case_insensitive {
            target.to_lowercase()
        } else {
            target.clone()
        };
        *dest_counts.entry(key).or_insert(0) += 1;
    }

    struct PendingReloc {
        file_id: String,
        old_rel: String,
        new_rel: String,
        old_abs: PathBuf,
        dest_abs: PathBuf,
    }

    let mut candidates: Vec<PendingReloc> = Vec::new();
    for (file_id, new_rel) in &target_by_id {
        let Some(old_rel) = tracked_index.path_for_file_id(file_id).map(str::to_string) else {
            continue;
        };
        if old_rel == *new_rel {
            continue;
        }
        let dest_key = if tracked_index.case_insensitive {
            new_rel.to_lowercase()
        } else {
            new_rel.clone()
        };
        if dest_counts.get(&dest_key).copied().unwrap_or(0) > 1 {
            continue;
        }
        let Ok(dest_abs) = resolve_safe_local_path(root_real, new_rel) else {
            continue;
        };
        if dest_abs.is_dir() || aliases_reserved_metadata(root_real, &dest_abs) {
            continue;
        }
        let Ok(old_abs) = resolve_safe_local_path(root_real, &old_rel) else {
            continue;
        };
        if old_abs.is_dir() {
            continue;
        }
        candidates.push(PendingReloc {
            file_id: (*file_id).to_string(),
            old_rel,
            new_rel: new_rel.clone(),
            old_abs,
            dest_abs,
        });
    }

    if candidates.is_empty() {
        return Ok(());
    }

    // Fixed-point prune: keep only relocations whose destination is not occupied by a
    // stationary (non-releasable) different file ID. Cycles (`a <-> b`) and chains ending
    // at free paths all survive; moves targeting stationary duplicates are left for Phase 2.
    let mut releasable_ids: HashSet<String> =
        candidates.iter().map(|c| c.file_id.clone()).collect();
    loop {
        let mut changed = false;
        candidates.retain(|c| {
            let blocked_by_stationary = tracked_index
                .find_conflict(manifest, &c.file_id, &c.new_rel, &c.dest_abs)
                .and_then(|owner_rel| manifest.files.get(&owner_rel))
                .is_some_and(|owner| {
                    owner.file_id != c.file_id && !releasable_ids.contains(&owner.file_id)
                });
            if blocked_by_stationary {
                releasable_ids.remove(&c.file_id);
                changed = true;
                false
            } else {
                true
            }
        });
        if !changed {
            break;
        }
    }

    candidates.sort_by(|a, b| a.old_rel.cmp(&b.old_rel));
    for reloc in candidates {
        check_shutdown(shutdown_rx)?;
        let old_entry = manifest.files.get(&reloc.old_rel).cloned();
        let mut ops = Vec::new();
        if reloc.old_abs.exists() {
            let old_abs_clone = reloc.old_abs.clone();
            let (old_local_sha, _) =
                tokio::task::spawn_blocking(move || sha256_file_hex(&old_abs_clone))
                    .await
                    .map_err(|e| SyncError::Protocol(format!("hash task panicked: {e}")))??;
            let old_locally_modified = match &old_entry {
                Some(entry) => !sha256_eq_ct(&old_local_sha, &entry.sha256),
                None => true,
            };
            if old_locally_modified {
                let conflict_rel = preserve_conflict_copy(
                    root_real,
                    &reloc.old_rel,
                    &reloc.old_abs,
                    &old_local_sha,
                )?;
                manifest
                    .generated_conflict_copies
                    .insert(conflict_rel.clone());
                ops.push(ManifestJournalOp::AddConflictCopy {
                    relative_path: conflict_rel,
                });
                remove_empty_parent_dirs(root_real, &reloc.old_abs);
                summary.conflicts += 1;
            } else if remove_local_tracked_file(root_real, &reloc.old_rel)? {
                summary.deleted_local += 1;
            }
        }
        if manifest.files.remove(&reloc.old_rel).is_some() {
            tracked_index.remove(&reloc.old_rel);
            ops.push(ManifestJournalOp::RemoveFile {
                relative_path: reloc.old_rel,
            });
        }
        journal.record_ops(root_real, manifest, &ops)?;
    }

    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn apply_remote_upsert(
    client: &SyncClient,
    config: &SyncConfig,
    root_real: &Path,
    manifest: &mut SyncManifest,
    tracked_index: &mut TrackedPathIndex,
    journal: &mut ManifestJournalTracker,
    cached_403_bootstrap: &mut Option<(BTreeSet<String>, BTreeSet<String>)>,
    upsert: RemoteUpsert<'_>,
    summary: &mut SyncSummary,
    shutdown_rx: &mut Option<watch::Receiver<bool>>,
) -> Result<(), SyncError> {
    check_shutdown(shutdown_rx)?;
    let RemoteUpsert {
        file_id,
        relative_path,
        version,
        sha256,
        size_bytes,
    } = upsert;
    let safe_rel = validate_relative_path(relative_path)?;
    let local_abs = match resolve_safe_local_path(root_real, &safe_rel) {
        Ok(p) => p,
        Err(SyncError::PathCollision(msg)) => {
            tracing::warn!(
                relative_path = %safe_rel,
                detail = %msg,
                "local regular file blocks remote parent directory; preserving local file and queuing retry"
            );
            let pending = PendingDownload {
                file_id: file_id.to_string(),
                relative_path: safe_rel,
                version: version.to_string(),
                sha256: sha256.to_ascii_lowercase(),
                size_bytes,
            };
            manifest
                .pending_downloads
                .insert(file_id.to_string(), pending.clone());
            journal.record_ops(
                root_real,
                manifest,
                &[ManifestJournalOp::UpsertPending { pending }],
            )?;
            summary.conflicts += 1;
            return Ok(());
        }
        Err(err) => return Err(err),
    };
    if aliases_reserved_metadata(root_real, &local_abs) {
        return Err(SyncError::InvalidInput(format!(
            "remote path '{safe_rel}' aliases reserved sync metadata"
        )));
    }

    // Detect exact-path ownership by another file ID, hardlink aliases, or case-folded
    // filesystem aliases in O(1) BEFORE relocating any older path for this file ID.
    if let Some(conflicting_rel) =
        tracked_index.find_conflict(manifest, file_id, &safe_rel, &local_abs)
    {
        tracing::warn!(
            file_id = %file_id,
            relative_path = %safe_rel,
            conflicting_path = %conflicting_rel,
            "remote path conflicts with an already-tracked file owned by another file ID; preserving existing tracked file as recoverable conflict"
        );
        let pending = PendingDownload {
            file_id: file_id.to_string(),
            relative_path: safe_rel,
            version: version.to_string(),
            sha256: sha256.to_ascii_lowercase(),
            size_bytes,
        };
        manifest
            .pending_downloads
            .insert(file_id.to_string(), pending.clone());
        journal.record_ops(
            root_real,
            manifest,
            &[ManifestJournalOp::UpsertPending { pending }],
        )?;
        summary.conflicts += 1;
        return Ok(());
    }

    // If this file_id moved from an older path, preserve unsynced local edits before removing it.
    if let Some(old_rel) = tracked_index.path_for_file_id(file_id).map(str::to_string) {
        if old_rel != safe_rel {
            let old_entry = manifest.files.get(&old_rel).cloned();
            let old_abs = match resolve_safe_local_path(root_real, &old_rel) {
                Ok(p) => p,
                Err(SyncError::PathCollision(msg)) => {
                    tracing::warn!(
                        old_path = %old_rel,
                        new_path = %safe_rel,
                        detail = %msg,
                        "old path obstructed during file relocation; preserving local entry and queuing retry"
                    );
                    let pending = PendingDownload {
                        file_id: file_id.to_string(),
                        relative_path: safe_rel,
                        version: version.to_string(),
                        sha256: sha256.to_ascii_lowercase(),
                        size_bytes,
                    };
                    manifest
                        .pending_downloads
                        .insert(file_id.to_string(), pending.clone());
                    journal.record_ops(
                        root_real,
                        manifest,
                        &[ManifestJournalOp::UpsertPending { pending }],
                    )?;
                    summary.conflicts += 1;
                    return Ok(());
                }
                Err(err) => return Err(err),
            };
            let mut move_ops = Vec::new();
            if old_abs.exists() {
                if old_abs.is_dir() {
                    tracing::warn!(
                        old_path = %old_rel,
                        new_path = %safe_rel,
                        "obstructing directory at old path during file relocation; preserving directory and queuing retry"
                    );
                    let pending = PendingDownload {
                        file_id: file_id.to_string(),
                        relative_path: safe_rel,
                        version: version.to_string(),
                        sha256: sha256.to_ascii_lowercase(),
                        size_bytes,
                    };
                    manifest
                        .pending_downloads
                        .insert(file_id.to_string(), pending.clone());
                    journal.record_ops(
                        root_real,
                        manifest,
                        &[ManifestJournalOp::UpsertPending { pending }],
                    )?;
                    summary.conflicts += 1;
                    return Ok(());
                }
                let old_abs_clone = old_abs.clone();
                let (old_local_sha, _) =
                    tokio::task::spawn_blocking(move || sha256_file_hex(&old_abs_clone))
                        .await
                        .map_err(|e| SyncError::Protocol(format!("hash task panicked: {e}")))??;
                let old_locally_modified = match &old_entry {
                    Some(entry) => !sha256_eq_ct(&old_local_sha, &entry.sha256),
                    None => true,
                };
                if old_locally_modified {
                    let conflict_rel =
                        preserve_conflict_copy(root_real, &old_rel, &old_abs, &old_local_sha)?;
                    manifest
                        .generated_conflict_copies
                        .insert(conflict_rel.clone());
                    move_ops.push(ManifestJournalOp::AddConflictCopy {
                        relative_path: conflict_rel,
                    });
                    remove_empty_parent_dirs(root_real, &old_abs);
                    summary.conflicts += 1;
                } else if remove_local_tracked_file(root_real, &old_rel)? {
                    summary.deleted_local += 1;
                }
            }
            if manifest.files.remove(&old_rel).is_some() {
                tracked_index.remove(&old_rel);
                move_ops.push(ManifestJournalOp::RemoveFile {
                    relative_path: old_rel,
                });
            }
            journal.record_ops(root_real, manifest, &move_ops)?;
        }
    }

    let prev_entry = manifest.files.get(&safe_rel).cloned();
    let mut pre_download_sha: Option<String> = None;
    if local_abs.exists() {
        // Explicit file/directory collision: preserve the local directory tree and let the
        // rest of the root continue syncing instead of failing with EISDIR.
        if local_abs.is_dir() {
            tracing::warn!(
                relative_path = %safe_rel,
                "file/directory collision; preserving local directory contents and queuing retry"
            );
            let pending = PendingDownload {
                file_id: file_id.to_string(),
                relative_path: safe_rel,
                version: version.to_string(),
                sha256: sha256.to_ascii_lowercase(),
                size_bytes,
            };
            manifest
                .pending_downloads
                .insert(file_id.to_string(), pending.clone());
            journal.record_ops(
                root_real,
                manifest,
                &[ManifestJournalOp::UpsertPending { pending }],
            )?;
            summary.conflicts += 1;
            return Ok(());
        }
        // Bind fast-skip mtime strictly to the bytes hashed above AND reject timestamps
        // that were still within the racy-clean window when verification began.
        let pre_hash_now_ms = now_unix_ms();
        let pre_hash_size = fs::symlink_metadata(&local_abs).ok().map(|m| m.len());
        let pre_hash_mtime = file_mtime_ms(&local_abs);
        let local_abs_clone = local_abs.clone();
        let (local_sha, local_size) =
            tokio::task::spawn_blocking(move || sha256_file_hex(&local_abs_clone))
                .await
                .map_err(|e| SyncError::Protocol(format!("hash task panicked: {e}")))??;
        let post_hash_size = fs::symlink_metadata(&local_abs).ok().map(|m| m.len());
        let post_hash_mtime = file_mtime_ms(&local_abs);
        let bound_mtime_ms = if pre_hash_mtime > 0
            && pre_hash_mtime == post_hash_mtime
            && pre_hash_size == Some(local_size)
            && post_hash_size == Some(local_size)
            && local_size == size_bytes
        {
            non_racy_mtime_ms(pre_hash_mtime, pre_hash_now_ms)
        } else {
            0
        };

        if sha256_eq_ct(&local_sha, sha256) {
            let entry = ManifestEntry {
                file_id: file_id.to_string(),
                relative_path: safe_rel.clone(),
                version: version.to_string(),
                sha256: sha256.to_ascii_lowercase(),
                size_bytes,
                mtime_ms: bound_mtime_ms,
            };
            let entry_changed = prev_entry.as_ref() != Some(&entry);
            manifest.files.insert(safe_rel.clone(), entry.clone());
            tracked_index.upsert(&safe_rel, file_id, &local_abs);
            let removed_pending = manifest.pending_downloads.remove(file_id).is_some();
            let removed_conflict = manifest.generated_conflict_copies.remove(&safe_rel);
            let mut ops = Vec::new();
            if entry_changed {
                ops.push(ManifestJournalOp::UpsertFile { entry });
            }
            if removed_pending {
                ops.push(ManifestJournalOp::RemovePending {
                    file_id: file_id.to_string(),
                });
            }
            if removed_conflict {
                ops.push(ManifestJournalOp::RemoveConflictCopy {
                    relative_path: safe_rel,
                });
            }
            journal.record_ops(root_real, manifest, &ops)?;
            summary.skipped += 1;
            return Ok(());
        }

        // If remote content is unchanged since the manifest base, keep the local-only edit
        // (e.g., after an authz_epoch forced bootstrap) so the upload phase submits it.
        if let Some(entry) = &prev_entry {
            if entry.file_id == file_id
                && sha256_eq_ct(sha256, &entry.sha256)
                && !sha256_eq_ct(&local_sha, &entry.sha256)
            {
                let updated = ManifestEntry {
                    file_id: file_id.to_string(),
                    relative_path: safe_rel.clone(),
                    version: version.to_string(),
                    sha256: entry.sha256.clone(),
                    size_bytes: entry.size_bytes,
                    mtime_ms: 0,
                };
                let entry_changed = prev_entry.as_ref() != Some(&updated);
                manifest.files.insert(safe_rel.clone(), updated.clone());
                tracked_index.upsert(&safe_rel, file_id, &local_abs);
                let removed_pending = manifest.pending_downloads.remove(file_id).is_some();
                let removed_conflict = manifest.generated_conflict_copies.remove(&safe_rel);
                let mut ops = Vec::new();
                if entry_changed {
                    ops.push(ManifestJournalOp::UpsertFile { entry: updated });
                }
                if removed_pending {
                    ops.push(ManifestJournalOp::RemovePending {
                        file_id: file_id.to_string(),
                    });
                }
                if removed_conflict {
                    ops.push(ManifestJournalOp::RemoveConflictCopy {
                        relative_path: safe_rel,
                    });
                }
                journal.record_ops(root_real, manifest, &ops)?;
                summary.skipped += 1;
                return Ok(());
            }
        }

        // Local differs from remote and remote changed (or path is untracked): preserve conflict copy.
        let locally_modified = match &prev_entry {
            Some(entry) => !sha256_eq_ct(&local_sha, &entry.sha256),
            None => true,
        };
        if locally_modified {
            let conflict_rel =
                preserve_conflict_copy(root_real, &safe_rel, &local_abs, &local_sha)?;
            manifest
                .generated_conflict_copies
                .insert(conflict_rel.clone());
            journal.record_ops(
                root_real,
                manifest,
                &[ManifestJournalOp::AddConflictCopy {
                    relative_path: conflict_rel,
                }],
            )?;
            summary.conflicts += 1;
        } else {
            pre_download_sha = Some(local_sha);
        }
    }

    let dl_res = download_file_parallel(
        client,
        DownloadParams {
            root_real,
            file_id,
            relative_path: &safe_rel,
            expected_version: version,
            expected_sha256: sha256,
            expected_pre_download_sha256: pre_download_sha.as_deref(),
            total_size_bytes: size_bytes,
            chunk_size_bytes: config.chunk_size_bytes,
            concurrency: config.concurrency,
            shutdown_rx: shutdown_rx.clone(),
        },
    )
    .await;
    let dl_outcome = match dl_res {
        Ok(o) => o,
        Err(SyncError::Unauthorized { status: 403, .. }) => {
            // File-level 403 (quarantine / DLP block / revoked file ACL): refresh root
            // visibility at most ONCE per sync cycle to avoid N*pages bootstrap amplification.
            let (entry_ids, unsupported_ids) = match cached_403_bootstrap.as_ref() {
                Some(pair) => pair,
                None => {
                    let boot =
                        fetch_all_bootstrap_pages(client, config, root_real, manifest, shutdown_rx)
                            .await?;
                    let e_ids: BTreeSet<String> =
                        boot.entries.into_iter().map(|e| e.file_id).collect();
                    let u_ids: BTreeSet<String> = boot.unsupported_file_ids.into_iter().collect();
                    cached_403_bootstrap.insert((e_ids, u_ids))
                }
            };
            let still_visible = entry_ids.contains(file_id) || unsupported_ids.contains(file_id);
            if !still_visible {
                let mut had_purge_failure = false;
                let mut removed_paths = Vec::new();
                if let Some(old_rel) = tracked_index.path_for_file_id(file_id).map(str::to_string) {
                    let purge = purge_tracked_paths(root_real, manifest, vec![old_rel]);
                    summary.deleted_local += purge.deleted;
                    for rel in &purge.removed_paths {
                        tracked_index.remove(rel);
                    }
                    removed_paths = purge.removed_paths;
                    if let Some(err) = purge.first_err {
                        tracing::warn!(
                            file_id = %file_id,
                            error = %err,
                            "failed to purge revoked file after 403 refresh; retaining entry and scheduling bootstrap retry"
                        );
                        had_purge_failure = true;
                    }
                } else if remove_local_tracked_file(root_real, &safe_rel)? {
                    summary.deleted_local += 1;
                }
                manifest.pending_downloads.remove(file_id);
                if had_purge_failure {
                    manifest.cursor_seq = 0;
                    manifest.authz_epoch = None;
                    save_manifest(root_real, manifest)?;
                    journal.reset();
                } else {
                    let mut ops: Vec<ManifestJournalOp> = removed_paths
                        .into_iter()
                        .map(|relative_path| ManifestJournalOp::RemoveFile { relative_path })
                        .collect();
                    ops.push(ManifestJournalOp::RemovePending {
                        file_id: file_id.to_string(),
                    });
                    journal.record_ops(root_real, manifest, &ops)?;
                }
                return Ok(());
            }
            // Still visible in root (e.g. DLP policy blocked download): retain in persistent
            // retry set so the download is retried once the blocking rule is updated/disabled.
            tracing::warn!(file_id = %file_id, "file download denied (403); queuing for retry after visibility refresh");
            let pending = PendingDownload {
                file_id: file_id.to_string(),
                relative_path: safe_rel,
                version: version.to_string(),
                sha256: sha256.to_ascii_lowercase(),
                size_bytes,
            };
            manifest
                .pending_downloads
                .insert(file_id.to_string(), pending.clone());
            journal.record_ops(
                root_real,
                manifest,
                &[ManifestJournalOp::UpsertPending { pending }],
            )?;
            summary.skipped += 1;
            return Ok(());
        }
        Err(err) => return Err(err),
    };
    let mut ops = Vec::new();
    if let Some(conflict_rel) = dl_outcome.preserved_conflict_path {
        manifest
            .generated_conflict_copies
            .insert(conflict_rel.clone());
        ops.push(ManifestJournalOp::AddConflictCopy {
            relative_path: conflict_rel,
        });
        summary.conflicts += 1;
    }

    let entry = ManifestEntry {
        file_id: file_id.to_string(),
        relative_path: safe_rel.clone(),
        version: version.to_string(),
        sha256: sha256.to_ascii_lowercase(),
        size_bytes,
        mtime_ms: dl_outcome.installed_mtime_ms,
    };
    manifest.files.insert(safe_rel.clone(), entry.clone());
    tracked_index.upsert(&safe_rel, file_id, &local_abs);
    let removed_pending = manifest.pending_downloads.remove(file_id).is_some();
    let removed_conflict = manifest.generated_conflict_copies.remove(&safe_rel);
    // Persist tracked ownership in O(1) via the append-only journal (with bounded checkpointing)
    // before a later error can abort the cycle.
    ops.push(ManifestJournalOp::UpsertFile { entry });
    if removed_pending {
        ops.push(ManifestJournalOp::RemovePending {
            file_id: file_id.to_string(),
        });
    }
    if removed_conflict {
        ops.push(ManifestJournalOp::RemoveConflictCopy {
            relative_path: safe_rel,
        });
    }
    journal.record_ops(root_real, manifest, &ops)?;
    summary.downloaded += 1;
    Ok(())
}

fn paths_collide_in_tree(a: &str, b: &str) -> bool {
    a.strip_prefix(b).is_some_and(|rest| rest.starts_with('/'))
        || b.strip_prefix(a).is_some_and(|rest| rest.starts_with('/'))
}

fn has_pending_path_shape_collision(
    manifest: &SyncManifest,
    tracked_index: &TrackedPathIndex,
    relative_path: &str,
) -> bool {
    manifest.pending_downloads.values().any(|p| {
        if paths_collide_in_tree(&p.relative_path, relative_path) {
            return true;
        }
        tracked_index
            .path_for_file_id(&p.file_id)
            .is_some_and(|old_rel| paths_collide_in_tree(old_rel, relative_path))
    })
}

pub async fn run_sync_once(
    client: &SyncClient,
    config: &SyncConfig,
) -> Result<SyncSummary, SyncError> {
    run_sync_once_with_shutdown(client, config, None).await
}

pub async fn run_sync_once_with_shutdown(
    client: &SyncClient,
    config: &SyncConfig,
    mut shutdown_rx: Option<watch::Receiver<bool>>,
) -> Result<SyncSummary, SyncError> {
    config.validate()?;
    check_shutdown(&shutdown_rx)?;
    let started = Instant::now();
    let root_real = ensure_root_dir_real(&config.local_dir)?;
    // Serialize concurrent `sync` / `watch` invocations targeting the same local root
    // before loading the manifest so one cycle cannot overwrite another's ownership updates.
    let _root_lock = acquire_root_lock(&root_real, &mut shutdown_rx).await?;
    let origin_key = config.base_url.origin_key();
    let mut manifest = load_manifest(
        &root_real,
        &config.folder_id,
        Some(&origin_key),
        Some(&config.auth),
    )?;
    // Under the exclusive root lock, sweep any stale temp files left by a hard crash
    // and checkpoint an uncompacted journal before appending new records.
    sweep_stale_temp_files(&root_real);
    let mut manifest_dirty = !root_real.join(RESERVED_MANIFEST_NAME).exists();
    if root_real.join(RESERVED_JOURNAL_NAME).exists() {
        save_manifest(&root_real, &mut manifest)?;
        manifest_dirty = false;
    }
    let initial_meta = (
        manifest.cursor_seq,
        manifest.authz_epoch.clone(),
        manifest.server_origin.clone(),
        manifest.tenant_id.clone(),
        manifest.principal_id.clone(),
    );
    let mut tracked_index = TrackedPathIndex::build(&root_real, &manifest);
    let mut journal = ManifestJournalTracker::new();
    let mut cached_403_bootstrap: Option<(BTreeSet<String>, BTreeSet<String>)> = None;

    let mut summary = SyncSummary {
        mode: "bootstrap".to_string(),
        reset_required: false,
        downloaded: 0,
        uploaded: 0,
        deleted_local: 0,
        conflicts: 0,
        skipped: 0,
        cursor_seq: manifest.cursor_seq,
        authz_epoch: manifest.authz_epoch.clone().unwrap_or_default(),
        elapsed_ms: 0,
    };

    let initial_pending: Vec<PendingDownload> =
        manifest.pending_downloads.values().cloned().collect();
    let mut need_bootstrap = manifest.cursor_seq == 0
        || manifest.authz_epoch.is_none()
        || manifest.principal_id.is_none();
    let mut remote_known_paths: BTreeSet<String> = BTreeSet::new();
    let mut handled_in_cycle: BTreeSet<String> = BTreeSet::new();

    if !need_bootstrap {
        summary.mode = "delta".to_string();
        loop {
            check_shutdown(&shutdown_rx)?;
            let delta = match run_cancellable(
                &mut shutdown_rx,
                client.delta(
                    &config.folder_id,
                    manifest.cursor_seq,
                    manifest.authz_epoch.as_deref(),
                    manifest.tenant_id.as_deref(),
                    manifest.principal_id.as_deref(),
                    200,
                ),
            )
            .await
            {
                Ok(d) => d,
                Err(err @ SyncError::Unauthorized { status: 403, .. })
                | Err(err @ SyncError::NotFound { status: 404, .. }) => {
                    return Err(handle_root_revocation_err(
                        config,
                        &root_real,
                        &mut manifest,
                        err,
                    ));
                }
                Err(err) => return Err(err),
            };
            if let (Some(bound_t), Some(resp_t)) =
                (manifest.tenant_id.as_deref(), delta.tenant_id.as_deref())
            {
                if bound_t != resp_t {
                    return Err(SyncError::InvalidInput(
                        "sync root is bound to a different tenant".to_string(),
                    ));
                }
            }
            if let (Some(bound_p), Some(resp_p)) = (
                manifest.principal_id.as_deref(),
                delta.principal_id.as_deref(),
            ) {
                if bound_p != resp_p {
                    return Err(SyncError::InvalidInput(
                        "sync root is bound to a different authenticated principal".to_string(),
                    ));
                }
            }
            if delta.reset_required {
                need_bootstrap = true;
                summary.reset_required = true;
                break;
            }
            {
                let mut deleted_in_page: HashSet<&str> = HashSet::new();
                for change in &delta.changes {
                    if let DeltaChange::Delete { file_id, .. } = change {
                        deleted_in_page.insert(file_id.as_str());
                    }
                }
                let delta_upserts: Vec<(String, String)> = delta
                    .changes
                    .iter()
                    .filter_map(|change| match change {
                        DeltaChange::Upsert {
                            file_id,
                            relative_path,
                            ..
                        } if !deleted_in_page.contains(file_id.as_str()) => {
                            Some((file_id.clone(), relative_path.clone()))
                        }
                        _ => None,
                    })
                    .collect();
                release_obsolete_relocations(
                    &root_real,
                    &mut manifest,
                    &mut tracked_index,
                    &mut journal,
                    &delta_upserts,
                    &mut summary,
                    &shutdown_rx,
                )
                .await?;
            }
            let mut had_delta_purge_failure = false;
            for change in delta.changes {
                check_shutdown(&shutdown_rx)?;
                match change {
                    DeltaChange::Upsert {
                        file_id,
                        relative_path,
                        version,
                        sha256,
                        size_bytes,
                        ..
                    } => {
                        if manifest.unsupported_file_ids.remove(&file_id) {
                            journal.record_ops(
                                &root_real,
                                &mut manifest,
                                &[ManifestJournalOp::RemoveUnsupported {
                                    file_id: file_id.clone(),
                                }],
                            )?;
                        }
                        remote_known_paths.insert(relative_path.clone());
                        handled_in_cycle.insert(file_id.clone());
                        apply_remote_upsert(
                            client,
                            config,
                            &root_real,
                            &mut manifest,
                            &mut tracked_index,
                            &mut journal,
                            &mut cached_403_bootstrap,
                            RemoteUpsert {
                                file_id: &file_id,
                                relative_path: &relative_path,
                                version: &version,
                                sha256: &sha256,
                                size_bytes,
                            },
                            &mut summary,
                            &mut shutdown_rx,
                        )
                        .await?;
                    }
                    DeltaChange::Delete { file_id, .. } => {
                        let removed_pending = manifest.pending_downloads.remove(&file_id).is_some();
                        let removed_unsupported = manifest.unsupported_file_ids.remove(&file_id);
                        let mut del_ops = Vec::new();
                        if removed_pending {
                            del_ops.push(ManifestJournalOp::RemovePending {
                                file_id: file_id.clone(),
                            });
                        }
                        if removed_unsupported {
                            del_ops.push(ManifestJournalOp::RemoveUnsupported {
                                file_id: file_id.clone(),
                            });
                        }
                        if let Some(old_rel) =
                            tracked_index.path_for_file_id(&file_id).map(str::to_string)
                        {
                            let purge =
                                purge_tracked_paths(&root_real, &mut manifest, vec![old_rel]);
                            summary.deleted_local += purge.deleted;
                            for rel in purge.removed_paths {
                                tracked_index.remove(&rel);
                                del_ops.push(ManifestJournalOp::RemoveFile { relative_path: rel });
                            }
                            if let Some(err) = purge.first_err {
                                tracing::warn!(
                                    file_id = %file_id,
                                    error = %err,
                                    "failed to purge deleted file during delta; retaining entry and scheduling bootstrap retry"
                                );
                                had_delta_purge_failure = true;
                                save_manifest(&root_real, &mut manifest)?;
                                journal.reset();
                                continue;
                            }
                        }
                        journal.record_ops(&root_real, &mut manifest, &del_ops)?;
                    }
                }
            }
            if had_delta_purge_failure {
                manifest.cursor_seq = 0;
                manifest.authz_epoch = None;
                manifest.server_origin = Some(origin_key.clone());
                manifest.tenant_id = delta.tenant_id.or(manifest.tenant_id);
                manifest.principal_id = delta.principal_id.or(manifest.principal_id);
                save_manifest(&root_real, &mut manifest)?;
                journal.reset();
                break;
            }
            manifest.cursor_seq = delta.next_seq;
            manifest.authz_epoch = Some(delta.authz_epoch);
            manifest.server_origin = Some(origin_key.clone());
            manifest.tenant_id = delta.tenant_id.or(manifest.tenant_id);
            manifest.principal_id = delta.principal_id.or(manifest.principal_id);
            if !delta.has_more {
                break;
            }
        }
    }

    if need_bootstrap {
        check_shutdown(&shutdown_rx)?;
        summary.mode = "bootstrap".to_string();
        let boot =
            fetch_all_bootstrap_pages(client, config, &root_real, &mut manifest, &mut shutdown_rx)
                .await?;
        // Bind verified identity before starting individual downloads so mid-cycle failures
        // still retain ownership metadata for future revocation cleanup.
        manifest.server_origin = Some(origin_key.clone());
        manifest.tenant_id = boot.tenant_id.clone().or(manifest.tenant_id);
        manifest.principal_id = boot.principal_id.clone().or(manifest.principal_id);
        let remote_ids: BTreeSet<String> = boot.entries.iter().map(|e| e.file_id.clone()).collect();
        let unsupported_ids: BTreeSet<String> = boot.unsupported_file_ids.into_iter().collect();
        let mut visible_ids: BTreeSet<String> = remote_ids.clone();
        visible_ids.extend(unsupported_ids.iter().cloned());
        let next_unsupported: BTreeSet<String> = unsupported_ids
            .into_iter()
            .filter(|id| !remote_ids.contains(id))
            .collect();
        if next_unsupported != manifest.unsupported_file_ids {
            manifest.unsupported_file_ids = next_unsupported;
            manifest_dirty = true;
        }
        let removed_pending_ids: Vec<String> = manifest
            .pending_downloads
            .keys()
            .filter(|fid| !remote_ids.contains(*fid))
            .cloned()
            .collect();
        manifest
            .pending_downloads
            .retain(|fid, _| remote_ids.contains(fid));

        for (rel, entry) in &manifest.files {
            if manifest.unsupported_file_ids.contains(&entry.file_id) {
                tracing::warn!(
                    file_id = %entry.file_id,
                    relative_path = %rel,
                    "remote file moved to an unsupported sync path; preserving local copy without purging"
                );
                summary.skipped += 1;
            }
        }

        // Purge any previously tracked files that are no longer visible (revoked / deleted).
        let to_purge: Vec<String> = manifest
            .files
            .iter()
            .filter(|(_, entry)| !visible_ids.contains(&entry.file_id))
            .map(|(k, _)| k.clone())
            .collect();
        let purge = purge_tracked_paths(&root_real, &mut manifest, to_purge);
        summary.deleted_local += purge.deleted;
        for rel in &purge.removed_paths {
            tracked_index.remove(rel);
        }
        let had_purge_failure = purge.first_err.is_some();
        if let Some(err) = purge.first_err {
            tracing::warn!(
                error = %err,
                "one or more revoked files could not be purged during bootstrap; retaining failed entries and re-running bootstrap on next cycle"
            );
            manifest.cursor_seq = 0;
            manifest.authz_epoch = None;
            save_manifest(&root_real, &mut manifest)?;
            journal.reset();
        } else {
            let mut boot_ops = vec![ManifestJournalOp::BindIdentity {
                folder_id: manifest.folder_id.clone(),
                server_origin: manifest.server_origin.clone(),
                tenant_id: manifest.tenant_id.clone(),
                principal_id: manifest.principal_id.clone(),
            }];
            for fid in removed_pending_ids {
                boot_ops.push(ManifestJournalOp::RemovePending { file_id: fid });
            }
            for rel in purge.removed_paths {
                boot_ops.push(ManifestJournalOp::RemoveFile { relative_path: rel });
            }
            journal.record_ops(&root_real, &mut manifest, &boot_ops)?;
        }

        {
            let boot_upserts: Vec<(String, String)> = boot
                .entries
                .iter()
                .map(|e| (e.file_id.clone(), e.relative_path.clone()))
                .collect();
            release_obsolete_relocations(
                &root_real,
                &mut manifest,
                &mut tracked_index,
                &mut journal,
                &boot_upserts,
                &mut summary,
                &shutdown_rx,
            )
            .await?;
        }

        for entry in boot.entries {
            check_shutdown(&shutdown_rx)?;
            remote_known_paths.insert(entry.relative_path.clone());
            handled_in_cycle.insert(entry.file_id.clone());
            apply_remote_upsert(
                client,
                config,
                &root_real,
                &mut manifest,
                &mut tracked_index,
                &mut journal,
                &mut cached_403_bootstrap,
                RemoteUpsert {
                    file_id: &entry.file_id,
                    relative_path: &entry.relative_path,
                    version: &entry.version,
                    sha256: &entry.sha256,
                    size_bytes: entry.size_bytes,
                },
                &mut summary,
                &mut shutdown_rx,
            )
            .await?;
        }
        if !had_purge_failure {
            manifest.cursor_seq = boot.current_seq;
            manifest.authz_epoch = Some(boot.authz_epoch);
        }
        manifest.server_origin = Some(origin_key.clone());
        manifest.tenant_id = boot.tenant_id.or(manifest.tenant_id);
        manifest.principal_id = boot.principal_id.or(manifest.principal_id);
    }

    // Retry downloads that were already deferred before this cycle started (avoid
    // immediately hammering files that just returned 403 in this same cycle).
    if !initial_pending.is_empty() {
        let pending_upserts: Vec<(String, String)> = initial_pending
            .iter()
            .filter(|pending| {
                !handled_in_cycle.contains(&pending.file_id)
                    && manifest.pending_downloads.get(&pending.file_id) == Some(pending)
            })
            .map(|p| (p.file_id.clone(), p.relative_path.clone()))
            .collect();
        release_obsolete_relocations(
            &root_real,
            &mut manifest,
            &mut tracked_index,
            &mut journal,
            &pending_upserts,
            &mut summary,
            &shutdown_rx,
        )
        .await?;
        for pending in initial_pending {
            check_shutdown(&shutdown_rx)?;
            if handled_in_cycle.contains(&pending.file_id)
                || manifest.pending_downloads.get(&pending.file_id) != Some(&pending)
            {
                continue;
            }
            remote_known_paths.insert(pending.relative_path.clone());
            apply_remote_upsert(
                client,
                config,
                &root_real,
                &mut manifest,
                &mut tracked_index,
                &mut journal,
                &mut cached_403_bootstrap,
                RemoteUpsert {
                    file_id: &pending.file_id,
                    relative_path: &pending.relative_path,
                    version: &pending.version,
                    sha256: &pending.sha256,
                    size_bytes: pending.size_bytes,
                },
                &mut summary,
                &mut shutdown_rx,
            )
            .await?;
        }
    }

    check_shutdown(&shutdown_rx)?;
    // Scan local files and upload new/modified files.
    let root_for_scan = root_real.clone();
    let scanned_root =
        tokio::task::spawn_blocking(move || scan_local_files_blocking(&root_for_scan))
            .await
            .map_err(|e| SyncError::Protocol(format!("scan task panicked: {e}")))??;
    summary.skipped += scanned_root.skipped_unsupported;
    let local_files = scanned_root.files;
    if !manifest.generated_conflict_copies.is_empty() {
        let present_local: HashSet<&str> = local_files
            .iter()
            .map(|f| f.relative_path.as_str())
            .collect();
        let prev_conflict_len = manifest.generated_conflict_copies.len();
        manifest.generated_conflict_copies.retain(|rel| {
            present_local.contains(rel.as_str()) && !manifest.files.contains_key(rel)
        });
        if manifest.generated_conflict_copies.len() != prev_conflict_len {
            manifest_dirty = true;
        }
    }

    for scanned in local_files {
        check_shutdown(&shutdown_rx)?;
        if aliases_reserved_metadata(&root_real, &scanned.abs_path) {
            tracing::warn!(
                relative_path = %scanned.relative_path,
                "skipping upload for local path that aliases reserved sync metadata"
            );
            summary.skipped += 1;
            continue;
        }
        if has_pending_path_shape_collision(&manifest, &tracked_index, &scanned.relative_path) {
            tracing::warn!(
                relative_path = %scanned.relative_path,
                "deferring local upload because its path collides with a queued remote download"
            );
            summary.skipped += 1;
            continue;
        }
        let tracked = manifest.files.get(&scanned.relative_path).cloned();
        if tracked.is_none()
            && manifest
                .generated_conflict_copies
                .contains(&scanned.relative_path)
        {
            continue;
        }
        if tracked.is_none()
            && tracked_index
                .find_conflict(&manifest, "", &scanned.relative_path, &scanned.abs_path)
                .is_some()
        {
            tracing::warn!(
                relative_path = %scanned.relative_path,
                "skipping upload for local path that aliases an already-tracked file"
            );
            summary.skipped += 1;
            continue;
        }
        if let Ok(meta) = fs::symlink_metadata(&scanned.abs_path) {
            if meta.len() > MAX_SYNC_FILE_BYTES {
                tracing::warn!(
                    relative_path = %scanned.relative_path,
                    max_bytes = MAX_SYNC_FILE_BYTES,
                    "skipping oversized local file exceeding max sync upload size; continuing remaining uploads"
                );
                summary.skipped += 1;
                continue;
            }
            // Fast-skip unchanged tracked files using (size, mtime_ms) with a 2-second
            // racy-clean guard so idle watch cycles avoid re-hashing unchanged content
            // while rapid same-millisecond edits are always SHA-256 verified.
            if let Some(entry) = &tracked {
                if !manifest.unsupported_file_ids.contains(&entry.file_id)
                    && entry.mtime_ms > 0
                    && meta.len() == entry.size_bytes
                {
                    let cur_mtime = file_mtime_ms(&scanned.abs_path);
                    if cur_mtime == entry.mtime_ms
                        && now_unix_ms()
                            .checked_sub(cur_mtime)
                            .is_some_and(|age| age >= RACY_CLEAN_WINDOW_MS)
                    {
                        if !remote_known_paths.contains(&scanned.relative_path) {
                            summary.skipped += 1;
                        }
                        continue;
                    }
                }
            }
        }
        // Capture wall clock, size, and mtime_ms around the actual content hash read so
        // fast-skip metadata is strictly bound to verified bytes AND never caches a racy
        // timestamp recorded within RACY_CLEAN_WINDOW_MS of verification.
        let pre_hash_now_ms = now_unix_ms();
        let pre_hash_size = fs::symlink_metadata(&scanned.abs_path)
            .ok()
            .map(|m| m.len());
        let pre_hash_mtime = file_mtime_ms(&scanned.abs_path);
        let abs_clone = scanned.abs_path.clone();
        let (local_sha, local_size) =
            tokio::task::spawn_blocking(move || sha256_file_hex(&abs_clone))
                .await
                .map_err(|e| SyncError::Protocol(format!("hash task panicked: {e}")))??;
        let post_hash_size = fs::symlink_metadata(&scanned.abs_path)
            .ok()
            .map(|m| m.len());
        let post_hash_mtime = file_mtime_ms(&scanned.abs_path);
        let read_bound_mtime_ms = if pre_hash_mtime > 0
            && pre_hash_mtime == post_hash_mtime
            && pre_hash_size == Some(local_size)
            && post_hash_size == Some(local_size)
        {
            non_racy_mtime_ms(pre_hash_mtime, pre_hash_now_ms)
        } else {
            0
        };
        if local_size > MAX_SYNC_FILE_BYTES {
            tracing::warn!(
                relative_path = %scanned.relative_path,
                size_bytes = local_size,
                max_bytes = MAX_SYNC_FILE_BYTES,
                "skipping oversized local file exceeding max sync upload size; continuing remaining uploads"
            );
            summary.skipped += 1;
            continue;
        }
        if let Some(entry) = &tracked {
            if manifest.unsupported_file_ids.contains(&entry.file_id) {
                tracing::warn!(
                    file_id = %entry.file_id,
                    relative_path = %scanned.relative_path,
                    "skipping upload for tracked file whose remote path is currently unsupported by sync"
                );
                summary.skipped += 1;
                continue;
            }
            if sha256_eq_ct(&local_sha, &entry.sha256) {
                // Once a previously racy entry (mtime_ms == 0) has been reverified after its
                // timestamp aged outside RACY_CLEAN_WINDOW_MS, promote the non-racy mtime so
                // future idle cycles can safely fast-skip without re-hashing.
                if entry.mtime_ms == 0
                    && read_bound_mtime_ms > 0
                    && local_size == entry.size_bytes
                    && fs::symlink_metadata(&scanned.abs_path)
                        .ok()
                        .map(|m| m.len())
                        == Some(local_size)
                    && file_mtime_ms(&scanned.abs_path) == read_bound_mtime_ms
                {
                    let mut upgraded = entry.clone();
                    upgraded.mtime_ms = read_bound_mtime_ms;
                    manifest
                        .files
                        .insert(scanned.relative_path.clone(), upgraded.clone());
                    journal.record_ops(
                        &root_real,
                        &mut manifest,
                        &[ManifestJournalOp::UpsertFile { entry: upgraded }],
                    )?;
                }
                if !remote_known_paths.contains(&scanned.relative_path) {
                    summary.skipped += 1;
                }
                continue;
            }
        }

        let outcome = match upload_file_parallel(
            client,
            UploadParams {
                folder_id: &config.folder_id,
                relative_path: &scanned.relative_path,
                local_path: &scanned.abs_path,
                expected_file_id: tracked.as_ref().map(|e| e.file_id.as_str()),
                expected_version: tracked.as_ref().map(|e| e.version.as_str()),
                expected_sha256: &local_sha,
                total_size_bytes: local_size,
                chunk_size_bytes: config.chunk_size_bytes,
                concurrency: config.concurrency,
                shutdown_rx: shutdown_rx.clone(),
            },
        )
        .await
        {
            Ok(o) => o,
            Err(SyncError::Unauthorized {
                status: 403,
                message,
                ..
            }) => {
                // Distinguish upload-capability denials (e.g. editor downgraded to viewer)
                // from root-access revocation by verifying root listing via bootstrap
                // (coalesced to at most one bootstrap refresh per sync cycle).
                let (entry_ids, unsupported_ids) = match cached_403_bootstrap.as_ref() {
                    Some(pair) => pair,
                    None => {
                        let refreshed = fetch_all_bootstrap_pages(
                            client,
                            config,
                            &root_real,
                            &mut manifest,
                            &mut shutdown_rx,
                        )
                        .await?;
                        let e_ids: BTreeSet<String> =
                            refreshed.entries.into_iter().map(|e| e.file_id).collect();
                        let u_ids: BTreeSet<String> =
                            refreshed.unsupported_file_ids.into_iter().collect();
                        cached_403_bootstrap.insert((e_ids, u_ids))
                    }
                };
                if let Some(entry) = &tracked {
                    let still_visible = entry_ids.contains(&entry.file_id)
                        || unsupported_ids.contains(&entry.file_id);
                    if !still_visible {
                        let purge = purge_tracked_paths(
                            &root_real,
                            &mut manifest,
                            vec![scanned.relative_path.clone()],
                        );
                        summary.deleted_local += purge.deleted;
                        for rel in &purge.removed_paths {
                            tracked_index.remove(rel);
                        }
                        manifest.pending_downloads.remove(&entry.file_id);
                        if purge.first_err.is_some() {
                            manifest.cursor_seq = 0;
                            manifest.authz_epoch = None;
                            save_manifest(&root_real, &mut manifest)?;
                            journal.reset();
                        } else {
                            let mut ops: Vec<ManifestJournalOp> = purge
                                .removed_paths
                                .into_iter()
                                .map(|relative_path| ManifestJournalOp::RemoveFile {
                                    relative_path,
                                })
                                .collect();
                            ops.push(ManifestJournalOp::RemovePending {
                                file_id: entry.file_id.clone(),
                            });
                            journal.record_ops(&root_real, &mut manifest, &ops)?;
                        }
                        continue;
                    }
                }
                tracing::warn!(
                    relative_path = %scanned.relative_path,
                    detail = %message,
                    "upload denied (403) while root sync remains authorized; retaining local edit and continuing sync"
                );
                summary.skipped += 1;
                continue;
            }
            Err(SyncError::Conflict {
                status: 409,
                file_id: None,
                message,
                ..
            }) => {
                tracing::warn!(
                    relative_path = %scanned.relative_path,
                    detail = %message,
                    "non-version upload conflict (e.g. folder case conflict or unsupported note target); preserving local file and continuing sync"
                );
                summary.conflicts += 1;
                continue;
            }
            Err(err) => return Err(err),
        };

        match outcome {
            UploadOutcome::Committed(committed) => {
                let removed_pending = manifest
                    .pending_downloads
                    .remove(&committed.file_id)
                    .is_some();
                let cur_size = fs::symlink_metadata(&scanned.abs_path)
                    .ok()
                    .map(|m| m.len());
                let cur_mtime = file_mtime_ms(&scanned.abs_path);
                let bound_mtime_ms = if read_bound_mtime_ms > 0
                    && cur_size == Some(local_size)
                    && cur_mtime == read_bound_mtime_ms
                {
                    read_bound_mtime_ms
                } else {
                    0
                };
                let entry = ManifestEntry {
                    file_id: committed.file_id.clone(),
                    relative_path: committed.relative_path.clone(),
                    version: committed.version,
                    sha256: committed.sha256.to_ascii_lowercase(),
                    size_bytes: committed.size_bytes,
                    mtime_ms: bound_mtime_ms,
                };
                manifest
                    .files
                    .insert(committed.relative_path.clone(), entry.clone());
                tracked_index.upsert(
                    &committed.relative_path,
                    &committed.file_id,
                    &scanned.abs_path,
                );
                let mut ops = vec![ManifestJournalOp::UpsertFile { entry }];
                if removed_pending {
                    ops.push(ManifestJournalOp::RemovePending {
                        file_id: committed.file_id,
                    });
                }
                journal.record_ops(&root_real, &mut manifest, &ops)?;
                // Keep cursor_seq at the last fully consumed delta/bootstrap watermark so any
                // intervening remote commits between the delta snapshot and this upload are
                // still pulled on the next cycle.
                summary.uploaded += 1;
            }
            UploadOutcome::AlreadySynced {
                file_id,
                version,
                sha256,
            } => {
                let removed_pending = manifest.pending_downloads.remove(&file_id).is_some();
                let cur_size = fs::symlink_metadata(&scanned.abs_path)
                    .ok()
                    .map(|m| m.len());
                let cur_mtime = file_mtime_ms(&scanned.abs_path);
                let bound_mtime_ms = if read_bound_mtime_ms > 0
                    && cur_size == Some(local_size)
                    && cur_mtime == read_bound_mtime_ms
                {
                    read_bound_mtime_ms
                } else {
                    0
                };
                let entry = ManifestEntry {
                    file_id: file_id.clone(),
                    relative_path: scanned.relative_path.clone(),
                    version,
                    sha256: sha256.to_ascii_lowercase(),
                    size_bytes: local_size,
                    mtime_ms: bound_mtime_ms,
                };
                manifest
                    .files
                    .insert(scanned.relative_path.clone(), entry.clone());
                tracked_index.upsert(&scanned.relative_path, &file_id, &scanned.abs_path);
                let mut ops = vec![ManifestJournalOp::UpsertFile { entry }];
                if removed_pending {
                    ops.push(ManifestJournalOp::RemovePending { file_id });
                }
                journal.record_ops(&root_real, &mut manifest, &ops)?;
                summary.skipped += 1;
            }
            UploadOutcome::Conflict {
                file_id: conflict_file_id,
                ..
            } => {
                if scanned.abs_path.exists() {
                    let abs_rehash = scanned.abs_path.clone();
                    let (fresh_sha, _) =
                        tokio::task::spawn_blocking(move || sha256_file_hex(&abs_rehash))
                            .await
                            .map_err(|e| {
                                SyncError::Protocol(format!("conflict rehash panicked: {e}"))
                            })??;
                    let conflict_rel = preserve_conflict_copy(
                        &root_real,
                        &scanned.relative_path,
                        &scanned.abs_path,
                        &fresh_sha,
                    )?;
                    manifest
                        .generated_conflict_copies
                        .insert(conflict_rel.clone());
                    journal.record_ops(
                        &root_real,
                        &mut manifest,
                        &[ManifestJournalOp::AddConflictCopy {
                            relative_path: conflict_rel,
                        }],
                    )?;
                }
                summary.conflicts += 1;
                // Fetch canonical server state and download the latest version.
                let boot = fetch_all_bootstrap_pages(
                    client,
                    config,
                    &root_real,
                    &mut manifest,
                    &mut shutdown_rx,
                )
                .await?;
                manifest.server_origin = Some(origin_key.clone());
                manifest.tenant_id = boot.tenant_id.clone().or(manifest.tenant_id);
                manifest.principal_id = boot.principal_id.clone().or(manifest.principal_id);
                let identity_op = ManifestJournalOp::BindIdentity {
                    folder_id: manifest.folder_id.clone(),
                    server_origin: manifest.server_origin.clone(),
                    tenant_id: manifest.tenant_id.clone(),
                    principal_id: manifest.principal_id.clone(),
                };
                let remote_opt = boot
                    .entries
                    .iter()
                    .find(|e| {
                        e.file_id == conflict_file_id && e.relative_path == scanned.relative_path
                    })
                    .or_else(|| {
                        boot.entries
                            .iter()
                            .find(|e| e.relative_path == scanned.relative_path)
                    });
                if let Some(remote) = remote_opt {
                    let existing_still_claims_path = manifest
                        .files
                        .get(&remote.relative_path)
                        .is_some_and(|existing| {
                            existing.file_id != remote.file_id
                                && boot.entries.iter().any(|e| {
                                    e.file_id == existing.file_id
                                        && e.relative_path == remote.relative_path
                                })
                        });
                    if existing_still_claims_path {
                        let pending = PendingDownload {
                            file_id: remote.file_id.clone(),
                            relative_path: remote.relative_path.clone(),
                            version: remote.version.clone(),
                            sha256: remote.sha256.to_ascii_lowercase(),
                            size_bytes: remote.size_bytes,
                        };
                        manifest
                            .pending_downloads
                            .insert(remote.file_id.clone(), pending.clone());
                        journal.record_ops(
                            &root_real,
                            &mut manifest,
                            &[identity_op, ManifestJournalOp::UpsertPending { pending }],
                        )?;
                        continue;
                    }
                    let dl_res = download_file_parallel(
                        client,
                        DownloadParams {
                            root_real: &root_real,
                            file_id: &remote.file_id,
                            relative_path: &remote.relative_path,
                            expected_version: &remote.version,
                            expected_sha256: &remote.sha256,
                            expected_pre_download_sha256: None,
                            total_size_bytes: remote.size_bytes,
                            chunk_size_bytes: config.chunk_size_bytes,
                            concurrency: config.concurrency,
                            shutdown_rx: shutdown_rx.clone(),
                        },
                    )
                    .await;
                    match dl_res {
                        Ok(dl_outcome) => {
                            let mut ops = vec![identity_op];
                            if let Some(conflict_rel) = dl_outcome.preserved_conflict_path {
                                manifest
                                    .generated_conflict_copies
                                    .insert(conflict_rel.clone());
                                ops.push(ManifestJournalOp::AddConflictCopy {
                                    relative_path: conflict_rel,
                                });
                                summary.conflicts += 1;
                            }
                            let entry = ManifestEntry {
                                file_id: remote.file_id.clone(),
                                relative_path: remote.relative_path.clone(),
                                version: remote.version.clone(),
                                sha256: remote.sha256.to_ascii_lowercase(),
                                size_bytes: remote.size_bytes,
                                mtime_ms: dl_outcome.installed_mtime_ms,
                            };
                            manifest
                                .files
                                .insert(remote.relative_path.clone(), entry.clone());
                            tracked_index.upsert(
                                &remote.relative_path,
                                &remote.file_id,
                                &scanned.abs_path,
                            );
                            let removed_pending =
                                manifest.pending_downloads.remove(&remote.file_id).is_some();
                            // Persist verified identity + tracked ownership incrementally in O(1)
                            // before any subsequent upload failure can abort the cycle.
                            ops.push(ManifestJournalOp::UpsertFile { entry });
                            if removed_pending {
                                ops.push(ManifestJournalOp::RemovePending {
                                    file_id: remote.file_id.clone(),
                                });
                            }
                            journal.record_ops(&root_real, &mut manifest, &ops)?;
                            summary.downloaded += 1;
                        }
                        Err(SyncError::Unauthorized { status: 403, .. }) => {
                            let refreshed = fetch_all_bootstrap_pages(
                                client,
                                config,
                                &root_real,
                                &mut manifest,
                                &mut shutdown_rx,
                            )
                            .await?;
                            let still_visible = refreshed
                                .entries
                                .iter()
                                .any(|e| e.file_id == remote.file_id)
                                || refreshed
                                    .unsupported_file_ids
                                    .iter()
                                    .any(|id| id == &remote.file_id);
                            if !still_visible {
                                let mut had_purge_failure = false;
                                let mut removed_paths = Vec::new();
                                if let Some(old_rel) = tracked_index
                                    .path_for_file_id(&remote.file_id)
                                    .map(str::to_string)
                                {
                                    let purge = purge_tracked_paths(
                                        &root_real,
                                        &mut manifest,
                                        vec![old_rel],
                                    );
                                    summary.deleted_local += purge.deleted;
                                    for rel in &purge.removed_paths {
                                        tracked_index.remove(rel);
                                    }
                                    removed_paths = purge.removed_paths;
                                    if let Some(err) = purge.first_err {
                                        tracing::warn!(
                                            file_id = %remote.file_id,
                                            error = %err,
                                            "failed to purge revoked file after conflict-recovery 403; retaining entry for bootstrap retry"
                                        );
                                        had_purge_failure = true;
                                    }
                                } else if remove_local_tracked_file(
                                    &root_real,
                                    &remote.relative_path,
                                )? {
                                    summary.deleted_local += 1;
                                }
                                manifest.pending_downloads.remove(&remote.file_id);
                                if had_purge_failure {
                                    manifest.cursor_seq = 0;
                                    manifest.authz_epoch = None;
                                    save_manifest(&root_real, &mut manifest)?;
                                    journal.reset();
                                } else {
                                    let mut ops = vec![identity_op];
                                    for rel in removed_paths {
                                        ops.push(ManifestJournalOp::RemoveFile {
                                            relative_path: rel,
                                        });
                                    }
                                    ops.push(ManifestJournalOp::RemovePending {
                                        file_id: remote.file_id.clone(),
                                    });
                                    journal.record_ops(&root_real, &mut manifest, &ops)?;
                                }
                            } else {
                                tracing::warn!(
                                    file_id = %remote.file_id,
                                    "conflict recovery download denied (403); queuing for retry after visibility refresh"
                                );
                                let pending = PendingDownload {
                                    file_id: remote.file_id.clone(),
                                    relative_path: remote.relative_path.clone(),
                                    version: remote.version.clone(),
                                    sha256: remote.sha256.to_ascii_lowercase(),
                                    size_bytes: remote.size_bytes,
                                };
                                manifest
                                    .pending_downloads
                                    .insert(remote.file_id.clone(), pending.clone());
                                journal.record_ops(
                                    &root_real,
                                    &mut manifest,
                                    &[identity_op, ManifestJournalOp::UpsertPending { pending }],
                                )?;
                                summary.skipped += 1;
                            }
                        }
                        Err(err) => return Err(err),
                    }
                }
                // Do not advance cursor_seq or authz_epoch here; only a single entry was applied.
            }
        }
    }

    let final_meta = (
        manifest.cursor_seq,
        manifest.authz_epoch.clone(),
        manifest.server_origin.clone(),
        manifest.tenant_id.clone(),
        manifest.principal_id.clone(),
    );
    if final_meta != initial_meta {
        manifest_dirty = true;
    }
    if manifest_dirty
        || !root_real.join(RESERVED_MANIFEST_NAME).exists()
        || root_real.join(RESERVED_JOURNAL_NAME).exists()
    {
        save_manifest(&root_real, &mut manifest)?;
        journal.reset();
    }
    summary.cursor_seq = manifest.cursor_seq;
    summary.authz_epoch = manifest.authz_epoch.unwrap_or_default();
    summary.elapsed_ms = started.elapsed().as_millis() as u64;
    Ok(summary)
}

pub async fn run_watch(
    client: &SyncClient,
    config: &SyncConfig,
    mut shutdown_rx: watch::Receiver<bool>,
) -> Result<(), SyncError> {
    config.validate()?;
    let mut consecutive_errors: u32 = 0;
    loop {
        if *shutdown_rx.borrow() {
            tracing::info!("shutdown signal received; exiting watch loop cleanly");
            return Ok(());
        }
        let sleep_dur = match run_sync_once_with_shutdown(client, config, Some(shutdown_rx.clone()))
            .await
        {
            Ok(summary) => {
                consecutive_errors = 0;
                tracing::info!(
                    mode = %summary.mode,
                    downloaded = summary.downloaded,
                    uploaded = summary.uploaded,
                    deleted_local = summary.deleted_local,
                    conflicts = summary.conflicts,
                    skipped = summary.skipped,
                    cursor_seq = summary.cursor_seq,
                    elapsed_ms = summary.elapsed_ms,
                    "sync cycle completed"
                );
                config.poll_interval
            }
            Err(SyncError::Cancelled) => {
                tracing::info!(
                    "shutdown signal received during sync cycle; exiting watch loop cleanly"
                );
                return Ok(());
            }
            Err(err) if err.is_auth_revoked() || err.is_root_gone() => {
                tracing::error!(error = %err, "authorization revoked or sync root removed; stopping watch loop");
                return Err(err);
            }
            Err(err) => {
                let shift = consecutive_errors.min(6);
                consecutive_errors = consecutive_errors.saturating_add(1);
                let factor = 1u32 << shift;
                let backoff = config
                    .poll_interval
                    .saturating_mul(factor)
                    .min(Duration::from_secs(30));
                tracing::warn!(
                    error = %err,
                    backoff_ms = backoff.as_millis() as u64,
                    "sync cycle failed; retrying after exponential backoff"
                );
                backoff
            }
        };

        if *shutdown_rx.borrow() {
            tracing::info!("shutdown signal received; exiting watch loop cleanly");
            return Ok(());
        }

        tokio::select! {
            _ = shutdown_rx.changed() => {
                if *shutdown_rx.borrow() {
                    tracing::info!("shutdown signal received; exiting watch loop cleanly");
                    return Ok(());
                }
            }
            _ = tokio::time::sleep(sleep_dur) => {}
        }
    }
}

pub fn read_status(
    local_dir: &Path,
    folder_id: Option<&str>,
) -> Result<SyncStatusReport, SyncError> {
    let root_real = ensure_root_dir_real(local_dir)?;
    let m = match folder_id {
        Some(expected) => load_manifest(&root_real, expected, None, None)?,
        None => load_manifest_raw(&root_real)?.ok_or_else(|| SyncError::NotFound {
            status: 404,
            message: "no sync manifest found".to_string(),
            tenant_id: None,
            principal_id: None,
        })?,
    };
    Ok(SyncStatusReport {
        folder_id: m.folder_id,
        server_origin: m.server_origin,
        tenant_id: m.tenant_id,
        principal_id: m.principal_id,
        authz_epoch: m.authz_epoch,
        cursor_seq: m.cursor_seq,
        tracked_files: m.files.len(),
    })
}
