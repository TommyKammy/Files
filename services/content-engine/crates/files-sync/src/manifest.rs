//! Atomic local sync manifest (`.files-sync-state.json`), O(1) append-only
//! ownership journal (`.files-sync-state.journal.ndjson`), and exclusive per-root lock.

use crate::config::AuthConfig;
use crate::paths::{
    RESERVED_JOURNAL_NAME, RESERVED_LOCK_NAME, RESERVED_MANIFEST_NAME, RESERVED_TMP_PREFIX,
};
use crate::SyncError;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs::{self, File};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::sync::{watch, Mutex as AsyncMutex, OwnedMutexGuard};

static TMP_SEQ: AtomicU64 = AtomicU64::new(1);
static ROOT_IN_PROCESS_LOCKS: OnceLock<Mutex<HashMap<PathBuf, Arc<AsyncMutex<()>>>>> =
    OnceLock::new();

pub const MANIFEST_MIN_CHECKPOINT_OPS: usize = 256;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ManifestEntry {
    pub file_id: String,
    pub relative_path: String,
    pub version: String,
    pub sha256: String,
    pub size_bytes: u64,
    pub mtime_ms: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PendingDownload {
    pub file_id: String,
    pub relative_path: String,
    pub version: String,
    pub sha256: String,
    pub size_bytes: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SyncManifest {
    pub schema_version: u32,
    #[serde(default)]
    pub generation: u64,
    pub folder_id: String,
    #[serde(default)]
    pub server_origin: Option<String>,
    #[serde(default)]
    pub tenant_id: Option<String>,
    #[serde(default)]
    pub principal_id: Option<String>,
    pub authz_epoch: Option<String>,
    pub cursor_seq: u64,
    #[serde(default)]
    pub files: BTreeMap<String, ManifestEntry>,
    #[serde(default)]
    pub pending_downloads: BTreeMap<String, PendingDownload>,
    #[serde(default)]
    pub unsupported_file_ids: BTreeSet<String>,
    #[serde(default)]
    pub generated_conflict_copies: BTreeSet<String>,
}

impl SyncManifest {
    pub fn empty(folder_id: String) -> Self {
        Self {
            schema_version: 1,
            generation: 0,
            folder_id,
            server_origin: None,
            tenant_id: None,
            principal_id: None,
            authz_epoch: None,
            cursor_seq: 0,
            files: BTreeMap::new(),
            pending_downloads: BTreeMap::new(),
            unsupported_file_ids: BTreeSet::new(),
            generated_conflict_copies: BTreeSet::new(),
        }
    }
}

/// Incremental WAL operation appended to `.files-sync-state.journal.ndjson` so
/// per-file durability is O(1) instead of rewriting the full JSON manifest on every file.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum ManifestJournalOp {
    BindIdentity {
        folder_id: String,
        server_origin: Option<String>,
        tenant_id: Option<String>,
        principal_id: Option<String>,
    },
    UpsertFile {
        entry: ManifestEntry,
    },
    RemoveFile {
        relative_path: String,
    },
    UpsertPending {
        pending: PendingDownload,
    },
    RemovePending {
        file_id: String,
    },
    RemoveUnsupported {
        file_id: String,
    },
    AddConflictCopy {
        relative_path: String,
    },
    RemoveConflictCopy {
        relative_path: String,
    },
    SetWatermark {
        cursor_seq: u64,
        authz_epoch: Option<String>,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct ManifestJournalRecord {
    #[serde(default)]
    generation: u64,
    #[serde(flatten)]
    op: ManifestJournalOp,
}

#[derive(Default)]
pub struct ManifestJournalTracker {
    ops_since_checkpoint: usize,
}

impl ManifestJournalTracker {
    pub fn new() -> Self {
        Self {
            ops_since_checkpoint: 0,
        }
    }

    pub fn reset(&mut self) {
        self.ops_since_checkpoint = 0;
    }

    /// Persists incremental manifest mutations in O(1) via the append-only journal and
    /// triggers an amortized O(N) full checkpoint once `ops_since_checkpoint` reaches
    /// `max(MANIFEST_MIN_CHECKPOINT_OPS, manifest.files.len())`.
    pub fn record_ops(
        &mut self,
        root_real: &Path,
        manifest: &mut SyncManifest,
        ops: &[ManifestJournalOp],
    ) -> Result<(), SyncError> {
        if ops.is_empty() {
            return Ok(());
        }
        // Ensure a base manifest file exists before appending incremental journal records
        // (one-time O(1) write on initial root creation).
        if !root_real.join(RESERVED_MANIFEST_NAME).exists() {
            save_manifest(root_real, manifest)?;
            self.ops_since_checkpoint = 0;
            return Ok(());
        }

        append_journal_lines(root_real, manifest.generation, ops)?;
        self.ops_since_checkpoint = self.ops_since_checkpoint.saturating_add(ops.len());

        let threshold = manifest.files.len().max(MANIFEST_MIN_CHECKPOINT_OPS);
        if self.ops_since_checkpoint >= threshold {
            save_manifest(root_real, manifest)?;
            self.ops_since_checkpoint = 0;
        }
        Ok(())
    }
}

/// Exclusive per-root lock serializing concurrent `sync` / `watch` invocations
/// both within the same process and across OS processes (Unix `flock(2)` / Windows
/// exclusive share-mode handle lock).
pub struct RootSyncLock {
    _in_process: OwnedMutexGuard<()>,
    #[cfg(unix)]
    file: File,
    #[cfg(windows)]
    _file: File,
}

#[cfg(unix)]
mod unix_flock {
    use std::ffi::c_int;
    use std::fs::File;
    use std::io;
    use std::os::unix::io::AsRawFd;

    const LOCK_EX: c_int = 2;
    const LOCK_NB: c_int = 4;
    const LOCK_UN: c_int = 8;

    extern "C" {
        fn flock(fd: c_int, operation: c_int) -> c_int;
    }

    pub fn try_lock_exclusive(file: &File) -> io::Result<bool> {
        loop {
            // SAFETY: `file.as_raw_fd()` is a valid open file descriptor owned by `file`.
            let rc = unsafe { flock(file.as_raw_fd(), LOCK_EX | LOCK_NB) };
            if rc == 0 {
                return Ok(true);
            }
            let err = io::Error::last_os_error();
            match err.kind() {
                io::ErrorKind::Interrupted => continue,
                io::ErrorKind::WouldBlock => return Ok(false),
                _ => return Err(err),
            }
        }
    }

    pub fn unlock(file: &File) {
        // SAFETY: `file.as_raw_fd()` is a valid open file descriptor owned by `file`.
        let _ = unsafe { flock(file.as_raw_fd(), LOCK_UN) };
    }
}

#[cfg(unix)]
impl Drop for RootSyncLock {
    fn drop(&mut self) {
        unix_flock::unlock(&self.file);
    }
}

fn in_process_root_mutex(root_real: &Path) -> Arc<AsyncMutex<()>> {
    let map = ROOT_IN_PROCESS_LOCKS.get_or_init(|| Mutex::new(HashMap::new()));
    let mut guard = map.lock().unwrap_or_else(|e| e.into_inner());
    guard
        .entry(root_real.to_path_buf())
        .or_insert_with(|| Arc::new(AsyncMutex::new(())))
        .clone()
}

#[cfg(any(unix, windows))]
async fn wait_for_lock_retry(
    shutdown_rx: &mut Option<watch::Receiver<bool>>,
) -> Result<(), SyncError> {
    match shutdown_rx.as_mut() {
        Some(rx) => {
            if *rx.borrow() {
                return Err(SyncError::Cancelled);
            }
            tokio::select! {
                biased;
                changed = rx.changed() => {
                    if changed.is_err() || *rx.borrow() {
                        return Err(SyncError::Cancelled);
                    }
                }
                _ = tokio::time::sleep(Duration::from_millis(25)) => {}
            }
        }
        None => tokio::time::sleep(Duration::from_millis(25)).await,
    }
    Ok(())
}

#[cfg(unix)]
fn open_lock_file_unix(lock_path: &Path) -> Result<File, SyncError> {
    if let Ok(meta) = fs::symlink_metadata(lock_path) {
        if meta.file_type().is_symlink() {
            return Err(SyncError::InvalidInput(
                "sync lock file cannot be a symlink".to_string(),
            ));
        }
    }
    use std::os::unix::fs::OpenOptionsExt;
    fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .open(lock_path)
        .map_err(|e| SyncError::Io(format!("failed to open sync lock file: {e}")))
}

#[cfg(windows)]
fn try_open_exclusive_lock_file_windows(lock_path: &Path) -> Result<Option<File>, SyncError> {
    if let Ok(meta) = fs::symlink_metadata(lock_path) {
        if meta.file_type().is_symlink() {
            return Err(SyncError::InvalidInput(
                "sync lock file cannot be a symlink".to_string(),
            ));
        }
    }
    use std::os::windows::fs::OpenOptionsExt;
    const ERROR_SHARING_VIOLATION: i32 = 32;
    const ERROR_LOCK_VIOLATION: i32 = 33;
    match fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .share_mode(0)
        .open(lock_path)
    {
        Ok(file) => Ok(Some(file)),
        Err(e)
            if matches!(
                e.raw_os_error(),
                Some(ERROR_SHARING_VIOLATION) | Some(ERROR_LOCK_VIOLATION)
            ) =>
        {
            Ok(None)
        }
        Err(e) => Err(SyncError::Io(format!(
            "failed to acquire Windows sync root lock: {e}"
        ))),
    }
}

pub async fn acquire_root_lock(
    root_real: &Path,
    shutdown_rx: &mut Option<watch::Receiver<bool>>,
) -> Result<RootSyncLock, SyncError> {
    if shutdown_rx.as_ref().is_some_and(|rx| *rx.borrow()) {
        return Err(SyncError::Cancelled);
    }
    let mutex = in_process_root_mutex(root_real);
    let in_process = match shutdown_rx.as_mut() {
        Some(rx) => {
            let lock_fut = mutex.lock_owned();
            tokio::pin!(lock_fut);
            loop {
                tokio::select! {
                    biased;
                    changed = rx.changed() => {
                        if changed.is_err() || *rx.borrow() {
                            return Err(SyncError::Cancelled);
                        }
                    }
                    guard = &mut lock_fut => break guard,
                }
            }
        }
        None => mutex.lock_owned().await,
    };

    let lock_path = root_real.join(RESERVED_LOCK_NAME);

    #[cfg(unix)]
    {
        let file = open_lock_file_unix(&lock_path)?;
        loop {
            if unix_flock::try_lock_exclusive(&file)
                .map_err(|e| SyncError::Io(format!("failed to acquire sync root lock: {e}")))?
            {
                return Ok(RootSyncLock {
                    _in_process: in_process,
                    file,
                });
            }
            wait_for_lock_retry(shutdown_rx).await?;
        }
    }

    #[cfg(windows)]
    {
        loop {
            if let Some(file) = try_open_exclusive_lock_file_windows(&lock_path)? {
                return Ok(RootSyncLock {
                    _in_process: in_process,
                    _file: file,
                });
            }
            wait_for_lock_retry(shutdown_rx).await?;
        }
    }

    #[cfg(all(not(unix), not(windows)))]
    {
        let _ = (in_process, lock_path);
        Err(SyncError::Io(
            "cross-process sync root locking is unsupported on this platform".to_string(),
        ))
    }
}

pub const RACY_CLEAN_WINDOW_MS: i64 = 2_000;

/// Returns `mtime_ms` if and only if it is positive and strictly older than
/// `verified_before_ms` by at least `RACY_CLEAN_WINDOW_MS`; otherwise returns `0`
/// so racy timestamps recorded near a file write are never trusted for fast-skip
/// without a subsequent hash verification after the racy window has elapsed.
pub fn non_racy_mtime_ms(mtime_ms: i64, verified_before_ms: i64) -> i64 {
    if mtime_ms > 0
        && verified_before_ms
            .checked_sub(mtime_ms)
            .is_some_and(|age| age >= RACY_CLEAN_WINDOW_MS)
    {
        mtime_ms
    } else {
        0
    }
}

pub fn metadata_mtime_ms(meta: &fs::Metadata) -> i64 {
    meta.modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

pub fn file_mtime_ms(path: &Path) -> i64 {
    fs::symlink_metadata(path)
        .ok()
        .map(|m| metadata_mtime_ms(&m))
        .unwrap_or(0)
}

pub fn next_tmp_name(prefix: &str) -> String {
    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    format!(
        "{RESERVED_TMP_PREFIX}{prefix}.{}.{}.{}",
        std::process::id(),
        nanos,
        seq
    )
}

fn apply_journal_op(manifest: &mut SyncManifest, op: ManifestJournalOp) {
    match op {
        ManifestJournalOp::BindIdentity {
            folder_id,
            server_origin,
            tenant_id,
            principal_id,
        } => {
            if manifest.folder_id.is_empty() {
                manifest.folder_id = folder_id;
            }
            if server_origin.is_some() {
                manifest.server_origin = server_origin;
            }
            if tenant_id.is_some() {
                manifest.tenant_id = tenant_id;
            }
            if principal_id.is_some() {
                manifest.principal_id = principal_id;
            }
        }
        ManifestJournalOp::UpsertFile { entry } => {
            manifest.files.insert(entry.relative_path.clone(), entry);
        }
        ManifestJournalOp::RemoveFile { relative_path } => {
            manifest.files.remove(&relative_path);
        }
        ManifestJournalOp::UpsertPending { pending } => {
            manifest
                .pending_downloads
                .insert(pending.file_id.clone(), pending);
        }
        ManifestJournalOp::RemovePending { file_id } => {
            manifest.pending_downloads.remove(&file_id);
        }
        ManifestJournalOp::RemoveUnsupported { file_id } => {
            manifest.unsupported_file_ids.remove(&file_id);
        }
        ManifestJournalOp::AddConflictCopy { relative_path } => {
            manifest.generated_conflict_copies.insert(relative_path);
        }
        ManifestJournalOp::RemoveConflictCopy { relative_path } => {
            manifest.generated_conflict_copies.remove(&relative_path);
        }
        ManifestJournalOp::SetWatermark {
            cursor_seq,
            authz_epoch,
        } => {
            manifest.cursor_seq = cursor_seq;
            manifest.authz_epoch = authz_epoch;
        }
    }
}

fn replay_journal_into(root_real: &Path, manifest: &mut SyncManifest) -> Result<bool, SyncError> {
    let journal_path = root_real.join(RESERVED_JOURNAL_NAME);
    match fs::symlink_metadata(&journal_path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(SyncError::InvalidInput(
                    "manifest journal cannot be a symlink".to_string(),
                ));
            }
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(e) => {
            return Err(SyncError::Io(format!(
                "failed to stat manifest journal: {e}"
            )));
        }
    }

    let bytes = fs::read(&journal_path)
        .map_err(|e| SyncError::Io(format!("failed to read manifest journal: {e}")))?;
    let mut applied_any = false;
    // Replay only complete newline-terminated lines so a crash mid-append cannot corrupt state.
    for line in bytes.split_inclusive(|&b| b == b'\n') {
        if !line.ends_with(b"\n") {
            break;
        }
        let trimmed = match std::str::from_utf8(line) {
            Ok(s) => s.trim(),
            Err(_) => break,
        };
        if trimmed.is_empty() {
            continue;
        }
        if let Ok(rec) = serde_json::from_str::<ManifestJournalRecord>(trimmed) {
            if rec.generation != manifest.generation {
                // Ignore stale records from an earlier generation left behind by a crash
                // between atomic manifest rename and journal removal.
                continue;
            }
            apply_journal_op(manifest, rec.op);
            applied_any = true;
        } else {
            // Stop at a corrupted tail record while preserving all prior committed records.
            break;
        }
    }
    Ok(applied_any)
}

pub fn load_manifest_raw(root_real: &Path) -> Result<Option<SyncManifest>, SyncError> {
    let manifest_path = root_real.join(RESERVED_MANIFEST_NAME);
    let mut manifest = match fs::symlink_metadata(&manifest_path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(SyncError::InvalidInput(
                    "manifest file cannot be a symlink".to_string(),
                ));
            }
            let bytes = fs::read(&manifest_path)
                .map_err(|e| SyncError::Io(format!("failed to read manifest: {e}")))?;
            let m: SyncManifest = serde_json::from_slice(&bytes)
                .map_err(|e| SyncError::Integrity(format!("corrupt sync manifest: {e}")))?;
            Some(m)
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => None,
        Err(e) => {
            return Err(SyncError::Io(format!("failed to stat manifest: {e}")));
        }
    };

    let mut target = manifest
        .take()
        .unwrap_or_else(|| SyncManifest::empty(String::new()));
    let had_base = !target.folder_id.is_empty();
    let replayed = replay_journal_into(root_real, &mut target)?;
    if !had_base && !replayed {
        return Ok(None);
    }
    if target.schema_version != 1 {
        return Err(SyncError::Integrity(format!(
            "unsupported sync manifest schema_version {}",
            target.schema_version
        )));
    }
    Ok(Some(target))
}

pub fn load_manifest(
    root_real: &Path,
    expected_folder_id: &str,
    expected_server_origin: Option<&str>,
    expected_auth: Option<&AuthConfig>,
) -> Result<SyncManifest, SyncError> {
    let Some(manifest) = load_manifest_raw(root_real)? else {
        return Ok(SyncManifest::empty(expected_folder_id.to_string()));
    };
    if manifest.folder_id != expected_folder_id {
        return Err(SyncError::InvalidInput(format!(
            "sync root already bound to folder_id '{}', refusing '{}'",
            manifest.folder_id, expected_folder_id
        )));
    }
    if let (Some(bound), Some(expected)) =
        (manifest.server_origin.as_deref(), expected_server_origin)
    {
        if bound != expected {
            return Err(SyncError::InvalidInput(format!(
                "sync root already bound to server '{bound}', refusing '{expected}'"
            )));
        }
    }
    if let Some(AuthConfig::TestHeaders { tenant_id, user_id }) = expected_auth {
        if let Some(bound_t) = manifest.tenant_id.as_deref() {
            if bound_t != tenant_id {
                return Err(SyncError::InvalidInput(format!(
                    "sync root already bound to tenant '{bound_t}', refusing '{tenant_id}'"
                )));
            }
        }
        if let Some(bound_p) = manifest.principal_id.as_deref() {
            if bound_p != user_id {
                return Err(SyncError::InvalidInput(format!(
                    "sync root already bound to principal '{bound_p}', refusing '{user_id}'"
                )));
            }
        }
    }
    Ok(manifest)
}

fn append_journal_lines(
    root_real: &Path,
    generation: u64,
    ops: &[ManifestJournalOp],
) -> Result<(), SyncError> {
    let journal_path = root_real.join(RESERVED_JOURNAL_NAME);
    if let Ok(meta) = fs::symlink_metadata(&journal_path) {
        if meta.file_type().is_symlink() {
            return Err(SyncError::InvalidInput(
                "manifest journal cannot be a symlink".to_string(),
            ));
        }
    }

    let mut buf = Vec::with_capacity(ops.len() * 256);
    for op in ops {
        let rec = ManifestJournalRecord {
            generation,
            op: op.clone(),
        };
        let line = serde_json::to_vec(&rec)
            .map_err(|e| SyncError::Protocol(format!("failed to serialize journal op: {e}")))?;
        buf.extend_from_slice(&line);
        buf.push(b'\n');
    }

    let mut file = {
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            fs::OpenOptions::new()
                .create(true)
                .append(true)
                .mode(0o600)
                .open(&journal_path)
                .map_err(|e| SyncError::Io(format!("failed to open manifest journal: {e}")))?
        }
        #[cfg(not(unix))]
        {
            fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(&journal_path)
                .map_err(|e| SyncError::Io(format!("failed to open manifest journal: {e}")))?
        }
    };
    file.write_all(&buf)
        .map_err(|e| SyncError::Io(format!("failed to append manifest journal: {e}")))?;
    file.sync_data()
        .map_err(|e| SyncError::Io(format!("failed to fsync manifest journal: {e}")))?;
    Ok(())
}

pub fn save_manifest(root_real: &Path, manifest: &mut SyncManifest) -> Result<(), SyncError> {
    let next_gen = manifest.generation.saturating_add(1);
    let mut to_write = manifest.clone();
    to_write.generation = next_gen;
    let target = root_real.join(RESERVED_MANIFEST_NAME);
    let tmp_path = root_real.join(next_tmp_name("manifest"));
    let json = serde_json::to_vec_pretty(&to_write)
        .map_err(|e| SyncError::Protocol(format!("failed to serialize manifest: {e}")))?;

    let mut file = create_private_file(&tmp_path)?;
    let write_res = (|| -> Result<(), SyncError> {
        file.write_all(&json)
            .map_err(|e| SyncError::Io(format!("failed to write manifest tmp: {e}")))?;
        file.sync_all()
            .map_err(|e| SyncError::Io(format!("failed to fsync manifest tmp: {e}")))?;
        Ok(())
    })();
    drop(file);
    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }

    if let Err(e) = fs::rename(&tmp_path, &target) {
        let _ = fs::remove_file(&tmp_path);
        return Err(SyncError::Io(format!("failed to commit manifest: {e}")));
    }
    manifest.generation = next_gen;
    let journal_path = root_real.join(RESERVED_JOURNAL_NAME);
    if let Err(e) = fs::remove_file(&journal_path) {
        if e.kind() != io::ErrorKind::NotFound {
            return Err(SyncError::Io(format!(
                "failed to clear compacted manifest journal: {e}"
            )));
        }
    }
    Ok(())
}

pub fn clear_manifest_and_journal(root_real: &Path) -> Result<(), SyncError> {
    for name in [RESERVED_JOURNAL_NAME, RESERVED_MANIFEST_NAME] {
        let path = root_real.join(name);
        if let Err(e) = fs::remove_file(&path) {
            if e.kind() != io::ErrorKind::NotFound {
                return Err(SyncError::Io(format!("failed to clear {name}: {e}")));
            }
        }
    }
    Ok(())
}

pub fn create_private_file(path: &Path) -> Result<File, SyncError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)
            .map_err(|e| SyncError::Io(format!("failed to create temp file: {e}")))
    }
    #[cfg(not(unix))]
    {
        fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(path)
            .map_err(|e| SyncError::Io(format!("failed to create temp file: {e}")))
    }
}

pub fn remove_empty_parent_dirs(root_real: &Path, removed_file: &Path) {
    let mut dir = removed_file.parent();
    while let Some(d) = dir {
        if d == root_real || !d.starts_with(root_real) {
            break;
        }
        if fs::remove_dir(d).is_err() {
            break;
        }
        dir = d.parent();
    }
}
