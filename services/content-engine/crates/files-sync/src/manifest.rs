//! Atomic local sync manifest (`.files-sync-state.json`).

use crate::config::AuthConfig;
use crate::paths::{RESERVED_MANIFEST_NAME, RESERVED_TMP_PREFIX};
use crate::SyncError;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io::{self, Write};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

static TMP_SEQ: AtomicU64 = AtomicU64::new(1);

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
}

impl SyncManifest {
    pub fn empty(folder_id: String) -> Self {
        Self {
            schema_version: 1,
            folder_id,
            server_origin: None,
            tenant_id: None,
            principal_id: None,
            authz_epoch: None,
            cursor_seq: 0,
            files: BTreeMap::new(),
            pending_downloads: BTreeMap::new(),
            unsupported_file_ids: BTreeSet::new(),
        }
    }
}

pub fn file_mtime_ms(path: &Path) -> i64 {
    fs::symlink_metadata(path)
        .ok()
        .and_then(|m| m.modified().ok())
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_millis() as i64)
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

pub fn load_manifest(
    root_real: &Path,
    expected_folder_id: &str,
    expected_server_origin: Option<&str>,
    expected_auth: Option<&AuthConfig>,
) -> Result<SyncManifest, SyncError> {
    let manifest_path = root_real.join(RESERVED_MANIFEST_NAME);
    match fs::symlink_metadata(&manifest_path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(SyncError::InvalidInput(
                    "manifest file cannot be a symlink".to_string(),
                ));
            }
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            return Ok(SyncManifest::empty(expected_folder_id.to_string()));
        }
        Err(e) => {
            return Err(SyncError::Io(format!("failed to stat manifest: {e}")));
        }
    }

    let bytes = fs::read(&manifest_path)
        .map_err(|e| SyncError::Io(format!("failed to read manifest: {e}")))?;
    let manifest: SyncManifest = serde_json::from_slice(&bytes)
        .map_err(|e| SyncError::Integrity(format!("corrupt sync manifest: {e}")))?;
    if manifest.schema_version != 1 {
        return Err(SyncError::Integrity(format!(
            "unsupported sync manifest schema_version {}",
            manifest.schema_version
        )));
    }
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

pub fn save_manifest(root_real: &Path, manifest: &SyncManifest) -> Result<(), SyncError> {
    let target = root_real.join(RESERVED_MANIFEST_NAME);
    let tmp_path = root_real.join(next_tmp_name("manifest"));
    let json = serde_json::to_vec_pretty(manifest)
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
