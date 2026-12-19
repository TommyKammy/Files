use axum::body::Bytes;
use axum::extract::{Path as AxumPath, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post, put};
use axum::{Json, Router};
use files_sync::client::{
    BootstrapEntry, BootstrapResponse, CommitUploadResponse, DeltaChange, DeltaResponse,
    InitUploadRequest, InitUploadResponse, SyncClient,
};
use files_sync::config::{effective_upload_chunk_size, parse_base_url, AuthConfig, SyncConfig};
use files_sync::engine::{read_status, run_sync_once, run_sync_once_with_shutdown, run_watch};
use files_sync::manifest::acquire_root_lock;
use files_sync::paths::{
    conflict_copy_relative_path, ensure_root_dir_real, is_conflict_copy_name, sha256_bytes_hex,
    validate_relative_path, RESERVED_JOURNAL_NAME, RESERVED_LOCK_NAME, RESERVED_MANIFEST_NAME,
    RESERVED_TMP_PREFIX,
};
use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tempfile::TempDir;
use tokio::net::TcpListener;
use tokio::sync::watch;

#[derive(Clone)]
struct RemoteFile {
    file_id: String,
    folder_id: String,
    relative_path: String,
    version: u64,
    bytes: Vec<u8>,
    sha256: String,
}

#[derive(Clone)]
struct UploadSession {
    folder_id: String,
    relative_path: String,
    expected_version: Option<u64>,
    expected_sha256: String,
    total_size: usize,
    chunk_size: usize,
    chunk_count: usize,
    chunks: BTreeMap<usize, Vec<u8>>,
}

#[derive(Default)]
struct MockState {
    folder_id: String,
    authz_epoch: String,
    seq: u64,
    files: BTreeMap<String, RemoteFile>,
    changes: Vec<(u64, DeltaChange)>,
    sessions: HashMap<String, UploadSession>,
    next_session: u64,
    next_file_num: u64,
    corrupt_download_chunk: bool,
    force_401: bool,
    force_403: bool,
    force_403_unverified: bool,
    force_404: bool,
    bootstrap_requests: usize,
    force_download_403_and_remove: Option<String>,
    force_download_403_keep_visible: Option<String>,
    force_download_403_keep_visible_set: Vec<String>,
    force_commit_conflict: bool,
    download_chunk_requests: usize,
    fail_download_chunk_500: bool,
    fail_download_file_500: Option<String>,
    upload_chunk_requests: usize,
    fail_upload_chunk_500: bool,
    force_upload_init_403: bool,
    force_upload_init_name_conflict_prefix: Option<String>,
    download_chunk_delay_ms: u64,
    unsupported_file_ids: Vec<String>,
    extra_bootstrap_entries: Vec<BootstrapEntry>,
    inject_remote_on_first_init: Option<(String, Vec<u8>)>,
    replace_file_id_on_first_init: Option<(String, String, Vec<u8>)>,
    tenant_id: Option<String>,
    principal_id: Option<String>,
    mid_download_edit: Option<(std::path::PathBuf, Vec<u8>)>,
    mid_upload_edit: Option<(std::path::PathBuf, Vec<u8>)>,
}

impl MockState {
    fn put_file(&mut self, rel: &str, bytes: Vec<u8>) -> RemoteFile {
        let sha = sha256_bytes_hex(&bytes);
        let existing = self.files.get(rel).cloned();
        let (file_id, version) = match existing {
            Some(f) => (f.file_id, f.version + 1),
            None => {
                self.next_file_num += 1;
                (format!("file-{}", self.next_file_num), 1)
            }
        };
        let rec = RemoteFile {
            file_id: file_id.clone(),
            folder_id: self.folder_id.clone(),
            relative_path: rel.to_string(),
            version,
            bytes: bytes.clone(),
            sha256: sha.clone(),
        };
        self.files.insert(rel.to_string(), rec.clone());
        self.seq += 1;
        let seq = self.seq;
        self.changes.push((
            seq,
            DeltaChange::Upsert {
                seq,
                file_id,
                relative_path: rel.to_string(),
                version: version.to_string(),
                sha256: sha,
                size_bytes: bytes.len() as u64,
                mime_type: "application/octet-stream".to_string(),
                updated_at: "2026-01-01T00:00:00Z".to_string(),
            },
        ));
        rec
    }

    fn delete_file(&mut self, rel: &str) {
        if let Some(removed) = self.files.remove(rel) {
            self.seq += 1;
            let seq = self.seq;
            self.changes.push((
                seq,
                DeltaChange::Delete {
                    seq,
                    file_id: removed.file_id,
                    relative_path: None,
                },
            ));
        }
    }
}

type SharedState = Arc<Mutex<MockState>>;

fn parse_query_map(uri: &Uri) -> HashMap<String, String> {
    let mut map = HashMap::new();
    if let Some(q) = uri.query() {
        for pair in q.split('&') {
            if let Some((k, v)) = pair.split_once('=') {
                map.insert(k.to_string(), v.to_string());
            }
        }
    }
    map
}

fn unauthorized_resp() -> Response {
    (
        StatusCode::UNAUTHORIZED,
        Json(serde_json::json!({ "code": "UNAUTHORIZED", "error": "revoked" })),
    )
        .into_response()
}

async fn handle_bootstrap(State(state): State<SharedState>, _uri: Uri) -> Response {
    let mut s = state.lock().unwrap();
    s.bootstrap_requests += 1;
    if s.force_401 {
        return unauthorized_resp();
    }
    if s.force_404 {
        return (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({
                "code": "FOLDER_NOT_FOUND",
                "error": "root deleted",
                "tenantId": s.tenant_id.clone().unwrap_or_else(|| "tenant-test".to_string()),
                "principalId": s.principal_id.clone().unwrap_or_else(|| "user-test".to_string()),
            })),
        )
            .into_response();
    }
    if s.force_403 {
        if s.force_403_unverified {
            return (
                StatusCode::FORBIDDEN,
                Json(serde_json::json!({
                    "code": "FORBIDDEN",
                    "error": "different principal denied"
                })),
            )
                .into_response();
        }
        return (
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({
                "code": "FORBIDDEN",
                "error": "root revoked",
                "tenantId": s.tenant_id.clone().unwrap_or_else(|| "tenant-test".to_string()),
                "principalId": s.principal_id.clone().unwrap_or_else(|| "user-test".to_string()),
            })),
        )
            .into_response();
    }
    if let Some((path, bytes)) = s.mid_download_edit.take() {
        fs::write(&path, &bytes).unwrap();
    }
    let mut entries: Vec<BootstrapEntry> = s
        .files
        .values()
        .map(|f| BootstrapEntry {
            file_id: f.file_id.clone(),
            folder_id: f.folder_id.clone(),
            relative_path: f.relative_path.clone(),
            file_name: f
                .relative_path
                .rsplit('/')
                .next()
                .unwrap_or(&f.relative_path)
                .to_string(),
            version: f.version.to_string(),
            sha256: f.sha256.clone(),
            size_bytes: f.bytes.len() as u64,
            mime_type: "application/octet-stream".to_string(),
            updated_at: "2026-01-01T00:00:00Z".to_string(),
        })
        .collect();
    entries.extend(s.extra_bootstrap_entries.iter().cloned());
    Json(BootstrapResponse {
        tenant_id: s
            .tenant_id
            .clone()
            .or_else(|| Some("tenant-test".to_string())),
        principal_id: s
            .principal_id
            .clone()
            .or_else(|| Some("user-test".to_string())),
        root_folder_id: s.folder_id.clone(),
        authz_epoch: s.authz_epoch.clone(),
        current_seq: s.seq,
        purged_before_seq: 0,
        has_more: false,
        next_cursor: None,
        entries,
        unsupported_file_ids: s.unsupported_file_ids.clone(),
    })
    .into_response()
}

async fn handle_delta(State(state): State<SharedState>, uri: Uri) -> Response {
    let q = parse_query_map(&uri);
    let since_seq = q
        .get("sinceSeq")
        .and_then(|v| v.parse::<u64>().ok())
        .unwrap_or(0);
    let authz_epoch = q.get("authzEpoch").map(|s| s.as_str());
    let mut s = state.lock().unwrap();
    if s.force_401 {
        return unauthorized_resp();
    }
    if s.force_404 {
        return (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({
                "code": "FOLDER_NOT_FOUND",
                "error": "root deleted",
                "tenantId": s.tenant_id.clone().unwrap_or_else(|| "tenant-test".to_string()),
                "principalId": s.principal_id.clone().unwrap_or_else(|| "user-test".to_string()),
            })),
        )
            .into_response();
    }
    if s.force_403 {
        if s.force_403_unverified {
            return (
                StatusCode::FORBIDDEN,
                Json(serde_json::json!({
                    "code": "FORBIDDEN",
                    "error": "different principal denied"
                })),
            )
                .into_response();
        }
        return (
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({
                "code": "FORBIDDEN",
                "error": "root revoked",
                "tenantId": s.tenant_id.clone().unwrap_or_else(|| "tenant-test".to_string()),
                "principalId": s.principal_id.clone().unwrap_or_else(|| "user-test".to_string()),
            })),
        )
            .into_response();
    }
    if let Some((path, bytes)) = s.mid_download_edit.take() {
        fs::write(&path, &bytes).unwrap();
    }
    if authz_epoch != Some(s.authz_epoch.as_str()) {
        return Json(DeltaResponse {
            tenant_id: s
                .tenant_id
                .clone()
                .or_else(|| Some("tenant-test".to_string())),
            principal_id: s
                .principal_id
                .clone()
                .or_else(|| Some("user-test".to_string())),
            reset_required: true,
            authz_epoch: s.authz_epoch.clone(),
            current_seq: s.seq,
            purged_before_seq: 0,
            next_seq: s.seq,
            has_more: false,
            changes: vec![],
        })
        .into_response();
    }
    let changes: Vec<DeltaChange> = s
        .changes
        .iter()
        .filter(|(seq, _)| *seq > since_seq)
        .map(|(_, c)| c.clone())
        .collect();
    Json(DeltaResponse {
        tenant_id: s
            .tenant_id
            .clone()
            .or_else(|| Some("tenant-test".to_string())),
        principal_id: s
            .principal_id
            .clone()
            .or_else(|| Some("user-test".to_string())),
        reset_required: false,
        authz_epoch: s.authz_epoch.clone(),
        current_seq: s.seq,
        purged_before_seq: 0,
        next_seq: s.seq,
        has_more: false,
        changes,
    })
    .into_response()
}

async fn handle_init(
    State(state): State<SharedState>,
    Json(req): Json<InitUploadRequest>,
) -> Response {
    let mut s = state.lock().unwrap();
    if let Some((rel, bytes)) = s.inject_remote_on_first_init.take() {
        s.put_file(&rel, bytes);
    }
    if let Some((rel, new_file_id, bytes)) = s.replace_file_id_on_first_init.take() {
        let sha = sha256_bytes_hex(&bytes);
        let folder_id = s.folder_id.clone();
        s.files.insert(
            rel.clone(),
            RemoteFile {
                file_id: new_file_id,
                folder_id,
                relative_path: rel,
                version: 1,
                bytes,
                sha256: sha,
            },
        );
    }
    if s.force_401 {
        return unauthorized_resp();
    }
    if let Some(prefix) = &s.force_upload_init_name_conflict_prefix {
        if req.relative_path.starts_with(prefix.as_str()) {
            return (
                StatusCode::CONFLICT,
                Json(serde_json::json!({
                    "code": "NAME_CONFLICT",
                    "error": "Folder case conflict: a folder with the same case-insensitive name already exists"
                })),
            )
                .into_response();
        }
    }
    if s.force_upload_init_403 {
        return (
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({
                "code": "FORBIDDEN",
                "error": "Forbidden: item.upload_version capability required"
            })),
        )
            .into_response();
    }
    if s.force_403 {
        if s.force_403_unverified {
            return (
                StatusCode::FORBIDDEN,
                Json(serde_json::json!({
                    "code": "FORBIDDEN",
                    "error": "different principal denied"
                })),
            )
                .into_response();
        }
        return (
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({
                "code": "FORBIDDEN",
                "error": "root revoked",
                "tenantId": s.tenant_id.clone().unwrap_or_else(|| "tenant-test".to_string()),
                "principalId": s.principal_id.clone().unwrap_or_else(|| "user-test".to_string()),
            })),
        )
            .into_response();
    }
    if let Some(existing) = s.files.get(&req.relative_path) {
        let exp = req
            .expected_version
            .as_deref()
            .and_then(|v| v.parse::<u64>().ok());
        let id_mismatch = req
            .expected_file_id
            .as_deref()
            .is_some_and(|fid| fid != existing.file_id);
        if exp != Some(existing.version) || id_mismatch {
            return (
                StatusCode::CONFLICT,
                Json(InitUploadResponse::Conflict {
                    file_id: existing.file_id.clone(),
                    current_version: existing.version.to_string(),
                    current_sha256: Some(existing.sha256.clone()),
                }),
            )
                .into_response();
        }
        if existing.sha256 == req.expected_sha256 {
            return (
                StatusCode::OK,
                Json(InitUploadResponse::AlreadySynced {
                    file_id: existing.file_id.clone(),
                    version: existing.version.to_string(),
                    sha256: existing.sha256.clone(),
                }),
            )
                .into_response();
        }
    }
    s.next_session += 1;
    let sid = format!("sess-{}", s.next_session);
    s.sessions.insert(
        sid.clone(),
        UploadSession {
            folder_id: req.folder_id,
            relative_path: req.relative_path,
            expected_version: req.expected_version.and_then(|v| v.parse().ok()),
            expected_sha256: req.expected_sha256,
            total_size: req.total_size_bytes as usize,
            chunk_size: req.chunk_size_bytes,
            chunk_count: req.chunk_count,
            chunks: BTreeMap::new(),
        },
    );
    (
        StatusCode::CREATED,
        Json(InitUploadResponse::Open {
            session_id: sid,
            file_id: None,
            target_folder_id: s.folder_id.clone(),
            chunk_size_bytes: req.chunk_size_bytes,
            chunk_count: req.chunk_count,
            expires_at: "2099-01-01T00:00:00Z".to_string(),
        }),
    )
        .into_response()
}

async fn handle_upload_chunk(
    State(state): State<SharedState>,
    AxumPath((sid, idx)): AxumPath<(String, usize)>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let mut s = state.lock().unwrap();
    s.upload_chunk_requests += 1;
    if s.fail_upload_chunk_500 {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "code": "CHUNK_FAILED", "error": "injected upload failure" })),
        )
            .into_response();
    }
    if s.force_401 {
        return unauthorized_resp();
    }
    if s.force_403 {
        if s.force_403_unverified {
            return (
                StatusCode::FORBIDDEN,
                Json(serde_json::json!({
                    "code": "FORBIDDEN",
                    "error": "different principal denied"
                })),
            )
                .into_response();
        }
        return (
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({
                "code": "FORBIDDEN",
                "error": "root revoked",
                "tenantId": s.tenant_id.clone().unwrap_or_else(|| "tenant-test".to_string()),
                "principalId": s.principal_id.clone().unwrap_or_else(|| "user-test".to_string()),
            })),
        )
            .into_response();
    }
    let provided = headers
        .get("x-chunk-sha256")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();
    let actual = sha256_bytes_hex(&body);
    if provided != actual {
        return (StatusCode::UNPROCESSABLE_ENTITY, "hash mismatch").into_response();
    }
    let sess = match s.sessions.get_mut(&sid) {
        Some(x) => x,
        None => return (StatusCode::NOT_FOUND, "missing session").into_response(),
    };
    sess.chunks.insert(idx, body.to_vec());
    (StatusCode::OK, Json(serde_json::json!({ "ok": true }))).into_response()
}

async fn handle_commit(
    State(state): State<SharedState>,
    AxumPath(sid): AxumPath<String>,
) -> Response {
    let mut s = state.lock().unwrap();
    if s.force_401 {
        return unauthorized_resp();
    }
    if s.force_403 {
        if s.force_403_unverified {
            return (
                StatusCode::FORBIDDEN,
                Json(serde_json::json!({
                    "code": "FORBIDDEN",
                    "error": "different principal denied"
                })),
            )
                .into_response();
        }
        return (
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({
                "code": "FORBIDDEN",
                "error": "root revoked",
                "tenantId": s.tenant_id.clone().unwrap_or_else(|| "tenant-test".to_string()),
                "principalId": s.principal_id.clone().unwrap_or_else(|| "user-test".to_string()),
            })),
        )
            .into_response();
    }
    let sess = match s.sessions.remove(&sid) {
        Some(x) => x,
        None => return (StatusCode::NOT_FOUND, "missing session").into_response(),
    };
    if s.force_commit_conflict {
        s.force_commit_conflict = false;
        let current = s.put_file(&sess.relative_path, b"server-raced-content".to_vec());
        return (
            StatusCode::CONFLICT,
            Json(serde_json::json!({
                "status": "conflict",
                "fileId": current.file_id,
                "currentVersion": current.version.to_string(),
                "currentSha256": current.sha256,
            })),
        )
            .into_response();
    }
    let mut assembled = Vec::with_capacity(sess.total_size);
    for i in 0..sess.chunk_count {
        if let Some(c) = sess.chunks.get(&i) {
            assembled.extend_from_slice(c);
        }
    }
    assert_eq!(sha256_bytes_hex(&assembled), sess.expected_sha256);
    assert_eq!(assembled.len(), sess.total_size);
    let _ = (sess.folder_id, sess.expected_version, sess.chunk_size);
    let rec = s.put_file(&sess.relative_path, assembled);
    if let Some((path, bytes)) = s.mid_upload_edit.take() {
        fs::write(&path, &bytes).unwrap();
        if let Ok(f) = fs::OpenOptions::new().write(true).open(&path) {
            let bumped = std::time::SystemTime::now() + Duration::from_secs(2);
            let _ = f.set_modified(bumped);
        }
    }
    Json(CommitUploadResponse {
        status: "committed".to_string(),
        file_id: rec.file_id,
        relative_path: rec.relative_path,
        version: rec.version.to_string(),
        sha256: rec.sha256,
        size_bytes: rec.bytes.len() as u64,
        seq: s.seq.to_string(),
    })
    .into_response()
}

async fn handle_download_chunk(
    State(state): State<SharedState>,
    AxumPath(file_id): AxumPath<String>,
    uri: Uri,
) -> Response {
    let q = parse_query_map(&uri);
    let offset = q
        .get("offset")
        .and_then(|v| v.parse::<usize>().ok())
        .unwrap_or(0);
    let length = q
        .get("length")
        .and_then(|v| v.parse::<usize>().ok())
        .unwrap_or(0);
    let delay_ms = {
        let mut s = state.lock().unwrap();
        s.download_chunk_requests += 1;
        s.download_chunk_delay_ms
    };
    if delay_ms > 0 {
        tokio::time::sleep(Duration::from_millis(delay_ms)).await;
    }
    let mut s = state.lock().unwrap();
    if s.fail_download_chunk_500 || s.fail_download_file_500.as_deref() == Some(file_id.as_str()) {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(
                serde_json::json!({ "code": "CHUNK_FAILED", "error": "injected download failure" }),
            ),
        )
            .into_response();
    }
    if s.force_401 {
        return unauthorized_resp();
    }
    if s.force_403 {
        if s.force_403_unverified {
            return (
                StatusCode::FORBIDDEN,
                Json(serde_json::json!({
                    "code": "FORBIDDEN",
                    "error": "different principal denied"
                })),
            )
                .into_response();
        }
        return (
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({
                "code": "FORBIDDEN",
                "error": "root revoked",
                "tenantId": s.tenant_id.clone().unwrap_or_else(|| "tenant-test".to_string()),
                "principalId": s.principal_id.clone().unwrap_or_else(|| "user-test".to_string()),
            })),
        )
            .into_response();
    }
    if let Some((path, bytes)) = s.mid_download_edit.take() {
        fs::write(&path, &bytes).unwrap();
    }
    if let Some(target_rel) = s.force_download_403_and_remove.take() {
        s.delete_file(&target_rel);
        return (
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({ "code": "FILE_QUARANTINED", "error": "file revoked" })),
        )
            .into_response();
    }
    if s.force_download_403_keep_visible.is_some() {
        let target_rel = s.force_download_403_keep_visible.clone().unwrap();
        if let Some(rf) = s.files.get(&target_rel) {
            if rf.file_id == file_id {
                s.force_download_403_keep_visible = None;
                return (
                    StatusCode::FORBIDDEN,
                    Json(serde_json::json!({ "code": "DLP_BLOCKED", "error": "temporarily blocked" })),
                )
                    .into_response();
            }
        }
    }
    if let Some(pos) = s
        .force_download_403_keep_visible_set
        .iter()
        .position(|rel| s.files.get(rel).is_some_and(|rf| rf.file_id == file_id))
    {
        s.force_download_403_keep_visible_set.remove(pos);
        return (
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({ "code": "DLP_BLOCKED", "error": "temporarily blocked" })),
        )
            .into_response();
    }
    let f = match s.files.values().find(|x| x.file_id == file_id) {
        Some(x) => x,
        None => return (StatusCode::NOT_FOUND, "missing file").into_response(),
    };
    let end = offset.saturating_add(length).min(f.bytes.len());
    let mut slice = f.bytes[offset..end].to_vec();
    let chunk_sha = sha256_bytes_hex(&slice);
    if s.corrupt_download_chunk && !slice.is_empty() {
        slice[0] ^= 0xff;
    }
    let mut resp = (StatusCode::OK, slice).into_response();
    let h = resp.headers_mut();
    h.insert(
        "x-files-total-size",
        HeaderValue::from_str(&f.bytes.len().to_string()).unwrap(),
    );
    h.insert(
        "x-files-version",
        HeaderValue::from_str(&f.version.to_string()).unwrap(),
    );
    h.insert("x-files-sha256", HeaderValue::from_str(&f.sha256).unwrap());
    h.insert("x-chunk-sha256", HeaderValue::from_str(&chunk_sha).unwrap());
    resp
}

async fn spawn_mock_server(state: SharedState) -> (String, tokio::task::JoinHandle<()>) {
    let app = Router::new()
        .route("/v1/oltp/sync/bootstrap", get(handle_bootstrap))
        .route("/v1/oltp/sync/delta", get(handle_delta))
        .route("/v1/oltp/sync/uploads/init", post(handle_init))
        .route(
            "/v1/oltp/sync/uploads/{session_id}/chunks/{chunk_index}",
            put(handle_upload_chunk),
        )
        .route(
            "/v1/oltp/sync/uploads/{session_id}/commit",
            post(handle_commit),
        )
        .route(
            "/v1/oltp/sync/files/{file_id}/chunks",
            get(handle_download_chunk),
        )
        .with_state(state);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    (format!("http://{addr}"), handle)
}

fn make_config(server: &str, folder_id: &str, dir: &TempDir) -> (SyncClient, SyncConfig) {
    let parsed = parse_base_url(server, false).unwrap();
    let auth = AuthConfig::Bearer("tok-test-123".to_string());
    let cfg = SyncConfig {
        base_url: parsed.clone(),
        folder_id: folder_id.to_string(),
        local_dir: dir.path().to_path_buf(),
        auth: auth.clone(),
        chunk_size_bytes: 4096,
        concurrency: 4,
        request_timeout: Duration::from_secs(5),
        poll_interval: Duration::from_millis(80),
    };
    let client = SyncClient::new(parsed, auth, cfg.request_timeout).unwrap();
    (client, cfg)
}

#[test]
fn rejects_traversal_backslash_and_reserved_paths() {
    assert!(validate_relative_path("../secret").is_err());
    assert!(validate_relative_path("a/../../b").is_err());
    assert!(validate_relative_path("/abs/path").is_err());
    assert!(validate_relative_path("a\\b").is_err());
    assert!(validate_relative_path("a/").is_err());
    assert!(validate_relative_path(" reports/a.txt").is_err());
    assert!(validate_relative_path("reports /a.txt").is_err());
    assert!(validate_relative_path(RESERVED_MANIFEST_NAME).is_err());
    assert!(validate_relative_path(&format!("{RESERVED_TMP_PREFIX}abc")).is_err());
    assert!(validate_relative_path("docs/report.txt").is_ok());

    let c = conflict_copy_relative_path("docs/report.txt", "0123abcd9999").unwrap();
    assert_eq!(c, "docs/report.conflict-0123abcd.txt");
    assert!(is_conflict_copy_name("report.conflict-0123abcd.txt"));
    assert!(is_conflict_copy_name("README.conflict-0123abcd"));
    assert!(!is_conflict_copy_name("report.txt"));
}

#[tokio::test]
async fn parallel_multichunk_pull_push_and_noop_skip() {
    let state = Arc::new(Mutex::new(MockState {
        folder_id: "folder-root".to_string(),
        authz_epoch: "epoch-1".to_string(),
        ..Default::default()
    }));
    let remote_payload: Vec<u8> = (0..(4096 * 3 + 777)).map(|i| (i % 251) as u8).collect();
    state
        .lock()
        .unwrap()
        .put_file("sub/big.bin", remote_payload.clone());
    let (url, _srv) = spawn_mock_server(state.clone()).await;
    let dir = TempDir::new().unwrap();
    let (client, cfg) = make_config(&url, "folder-root", &dir);

    let s1 = run_sync_once(&client, &cfg).await.unwrap();
    assert_eq!(s1.mode, "bootstrap");
    assert_eq!(s1.downloaded, 1);
    assert_eq!(
        fs::read(dir.path().join("sub/big.bin")).unwrap(),
        remote_payload
    );

    // No-op delta sync
    let s2 = run_sync_once(&client, &cfg).await.unwrap();
    assert_eq!(s2.mode, "delta");
    assert_eq!(s2.downloaded, 0);
    assert_eq!(s2.uploaded, 0);
    assert_eq!(s2.skipped, 1);

    // Local multi-chunk create & upload
    let local_upload: Vec<u8> = (0..(4096 * 2 + 123))
        .map(|i| ((i * 7) % 253) as u8)
        .collect();
    fs::write(dir.path().join("up.bin"), &local_upload).unwrap();
    let s3 = run_sync_once(&client, &cfg).await.unwrap();
    assert_eq!(s3.uploaded, 1);
    assert_eq!(
        state.lock().unwrap().files.get("up.bin").unwrap().bytes,
        local_upload
    );
}

#[tokio::test]
async fn corrupted_chunk_fails_closed_and_cleans_temp_files() {
    let state = Arc::new(Mutex::new(MockState {
        folder_id: "folder-root".to_string(),
        authz_epoch: "epoch-1".to_string(),
        corrupt_download_chunk: true,
        ..Default::default()
    }));
    state.lock().unwrap().put_file("bad.bin", vec![42u8; 5000]);
    let (url, _srv) = spawn_mock_server(state).await;
    let dir = TempDir::new().unwrap();
    let (client, cfg) = make_config(&url, "folder-root", &dir);

    let err = run_sync_once(&client, &cfg).await.unwrap_err();
    assert!(
        err.to_string().contains("SHA-256"),
        "unexpected error: {err}"
    );
    assert!(!dir.path().join("bad.bin").exists());
    let leftovers: Vec<_> = fs::read_dir(dir.path())
        .unwrap()
        .filter_map(|e| e.ok())
        .filter(|e| {
            e.file_name()
                .to_string_lossy()
                .starts_with(RESERVED_TMP_PREFIX)
        })
        .collect();
    assert!(leftovers.is_empty(), "temp file leaked: {leftovers:?}");
}

#[tokio::test]
async fn three_way_conflict_commit_race_and_authz_epoch_purge() {
    let state = Arc::new(Mutex::new(MockState {
        folder_id: "folder-root".to_string(),
        authz_epoch: "epoch-1".to_string(),
        ..Default::default()
    }));
    state.lock().unwrap().put_file("doc.txt", b"v1".to_vec());
    state
        .lock()
        .unwrap()
        .put_file("secret.txt", b"top-secret".to_vec());
    let (url, _srv) = spawn_mock_server(state.clone()).await;
    let dir = TempDir::new().unwrap();
    let (client, cfg) = make_config(&url, "folder-root", &dir);

    run_sync_once(&client, &cfg).await.unwrap();

    // 3-way conflict via remote update + local edit
    state
        .lock()
        .unwrap()
        .put_file("doc.txt", b"remote-v2".to_vec());
    let local_edit = b"local-diverged".to_vec();
    let local_short = &sha256_bytes_hex(&local_edit)[..8];
    fs::write(dir.path().join("doc.txt"), &local_edit).unwrap();
    let s2 = run_sync_once(&client, &cfg).await.unwrap();
    assert_eq!(s2.conflicts, 1);
    assert_eq!(fs::read(dir.path().join("doc.txt")).unwrap(), b"remote-v2");
    assert_eq!(
        fs::read(dir.path().join(format!("doc.conflict-{local_short}.txt"))).unwrap(),
        local_edit
    );

    // 409 commit race conflict recovery
    state.lock().unwrap().force_commit_conflict = true;
    let race_local = b"race-local-bytes".to_vec();
    let race_short = &sha256_bytes_hex(&race_local)[..8];
    fs::write(dir.path().join("race.txt"), &race_local).unwrap();
    let s3 = run_sync_once(&client, &cfg).await.unwrap();
    assert_eq!(s3.conflicts, 1);
    assert_eq!(
        fs::read(dir.path().join("race.txt")).unwrap(),
        b"server-raced-content"
    );
    assert_eq!(
        fs::read(dir.path().join(format!("race.conflict-{race_short}.txt"))).unwrap(),
        race_local
    );

    // authz_epoch reset + revocation purges secret.txt locally
    {
        let mut s = state.lock().unwrap();
        s.authz_epoch = "epoch-2".to_string();
        s.delete_file("secret.txt");
    }
    let s4 = run_sync_once(&client, &cfg).await.unwrap();
    assert!(s4.reset_required);
    assert_eq!(s4.deleted_local, 1);
    assert!(!dir.path().join("secret.txt").exists());
}

#[tokio::test]
async fn watch_syncs_and_exits_immediately_on_401_and_shutdown() {
    let state = Arc::new(Mutex::new(MockState {
        folder_id: "folder-root".to_string(),
        authz_epoch: "epoch-1".to_string(),
        ..Default::default()
    }));
    let (url, _srv) = spawn_mock_server(state.clone()).await;
    let dir = TempDir::new().unwrap();
    let (client, cfg) = make_config(&url, "folder-root", &dir);

    let (tx, rx) = watch::channel(false);
    let task = tokio::spawn({
        let c = client.clone();
        let g = cfg.clone();
        async move { run_watch(&c, &g, rx).await }
    });
    tokio::time::sleep(Duration::from_millis(120)).await;
    state.lock().unwrap().force_401 = true;
    let res = tokio::time::timeout(Duration::from_secs(3), task)
        .await
        .expect("watch should exit on 401")
        .unwrap();
    assert!(res.unwrap_err().is_auth_revoked());
    drop(tx);

    // Clean shutdown path
    state.lock().unwrap().force_401 = false;
    let (tx2, rx2) = watch::channel(false);
    let task2 = tokio::spawn(async move { run_watch(&client, &cfg, rx2).await });
    tokio::time::sleep(Duration::from_millis(120)).await;
    let _ = tx2.send(true);
    let res2 = tokio::time::timeout(Duration::from_secs(3), task2)
        .await
        .expect("watch should exit on shutdown")
        .unwrap();
    assert!(res2.is_ok());
}

#[cfg(unix)]
#[tokio::test]
async fn rejects_symlink_inside_sync_root() {
    let state = Arc::new(Mutex::new(MockState {
        folder_id: "folder-root".to_string(),
        authz_epoch: "epoch-1".to_string(),
        ..Default::default()
    }));
    let (url, _srv) = spawn_mock_server(state).await;
    let dir = TempDir::new().unwrap();
    let outside = TempDir::new().unwrap();
    let secret = outside.path().join("outside.txt");
    fs::write(&secret, b"escape").unwrap();
    std::os::unix::fs::symlink(&secret, dir.path().join("link.txt")).unwrap();

    let (client, cfg) = make_config(&url, "folder-root", &dir);
    let err = run_sync_once(&client, &cfg).await.unwrap_err();
    assert!(
        err.to_string().contains("symlink"),
        "unexpected error: {err}"
    );
}

#[tokio::test]
async fn upload_does_not_skip_intervening_remote_changes_on_cursor() {
    let state = Arc::new(Mutex::new(MockState {
        folder_id: "folder-root".to_string(),
        authz_epoch: "epoch-1".to_string(),
        ..Default::default()
    }));
    state.lock().unwrap().put_file("base.txt", b"base".to_vec());
    let (url, _srv) = spawn_mock_server(state.clone()).await;
    let dir = TempDir::new().unwrap();
    let (client, cfg) = make_config(&url, "folder-root", &dir);

    let b1 = run_sync_once(&client, &cfg).await.unwrap();
    assert_eq!(b1.cursor_seq, 1);

    // Upload mine.txt (server assigns seq 2); manifest cursor MUST stay at 1
    // (the last fully consumed delta watermark) so intervening changes are never skipped.
    fs::write(dir.path().join("mine.txt"), b"mine").unwrap();
    let u1 = run_sync_once(&client, &cfg).await.unwrap();
    assert_eq!(u1.uploaded, 1);
    assert_eq!(
        u1.cursor_seq, 1,
        "upload commit must not advance download cursor"
    );

    // Next delta pulls seq 3 (other.txt) and safely skips seq 2 (mine.txt, matching sha256).
    state
        .lock()
        .unwrap()
        .put_file("other.txt", b"other".to_vec());
    let d1 = run_sync_once(&client, &cfg).await.unwrap();
    assert_eq!(d1.downloaded, 1);
    assert_eq!(fs::read(dir.path().join("other.txt")).unwrap(), b"other");
    assert_eq!(d1.cursor_seq, 3);
}

#[tokio::test]
async fn preserves_local_edits_on_remote_move_and_forced_bootstrap() {
    let state = Arc::new(Mutex::new(MockState {
        folder_id: "folder-root".to_string(),
        authz_epoch: "epoch-1".to_string(),
        ..Default::default()
    }));
    state
        .lock()
        .unwrap()
        .put_file("old/doc.txt", b"v1".to_vec());
    state.lock().unwrap().put_file("edit.txt", b"base".to_vec());
    let (url, _srv) = spawn_mock_server(state.clone()).await;
    let dir = TempDir::new().unwrap();
    let (client, cfg) = make_config(&url, "folder-root", &dir);

    run_sync_once(&client, &cfg).await.unwrap();

    // 1. Remote moves old/doc.txt -> new/doc.txt while local old/doc.txt has unsynced edits.
    let old_local_edit = b"unsynced-move-edit".to_vec();
    let old_short = &sha256_bytes_hex(&old_local_edit)[..8];
    fs::write(dir.path().join("old/doc.txt"), &old_local_edit).unwrap();
    {
        let mut s = state.lock().unwrap();
        let mut moved = s.files.remove("old/doc.txt").unwrap();
        moved.relative_path = "new/doc.txt".to_string();
        moved.version += 1;
        s.files.insert("new/doc.txt".to_string(), moved);
        s.authz_epoch = "epoch-2".to_string();
    }

    // 2. Simultaneously, edit.txt has local-only edit while remote content is unchanged across epoch-2.
    let local_only_edit = b"local-only-edit-survives-bootstrap".to_vec();
    fs::write(dir.path().join("edit.txt"), &local_only_edit).unwrap();

    let s2 = run_sync_once(&client, &cfg).await.unwrap();
    assert!(s2.reset_required);
    assert_eq!(
        fs::read(dir.path().join(format!("old/doc.conflict-{old_short}.txt"))).unwrap(),
        old_local_edit
    );
    assert_eq!(fs::read(dir.path().join("new/doc.txt")).unwrap(), b"v1");
    assert!(!dir.path().join("old/doc.txt").exists());
    assert_eq!(
        fs::read(dir.path().join("edit.txt")).unwrap(),
        local_only_edit
    );
    assert_eq!(
        state.lock().unwrap().files.get("edit.txt").unwrap().bytes,
        local_only_edit
    );
    assert_eq!(s2.uploaded, 1);
    assert_eq!(s2.conflicts, 1);
}

#[test]
fn bounds_conflict_copy_names_for_long_utf8_and_deep_paths() {
    let sha = "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789";

    // 255-byte ASCII filename
    let long_ascii = format!("{}.txt", "a".repeat(251));
    assert_eq!(long_ascii.len(), 255);
    let c1 = conflict_copy_relative_path(&long_ascii, sha).unwrap();
    assert!(c1.len() <= 255, "len={}", c1.len());
    assert!(is_conflict_copy_name(&c1));
    assert!(c1.ends_with(".conflict-abcdef01.txt"));

    // 255-byte multibyte UTF-8 filename (Japanese 3-byte chars)
    let long_utf8 = format!("{}.pdf", "あ".repeat(83));
    assert!(long_utf8.len() <= 255);
    let c2 = conflict_copy_relative_path(&long_utf8, sha).unwrap();
    assert!(c2.len() <= 255, "len={}", c2.len());
    assert!(is_conflict_copy_name(&c2));
    assert!(c2.ends_with(".conflict-abcdef01.pdf"));

    // Deep path leaving 20 bytes in parent directory (fits in place by dropping extension)
    let deep_dir = format!(
        "{}/{}/{}/{}",
        "d".repeat(250),
        "e".repeat(250),
        "f".repeat(250),
        "g".repeat(250)
    );
    let deep_path = format!("{deep_dir}/x.txt");
    assert!(deep_path.len() <= 1024);
    let c3 = conflict_copy_relative_path(&deep_path, sha).unwrap();
    assert!(c3.len() <= 1024, "len={}", c3.len());
    assert!(is_conflict_copy_name(c3.rsplit('/').next().unwrap()));

    // Deeper path leaving < 19 bytes in parent directory (falls back to bounded root name)
    let deeper_dir = format!(
        "{}/{}/{}/{}",
        "d".repeat(255),
        "e".repeat(255),
        "f".repeat(255),
        "g".repeat(240)
    );
    let deeper_path = format!("{deeper_dir}/x.txt");
    assert!(deeper_path.len() <= 1024);
    let c4 = conflict_copy_relative_path(&deeper_path, sha).unwrap();
    assert!(!c4.contains('/'), "expected root fallback: {c4}");
    assert!(c4.len() <= 64);
    assert!(is_conflict_copy_name(&c4));
}

#[tokio::test]
async fn rejects_manifest_reuse_by_different_principal() {
    let state = Arc::new(Mutex::new(MockState {
        folder_id: "folder-root".to_string(),
        authz_epoch: "epoch-1".to_string(),
        tenant_id: Some("tenant-a".to_string()),
        principal_id: Some("user-1".to_string()),
        ..Default::default()
    }));
    state
        .lock()
        .unwrap()
        .put_file("a.txt", b"secret-a".to_vec());
    let (url, _srv) = spawn_mock_server(state.clone()).await;
    let dir = TempDir::new().unwrap();
    let (client, cfg) = make_config(&url, "folder-root", &dir);

    run_sync_once(&client, &cfg).await.unwrap();

    // Switch authenticated principal on the same local directory with identical authz_epoch.
    state.lock().unwrap().principal_id = Some("user-2".to_string());
    let err = run_sync_once(&client, &cfg).await.unwrap_err();
    assert!(
        err.to_string()
            .contains("different authenticated principal"),
        "unexpected error: {err}"
    );
}

#[tokio::test]
async fn preserves_edits_written_while_download_is_in_progress() {
    let state = Arc::new(Mutex::new(MockState {
        folder_id: "folder-root".to_string(),
        authz_epoch: "epoch-1".to_string(),
        ..Default::default()
    }));
    state.lock().unwrap().put_file("live.txt", b"v1".to_vec());
    let (url, _srv) = spawn_mock_server(state.clone()).await;
    let dir = TempDir::new().unwrap();
    let (client, cfg) = make_config(&url, "folder-root", &dir);

    run_sync_once(&client, &cfg).await.unwrap();

    // Remote updates live.txt -> v2; during the chunk download request, simulate user saving local edit.
    state
        .lock()
        .unwrap()
        .put_file("live.txt", b"remote-v2".to_vec());
    let mid_edit = b"edited-during-download".to_vec();
    let short8 = &sha256_bytes_hex(&mid_edit)[..8];
    state.lock().unwrap().mid_download_edit = Some((dir.path().join("live.txt"), mid_edit.clone()));

    let s2 = run_sync_once(&client, &cfg).await.unwrap();
    assert_eq!(s2.conflicts, 1);
    assert_eq!(fs::read(dir.path().join("live.txt")).unwrap(), b"remote-v2");
    assert_eq!(
        fs::read(dir.path().join(format!("live.conflict-{short8}.txt"))).unwrap(),
        mid_edit
    );
}

#[test]
fn effective_upload_chunk_size_keeps_chunk_count_within_server_limit() {
    let size_17m: u64 = 17 * 1024 * 1024;
    let eff_17m = effective_upload_chunk_size(size_17m, 4096);
    assert!(size_17m.div_ceil(eff_17m as u64) <= 4096);
    assert_eq!(eff_17m % 4096, 0);

    let size_64m: u64 = 64 * 1024 * 1024;
    let eff_64m = effective_upload_chunk_size(size_64m, 4096);
    assert!(size_64m.div_ceil(eff_64m as u64) <= 4096);
    assert!(eff_64m <= 8 * 1024 * 1024);

    assert_eq!(effective_upload_chunk_size(1024 * 1024, 65536), 65536);
}

#[tokio::test]
async fn edited_existing_conflict_copy_does_not_discard_working_bytes() {
    let state = Arc::new(Mutex::new(MockState {
        folder_id: "folder-root".to_string(),
        authz_epoch: "epoch-1".to_string(),
        ..Default::default()
    }));
    state.lock().unwrap().put_file("doc.txt", b"v1".to_vec());
    let (url, _srv) = spawn_mock_server(state.clone()).await;
    let dir = TempDir::new().unwrap();
    let (client, cfg) = make_config(&url, "folder-root", &dir);
    run_sync_once(&client, &cfg).await.unwrap();

    // User creates a modified file at the deterministic conflict copy path first.
    let repeated_edit = b"repeated-local-edit".to_vec();
    let sha = sha256_bytes_hex(&repeated_edit);
    let primary_conflict = conflict_copy_relative_path("doc.txt", &sha).unwrap();
    fs::write(
        dir.path().join(&primary_conflict),
        b"user-edited-old-conflict-copy",
    )
    .unwrap();

    // Remote advances to v2 while working file has `repeated_edit`.
    state
        .lock()
        .unwrap()
        .put_file("doc.txt", b"remote-v2".to_vec());
    fs::write(dir.path().join("doc.txt"), &repeated_edit).unwrap();
    let s2 = run_sync_once(&client, &cfg).await.unwrap();
    assert_eq!(s2.conflicts, 1);

    // Primary conflict copy kept user's edits, AND a secondary copy preserved `repeated_edit`.
    assert_eq!(
        fs::read(dir.path().join(&primary_conflict)).unwrap(),
        b"user-edited-old-conflict-copy"
    );
    let alt_hash = sha256_bytes_hex(format!("{sha}:1").as_bytes());
    let alt_conflict = conflict_copy_relative_path("doc.txt", &alt_hash).unwrap();
    assert_eq!(
        fs::read(dir.path().join(&alt_conflict)).unwrap(),
        repeated_edit
    );
}

#[tokio::test]
async fn root_403_revocation_purges_tracked_files_and_clears_manifest() {
    let state = Arc::new(Mutex::new(MockState {
        folder_id: "folder-root".to_string(),
        authz_epoch: "epoch-1".to_string(),
        ..Default::default()
    }));
    state
        .lock()
        .unwrap()
        .put_file("secret.txt", b"sensitive".to_vec());
    let (url, _srv) = spawn_mock_server(state.clone()).await;
    let dir = TempDir::new().unwrap();
    let (client, cfg) = make_config(&url, "folder-root", &dir);

    run_sync_once(&client, &cfg).await.unwrap();
    assert!(dir.path().join("secret.txt").exists());
    assert!(dir.path().join(RESERVED_MANIFEST_NAME).exists());

    state.lock().unwrap().force_403 = true;
    let err = run_sync_once(&client, &cfg).await.unwrap_err();
    assert!(err.is_auth_revoked());
    assert!(!dir.path().join("secret.txt").exists());
    assert!(!dir.path().join(RESERVED_MANIFEST_NAME).exists());
}

#[tokio::test]
async fn unverified_root_403_does_not_purge_bound_files() {
    let state = Arc::new(Mutex::new(MockState {
        folder_id: "folder-root".to_string(),
        authz_epoch: "epoch-1".to_string(),
        ..Default::default()
    }));
    state
        .lock()
        .unwrap()
        .put_file("keep-me.txt", b"unsynced-safe".to_vec());
    let (url, _srv) = spawn_mock_server(state.clone()).await;
    let dir = TempDir::new().unwrap();
    let (client, cfg) = make_config(&url, "folder-root", &dir);

    run_sync_once(&client, &cfg).await.unwrap();
    assert!(dir.path().join("keep-me.txt").exists());

    {
        let mut s = state.lock().unwrap();
        s.force_403 = true;
        s.force_403_unverified = true;
    }
    let err = run_sync_once(&client, &cfg).await.unwrap_err();
    assert!(err.is_auth_revoked());
    assert!(dir.path().join("keep-me.txt").exists());
    assert!(dir.path().join(RESERVED_MANIFEST_NAME).exists());
}

#[tokio::test]
async fn file_level_403_refreshes_visibility_and_purges_only_revoked_file() {
    let state = Arc::new(Mutex::new(MockState {
        folder_id: "folder-root".to_string(),
        authz_epoch: "epoch-1".to_string(),
        ..Default::default()
    }));
    state.lock().unwrap().put_file("stay.txt", b"ok".to_vec());
    state
        .lock()
        .unwrap()
        .put_file("drop.txt", b"will-be-revoked".to_vec());
    let (url, _srv) = spawn_mock_server(state.clone()).await;
    let dir = TempDir::new().unwrap();
    let (client, cfg) = make_config(&url, "folder-root", &dir);

    run_sync_once(&client, &cfg).await.unwrap();
    assert!(dir.path().join("drop.txt").exists());

    {
        let mut s = state.lock().unwrap();
        s.put_file("drop.txt", b"updated-then-quarantined".to_vec());
        s.force_download_403_and_remove = Some("drop.txt".to_string());
    }
    let s2 = run_sync_once(&client, &cfg).await.unwrap();
    assert_eq!(s2.deleted_local, 1);
    assert!(!dir.path().join("drop.txt").exists());
    assert!(dir.path().join("stay.txt").exists());
}

#[tokio::test]
async fn directory_target_collision_preserves_directory_and_continues_sync() {
    let state = Arc::new(Mutex::new(MockState {
        folder_id: "folder-root".to_string(),
        authz_epoch: "epoch-1".to_string(),
        ..Default::default()
    }));
    state.lock().unwrap().put_file("ok.txt", b"good".to_vec());
    state
        .lock()
        .unwrap()
        .put_file("reports", b"remote-regular-file".to_vec());
    let (url, _srv) = spawn_mock_server(state).await;
    let dir = TempDir::new().unwrap();
    fs::create_dir_all(dir.path().join("reports")).unwrap();
    fs::write(dir.path().join("reports/notes.txt"), b"keep-local-dir").unwrap();

    let (client, cfg) = make_config(&url, "folder-root", &dir);
    let s = run_sync_once(&client, &cfg).await.unwrap();
    assert_eq!(s.conflicts, 1);
    assert_eq!(s.downloaded, 1);
    assert_eq!(fs::read(dir.path().join("ok.txt")).unwrap(), b"good");
    assert_eq!(
        fs::read(dir.path().join("reports/notes.txt")).unwrap(),
        b"keep-local-dir"
    );

    // Once the obstructing directory is removed, the queued remote file converges
    // on the next sync cycle without requiring another remote delta or epoch bump.
    fs::remove_dir_all(dir.path().join("reports")).unwrap();
    let s2 = run_sync_once(&client, &cfg).await.unwrap();
    assert_eq!(s2.downloaded, 1);
    assert_eq!(
        fs::read(dir.path().join("reports")).unwrap(),
        b"remote-regular-file"
    );
}

#[tokio::test]
async fn denied_visible_download_is_retried_and_persists_earlier_downloads_on_error() {
    let state = Arc::new(Mutex::new(MockState {
        folder_id: "folder-root".to_string(),
        authz_epoch: "epoch-1".to_string(),
        ..Default::default()
    }));
    state.lock().unwrap().put_file("a.txt", b"alpha".to_vec());
    state
        .lock()
        .unwrap()
        .put_file("dlp.txt", b"initial".to_vec());
    let (url, _srv) = spawn_mock_server(state.clone()).await;
    let dir = TempDir::new().unwrap();
    let (client, cfg) = make_config(&url, "folder-root", &dir);

    run_sync_once(&client, &cfg).await.unwrap();

    // Update dlp.txt remotely; first download attempt returns 403 while still visible.
    {
        let mut s = state.lock().unwrap();
        s.put_file("dlp.txt", b"after-rule-disabled".to_vec());
        s.force_download_403_keep_visible = Some("dlp.txt".to_string());
    }
    let s2 = run_sync_once(&client, &cfg).await.unwrap();
    assert_eq!(s2.skipped, 2); // 1 unchanged (a.txt) + 1 deferred DLP denial (dlp.txt)
    assert_eq!(fs::read(dir.path().join("dlp.txt")).unwrap(), b"initial");

    // On the next cycle (with NO new delta or epoch bump), pending retry downloads dlp.txt!
    let s3 = run_sync_once(&client, &cfg).await.unwrap();
    assert_eq!(s3.downloaded, 1);
    assert_eq!(
        fs::read(dir.path().join("dlp.txt")).unwrap(),
        b"after-rule-disabled"
    );

    // Also verify incremental persistence: if initial bootstrap downloads succeed and a subsequent
    // upload fails (500), downloaded files are already tracked in manifest/journal so root 403 purges them.
    let dir2 = TempDir::new().unwrap();
    let (client2, cfg2) = make_config(&url, "folder-root", &dir2);
    fs::write(dir2.path().join("later-fail.txt"), b"triggers-500").unwrap();
    state.lock().unwrap().fail_upload_chunk_500 = true;
    let err = run_sync_once(&client2, &cfg2).await.unwrap_err();
    assert!(err.to_string().contains("500"));
    assert!(dir2.path().join("a.txt").exists());
    assert!(dir2.path().join(RESERVED_MANIFEST_NAME).exists());
    // Now revoke root -> a.txt is purged because ownership was persisted incrementally!
    {
        let mut s = state.lock().unwrap();
        s.fail_upload_chunk_500 = false;
        s.force_403 = true;
    }
    let err2 = run_sync_once(&client2, &cfg2).await.unwrap_err();
    assert!(err2.is_auth_revoked());
    assert!(!dir2.path().join("a.txt").exists());
}

#[tokio::test]
async fn regular_file_blocking_parent_directory_preserves_file_and_continues_sync() {
    let state = Arc::new(Mutex::new(MockState {
        folder_id: "folder-root".to_string(),
        authz_epoch: "epoch-1".to_string(),
        ..Default::default()
    }));
    state.lock().unwrap().put_file("ok.txt", b"good".to_vec());
    state
        .lock()
        .unwrap()
        .put_file("reports/notes.txt", b"remote-child".to_vec());
    let (url, _srv) = spawn_mock_server(state).await;
    let dir = TempDir::new().unwrap();
    fs::write(dir.path().join("reports"), b"blocking-local-file").unwrap();

    let (client, cfg) = make_config(&url, "folder-root", &dir);
    let s = run_sync_once(&client, &cfg).await.unwrap();
    assert_eq!(s.conflicts, 1);
    assert_eq!(s.downloaded, 1);
    assert_eq!(fs::read(dir.path().join("ok.txt")).unwrap(), b"good");
    assert_eq!(
        fs::read(dir.path().join("reports")).unwrap(),
        b"blocking-local-file"
    );

    // Once the obstructing regular file is removed, the queued remote child file converges
    // on the next sync cycle without requiring another remote delta or epoch bump.
    fs::remove_file(dir.path().join("reports")).unwrap();
    let s2 = run_sync_once(&client, &cfg).await.unwrap();
    assert_eq!(s2.downloaded, 1);
    assert_eq!(
        fs::read(dir.path().join("reports/notes.txt")).unwrap(),
        b"remote-child"
    );
}

#[tokio::test]
async fn root_403_revocation_continues_past_obstructed_directory_and_retains_failed_entry() {
    let state = Arc::new(Mutex::new(MockState {
        folder_id: "folder-root".to_string(),
        authz_epoch: "epoch-1".to_string(),
        ..Default::default()
    }));
    state
        .lock()
        .unwrap()
        .put_file("a.txt", b"obstructed-after-sync".to_vec());
    state
        .lock()
        .unwrap()
        .put_file("b.txt", b"must-be-purged".to_vec());
    let (url, _srv) = spawn_mock_server(state.clone()).await;
    let dir = TempDir::new().unwrap();
    let (client, cfg) = make_config(&url, "folder-root", &dir);

    run_sync_once(&client, &cfg).await.unwrap();
    assert!(dir.path().join("a.txt").exists());
    assert!(dir.path().join("b.txt").exists());

    // Replace tracked file a.txt with a directory before root access is revoked.
    fs::remove_file(dir.path().join("a.txt")).unwrap();
    fs::create_dir_all(dir.path().join("a.txt")).unwrap();
    fs::write(dir.path().join("a.txt/keep.txt"), b"preserve-dir").unwrap();

    state.lock().unwrap().force_403 = true;
    let err = run_sync_once(&client, &cfg).await.unwrap_err();
    assert!(err.is_auth_revoked());
    // Unrelated file b.txt MUST be purged even though a.txt failed cleanup.
    assert!(!dir.path().join("b.txt").exists());
    // Obstructing directory MUST be preserved.
    assert_eq!(
        fs::read(dir.path().join("a.txt/keep.txt")).unwrap(),
        b"preserve-dir"
    );
    // Manifest retains only the failed entry a.txt for retry.
    let manifest_bytes = fs::read(dir.path().join(RESERVED_MANIFEST_NAME)).unwrap();
    let manifest_json: serde_json::Value = serde_json::from_slice(&manifest_bytes).unwrap();
    let files = manifest_json["files"].as_object().unwrap();
    assert_eq!(files.len(), 1);
    assert!(files.contains_key("a.txt"));

    // After removing the obstruction, retrying root 403 clears the remaining manifest cleanly.
    fs::remove_dir_all(dir.path().join("a.txt")).unwrap();
    let err2 = run_sync_once(&client, &cfg).await.unwrap_err();
    assert!(err2.is_auth_revoked());
    assert!(!dir.path().join(RESERVED_MANIFEST_NAME).exists());
}

#[tokio::test]
async fn pending_download_cleared_when_remote_reverts_to_local_sha() {
    let state = Arc::new(Mutex::new(MockState {
        folder_id: "folder-root".to_string(),
        authz_epoch: "epoch-1".to_string(),
        ..Default::default()
    }));
    state.lock().unwrap().put_file("doc.txt", b"v1".to_vec());
    let (url, _srv) = spawn_mock_server(state.clone()).await;
    let dir = TempDir::new().unwrap();
    let (client, cfg) = make_config(&url, "folder-root", &dir);

    run_sync_once(&client, &cfg).await.unwrap();
    assert_eq!(fs::read(dir.path().join("doc.txt")).unwrap(), b"v1");

    // Publish v2 which fails with DLP 403 while still visible -> queued in pending_downloads.
    {
        let mut s = state.lock().unwrap();
        s.put_file("doc.txt", b"v2-blocked".to_vec());
        s.force_download_403_keep_visible = Some("doc.txt".to_string());
    }
    let s2 = run_sync_once(&client, &cfg).await.unwrap();
    assert_eq!(s2.skipped, 1);

    // Publish v3 restoring v1's exact bytes -> upsert reconciles via SHA match and MUST clear pending v2.
    state.lock().unwrap().put_file("doc.txt", b"v1".to_vec());
    let s3 = run_sync_once(&client, &cfg).await.unwrap();
    assert_eq!(s3.downloaded, 0);
    let manifest_bytes = fs::read(dir.path().join(RESERVED_MANIFEST_NAME)).unwrap();
    let manifest_json: serde_json::Value = serde_json::from_slice(&manifest_bytes).unwrap();
    assert!(manifest_json["pendingDownloads"]
        .as_object()
        .unwrap()
        .is_empty());

    // Subsequent sync and local upload proceed cleanly without stale v2 FILE_VERSION_MISMATCH.
    fs::write(dir.path().join("doc.txt"), b"v4-local-edit").unwrap();
    let s4 = run_sync_once(&client, &cfg).await.unwrap();
    assert_eq!(s4.uploaded, 1);
    assert_eq!(
        state.lock().unwrap().files.get("doc.txt").unwrap().bytes,
        b"v4-local-edit"
    );
}

#[tokio::test]
async fn bootstrap_revocation_continues_past_obstructed_directory_and_retries() {
    let state = Arc::new(Mutex::new(MockState {
        folder_id: "folder-root".to_string(),
        authz_epoch: "epoch-1".to_string(),
        ..Default::default()
    }));
    state
        .lock()
        .unwrap()
        .put_file("a.txt", b"obstructed-before-bootstrap".to_vec());
    state
        .lock()
        .unwrap()
        .put_file("b.txt", b"must-be-purged-in-bootstrap".to_vec());
    state
        .lock()
        .unwrap()
        .put_file("stay.txt", b"still-visible".to_vec());
    let (url, _srv) = spawn_mock_server(state.clone()).await;
    let dir = TempDir::new().unwrap();
    let (client, cfg) = make_config(&url, "folder-root", &dir);

    run_sync_once(&client, &cfg).await.unwrap();

    // Replace tracked file a.txt with a directory, then revoke a.txt and b.txt while bumping epoch.
    fs::remove_file(dir.path().join("a.txt")).unwrap();
    fs::create_dir_all(dir.path().join("a.txt")).unwrap();
    fs::write(dir.path().join("a.txt/keep.txt"), b"preserve-local-dir").unwrap();
    {
        let mut s = state.lock().unwrap();
        s.authz_epoch = "epoch-2".to_string();
        s.delete_file("a.txt");
        s.delete_file("b.txt");
    }

    let s2 = run_sync_once(&client, &cfg).await.unwrap();
    assert!(s2.reset_required);
    // Unrelated revoked file b.txt MUST be purged even though a.txt failed cleanup.
    assert!(!dir.path().join("b.txt").exists());
    assert!(dir.path().join("stay.txt").exists());
    assert_eq!(
        fs::read(dir.path().join("a.txt/keep.txt")).unwrap(),
        b"preserve-local-dir"
    );
    // Failed entry a.txt remains tracked and authz_epoch stays unset so bootstrap retries cleanup.
    let manifest_bytes = fs::read(dir.path().join(RESERVED_MANIFEST_NAME)).unwrap();
    let manifest_json: serde_json::Value = serde_json::from_slice(&manifest_bytes).unwrap();
    assert!(manifest_json["files"]
        .as_object()
        .unwrap()
        .contains_key("a.txt"));
    assert!(manifest_json["authzEpoch"].is_null());

    // After removing the obstructing directory, the next sync re-runs bootstrap and clears a.txt.
    fs::remove_dir_all(dir.path().join("a.txt")).unwrap();
    let s3 = run_sync_once(&client, &cfg).await.unwrap();
    assert_eq!(s3.mode, "bootstrap");
    let manifest_bytes2 = fs::read(dir.path().join(RESERVED_MANIFEST_NAME)).unwrap();
    let manifest_json2: serde_json::Value = serde_json::from_slice(&manifest_bytes2).unwrap();
    assert!(!manifest_json2["files"]
        .as_object()
        .unwrap()
        .contains_key("a.txt"));
    assert!(manifest_json2["authzEpoch"].is_string());
}

#[tokio::test]
async fn chunk_transfers_stop_scheduling_after_first_worker_error() {
    let state = Arc::new(Mutex::new(MockState {
        folder_id: "folder-root".to_string(),
        authz_epoch: "epoch-1".to_string(),
        ..Default::default()
    }));
    // 10 chunks of 4096 bytes each.
    state
        .lock()
        .unwrap()
        .put_file("big.bin", vec![0x42u8; 4096 * 10]);
    let (url, _srv) = spawn_mock_server(state.clone()).await;
    let dir = TempDir::new().unwrap();
    let (client, mut cfg) = make_config(&url, "folder-root", &dir);
    cfg.chunk_size_bytes = 4096;
    cfg.concurrency = 1;

    // 1. Download fails on chunk 0 -> remaining 9 chunks MUST NOT be scheduled.
    state.lock().unwrap().fail_download_chunk_500 = true;
    let dl_err = run_sync_once(&client, &cfg).await.unwrap_err();
    assert!(!dl_err.to_string().is_empty());
    assert_eq!(state.lock().unwrap().download_chunk_requests, 1);

    // 2. Upload fails on chunk 0 -> remaining 9 chunks MUST NOT be scheduled.
    state.lock().unwrap().fail_download_chunk_500 = false;
    state.lock().unwrap().files.clear();
    fs::write(dir.path().join("up.bin"), vec![0x24u8; 4096 * 10]).unwrap();
    state.lock().unwrap().fail_upload_chunk_500 = true;
    let up_err = run_sync_once(&client, &cfg).await.unwrap_err();
    assert!(!up_err.to_string().is_empty());
    assert_eq!(state.lock().unwrap().upload_chunk_requests, 1);
}

#[tokio::test]
async fn moved_file_with_obstructed_old_path_directory_preserves_dir_and_continues() {
    let state = Arc::new(Mutex::new(MockState {
        folder_id: "folder-root".to_string(),
        authz_epoch: "epoch-1".to_string(),
        ..Default::default()
    }));
    state
        .lock()
        .unwrap()
        .put_file("old/doc.txt", b"original-doc".to_vec());
    state
        .lock()
        .unwrap()
        .put_file("other.txt", b"initial-other".to_vec());
    let (url, _srv) = spawn_mock_server(state.clone()).await;
    let dir = TempDir::new().unwrap();
    let (client, cfg) = make_config(&url, "folder-root", &dir);

    run_sync_once(&client, &cfg).await.unwrap();

    // Replace local old/doc.txt with a directory containing a user file.
    fs::remove_file(dir.path().join("old/doc.txt")).unwrap();
    fs::create_dir_all(dir.path().join("old/doc.txt")).unwrap();
    fs::write(dir.path().join("old/doc.txt/keep.txt"), b"preserve-old-dir").unwrap();

    // Move old/doc.txt -> new/doc.txt on the server, update other.txt, and bump epoch.
    {
        let mut s = state.lock().unwrap();
        let mut moved = s.files.remove("old/doc.txt").unwrap();
        moved.relative_path = "new/doc.txt".to_string();
        moved.version += 1;
        s.files.insert("new/doc.txt".to_string(), moved);
        s.put_file("other.txt", b"updated".to_vec());
        s.authz_epoch = "epoch-2".to_string();
    }

    let s2 = run_sync_once(&client, &cfg).await.unwrap();
    assert!(s2.conflicts >= 1);
    assert_eq!(fs::read(dir.path().join("other.txt")).unwrap(), b"updated");
    assert_eq!(
        fs::read(dir.path().join("old/doc.txt/keep.txt")).unwrap(),
        b"preserve-old-dir"
    );
    let manifest_bytes = fs::read(dir.path().join(RESERVED_MANIFEST_NAME)).unwrap();
    let manifest_json: serde_json::Value = serde_json::from_slice(&manifest_bytes).unwrap();
    assert!(manifest_json["files"]
        .as_object()
        .unwrap()
        .contains_key("old/doc.txt"));
    assert!(manifest_json["pendingDownloads"]
        .as_object()
        .unwrap()
        .values()
        .any(|v| v["relativePath"] == "new/doc.txt"));

    // Once the obstructing directory is removed, the next cycle completes the relocation.
    fs::remove_dir_all(dir.path().join("old/doc.txt")).unwrap();
    let s3 = run_sync_once(&client, &cfg).await.unwrap();
    assert_eq!(s3.downloaded, 1);
    assert_eq!(
        fs::read(dir.path().join("new/doc.txt")).unwrap(),
        b"original-doc"
    );
    let manifest_bytes2 = fs::read(dir.path().join(RESERVED_MANIFEST_NAME)).unwrap();
    let manifest_json2: serde_json::Value = serde_json::from_slice(&manifest_bytes2).unwrap();
    assert!(!manifest_json2["files"]
        .as_object()
        .unwrap()
        .contains_key("old/doc.txt"));
    assert!(manifest_json2["files"]
        .as_object()
        .unwrap()
        .contains_key("new/doc.txt"));
    assert!(manifest_json2["pendingDownloads"]
        .as_object()
        .unwrap()
        .is_empty());
}

#[tokio::test]
async fn unsupported_remote_path_preserves_local_edits_and_still_purges_on_revocation() {
    let state = Arc::new(Mutex::new(MockState {
        folder_id: "folder-root".to_string(),
        authz_epoch: "epoch-1".to_string(),
        ..Default::default()
    }));
    let rec = state.lock().unwrap().put_file("doc.txt", b"v1".to_vec());
    let (url, _srv) = spawn_mock_server(state.clone()).await;
    let dir = TempDir::new().unwrap();
    let (client, cfg) = make_config(&url, "folder-root", &dir);

    run_sync_once(&client, &cfg).await.unwrap();
    fs::write(dir.path().join("doc.txt"), b"unsynced-local-edit").unwrap();

    // Move doc.txt into a depth-18 folder remotely -> omitted from entries, reported in unsupportedFileIds.
    {
        let mut s = state.lock().unwrap();
        s.files.remove("doc.txt");
        s.unsupported_file_ids.push(rec.file_id.clone());
        s.authz_epoch = "epoch-2".to_string();
    }
    let s2 = run_sync_once(&client, &cfg).await.unwrap();
    assert!(s2.reset_required);
    assert_eq!(s2.deleted_local, 0);
    assert_eq!(s2.uploaded, 0);
    assert_eq!(
        fs::read(dir.path().join("doc.txt")).unwrap(),
        b"unsynced-local-edit"
    );

    // Next delta cycle continues preserving the local copy without duplicating uploads.
    let s3 = run_sync_once(&client, &cfg).await.unwrap();
    assert_eq!(s3.uploaded, 0);
    assert_eq!(s3.deleted_local, 0);
    assert_eq!(
        fs::read(dir.path().join("doc.txt")).unwrap(),
        b"unsynced-local-edit"
    );

    // When access is genuinely revoked, doc.txt drops from unsupportedFileIds and is purged.
    {
        let mut s = state.lock().unwrap();
        s.unsupported_file_ids.clear();
        s.authz_epoch = "epoch-3".to_string();
    }
    let s4 = run_sync_once(&client, &cfg).await.unwrap();
    assert_eq!(s4.deleted_local, 1);
    assert!(!dir.path().join("doc.txt").exists());
}

#[tokio::test]
async fn conflict_recovery_download_persists_ownership_before_later_upload_failure() {
    let state = Arc::new(Mutex::new(MockState {
        folder_id: "folder-root".to_string(),
        authz_epoch: "epoch-1".to_string(),
        // Inject remote a.txt right after empty initial bootstrap so local a.txt hits conflict recovery,
        // and fail chunk upload on the subsequent file so the cycle aborts mid-upload.
        inject_remote_on_first_init: Some(("a.txt".to_string(), b"canonical-remote-a".to_vec())),
        fail_upload_chunk_500: true,
        ..Default::default()
    }));
    let (url, _srv) = spawn_mock_server(state.clone()).await;
    let dir = TempDir::new().unwrap();
    fs::write(dir.path().join("a.txt"), b"local-racing-a").unwrap();
    fs::write(dir.path().join("z-later-fail.txt"), b"triggers-500").unwrap();

    let (client, cfg) = make_config(&url, "folder-root", &dir);
    let err = run_sync_once(&client, &cfg).await.unwrap_err();
    assert!(err.to_string().contains("500"));
    assert_eq!(
        fs::read(dir.path().join("a.txt")).unwrap(),
        b"canonical-remote-a"
    );
    assert!(dir.path().join(RESERVED_MANIFEST_NAME).exists());

    // Revoking root access MUST purge the conflict-recovered a.txt because ownership was persisted.
    state.lock().unwrap().force_403 = true;
    let err2 = run_sync_once(&client, &cfg).await.unwrap_err();
    assert!(err2.is_auth_revoked());
    assert!(!dir.path().join("a.txt").exists());
}

#[tokio::test]
async fn filesystem_alias_conflict_preserves_existing_tracked_file_and_recovers() {
    let state = Arc::new(Mutex::new(MockState {
        folder_id: "folder-root".to_string(),
        authz_epoch: "epoch-1".to_string(),
        ..Default::default()
    }));
    state
        .lock()
        .unwrap()
        .put_file("report.txt", b"shared-bytes".to_vec());
    let (url, _srv) = spawn_mock_server(state.clone()).await;
    let dir = TempDir::new().unwrap();
    let (client, cfg) = make_config(&url, "folder-root", &dir);

    run_sync_once(&client, &cfg).await.unwrap();
    assert!(dir.path().join("report.txt").exists());

    // Simulate a physical filesystem alias for another remote file ID (automatic on
    // case-insensitive macOS/Windows volumes, or via hard link on case-sensitive Linux).
    let alias_name = if dir.path().join("REPORT.txt").exists() {
        "REPORT.txt"
    } else {
        fs::hard_link(dir.path().join("report.txt"), dir.path().join("REPORT.txt")).unwrap();
        "REPORT.txt"
    };
    state
        .lock()
        .unwrap()
        .put_file(alias_name, b"shared-bytes".to_vec());

    let s2 = run_sync_once(&client, &cfg).await.unwrap();
    assert_eq!(s2.conflicts, 1);
    let manifest_bytes = fs::read(dir.path().join(RESERVED_MANIFEST_NAME)).unwrap();
    let manifest_json: serde_json::Value = serde_json::from_slice(&manifest_bytes).unwrap();
    let files = manifest_json["files"].as_object().unwrap();
    assert!(files.contains_key("report.txt"));
    assert!(
        !files.contains_key(alias_name),
        "aliased remote spelling must not register duplicate manifest ownership"
    );
    assert!(manifest_json["pendingDownloads"]
        .as_object()
        .unwrap()
        .values()
        .any(|v| v["relativePath"] == alias_name));

    // User edits report.txt locally and remote quarantines/deletes REPORT.txt -> report.txt edits survive!
    fs::write(dir.path().join("report.txt"), b"local-unsynced-edit").unwrap();
    {
        let mut s = state.lock().unwrap();
        s.delete_file(alias_name);
        s.authz_epoch = "epoch-2".to_string();
    }
    let s3 = run_sync_once(&client, &cfg).await.unwrap();
    assert_eq!(s3.deleted_local, 0);
    assert_eq!(
        fs::read(dir.path().join("report.txt")).unwrap(),
        b"local-unsynced-edit"
    );
}

#[tokio::test]
async fn upload_403_keeps_watch_running_and_preserves_local_edit() {
    let state = Arc::new(Mutex::new(MockState {
        folder_id: "folder-root".to_string(),
        authz_epoch: "epoch-1".to_string(),
        ..Default::default()
    }));
    state.lock().unwrap().put_file("doc.txt", b"v1".to_vec());
    let (url, _srv) = spawn_mock_server(state.clone()).await;
    let dir = TempDir::new().unwrap();
    let (client, mut cfg) = make_config(&url, "folder-root", &dir);
    cfg.poll_interval = Duration::from_millis(60);

    run_sync_once(&client, &cfg).await.unwrap();

    // Downgrade editor -> viewer (uploads return 403 while root bootstrap/delta remain 200).
    fs::write(dir.path().join("doc.txt"), b"pending-local-edit").unwrap();
    state.lock().unwrap().force_upload_init_403 = true;

    let (tx, rx) = watch::channel(false);
    let task = tokio::spawn({
        let c = client.clone();
        let g = cfg.clone();
        async move { run_watch(&c, &g, rx).await }
    });

    // Wait for watch to encounter the upload 403, then publish a new remote file and verify
    // watch is STILL alive and downloads it without exiting.
    tokio::time::sleep(Duration::from_millis(180)).await;
    state
        .lock()
        .unwrap()
        .put_file("remote-update.txt", b"still-watching".to_vec());
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    while tokio::time::Instant::now() < deadline {
        if dir.path().join("remote-update.txt").exists() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(40)).await;
    }
    assert_eq!(
        fs::read(dir.path().join("remote-update.txt")).unwrap(),
        b"still-watching"
    );
    assert_eq!(
        fs::read(dir.path().join("doc.txt")).unwrap(),
        b"pending-local-edit"
    );

    let _ = tx.send(true);
    let res = tokio::time::timeout(Duration::from_secs(3), task)
        .await
        .expect("watch should exit cleanly on shutdown")
        .unwrap();
    assert!(res.is_ok());
}

#[tokio::test]
async fn watch_cancels_active_transfer_promptly_on_shutdown_and_cleans_temp_file() {
    let state = Arc::new(Mutex::new(MockState {
        folder_id: "folder-root".to_string(),
        authz_epoch: "epoch-1".to_string(),
        download_chunk_delay_ms: 5_000,
        ..Default::default()
    }));
    state
        .lock()
        .unwrap()
        .put_file("slow.bin", vec![0x55u8; 4096 * 4]);
    let (url, _srv) = spawn_mock_server(state.clone()).await;
    let dir = TempDir::new().unwrap();
    let (client, mut cfg) = make_config(&url, "folder-root", &dir);
    cfg.chunk_size_bytes = 4096;
    cfg.concurrency = 2;

    let (tx, rx) = watch::channel(false);
    let task = tokio::spawn(async move { run_watch(&client, &cfg, rx).await });

    // Wait until at least one slow chunk download is actively in flight, then signal shutdown.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    while tokio::time::Instant::now() < deadline {
        if state.lock().unwrap().download_chunk_requests >= 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let started = std::time::Instant::now();
    let _ = tx.send(true);
    let res = tokio::time::timeout(Duration::from_secs(2), task)
        .await
        .expect("watch should cancel in-flight transfer promptly instead of waiting 5s")
        .unwrap();
    assert!(res.is_ok());
    assert!(
        started.elapsed() < Duration::from_millis(1500),
        "cancellation took too long: {:?}",
        started.elapsed()
    );
    // Temp download file must be cleaned up on cancellation.
    let left_tmps: Vec<String> = fs::read_dir(dir.path())
        .unwrap()
        .filter_map(|e| e.ok())
        .filter_map(|e| e.file_name().into_string().ok())
        .filter(|n| n.starts_with(RESERVED_TMP_PREFIX))
        .collect();
    assert!(left_tmps.is_empty(), "leftover temp files: {left_tmps:?}");
}

#[tokio::test]
async fn concurrent_sync_cycles_on_same_root_are_serialized_without_lost_updates() {
    let state = Arc::new(Mutex::new(MockState {
        folder_id: "folder-root".to_string(),
        authz_epoch: "epoch-1".to_string(),
        ..Default::default()
    }));
    state
        .lock()
        .unwrap()
        .put_file("a.txt", b"initial-a".to_vec());
    let (url, _srv) = spawn_mock_server(state.clone()).await;
    let dir = TempDir::new().unwrap();
    let (client, cfg) = make_config(&url, "folder-root", &dir);

    run_sync_once(&client, &cfg).await.unwrap();

    // Queue both a slow remote download and a new local file, then launch two overlapping sync
    // cycles targeting the exact same root directory.
    {
        let mut s = state.lock().unwrap();
        s.download_chunk_delay_ms = 180;
        s.put_file("remote-new.txt", b"from-remote".to_vec());
    }
    fs::write(dir.path().join("local-new.txt"), b"from-local").unwrap();

    let c1 = client.clone();
    let g1 = cfg.clone();
    let t1 = tokio::spawn(async move { run_sync_once(&c1, &g1).await });

    tokio::time::sleep(Duration::from_millis(30)).await;
    let c2 = client.clone();
    let g2 = cfg.clone();
    let t2 = tokio::spawn(async move { run_sync_once(&c2, &g2).await });

    let (r1, r2) = tokio::join!(t1, t2);
    r1.unwrap().unwrap();
    r2.unwrap().unwrap();

    // All three files must remain tracked in the manifest with no lost ownership updates.
    assert!(dir.path().join(RESERVED_LOCK_NAME).exists());
    assert!(!dir.path().join(RESERVED_JOURNAL_NAME).exists());
    let status = read_status(dir.path(), Some("folder-root")).unwrap();
    assert_eq!(status.tracked_files, 3);
    assert_eq!(
        fs::read(dir.path().join("remote-new.txt")).unwrap(),
        b"from-remote"
    );
    assert!(state.lock().unwrap().files.contains_key("local-new.txt"));

    // Cooperative shutdown cancellation while waiting on an already-held root lock.
    let root_real = ensure_root_dir_real(dir.path()).unwrap();
    let mut no_shutdown = None;
    let _held = acquire_root_lock(&root_real, &mut no_shutdown)
        .await
        .unwrap();
    let (tx, rx) = watch::channel(false);
    let waiter = tokio::spawn({
        let c = client.clone();
        let g = cfg.clone();
        async move { run_sync_once_with_shutdown(&c, &g, Some(rx)).await }
    });
    tokio::time::sleep(Duration::from_millis(40)).await;
    let _ = tx.send(true);
    let cancel_res = tokio::time::timeout(Duration::from_secs(2), waiter)
        .await
        .expect("lock waiter should cancel promptly")
        .unwrap();
    assert!(matches!(cancel_res, Err(files_sync::SyncError::Cancelled)));
    drop(_held);

    // Root revocation purges all 3 tracked files (proving no ownership loss under concurrency).
    state.lock().unwrap().force_403 = true;
    let err = run_sync_once(&client, &cfg).await.unwrap_err();
    assert!(err.is_auth_revoked());
    assert!(!dir.path().join("a.txt").exists());
    assert!(!dir.path().join("remote-new.txt").exists());
    assert!(!dir.path().join("local-new.txt").exists());
}

#[tokio::test]
async fn incremental_manifest_journal_recovers_ownership_and_checkpoints_cleanly() {
    let state = Arc::new(Mutex::new(MockState {
        folder_id: "folder-root".to_string(),
        authz_epoch: "epoch-1".to_string(),
        ..Default::default()
    }));
    {
        let mut s = state.lock().unwrap();
        s.put_file("01-first.txt", b"first".to_vec());
        s.put_file("02-second.txt", b"second".to_vec());
        let f3 = s.put_file("03-fail.txt", b"third".to_vec());
        s.fail_download_file_500 = Some(f3.file_id);
    }
    let (url, _srv) = spawn_mock_server(state.clone()).await;
    let dir = TempDir::new().unwrap();
    let (client, cfg) = make_config(&url, "folder-root", &dir);

    let err = run_sync_once(&client, &cfg).await.unwrap_err();
    assert!(err.to_string().contains("500"));

    // Base manifest was written once with empty files map; incremental file ownership is in the O(1) journal.
    let base_json: serde_json::Value =
        serde_json::from_slice(&fs::read(dir.path().join(RESERVED_MANIFEST_NAME)).unwrap())
            .unwrap();
    assert!(
        base_json["files"].as_object().unwrap().is_empty(),
        "per-file updates should append to the journal rather than rewriting the full JSON manifest"
    );
    let journal_path = dir.path().join(RESERVED_JOURNAL_NAME);
    assert!(journal_path.exists());

    // Simulate a torn/truncated trailing append from a hard crash.
    let mut journal_bytes = fs::read(&journal_path).unwrap();
    journal_bytes.extend_from_slice(br#"{"generation":1,"op":"upsert_file""#);
    fs::write(&journal_path, journal_bytes).unwrap();

    // `read_status` replays complete journal records and ignores the truncated tail.
    let mid_status = read_status(dir.path(), None).unwrap();
    assert_eq!(mid_status.tracked_files, 2);

    // Clear the injected error and run a full cycle: startup compacts the crashed journal,
    // completes the 3rd download, and deletes the journal on final checkpoint.
    state.lock().unwrap().fail_download_file_500 = None;
    let summary = run_sync_once(&client, &cfg).await.unwrap();
    assert_eq!(summary.downloaded, 1);
    assert!(!journal_path.exists());
    let done_status = read_status(dir.path(), None).unwrap();
    assert_eq!(done_status.tracked_files, 3);

    // Stale-generation journal records left behind by a crash between rename and unlink are ignored.
    fs::write(
        &journal_path,
        "{\"generation\":0,\"op\":\"remove_file\",\"relative_path\":\"01-first.txt\"}\n",
    )
    .unwrap();
    let post_stale_status = read_status(dir.path(), None).unwrap();
    assert_eq!(post_stale_status.tracked_files, 3);

    // Root 403 revocation purges all tracked files and removes both manifest and journal.
    state.lock().unwrap().force_403 = true;
    let rev_err = run_sync_once(&client, &cfg).await.unwrap_err();
    assert!(rev_err.is_auth_revoked());
    assert!(!dir.path().join("01-first.txt").exists());
    assert!(!dir.path().join("02-second.txt").exists());
    assert!(!dir.path().join("03-fail.txt").exists());
    assert!(!dir.path().join(RESERVED_MANIFEST_NAME).exists());
    assert!(!journal_path.exists());
}

#[tokio::test]
async fn folder_case_conflict_409_does_not_abort_remaining_uploads() {
    let state = Arc::new(Mutex::new(MockState {
        folder_id: "folder-root".to_string(),
        authz_epoch: "epoch-1".to_string(),
        force_upload_init_name_conflict_prefix: Some("reports/".to_string()),
        ..Default::default()
    }));
    let (url, _srv) = spawn_mock_server(state.clone()).await;
    let dir = TempDir::new().unwrap();
    fs::create_dir_all(dir.path().join("reports")).unwrap();
    fs::write(dir.path().join("reports/new.txt"), b"case-conflict-local").unwrap();
    fs::write(dir.path().join("z-ok.txt"), b"should-still-upload").unwrap();

    let (client, cfg) = make_config(&url, "folder-root", &dir);
    let summary = run_sync_once(&client, &cfg).await.unwrap();
    assert_eq!(summary.conflicts, 1);
    assert_eq!(summary.uploaded, 1);
    assert_eq!(
        fs::read(dir.path().join("reports/new.txt")).unwrap(),
        b"case-conflict-local"
    );
    let s = state.lock().unwrap();
    assert!(!s.files.contains_key("reports/new.txt"));
    assert_eq!(
        s.files.get("z-ok.txt").map(|f| f.bytes.as_slice()),
        Some(&b"should-still-upload"[..])
    );
}

#[tokio::test]
async fn hardlink_alias_of_tracked_file_is_not_re_uploaded() {
    let state = Arc::new(Mutex::new(MockState {
        folder_id: "folder-root".to_string(),
        authz_epoch: "epoch-1".to_string(),
        ..Default::default()
    }));
    state
        .lock()
        .unwrap()
        .put_file("report.txt", b"shared-bytes".to_vec());
    let (url, _srv) = spawn_mock_server(state.clone()).await;
    let dir = TempDir::new().unwrap();
    let (client, cfg) = make_config(&url, "folder-root", &dir);

    run_sync_once(&client, &cfg).await.unwrap();
    fs::hard_link(
        dir.path().join("report.txt"),
        dir.path().join("report-alias.txt"),
    )
    .unwrap();
    state
        .lock()
        .unwrap()
        .put_file("report-alias.txt", b"shared-bytes".to_vec());

    let s2 = run_sync_once(&client, &cfg).await.unwrap();
    assert_eq!(s2.conflicts, 1);
    assert_eq!(s2.uploaded, 0);

    fs::write(dir.path().join("report.txt"), b"edited-once").unwrap();
    {
        let mut s = state.lock().unwrap();
        s.delete_file("report-alias.txt");
        s.authz_epoch = "epoch-2".to_string();
    }
    let s3 = run_sync_once(&client, &cfg).await.unwrap();
    assert_eq!(s3.deleted_local, 0);
    assert_eq!(s3.uploaded, 1);
    let s = state.lock().unwrap();
    assert!(!s.files.contains_key("report-alias.txt"));
    assert_eq!(
        s.files.get("report.txt").map(|f| f.bytes.as_slice()),
        Some(&b"edited-once"[..])
    );
}

#[tokio::test]
async fn reserved_metadata_case_and_hardlink_aliases_are_rejected_without_corrupting_manifest() {
    for bad in [
        ".FILES-SYNC-STATE.JSON",
        ".Files-Sync-State.Journal.ndjson",
        ".FILES-SYNC.LOCK",
        "sub/.FILES-SYNC-TMP.1234",
    ] {
        assert!(
            validate_relative_path(bad).is_err(),
            "case-folded reserved sync metadata name '{bad}' must be rejected"
        );
    }

    let state = Arc::new(Mutex::new(MockState {
        folder_id: "folder-root".to_string(),
        authz_epoch: "epoch-1".to_string(),
        ..Default::default()
    }));
    state
        .lock()
        .unwrap()
        .put_file("normal.txt", b"safe-payload".to_vec());
    let (url, _srv) = spawn_mock_server(state.clone()).await;
    let dir = TempDir::new().unwrap();
    let (client, cfg) = make_config(&url, "folder-root", &dir);

    run_sync_once(&client, &cfg).await.unwrap();
    let manifest_before = fs::read(dir.path().join(RESERVED_MANIFEST_NAME)).unwrap();

    // Inject an adversarial case-variant reserved metadata entry from the server.
    state
        .lock()
        .unwrap()
        .put_file(".FILES-SYNC-STATE.JSON", b"overwrite-attempt".to_vec());
    let err = run_sync_once(&client, &cfg).await.unwrap_err();
    assert!(matches!(err, files_sync::SyncError::InvalidInput(_)));
    assert_eq!(
        fs::read(dir.path().join(RESERVED_MANIFEST_NAME)).unwrap(),
        manifest_before,
        "manifest must remain untouched when remote sends case-variant reserved name"
    );

    // Clean up adversarial remote entry, then create a local hardlink aliasing the manifest.
    {
        let mut s = state.lock().unwrap();
        s.delete_file(".FILES-SYNC-STATE.JSON");
        s.authz_epoch = "epoch-2".to_string();
    }
    fs::hard_link(
        dir.path().join(RESERVED_MANIFEST_NAME),
        dir.path().join("alias-meta.txt"),
    )
    .unwrap();
    let s2 = run_sync_once(&client, &cfg).await.unwrap();
    assert_eq!(s2.uploaded, 0);
    assert!(
        !state.lock().unwrap().files.contains_key("alias-meta.txt"),
        "local hardlink aliasing sync metadata must never be uploaded"
    );

    // Re-link against the freshly checkpointed manifest inode (atomic rename replaces the old inode)
    // and verify a remote upsert targeting that physical alias is rejected before conflict copy/overwrite.
    fs::remove_file(dir.path().join("alias-meta.txt")).unwrap();
    fs::hard_link(
        dir.path().join(RESERVED_MANIFEST_NAME),
        dir.path().join("alias-meta.txt"),
    )
    .unwrap();
    let manifest_before_hardlink = fs::read(dir.path().join(RESERVED_MANIFEST_NAME)).unwrap();
    state
        .lock()
        .unwrap()
        .put_file("alias-meta.txt", b"remote-overwrite".to_vec());
    let err2 = run_sync_once(&client, &cfg).await.unwrap_err();
    assert!(matches!(err2, files_sync::SyncError::InvalidInput(_)));
    assert_eq!(
        fs::read(dir.path().join(RESERVED_MANIFEST_NAME)).unwrap(),
        manifest_before_hardlink
    );
}

#[tokio::test]
async fn tracked_and_user_created_conflict_like_names_upload_while_generated_copies_stay_local() {
    let state = Arc::new(Mutex::new(MockState {
        folder_id: "folder-root".to_string(),
        authz_epoch: "epoch-1".to_string(),
        ..Default::default()
    }));
    {
        let mut s = state.lock().unwrap();
        s.put_file("report.conflict-0123abcd.txt", b"remote-v1".to_vec());
        s.put_file("real.txt", b"real-v1".to_vec());
    }
    let (url, _srv) = spawn_mock_server(state.clone()).await;
    let dir = TempDir::new().unwrap();
    let (client, cfg) = make_config(&url, "folder-root", &dir);

    run_sync_once(&client, &cfg).await.unwrap();
    assert_eq!(
        fs::read(dir.path().join("report.conflict-0123abcd.txt")).unwrap(),
        b"remote-v1"
    );

    // Edit tracked conflict-like filename, create a new user file with a conflict-like name,
    // and trigger a real client-generated conflict copy on `real.txt`.
    fs::write(dir.path().join("report.conflict-0123abcd.txt"), b"local-v2").unwrap();
    fs::write(dir.path().join("notes.conflict-deadbeef.txt"), b"brand-new").unwrap();
    fs::write(dir.path().join("real.txt"), b"real-local-diverge").unwrap();
    state
        .lock()
        .unwrap()
        .put_file("real.txt", b"real-remote-v2".to_vec());

    let s2 = run_sync_once(&client, &cfg).await.unwrap();
    assert_eq!(s2.conflicts, 1);
    assert_eq!(s2.uploaded, 2);

    let generated_name =
        conflict_copy_relative_path("real.txt", &sha256_bytes_hex(b"real-local-diverge")).unwrap();
    assert!(dir.path().join(&generated_name).exists());
    {
        let s = state.lock().unwrap();
        assert_eq!(
            s.files
                .get("report.conflict-0123abcd.txt")
                .map(|f| f.bytes.as_slice()),
            Some(&b"local-v2"[..])
        );
        assert_eq!(
            s.files
                .get("notes.conflict-deadbeef.txt")
                .map(|f| f.bytes.as_slice()),
            Some(&b"brand-new"[..])
        );
        assert!(
            !s.files.contains_key(&generated_name),
            "client-generated conflict copy must not be uploaded"
        );
    }

    // Subsequent sync cycle still skips the generated conflict copy.
    let s3 = run_sync_once(&client, &cfg).await.unwrap();
    assert_eq!(s3.uploaded, 0);
    assert!(!state.lock().unwrap().files.contains_key(&generated_name));
}

#[tokio::test]
async fn duplicate_remote_path_owned_by_distinct_file_ids_preserves_first_owner_and_recovers() {
    let state = Arc::new(Mutex::new(MockState {
        folder_id: "folder-root".to_string(),
        authz_epoch: "epoch-1".to_string(),
        ..Default::default()
    }));
    let dup_bytes = b"owner-2-bytes".to_vec();
    let dup_sha = sha256_bytes_hex(&dup_bytes);
    let first = {
        let mut s = state.lock().unwrap();
        let f1 = s.put_file("shared.txt", b"owner-1-bytes".to_vec());
        s.extra_bootstrap_entries.push(BootstrapEntry {
            file_id: "file-dup-2".to_string(),
            folder_id: "folder-root".to_string(),
            relative_path: "shared.txt".to_string(),
            file_name: "shared.txt".to_string(),
            version: "1".to_string(),
            sha256: dup_sha.clone(),
            size_bytes: dup_bytes.len() as u64,
            mime_type: "application/octet-stream".to_string(),
            updated_at: "2026-01-01T00:00:00Z".to_string(),
        });
        f1
    };
    let (url, _srv) = spawn_mock_server(state.clone()).await;
    let dir = TempDir::new().unwrap();
    let (client, cfg) = make_config(&url, "folder-root", &dir);

    let s1 = run_sync_once(&client, &cfg).await.unwrap();
    assert_eq!(s1.downloaded, 1);
    assert_eq!(s1.conflicts, 1);
    assert_eq!(
        fs::read(dir.path().join("shared.txt")).unwrap(),
        b"owner-1-bytes"
    );
    let m1: serde_json::Value =
        serde_json::from_slice(&fs::read(dir.path().join(RESERVED_MANIFEST_NAME)).unwrap())
            .unwrap();
    assert_eq!(m1["files"]["shared.txt"]["fileId"], first.file_id);
    assert!(m1["pendingDownloads"]
        .as_object()
        .unwrap()
        .contains_key("file-dup-2"));

    // Once the first owner is removed remotely, the duplicate ID recovers cleanly on next sync.
    {
        let mut s = state.lock().unwrap();
        s.extra_bootstrap_entries.clear();
        s.delete_file("shared.txt");
        s.files.insert(
            "shared.txt".to_string(),
            RemoteFile {
                file_id: "file-dup-2".to_string(),
                folder_id: "folder-root".to_string(),
                relative_path: "shared.txt".to_string(),
                version: 1,
                bytes: dup_bytes.clone(),
                sha256: dup_sha,
            },
        );
        s.authz_epoch = "epoch-2".to_string();
    }
    let s2 = run_sync_once(&client, &cfg).await.unwrap();
    assert_eq!(s2.conflicts, 0);
    assert_eq!(s2.downloaded, 1);
    assert_eq!(
        fs::read(dir.path().join("shared.txt")).unwrap(),
        b"owner-2-bytes"
    );
    let m2: serde_json::Value =
        serde_json::from_slice(&fs::read(dir.path().join(RESERVED_MANIFEST_NAME)).unwrap())
            .unwrap();
    assert_eq!(m2["files"]["shared.txt"]["fileId"], "file-dup-2");
    assert!(m2["pendingDownloads"].as_object().unwrap().is_empty());
}

#[tokio::test]
async fn versioned_upload_detects_replaced_file_id_with_same_version_as_conflict() {
    let state = Arc::new(Mutex::new(MockState {
        folder_id: "folder-root".to_string(),
        authz_epoch: "epoch-1".to_string(),
        ..Default::default()
    }));
    state
        .lock()
        .unwrap()
        .put_file("doc.txt", b"file-A-v1".to_vec());
    let (url, _srv) = spawn_mock_server(state.clone()).await;
    let dir = TempDir::new().unwrap();
    let (client, cfg) = make_config(&url, "folder-root", &dir);

    run_sync_once(&client, &cfg).await.unwrap();
    fs::write(dir.path().join("doc.txt"), b"local-edit-for-file-A").unwrap();

    // Right as upload init arrives (after delta fetch), another client replaces doc.txt with
    // a different file ID that ALSO has version 1.
    state.lock().unwrap().replace_file_id_on_first_init = Some((
        "doc.txt".to_string(),
        "file-replacement-B".to_string(),
        b"file-B-v1".to_vec(),
    ));

    let s2 = run_sync_once(&client, &cfg).await.unwrap();
    assert_eq!(s2.conflicts, 1);
    assert_eq!(s2.uploaded, 0);
    // Replacement file B must NOT be overwritten on the server.
    {
        let s = state.lock().unwrap();
        let remote = s.files.get("doc.txt").unwrap();
        assert_eq!(remote.file_id, "file-replacement-B");
        assert_eq!(remote.bytes, b"file-B-v1");
    }
    // Local working file now has file-B-v1 and local edits for file-A are preserved in conflict copy.
    assert_eq!(fs::read(dir.path().join("doc.txt")).unwrap(), b"file-B-v1");
    let conflict_rel =
        conflict_copy_relative_path("doc.txt", &sha256_bytes_hex(b"local-edit-for-file-A"))
            .unwrap();
    assert_eq!(
        fs::read(dir.path().join(&conflict_rel)).unwrap(),
        b"local-edit-for-file-A"
    );
}

#[tokio::test]
async fn cyclic_remote_relocations_swap_cleanly_while_preserving_local_edits() {
    let state = Arc::new(Mutex::new(MockState {
        folder_id: "folder-root".to_string(),
        authz_epoch: "epoch-1".to_string(),
        ..Default::default()
    }));
    let (f1, f2) = {
        let mut s = state.lock().unwrap();
        let a = s.put_file("a/report.txt", b"content-1".to_vec());
        let b = s.put_file("b/report.txt", b"content-2".to_vec());
        (a, b)
    };
    let (url, _srv) = spawn_mock_server(state.clone()).await;
    let dir = TempDir::new().unwrap();
    let (client, cfg) = make_config(&url, "folder-root", &dir);

    run_sync_once(&client, &cfg).await.unwrap();
    fs::write(dir.path().join("a/report.txt"), b"local-edit-on-file-1").unwrap();

    // Swap paths remotely via bootstrap (file-1 -> b/report.txt, file-2 -> a/report.txt).
    {
        let mut s = state.lock().unwrap();
        let mut moved1 = f1.clone();
        moved1.relative_path = "b/report.txt".to_string();
        let mut moved2 = f2.clone();
        moved2.relative_path = "a/report.txt".to_string();
        s.files.clear();
        s.files.insert("b/report.txt".to_string(), moved1);
        s.files.insert("a/report.txt".to_string(), moved2);
        s.authz_epoch = "epoch-2".to_string();
    }

    let s2 = run_sync_once(&client, &cfg).await.unwrap();
    assert_eq!(s2.downloaded, 2);
    assert_eq!(s2.conflicts, 1);
    assert_eq!(
        fs::read(dir.path().join("b/report.txt")).unwrap(),
        b"content-1"
    );
    assert_eq!(
        fs::read(dir.path().join("a/report.txt")).unwrap(),
        b"content-2"
    );
    let conflict_rel =
        conflict_copy_relative_path("a/report.txt", &sha256_bytes_hex(b"local-edit-on-file-1"))
            .unwrap();
    assert_eq!(
        fs::read(dir.path().join(&conflict_rel)).unwrap(),
        b"local-edit-on-file-1"
    );
    let m2: serde_json::Value =
        serde_json::from_slice(&fs::read(dir.path().join(RESERVED_MANIFEST_NAME)).unwrap())
            .unwrap();
    assert_eq!(m2["files"]["b/report.txt"]["fileId"], f1.file_id);
    assert_eq!(m2["files"]["a/report.txt"]["fileId"], f2.file_id);
    assert!(m2["pendingDownloads"].as_object().unwrap().is_empty());

    // Now swap back via delta changes (unchanged local files -> zero conflicts, one-pass convergence).
    {
        let mut s = state.lock().unwrap();
        let mut back1 = f1.clone();
        back1.relative_path = "a/report.txt".to_string();
        let mut back2 = f2.clone();
        back2.relative_path = "b/report.txt".to_string();
        s.files.clear();
        s.files.insert("a/report.txt".to_string(), back1.clone());
        s.files.insert("b/report.txt".to_string(), back2.clone());
        s.seq += 1;
        let seq1 = s.seq;
        s.changes.push((
            seq1,
            DeltaChange::Upsert {
                seq: seq1,
                file_id: back1.file_id.clone(),
                relative_path: back1.relative_path.clone(),
                version: back1.version.to_string(),
                sha256: back1.sha256.clone(),
                size_bytes: back1.bytes.len() as u64,
                mime_type: "application/octet-stream".to_string(),
                updated_at: "2026-01-01T00:00:00Z".to_string(),
            },
        ));
        s.seq += 1;
        let seq2 = s.seq;
        s.changes.push((
            seq2,
            DeltaChange::Upsert {
                seq: seq2,
                file_id: back2.file_id.clone(),
                relative_path: back2.relative_path.clone(),
                version: back2.version.to_string(),
                sha256: back2.sha256.clone(),
                size_bytes: back2.bytes.len() as u64,
                mime_type: "application/octet-stream".to_string(),
                updated_at: "2026-01-01T00:00:00Z".to_string(),
            },
        ));
    }

    let s3 = run_sync_once(&client, &cfg).await.unwrap();
    assert_eq!(s3.mode, "delta");
    assert_eq!(s3.conflicts, 0);
    assert_eq!(s3.downloaded, 2);
    assert_eq!(
        fs::read(dir.path().join("a/report.txt")).unwrap(),
        b"content-1"
    );
    assert_eq!(
        fs::read(dir.path().join("b/report.txt")).unwrap(),
        b"content-2"
    );
    let m3: serde_json::Value =
        serde_json::from_slice(&fs::read(dir.path().join(RESERVED_MANIFEST_NAME)).unwrap())
            .unwrap();
    assert_eq!(m3["files"]["a/report.txt"]["fileId"], f1.file_id);
    assert_eq!(m3["files"]["b/report.txt"]["fileId"], f2.file_id);
    assert!(m3["pendingDownloads"].as_object().unwrap().is_empty());
}

#[tokio::test]
async fn oversized_local_file_is_skipped_without_blocking_other_uploads() {
    let state = Arc::new(Mutex::new(MockState {
        folder_id: "folder-root".to_string(),
        authz_epoch: "epoch-1".to_string(),
        ..Default::default()
    }));
    let (url, _srv) = spawn_mock_server(state.clone()).await;
    let dir = TempDir::new().unwrap();
    // Place the oversized file alphabetically BEFORE z-ok.txt to prove it does not abort the cycle.
    let big_path = dir.path().join("a-too-big.bin");
    {
        let f = fs::File::create(&big_path).unwrap();
        f.set_len(65 * 1024 * 1024).unwrap();
    }
    fs::write(dir.path().join("z-ok.txt"), b"normal-upload").unwrap();

    let (client, cfg) = make_config(&url, "folder-root", &dir);
    let summary = run_sync_once(&client, &cfg).await.unwrap();
    assert_eq!(summary.uploaded, 1);
    assert!(summary.skipped >= 1);
    assert!(big_path.exists());
    let s = state.lock().unwrap();
    assert!(!s.files.contains_key("a-too-big.bin"));
    assert_eq!(
        s.files.get("z-ok.txt").map(|f| f.bytes.as_slice()),
        Some(&b"normal-upload"[..])
    );
}

#[tokio::test]
async fn unsupported_local_paths_and_deep_subtrees_are_skipped_without_blocking_uploads() {
    let state = Arc::new(Mutex::new(MockState {
        folder_id: "folder-root".to_string(),
        authz_epoch: "epoch-1".to_string(),
        ..Default::default()
    }));
    let (url, _srv) = spawn_mock_server(state.clone()).await;
    let dir = TempDir::new().unwrap();

    // Create an OS-valid filename with trailing whitespace (rejected by sync protocol).
    let trailing_space = dir.path().join("draft .txt ");
    fs::write(&trailing_space, b"unsupported-space").unwrap();

    // Create a 17-segment directory tree exceeding MAX_SYNC_PATH_DEPTH (16).
    let mut deep_dir = dir.path().to_path_buf();
    for i in 1..=17 {
        deep_dir.push(format!("d{i}"));
    }
    fs::create_dir_all(&deep_dir).unwrap();
    fs::write(deep_dir.join("deep.txt"), b"too-deep").unwrap();

    // Supported file must still upload cleanly.
    fs::write(dir.path().join("ok.txt"), b"supported-upload").unwrap();

    let (client, cfg) = make_config(&url, "folder-root", &dir);
    let summary = run_sync_once(&client, &cfg).await.unwrap();
    assert_eq!(summary.uploaded, 1);
    assert!(summary.skipped >= 2);
    assert!(trailing_space.exists());
    assert!(deep_dir.join("deep.txt").exists());
    let s = state.lock().unwrap();
    assert_eq!(s.files.len(), 1);
    assert_eq!(
        s.files.get("ok.txt").map(|f| f.bytes.as_slice()),
        Some(&b"supported-upload"[..])
    );
}

#[tokio::test]
async fn root_404_purges_local_files_and_cleans_stale_temp_files() {
    let state = Arc::new(Mutex::new(MockState {
        folder_id: "folder-root".to_string(),
        authz_epoch: "epoch-1".to_string(),
        ..Default::default()
    }));
    state
        .lock()
        .unwrap()
        .put_file("docs/secret.txt", b"must-be-purged".to_vec());
    let (url, _srv) = spawn_mock_server(state.clone()).await;
    let dir = TempDir::new().unwrap();
    let (client, cfg) = make_config(&url, "folder-root", &dir);

    run_sync_once(&client, &cfg).await.unwrap();
    assert!(dir.path().join("docs/secret.txt").exists());
    let stale_tmp = dir.path().join(format!("{RESERVED_TMP_PREFIX}dl.leftover"));
    fs::write(&stale_tmp, b"partial-secret").unwrap();

    // Root folder deleted remotely -> 404 with matching tenantId/principalId must purge & sweep tmp.
    state.lock().unwrap().force_404 = true;
    let err = run_sync_once(&client, &cfg).await.unwrap_err();
    assert!(err.is_root_gone(), "expected root_gone error, got: {err}");
    assert!(!dir.path().join("docs/secret.txt").exists());
    assert!(!stale_tmp.exists());
}

#[test]
fn auth_config_debug_redacts_bearer_and_parse_base_url_rejects_control_chars() {
    let secret = "super-secret-bearer-token-value";
    let dbg = format!("{:?}", AuthConfig::Bearer(secret.to_string()));
    assert!(!dbg.contains(secret));
    assert!(dbg.contains("[REDACTED]"));

    assert!(parse_base_url("http://127.0.0.1:8080\r\nX-Injected: 1", false).is_err());
    assert!(parse_base_url("http://127.0.0.1:8080/api bad", false).is_err());
    assert!(parse_base_url("http://127.0.0.1:8080/api\tpath", false).is_err());
    assert!(parse_base_url("http://127.0.0.1:8080/api", false).is_ok());
}

#[tokio::test]
async fn idle_delta_cycle_does_not_rewrite_manifest() {
    let state = Arc::new(Mutex::new(MockState {
        folder_id: "folder-root".to_string(),
        authz_epoch: "epoch-1".to_string(),
        ..Default::default()
    }));
    state
        .lock()
        .unwrap()
        .put_file("stable.txt", b"unchanged-content".to_vec());
    let (url, _srv) = spawn_mock_server(state).await;
    let dir = TempDir::new().unwrap();
    let (client, cfg) = make_config(&url, "folder-root", &dir);

    run_sync_once(&client, &cfg).await.unwrap();
    let m1: serde_json::Value =
        serde_json::from_slice(&fs::read(dir.path().join(RESERVED_MANIFEST_NAME)).unwrap())
            .unwrap();
    let gen1 = m1["generation"].as_u64().unwrap();

    // Idle no-op delta cycle must leave manifest generation untouched.
    let s2 = run_sync_once(&client, &cfg).await.unwrap();
    assert_eq!(s2.mode, "delta");
    assert_eq!(s2.downloaded, 0);
    assert_eq!(s2.uploaded, 0);
    let m2: serde_json::Value =
        serde_json::from_slice(&fs::read(dir.path().join(RESERVED_MANIFEST_NAME)).unwrap())
            .unwrap();
    assert_eq!(m2["generation"].as_u64().unwrap(), gen1);
}

#[tokio::test]
async fn multiple_file_403_download_refusals_coalesce_to_single_bootstrap_refresh() {
    let state = Arc::new(Mutex::new(MockState {
        folder_id: "folder-root".to_string(),
        authz_epoch: "epoch-1".to_string(),
        ..Default::default()
    }));
    {
        let mut s = state.lock().unwrap();
        s.put_file("a.txt", b"alpha".to_vec());
        s.put_file("b.txt", b"beta".to_vec());
        s.put_file("c.txt", b"gamma".to_vec());
        s.force_download_403_keep_visible_set = vec![
            "a.txt".to_string(),
            "b.txt".to_string(),
            "c.txt".to_string(),
        ];
    }
    let (url, _srv) = spawn_mock_server(state.clone()).await;
    let dir = TempDir::new().unwrap();
    let (client, cfg) = make_config(&url, "folder-root", &dir);

    let summary = run_sync_once(&client, &cfg).await.unwrap();
    assert_eq!(summary.mode, "bootstrap");
    // 1 initial bootstrap + at most 1 coalesced 403 refresh across all 3 refused files.
    let boot_count = state.lock().unwrap().bootstrap_requests;
    assert_eq!(
        boot_count, 2,
        "expected exactly 1 coalesced refresh bootstrap, got {boot_count} total bootstraps"
    );
}

#[tokio::test]
async fn mid_upload_same_size_edit_invalidates_cached_mtime_and_reuploads() {
    let state = Arc::new(Mutex::new(MockState {
        folder_id: "folder-root".to_string(),
        authz_epoch: "epoch-1".to_string(),
        ..Default::default()
    }));
    let (url, _srv) = spawn_mock_server(state.clone()).await;
    let dir = TempDir::new().unwrap();
    let local_path = dir.path().join("edit.txt");
    fs::write(&local_path, b"AAAA-1111").unwrap();
    // Simulate a same-size edit happening after the upload hash read and before commit completes.
    state.lock().unwrap().mid_upload_edit = Some((local_path.clone(), b"BBBB-2222".to_vec()));

    let (client, cfg) = make_config(&url, "folder-root", &dir);
    let s1 = run_sync_once(&client, &cfg).await.unwrap();
    assert_eq!(s1.uploaded, 1);

    let m1: serde_json::Value =
        serde_json::from_slice(&fs::read(dir.path().join(RESERVED_MANIFEST_NAME)).unwrap())
            .unwrap();
    // Fast-skip mtime must be invalidated (0) because the file changed during upload.
    assert_eq!(m1["files"]["edit.txt"]["mtimeMs"].as_i64(), Some(0));

    // Next sync cycle MUST detect the same-size edit and upload BBBB-2222.
    let s2 = run_sync_once(&client, &cfg).await.unwrap();
    assert_eq!(s2.uploaded, 1);
    assert_eq!(
        state.lock().unwrap().files.get("edit.txt").unwrap().bytes,
        b"BBBB-2222"
    );
}

#[tokio::test]
async fn download_records_verified_mtime_and_local_only_edit_on_bootstrap_clears_fast_skip() {
    let state = Arc::new(Mutex::new(MockState {
        folder_id: "folder-root".to_string(),
        authz_epoch: "epoch-1".to_string(),
        ..Default::default()
    }));
    state
        .lock()
        .unwrap()
        .put_file("doc.txt", b"REMOTE-11".to_vec());
    let (url, _srv) = spawn_mock_server(state.clone()).await;
    let dir = TempDir::new().unwrap();
    let local_path = dir.path().join("doc.txt");
    let (client, cfg) = make_config(&url, "folder-root", &dir);

    // Initial download occurs inside the 2s racy-clean window, so mtimeMs MUST be 0
    // (ineligible for fast-skip until reverified after the racy window has elapsed).
    let s1 = run_sync_once(&client, &cfg).await.unwrap();
    assert_eq!(s1.downloaded, 1);
    let m1: serde_json::Value =
        serde_json::from_slice(&fs::read(dir.path().join(RESERVED_MANIFEST_NAME)).unwrap())
            .unwrap();
    assert_eq!(m1["files"]["doc.txt"]["mtimeMs"].as_i64(), Some(0));

    // Simulate a same-size local edit with backdated mtime (older than 2s racy-clean window):
    // because the racy timestamp was not cached, the next delta cycle rehashes and uploads it.
    let old_ts = std::time::SystemTime::now() - Duration::from_secs(5);
    fs::write(&local_path, b"LOCAL--22").unwrap();
    if let Ok(f) = fs::OpenOptions::new().write(true).open(&local_path) {
        let _ = f.set_modified(old_ts);
    }
    let s2 = run_sync_once(&client, &cfg).await.unwrap();
    assert_eq!(s2.uploaded, 1);
    assert_eq!(
        state.lock().unwrap().files.get("doc.txt").unwrap().bytes,
        b"LOCAL--22"
    );
    // Because the edited file's mtime was already older than RACY_CLEAN_WINDOW_MS before hashing,
    // the committed manifest entry now promotes that non-racy mtime for future fast-skip.
    let expected_old_ms = files_sync::manifest::file_mtime_ms(&local_path);
    let m2: serde_json::Value =
        serde_json::from_slice(&fs::read(dir.path().join(RESERVED_MANIFEST_NAME)).unwrap())
            .unwrap();
    assert_eq!(
        m2["files"]["doc.txt"]["mtimeMs"].as_i64(),
        Some(expected_old_ms)
    );
    assert!(expected_old_ms > 0);

    // Bootstrap with unchanged remote SHA and local-only edit clears cached mtimeMs to 0
    // and uploads the new local bytes.
    let newer_edit_ts = std::time::SystemTime::now();
    fs::write(&local_path, b"LOCAL--33").unwrap();
    if let Ok(f) = fs::OpenOptions::new().write(true).open(&local_path) {
        let _ = f.set_modified(newer_edit_ts);
    }
    state.lock().unwrap().authz_epoch = "epoch-2".to_string();

    let s3 = run_sync_once(&client, &cfg).await.unwrap();
    assert_eq!(s3.mode, "bootstrap");
    assert_eq!(s3.uploaded, 1);
    assert_eq!(
        state.lock().unwrap().files.get("doc.txt").unwrap().bytes,
        b"LOCAL--33"
    );
}
