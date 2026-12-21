use crate::config::ServerConfig;
use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, FromRequest, Request, State};
use axum::http::{header, HeaderMap, HeaderName, HeaderValue, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use base64::Engine;
use files_content_engine_contracts::{
    sanitize_correlation_id, ApiErrorResponse, DlpScanRequest, DlpScanResponse, EngineCapabilities,
    EngineLimits, ExtractTextRequest, ExtractTextResponse, HealthResponse, ZipBuildRequest,
    ZipCompressionMode, CONTRACT_VERSION, MAX_ZIP_ENTRIES_LIMIT, SCHEMA_VERSION, SERVICE_NAME,
};
use files_content_engine_dlp::{scan_dlp, DlpError, DlpLimits};
use files_content_engine_extractor::{extract_text, ExtractError, ExtractLimits};
use files_content_engine_zip::{StreamingZipWriter, ZipError, ZipLimits};
use files_object_store::{validate_tenant_object_key, ObjectStore, ObjectStoreError};
use serde::de::DeserializeOwned;
use std::io::Cursor;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;
use subtle::ConstantTimeEq;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

const MAX_ZIP_SERVER_UNCOMPRESSED_BYTES: u64 = 100 * 1024 * 1024;
const MAX_ZIP_SERVER_ARCHIVE_BYTES: u64 = 128 * 1024 * 1024;
const MAX_ZIP_CONCURRENCY: usize = 8;

pub const CORRELATION_ID_HEADER: &str = "x-correlation-id";
static CORR_SEQ: AtomicU64 = AtomicU64::new(1);

#[derive(Clone)]
pub struct AppState {
    pub config: Arc<ServerConfig>,
    pub concurrency: Arc<Semaphore>,
    pub zip_concurrency: Arc<Semaphore>,
    pub object_store: Option<Arc<dyn ObjectStore>>,
}

impl AppState {
    pub fn new(config: ServerConfig) -> Self {
        let concurrency = Arc::new(Semaphore::new(config.max_concurrency));
        let zip_concurrency = Arc::new(Semaphore::new(
            config.max_concurrency.clamp(1, MAX_ZIP_CONCURRENCY),
        ));
        Self {
            config: Arc::new(config),
            concurrency,
            zip_concurrency,
            object_store: None,
        }
    }

    pub fn with_object_store(config: ServerConfig, object_store: Arc<dyn ObjectStore>) -> Self {
        let concurrency = Arc::new(Semaphore::new(config.max_concurrency));
        let zip_concurrency = Arc::new(Semaphore::new(
            config.max_concurrency.clamp(1, MAX_ZIP_CONCURRENCY),
        ));
        Self {
            config: Arc::new(config),
            concurrency,
            zip_concurrency,
            object_store: Some(object_store),
        }
    }
}

#[derive(Clone, Debug)]
pub struct CorrelationId(pub String);

#[derive(Clone, Debug)]
pub struct RequestPermit(pub Arc<OwnedSemaphorePermit>);

struct CancelOnDrop(Arc<AtomicBool>);

impl Drop for CancelOnDrop {
    fn drop(&mut self) {
        self.0.store(true, Ordering::Relaxed);
    }
}

fn generate_correlation_id() -> String {
    let seq = CORR_SEQ.fetch_add(1, Ordering::Relaxed);
    format!("ce-{seq:016x}")
}

fn correlation_id_from_request(req: &Request) -> String {
    req.extensions()
        .get::<CorrelationId>()
        .map(|c| c.0.clone())
        .unwrap_or_else(generate_correlation_id)
}

fn error_response(
    status: StatusCode,
    code: &'static str,
    message: impl Into<String>,
    correlation_id: String,
) -> Response {
    let body = ApiErrorResponse::new(code, message, correlation_id);
    (status, Json(body)).into_response()
}

pub async fn correlation_middleware(mut req: Request, next: Next) -> Response {
    let raw = req
        .headers()
        .get(CORRELATION_ID_HEADER)
        .and_then(|v| v.to_str().ok());
    let corr_id = sanitize_correlation_id(raw).unwrap_or_else(generate_correlation_id);
    req.extensions_mut().insert(CorrelationId(corr_id.clone()));

    let mut resp = next.run(req).await;
    if let Ok(header_val) = HeaderValue::from_str(&corr_id) {
        resp.headers_mut()
            .insert(HeaderName::from_static(CORRELATION_ID_HEADER), header_val);
    }
    resp
}

pub async fn bearer_auth_middleware(
    State(state): State<AppState>,
    req: Request,
    next: Next,
) -> Response {
    let corr_id = correlation_id_from_request(&req);
    let provided = req
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "));

    let authorized = match provided {
        Some(token) => {
            let a = token.as_bytes();
            let b = state.config.internal_token.as_bytes();
            a.len() == b.len() && bool::from(a.ct_eq(b))
        }
        None => false,
    };

    if !authorized {
        return error_response(
            StatusCode::UNAUTHORIZED,
            "UNAUTHORIZED",
            "missing or invalid bearer token",
            corr_id,
        );
    }

    next.run(req).await
}

pub async fn concurrency_guard_middleware(
    State(state): State<AppState>,
    mut req: Request,
    next: Next,
) -> Response {
    let corr_id = correlation_id_from_request(&req);
    let Ok(permit) = state.concurrency.clone().try_acquire_owned() else {
        return error_response(
            StatusCode::SERVICE_UNAVAILABLE,
            "SERVICE_BUSY",
            "content engine concurrency limit reached",
            corr_id,
        );
    };

    let permit_arc = Arc::new(permit);
    req.extensions_mut()
        .insert(RequestPermit(Arc::clone(&permit_arc)));
    let resp = next.run(req).await;
    drop(permit_arc);
    resp
}

pub async fn timeout_middleware(
    State(state): State<AppState>,
    req: Request,
    next: Next,
) -> Response {
    let corr_id = correlation_id_from_request(&req);
    let timeout_duration = Duration::from_millis(state.config.request_timeout_ms);

    match tokio::time::timeout(timeout_duration, next.run(req)).await {
        Ok(resp) => resp,
        Err(_) => error_response(
            StatusCode::GATEWAY_TIMEOUT,
            "REQUEST_TIMEOUT",
            "content engine request timed out",
            corr_id,
        ),
    }
}

/// Closed JSON extractor enforcing `Content-Type: application/json`,
/// translating body limit rejections into `413 PAYLOAD_TOO_LARGE` and
/// parse errors into `400 INVALID_REQUEST` without echoing raw payloads.
pub struct StrictJson<T>(pub T);

impl<S, T> FromRequest<S> for StrictJson<T>
where
    S: Send + Sync,
    T: DeserializeOwned,
{
    type Rejection = Response;

    async fn from_request(req: Request, state: &S) -> Result<Self, Self::Rejection> {
        let corr_id = correlation_id_from_request(&req);

        let is_json = req
            .headers()
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.split(';').next())
            .map(|essence| essence.trim().eq_ignore_ascii_case("application/json"))
            .unwrap_or(false);

        if !is_json {
            return Err(error_response(
                StatusCode::BAD_REQUEST,
                "INVALID_REQUEST",
                "Content-Type must be application/json",
                corr_id,
            ));
        }

        let bytes = Bytes::from_request(req, state).await.map_err(|rejection| {
            if rejection.status() == StatusCode::PAYLOAD_TOO_LARGE {
                error_response(
                    StatusCode::PAYLOAD_TOO_LARGE,
                    "PAYLOAD_TOO_LARGE",
                    "request body exceeds maxBodyBytes",
                    corr_id.clone(),
                )
            } else {
                error_response(
                    StatusCode::BAD_REQUEST,
                    "INVALID_REQUEST",
                    "failed to read request body",
                    corr_id.clone(),
                )
            }
        })?;

        let value = serde_json::from_slice::<T>(&bytes).map_err(|_| {
            error_response(
                StatusCode::BAD_REQUEST,
                "INVALID_REQUEST",
                "invalid or unsupported JSON payload",
                corr_id,
            )
        })?;

        Ok(Self(value))
    }
}

async fn health_handler(State(state): State<AppState>) -> Json<HealthResponse> {
    Json(HealthResponse {
        schema_version: SCHEMA_VERSION,
        service: SERVICE_NAME.to_string(),
        contract_version: CONTRACT_VERSION.to_string(),
        status: "ok".to_string(),
        capabilities: EngineCapabilities {
            zip: true,
            extract: true,
            dlp: true,
        },
        limits: EngineLimits {
            max_body_bytes: state.config.max_body_bytes,
            request_timeout_ms: state.config.request_timeout_ms,
            max_concurrency: state.config.max_concurrency,
        },
    })
}

enum ZipBuildTaskError {
    BadRequest(String),
    NotFound(String),
    LimitExceeded(String),
    Cancelled,
    StoreFailure(String),
    Internal(String),
}

fn map_store_error_to_zip(err: ObjectStoreError) -> ZipBuildTaskError {
    match err {
        ObjectStoreError::InvalidKey | ObjectStoreError::TenantMismatch => {
            ZipBuildTaskError::BadRequest(err.to_string())
        }
        ObjectStoreError::NotFound => ZipBuildTaskError::NotFound(err.to_string()),
        ObjectStoreError::TooLarge(_) => ZipBuildTaskError::LimitExceeded(err.to_string()),
        ObjectStoreError::Cancelled => ZipBuildTaskError::Cancelled,
        ObjectStoreError::AccessDenied | ObjectStoreError::Io(_) => {
            ZipBuildTaskError::StoreFailure("object store read failed".to_string())
        }
    }
}

fn map_store_error_response(err: ObjectStoreError, corr_id: String) -> Response {
    match err {
        ObjectStoreError::InvalidKey | ObjectStoreError::TenantMismatch => error_response(
            StatusCode::BAD_REQUEST,
            "INVALID_REQUEST",
            err.to_string(),
            corr_id,
        ),
        ObjectStoreError::NotFound => error_response(
            StatusCode::NOT_FOUND,
            "OBJECT_NOT_FOUND",
            err.to_string(),
            corr_id,
        ),
        ObjectStoreError::TooLarge(_) => error_response(
            StatusCode::PAYLOAD_TOO_LARGE,
            "LIMIT_EXCEEDED",
            err.to_string(),
            corr_id,
        ),
        ObjectStoreError::Cancelled => error_response(
            StatusCode::GATEWAY_TIMEOUT,
            "REQUEST_TIMEOUT",
            "content engine request timed out",
            corr_id,
        ),
        ObjectStoreError::AccessDenied | ObjectStoreError::Io(_) => error_response(
            StatusCode::BAD_GATEWAY,
            "OBJECT_STORE_ERROR",
            "object store read failed",
            corr_id,
        ),
    }
}

async fn zip_build_handler(
    State(state): State<AppState>,
    req_ext: axum::Extension<CorrelationId>,
    req_permit: Option<axum::Extension<RequestPermit>>,
    StrictJson(payload): StrictJson<ZipBuildRequest>,
) -> Response {
    let corr_id = req_ext.0 .0;

    if let Err(err) = payload.validate() {
        return error_response(
            StatusCode::BAD_REQUEST,
            "INVALID_REQUEST",
            err.to_string(),
            corr_id,
        );
    }

    let Ok(_zip_permit) = Arc::clone(&state.zip_concurrency).try_acquire_owned() else {
        return error_response(
            StatusCode::TOO_MANY_REQUESTS,
            "RATE_LIMITED",
            "zip concurrency limit exceeded",
            corr_id,
        );
    };

    let has_object_keys = payload.entries.iter().any(|e| e.object_key.is_some());
    let object_store = if has_object_keys {
        let Some(ref store) = state.object_store else {
            return error_response(
                StatusCode::NOT_IMPLEMENTED,
                "NOT_IMPLEMENTED",
                "objectKey storage fetch requires CONTENT_ENGINE_OBJECT_STORE_DIR or CONTENT_ENGINE_S3_* configuration",
                corr_id,
            );
        };
        for entry in &payload.entries {
            if let Some(ref key) = entry.object_key {
                if let Err(err) = validate_tenant_object_key(&payload.tenant_id, key) {
                    return error_response(
                        StatusCode::BAD_REQUEST,
                        "INVALID_REQUEST",
                        err.to_string(),
                        corr_id,
                    );
                }
            }
        }
        Some(Arc::clone(store))
    } else {
        None
    };

    if payload.max_total_bytes > MAX_ZIP_SERVER_UNCOMPRESSED_BYTES {
        return error_response(
            StatusCode::PAYLOAD_TOO_LARGE,
            "LIMIT_EXCEEDED",
            format!("maxTotalBytes exceeds server ceiling ({MAX_ZIP_SERVER_UNCOMPRESSED_BYTES})"),
            corr_id,
        );
    }

    let compression = payload.compression;
    let operation_id = payload.operation_id.clone();
    let cancel_flag = Arc::new(AtomicBool::new(false));
    let _cancel_guard = CancelOnDrop(Arc::clone(&cancel_flag));
    let blocking_permit = req_permit.map(|ext| ext.0);

    let build_result: Result<
        (Vec<u8>, files_content_engine_zip::ZipBuildSummary),
        ZipBuildTaskError,
    > = if !has_object_keys {
        tokio::task::spawn_blocking(move || {
            let _held_permit = blocking_permit;
            let limits = ZipLimits {
                max_entries: MAX_ZIP_ENTRIES_LIMIT,
                max_total_uncompressed_bytes: payload.max_total_bytes,
                max_entry_uncompressed_bytes: payload.max_total_bytes,
                max_archive_bytes: MAX_ZIP_SERVER_ARCHIVE_BYTES,
            };

            let mut writer = StreamingZipWriter::new(Vec::new(), compression, limits)
                .map_err(|err| ZipBuildTaskError::Internal(err.to_string()))?
                .with_cancel(cancel_flag);

            for entry in payload.entries {
                let b64 = entry.payload_base64.ok_or_else(|| {
                    ZipBuildTaskError::BadRequest(
                        "missing payloadBase64 for inline zip entry".to_string(),
                    )
                })?;
                let decoded = BASE64_STANDARD.decode(b64.trim()).map_err(|_| {
                    ZipBuildTaskError::BadRequest("invalid base64 payload in entries[]".to_string())
                })?;

                writer
                    .add_entry(
                        &entry.archive_path,
                        Cursor::new(decoded),
                        Some(entry.size_bytes),
                        entry.modified_at.as_deref(),
                    )
                    .map_err(map_zip_error)?;
            }

            writer.finish().map_err(map_zip_error)
        })
        .await
        .unwrap_or_else(|_| {
            Err(ZipBuildTaskError::Internal(
                "zip worker execution failed".to_string(),
            ))
        })
    } else {
        // Drive object-store stream opening and chunk consumption on the async task so
        // blocking-pool workers never wait on additional blocking-pool tasks (`FS` backend).
        async {
            let limits = ZipLimits {
                max_entries: MAX_ZIP_ENTRIES_LIMIT,
                max_total_uncompressed_bytes: payload.max_total_bytes,
                max_entry_uncompressed_bytes: payload.max_total_bytes,
                max_archive_bytes: MAX_ZIP_SERVER_ARCHIVE_BYTES,
            };

            let mut writer = StreamingZipWriter::new(Vec::new(), compression, limits)
                .map_err(|err| ZipBuildTaskError::Internal(err.to_string()))?
                .with_cancel(Arc::clone(&cancel_flag));
            let mut remaining_budget = payload.max_total_bytes;

            for entry in payload.entries {
                if let Some(key) = entry.object_key {
                    let store = object_store.as_ref().ok_or_else(|| {
                        ZipBuildTaskError::Internal("object store missing".to_string())
                    })?;
                    let archive_path = entry.archive_path;
                    let declared_size = entry.size_bytes;
                    let modified_at = entry.modified_at;
                    let max_entry_fetch = declared_size.min(remaining_budget).saturating_add(1);
                    let map_zip_store_err = |err: ObjectStoreError| match err {
                        ObjectStoreError::TooLarge(_) => ZipBuildTaskError::BadRequest(format!(
                            "entry size mismatch for '{archive_path}': stored object exceeds declared {declared_size} bytes"
                        )),
                        other => map_store_error_to_zip(other),
                    };

                    let mut stream = store
                        .open_object_stream(
                            &key,
                            max_entry_fetch,
                            Some(Arc::clone(&cancel_flag)),
                        )
                        .await
                        .map_err(map_zip_store_err)?;

                    writer
                        .begin_entry(&archive_path, Some(declared_size), modified_at.as_deref())
                        .map_err(map_zip_error)?;

                    while let Some(chunk_res) = stream.next_chunk().await {
                        let chunk = chunk_res.map_err(map_zip_store_err)?;
                        let permit_for_chunk = blocking_permit.clone();
                        writer = tokio::task::spawn_blocking(move || {
                            let _held = permit_for_chunk;
                            writer.write_entry_chunk(&chunk).map_err(map_zip_error)?;
                            Ok::<_, ZipBuildTaskError>(writer)
                        })
                        .await
                        .map_err(|_| {
                            ZipBuildTaskError::Internal("zip worker execution failed".to_string())
                        })??;
                    }

                    writer.finish_entry().map_err(map_zip_error)?;
                    remaining_budget = remaining_budget.saturating_sub(declared_size);
                } else {
                    let b64 = entry.payload_base64.ok_or_else(|| {
                        ZipBuildTaskError::BadRequest(
                            "missing payloadBase64 for inline zip entry".to_string(),
                        )
                    })?;
                    let permit_for_inline = blocking_permit.clone();
                    writer = tokio::task::spawn_blocking(move || {
                        let _held = permit_for_inline;
                        let decoded = BASE64_STANDARD.decode(b64.trim()).map_err(|_| {
                            ZipBuildTaskError::BadRequest(
                                "invalid base64 payload in entries[]".to_string(),
                            )
                        })?;
                        writer
                            .add_entry(
                                &entry.archive_path,
                                Cursor::new(decoded),
                                Some(entry.size_bytes),
                                entry.modified_at.as_deref(),
                            )
                            .map_err(map_zip_error)?;
                        Ok::<_, ZipBuildTaskError>(writer)
                    })
                    .await
                    .map_err(|_| {
                        ZipBuildTaskError::Internal("zip worker execution failed".to_string())
                    })??;
                    remaining_budget = remaining_budget.saturating_sub(entry.size_bytes);
                }
            }

            let permit_for_finish = blocking_permit;
            tokio::task::spawn_blocking(move || {
                let _held = permit_for_finish;
                writer.finish().map_err(map_zip_error)
            })
            .await
            .map_err(|_| ZipBuildTaskError::Internal("zip worker execution failed".to_string()))?
        }
        .await
    };

    let (archive_bytes, summary) = match build_result {
        Ok(res) => res,
        Err(ZipBuildTaskError::BadRequest(msg)) => {
            return error_response(StatusCode::BAD_REQUEST, "INVALID_REQUEST", msg, corr_id);
        }
        Err(ZipBuildTaskError::NotFound(msg)) => {
            return error_response(StatusCode::NOT_FOUND, "OBJECT_NOT_FOUND", msg, corr_id);
        }
        Err(ZipBuildTaskError::LimitExceeded(msg)) => {
            return error_response(
                StatusCode::PAYLOAD_TOO_LARGE,
                "LIMIT_EXCEEDED",
                msg,
                corr_id,
            );
        }
        Err(ZipBuildTaskError::Cancelled) => {
            return error_response(
                StatusCode::GATEWAY_TIMEOUT,
                "REQUEST_TIMEOUT",
                "content engine request timed out",
                corr_id,
            );
        }
        Err(ZipBuildTaskError::StoreFailure(msg)) => {
            return error_response(StatusCode::BAD_GATEWAY, "OBJECT_STORE_ERROR", msg, corr_id);
        }
        Err(ZipBuildTaskError::Internal(msg)) => {
            return error_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                "ZIP_BUILD_FAILED",
                msg,
                corr_id,
            );
        }
    };

    let compression_label = match compression {
        ZipCompressionMode::Store => "store",
        ZipCompressionMode::Deflate => "deflate",
    };

    let mut headers = HeaderMap::new();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/zip"),
    );
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    if let Ok(v) = HeaderValue::from_str(&summary.archive_sha256) {
        headers.insert(HeaderName::from_static("x-content-sha256"), v);
    }
    if let Ok(v) = HeaderValue::from_str(&summary.entry_count.to_string()) {
        headers.insert(HeaderName::from_static("x-zip-entry-count"), v);
    }
    if let Ok(v) = HeaderValue::from_str(&summary.uncompressed_bytes.to_string()) {
        headers.insert(HeaderName::from_static("x-zip-uncompressed-bytes"), v);
    }
    if let Ok(v) = HeaderValue::from_str(&summary.archive_bytes.to_string()) {
        headers.insert(HeaderName::from_static("x-zip-archive-bytes"), v);
    }
    headers.insert(
        HeaderName::from_static("x-zip-compression"),
        HeaderValue::from_static(compression_label),
    );
    if let Ok(v) = HeaderValue::from_str(&operation_id) {
        headers.insert(HeaderName::from_static("x-operation-id"), v);
    }

    (StatusCode::OK, headers, Bytes::from(archive_bytes)).into_response()
}

fn map_zip_error(err: ZipError) -> ZipBuildTaskError {
    match err {
        ZipError::InvalidPath(_)
        | ZipError::InvalidTimestamp(_)
        | ZipError::SizeMismatch { .. } => ZipBuildTaskError::BadRequest(err.to_string()),
        ZipError::LimitExceeded(_) => ZipBuildTaskError::LimitExceeded(err.to_string()),
        ZipError::Cancelled => ZipBuildTaskError::Cancelled,
        ZipError::Io(_) | ZipError::InvalidState(_) => ZipBuildTaskError::Internal(err.to_string()),
    }
}

enum ExtractTaskError {
    BadRequest(String),
    UnsupportedFormat(String),
    LimitExceeded(String),
    Cancelled,
}

fn map_extract_error(err: ExtractError) -> ExtractTaskError {
    match err {
        ExtractError::InvalidUtf8 | ExtractError::MalformedInput(_) => {
            ExtractTaskError::BadRequest(err.to_string())
        }
        ExtractError::UnsupportedFormat(_) => ExtractTaskError::UnsupportedFormat(err.to_string()),
        ExtractError::LimitExceeded(_) => ExtractTaskError::LimitExceeded(err.to_string()),
        ExtractError::Cancelled => ExtractTaskError::Cancelled,
    }
}

async fn extract_handler(
    State(state): State<AppState>,
    req_ext: axum::Extension<CorrelationId>,
    req_permit: Option<axum::Extension<RequestPermit>>,
    StrictJson(payload): StrictJson<ExtractTextRequest>,
) -> Response {
    let corr_id = req_ext.0 .0;

    if let Err(err) = payload.validate() {
        return error_response(
            StatusCode::BAD_REQUEST,
            "INVALID_REQUEST",
            err.to_string(),
            corr_id,
        );
    }

    let operation_id = payload.operation_id.clone();
    let mime_type = payload.mime_type.clone();
    let file_name = payload.file_name.clone();
    let max_output_chars = payload.max_output_chars;
    let extract_limits = ExtractLimits::default();

    let (fetched_bytes, fetched_etag) = if let Some(ref key) = payload.object_key {
        let Some(ref store) = state.object_store else {
            return error_response(
                StatusCode::NOT_IMPLEMENTED,
                "NOT_IMPLEMENTED",
                "objectKey storage fetch requires CONTENT_ENGINE_OBJECT_STORE_DIR or CONTENT_ENGINE_S3_* configuration",
                corr_id,
            );
        };
        if let Err(err) = validate_tenant_object_key(&payload.tenant_id, key) {
            return error_response(
                StatusCode::BAD_REQUEST,
                "INVALID_REQUEST",
                err.to_string(),
                corr_id,
            );
        }
        match store
            .read_object(key, extract_limits.max_input_bytes as u64)
            .await
        {
            Ok(obj) => (Some(obj.bytes), obj.etag),
            Err(err) => return map_store_error_response(err, corr_id),
        }
    } else {
        (None, None)
    };

    let b64_opt = if fetched_bytes.is_some() {
        None
    } else {
        match payload.payload_base64 {
            Some(b) => Some(b),
            None => {
                return error_response(
                    StatusCode::BAD_REQUEST,
                    "INVALID_REQUEST",
                    "missing payloadBase64",
                    corr_id,
                );
            }
        }
    };

    let cancel_flag = Arc::new(AtomicBool::new(false));
    let _cancel_guard = CancelOnDrop(Arc::clone(&cancel_flag));
    let blocking_permit = req_permit.map(|ext| ext.0);

    let extract_result =
        tokio::task::spawn_blocking(move || -> Result<ExtractTextResponse, ExtractTaskError> {
            let _held_permit = blocking_permit;
            let raw_bytes = match fetched_bytes {
                Some(bytes) => bytes,
                None => {
                    let b64 = b64_opt.ok_or_else(|| {
                        ExtractTaskError::BadRequest("missing payloadBase64".to_string())
                    })?;
                    BASE64_STANDARD.decode(b64.trim()).map_err(|_| {
                        ExtractTaskError::BadRequest("invalid base64 payloadBase64".to_string())
                    })?
                }
            };

            let extracted = extract_text(
                &raw_bytes,
                &mime_type,
                &file_name,
                max_output_chars,
                &extract_limits,
                Some(&cancel_flag),
            )
            .map_err(map_extract_error)?;

            Ok(ExtractTextResponse {
                schema_version: SCHEMA_VERSION,
                operation_id,
                extractor: extracted.extractor,
                char_count: extracted.char_count,
                truncated: extracted.truncated,
                input_sha256: extracted.input_sha256,
                excerpt: extracted.excerpt,
            })
        })
        .await;

    match extract_result {
        Ok(Ok(resp)) => {
            let mut headers = HeaderMap::new();
            headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
            if let Some(ref etag) = fetched_etag {
                if let Ok(v) = HeaderValue::from_str(etag) {
                    headers.insert(HeaderName::from_static("x-object-etag"), v);
                }
            }
            (StatusCode::OK, headers, Json(resp)).into_response()
        }
        Ok(Err(ExtractTaskError::BadRequest(msg))) => {
            error_response(StatusCode::BAD_REQUEST, "INVALID_REQUEST", msg, corr_id)
        }
        Ok(Err(ExtractTaskError::UnsupportedFormat(msg))) => error_response(
            StatusCode::UNPROCESSABLE_ENTITY,
            "UNSUPPORTED_FORMAT",
            msg,
            corr_id,
        ),
        Ok(Err(ExtractTaskError::LimitExceeded(msg))) => error_response(
            StatusCode::PAYLOAD_TOO_LARGE,
            "LIMIT_EXCEEDED",
            msg,
            corr_id,
        ),
        Ok(Err(ExtractTaskError::Cancelled)) => error_response(
            StatusCode::GATEWAY_TIMEOUT,
            "REQUEST_TIMEOUT",
            "content engine request timed out",
            corr_id,
        ),
        Err(_) => error_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            "EXTRACT_FAILED",
            "extract worker execution failed",
            corr_id,
        ),
    }
}

enum DlpTaskError {
    BadRequest(String),
    LimitExceeded(String),
    Cancelled,
}

fn map_dlp_error(err: DlpError) -> DlpTaskError {
    match err {
        DlpError::InvalidRulePattern { .. } => DlpTaskError::BadRequest(err.to_string()),
        DlpError::LimitExceeded(_) => DlpTaskError::LimitExceeded(err.to_string()),
        DlpError::Cancelled => DlpTaskError::Cancelled,
    }
}

async fn dlp_scan_handler(
    req_ext: axum::Extension<CorrelationId>,
    req_permit: Option<axum::Extension<RequestPermit>>,
    StrictJson(payload): StrictJson<DlpScanRequest>,
) -> Response {
    let corr_id = req_ext.0 .0;

    if let Err(err) = payload.validate() {
        return error_response(
            StatusCode::BAD_REQUEST,
            "INVALID_REQUEST",
            err.to_string(),
            corr_id,
        );
    }

    let cancel_flag = Arc::new(AtomicBool::new(false));
    let _cancel_guard = CancelOnDrop(Arc::clone(&cancel_flag));
    let blocking_permit = req_permit.map(|ext| ext.0);

    let dlp_result =
        tokio::task::spawn_blocking(move || -> Result<DlpScanResponse, DlpTaskError> {
            let _held_permit = blocking_permit;
            scan_dlp(&payload, &DlpLimits::default(), Some(&cancel_flag)).map_err(map_dlp_error)
        })
        .await;

    match dlp_result {
        Ok(Ok(resp)) => (
            StatusCode::OK,
            [(header::CACHE_CONTROL, HeaderValue::from_static("no-store"))],
            Json(resp),
        )
            .into_response(),
        Ok(Err(DlpTaskError::BadRequest(msg))) => {
            error_response(StatusCode::BAD_REQUEST, "INVALID_REQUEST", msg, corr_id)
        }
        Ok(Err(DlpTaskError::LimitExceeded(msg))) => error_response(
            StatusCode::PAYLOAD_TOO_LARGE,
            "LIMIT_EXCEEDED",
            msg,
            corr_id,
        ),
        Ok(Err(DlpTaskError::Cancelled)) => error_response(
            StatusCode::GATEWAY_TIMEOUT,
            "REQUEST_TIMEOUT",
            "content engine request timed out",
            corr_id,
        ),
        Err(_) => error_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            "DLP_SCAN_FAILED",
            "dlp worker execution failed",
            corr_id,
        ),
    }
}

async fn fallback_handler(req: Request) -> Response {
    let corr_id = correlation_id_from_request(&req);
    error_response(
        StatusCode::NOT_FOUND,
        "NOT_FOUND",
        "route not found",
        corr_id,
    )
}

fn attach_v1_layers(v1: Router<AppState>, state: AppState) -> Router<AppState> {
    v1.layer(middleware::from_fn_with_state(
        state.clone(),
        timeout_middleware,
    ))
    .layer(middleware::from_fn_with_state(
        state.clone(),
        concurrency_guard_middleware,
    ))
    .layer(middleware::from_fn_with_state(
        state,
        bearer_auth_middleware,
    ))
}

pub fn build_router(state: AppState) -> Router {
    let extract_body_limit = state.config.max_body_bytes.min(32 * 1024 * 1024);
    let dlp_body_limit = state.config.max_body_bytes.min(8 * 1024 * 1024);

    let v1_routes = attach_v1_layers(
        Router::new()
            .route("/zip", post(zip_build_handler))
            .route(
                "/extract",
                post(extract_handler).layer(DefaultBodyLimit::max(extract_body_limit)),
            )
            .route(
                "/dlp/scan",
                post(dlp_scan_handler).layer(DefaultBodyLimit::max(dlp_body_limit)),
            ),
        state.clone(),
    );

    Router::new()
        .route("/health", get(health_handler))
        .nest("/v1", v1_routes)
        .fallback(fallback_handler)
        .layer(DefaultBodyLimit::max(state.config.max_body_bytes))
        .layer(middleware::from_fn(correlation_middleware))
        .with_state(state)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::BindTarget;
    use axum::body::Body;
    use http_body_util::BodyExt;
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};
    use tower::ServiceExt;

    fn test_config() -> ServerConfig {
        ServerConfig {
            bind: BindTarget::Tcp(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 8790)),
            allow_non_loopback: false,
            internal_token: "unit-test-internal-token-32-chars-ok".to_string(),
            max_body_bytes: 4096,
            request_timeout_ms: 100,
            max_concurrency: 2,
            object_store: None,
        }
    }

    #[tokio::test]
    async fn timeout_middleware_returns_504_with_correlation_id() {
        let cfg = test_config();
        let token = cfg.internal_token.clone();
        let state = AppState::new(cfg);
        let v1 = attach_v1_layers(
            Router::new().route(
                "/slow",
                post(|| async {
                    tokio::time::sleep(Duration::from_millis(250)).await;
                    StatusCode::OK
                }),
            ),
            state.clone(),
        );
        let app = Router::new()
            .nest("/v1", v1)
            .layer(middleware::from_fn(correlation_middleware))
            .with_state(state);

        let req = Request::builder()
            .method("POST")
            .uri("/v1/slow")
            .header(header::AUTHORIZATION, format!("Bearer {token}"))
            .header(CORRELATION_ID_HEADER, "timeout-corr-1")
            .body(Body::empty())
            .unwrap();

        let resp = app.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::GATEWAY_TIMEOUT);
        assert_eq!(
            resp.headers()
                .get(CORRELATION_ID_HEADER)
                .unwrap()
                .to_str()
                .unwrap(),
            "timeout-corr-1"
        );
        let body_bytes = resp.into_body().collect().await.unwrap().to_bytes();
        let err: ApiErrorResponse = serde_json::from_slice(&body_bytes).unwrap();
        assert_eq!(err.code, "REQUEST_TIMEOUT");
        assert_eq!(err.correlation_id, "timeout-corr-1");
    }

    #[tokio::test]
    async fn timeout_keeps_blocking_permit_held_until_blocking_task_exits() {
        let mut cfg = test_config();
        cfg.max_concurrency = 1;
        cfg.request_timeout_ms = 100;
        let token = cfg.internal_token.clone();
        let state = AppState::new(cfg);

        let v1 = attach_v1_layers(
            Router::new()
                .route(
                    "/slow-blocking",
                    post(
                        |req_permit: Option<axum::Extension<RequestPermit>>| async move {
                            let held = req_permit.map(|ext| ext.0);
                            let _ = tokio::task::spawn_blocking(move || {
                                let _permit = held;
                                std::thread::sleep(Duration::from_millis(250));
                            })
                            .await;
                            StatusCode::OK
                        },
                    ),
                )
                .route("/fast", post(|| async { StatusCode::OK })),
            state.clone(),
        );
        let app = Router::new()
            .nest("/v1", v1)
            .layer(middleware::from_fn(correlation_middleware))
            .with_state(state.clone());

        // 1. Trigger blocking work that exceeds 100ms timeout
        let resp1 = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/v1/slow-blocking")
                    .header(header::AUTHORIZATION, format!("Bearer {token}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp1.status(), StatusCode::GATEWAY_TIMEOUT);

        // 2. While blocking thread is still running (~150ms remaining), permit must stay held -> 503
        assert_eq!(state.concurrency.available_permits(), 0);
        let resp2 = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/v1/fast")
                    .header(header::AUTHORIZATION, format!("Bearer {token}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp2.status(), StatusCode::SERVICE_UNAVAILABLE);

        // 3. Once the blocking thread finishes, permit is released and fast request succeeds
        tokio::time::sleep(Duration::from_millis(250)).await;
        assert_eq!(state.concurrency.available_permits(), 1);
        let resp3 = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/v1/fast")
                    .header(header::AUTHORIZATION, format!("Bearer {token}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp3.status(), StatusCode::OK);
    }
}
