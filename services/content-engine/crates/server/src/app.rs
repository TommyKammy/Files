use crate::config::ServerConfig;
use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, FromRequest, Request, State};
use axum::http::{header, HeaderName, HeaderValue, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use files_content_engine_contracts::{
    sanitize_correlation_id, ApiErrorResponse, DlpScanRequest, EngineCapabilities, EngineLimits,
    ExtractTextRequest, HealthResponse, ZipBuildRequest, CONTRACT_VERSION, SCHEMA_VERSION,
    SERVICE_NAME,
};
use serde::de::DeserializeOwned;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;
use subtle::ConstantTimeEq;
use tokio::sync::Semaphore;

pub const CORRELATION_ID_HEADER: &str = "x-correlation-id";
static CORR_SEQ: AtomicU64 = AtomicU64::new(1);

#[derive(Clone)]
pub struct AppState {
    pub config: Arc<ServerConfig>,
    pub concurrency: Arc<Semaphore>,
}

impl AppState {
    pub fn new(config: ServerConfig) -> Self {
        let concurrency = Arc::new(Semaphore::new(config.max_concurrency));
        Self {
            config: Arc::new(config),
            concurrency,
        }
    }
}

#[derive(Clone, Debug)]
pub struct CorrelationId(pub String);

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
    req: Request,
    next: Next,
) -> Response {
    let corr_id = correlation_id_from_request(&req);
    let Ok(_permit) = state.concurrency.clone().try_acquire_owned() else {
        return error_response(
            StatusCode::SERVICE_UNAVAILABLE,
            "SERVICE_BUSY",
            "content engine concurrency limit reached",
            corr_id,
        );
    };

    next.run(req).await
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
            zip: false,
            extract: false,
            dlp: false,
        },
        limits: EngineLimits {
            max_body_bytes: state.config.max_body_bytes,
            request_timeout_ms: state.config.request_timeout_ms,
            max_concurrency: state.config.max_concurrency,
        },
    })
}

async fn zip_stub_handler(
    req_ext: axum::Extension<CorrelationId>,
    StrictJson(payload): StrictJson<ZipBuildRequest>,
) -> Response {
    if let Err(err) = payload.validate() {
        return error_response(
            StatusCode::BAD_REQUEST,
            "INVALID_REQUEST",
            err.to_string(),
            req_ext.0 .0,
        );
    }

    error_response(
        StatusCode::NOT_IMPLEMENTED,
        "NOT_IMPLEMENTED",
        "zip endpoint skeleton is reserved for Phase 1 Issue 1.2",
        req_ext.0 .0,
    )
}

async fn extract_stub_handler(
    req_ext: axum::Extension<CorrelationId>,
    StrictJson(payload): StrictJson<ExtractTextRequest>,
) -> Response {
    if let Err(err) = payload.validate() {
        return error_response(
            StatusCode::BAD_REQUEST,
            "INVALID_REQUEST",
            err.to_string(),
            req_ext.0 .0,
        );
    }

    error_response(
        StatusCode::NOT_IMPLEMENTED,
        "NOT_IMPLEMENTED",
        "extract endpoint skeleton is reserved for Phase 1 Issue 1.3",
        req_ext.0 .0,
    )
}

async fn dlp_scan_stub_handler(
    req_ext: axum::Extension<CorrelationId>,
    StrictJson(payload): StrictJson<DlpScanRequest>,
) -> Response {
    if let Err(err) = payload.validate() {
        return error_response(
            StatusCode::BAD_REQUEST,
            "INVALID_REQUEST",
            err.to_string(),
            req_ext.0 .0,
        );
    }

    // Fail-closed for all profiles (including `required`): never allow or downgrade.
    error_response(
        StatusCode::NOT_IMPLEMENTED,
        "NOT_IMPLEMENTED",
        "dlp scan endpoint skeleton is reserved for Phase 1 Issue 1.3",
        req_ext.0 .0,
    )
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
    let v1_routes = attach_v1_layers(
        Router::new()
            .route("/zip", post(zip_stub_handler))
            .route("/extract", post(extract_stub_handler))
            .route("/dlp/scan", post(dlp_scan_stub_handler)),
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
}
