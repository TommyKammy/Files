//! Axum router for `files-data-plane-gateway`.

use crate::object_store::ObjectStore;
use crate::pipeline::{deliver_authorized_object, DeliveryError, DeliveryParams};
use crate::reauthz::ReauthzClient;
use crate::ticket::DeliveryIntent;
use axum::body::Body;
use axum::extract::State;
use axum::http::{header, HeaderMap, HeaderName, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use files_content_engine_contracts::{
    sanitize_correlation_id, ApiErrorResponse, DlpOutcome, SCHEMA_VERSION,
};
use serde::Serialize;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::sync::Semaphore;

pub const SERVICE_NAME: &str = "files-data-plane-gateway";
pub const CORRELATION_ID_HEADER: &str = "x-correlation-id";
static CORR_SEQ: AtomicU64 = AtomicU64::new(1);

#[derive(Clone)]
pub struct GatewayState {
    pub ticket_secret: Arc<Vec<u8>>,
    pub max_object_bytes: u64,
    pub reauthz: Arc<dyn ReauthzClient>,
    pub object_store: Arc<dyn ObjectStore>,
    pub concurrency: Arc<Semaphore>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct GatewayCapabilities {
    reauthz: bool,
    dlp: bool,
    watermark: bool,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct GatewayHealthResponse {
    schema_version: u32,
    service: &'static str,
    status: &'static str,
    capabilities: GatewayCapabilities,
}

fn next_correlation_id() -> String {
    let seq = CORR_SEQ.fetch_add(1, Ordering::Relaxed);
    format!("dp-{seq:016x}")
}

fn resolve_corr_id(headers: &HeaderMap) -> String {
    let raw = headers
        .get(CORRELATION_ID_HEADER)
        .and_then(|v| v.to_str().ok());
    sanitize_correlation_id(raw).unwrap_or_else(next_correlation_id)
}

fn unix_now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn dlp_outcome_label(outcome: DlpOutcome) -> &'static str {
    match outcome {
        DlpOutcome::Allow => "allow",
        DlpOutcome::Alert => "alert",
        DlpOutcome::Escalate => "escalate",
        DlpOutcome::Blocked => "blocked",
        DlpOutcome::Uninspected => "uninspected",
    }
}

fn safe_ascii_filename(raw: &str) -> String {
    let sanitized: String = raw
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_' | ' ') {
                c
            } else {
                '_'
            }
        })
        .take(128)
        .collect();
    let trimmed = sanitized.trim();
    if trimmed.is_empty() {
        "file.bin".to_string()
    } else {
        trimmed.to_string()
    }
}

/// Encodes a filename as an RFC 5987 UTF-8 `attr-char` value for
/// `Content-Disposition: ...; filename*=UTF-8''<encoded>`.
fn rfc5987_encode_filename(raw: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let cleaned: String = raw
        .chars()
        .filter(|c| !c.is_control() && !matches!(c, '/' | '\\'))
        .take(255)
        .collect();
    let trimmed = cleaned.trim();
    let source = if trimmed.is_empty() {
        "file.bin"
    } else {
        trimmed
    };
    let mut out = String::with_capacity(source.len());
    for &b in source.as_bytes() {
        if b.is_ascii_alphanumeric()
            || matches!(
                b,
                b'!' | b'#' | b'$' | b'&' | b'+' | b'-' | b'.' | b'^' | b'_' | b'`' | b'|' | b'~'
            )
        {
            out.push(b as char);
        } else {
            out.push('%');
            out.push(HEX[(b >> 4) as usize] as char);
            out.push(HEX[(b & 0x0f) as usize] as char);
        }
    }
    out
}

fn build_content_disposition(disposition_kind: &str, file_name: &str) -> String {
    let safe_name = safe_ascii_filename(file_name);
    let encoded_name = rfc5987_encode_filename(file_name);
    format!("{disposition_kind}; filename=\"{safe_name}\"; filename*=UTF-8''{encoded_name}")
}

fn error_into_response(err: DeliveryError, corr_id: String) -> Response {
    let status = StatusCode::from_u16(err.status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    let body = ApiErrorResponse::new(err.code, err.message, corr_id.clone());
    let mut resp = (status, Json(body)).into_response();
    let headers = resp.headers_mut();
    headers.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("private, no-store"),
    );
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    if let Ok(val) = HeaderValue::from_str(&corr_id) {
        headers.insert(HeaderName::from_static(CORRELATION_ID_HEADER), val);
    }
    if let Some(outcome) = err.dlp_outcome {
        headers.insert(
            HeaderName::from_static("x-files-dlp-outcome"),
            HeaderValue::from_static(dlp_outcome_label(outcome)),
        );
    }
    if let Some(count) = err.dlp_match_count {
        if let Ok(val) = HeaderValue::from_str(&count.to_string()) {
            headers.insert(HeaderName::from_static("x-files-dlp-match-count"), val);
        }
    }
    resp
}

async fn handle_health() -> Json<GatewayHealthResponse> {
    Json(GatewayHealthResponse {
        schema_version: SCHEMA_VERSION,
        service: SERVICE_NAME,
        status: "ok",
        capabilities: GatewayCapabilities {
            reauthz: true,
            dlp: true,
            watermark: true,
        },
    })
}

async fn execute_delivery(state: GatewayState, headers: HeaderMap, raw_ticket: String) -> Response {
    let corr_id = resolve_corr_id(&headers);
    let Ok(permit) = state.concurrency.clone().try_acquire_owned() else {
        return error_into_response(
            DeliveryError {
                status: 429,
                code: "OVERLOADED".to_string(),
                message: "gateway concurrency limit reached".to_string(),
                dlp_outcome: None,
                dlp_match_count: None,
            },
            corr_id,
        );
    };

    match deliver_authorized_object(DeliveryParams {
        raw_ticket: raw_ticket.trim(),
        ticket_secret: &state.ticket_secret,
        now_unix_secs: unix_now_secs(),
        correlation_id: corr_id.clone(),
        max_object_bytes: state.max_object_bytes,
        reauthz: state.reauthz.as_ref(),
        object_store: state.object_store.as_ref(),
    })
    .await
    {
        Ok(delivered) => {
            let disposition_kind = match delivered.intent {
                DeliveryIntent::Preview => "inline",
                DeliveryIntent::Download => "attachment",
            };
            let content_type_header = HeaderValue::from_str(&delivered.mime_type)
                .unwrap_or_else(|_| HeaderValue::from_static("application/octet-stream"));
            let resp_res = Response::builder()
                .status(StatusCode::OK)
                .header(header::CONTENT_TYPE, content_type_header)
                .header(
                    header::CONTENT_DISPOSITION,
                    build_content_disposition(disposition_kind, &delivered.file_name),
                )
                .header(header::X_CONTENT_TYPE_OPTIONS, "nosniff")
                .header(
                    header::CONTENT_SECURITY_POLICY,
                    "default-src 'none'; sandbox",
                )
                .header(header::CACHE_CONTROL, "private, no-store")
                .header(CORRELATION_ID_HEADER, &corr_id)
                .header("x-files-source-sha256", delivered.source_sha256)
                .header("x-files-delivered-sha256", delivered.delivered_sha256)
                .header(
                    "x-files-dlp-outcome",
                    dlp_outcome_label(delivered.dlp_outcome),
                )
                .header(
                    "x-files-dlp-match-count",
                    delivered.dlp_match_count.to_string(),
                )
                .header(
                    "x-files-watermarked",
                    if delivered.watermarked {
                        "true"
                    } else {
                        "false"
                    },
                )
                .body(Body::from(axum::body::Bytes::from_owner(
                    PermitOwnedBytes {
                        bytes: delivered.bytes,
                        _permit: permit,
                    },
                )));
            match resp_res {
                Ok(mut resp) => {
                    resp.headers_mut().remove(header::SERVER);
                    resp
                }
                Err(_) => error_into_response(
                    DeliveryError::simple(
                        500,
                        "INTERNAL_ERROR",
                        "failed to construct delivery response",
                    ),
                    corr_id,
                ),
            }
        }
        Err(err) => error_into_response(err, corr_id),
    }
}

struct PermitOwnedBytes {
    bytes: Vec<u8>,
    _permit: tokio::sync::OwnedSemaphorePermit,
}

impl AsRef<[u8]> for PermitOwnedBytes {
    fn as_ref(&self) -> &[u8] {
        &self.bytes
    }
}

async fn handle_delivery_bearer(State(state): State<GatewayState>, headers: HeaderMap) -> Response {
    let corr_id = resolve_corr_id(&headers);
    let Some(ticket) = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .filter(|s| !s.trim().is_empty())
        .map(str::to_string)
    else {
        return error_into_response(
            DeliveryError {
                status: 401,
                code: "MISSING_TICKET".to_string(),
                message: "Authorization Bearer delivery ticket is required".to_string(),
                dlp_outcome: None,
                dlp_match_count: None,
            },
            corr_id,
        );
    };

    execute_delivery(state, headers, ticket).await
}

pub fn build_gateway_router(state: GatewayState) -> Router {
    Router::new()
        .route("/health", get(handle_health))
        .route("/v1/delivery", get(handle_delivery_bearer))
        .with_state(state)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encodes_unicode_filenames_with_rfc5987_and_sanitizes_control_chars() {
        assert_eq!(safe_ascii_filename("契約書.pdf"), "___.pdf");
        assert_eq!(
            rfc5987_encode_filename("契約書.pdf"),
            "%E5%A5%91%E7%B4%84%E6%9B%B8.pdf"
        );
        assert_eq!(
            build_content_disposition("attachment", "契約書.pdf"),
            "attachment; filename=\"___.pdf\"; filename*=UTF-8''%E5%A5%91%E7%B4%84%E6%9B%B8.pdf"
        );

        let tricky = "dir/evil\r\n\"name;%.pdf";
        let encoded = rfc5987_encode_filename(tricky);
        assert_eq!(encoded, "direvil%22name%3B%25.pdf");
        let header_str = build_content_disposition("attachment", tricky);
        assert!(HeaderValue::from_str(&header_str).is_ok());
        assert!(!header_str.contains('\r'));
        assert!(!header_str.contains('\n'));
        assert_eq!(rfc5987_encode_filename("  /\\\r\n  "), "file.bin");
    }
}
