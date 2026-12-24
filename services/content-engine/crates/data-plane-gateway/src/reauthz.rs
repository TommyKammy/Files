//! Internal HTTP/1.1 client for live pre-delivery re-authorization against Control Plane.

use files_content_engine_contracts::{ClassificationLabel, DlpRuleSpec, InspectionProfile};
use serde::{Deserialize, Serialize};
use std::future::Future;
use std::net::IpAddr;
use std::pin::Pin;
use std::time::Duration;
use thiserror::Error;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

use crate::ticket::DeliveryIntent;

pub const MAX_REAUTHZ_RESPONSE_BYTES: usize = 256 * 1024;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ReauthzRequest {
    pub ticket_jti: String,
    pub tenant_id: String,
    pub actor_id: String,
    pub file_id: String,
    pub file_version: String,
    pub authz_epoch: String,
    pub intent: DeliveryIntent,
    #[serde(default)]
    pub share_grant_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub api_token_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pinned_version_id: Option<String>,
    pub correlation_id: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ReauthzDecision {
    pub allowed: bool,
    pub tenant_id: String,
    pub file_id: String,
    pub file_version: String,
    #[serde(default)]
    pub pinned_version_id: Option<String>,
    pub file_name: String,
    pub mime_type: String,
    pub classification: ClassificationLabel,
    pub object_key: String,
    pub expected_sha256: String,
    pub expected_size_bytes: u64,
    pub inspection_profile: InspectionProfile,
    #[serde(default)]
    pub dlp_rules: Vec<DlpRuleSpec>,
    pub watermark_required: bool,
    #[serde(default)]
    pub watermark_text: Option<String>,
}

#[derive(Debug, Error)]
pub enum ReauthzError {
    #[error("delivery denied by control plane ({code}): {message}")]
    Denied {
        status: u16,
        code: String,
        message: String,
    },
    #[error("control plane re-authorization unavailable: {0}")]
    Unavailable(String),
}

pub type BoxReauthzFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

pub trait ReauthzClient: Send + Sync {
    fn reauthorize<'a>(
        &'a self,
        req: &'a ReauthzRequest,
    ) -> BoxReauthzFuture<'a, Result<ReauthzDecision, ReauthzError>>;
}

#[derive(Debug, Clone)]
pub struct ParsedEndpoint {
    pub host: String,
    pub host_header: String,
    pub port: u16,
    pub path: String,
}

pub fn parse_reauthz_url(
    raw_url: &str,
    allow_non_loopback: bool,
) -> Result<ParsedEndpoint, String> {
    let rest = raw_url
        .strip_prefix("http://")
        .ok_or_else(|| "DATA_PLANE_REAUTHZ_URL must start with http://".to_string())?;
    let (authority, path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, "/"),
    };
    if authority.is_empty()
        || authority.contains('@')
        || authority.bytes().any(|b| b <= 0x20 || b == 0x7f)
    {
        return Err("invalid host authority in DATA_PLANE_REAUTHZ_URL".to_string());
    }
    if path.bytes().any(|b| b <= 0x20 || b == 0x7f) {
        return Err("control characters or whitespace in DATA_PLANE_REAUTHZ_URL path".to_string());
    }

    let (host, port) = if let Some(after_open) = authority.strip_prefix('[') {
        let close = after_open
            .find(']')
            .ok_or_else(|| "unterminated IPv6 literal in DATA_PLANE_REAUTHZ_URL".to_string())?;
        let host = after_open[..close].to_string();
        let tail = &after_open[close + 1..];
        let port = if tail.is_empty() {
            80u16
        } else if let Some(p) = tail.strip_prefix(':') {
            p.parse::<u16>()
                .map_err(|_| "invalid port in DATA_PLANE_REAUTHZ_URL".to_string())?
        } else {
            return Err("invalid IPv6 authority in DATA_PLANE_REAUTHZ_URL".to_string());
        };
        (host, port)
    } else if let Some((h, p)) = authority.rsplit_once(':') {
        let port = p
            .parse::<u16>()
            .map_err(|_| "invalid port in DATA_PLANE_REAUTHZ_URL".to_string())?;
        (h.to_string(), port)
    } else {
        (authority.to_string(), 80u16)
    };

    if !allow_non_loopback {
        let is_loopback = host.eq_ignore_ascii_case("localhost")
            || host
                .parse::<IpAddr>()
                .map(|ip| ip.is_loopback())
                .unwrap_or(false);
        if !is_loopback {
            return Err(format!(
                "non-loopback DATA_PLANE_REAUTHZ_URL host '{host}' requires DATA_PLANE_ALLOW_NON_LOOPBACK=true"
            ));
        }
    }

    Ok(ParsedEndpoint {
        host,
        host_header: authority.to_string(),
        port,
        path: path.to_string(),
    })
}

#[derive(Debug, Clone)]
pub struct HttpReauthzClient {
    endpoint: ParsedEndpoint,
    internal_token: String,
    timeout: Duration,
}

impl HttpReauthzClient {
    pub fn new(
        raw_url: &str,
        internal_token: String,
        timeout: Duration,
        allow_non_loopback: bool,
    ) -> Result<Self, String> {
        let endpoint = parse_reauthz_url(raw_url, allow_non_loopback)?;
        Ok(Self {
            endpoint,
            internal_token,
            timeout,
        })
    }
}

#[derive(Deserialize)]
struct DeniedBody {
    #[serde(default)]
    code: String,
    #[serde(default)]
    error: String,
    #[serde(default)]
    message: String,
}

fn decode_chunked_body(raw: &[u8]) -> Result<Vec<u8>, ReauthzError> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    loop {
        let line_end_rel = raw[pos..]
            .windows(2)
            .position(|w| w == b"\r\n")
            .ok_or_else(|| ReauthzError::Unavailable("malformed chunked response".to_string()))?;
        let line = std::str::from_utf8(&raw[pos..pos + line_end_rel])
            .map_err(|_| ReauthzError::Unavailable("invalid chunk size encoding".to_string()))?;
        let size_hex = line.split(';').next().unwrap_or("").trim();
        let chunk_len = usize::from_str_radix(size_hex, 16)
            .map_err(|_| ReauthzError::Unavailable("invalid chunk size".to_string()))?;
        pos += line_end_rel + 2;
        if chunk_len == 0 {
            break;
        }
        let chunk_end = pos
            .checked_add(chunk_len)
            .ok_or_else(|| ReauthzError::Unavailable("chunk size overflow".to_string()))?;
        let next_pos = chunk_end
            .checked_add(2)
            .ok_or_else(|| ReauthzError::Unavailable("chunk framing overflow".to_string()))?;
        if next_pos > raw.len() {
            return Err(ReauthzError::Unavailable(
                "truncated chunked response".to_string(),
            ));
        }
        if &raw[chunk_end..next_pos] != b"\r\n" {
            return Err(ReauthzError::Unavailable(
                "malformed chunk terminator".to_string(),
            ));
        }
        let next_len = out
            .len()
            .checked_add(chunk_len)
            .ok_or_else(|| ReauthzError::Unavailable("reauthz response too large".to_string()))?;
        if next_len > MAX_REAUTHZ_RESPONSE_BYTES {
            return Err(ReauthzError::Unavailable(
                "reauthz response too large".to_string(),
            ));
        }
        out.extend_from_slice(&raw[pos..chunk_end]);
        pos = next_pos;
    }
    Ok(out)
}

fn parse_http_response(raw: &[u8]) -> Result<(u16, Vec<u8>), ReauthzError> {
    let sep = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| ReauthzError::Unavailable("malformed HTTP response".to_string()))?;
    let head = std::str::from_utf8(&raw[..sep])
        .map_err(|_| ReauthzError::Unavailable("invalid HTTP header encoding".to_string()))?;
    let mut lines = head.split("\r\n");
    let status_line = lines
        .next()
        .ok_or_else(|| ReauthzError::Unavailable("missing HTTP status line".to_string()))?;
    let status_code = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .ok_or_else(|| ReauthzError::Unavailable("invalid HTTP status code".to_string()))?;

    let mut is_chunked = false;
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            if k.trim().eq_ignore_ascii_case("transfer-encoding")
                && v.to_ascii_lowercase().contains("chunked")
            {
                is_chunked = true;
            }
        }
    }

    let body_slice = &raw[sep + 4..];
    let body = if is_chunked {
        decode_chunked_body(body_slice)?
    } else {
        if body_slice.len() > MAX_REAUTHZ_RESPONSE_BYTES {
            return Err(ReauthzError::Unavailable(
                "reauthz response too large".to_string(),
            ));
        }
        body_slice.to_vec()
    };

    Ok((status_code, body))
}

impl ReauthzClient for HttpReauthzClient {
    fn reauthorize<'a>(
        &'a self,
        req: &'a ReauthzRequest,
    ) -> BoxReauthzFuture<'a, Result<ReauthzDecision, ReauthzError>> {
        Box::pin(async move {
            let body_bytes = serde_json::to_vec(req)
                .map_err(|e| ReauthzError::Unavailable(format!("serialize error: {e}")))?;

            let req_head = format!(
                "POST {} HTTP/1.1\r\nHost: {}\r\nAuthorization: Bearer {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nX-Correlation-Id: {}\r\nConnection: close\r\n\r\n",
                self.endpoint.path,
                self.endpoint.host_header,
                self.internal_token,
                body_bytes.len(),
                req.correlation_id,
            );

            let connect_host = self.endpoint.host.clone();
            let connect_port = self.endpoint.port;

            let raw_resp = tokio::time::timeout(self.timeout, async move {
                let mut stream = TcpStream::connect((connect_host.as_str(), connect_port))
                    .await
                    .map_err(|e| ReauthzError::Unavailable(e.to_string()))?;
                stream
                    .write_all(req_head.as_bytes())
                    .await
                    .map_err(|e| ReauthzError::Unavailable(e.to_string()))?;
                stream
                    .write_all(&body_bytes)
                    .await
                    .map_err(|e| ReauthzError::Unavailable(e.to_string()))?;
                stream
                    .flush()
                    .await
                    .map_err(|e| ReauthzError::Unavailable(e.to_string()))?;

                let mut resp_buf = Vec::with_capacity(4096);
                let mut chunk = [0u8; 4096];
                loop {
                    let n = stream
                        .read(&mut chunk)
                        .await
                        .map_err(|e| ReauthzError::Unavailable(e.to_string()))?;
                    if n == 0 {
                        break;
                    }
                    if resp_buf.len() + n > MAX_REAUTHZ_RESPONSE_BYTES + 16 * 1024 {
                        return Err(ReauthzError::Unavailable(
                            "reauthz response exceeded byte cap".to_string(),
                        ));
                    }
                    resp_buf.extend_from_slice(&chunk[..n]);
                }
                Ok::<Vec<u8>, ReauthzError>(resp_buf)
            })
            .await
            .map_err(|_| ReauthzError::Unavailable("reauthz request timed out".to_string()))??;

            let (status, body) = parse_http_response(&raw_resp)?;
            if status == 200 {
                let decision: ReauthzDecision = serde_json::from_slice(&body).map_err(|e| {
                    ReauthzError::Unavailable(format!("invalid decision json: {e}"))
                })?;
                if !decision.allowed {
                    return Err(ReauthzError::Denied {
                        status: 403,
                        code: "FORBIDDEN".to_string(),
                        message: "delivery denied by control plane".to_string(),
                    });
                }
                return Ok(decision);
            }

            if (400..500).contains(&status) {
                let parsed = serde_json::from_slice::<DeniedBody>(&body).ok();
                let code = parsed
                    .as_ref()
                    .map(|p| p.code.trim())
                    .filter(|s| !s.is_empty())
                    .unwrap_or("FORBIDDEN")
                    .to_string();
                let message = parsed
                    .as_ref()
                    .map(|p| {
                        if !p.error.trim().is_empty() {
                            p.error.trim()
                        } else {
                            p.message.trim()
                        }
                    })
                    .filter(|s| !s.is_empty())
                    .unwrap_or("delivery denied")
                    .to_string();
                return Err(ReauthzError::Denied {
                    status,
                    code,
                    message,
                });
            }

            Err(ReauthzError::Unavailable(format!(
                "control plane returned HTTP {status}"
            )))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_crlf_and_spaces_in_reauthz_url_authority_and_path() {
        assert!(parse_reauthz_url("http://127.0.0.1:8080/reauthz", false).is_ok());
        assert!(parse_reauthz_url("http://127.0.0.1\r\nX-Injected:1/reauthz", false).is_err());
        assert!(parse_reauthz_url("http://127.0.0.1 evil/reauthz", false).is_err());
        assert!(parse_reauthz_url("http://127.0.0.1:8080/re authz", false).is_err());
        assert!(parse_reauthz_url("http://127.0.0.1:8080/re\r\nauthz", false).is_err());
    }

    #[test]
    fn decode_chunked_body_rejects_overflow_and_bad_terminator() {
        assert_eq!(
            decode_chunked_body(b"5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n").unwrap(),
            b"hello world"
        );
        assert!(decode_chunked_body(b"ffffffffffffffff\r\nX").is_err());
        assert!(decode_chunked_body(b"3\r\nabcXX0\r\n\r\n").is_err());
    }
}
