//! Zero-dependency HTTP/1.1 client for Enterprise OLTP sync endpoints.

use crate::config::{AuthConfig, ParsedBaseUrl};
use crate::SyncError;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

pub const MAX_JSON_RESPONSE_BYTES: usize = 16 * 1024 * 1024;
pub const MAX_CHUNK_RESPONSE_BYTES: usize = 8 * 1024 * 1024 + 64 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BootstrapEntry {
    pub file_id: String,
    pub folder_id: String,
    pub relative_path: String,
    pub file_name: String,
    pub version: String,
    pub sha256: String,
    pub size_bytes: u64,
    pub mime_type: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BootstrapResponse {
    #[serde(default)]
    pub tenant_id: Option<String>,
    #[serde(default)]
    pub principal_id: Option<String>,
    pub root_folder_id: String,
    pub authz_epoch: String,
    pub current_seq: u64,
    pub purged_before_seq: u64,
    #[serde(default)]
    pub has_more: bool,
    #[serde(default)]
    pub next_cursor: Option<String>,
    pub entries: Vec<BootstrapEntry>,
    #[serde(default)]
    pub unsupported_file_ids: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "lowercase")]
pub enum DeltaChange {
    #[serde(rename_all = "camelCase")]
    Upsert {
        seq: u64,
        file_id: String,
        relative_path: String,
        version: String,
        sha256: String,
        size_bytes: u64,
        mime_type: String,
        updated_at: String,
    },
    #[serde(rename_all = "camelCase")]
    Delete {
        seq: u64,
        file_id: String,
        relative_path: Option<String>,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DeltaResponse {
    #[serde(default)]
    pub tenant_id: Option<String>,
    #[serde(default)]
    pub principal_id: Option<String>,
    pub reset_required: bool,
    pub authz_epoch: String,
    pub current_seq: u64,
    pub purged_before_seq: u64,
    pub next_seq: u64,
    pub has_more: bool,
    pub changes: Vec<DeltaChange>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct InitUploadRequest {
    pub folder_id: String,
    pub relative_path: String,
    pub mime_type: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_file_id: Option<String>,
    pub expected_version: Option<String>,
    pub expected_sha256: String,
    pub total_size_bytes: u64,
    pub chunk_size_bytes: usize,
    pub chunk_count: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum InitUploadResponse {
    #[serde(rename_all = "camelCase")]
    Open {
        session_id: String,
        file_id: Option<String>,
        target_folder_id: String,
        chunk_size_bytes: usize,
        chunk_count: usize,
        expires_at: String,
    },
    #[serde(rename_all = "camelCase")]
    AlreadySynced {
        file_id: String,
        version: String,
        sha256: String,
    },
    #[serde(rename_all = "camelCase")]
    Conflict {
        file_id: String,
        current_version: String,
        current_sha256: Option<String>,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CommitUploadResponse {
    pub status: String,
    pub file_id: String,
    pub relative_path: String,
    pub version: String,
    pub sha256: String,
    pub size_bytes: u64,
    pub seq: String,
}

#[derive(Debug, Clone)]
pub struct DownloadedChunk {
    pub bytes: Vec<u8>,
    pub total_size_bytes: u64,
    pub file_version: String,
    pub file_sha256: String,
    pub chunk_sha256: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ErrorBody {
    #[serde(default)]
    code: String,
    #[serde(default)]
    error: String,
    #[serde(default)]
    message: String,
    #[serde(default)]
    file_id: Option<String>,
    #[serde(default)]
    current_version: Option<String>,
    #[serde(default)]
    current_sha256: Option<String>,
    #[serde(default)]
    tenant_id: Option<String>,
    #[serde(default)]
    principal_id: Option<String>,
}

struct HttpResponse {
    status: u16,
    headers: HashMap<String, String>,
    body: Vec<u8>,
}

#[derive(Debug, Clone)]
pub struct SyncClient {
    base_url: ParsedBaseUrl,
    auth: AuthConfig,
    timeout: Duration,
}

impl SyncClient {
    pub fn new(
        base_url: ParsedBaseUrl,
        auth: AuthConfig,
        timeout: Duration,
    ) -> Result<Self, SyncError> {
        auth.validate()?;
        Ok(Self {
            base_url,
            auth,
            timeout,
        })
    }

    fn full_path(&self, suffix: &str) -> String {
        format!("{}{suffix}", self.base_url.base_path)
    }

    fn auth_headers(&self) -> String {
        match &self.auth {
            AuthConfig::Bearer(tok) => format!("Authorization: Bearer {tok}\r\n"),
            AuthConfig::TestHeaders { tenant_id, user_id } => {
                format!("X-Oltp-Tenant-Id: {tenant_id}\r\nX-Oltp-User-Id: {user_id}\r\n")
            }
        }
    }

    async fn send(
        &self,
        method: &str,
        path_and_query: &str,
        extra_headers: &[(&str, &str)],
        body: &[u8],
        max_body_bytes: usize,
    ) -> Result<HttpResponse, SyncError> {
        if path_and_query.bytes().any(|b| b < 0x20 || b == 0x7f) {
            return Err(SyncError::InvalidInput(
                "control characters in request path".to_string(),
            ));
        }
        let mut head = format!(
            "{method} {path_and_query} HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n",
            self.base_url.host_header
        );
        head.push_str(&self.auth_headers());
        for (k, v) in extra_headers {
            if k.bytes().any(|b| b < 0x21 || b == 0x7f || b == b':')
                || v.bytes().any(|b| b < 0x20 || b == 0x7f)
            {
                return Err(SyncError::InvalidInput("invalid HTTP header".to_string()));
            }
            head.push_str(k);
            head.push_str(": ");
            head.push_str(v);
            head.push_str("\r\n");
        }
        if !body.is_empty() || method == "POST" || method == "PUT" {
            head.push_str(&format!("Content-Length: {}\r\n", body.len()));
        }
        head.push_str("\r\n");

        let connect_host = self.base_url.host.clone();
        let connect_port = self.base_url.port;
        let payload = body.to_vec();

        let raw = tokio::time::timeout(self.timeout, async move {
            let mut stream = TcpStream::connect((connect_host.as_str(), connect_port))
                .await
                .map_err(|e| SyncError::Protocol(format!("connect failed: {e}")))?;
            stream
                .write_all(head.as_bytes())
                .await
                .map_err(|e| SyncError::Protocol(format!("write head failed: {e}")))?;
            if !payload.is_empty() {
                stream
                    .write_all(&payload)
                    .await
                    .map_err(|e| SyncError::Protocol(format!("write body failed: {e}")))?;
            }
            stream
                .flush()
                .await
                .map_err(|e| SyncError::Protocol(format!("flush failed: {e}")))?;

            let mut buf = Vec::with_capacity(8192);
            let mut tmp = vec![0u8; 32 * 1024];
            let hard_cap = max_body_bytes.saturating_add(128 * 1024);
            let mut header_end: Option<usize> = None;
            let mut expected_total: Option<usize> = None;
            let mut is_chunked = false;
            loop {
                let n = match stream.read(&mut tmp).await {
                    Ok(0) => break,
                    Ok(n) => n,
                    Err(e) if e.kind() == std::io::ErrorKind::ConnectionReset => {
                        let complete_content_length =
                            expected_total.is_some_and(|exp| buf.len() >= exp);
                        let complete_chunked = is_chunked
                            && header_end.is_some_and(|sep| {
                                decode_chunked_body(&buf[sep + 4..], max_body_bytes).is_ok()
                            });
                        if complete_content_length || complete_chunked {
                            break;
                        }
                        return Err(SyncError::Protocol(format!("read failed: {e}")));
                    }
                    Err(e) => return Err(SyncError::Protocol(format!("read failed: {e}"))),
                };
                if buf.len().saturating_add(n) > hard_cap {
                    return Err(SyncError::Protocol(
                        "response exceeded byte cap".to_string(),
                    ));
                }
                buf.extend_from_slice(&tmp[..n]);
                if header_end.is_none() {
                    if let Some(sep) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        header_end = Some(sep);
                        if let Ok(head_str) = std::str::from_utf8(&buf[..sep]) {
                            let mut parsed_cl: Option<usize> = None;
                            for line in head_str.split("\r\n").skip(1) {
                                if let Some((k, v)) = line.split_once(':') {
                                    let key = k.trim();
                                    let val = v.trim();
                                    if key.eq_ignore_ascii_case("transfer-encoding")
                                        && val.to_ascii_lowercase().contains("chunked")
                                    {
                                        is_chunked = true;
                                    } else if key.eq_ignore_ascii_case("content-length") {
                                        if let Ok(cl) = val.parse::<usize>() {
                                            parsed_cl = Some(cl);
                                        }
                                    }
                                }
                            }
                            if !is_chunked {
                                if let Some(cl) = parsed_cl {
                                    if cl <= max_body_bytes {
                                        expected_total = Some(sep + 4 + cl);
                                    }
                                }
                            }
                        }
                    }
                }
                if expected_total.is_some_and(|exp| buf.len() >= exp) {
                    break;
                }
            }
            Ok::<Vec<u8>, SyncError>(buf)
        })
        .await
        .map_err(|_| SyncError::Protocol("request timed out".to_string()))??;

        parse_http_response(&raw, max_body_bytes)
    }

    pub async fn bootstrap(
        &self,
        folder_id: &str,
        after_id: Option<&str>,
        limit: u32,
    ) -> Result<BootstrapResponse, SyncError> {
        let mut qs = format!("folderId={}&limit={limit}", percent_encode_query(folder_id));
        if let Some(after) = after_id {
            qs.push_str("&afterId=");
            qs.push_str(&percent_encode_query(after));
        }
        let pq = self.full_path(&format!("/v1/oltp/sync/bootstrap?{qs}"));
        let resp = self
            .send("GET", &pq, &[], &[], MAX_JSON_RESPONSE_BYTES)
            .await?;
        if resp.status == 200 {
            return serde_json::from_slice(&resp.body)
                .map_err(|e| SyncError::Protocol(format!("invalid bootstrap json: {e}")));
        }
        Err(map_error_status(resp.status, &resp.body))
    }

    pub async fn delta(
        &self,
        folder_id: &str,
        since_seq: u64,
        authz_epoch: Option<&str>,
        tenant_id: Option<&str>,
        principal_id: Option<&str>,
        limit: u32,
    ) -> Result<DeltaResponse, SyncError> {
        let mut qs = format!(
            "folderId={}&sinceSeq={since_seq}&limit={limit}",
            percent_encode_query(folder_id)
        );
        if let Some(ep) = authz_epoch {
            qs.push_str("&authzEpoch=");
            qs.push_str(&percent_encode_query(ep));
        }
        if let Some(tid) = tenant_id {
            qs.push_str("&tenantId=");
            qs.push_str(&percent_encode_query(tid));
        }
        if let Some(pid) = principal_id {
            qs.push_str("&principalId=");
            qs.push_str(&percent_encode_query(pid));
        }
        let pq = self.full_path(&format!("/v1/oltp/sync/delta?{qs}"));
        let resp = self
            .send("GET", &pq, &[], &[], MAX_JSON_RESPONSE_BYTES)
            .await?;
        if resp.status == 200 {
            return serde_json::from_slice(&resp.body)
                .map_err(|e| SyncError::Protocol(format!("invalid delta json: {e}")));
        }
        Err(map_error_status(resp.status, &resp.body))
    }

    pub async fn init_upload(
        &self,
        req: &InitUploadRequest,
    ) -> Result<InitUploadResponse, SyncError> {
        let body = serde_json::to_vec(req)
            .map_err(|e| SyncError::Protocol(format!("serialize init upload: {e}")))?;
        let pq = self.full_path("/v1/oltp/sync/uploads/init");
        let resp = self
            .send(
                "POST",
                &pq,
                &[("Content-Type", "application/json")],
                &body,
                MAX_JSON_RESPONSE_BYTES,
            )
            .await?;
        if resp.status == 200 || resp.status == 201 || resp.status == 409 {
            if let Ok(parsed) = serde_json::from_slice::<InitUploadResponse>(&resp.body) {
                return Ok(parsed);
            }
        }
        Err(map_error_status(resp.status, &resp.body))
    }

    pub async fn upload_chunk(
        &self,
        session_id: &str,
        chunk_index: usize,
        bytes: &[u8],
        chunk_sha256: &str,
    ) -> Result<(), SyncError> {
        let pq = self.full_path(&format!(
            "/v1/oltp/sync/uploads/{}/chunks/{chunk_index}",
            percent_encode_path_seg(session_id)
        ));
        let resp = self
            .send(
                "PUT",
                &pq,
                &[
                    ("Content-Type", "application/octet-stream"),
                    ("X-Chunk-Sha256", chunk_sha256),
                ],
                bytes,
                MAX_JSON_RESPONSE_BYTES,
            )
            .await?;
        if resp.status == 200 {
            return Ok(());
        }
        Err(map_error_status(resp.status, &resp.body))
    }

    pub async fn commit_upload(&self, session_id: &str) -> Result<CommitUploadResponse, SyncError> {
        let pq = self.full_path(&format!(
            "/v1/oltp/sync/uploads/{}/commit",
            percent_encode_path_seg(session_id)
        ));
        let resp = self
            .send(
                "POST",
                &pq,
                &[("Content-Type", "application/json")],
                b"{}",
                MAX_JSON_RESPONSE_BYTES,
            )
            .await?;
        if resp.status == 200 {
            return serde_json::from_slice(&resp.body)
                .map_err(|e| SyncError::Protocol(format!("invalid commit json: {e}")));
        }
        Err(map_error_status(resp.status, &resp.body))
    }

    pub async fn download_chunk(
        &self,
        file_id: &str,
        expected_version: Option<&str>,
        offset: u64,
        length: usize,
    ) -> Result<DownloadedChunk, SyncError> {
        let mut qs = format!("offset={offset}&length={length}");
        if let Some(v) = expected_version {
            qs.push_str("&expectedVersion=");
            qs.push_str(&percent_encode_query(v));
        }
        let pq = self.full_path(&format!(
            "/v1/oltp/sync/files/{}/chunks?{qs}",
            percent_encode_path_seg(file_id)
        ));
        let resp = self
            .send("GET", &pq, &[], &[], MAX_CHUNK_RESPONSE_BYTES)
            .await?;
        if resp.status != 200 {
            return Err(map_error_status(resp.status, &resp.body));
        }
        let total_size_bytes = resp
            .headers
            .get("x-files-total-size")
            .and_then(|s| s.parse::<u64>().ok())
            .ok_or_else(|| SyncError::Protocol("missing X-Files-Total-Size header".to_string()))?;
        let file_version = resp
            .headers
            .get("x-files-version")
            .cloned()
            .filter(|s| !s.is_empty())
            .ok_or_else(|| SyncError::Protocol("missing X-Files-Version header".to_string()))?;
        let file_sha256 = resp
            .headers
            .get("x-files-sha256")
            .cloned()
            .filter(|s| !s.is_empty())
            .ok_or_else(|| SyncError::Protocol("missing X-Files-Sha256 header".to_string()))?;
        let chunk_sha256 = resp
            .headers
            .get("x-chunk-sha256")
            .cloned()
            .filter(|s| !s.is_empty())
            .ok_or_else(|| SyncError::Protocol("missing X-Chunk-Sha256 header".to_string()))?;
        Ok(DownloadedChunk {
            bytes: resp.body,
            total_size_bytes,
            file_version,
            file_sha256,
            chunk_sha256,
        })
    }
}

fn map_error_status(status: u16, body: &[u8]) -> SyncError {
    let parsed = serde_json::from_slice::<ErrorBody>(body).ok();
    let code = parsed
        .as_ref()
        .map(|p| p.code.trim())
        .filter(|s| !s.is_empty())
        .unwrap_or("HTTP_ERROR")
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
        .unwrap_or("request failed")
        .to_string();
    match status {
        401 | 403 => SyncError::Unauthorized {
            status,
            code,
            message,
            tenant_id: parsed.as_ref().and_then(|p| p.tenant_id.clone()),
            principal_id: parsed.as_ref().and_then(|p| p.principal_id.clone()),
        },
        404 => SyncError::NotFound {
            status,
            message,
            tenant_id: parsed.as_ref().and_then(|p| p.tenant_id.clone()),
            principal_id: parsed.as_ref().and_then(|p| p.principal_id.clone()),
        },
        409 => SyncError::Conflict {
            status,
            message,
            file_id: parsed.as_ref().and_then(|p| p.file_id.clone()),
            current_version: parsed.as_ref().and_then(|p| p.current_version.clone()),
            current_sha256: parsed.as_ref().and_then(|p| p.current_sha256.clone()),
        },
        _ => SyncError::Protocol(format!("HTTP {status} ({code}): {message}")),
    }
}

fn parse_http_response(raw: &[u8], max_body_bytes: usize) -> Result<HttpResponse, SyncError> {
    let sep = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| SyncError::Protocol("malformed HTTP response".to_string()))?;
    let head = std::str::from_utf8(&raw[..sep])
        .map_err(|_| SyncError::Protocol("invalid HTTP header encoding".to_string()))?;
    let mut lines = head.split("\r\n");
    let status_line = lines
        .next()
        .ok_or_else(|| SyncError::Protocol("missing HTTP status line".to_string()))?;
    let status = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .ok_or_else(|| SyncError::Protocol("invalid HTTP status code".to_string()))?;

    let mut headers = HashMap::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }

    let is_chunked = headers
        .get("transfer-encoding")
        .map(|v| v.to_ascii_lowercase().contains("chunked"))
        .unwrap_or(false);
    let body_slice = &raw[sep + 4..];

    let body = if is_chunked {
        decode_chunked_body(body_slice, max_body_bytes)?
    } else if let Some(cl_raw) = headers.get("content-length") {
        let cl = cl_raw
            .parse::<usize>()
            .map_err(|_| SyncError::Protocol("invalid Content-Length header".to_string()))?;
        if cl > max_body_bytes {
            return Err(SyncError::Protocol(
                "response body exceeds limit".to_string(),
            ));
        }
        if body_slice.len() < cl {
            return Err(SyncError::Protocol(
                "truncated HTTP response body".to_string(),
            ));
        }
        body_slice[..cl].to_vec()
    } else {
        if body_slice.len() > max_body_bytes {
            return Err(SyncError::Protocol(
                "response body exceeds limit".to_string(),
            ));
        }
        body_slice.to_vec()
    };

    Ok(HttpResponse {
        status,
        headers,
        body,
    })
}

fn decode_chunked_body(raw: &[u8], max_bytes: usize) -> Result<Vec<u8>, SyncError> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    loop {
        let rel = raw[pos..]
            .windows(2)
            .position(|w| w == b"\r\n")
            .ok_or_else(|| SyncError::Protocol("malformed chunked response".to_string()))?;
        let line = std::str::from_utf8(&raw[pos..pos + rel])
            .map_err(|_| SyncError::Protocol("invalid chunk size line".to_string()))?;
        let size_hex = line.split(';').next().unwrap_or("").trim();
        let len = usize::from_str_radix(size_hex, 16)
            .map_err(|_| SyncError::Protocol("invalid chunk size hex".to_string()))?;
        pos += rel + 2;
        if len == 0 {
            break;
        }
        let chunk_end = pos
            .checked_add(len)
            .ok_or_else(|| SyncError::Protocol("chunk size overflow".to_string()))?;
        let next_pos = chunk_end
            .checked_add(2)
            .ok_or_else(|| SyncError::Protocol("chunk framing overflow".to_string()))?;
        if next_pos > raw.len() {
            return Err(SyncError::Protocol("truncated chunked body".to_string()));
        }
        if &raw[chunk_end..next_pos] != b"\r\n" {
            return Err(SyncError::Protocol(
                "malformed chunk terminator".to_string(),
            ));
        }
        let next_len = out
            .len()
            .checked_add(len)
            .ok_or_else(|| SyncError::Protocol("chunked body exceeds limit".to_string()))?;
        if next_len > max_bytes {
            return Err(SyncError::Protocol(
                "chunked body exceeds limit".to_string(),
            ));
        }
        out.extend_from_slice(&raw[pos..chunk_end]);
        pos = next_pos;
    }
    Ok(out)
}

pub fn percent_encode_query(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for b in input.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push('%');
            out.push(HEX_UPPER[(b >> 4) as usize] as char);
            out.push(HEX_UPPER[(b & 0x0f) as usize] as char);
        }
    }
    out
}

pub fn percent_encode_path_seg(input: &str) -> String {
    percent_encode_query(input)
}

const HEX_UPPER: &[u8; 16] = b"0123456789ABCDEF";

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decode_chunked_body_rejects_overflow_bad_terminator_and_limit() {
        assert_eq!(
            decode_chunked_body(b"5\r\nhello\r\n0\r\n\r\n", 16).unwrap(),
            b"hello"
        );
        // Bad chunk terminator (missing CRLF after payload)
        assert!(decode_chunked_body(b"5\r\nhelloXX0\r\n\r\n", 16).is_err());
        // Truncated chunk body
        assert!(decode_chunked_body(b"5\r\nhel", 16).is_err());
        // Overflowing chunk length
        assert!(decode_chunked_body(b"FFFFFFFFFFFFFFFF\r\nab\r\n0\r\n\r\n", 16).is_err());
        // Exceeds max_bytes limit
        assert!(decode_chunked_body(b"6\r\nhello!\r\n0\r\n\r\n", 5).is_err());
    }
}
