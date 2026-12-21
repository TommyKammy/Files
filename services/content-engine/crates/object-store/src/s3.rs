//! Zero-TLS-dependency incremental streaming S3/R2 HTTP/1.1 client with AWS SigV4.

use crate::sigv4::{sign_s3_request, uri_encode, SignS3Params, EMPTY_PAYLOAD_SHA256};
use crate::{
    hex_lower, validate_object_key, BoxStoreFuture, ObjectStore, ObjectStoreError, ObjectStream,
    StoredObject, STREAM_CHANNEL_CAPACITY, STREAM_CHUNK_BYTES,
};
use sha2::{Digest, Sha256};
use std::fmt;
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::mpsc;

const MAX_RESPONSE_HEADER_BYTES: usize = 32 * 1024;
const READ_BUF_BYTES: usize = 16 * 1024;

#[derive(Clone, PartialEq, Eq)]
pub struct S3Config {
    pub endpoint: String,
    pub connect_proxy: Option<String>,
    pub bucket: String,
    pub region: String,
    pub access_key_id: String,
    pub secret_access_key: String,
    pub session_token: Option<String>,
    pub force_path_style: bool,
    pub timeout_ms: u64,
    pub allow_non_loopback: bool,
}

impl fmt::Debug for S3Config {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("S3Config")
            .field("endpoint", &self.endpoint)
            .field("connect_proxy", &self.connect_proxy)
            .field("bucket", &self.bucket)
            .field("region", &self.region)
            .field("access_key_id", &self.access_key_id)
            .field("secret_access_key", &"[REDACTED]")
            .field(
                "session_token",
                &self.session_token.as_ref().map(|_| "[REDACTED]"),
            )
            .field("force_path_style", &self.force_path_style)
            .field("timeout_ms", &self.timeout_ms)
            .field("allow_non_loopback", &self.allow_non_loopback)
            .finish()
    }
}

#[derive(Debug, Clone)]
struct ParsedEndpoint {
    host: String,
    port: u16,
    authority: String,
    base_path: String,
}

fn has_control_chars(value: &str) -> bool {
    value.bytes().any(|b| b < 0x20 || b == 0x7f)
}

fn validate_bucket_name(bucket: &str) -> Result<(), ObjectStoreError> {
    let b = bucket.as_bytes();
    if b.len() < 3 || b.len() > 63 {
        return Err(ObjectStoreError::Io(
            "S3 bucket name must be 3..=63 ASCII characters".to_string(),
        ));
    }
    if b[0] == b'.' || b[0] == b'-' || b[b.len() - 1] == b'.' || b[b.len() - 1] == b'-' {
        return Err(ObjectStoreError::Io(
            "S3 bucket name must not start or end with '.' or '-'".to_string(),
        ));
    }
    if bucket.contains("..") {
        return Err(ObjectStoreError::Io(
            "S3 bucket name must not contain '..'".to_string(),
        ));
    }
    if !b
        .iter()
        .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'.' || *c == b'-')
    {
        return Err(ObjectStoreError::Io(
            "S3 bucket name contains invalid characters".to_string(),
        ));
    }
    Ok(())
}

fn is_loopback_host(host: &str) -> bool {
    host.eq_ignore_ascii_case("localhost")
        || host
            .parse::<IpAddr>()
            .map(|ip| ip.is_loopback())
            .unwrap_or(false)
}

fn parse_s3_endpoint(
    raw: &str,
    allow_https: bool,
    allow_non_loopback: bool,
) -> Result<ParsedEndpoint, ObjectStoreError> {
    let trimmed = raw.trim();
    let (rest, default_port) = if let Some(after) = trimmed.strip_prefix("https://") {
        if !allow_https {
            return Err(ObjectStoreError::Io(
                "Rust zero-TLS S3 adapter requires an http:// endpoint or explicit connect_proxy for upstream HTTPS S3/R2".to_string(),
            ));
        }
        (after, 443u16)
    } else if let Some(after) = trimmed.strip_prefix("http://") {
        (after, 80u16)
    } else {
        return Err(ObjectStoreError::Io(
            "S3 endpoint must start with http:// (or https:// with connect_proxy)".to_string(),
        ));
    };
    if rest.contains('?') || rest.contains('#') || rest.bytes().any(|b| b <= 0x20 || b == 0x7f) {
        return Err(ObjectStoreError::Io(
            "S3 endpoint must not contain query, fragment, whitespace, or control characters"
                .to_string(),
        ));
    }
    let (authority, raw_path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, ""),
    };
    if authority.is_empty() || authority.contains('@') {
        return Err(ObjectStoreError::Io(
            "invalid S3 endpoint authority".to_string(),
        ));
    }

    let (host, port, is_ipv6_literal) = if let Some(after_open) = authority.strip_prefix('[') {
        let close = after_open.find(']').ok_or_else(|| {
            ObjectStoreError::Io("unterminated IPv6 literal in S3 endpoint".to_string())
        })?;
        let host = after_open[..close].to_string();
        let tail = &after_open[close + 1..];
        let port = if tail.is_empty() {
            default_port
        } else if let Some(p) = tail.strip_prefix(':') {
            p.parse::<u16>()
                .map_err(|_| ObjectStoreError::Io("invalid port in S3 endpoint".to_string()))?
        } else {
            return Err(ObjectStoreError::Io(
                "invalid IPv6 authority in S3 endpoint".to_string(),
            ));
        };
        (host, port, true)
    } else if let Some((h, p)) = authority.rsplit_once(':') {
        let port = p
            .parse::<u16>()
            .map_err(|_| ObjectStoreError::Io("invalid port in S3 endpoint".to_string()))?;
        (h.to_string(), port, false)
    } else {
        (authority.to_string(), default_port, false)
    };

    if host.is_empty() {
        return Err(ObjectStoreError::Io(
            "S3 endpoint host is empty".to_string(),
        ));
    }

    if !allow_non_loopback && !is_loopback_host(&host) {
        return Err(ObjectStoreError::Io(format!(
            "non-loopback S3 endpoint host '{host}' requires allow_non_loopback=true"
        )));
    }

    let normalized_authority = if port == default_port {
        if is_ipv6_literal {
            format!("[{host}]")
        } else {
            host.clone()
        }
    } else if is_ipv6_literal {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    };

    let base_path = raw_path.trim_end_matches('/').to_string();
    Ok(ParsedEndpoint {
        host,
        port,
        authority: normalized_authority,
        base_path,
    })
}

fn parse_connect_proxy(
    raw: &str,
    allow_non_loopback: bool,
) -> Result<ParsedEndpoint, ObjectStoreError> {
    let parsed = parse_s3_endpoint(raw, false, allow_non_loopback)?;
    if !parsed.base_path.is_empty() {
        return Err(ObjectStoreError::Io(
            "S3 connect_proxy must not contain a path".to_string(),
        ));
    }
    Ok(parsed)
}

impl S3Config {
    pub fn validate(&self) -> Result<(), ObjectStoreError> {
        let has_proxy = self
            .connect_proxy
            .as_deref()
            .is_some_and(|s| !s.trim().is_empty());
        let endpoint = parse_s3_endpoint(
            &self.endpoint,
            has_proxy,
            has_proxy || self.allow_non_loopback,
        )?;
        if let Some(ref raw_proxy) = self.connect_proxy {
            let trimmed = raw_proxy.trim();
            if trimmed.is_empty() {
                return Err(ObjectStoreError::Io(
                    "S3 connect_proxy must not be empty when set".to_string(),
                ));
            }
            parse_connect_proxy(trimmed, self.allow_non_loopback)?;
        }
        if !self.force_path_style && endpoint.host.parse::<IpAddr>().is_ok() {
            return Err(ObjectStoreError::Io(
                "virtual-hosted S3 addressing (force_path_style=false) cannot use an IP literal endpoint"
                    .to_string(),
            ));
        }
        validate_bucket_name(&self.bucket)?;
        if self.region.trim().is_empty() || has_control_chars(&self.region) {
            return Err(ObjectStoreError::Io("invalid S3 region".to_string()));
        }
        if self.access_key_id.trim().is_empty() || has_control_chars(&self.access_key_id) {
            return Err(ObjectStoreError::Io("invalid S3 access key ID".to_string()));
        }
        if self.secret_access_key.is_empty() || has_control_chars(&self.secret_access_key) {
            return Err(ObjectStoreError::Io(
                "invalid S3 secret access key".to_string(),
            ));
        }
        if let Some(ref token) = self.session_token {
            if token.trim().is_empty() || has_control_chars(token) {
                return Err(ObjectStoreError::Io("invalid S3 session token".to_string()));
            }
        }
        if self.timeout_ms < 100 || self.timeout_ms > 120_000 {
            return Err(ObjectStoreError::Io(
                "S3 timeout_ms must be between 100 and 120000".to_string(),
            ));
        }
        Ok(())
    }
}

#[derive(Debug, Clone)]
pub struct S3ObjectStore {
    config: S3Config,
    endpoint: ParsedEndpoint,
    connect_target: ParsedEndpoint,
    timeout: Duration,
}

impl S3ObjectStore {
    pub fn new(config: S3Config) -> Result<Self, ObjectStoreError> {
        config.validate()?;
        let has_proxy = config
            .connect_proxy
            .as_deref()
            .is_some_and(|s| !s.trim().is_empty());
        let endpoint = parse_s3_endpoint(
            &config.endpoint,
            has_proxy,
            has_proxy || config.allow_non_loopback,
        )?;
        let connect_target = match config.connect_proxy.as_deref() {
            Some(raw_proxy) => parse_connect_proxy(raw_proxy.trim(), config.allow_non_loopback)?,
            None => endpoint.clone(),
        };
        let timeout = Duration::from_millis(config.timeout_ms);
        Ok(Self {
            config,
            endpoint,
            connect_target,
            timeout,
        })
    }

    fn build_target(&self, object_key: &str) -> (String, String) {
        let encoded_key = uri_encode(object_key, false);
        if self.config.force_path_style {
            let uri = format!(
                "{}/{}/{}",
                self.endpoint.base_path,
                uri_encode(&self.config.bucket, true),
                encoded_key
            );
            (self.endpoint.authority.clone(), uri)
        } else {
            let host_header = format!("{}.{}", self.config.bucket, self.endpoint.authority);
            let uri = format!("{}/{}", self.endpoint.base_path, encoded_key);
            (host_header, uri)
        }
    }
}

struct ParsedResponseHead {
    status: u16,
    content_length: Option<u64>,
    is_chunked: bool,
    etag: Option<String>,
    leftover: Vec<u8>,
}

fn parse_response_head(raw: &[u8]) -> Result<ParsedResponseHead, ObjectStoreError> {
    let sep = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| ObjectStoreError::Io("malformed HTTP response header".to_string()))?;
    let head = std::str::from_utf8(&raw[..sep])
        .map_err(|_| ObjectStoreError::Io("invalid HTTP header UTF-8".to_string()))?;
    let mut lines = head.split("\r\n");
    let status_line = lines
        .next()
        .ok_or_else(|| ObjectStoreError::Io("missing HTTP status line".to_string()))?;
    let status = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .ok_or_else(|| ObjectStoreError::Io("invalid HTTP status code".to_string()))?;

    let mut content_length: Option<u64> = None;
    let mut is_chunked = false;
    let mut etag: Option<String> = None;
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            let key = k.trim();
            let val = v.trim();
            if key.eq_ignore_ascii_case("content-length") {
                let parsed = val
                    .parse::<u64>()
                    .map_err(|_| ObjectStoreError::Io("invalid Content-Length".to_string()))?;
                if let Some(prev) = content_length {
                    if prev != parsed {
                        return Err(ObjectStoreError::Io(
                            "conflicting Content-Length headers".to_string(),
                        ));
                    }
                }
                content_length = Some(parsed);
            } else if key.eq_ignore_ascii_case("transfer-encoding") {
                if !val.eq_ignore_ascii_case("chunked") {
                    return Err(ObjectStoreError::Io(
                        "unsupported Transfer-Encoding in S3 response".to_string(),
                    ));
                }
                is_chunked = true;
            } else if key.eq_ignore_ascii_case("content-encoding")
                && !val.is_empty()
                && !val.eq_ignore_ascii_case("identity")
            {
                return Err(ObjectStoreError::Io(
                    "unsupported Content-Encoding in S3 response".to_string(),
                ));
            } else if key.eq_ignore_ascii_case("etag") && !val.is_empty() && val.len() <= 256 {
                etag = Some(val.to_string());
            }
        }
    }

    if is_chunked && content_length.is_some() {
        return Err(ObjectStoreError::Io(
            "conflicting Transfer-Encoding and Content-Length headers".to_string(),
        ));
    }

    Ok(ParsedResponseHead {
        status,
        content_length,
        is_chunked,
        etag,
        leftover: raw[sep + 4..].to_vec(),
    })
}

async fn read_response_head(
    stream: &mut TcpStream,
) -> Result<ParsedResponseHead, ObjectStoreError> {
    let mut buf = Vec::with_capacity(2048);
    let mut chunk = [0u8; 2048];
    loop {
        if let Some(sep) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            if sep > MAX_RESPONSE_HEADER_BYTES {
                return Err(ObjectStoreError::Io(
                    "HTTP response headers exceeded 32 KiB limit".to_string(),
                ));
            }
            return parse_response_head(&buf);
        }
        if buf.len() > MAX_RESPONSE_HEADER_BYTES {
            return Err(ObjectStoreError::Io(
                "HTTP response headers exceeded 32 KiB limit".to_string(),
            ));
        }
        let n = stream
            .read(&mut chunk)
            .await
            .map_err(|e| ObjectStoreError::Io(e.to_string()))?;
        if n == 0 {
            return Err(ObjectStoreError::Io(
                "unexpected EOF reading HTTP response headers".to_string(),
            ));
        }
        buf.extend_from_slice(&chunk[..n]);
    }
}

async fn read_exact_line(
    stream: &mut TcpStream,
    buf: &mut Vec<u8>,
    cancel: Option<&Arc<AtomicBool>>,
) -> Result<String, ObjectStoreError> {
    let mut tmp = [0u8; 1024];
    loop {
        if cancel.is_some_and(|c| c.load(Ordering::Relaxed)) {
            return Err(ObjectStoreError::Cancelled);
        }
        if let Some(pos) = buf.windows(2).position(|w| w == b"\r\n") {
            let line_bytes: Vec<u8> = buf.drain(..pos).collect();
            buf.drain(..2);
            return String::from_utf8(line_bytes)
                .map_err(|_| ObjectStoreError::Io("invalid chunk size line UTF-8".to_string()));
        }
        if buf.len() > 8192 {
            return Err(ObjectStoreError::Io("chunk size line too long".to_string()));
        }
        let n = stream
            .read(&mut tmp)
            .await
            .map_err(|e| ObjectStoreError::Io(e.to_string()))?;
        if n == 0 {
            return Err(ObjectStoreError::Io(
                "unexpected EOF reading chunked response".to_string(),
            ));
        }
        buf.extend_from_slice(&tmp[..n]);
    }
}

async fn emit_bounded_slice(
    tx: &mpsc::Sender<Result<Vec<u8>, ObjectStoreError>>,
    bytes: &[u8],
    total: &mut u64,
    max_bytes: u64,
) -> Result<(), ObjectStoreError> {
    if bytes.is_empty() {
        return Ok(());
    }
    *total = total
        .checked_add(bytes.len() as u64)
        .ok_or(ObjectStoreError::TooLarge(max_bytes))?;
    if *total > max_bytes {
        return Err(ObjectStoreError::TooLarge(max_bytes));
    }
    for sub in bytes.chunks(STREAM_CHUNK_BYTES) {
        if tx.send(Ok(sub.to_vec())).await.is_err() {
            return Err(ObjectStoreError::Cancelled);
        }
    }
    Ok(())
}

async fn stream_chunked_body(
    stream: &mut TcpStream,
    mut buf: Vec<u8>,
    max_bytes: u64,
    cancel: Option<&Arc<AtomicBool>>,
    tx: &mpsc::Sender<Result<Vec<u8>, ObjectStoreError>>,
) -> Result<(), ObjectStoreError> {
    let mut total: u64 = 0;
    let mut tmp = vec![0u8; READ_BUF_BYTES];

    loop {
        let line = read_exact_line(stream, &mut buf, cancel).await?;
        let size_hex = line.split(';').next().unwrap_or("").trim();
        if size_hex.is_empty() || !size_hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(ObjectStoreError::Io("invalid HTTP chunk size".to_string()));
        }
        let chunk_len = usize::from_str_radix(size_hex, 16)
            .map_err(|_| ObjectStoreError::Io("invalid HTTP chunk size".to_string()))?;
        if chunk_len == 0 {
            // Require terminating empty line (optionally after trailer headers).
            loop {
                let trailer_line = read_exact_line(stream, &mut buf, cancel).await?;
                if trailer_line.is_empty() {
                    return Ok(());
                }
            }
        }
        let projected = total
            .checked_add(chunk_len as u64)
            .ok_or(ObjectStoreError::TooLarge(max_bytes))?;
        if projected > max_bytes {
            return Err(ObjectStoreError::TooLarge(max_bytes));
        }

        let mut remaining = chunk_len;
        while remaining > 0 {
            if cancel.is_some_and(|c| c.load(Ordering::Relaxed)) {
                return Err(ObjectStoreError::Cancelled);
            }
            if !buf.is_empty() {
                let take = remaining.min(buf.len()).min(STREAM_CHUNK_BYTES);
                let data: Vec<u8> = buf.drain(..take).collect();
                emit_bounded_slice(tx, &data, &mut total, max_bytes).await?;
                remaining -= take;
                continue;
            }
            let to_read = remaining.min(tmp.len());
            let n = stream
                .read(&mut tmp[..to_read])
                .await
                .map_err(|e| ObjectStoreError::Io(e.to_string()))?;
            if n == 0 {
                return Err(ObjectStoreError::Io(
                    "truncated HTTP chunk payload".to_string(),
                ));
            }
            emit_bounded_slice(tx, &tmp[..n], &mut total, max_bytes).await?;
            remaining -= n;
        }

        // Consume mandatory `\r\n` terminator after chunk payload
        while buf.len() < 2 {
            let n = stream
                .read(&mut tmp[..2 - buf.len()])
                .await
                .map_err(|e| ObjectStoreError::Io(e.to_string()))?;
            if n == 0 {
                return Err(ObjectStoreError::Io(
                    "truncated HTTP chunk terminator".to_string(),
                ));
            }
            buf.extend_from_slice(&tmp[..n]);
        }
        if buf[0] != b'\r' || buf[1] != b'\n' {
            return Err(ObjectStoreError::Io(
                "malformed HTTP chunk terminator".to_string(),
            ));
        }
        buf.drain(..2);
    }
}

async fn stream_fixed_or_eof_body(
    stream: &mut TcpStream,
    leftover: Vec<u8>,
    content_length: Option<u64>,
    max_bytes: u64,
    cancel: Option<&Arc<AtomicBool>>,
    tx: &mpsc::Sender<Result<Vec<u8>, ObjectStoreError>>,
) -> Result<(), ObjectStoreError> {
    let mut total: u64 = 0;
    if let Some(expected_len) = content_length {
        if expected_len > max_bytes {
            return Err(ObjectStoreError::TooLarge(max_bytes));
        }
        let initial_take = (leftover.len() as u64).min(expected_len) as usize;
        emit_bounded_slice(tx, &leftover[..initial_take], &mut total, max_bytes).await?;
    } else {
        emit_bounded_slice(tx, &leftover, &mut total, max_bytes).await?;
    }

    let mut tmp = vec![0u8; READ_BUF_BYTES];
    loop {
        if let Some(expected_len) = content_length {
            if total >= expected_len {
                break;
            }
        }
        if cancel.is_some_and(|c| c.load(Ordering::Relaxed)) {
            return Err(ObjectStoreError::Cancelled);
        }
        let max_read = match content_length {
            Some(expected_len) => (expected_len - total).min(tmp.len() as u64) as usize,
            None => tmp.len(),
        };
        let n = stream
            .read(&mut tmp[..max_read])
            .await
            .map_err(|e| ObjectStoreError::Io(e.to_string()))?;
        if n == 0 {
            if let Some(expected_len) = content_length {
                if total < expected_len {
                    return Err(ObjectStoreError::Io(
                        "unexpected EOF before Content-Length completed".to_string(),
                    ));
                }
            }
            break;
        }
        emit_bounded_slice(tx, &tmp[..n], &mut total, max_bytes).await?;
    }
    Ok(())
}

impl ObjectStore for S3ObjectStore {
    fn open_object_stream<'a>(
        &'a self,
        object_key: &'a str,
        max_bytes: u64,
        cancel: Option<Arc<AtomicBool>>,
    ) -> BoxStoreFuture<'a, Result<ObjectStream, ObjectStoreError>> {
        Box::pin(async move {
            validate_object_key(object_key)?;
            if cancel.as_ref().is_some_and(|c| c.load(Ordering::Relaxed)) {
                return Err(ObjectStoreError::Cancelled);
            }

            let (host_header, canonical_uri) = self.build_target(object_key);
            let unix_secs = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs();

            let signed = sign_s3_request(&SignS3Params {
                method: "GET",
                canonical_uri: &canonical_uri,
                query: &[],
                host_header: &host_header,
                range_header: None,
                region: &self.config.region,
                access_key_id: &self.config.access_key_id,
                secret_access_key: &self.config.secret_access_key,
                session_token: self.config.session_token.as_deref(),
                payload_sha256: EMPTY_PAYLOAD_SHA256,
                unix_secs,
            });

            let mut req_head = format!(
                "GET {canonical_uri} HTTP/1.1\r\nHost: {host_header}\r\nAuthorization: {}\r\nx-amz-content-sha256: {}\r\nx-amz-date: {}\r\n",
                signed.authorization, signed.content_sha256, signed.amz_date
            );
            if let Some(ref token) = signed.security_token {
                req_head.push_str(&format!("x-amz-security-token: {token}\r\n"));
            }
            req_head.push_str("Connection: close\r\n\r\n");

            let connect_host = self.connect_target.host.clone();
            let connect_port = self.connect_target.port;
            let timeout = self.timeout;
            let cancel_for_head = cancel.clone();

            let (stream, head) = tokio::time::timeout(timeout, async move {
                if cancel_for_head
                    .as_ref()
                    .is_some_and(|c| c.load(Ordering::Relaxed))
                {
                    return Err(ObjectStoreError::Cancelled);
                }
                let mut stream = TcpStream::connect((connect_host.as_str(), connect_port))
                    .await
                    .map_err(|e| ObjectStoreError::Io(format!("S3 connect failed: {e}")))?;
                stream
                    .write_all(req_head.as_bytes())
                    .await
                    .map_err(|e| ObjectStoreError::Io(format!("S3 write failed: {e}")))?;
                stream
                    .flush()
                    .await
                    .map_err(|e| ObjectStoreError::Io(format!("S3 flush failed: {e}")))?;
                let head = read_response_head(&mut stream).await?;
                Ok::<(TcpStream, ParsedResponseHead), ObjectStoreError>((stream, head))
            })
            .await
            .map_err(|_| ObjectStoreError::Io("S3 GET request timed out".to_string()))??;

            match head.status {
                200 => {}
                404 => return Err(ObjectStoreError::NotFound),
                401 | 403 => return Err(ObjectStoreError::AccessDenied),
                300..=399 => {
                    return Err(ObjectStoreError::Io(format!(
                        "S3 redirect rejected (HTTP {})",
                        head.status
                    )));
                }
                other => {
                    return Err(ObjectStoreError::Io(format!(
                        "S3 returned unexpected HTTP {other}"
                    )));
                }
            }

            if let Some(len) = head.content_length {
                if len > max_bytes {
                    return Err(ObjectStoreError::TooLarge(max_bytes));
                }
            }

            let (tx, rx) = mpsc::channel(STREAM_CHANNEL_CAPACITY);
            let task = tokio::spawn(async move {
                let mut stream = stream;
                let res = tokio::time::timeout(timeout, async {
                    if head.is_chunked {
                        stream_chunked_body(
                            &mut stream,
                            head.leftover,
                            max_bytes,
                            cancel.as_ref(),
                            &tx,
                        )
                        .await
                    } else {
                        stream_fixed_or_eof_body(
                            &mut stream,
                            head.leftover,
                            head.content_length,
                            max_bytes,
                            cancel.as_ref(),
                            &tx,
                        )
                        .await
                    }
                })
                .await;

                match res {
                    Ok(Ok(())) => {}
                    Ok(Err(ObjectStoreError::Cancelled)) => {
                        let _ = tx.send(Err(ObjectStoreError::Cancelled)).await;
                    }
                    Ok(Err(err)) => {
                        let _ = tx.send(Err(err)).await;
                    }
                    Err(_) => {
                        let _ = tx
                            .send(Err(ObjectStoreError::Io(
                                "S3 body stream timed out".to_string(),
                            )))
                            .await;
                    }
                }
            });

            Ok(ObjectStream::new(rx, Some(task)).with_etag(head.etag))
        })
    }

    fn read_object<'a>(
        &'a self,
        object_key: &'a str,
        max_bytes: u64,
    ) -> BoxStoreFuture<'a, Result<StoredObject, ObjectStoreError>> {
        Box::pin(async move {
            let mut stream = self.open_object_stream(object_key, max_bytes, None).await?;
            let etag = stream.etag().map(str::to_string);
            let mut out = Vec::new();
            let mut hasher = Sha256::new();
            let mut total: u64 = 0;

            while let Some(item) = stream.next_chunk().await {
                let chunk = item?;
                total = total
                    .checked_add(chunk.len() as u64)
                    .ok_or(ObjectStoreError::TooLarge(max_bytes))?;
                if total > max_bytes {
                    return Err(ObjectStoreError::TooLarge(max_bytes));
                }
                hasher.update(&chunk);
                out.extend_from_slice(&chunk);
            }

            Ok(StoredObject {
                bytes: out,
                sha256_hex: hex_lower(&hasher.finalize()),
                size_bytes: total,
                etag,
            })
        })
    }
}
