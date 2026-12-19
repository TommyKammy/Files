//! Configuration, URL parsing (loopback-safe by default), and header sanitization.

use crate::SyncError;
use std::net::IpAddr;
use std::path::PathBuf;
use std::time::Duration;

pub const DEFAULT_CHUNK_SIZE_BYTES: usize = 1024 * 1024; // 1 MiB
pub const MIN_CHUNK_SIZE_BYTES: usize = 4 * 1024;
pub const MAX_CHUNK_SIZE_BYTES: usize = 8 * 1024 * 1024;
pub const MAX_SYNC_CHUNKS: usize = 4096;
pub const MAX_SYNC_FILE_BYTES: u64 = 64 * 1024 * 1024;

/// Ensures upload chunk counts stay within the server's `MAX_SYNC_CHUNKS` limit (4096)
/// while honoring configured chunk sizes within `[MIN_CHUNK_SIZE_BYTES, MAX_CHUNK_SIZE_BYTES]`.
pub fn effective_upload_chunk_size(total_size_bytes: u64, requested_chunk_size: usize) -> usize {
    let mut chunk_size = requested_chunk_size.clamp(MIN_CHUNK_SIZE_BYTES, MAX_CHUNK_SIZE_BYTES);
    if total_size_bytes > 0 {
        let min_for_limit = total_size_bytes.div_ceil(MAX_SYNC_CHUNKS as u64) as usize;
        if min_for_limit > chunk_size {
            let aligned = min_for_limit.div_ceil(MIN_CHUNK_SIZE_BYTES) * MIN_CHUNK_SIZE_BYTES;
            chunk_size = aligned.min(MAX_CHUNK_SIZE_BYTES);
        }
    }
    chunk_size
}
pub const DEFAULT_CONCURRENCY: usize = 4;
pub const MAX_CONCURRENCY: usize = 16;
pub const DEFAULT_POLL_INTERVAL_MS: u64 = 500;
pub const DEFAULT_REQUEST_TIMEOUT_SECS: u64 = 30;

#[derive(Clone)]
pub enum AuthConfig {
    Bearer(String),
    TestHeaders { tenant_id: String, user_id: String },
}

impl std::fmt::Debug for AuthConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            AuthConfig::Bearer(_) => f.debug_tuple("Bearer").field(&"[REDACTED]").finish(),
            AuthConfig::TestHeaders { tenant_id, user_id } => f
                .debug_struct("TestHeaders")
                .field("tenant_id", tenant_id)
                .field("user_id", user_id)
                .finish(),
        }
    }
}

impl AuthConfig {
    pub fn validate(&self) -> Result<(), SyncError> {
        match self {
            AuthConfig::Bearer(tok) => validate_printable_ascii_token("bearer token", tok),
            AuthConfig::TestHeaders { tenant_id, user_id } => {
                validate_printable_ascii_token("tenant_id", tenant_id)?;
                validate_printable_ascii_token("user_id", user_id)
            }
        }
    }
}

pub fn validate_printable_ascii_token(name: &str, value: &str) -> Result<(), SyncError> {
    if value.is_empty() || value.len() > 4096 {
        return Err(SyncError::InvalidInput(format!(
            "{name} must be 1..4096 bytes"
        )));
    }
    if !value.bytes().all(|b| (0x21..=0x7e).contains(&b)) {
        return Err(SyncError::InvalidInput(format!(
            "{name} must contain only printable non-whitespace ASCII characters"
        )));
    }
    Ok(())
}

#[derive(Debug, Clone)]
pub struct ParsedBaseUrl {
    pub host: String,
    pub host_header: String,
    pub port: u16,
    pub base_path: String,
}

impl ParsedBaseUrl {
    pub fn origin_key(&self) -> String {
        format!(
            "{}:{}{}",
            self.host.to_ascii_lowercase(),
            self.port,
            self.base_path
        )
    }
}

pub fn parse_base_url(raw_url: &str, allow_non_loopback: bool) -> Result<ParsedBaseUrl, SyncError> {
    let trimmed = raw_url.trim().trim_end_matches('/');
    let rest = trimmed
        .strip_prefix("http://")
        .ok_or_else(|| SyncError::InvalidInput("server URL must start with http://".to_string()))?;
    if rest.contains('?') || rest.contains('#') {
        return Err(SyncError::InvalidInput(
            "server URL must not contain query or fragment".to_string(),
        ));
    }
    let (authority, base_path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], rest[idx..].trim_end_matches('/')),
        None => (rest, ""),
    };
    if authority.is_empty()
        || authority.contains('@')
        || authority.bytes().any(|b| b <= 0x20 || b == 0x7f)
    {
        return Err(SyncError::InvalidInput(
            "invalid host authority in server URL".to_string(),
        ));
    }
    if base_path.bytes().any(|b| b <= 0x20 || b == 0x7f) {
        return Err(SyncError::InvalidInput(
            "control characters or whitespace in server URL path".to_string(),
        ));
    }

    let (host, port) = if let Some(after_open) = authority.strip_prefix('[') {
        let close = after_open.find(']').ok_or_else(|| {
            SyncError::InvalidInput("unterminated IPv6 literal in server URL".to_string())
        })?;
        let host = after_open[..close].to_string();
        let tail = &after_open[close + 1..];
        let port = if tail.is_empty() {
            80u16
        } else if let Some(p) = tail.strip_prefix(':') {
            p.parse::<u16>()
                .map_err(|_| SyncError::InvalidInput("invalid port in server URL".to_string()))?
        } else {
            return Err(SyncError::InvalidInput(
                "invalid IPv6 authority in server URL".to_string(),
            ));
        };
        (host, port)
    } else if let Some((h, p)) = authority.rsplit_once(':') {
        let port = p
            .parse::<u16>()
            .map_err(|_| SyncError::InvalidInput("invalid port in server URL".to_string()))?;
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
            return Err(SyncError::InvalidInput(format!(
                "non-loopback server host '{host}' requires --allow-non-loopback"
            )));
        }
    }

    Ok(ParsedBaseUrl {
        host,
        host_header: authority.to_string(),
        port,
        base_path: base_path.to_string(),
    })
}

#[derive(Debug, Clone)]
pub struct SyncConfig {
    pub base_url: ParsedBaseUrl,
    pub folder_id: String,
    pub local_dir: PathBuf,
    pub auth: AuthConfig,
    pub chunk_size_bytes: usize,
    pub concurrency: usize,
    pub request_timeout: Duration,
    pub poll_interval: Duration,
}

impl SyncConfig {
    pub fn validate(&self) -> Result<(), SyncError> {
        if self.folder_id.trim().is_empty() || self.folder_id.len() > 256 {
            return Err(SyncError::InvalidInput(
                "folder_id must be 1..256 characters".to_string(),
            ));
        }
        if self.chunk_size_bytes < MIN_CHUNK_SIZE_BYTES
            || self.chunk_size_bytes > MAX_CHUNK_SIZE_BYTES
        {
            return Err(SyncError::InvalidInput(format!(
                "chunk_size_bytes must be {MIN_CHUNK_SIZE_BYTES}..{MAX_CHUNK_SIZE_BYTES}"
            )));
        }
        if self.concurrency == 0 || self.concurrency > MAX_CONCURRENCY {
            return Err(SyncError::InvalidInput(format!(
                "concurrency must be 1..{MAX_CONCURRENCY}"
            )));
        }
        self.auth.validate()
    }
}
