//! Environment configuration with fail-closed validation for `files-data-plane-gateway`.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use thiserror::Error;

use crate::reauthz::parse_reauthz_url;
use crate::ticket::MIN_SECRET_BYTES;

pub const DEFAULT_BIND_HOST: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);
pub const DEFAULT_BIND_PORT: u16 = 8792;
pub const DEFAULT_MAX_OBJECT_BYTES: u64 = 64 * 1024 * 1024;
pub const HARD_MAX_OBJECT_BYTES: u64 = 256 * 1024 * 1024;
pub const DEFAULT_REAUTHZ_TIMEOUT_MS: u64 = 5_000;
pub const DEFAULT_MAX_CONCURRENCY: usize = 64;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GatewayConfig {
    pub bind_addr: SocketAddr,
    pub allow_non_loopback: bool,
    pub ticket_secret: String,
    pub internal_token: String,
    pub reauthz_url: String,
    pub object_store_dir: PathBuf,
    pub max_object_bytes: u64,
    pub reauthz_timeout_ms: u64,
    pub max_concurrency: usize,
}

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum GatewayConfigError {
    #[error("DATA_PLANE_TICKET_SECRET must be at least {MIN_SECRET_BYTES} bytes")]
    InvalidTicketSecret,
    #[error("DATA_PLANE_INTERNAL_TOKEN must be at least {MIN_SECRET_BYTES} printable ASCII characters with no whitespace")]
    InvalidInternalToken,
    #[error("secret/token environment variable must not contain control characters")]
    ControlCharsInSecret,
    #[error("invalid DATA_PLANE_BIND_ADDR: {0}")]
    InvalidBindAddr(String),
    #[error("non-loopback bind address {0} requires DATA_PLANE_ALLOW_NON_LOOPBACK=true")]
    NonLoopbackDisallowed(SocketAddr),
    #[error("DATA_PLANE_REAUTHZ_URL error: {0}")]
    InvalidReauthzUrl(String),
    #[error("DATA_PLANE_OBJECT_STORE_DIR is required")]
    MissingObjectStoreDir,
    #[error("invalid numeric configuration for {0}")]
    InvalidNumeric(&'static str),
}

fn has_control_chars(s: &str) -> bool {
    s.bytes().any(|b| b < 0x20 || b == 0x7f)
}

impl GatewayConfig {
    pub fn from_env() -> Result<Self, GatewayConfigError> {
        let map: HashMap<String, String> = std::env::vars().collect();
        Self::from_env_map(&map)
    }

    pub fn from_env_map(vars: &HashMap<String, String>) -> Result<Self, GatewayConfigError> {
        let bind_addr = if let Some(raw) = vars
            .get("DATA_PLANE_BIND_ADDR")
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
        {
            raw.parse::<SocketAddr>()
                .map_err(|_| GatewayConfigError::InvalidBindAddr(raw.to_string()))?
        } else {
            SocketAddr::new(DEFAULT_BIND_HOST, DEFAULT_BIND_PORT)
        };

        let allow_non_loopback = vars
            .get("DATA_PLANE_ALLOW_NON_LOOPBACK")
            .map(|s| s.trim().eq_ignore_ascii_case("true") || s.trim() == "1")
            .unwrap_or(false);

        let ticket_secret = vars
            .get("DATA_PLANE_TICKET_SECRET")
            .cloned()
            .unwrap_or_default();
        let internal_token = vars
            .get("DATA_PLANE_INTERNAL_TOKEN")
            .cloned()
            .unwrap_or_default();
        let reauthz_url = vars
            .get("DATA_PLANE_REAUTHZ_URL")
            .map(|s| s.trim().to_string())
            .unwrap_or_default();
        let object_store_dir = vars
            .get("DATA_PLANE_OBJECT_STORE_DIR")
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
            .map(PathBuf::from)
            .ok_or(GatewayConfigError::MissingObjectStoreDir)?;

        let max_object_bytes = vars
            .get("DATA_PLANE_MAX_OBJECT_BYTES")
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
            .map(|s| {
                s.parse::<u64>()
                    .map_err(|_| GatewayConfigError::InvalidNumeric("DATA_PLANE_MAX_OBJECT_BYTES"))
            })
            .transpose()?
            .unwrap_or(DEFAULT_MAX_OBJECT_BYTES);
        let reauthz_timeout_ms = vars
            .get("DATA_PLANE_REAUTHZ_TIMEOUT_MS")
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
            .map(|s| {
                s.parse::<u64>().map_err(|_| {
                    GatewayConfigError::InvalidNumeric("DATA_PLANE_REAUTHZ_TIMEOUT_MS")
                })
            })
            .transpose()?
            .unwrap_or(DEFAULT_REAUTHZ_TIMEOUT_MS);
        let max_concurrency = vars
            .get("DATA_PLANE_MAX_CONCURRENCY")
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
            .map(|s| {
                s.parse::<usize>()
                    .map_err(|_| GatewayConfigError::InvalidNumeric("DATA_PLANE_MAX_CONCURRENCY"))
            })
            .transpose()?
            .unwrap_or(DEFAULT_MAX_CONCURRENCY);

        let cfg = Self {
            bind_addr,
            allow_non_loopback,
            ticket_secret,
            internal_token,
            reauthz_url,
            object_store_dir,
            max_object_bytes,
            reauthz_timeout_ms,
            max_concurrency,
        };
        cfg.validate()?;
        Ok(cfg)
    }

    pub fn validate(&self) -> Result<(), GatewayConfigError> {
        if !self.allow_non_loopback && !self.bind_addr.ip().is_loopback() {
            return Err(GatewayConfigError::NonLoopbackDisallowed(self.bind_addr));
        }
        if self.ticket_secret.len() < MIN_SECRET_BYTES {
            return Err(GatewayConfigError::InvalidTicketSecret);
        }
        if has_control_chars(&self.ticket_secret) {
            return Err(GatewayConfigError::ControlCharsInSecret);
        }
        if self.internal_token.len() < MIN_SECRET_BYTES {
            return Err(GatewayConfigError::InvalidInternalToken);
        }
        if has_control_chars(&self.internal_token) {
            return Err(GatewayConfigError::ControlCharsInSecret);
        }
        if !self.internal_token.bytes().all(|b| b.is_ascii_graphic()) {
            return Err(GatewayConfigError::InvalidInternalToken);
        }
        parse_reauthz_url(&self.reauthz_url, self.allow_non_loopback)
            .map_err(GatewayConfigError::InvalidReauthzUrl)?;
        if self.max_object_bytes == 0 || self.max_object_bytes > HARD_MAX_OBJECT_BYTES {
            return Err(GatewayConfigError::InvalidNumeric(
                "DATA_PLANE_MAX_OBJECT_BYTES",
            ));
        }
        if self.reauthz_timeout_ms < 100 || self.reauthz_timeout_ms > 60_000 {
            return Err(GatewayConfigError::InvalidNumeric(
                "DATA_PLANE_REAUTHZ_TIMEOUT_MS",
            ));
        }
        if self.max_concurrency == 0 || self.max_concurrency > 1024 {
            return Err(GatewayConfigError::InvalidNumeric(
                "DATA_PLANE_MAX_CONCURRENCY",
            ));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn valid_config() -> GatewayConfig {
        GatewayConfig {
            bind_addr: SocketAddr::new(DEFAULT_BIND_HOST, DEFAULT_BIND_PORT),
            allow_non_loopback: false,
            ticket_secret: "ticket-secret-0123456789abcdef0123456789abcdef".to_string(),
            internal_token: "internal-token-0123456789abcdef0123456789abcdef".to_string(),
            reauthz_url: "http://127.0.0.1:8791/v1/oltp/internal/delivery/reauthorize".to_string(),
            object_store_dir: PathBuf::from("/tmp/files-gw-test"),
            max_object_bytes: DEFAULT_MAX_OBJECT_BYTES,
            reauthz_timeout_ms: DEFAULT_REAUTHZ_TIMEOUT_MS,
            max_concurrency: DEFAULT_MAX_CONCURRENCY,
        }
    }

    #[test]
    fn rejects_non_ascii_or_whitespace_internal_token() {
        assert!(valid_config().validate().is_ok());

        let mut trailing_ws = valid_config();
        trailing_ws.internal_token.push(' ');
        assert_eq!(
            trailing_ws.validate(),
            Err(GatewayConfigError::InvalidInternalToken)
        );

        let mut non_ascii = valid_config();
        non_ascii.internal_token.push('あ');
        assert_eq!(
            non_ascii.validate(),
            Err(GatewayConfigError::InvalidInternalToken)
        );
    }
}
