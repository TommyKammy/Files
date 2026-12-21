//! Environment configuration with fail-closed validation for `files-data-plane-gateway`.

use files_object_store::{ObjectStoreBackendConfig, S3Config};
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
    pub object_store: ObjectStoreBackendConfig,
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
    #[error("DATA_PLANE_OBJECT_STORE_DIR or DATA_PLANE_S3_* configuration is required")]
    MissingObjectStore,
    #[error("invalid object store configuration: {0}")]
    InvalidObjectStore(String),
    #[error("invalid numeric configuration for {0}")]
    InvalidNumeric(&'static str),
}

fn has_control_chars(s: &str) -> bool {
    s.bytes().any(|b| b < 0x20 || b == 0x7f)
}

fn non_empty_env<'a>(vars: &'a HashMap<String, String>, key: &str) -> Option<&'a str> {
    vars.get(key).map(|s| s.trim()).filter(|s| !s.is_empty())
}

fn parse_bool_env(
    vars: &HashMap<String, String>,
    key: &str,
    default: bool,
) -> Result<bool, GatewayConfigError> {
    match non_empty_env(vars, key) {
        None => Ok(default),
        Some(raw) if raw.eq_ignore_ascii_case("true") || raw == "1" => Ok(true),
        Some(raw) if raw.eq_ignore_ascii_case("false") || raw == "0" => Ok(false),
        Some(raw) => Err(GatewayConfigError::InvalidObjectStore(format!(
            "invalid boolean value '{raw}' for {key}"
        ))),
    }
}

fn parse_object_store_config(
    vars: &HashMap<String, String>,
    allow_non_loopback: bool,
) -> Result<ObjectStoreBackendConfig, GatewayConfigError> {
    let explicit_backend = non_empty_env(vars, "DATA_PLANE_OBJECT_STORE_BACKEND");
    let fs_dir = non_empty_env(vars, "DATA_PLANE_OBJECT_STORE_DIR");
    let s3_endpoint = non_empty_env(vars, "DATA_PLANE_S3_ENDPOINT");
    let s3_bucket = non_empty_env(vars, "DATA_PLANE_S3_BUCKET");
    let s3_access_key = non_empty_env(vars, "DATA_PLANE_S3_ACCESS_KEY_ID");
    let s3_secret_key = vars
        .get("DATA_PLANE_S3_SECRET_ACCESS_KEY")
        .filter(|s| !s.is_empty())
        .map(String::as_str);
    let s3_session_token = vars
        .get("DATA_PLANE_S3_SESSION_TOKEN")
        .filter(|s| !s.is_empty())
        .map(String::as_str);
    let s3_region = non_empty_env(vars, "DATA_PLANE_S3_REGION");
    let s3_connect_proxy = non_empty_env(vars, "DATA_PLANE_S3_CONNECT_PROXY");
    let s3_force_path_style_raw = non_empty_env(vars, "DATA_PLANE_S3_FORCE_PATH_STYLE");
    let s3_timeout_raw = non_empty_env(vars, "DATA_PLANE_S3_TIMEOUT_MS");

    let has_any_s3 = s3_endpoint.is_some()
        || s3_bucket.is_some()
        || s3_access_key.is_some()
        || s3_secret_key.is_some()
        || s3_session_token.is_some()
        || s3_region.is_some()
        || s3_connect_proxy.is_some()
        || s3_force_path_style_raw.is_some()
        || s3_timeout_raw.is_some();

    if fs_dir.is_some() && has_any_s3 {
        return Err(GatewayConfigError::InvalidObjectStore(
            "cannot configure both DATA_PLANE_OBJECT_STORE_DIR and DATA_PLANE_S3_* variables"
                .to_string(),
        ));
    }

    let backend = match explicit_backend {
        Some(raw) => match raw.to_ascii_lowercase().as_str() {
            "fs" => "fs",
            "s3" => "s3",
            other => {
                return Err(GatewayConfigError::InvalidObjectStore(format!(
                    "unsupported DATA_PLANE_OBJECT_STORE_BACKEND '{other}' (expected 'fs' or 's3')"
                )));
            }
        },
        None => {
            if fs_dir.is_some() {
                "fs"
            } else if has_any_s3 {
                "s3"
            } else {
                return Err(GatewayConfigError::MissingObjectStore);
            }
        }
    };

    match backend {
        "fs" => {
            if has_any_s3 {
                return Err(GatewayConfigError::InvalidObjectStore(
                    "DATA_PLANE_S3_* variables cannot be set when backend is 'fs'".to_string(),
                ));
            }
            let dir = fs_dir.ok_or(GatewayConfigError::MissingObjectStore)?;
            Ok(ObjectStoreBackendConfig::Fs {
                root_dir: PathBuf::from(dir),
            })
        }
        "s3" => {
            if fs_dir.is_some() {
                return Err(GatewayConfigError::InvalidObjectStore(
                    "DATA_PLANE_OBJECT_STORE_DIR cannot be set when backend is 's3'".to_string(),
                ));
            }
            let endpoint = s3_endpoint
                .ok_or_else(|| {
                    GatewayConfigError::InvalidObjectStore(
                        "DATA_PLANE_S3_ENDPOINT is required when backend is 's3'".to_string(),
                    )
                })?
                .to_string();
            let bucket = s3_bucket
                .ok_or_else(|| {
                    GatewayConfigError::InvalidObjectStore(
                        "DATA_PLANE_S3_BUCKET is required when backend is 's3'".to_string(),
                    )
                })?
                .to_string();
            let access_key_id = s3_access_key
                .ok_or_else(|| {
                    GatewayConfigError::InvalidObjectStore(
                        "DATA_PLANE_S3_ACCESS_KEY_ID is required when backend is 's3'".to_string(),
                    )
                })?
                .to_string();
            let secret_access_key = s3_secret_key
                .ok_or_else(|| {
                    GatewayConfigError::InvalidObjectStore(
                        "DATA_PLANE_S3_SECRET_ACCESS_KEY is required when backend is 's3'"
                            .to_string(),
                    )
                })?
                .to_string();
            let region = s3_region.unwrap_or("us-east-1").to_string();
            let force_path_style = parse_bool_env(vars, "DATA_PLANE_S3_FORCE_PATH_STYLE", true)?;
            let timeout_ms = s3_timeout_raw
                .map(|s| {
                    s.parse::<u64>()
                        .map_err(|_| GatewayConfigError::InvalidNumeric("DATA_PLANE_S3_TIMEOUT_MS"))
                })
                .transpose()?
                .unwrap_or(10_000);

            let s3_cfg = S3Config {
                endpoint,
                connect_proxy: s3_connect_proxy.map(str::to_string),
                bucket,
                region,
                access_key_id,
                secret_access_key,
                session_token: s3_session_token.map(str::to_string),
                force_path_style,
                timeout_ms,
                allow_non_loopback,
            };
            s3_cfg
                .validate()
                .map_err(|e| GatewayConfigError::InvalidObjectStore(e.to_string()))?;
            Ok(ObjectStoreBackendConfig::S3(s3_cfg))
        }
        _ => unreachable!(),
    }
}

impl GatewayConfig {
    pub fn from_env() -> Result<Self, GatewayConfigError> {
        let map: HashMap<String, String> = std::env::vars().collect();
        Self::from_env_map(&map)
    }

    pub fn from_env_map(vars: &HashMap<String, String>) -> Result<Self, GatewayConfigError> {
        let bind_addr = if let Some(raw) = non_empty_env(vars, "DATA_PLANE_BIND_ADDR") {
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
        let s3_allow_insecure_http =
            parse_bool_env(vars, "DATA_PLANE_S3_ALLOW_INSECURE_HTTP", false)?;
        let object_store = parse_object_store_config(vars, s3_allow_insecure_http)?;

        let max_object_bytes = non_empty_env(vars, "DATA_PLANE_MAX_OBJECT_BYTES")
            .map(|s| {
                s.parse::<u64>()
                    .map_err(|_| GatewayConfigError::InvalidNumeric("DATA_PLANE_MAX_OBJECT_BYTES"))
            })
            .transpose()?
            .unwrap_or(DEFAULT_MAX_OBJECT_BYTES);
        let reauthz_timeout_ms = non_empty_env(vars, "DATA_PLANE_REAUTHZ_TIMEOUT_MS")
            .map(|s| {
                s.parse::<u64>().map_err(|_| {
                    GatewayConfigError::InvalidNumeric("DATA_PLANE_REAUTHZ_TIMEOUT_MS")
                })
            })
            .transpose()?
            .unwrap_or(DEFAULT_REAUTHZ_TIMEOUT_MS);
        let max_concurrency = non_empty_env(vars, "DATA_PLANE_MAX_CONCURRENCY")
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
            object_store,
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
        if let ObjectStoreBackendConfig::S3(ref s3_cfg) = self.object_store {
            s3_cfg
                .validate()
                .map_err(|e| GatewayConfigError::InvalidObjectStore(e.to_string()))?;
        }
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
            object_store: ObjectStoreBackendConfig::Fs {
                root_dir: PathBuf::from("/tmp/files-gw-test"),
            },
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

    #[test]
    fn parses_fs_and_s3_object_store_configs_fail_closed() {
        let mut base = HashMap::new();
        base.insert(
            "DATA_PLANE_TICKET_SECRET".to_string(),
            "ticket-secret-0123456789abcdef0123456789abcdef".to_string(),
        );
        base.insert(
            "DATA_PLANE_INTERNAL_TOKEN".to_string(),
            "internal-token-0123456789abcdef0123456789abcdef".to_string(),
        );
        base.insert(
            "DATA_PLANE_REAUTHZ_URL".to_string(),
            "http://127.0.0.1:8791/reauthorize".to_string(),
        );
        assert_eq!(
            GatewayConfig::from_env_map(&base),
            Err(GatewayConfigError::MissingObjectStore)
        );

        let mut s3_env = base.clone();
        s3_env.insert(
            "DATA_PLANE_OBJECT_STORE_BACKEND".to_string(),
            "s3".to_string(),
        );
        s3_env.insert(
            "DATA_PLANE_S3_ENDPOINT".to_string(),
            "http://127.0.0.1:9000".to_string(),
        );
        s3_env.insert("DATA_PLANE_S3_BUCKET".to_string(), "files-gw".to_string());
        s3_env.insert(
            "DATA_PLANE_S3_ACCESS_KEY_ID".to_string(),
            "ak-gw".to_string(),
        );
        s3_env.insert(
            "DATA_PLANE_S3_SECRET_ACCESS_KEY".to_string(),
            "sk-gw".to_string(),
        );
        let cfg = GatewayConfig::from_env_map(&s3_env).unwrap();
        assert!(matches!(cfg.object_store, ObjectStoreBackendConfig::S3(_)));

        let mut mixed = s3_env;
        mixed.insert(
            "DATA_PLANE_OBJECT_STORE_DIR".to_string(),
            "/tmp/files-gw".to_string(),
        );
        assert!(matches!(
            GatewayConfig::from_env_map(&mixed),
            Err(GatewayConfigError::InvalidObjectStore(_))
        ));
    }
}
