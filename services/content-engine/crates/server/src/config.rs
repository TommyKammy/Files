use files_object_store::{ObjectStoreBackendConfig, S3Config};
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use thiserror::Error;

pub const DEFAULT_BIND_HOST: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);
pub const DEFAULT_BIND_PORT: u16 = 8790;
pub const MIN_INTERNAL_TOKEN_BYTES: usize = 32;
pub const DEFAULT_MAX_BODY_BYTES: usize = 144 * 1024 * 1024;
pub const HARD_MAX_BODY_BYTES: usize = 160 * 1024 * 1024;
pub const DEFAULT_REQUEST_TIMEOUT_MS: u64 = 15_000;
pub const MIN_REQUEST_TIMEOUT_MS: u64 = 100;
pub const MAX_REQUEST_TIMEOUT_MS: u64 = 300_000;
pub const DEFAULT_MAX_CONCURRENCY: usize = 32;
pub const MAX_CONCURRENCY_CEILING: usize = 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BindTarget {
    Tcp(SocketAddr),
    UnixSocket(PathBuf),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServerConfig {
    pub bind: BindTarget,
    pub allow_non_loopback: bool,
    pub internal_token: String,
    pub max_body_bytes: usize,
    pub request_timeout_ms: u64,
    pub max_concurrency: usize,
    pub object_store: Option<ObjectStoreBackendConfig>,
}

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum ConfigError {
    #[error(
        "CONTENT_ENGINE_INTERNAL_TOKEN must be set and at least {MIN_INTERNAL_TOKEN_BYTES} bytes"
    )]
    InvalidInternalToken,
    #[error("CONTENT_ENGINE_INTERNAL_TOKEN must not contain control characters")]
    ControlCharsInToken,
    #[error("non-loopback TCP bind address {0} requires CONTENT_ENGINE_ALLOW_NON_LOOPBACK=true")]
    NonLoopbackDisallowed(SocketAddr),
    #[error("invalid CONTENT_ENGINE_BIND_ADDR: {0}")]
    InvalidBindAddr(String),
    #[error("invalid {var}: {reason}")]
    InvalidNumericVar { var: &'static str, reason: String },
    #[error("max_body_bytes ({0}) must be between 1 and {HARD_MAX_BODY_BYTES}")]
    InvalidMaxBodyBytes(usize),
    #[error("request_timeout_ms ({0}) must be between {MIN_REQUEST_TIMEOUT_MS} and {MAX_REQUEST_TIMEOUT_MS}")]
    InvalidTimeoutMs(u64),
    #[error("max_concurrency ({0}) must be between 1 and {MAX_CONCURRENCY_CEILING}")]
    InvalidMaxConcurrency(usize),
    #[error("invalid object store configuration: {0}")]
    InvalidObjectStore(String),
}

impl ServerConfig {
    pub fn from_env() -> Result<Self, ConfigError> {
        let map: HashMap<String, String> = std::env::vars().collect();
        Self::from_env_map(&map)
    }

    pub fn from_env_map(vars: &HashMap<String, String>) -> Result<Self, ConfigError> {
        let socket_path = vars
            .get("CONTENT_ENGINE_SOCKET_PATH")
            .map(|s| s.trim())
            .filter(|s| !s.is_empty());

        let bind = if let Some(path) = socket_path {
            BindTarget::UnixSocket(PathBuf::from(path))
        } else if let Some(raw_addr) = vars
            .get("CONTENT_ENGINE_BIND_ADDR")
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
        {
            let addr: SocketAddr = raw_addr
                .parse()
                .map_err(|_| ConfigError::InvalidBindAddr(raw_addr.to_string()))?;
            BindTarget::Tcp(addr)
        } else {
            BindTarget::Tcp(SocketAddr::new(DEFAULT_BIND_HOST, DEFAULT_BIND_PORT))
        };

        let allow_non_loopback = vars
            .get("CONTENT_ENGINE_ALLOW_NON_LOOPBACK")
            .map(|s| {
                let v = s.trim();
                v.eq_ignore_ascii_case("true") || v == "1"
            })
            .unwrap_or(false);

        let internal_token = vars
            .get("CONTENT_ENGINE_INTERNAL_TOKEN")
            .cloned()
            .unwrap_or_default();

        let max_body_bytes = parse_optional_usize(
            vars,
            "CONTENT_ENGINE_MAX_BODY_BYTES",
            DEFAULT_MAX_BODY_BYTES,
        )?;
        let request_timeout_ms = parse_optional_u64(
            vars,
            "CONTENT_ENGINE_REQUEST_TIMEOUT_MS",
            DEFAULT_REQUEST_TIMEOUT_MS,
        )?;
        let max_concurrency = parse_optional_usize(
            vars,
            "CONTENT_ENGINE_MAX_CONCURRENCY",
            DEFAULT_MAX_CONCURRENCY,
        )?;
        let s3_allow_insecure_http =
            parse_bool_env(vars, "CONTENT_ENGINE_S3_ALLOW_INSECURE_HTTP", false)?;
        let object_store = parse_object_store_config(vars, s3_allow_insecure_http)?;

        let cfg = Self {
            bind,
            allow_non_loopback,
            internal_token,
            max_body_bytes,
            request_timeout_ms,
            max_concurrency,
            object_store,
        };
        cfg.validate()?;
        Ok(cfg)
    }

    pub fn validate(&self) -> Result<(), ConfigError> {
        if self.internal_token.len() < MIN_INTERNAL_TOKEN_BYTES {
            return Err(ConfigError::InvalidInternalToken);
        }
        if self.internal_token.chars().any(|c| c.is_control()) {
            return Err(ConfigError::ControlCharsInToken);
        }
        if let BindTarget::Tcp(addr) = self.bind {
            if !addr.ip().is_loopback() && !self.allow_non_loopback {
                return Err(ConfigError::NonLoopbackDisallowed(addr));
            }
        }
        if self.max_body_bytes == 0 || self.max_body_bytes > HARD_MAX_BODY_BYTES {
            return Err(ConfigError::InvalidMaxBodyBytes(self.max_body_bytes));
        }
        if self.request_timeout_ms < MIN_REQUEST_TIMEOUT_MS
            || self.request_timeout_ms > MAX_REQUEST_TIMEOUT_MS
        {
            return Err(ConfigError::InvalidTimeoutMs(self.request_timeout_ms));
        }
        if self.max_concurrency == 0 || self.max_concurrency > MAX_CONCURRENCY_CEILING {
            return Err(ConfigError::InvalidMaxConcurrency(self.max_concurrency));
        }
        if let Some(ObjectStoreBackendConfig::S3(ref s3_cfg)) = self.object_store {
            s3_cfg
                .validate()
                .map_err(|e| ConfigError::InvalidObjectStore(e.to_string()))?;
        }
        Ok(())
    }
}

fn non_empty_env<'a>(vars: &'a HashMap<String, String>, key: &str) -> Option<&'a str> {
    vars.get(key).map(|s| s.trim()).filter(|s| !s.is_empty())
}

fn parse_bool_env(
    vars: &HashMap<String, String>,
    key: &str,
    default: bool,
) -> Result<bool, ConfigError> {
    match non_empty_env(vars, key) {
        None => Ok(default),
        Some(raw) if raw.eq_ignore_ascii_case("true") || raw == "1" => Ok(true),
        Some(raw) if raw.eq_ignore_ascii_case("false") || raw == "0" => Ok(false),
        Some(raw) => Err(ConfigError::InvalidObjectStore(format!(
            "invalid boolean value '{raw}' for {key}"
        ))),
    }
}

fn parse_object_store_config(
    vars: &HashMap<String, String>,
    allow_non_loopback: bool,
) -> Result<Option<ObjectStoreBackendConfig>, ConfigError> {
    let explicit_backend = non_empty_env(vars, "CONTENT_ENGINE_OBJECT_STORE_BACKEND");
    let fs_dir = non_empty_env(vars, "CONTENT_ENGINE_OBJECT_STORE_DIR");
    let s3_endpoint = non_empty_env(vars, "CONTENT_ENGINE_S3_ENDPOINT");
    let s3_bucket = non_empty_env(vars, "CONTENT_ENGINE_S3_BUCKET");
    let s3_access_key = non_empty_env(vars, "CONTENT_ENGINE_S3_ACCESS_KEY_ID");
    let s3_secret_key = vars
        .get("CONTENT_ENGINE_S3_SECRET_ACCESS_KEY")
        .filter(|s| !s.is_empty())
        .map(String::as_str);
    let s3_session_token = vars
        .get("CONTENT_ENGINE_S3_SESSION_TOKEN")
        .filter(|s| !s.is_empty())
        .map(String::as_str);
    let s3_region = non_empty_env(vars, "CONTENT_ENGINE_S3_REGION");
    let s3_connect_proxy = non_empty_env(vars, "CONTENT_ENGINE_S3_CONNECT_PROXY");
    let s3_force_path_style_raw = non_empty_env(vars, "CONTENT_ENGINE_S3_FORCE_PATH_STYLE");
    let s3_timeout_raw = non_empty_env(vars, "CONTENT_ENGINE_S3_TIMEOUT_MS");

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
        return Err(ConfigError::InvalidObjectStore(
            "cannot configure both CONTENT_ENGINE_OBJECT_STORE_DIR and CONTENT_ENGINE_S3_* variables"
                .to_string(),
        ));
    }

    let backend = match explicit_backend {
        Some(raw) => match raw.to_ascii_lowercase().as_str() {
            "fs" => Some("fs"),
            "s3" => Some("s3"),
            other => {
                return Err(ConfigError::InvalidObjectStore(format!(
                    "unsupported CONTENT_ENGINE_OBJECT_STORE_BACKEND '{other}' (expected 'fs' or 's3')"
                )));
            }
        },
        None => {
            if fs_dir.is_some() {
                Some("fs")
            } else if has_any_s3 {
                Some("s3")
            } else {
                None
            }
        }
    };

    match backend {
        None => Ok(None),
        Some("fs") => {
            if has_any_s3 {
                return Err(ConfigError::InvalidObjectStore(
                    "CONTENT_ENGINE_S3_* variables cannot be set when backend is 'fs'".to_string(),
                ));
            }
            let dir = fs_dir.ok_or_else(|| {
                ConfigError::InvalidObjectStore(
                    "CONTENT_ENGINE_OBJECT_STORE_DIR is required when backend is 'fs'".to_string(),
                )
            })?;
            Ok(Some(ObjectStoreBackendConfig::Fs {
                root_dir: PathBuf::from(dir),
            }))
        }
        Some("s3") => {
            if fs_dir.is_some() {
                return Err(ConfigError::InvalidObjectStore(
                    "CONTENT_ENGINE_OBJECT_STORE_DIR cannot be set when backend is 's3'"
                        .to_string(),
                ));
            }
            let endpoint = s3_endpoint
                .ok_or_else(|| {
                    ConfigError::InvalidObjectStore(
                        "CONTENT_ENGINE_S3_ENDPOINT is required when backend is 's3'".to_string(),
                    )
                })?
                .to_string();
            let bucket = s3_bucket
                .ok_or_else(|| {
                    ConfigError::InvalidObjectStore(
                        "CONTENT_ENGINE_S3_BUCKET is required when backend is 's3'".to_string(),
                    )
                })?
                .to_string();
            let access_key_id = s3_access_key
                .ok_or_else(|| {
                    ConfigError::InvalidObjectStore(
                        "CONTENT_ENGINE_S3_ACCESS_KEY_ID is required when backend is 's3'"
                            .to_string(),
                    )
                })?
                .to_string();
            let secret_access_key = s3_secret_key
                .ok_or_else(|| {
                    ConfigError::InvalidObjectStore(
                        "CONTENT_ENGINE_S3_SECRET_ACCESS_KEY is required when backend is 's3'"
                            .to_string(),
                    )
                })?
                .to_string();
            let region = s3_region.unwrap_or("us-east-1").to_string();
            let force_path_style =
                parse_bool_env(vars, "CONTENT_ENGINE_S3_FORCE_PATH_STYLE", true)?;
            let timeout_ms = parse_optional_u64(vars, "CONTENT_ENGINE_S3_TIMEOUT_MS", 10_000)?;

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
                .map_err(|e| ConfigError::InvalidObjectStore(e.to_string()))?;
            Ok(Some(ObjectStoreBackendConfig::S3(s3_cfg)))
        }
        Some(_) => unreachable!(),
    }
}

fn parse_optional_usize(
    vars: &HashMap<String, String>,
    var: &'static str,
    default: usize,
) -> Result<usize, ConfigError> {
    match vars.get(var).map(|s| s.trim()).filter(|s| !s.is_empty()) {
        Some(raw) => raw
            .parse::<usize>()
            .map_err(|_| ConfigError::InvalidNumericVar {
                var,
                reason: "must be a positive integer".to_string(),
            }),
        None => Ok(default),
    }
}

fn parse_optional_u64(
    vars: &HashMap<String, String>,
    var: &'static str,
    default: u64,
) -> Result<u64, ConfigError> {
    match vars.get(var).map(|s| s.trim()).filter(|s| !s.is_empty()) {
        Some(raw) => raw
            .parse::<u64>()
            .map_err(|_| ConfigError::InvalidNumericVar {
                var,
                reason: "must be a positive integer".to_string(),
            }),
        None => Ok(default),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn valid_env() -> HashMap<String, String> {
        let mut m = HashMap::new();
        m.insert(
            "CONTENT_ENGINE_INTERNAL_TOKEN".to_string(),
            "test-internal-token-with-32-plus-chars".to_string(),
        );
        m
    }

    #[test]
    fn rejects_missing_or_short_internal_token() {
        let missing = HashMap::new();
        assert!(matches!(
            ServerConfig::from_env_map(&missing),
            Err(ConfigError::InvalidInternalToken)
        ));

        let mut short = HashMap::new();
        short.insert(
            "CONTENT_ENGINE_INTERNAL_TOKEN".to_string(),
            "too-short".to_string(),
        );
        assert!(matches!(
            ServerConfig::from_env_map(&short),
            Err(ConfigError::InvalidInternalToken)
        ));
    }

    #[test]
    fn rejects_non_loopback_tcp_unless_explicitly_allowed() {
        let mut env = valid_env();
        env.insert(
            "CONTENT_ENGINE_BIND_ADDR".to_string(),
            "0.0.0.0:8790".to_string(),
        );
        assert!(matches!(
            ServerConfig::from_env_map(&env),
            Err(ConfigError::NonLoopbackDisallowed(_))
        ));

        env.insert(
            "CONTENT_ENGINE_ALLOW_NON_LOOPBACK".to_string(),
            "true".to_string(),
        );
        let cfg = ServerConfig::from_env_map(&env).unwrap();
        assert!(cfg.allow_non_loopback);
    }

    #[test]
    fn accepts_unix_socket_path() {
        let mut env = valid_env();
        env.insert(
            "CONTENT_ENGINE_SOCKET_PATH".to_string(),
            "/tmp/files-ce-test.sock".to_string(),
        );
        let cfg = ServerConfig::from_env_map(&env).unwrap();
        assert_eq!(
            cfg.bind,
            BindTarget::UnixSocket(PathBuf::from("/tmp/files-ce-test.sock"))
        );
    }

    #[test]
    fn default_max_body_bytes_allows_100mib_base64_zip_and_rejects_above_hard_cap() {
        let env = valid_env();
        let cfg = ServerConfig::from_env_map(&env).unwrap();
        assert_eq!(cfg.max_body_bytes, 144 * 1024 * 1024);
        let base64_100mib = (100 * 1024 * 1024usize).div_ceil(3) * 4;
        assert!(cfg.max_body_bytes > base64_100mib + 2 * 1024 * 1024);

        let mut too_large = valid_env();
        too_large.insert(
            "CONTENT_ENGINE_MAX_BODY_BYTES".to_string(),
            (HARD_MAX_BODY_BYTES + 1).to_string(),
        );
        assert!(matches!(
            ServerConfig::from_env_map(&too_large),
            Err(ConfigError::InvalidMaxBodyBytes(_))
        ));
    }

    #[test]
    fn parses_fs_and_s3_object_store_configs_and_rejects_mixed_or_partial() {
        let mut fs_env = valid_env();
        fs_env.insert(
            "CONTENT_ENGINE_OBJECT_STORE_DIR".to_string(),
            "/tmp/files-ce-store".to_string(),
        );
        let cfg = ServerConfig::from_env_map(&fs_env).unwrap();
        assert_eq!(
            cfg.object_store,
            Some(ObjectStoreBackendConfig::Fs {
                root_dir: PathBuf::from("/tmp/files-ce-store"),
            })
        );

        let mut mixed_env = fs_env;
        mixed_env.insert(
            "CONTENT_ENGINE_S3_BUCKET".to_string(),
            "files-bucket".to_string(),
        );
        assert!(matches!(
            ServerConfig::from_env_map(&mixed_env),
            Err(ConfigError::InvalidObjectStore(_))
        ));

        let mut partial_s3 = valid_env();
        partial_s3.insert(
            "CONTENT_ENGINE_S3_ENDPOINT".to_string(),
            "http://127.0.0.1:9000".to_string(),
        );
        assert!(matches!(
            ServerConfig::from_env_map(&partial_s3),
            Err(ConfigError::InvalidObjectStore(_))
        ));

        let mut valid_s3 = valid_env();
        valid_s3.insert(
            "CONTENT_ENGINE_OBJECT_STORE_BACKEND".to_string(),
            "s3".to_string(),
        );
        valid_s3.insert(
            "CONTENT_ENGINE_S3_ENDPOINT".to_string(),
            "http://127.0.0.1:9000".to_string(),
        );
        valid_s3.insert(
            "CONTENT_ENGINE_S3_BUCKET".to_string(),
            "files-bucket".to_string(),
        );
        valid_s3.insert(
            "CONTENT_ENGINE_S3_ACCESS_KEY_ID".to_string(),
            "minioadmin".to_string(),
        );
        valid_s3.insert(
            "CONTENT_ENGINE_S3_SECRET_ACCESS_KEY".to_string(),
            "minioadmin-secret".to_string(),
        );
        let s3_cfg = ServerConfig::from_env_map(&valid_s3).unwrap();
        assert!(matches!(
            s3_cfg.object_store,
            Some(ObjectStoreBackendConfig::S3(_))
        ));

        valid_s3.insert(
            "CONTENT_ENGINE_S3_ENDPOINT".to_string(),
            "http://minio.internal:9000".to_string(),
        );
        assert!(matches!(
            ServerConfig::from_env_map(&valid_s3),
            Err(ConfigError::InvalidObjectStore(_))
        ));
    }
}
