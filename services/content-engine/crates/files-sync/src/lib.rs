//! Rust CLI / desktop sync agent for Files Enterprise OLTP.

pub mod client;
pub mod config;
pub mod engine;
pub mod manifest;
pub mod paths;
pub mod transfer;

use thiserror::Error;

#[derive(Debug, Error)]
pub enum SyncError {
    #[error("unauthorized ({status} {code}): {message}")]
    Unauthorized {
        status: u16,
        code: String,
        message: String,
        tenant_id: Option<String>,
        principal_id: Option<String>,
    },
    #[error("conflict ({status}): {message}")]
    Conflict {
        status: u16,
        message: String,
        file_id: Option<String>,
        current_version: Option<String>,
        current_sha256: Option<String>,
    },
    #[error("not found ({status}): {message}")]
    NotFound {
        status: u16,
        message: String,
        tenant_id: Option<String>,
        principal_id: Option<String>,
    },
    #[error("path collision: {0}")]
    PathCollision(String),
    #[error("invalid input: {0}")]
    InvalidInput(String),
    #[error("integrity failure: {0}")]
    Integrity(String),
    #[error("io error: {0}")]
    Io(String),
    #[error("protocol error: {0}")]
    Protocol(String),
    #[error("sync cancelled by shutdown")]
    Cancelled,
}

impl SyncError {
    pub fn is_auth_revoked(&self) -> bool {
        matches!(self, SyncError::Unauthorized { .. })
    }

    pub fn is_root_gone(&self) -> bool {
        matches!(
            self,
            SyncError::NotFound {
                status: 404,
                tenant_id: Some(_),
                principal_id: Some(_),
                ..
            }
        )
    }

    pub fn is_cancelled(&self) -> bool {
        matches!(self, SyncError::Cancelled)
    }
}
