//! Rust Data Plane Gateway (`ARC-02` / `SEC-12` / `AC-12` / `AC-16` / `AC-18` / `AC-19`).
//!
//! Enforces live pre-delivery re-authorization against the Control Plane,
//! SHA-256 object integrity verification, linear-time `required` DLP inspection
//! with 0-byte fail-closed semantics, and server-side dynamic watermarking
//! before streaming any bytes to callers.

pub mod app;
pub mod config;
pub mod object_store;
pub mod pipeline;
pub mod reauthz;
pub mod ticket;
pub mod watermark;
