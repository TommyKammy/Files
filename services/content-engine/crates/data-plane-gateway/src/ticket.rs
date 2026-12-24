//! Short-lived HMAC-SHA256 delivery ticket verification and signing.
//!
//! Wire format: `v1.<base64url_nopad(json)>.<base64url_nopad(hmac_sha256)>`.
//! The MAC covers the exact ASCII bytes of `v1.<base64url_nopad(json)>`.

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use thiserror::Error;

pub const TICKET_VERSION: u32 = 1;
pub const TICKET_PREFIX: &str = "v1";
pub const MAX_TICKET_LEN: usize = 4096;
pub const MIN_SECRET_BYTES: usize = 32;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeliveryIntent {
    Preview,
    Download,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DeliveryTicketPayload {
    pub v: u32,
    pub jti: String,
    pub tenant_id: String,
    pub actor_id: String,
    pub actor_email: String,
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
    pub exp: u64,
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum TicketError {
    #[error("delivery ticket is malformed")]
    Malformed,
    #[error("unsupported delivery ticket version")]
    UnsupportedVersion,
    #[error("delivery ticket signature is invalid")]
    InvalidSignature,
    #[error("delivery ticket has expired")]
    Expired,
    #[error("delivery ticket payload is invalid: {0}")]
    InvalidPayload(&'static str),
}

/// RFC 2104 HMAC-SHA256 implemented strictly over `sha2::Sha256`.
pub fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    const BLOCK_SIZE: usize = 64;
    let mut key_block = [0u8; BLOCK_SIZE];
    if key.len() > BLOCK_SIZE {
        let hashed = Sha256::digest(key);
        key_block[..32].copy_from_slice(&hashed);
    } else {
        key_block[..key.len()].copy_from_slice(key);
    }

    let mut ipad = [0x36u8; BLOCK_SIZE];
    let mut opad = [0x5cu8; BLOCK_SIZE];
    for i in 0..BLOCK_SIZE {
        ipad[i] ^= key_block[i];
        opad[i] ^= key_block[i];
    }

    let mut inner = Sha256::new();
    inner.update(ipad);
    inner.update(data);
    let inner_digest = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(opad);
    outer.update(inner_digest);
    let outer_digest = outer.finalize();

    let mut out = [0u8; 32];
    out.copy_from_slice(&outer_digest);
    out
}

fn validate_non_empty_safe(
    value: &str,
    max_len: usize,
    field: &'static str,
) -> Result<(), TicketError> {
    if value.trim().is_empty() || value.len() > max_len {
        return Err(TicketError::InvalidPayload(field));
    }
    if value.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err(TicketError::InvalidPayload(field));
    }
    Ok(())
}

pub fn validate_ticket_payload(payload: &DeliveryTicketPayload) -> Result<(), TicketError> {
    if payload.v != TICKET_VERSION {
        return Err(TicketError::UnsupportedVersion);
    }
    validate_non_empty_safe(&payload.jti, 128, "jti")?;
    validate_non_empty_safe(&payload.tenant_id, 128, "tenantId")?;
    validate_non_empty_safe(&payload.actor_id, 128, "actorId")?;
    validate_non_empty_safe(&payload.actor_email, 256, "actorEmail")?;
    validate_non_empty_safe(&payload.file_id, 128, "fileId")?;
    validate_non_empty_safe(&payload.file_version, 64, "fileVersion")?;
    validate_non_empty_safe(&payload.authz_epoch, 128, "authzEpoch")?;
    if let Some(ref grant_id) = payload.share_grant_id {
        validate_non_empty_safe(grant_id, 128, "shareGrantId")?;
    }
    if let Some(ref token_id) = payload.api_token_id {
        validate_non_empty_safe(token_id, 128, "apiTokenId")?;
    }
    if let Some(ref pinned_vid) = payload.pinned_version_id {
        validate_non_empty_safe(pinned_vid, 128, "pinnedVersionId")?;
    }
    if payload.exp == 0 {
        return Err(TicketError::InvalidPayload("exp"));
    }
    Ok(())
}

pub fn sign_ticket(payload: &DeliveryTicketPayload, secret: &[u8]) -> Result<String, TicketError> {
    validate_ticket_payload(payload)?;
    let json = serde_json::to_vec(payload).map_err(|_| TicketError::Malformed)?;
    let encoded_payload = URL_SAFE_NO_PAD.encode(json);
    let signing_input = format!("{TICKET_PREFIX}.{encoded_payload}");
    let mac = hmac_sha256(secret, signing_input.as_bytes());
    let encoded_mac = URL_SAFE_NO_PAD.encode(mac);
    Ok(format!("{signing_input}.{encoded_mac}"))
}

pub fn verify_ticket(
    raw_token: &str,
    secret: &[u8],
    now_unix_secs: u64,
) -> Result<DeliveryTicketPayload, TicketError> {
    if raw_token.is_empty() || raw_token.len() > MAX_TICKET_LEN {
        return Err(TicketError::Malformed);
    }
    let mut parts = raw_token.split('.');
    let prefix = parts.next().ok_or(TicketError::Malformed)?;
    let encoded_payload = parts.next().ok_or(TicketError::Malformed)?;
    let encoded_mac = parts.next().ok_or(TicketError::Malformed)?;
    if parts.next().is_some() {
        return Err(TicketError::Malformed);
    }
    if prefix != TICKET_PREFIX {
        return Err(TicketError::UnsupportedVersion);
    }
    if encoded_payload.is_empty() || encoded_mac.is_empty() {
        return Err(TicketError::Malformed);
    }

    let provided_mac = URL_SAFE_NO_PAD
        .decode(encoded_mac.as_bytes())
        .map_err(|_| TicketError::InvalidSignature)?;
    if provided_mac.len() != 32 {
        return Err(TicketError::InvalidSignature);
    }

    let signing_input = format!("{prefix}.{encoded_payload}");
    let expected_mac = hmac_sha256(secret, signing_input.as_bytes());
    if !bool::from(provided_mac.as_slice().ct_eq(&expected_mac)) {
        return Err(TicketError::InvalidSignature);
    }

    let payload_bytes = URL_SAFE_NO_PAD
        .decode(encoded_payload.as_bytes())
        .map_err(|_| TicketError::Malformed)?;
    let payload: DeliveryTicketPayload =
        serde_json::from_slice(&payload_bytes).map_err(|_| TicketError::Malformed)?;
    validate_ticket_payload(&payload)?;

    if now_unix_secs > payload.exp {
        return Err(TicketError::Expired);
    }

    Ok(payload)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_payload(exp: u64) -> DeliveryTicketPayload {
        DeliveryTicketPayload {
            v: 1,
            jti: "jti-001".to_string(),
            tenant_id: "tenant-alpha".to_string(),
            actor_id: "u-viewer".to_string(),
            actor_email: "viewer@alpha.test".to_string(),
            file_id: "file-123".to_string(),
            file_version: "3".to_string(),
            authz_epoch: "7:2".to_string(),
            intent: DeliveryIntent::Preview,
            share_grant_id: None,
            api_token_id: None,
            pinned_version_id: None,
            exp,
        }
    }

    #[test]
    fn round_trips_valid_ticket_and_rejects_tampering_or_expiry() {
        let secret = b"0123456789abcdef0123456789abcdef0123456789abcdef";
        let payload = sample_payload(1_800_000_060);
        let token = sign_ticket(&payload, secret).expect("sign");

        let decoded = verify_ticket(&token, secret, 1_800_000_010).expect("verify");
        assert_eq!(decoded, payload);

        // Expired ticket fails closed
        assert_eq!(
            verify_ticket(&token, secret, 1_800_000_061),
            Err(TicketError::Expired)
        );

        // Wrong secret fails closed
        assert_eq!(
            verify_ticket(
                &token,
                b"wrong-secret-0123456789abcdef0123456789abcdef",
                1_800_000_010
            ),
            Err(TicketError::InvalidSignature)
        );

        // Tampered payload fails closed
        let parts: Vec<&str> = token.split('.').collect();
        let mut altered = payload.clone();
        altered.actor_id = "u-admin".to_string();
        let bad_payload = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&altered).unwrap());
        let tampered = format!("{}.{}.{}", parts[0], bad_payload, parts[2]);
        assert_eq!(
            verify_ticket(&tampered, secret, 1_800_000_010),
            Err(TicketError::InvalidSignature)
        );

        // Malformed tokens fail closed
        assert_eq!(
            verify_ticket("v2.abc.def", secret, 10),
            Err(TicketError::UnsupportedVersion)
        );
        assert_eq!(
            verify_ticket("v1.onlytwo", secret, 10),
            Err(TicketError::Malformed)
        );
    }

    #[test]
    fn hmac_matches_rfc4231_test_vector_1() {
        let key = [0x0bu8; 20];
        let data = b"Hi There";
        let mac = hmac_sha256(&key, data);
        let hex: String = mac.iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(
            hex,
            "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"
        );
    }

    #[test]
    fn round_trips_api_token_id_and_rejects_invalid_values() {
        let secret = b"0123456789abcdef0123456789abcdef0123456789abcdef";
        let mut payload = sample_payload(1_800_000_060);
        payload.api_token_id = Some("tok-123".to_string());
        let token = sign_ticket(&payload, secret).expect("sign with apiTokenId");
        let decoded = verify_ticket(&token, secret, 1_800_000_010).expect("verify with apiTokenId");
        assert_eq!(decoded.api_token_id.as_deref(), Some("tok-123"));

        let mut empty = sample_payload(1_800_000_060);
        empty.api_token_id = Some("   ".to_string());
        assert_eq!(
            sign_ticket(&empty, secret),
            Err(TicketError::InvalidPayload("apiTokenId"))
        );

        let mut ctrl = sample_payload(1_800_000_060);
        ctrl.api_token_id = Some("tok\n123".to_string());
        assert_eq!(
            sign_ticket(&ctrl, secret),
            Err(TicketError::InvalidPayload("apiTokenId"))
        );

        let mut pinned = sample_payload(1_800_000_060);
        pinned.pinned_version_id = Some("ver-uuid-1".to_string());
        let pinned_tok = sign_ticket(&pinned, secret).expect("sign with pinnedVersionId");
        let pinned_dec = verify_ticket(&pinned_tok, secret, 1_800_000_010).expect("verify pinned");
        assert_eq!(pinned_dec.pinned_version_id.as_deref(), Some("ver-uuid-1"));

        let mut bad_pinned = sample_payload(1_800_000_060);
        bad_pinned.pinned_version_id = Some("".to_string());
        assert_eq!(
            sign_ticket(&bad_pinned, secret),
            Err(TicketError::InvalidPayload("pinnedVersionId"))
        );
    }
}
