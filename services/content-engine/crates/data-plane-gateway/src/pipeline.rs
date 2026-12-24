//! Fail-closed delivery pipeline: ticket -> reauthz -> integrity -> DLP -> watermark.

use crate::object_store::{validate_tenant_object_key, ObjectStore, ObjectStoreError};
use crate::reauthz::{ReauthzClient, ReauthzError, ReauthzRequest};
use crate::ticket::{verify_ticket, DeliveryIntent, TicketError};
use crate::watermark::{apply_dynamic_watermark, WatermarkError};
use files_content_engine_contracts::{
    DlpOutcome, DlpScanRequest, InspectionProfile, SCHEMA_VERSION,
};
use files_content_engine_dlp::{scan_dlp, DlpLimits};
use files_content_engine_extractor::{extract_text, ExtractLimits};
use sha2::{Digest, Sha256};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use subtle::ConstantTimeEq;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeliveredObject {
    pub bytes: Vec<u8>,
    pub file_name: String,
    pub mime_type: String,
    pub intent: DeliveryIntent,
    pub source_sha256: String,
    pub delivered_sha256: String,
    pub dlp_outcome: DlpOutcome,
    pub dlp_match_count: usize,
    pub watermarked: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeliveryError {
    pub status: u16,
    pub code: String,
    pub message: String,
    pub dlp_outcome: Option<DlpOutcome>,
    pub dlp_match_count: Option<usize>,
}

impl DeliveryError {
    pub(crate) fn simple(status: u16, code: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            status,
            code: code.into(),
            message: message.into(),
            dlp_outcome: None,
            dlp_match_count: None,
        }
    }
}

fn hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn is_plain_text_mime(base_mime: &str) -> bool {
    matches!(
        base_mime,
        "text/plain"
            | "text/csv"
            | "text/markdown"
            | "application/json"
            | "application/vnd.files.nobita+json"
    )
}

fn is_extractor_supported_mime(base_mime: &str) -> bool {
    matches!(
        base_mime,
        "application/pdf"
            | "application/vnd.openxmlformats-officedocument.wordprocessingml.document"
            | "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"
            | "application/vnd.openxmlformats-officedocument.presentationml.presentation"
    )
}

fn has_binary_or_document_magic_or_ext(bytes: &[u8], file_name: &str) -> bool {
    let lower_name = file_name.trim().to_ascii_lowercase();
    if lower_name.ends_with(".pdf")
        || lower_name.ends_with(".docx")
        || lower_name.ends_with(".xlsx")
        || lower_name.ends_with(".pptx")
    {
        return true;
    }
    bytes.starts_with(b"%PDF-")
        || bytes.starts_with(b"PK\x03\x04")
        || bytes.starts_with(b"\x89PNG")
        || bytes.starts_with(b"\xff\xd8\xff")
        || bytes.starts_with(b"GIF87a")
        || bytes.starts_with(b"GIF89a")
        || bytes.starts_with(b"\x7fELF")
        || bytes.starts_with(b"MZ")
}

pub struct DeliveryParams<'a> {
    pub raw_ticket: &'a str,
    pub ticket_secret: &'a [u8],
    pub now_unix_secs: u64,
    pub correlation_id: String,
    pub max_object_bytes: u64,
    pub reauthz: &'a dyn ReauthzClient,
    pub object_store: &'a dyn ObjectStore,
}

pub async fn deliver_authorized_object(
    params: DeliveryParams<'_>,
) -> Result<DeliveredObject, DeliveryError> {
    // 1. Verify HMAC signature, schema, and expiry BEFORE any callback or disk I/O
    let ticket = verify_ticket(
        params.raw_ticket,
        params.ticket_secret,
        params.now_unix_secs,
    )
    .map_err(|err| match err {
        TicketError::Expired => {
            DeliveryError::simple(401, "TICKET_EXPIRED", "delivery ticket has expired")
        }
        _ => DeliveryError::simple(401, "INVALID_TICKET", "invalid delivery ticket"),
    })?;

    // 2. Live pre-delivery re-authorization against Control Plane
    let reauthz_req = ReauthzRequest {
        ticket_jti: ticket.jti.clone(),
        tenant_id: ticket.tenant_id.clone(),
        actor_id: ticket.actor_id.clone(),
        file_id: ticket.file_id.clone(),
        file_version: ticket.file_version.clone(),
        authz_epoch: ticket.authz_epoch.clone(),
        intent: ticket.intent,
        share_grant_id: ticket.share_grant_id.clone(),
        api_token_id: ticket.api_token_id.clone(),
        pinned_version_id: ticket.pinned_version_id.clone(),
        correlation_id: params.correlation_id.clone(),
    };

    let decision = params
        .reauthz
        .reauthorize(&reauthz_req)
        .await
        .map_err(|err| match err {
            ReauthzError::Denied {
                status,
                code,
                message,
            } => DeliveryError::simple(status, code, message),
            ReauthzError::Unavailable(_) => DeliveryError::simple(
                503,
                "REAUTHZ_UNAVAILABLE",
                "control plane re-authorization unavailable",
            ),
        })?;

    // Defense-in-depth binding check between ticket and Control Plane response
    if !decision.allowed
        || decision.tenant_id != ticket.tenant_id
        || decision.file_id != ticket.file_id
        || decision.file_version != ticket.file_version
        || decision.pinned_version_id != ticket.pinned_version_id
    {
        return Err(DeliveryError::simple(
            403,
            "REAUTHZ_BINDING_MISMATCH",
            "control plane decision does not match ticket binding",
        ));
    }

    // 3. Enforce tenant prefix binding and read object bytes from store with SHA-256 verification
    validate_tenant_object_key(&decision.tenant_id, &decision.object_key).map_err(|_| {
        DeliveryError::simple(
            400,
            "INVALID_OBJECT_KEY",
            "object key does not belong to tenant",
        )
    })?;

    let stored = params
        .object_store
        .read_object(&decision.object_key, params.max_object_bytes)
        .await
        .map_err(|err| match err {
            ObjectStoreError::NotFound => {
                DeliveryError::simple(404, "OBJECT_NOT_FOUND", "file object not found")
            }
            ObjectStoreError::TooLarge(_) => {
                DeliveryError::simple(413, "OBJECT_TOO_LARGE", "file object exceeds gateway limit")
            }
            ObjectStoreError::InvalidKey | ObjectStoreError::TenantMismatch => {
                DeliveryError::simple(400, "INVALID_OBJECT_KEY", "invalid object key")
            }
            ObjectStoreError::Cancelled => {
                DeliveryError::simple(504, "REQUEST_TIMEOUT", "object store read cancelled")
            }
            ObjectStoreError::AccessDenied | ObjectStoreError::Io(_) => {
                DeliveryError::simple(502, "OBJECT_STORE_ERROR", "object store read failed")
            }
        })?;

    let expected_sha = decision.expected_sha256.trim().to_ascii_lowercase();
    let sha_matches = stored.sha256_hex.len() == expected_sha.len()
        && bool::from(stored.sha256_hex.as_bytes().ct_eq(expected_sha.as_bytes()));
    if stored.size_bytes != decision.expected_size_bytes || !sha_matches {
        return Err(DeliveryError::simple(
            502,
            "INTEGRITY_MISMATCH",
            "stored object failed size or SHA-256 integrity verification",
        ));
    }

    let base_mime = decision
        .mime_type
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();

    // 4. In-process linear-time DLP inspection (`SEC-10` / `SEC-12`).
    // Never downgrade `required` to `advisory` and never return raw PII or uninspected bytes.
    let (dlp_outcome, dlp_match_count) = match decision.inspection_profile {
        InspectionProfile::NotRequired => (DlpOutcome::Uninspected, 0usize),
        profile => {
            let bytes_for_scan = stored.bytes.clone();
            let file_name = decision.file_name.clone();
            let tenant_id = decision.tenant_id.clone();
            let op_id = params.correlation_id.clone();
            let classification = decision.classification;
            let rules = decision.dlp_rules.clone();
            let mime_owned = base_mime.clone();
            let cancel = Arc::new(AtomicBool::new(false));
            let cancel_worker = Arc::clone(&cancel);

            if decision.dlp_rules.len() > files_content_engine_contracts::MAX_CUSTOM_RULES {
                return Err(DeliveryError::simple(
                    422,
                    "INSPECTION_REQUIRED_FAILED",
                    "DLP rule count exceeds gateway maximum",
                ));
            }
            let scan_res = tokio::task::spawn_blocking(move || {
                let text = if is_plain_text_mime(&mime_owned) {
                    if has_binary_or_document_magic_or_ext(&bytes_for_scan, &file_name) {
                        return Err(
                            "declared text MIME mismatches binary or document payload".to_string()
                        );
                    }
                    if profile == InspectionProfile::Required {
                        std::str::from_utf8(&bytes_for_scan)
                            .map(|s| s.to_string())
                            .map_err(|_| "invalid UTF-8 for required inspection".to_string())?
                    } else {
                        String::from_utf8_lossy(&bytes_for_scan).into_owned()
                    }
                } else if is_extractor_supported_mime(&mime_owned) {
                    let extracted = extract_text(
                        &bytes_for_scan,
                        &mime_owned,
                        &file_name,
                        DlpLimits::default().max_scan_bytes,
                        &ExtractLimits::default(),
                        Some(&cancel_worker),
                    )
                    .map_err(|e| format!("extract failed: {e}"))?;
                    if profile == InspectionProfile::Required && extracted.truncated {
                        return Err(
                            "extracted text truncated; refusing incomplete required inspection"
                                .to_string(),
                        );
                    }
                    extracted.excerpt
                } else {
                    return Err("unsupported format for DLP inspection".to_string());
                };

                let scan_req = DlpScanRequest {
                    schema_version: SCHEMA_VERSION,
                    tenant_id,
                    operation_id: op_id,
                    classification,
                    profile,
                    text,
                    rules,
                };
                scan_dlp(&scan_req, &DlpLimits::default(), Some(&cancel_worker))
                    .map_err(|e| format!("dlp scan failed: {e}"))
            })
            .await;

            cancel.store(true, Ordering::Relaxed);

            match scan_res {
                Ok(Ok(resp)) => {
                    let total_matches: usize = resp.findings.iter().map(|f| f.match_count).sum();
                    if resp.outcome == DlpOutcome::Blocked
                        || (profile == InspectionProfile::Required
                            && resp.outcome == DlpOutcome::Escalate)
                    {
                        return Err(DeliveryError {
                            status: 403,
                            code: "DLP_BLOCKED".to_string(),
                            message: "delivery blocked by data protection policy".to_string(),
                            dlp_outcome: Some(DlpOutcome::Blocked),
                            dlp_match_count: Some(total_matches),
                        });
                    }
                    (resp.outcome, total_matches)
                }
                Ok(Err(_)) | Err(_) => {
                    if profile == InspectionProfile::Required {
                        return Err(DeliveryError {
                            status: 422,
                            code: "INSPECTION_REQUIRED_FAILED".to_string(),
                            message: "required DLP inspection failed; refusing delivery"
                                .to_string(),
                            dlp_outcome: Some(DlpOutcome::Blocked),
                            dlp_match_count: None,
                        });
                    }
                    (DlpOutcome::Uninspected, 0usize)
                }
            }
        }
    };

    // 5. Server-side dynamic watermarking when required by policy/role
    let (final_bytes, watermarked) = if decision.watermark_required {
        let wm_text = decision
            .watermark_text
            .clone()
            .unwrap_or_else(|| format!("{} | {}", ticket.actor_email, decision.file_id));
        let raw = stored.bytes;
        let mime_owned = base_mime.clone();
        let wm_res = tokio::task::spawn_blocking(move || {
            apply_dynamic_watermark(&raw, &mime_owned, &wm_text)
        })
        .await
        .map_err(|_| DeliveryError::simple(500, "WATERMARK_FAILED", "watermark worker failed"))?;

        match wm_res {
            Ok(out) => (out, true),
            Err(WatermarkError::UnsupportedMediaType) => {
                return Err(DeliveryError::simple(
                    415,
                    "WATERMARK_UNSUPPORTED_MEDIA",
                    "media type does not support required dynamic watermarking",
                ));
            }
            Err(WatermarkError::EncryptedPdf) => {
                return Err(DeliveryError::simple(
                    422,
                    "WATERMARK_FAILED",
                    "encrypted PDF cannot be dynamically watermarked",
                ));
            }
            Err(WatermarkError::TooLarge) => {
                return Err(DeliveryError::simple(
                    413,
                    "OBJECT_TOO_LARGE",
                    "object exceeds watermark size limit",
                ));
            }
            Err(_) => {
                return Err(DeliveryError::simple(
                    422,
                    "WATERMARK_FAILED",
                    "failed to apply required dynamic watermark",
                ));
            }
        }
    } else {
        (stored.bytes, false)
    };

    let delivered_sha256 = hex_lower(&Sha256::digest(&final_bytes));

    Ok(DeliveredObject {
        bytes: final_bytes,
        file_name: decision.file_name,
        mime_type: decision.mime_type,
        intent: ticket.intent,
        source_sha256: stored.sha256_hex,
        delivered_sha256,
        dlp_outcome,
        dlp_match_count,
        watermarked,
    })
}
