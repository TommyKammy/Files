//! Pure versioned v1 contracts for `files-content-engine`.
//!
//! This crate intentionally has zero HTTP/Tokio/I/O dependencies (`ARC-03`).

use serde::{Deserialize, Serialize};
use thiserror::Error;

pub const SCHEMA_VERSION: u32 = 1;
pub const CONTRACT_VERSION: &str = "1";
pub const SERVICE_NAME: &str = "files-content-engine";

pub const MAX_ZIP_ENTRIES_LIMIT: usize = 10_000;
pub const MAX_CUSTOM_RULES: usize = 50;
pub const MAX_PATH_LEN: usize = 512;
pub const MAX_ARCHIVE_PATH_LEN: usize = 8192;
pub const MAX_CORRELATION_ID_LEN: usize = 128;
pub const MAX_ID_LEN: usize = 128;
pub const MAX_OBJECT_KEY_LEN: usize = 1024;
pub const MAX_CUSTOM_PATTERN_LEN: usize = 120;
pub const MAX_EXTRACT_OUTPUT_CHARS: usize = 1_000_000;

/// Data protection inspection profile (`SEC-10` / `SEC-12`).
///
/// Unknown variants are rejected during deserialization, and `Required`
/// must never be downgraded to `Advisory`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum InspectionProfile {
    NotRequired,
    Advisory,
    Required,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ClassificationLabel {
    Unset,
    Public,
    Internal,
    Confidential,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DlpPatternType {
    BuiltinCreditCard,
    BuiltinMynumber,
    BuiltinEmailBulk,
    CustomRegex,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DlpAction {
    Alert,
    EscalateConfidential,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DlpOutcome {
    Allow,
    Alert,
    Escalate,
    Blocked,
    Uninspected,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ZipCompressionMode {
    Store,
    Deflate,
}

/// Safe external/internal error envelope (`09_Contract_Profiles.md` §5).
/// Never includes stack traces or raw PII.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ApiErrorResponse {
    pub schema_version: u32,
    pub code: String,
    pub message: String,
    pub correlation_id: String,
}

impl ApiErrorResponse {
    pub fn new(
        code: impl Into<String>,
        message: impl Into<String>,
        correlation_id: impl Into<String>,
    ) -> Self {
        Self {
            schema_version: SCHEMA_VERSION,
            code: code.into(),
            message: message.into(),
            correlation_id: correlation_id.into(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EngineCapabilities {
    pub zip: bool,
    pub extract: bool,
    pub dlp: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EngineLimits {
    pub max_body_bytes: usize,
    pub request_timeout_ms: u64,
    pub max_concurrency: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HealthResponse {
    pub schema_version: u32,
    pub service: String,
    pub contract_version: String,
    pub status: String,
    pub capabilities: EngineCapabilities,
    pub limits: EngineLimits,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ZipEntrySpec {
    pub archive_path: String,
    pub size_bytes: u64,
    #[serde(default)]
    pub modified_at: Option<String>,
    #[serde(default)]
    pub payload_base64: Option<String>,
    #[serde(default)]
    pub object_key: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ZipBuildRequest {
    pub schema_version: u32,
    pub tenant_id: String,
    pub operation_id: String,
    pub compression: ZipCompressionMode,
    pub max_total_bytes: u64,
    pub entries: Vec<ZipEntrySpec>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ZipBuildResponse {
    pub schema_version: u32,
    pub operation_id: String,
    pub entry_count: usize,
    pub total_bytes: u64,
    pub archive_sha256: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ExtractTextRequest {
    pub schema_version: u32,
    pub tenant_id: String,
    pub operation_id: String,
    pub mime_type: String,
    pub file_name: String,
    pub max_output_chars: usize,
    #[serde(default)]
    pub payload_base64: Option<String>,
    #[serde(default)]
    pub object_key: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ExtractTextResponse {
    pub schema_version: u32,
    pub operation_id: String,
    pub extractor: String,
    pub char_count: usize,
    pub truncated: bool,
    pub input_sha256: String,
    pub excerpt: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DlpRuleSpec {
    pub rule_id: String,
    pub rule_name: String,
    pub pattern_type: DlpPatternType,
    #[serde(default)]
    pub custom_pattern: Option<String>,
    pub action: DlpAction,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DlpScanRequest {
    pub schema_version: u32,
    pub tenant_id: String,
    pub operation_id: String,
    pub classification: ClassificationLabel,
    pub profile: InspectionProfile,
    pub text: String,
    #[serde(default)]
    pub rules: Vec<DlpRuleSpec>,
}

/// Rule match evidence (`SEC-12`). Never persists or returns raw matched values.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DlpRuleMatchEvidence {
    pub rule_id: String,
    pub rule_name: String,
    pub pattern_type: DlpPatternType,
    pub action: DlpAction,
    pub match_count: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DlpScanResponse {
    pub schema_version: u32,
    pub operation_id: String,
    pub profile: InspectionProfile,
    pub outcome: DlpOutcome,
    pub input_sha256: String,
    pub matched: bool,
    pub findings: Vec<DlpRuleMatchEvidence>,
}

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum ValidationError {
    #[error("unsupported schemaVersion: expected {expected}, got {actual}")]
    UnsupportedSchemaVersion { expected: u32, actual: u32 },
    #[error("{field} must not be empty")]
    EmptyField { field: &'static str },
    #[error("{field} exceeds maximum length ({max})")]
    FieldTooLong { field: &'static str, max: usize },
    #[error("{field} contains forbidden control characters")]
    ControlCharacters { field: &'static str },
    #[error("{0}")]
    InvalidValue(String),
}

fn has_control_chars(value: &str) -> bool {
    value.chars().any(|c| c.is_control())
}

fn validate_identifier(
    field: &'static str,
    value: &str,
    max_len: usize,
) -> Result<(), ValidationError> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return Err(ValidationError::EmptyField { field });
    }
    if value.chars().count() > max_len {
        return Err(ValidationError::FieldTooLong {
            field,
            max: max_len,
        });
    }
    if has_control_chars(value) {
        return Err(ValidationError::ControlCharacters { field });
    }
    Ok(())
}

pub fn validate_archive_path(path: &str) -> Result<(), ValidationError> {
    if path.trim().is_empty() {
        return Err(ValidationError::EmptyField {
            field: "entries[].archivePath",
        });
    }
    if path.chars().count() > MAX_ARCHIVE_PATH_LEN {
        return Err(ValidationError::FieldTooLong {
            field: "entries[].archivePath",
            max: MAX_ARCHIVE_PATH_LEN,
        });
    }
    if has_control_chars(path) {
        return Err(ValidationError::ControlCharacters {
            field: "entries[].archivePath",
        });
    }
    if path.starts_with('/') || path.starts_with('\\') {
        return Err(ValidationError::InvalidValue(
            "entries[].archivePath must be relative".to_string(),
        ));
    }
    let bytes = path.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        return Err(ValidationError::InvalidValue(
            "entries[].archivePath must not include drive prefix".to_string(),
        ));
    }
    let normalized = path.replace('\\', "/");
    for seg in normalized.split('/') {
        if seg.is_empty() || seg == "." || seg == ".." {
            return Err(ValidationError::InvalidValue(
                "entries[].archivePath contains invalid traversal or empty segment".to_string(),
            ));
        }
    }
    Ok(())
}

impl ZipBuildRequest {
    pub fn validate(&self) -> Result<(), ValidationError> {
        if self.schema_version != SCHEMA_VERSION {
            return Err(ValidationError::UnsupportedSchemaVersion {
                expected: SCHEMA_VERSION,
                actual: self.schema_version,
            });
        }
        validate_identifier("tenantId", &self.tenant_id, MAX_ID_LEN)?;
        validate_identifier("operationId", &self.operation_id, MAX_ID_LEN)?;

        if self.max_total_bytes == 0 {
            return Err(ValidationError::InvalidValue(
                "maxTotalBytes must be positive".to_string(),
            ));
        }
        if self.entries.is_empty() {
            return Err(ValidationError::InvalidValue(
                "entries must not be empty".to_string(),
            ));
        }
        if self.entries.len() > MAX_ZIP_ENTRIES_LIMIT {
            return Err(ValidationError::InvalidValue(format!(
                "entries count exceeds maximum ({MAX_ZIP_ENTRIES_LIMIT})"
            )));
        }

        let mut declared_total: u64 = 0;
        for entry in &self.entries {
            validate_archive_path(&entry.archive_path)?;
            if let Some(ref modified) = entry.modified_at {
                validate_identifier("entries[].modifiedAt", modified, MAX_ID_LEN)?;
            }
            match (&entry.payload_base64, &entry.object_key) {
                (Some(b64), None) => {
                    if b64.is_empty() {
                        if entry.size_bytes != 0 {
                            return Err(ValidationError::EmptyField {
                                field: "entries[].payloadBase64",
                            });
                        }
                    } else if b64.trim().is_empty() {
                        return Err(ValidationError::EmptyField {
                            field: "entries[].payloadBase64",
                        });
                    }
                    if has_control_chars(b64) {
                        return Err(ValidationError::ControlCharacters {
                            field: "entries[].payloadBase64",
                        });
                    }
                }
                (None, Some(key)) => {
                    validate_identifier("entries[].objectKey", key, MAX_OBJECT_KEY_LEN)?;
                }
                (Some(_), Some(_)) => {
                    return Err(ValidationError::InvalidValue(
                        "entries[] must specify exactly one of payloadBase64 or objectKey, not both"
                            .to_string(),
                    ));
                }
                (None, None) => {
                    return Err(ValidationError::InvalidValue(
                        "entries[] requires one of payloadBase64 or objectKey".to_string(),
                    ));
                }
            }
            declared_total = declared_total
                .checked_add(entry.size_bytes)
                .ok_or_else(|| {
                    ValidationError::InvalidValue("declared entry sizes overflow u64".to_string())
                })?;
            if declared_total > self.max_total_bytes {
                return Err(ValidationError::InvalidValue(
                    "declared entry sizes exceed maxTotalBytes".to_string(),
                ));
            }
        }
        Ok(())
    }
}

impl ExtractTextRequest {
    pub fn validate(&self) -> Result<(), ValidationError> {
        if self.schema_version != SCHEMA_VERSION {
            return Err(ValidationError::UnsupportedSchemaVersion {
                expected: SCHEMA_VERSION,
                actual: self.schema_version,
            });
        }
        validate_identifier("tenantId", &self.tenant_id, MAX_ID_LEN)?;
        validate_identifier("operationId", &self.operation_id, MAX_ID_LEN)?;
        validate_identifier("mimeType", &self.mime_type, MAX_ID_LEN)?;
        validate_identifier("fileName", &self.file_name, MAX_PATH_LEN)?;

        if self.max_output_chars == 0 || self.max_output_chars > MAX_EXTRACT_OUTPUT_CHARS {
            return Err(ValidationError::InvalidValue(format!(
                "maxOutputChars must be between 1 and {MAX_EXTRACT_OUTPUT_CHARS}"
            )));
        }

        match (&self.payload_base64, &self.object_key) {
            (Some(b64), None) => {
                if b64.trim().is_empty() {
                    return Err(ValidationError::EmptyField {
                        field: "payloadBase64",
                    });
                }
                if has_control_chars(b64) {
                    return Err(ValidationError::ControlCharacters {
                        field: "payloadBase64",
                    });
                }
            }
            (None, Some(key)) => {
                validate_identifier("objectKey", key, MAX_OBJECT_KEY_LEN)?;
            }
            (Some(_), Some(_)) => {
                return Err(ValidationError::InvalidValue(
                    "specify exactly one of payloadBase64 or objectKey, not both".to_string(),
                ));
            }
            (None, None) => {
                return Err(ValidationError::InvalidValue(
                    "one of payloadBase64 or objectKey is required".to_string(),
                ));
            }
        }

        Ok(())
    }
}

impl DlpScanRequest {
    pub fn validate(&self) -> Result<(), ValidationError> {
        if self.schema_version != SCHEMA_VERSION {
            return Err(ValidationError::UnsupportedSchemaVersion {
                expected: SCHEMA_VERSION,
                actual: self.schema_version,
            });
        }
        validate_identifier("tenantId", &self.tenant_id, MAX_ID_LEN)?;
        validate_identifier("operationId", &self.operation_id, MAX_ID_LEN)?;

        if self.rules.len() > MAX_CUSTOM_RULES {
            return Err(ValidationError::InvalidValue(format!(
                "rules count exceeds maximum ({MAX_CUSTOM_RULES})"
            )));
        }

        for rule in &self.rules {
            validate_identifier("rules[].ruleId", &rule.rule_id, MAX_ID_LEN)?;
            validate_identifier("rules[].ruleName", &rule.rule_name, MAX_ID_LEN)?;
            match (rule.pattern_type, rule.custom_pattern.as_deref()) {
                (DlpPatternType::CustomRegex, Some(pat)) => {
                    if pat.is_empty() {
                        return Err(ValidationError::EmptyField {
                            field: "rules[].customPattern",
                        });
                    }
                    if pat.chars().count() > MAX_CUSTOM_PATTERN_LEN {
                        return Err(ValidationError::FieldTooLong {
                            field: "rules[].customPattern",
                            max: MAX_CUSTOM_PATTERN_LEN,
                        });
                    }
                }
                (DlpPatternType::CustomRegex, None) => {
                    return Err(ValidationError::InvalidValue(
                        "customPattern is required when patternType is custom_regex".to_string(),
                    ));
                }
                (_, Some(_)) => {
                    return Err(ValidationError::InvalidValue(
                        "customPattern is only allowed when patternType is custom_regex"
                            .to_string(),
                    ));
                }
                (_, None) => {}
            }
        }

        Ok(())
    }
}

/// Validates and normalizes an incoming correlation ID header.
/// Accepts ASCII `[A-Za-z0-9._-]` of length 1..=128.
pub fn sanitize_correlation_id(raw: Option<&str>) -> Option<String> {
    let candidate = raw?.trim();
    if candidate.is_empty() || candidate.len() > MAX_CORRELATION_ID_LEN {
        return None;
    }
    if candidate
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'_' || b == b'-')
    {
        Some(candidate.to_string())
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn valid_zip_request_json() -> serde_json::Value {
        serde_json::json!({
            "schemaVersion": 1,
            "tenantId": "tenant-1",
            "operationId": "op-1",
            "compression": "deflate",
            "maxTotalBytes": 1024,
            "entries": [
                {
                    "archivePath": "docs/readme.txt",
                    "objectKey": "tenants/tenant-1/files/f1",
                    "sizeBytes": 128
                }
            ]
        })
    }

    fn valid_extract_request_json() -> serde_json::Value {
        serde_json::json!({
            "schemaVersion": 1,
            "tenantId": "tenant-1",
            "operationId": "op-2",
            "mimeType": "text/plain",
            "fileName": "note.txt",
            "maxOutputChars": 3000,
            "payloadBase64": "aGVsbG8="
        })
    }

    fn valid_dlp_request_json() -> serde_json::Value {
        serde_json::json!({
            "schemaVersion": 1,
            "tenantId": "tenant-1",
            "operationId": "op-3",
            "classification": "confidential",
            "profile": "required",
            "text": "sample text",
            "rules": [
                {
                    "ruleId": "r1",
                    "ruleName": "Credit Card",
                    "patternType": "builtin_credit_card",
                    "action": "escalate_confidential"
                }
            ]
        })
    }

    #[test]
    fn rejects_unknown_fields_on_all_requests() {
        let mut zip = valid_zip_request_json();
        zip["unexpected"] = serde_json::json!(true);
        assert!(serde_json::from_value::<ZipBuildRequest>(zip).is_err());

        let mut ext = valid_extract_request_json();
        ext["extra"] = serde_json::json!("bad");
        assert!(serde_json::from_value::<ExtractTextRequest>(ext).is_err());

        let mut dlp = valid_dlp_request_json();
        dlp["bypass"] = serde_json::json!(true);
        assert!(serde_json::from_value::<DlpScanRequest>(dlp).is_err());
    }

    #[test]
    fn rejects_invalid_inspection_profile() {
        let mut dlp = valid_dlp_request_json();
        dlp["profile"] = serde_json::json!("optional-auto-downgrade");
        assert!(serde_json::from_value::<DlpScanRequest>(dlp).is_err());
    }

    #[test]
    fn validates_zip_request_rules() {
        let req: ZipBuildRequest = serde_json::from_value(valid_zip_request_json()).unwrap();
        assert!(req.validate().is_ok());

        let mut bad_ver = req.clone();
        bad_ver.schema_version = 2;
        assert!(matches!(
            bad_ver.validate(),
            Err(ValidationError::UnsupportedSchemaVersion { .. })
        ));

        let mut empty_entries = req.clone();
        empty_entries.entries.clear();
        assert!(empty_entries.validate().is_err());

        let mut traversal = req.clone();
        traversal.entries[0].archive_path = "../etc/passwd".to_string();
        assert!(traversal.validate().is_err());

        let mut abs_path = req.clone();
        abs_path.entries[0].archive_path = "/etc/passwd".to_string();
        assert!(abs_path.validate().is_err());

        let mut drive_path = req.clone();
        drive_path.entries[0].archive_path = "C:secret.txt".to_string();
        assert!(drive_path.validate().is_err());

        let mut drive_win = req.clone();
        drive_win.entries[0].archive_path = "C:\\evil.txt".to_string();
        assert!(drive_win.validate().is_err());

        let mut with_payload = req.clone();
        with_payload.entries[0].object_key = None;
        with_payload.entries[0].payload_base64 = Some("aGVsbG8=".to_string());
        assert!(with_payload.validate().is_ok());

        let mut both_sources = req.clone();
        both_sources.entries[0].payload_base64 = Some("aGVsbG8=".to_string());
        assert!(both_sources.validate().is_err());

        let mut neither_source = req.clone();
        neither_source.entries[0].object_key = None;
        assert!(neither_source.validate().is_err());

        let mut empty_file_ok = req.clone();
        empty_file_ok.entries[0].object_key = None;
        empty_file_ok.entries[0].size_bytes = 0;
        empty_file_ok.entries[0].payload_base64 = Some(String::new());
        assert!(empty_file_ok.validate().is_ok());

        let mut empty_b64_nonzero = req.clone();
        empty_b64_nonzero.entries[0].object_key = None;
        empty_b64_nonzero.entries[0].size_bytes = 5;
        empty_b64_nonzero.entries[0].payload_base64 = Some(String::new());
        assert!(empty_b64_nonzero.validate().is_err());

        let mut empty_b64 = req.clone();
        empty_b64.entries[0].object_key = None;
        empty_b64.entries[0].size_bytes = 0;
        empty_b64.entries[0].payload_base64 = Some("   ".to_string());
        assert!(empty_b64.validate().is_err());

        let mut exceeds_total = req.clone();
        exceeds_total.entries[0].size_bytes = 2048;
        assert!(exceeds_total.validate().is_err());

        let mut ctrl = req;
        ctrl.entries[0].archive_path = "a\x00b.txt".to_string();
        assert!(matches!(
            ctrl.validate(),
            Err(ValidationError::ControlCharacters { .. })
        ));
    }

    #[test]
    fn validates_extract_request_source_exclusivity() {
        let req: ExtractTextRequest = serde_json::from_value(valid_extract_request_json()).unwrap();
        assert!(req.validate().is_ok());

        let mut with_object_key = req.clone();
        with_object_key.payload_base64 = None;
        with_object_key.object_key = Some("tenants/tenant-1/files/f1".to_string());
        assert!(with_object_key.validate().is_ok());

        let mut both = req.clone();
        both.object_key = Some("obj/1".to_string());
        assert!(both.validate().is_err());

        let mut empty_b64_with_key = req.clone();
        empty_b64_with_key.payload_base64 = Some("   ".to_string());
        empty_b64_with_key.object_key = Some("obj/1".to_string());
        assert!(empty_b64_with_key.validate().is_err());

        let mut empty_b64 = req.clone();
        empty_b64.payload_base64 = Some("   ".to_string());
        assert!(empty_b64.validate().is_err());

        let mut empty_key = req.clone();
        empty_key.payload_base64 = None;
        empty_key.object_key = Some("   ".to_string());
        assert!(empty_key.validate().is_err());

        let mut neither = req;
        neither.payload_base64 = None;
        assert!(neither.validate().is_err());
    }

    #[test]
    fn validates_dlp_request_rules_and_bounds() {
        let req: DlpScanRequest = serde_json::from_value(valid_dlp_request_json()).unwrap();
        assert!(req.validate().is_ok());

        let mut missing_custom = req.clone();
        missing_custom.rules[0].pattern_type = DlpPatternType::CustomRegex;
        assert!(missing_custom.validate().is_err());

        let mut extra_custom = req.clone();
        extra_custom.rules[0].custom_pattern = Some("abc".to_string());
        assert!(extra_custom.validate().is_err());

        let mut too_many_rules = req;
        let base_rule = too_many_rules.rules[0].clone();
        too_many_rules.rules = vec![base_rule; MAX_CUSTOM_RULES + 1];
        assert!(too_many_rules.validate().is_err());
    }

    #[test]
    fn dlp_scan_response_contains_no_raw_match_value_field() {
        let resp = DlpScanResponse {
            schema_version: SCHEMA_VERSION,
            operation_id: "op-3".to_string(),
            profile: InspectionProfile::Required,
            outcome: DlpOutcome::Alert,
            input_sha256: "0".repeat(64),
            matched: true,
            findings: vec![DlpRuleMatchEvidence {
                rule_id: "r1".to_string(),
                rule_name: "Credit Card".to_string(),
                pattern_type: DlpPatternType::BuiltinCreditCard,
                action: DlpAction::Alert,
                match_count: 2,
            }],
        };
        let serialized = serde_json::to_value(&resp).unwrap();
        let finding = serialized["findings"][0].as_object().unwrap();
        assert!(!finding.contains_key("matchedText"));
        assert!(!finding.contains_key("rawValue"));
        assert!(!finding.contains_key("value"));
        assert_eq!(finding.len(), 5);
    }

    #[test]
    fn sanitizes_correlation_ids() {
        assert_eq!(
            sanitize_correlation_id(Some(" req-123_abc.def ")),
            Some("req-123_abc.def".to_string())
        );
        assert_eq!(sanitize_correlation_id(None), None);
        assert_eq!(sanitize_correlation_id(Some("   ")), None);
        assert_eq!(sanitize_correlation_id(Some("bad\nheader")), None);
        assert_eq!(sanitize_correlation_id(Some("bad space")), None);
        let too_long = "a".repeat(MAX_CORRELATION_ID_LEN + 1);
        assert_eq!(sanitize_correlation_id(Some(&too_long)), None);
    }

    #[test]
    fn counts_unicode_characters_for_schema_length_bounds() {
        // 50 Japanese chars = 150 UTF-8 bytes (> MAX_ID_LEN bytes, <= MAX_ID_LEN chars)
        let mut dlp: DlpScanRequest = serde_json::from_value(valid_dlp_request_json()).unwrap();
        dlp.rules[0].rule_name = "機密検知ルール".repeat(8) + "あいう"; // 51 chars, 153 bytes
        assert!(dlp.validate().is_ok());

        dlp.rules[0].rule_name = "あ".repeat(MAX_ID_LEN);
        assert!(dlp.validate().is_ok());
        dlp.rules[0].rule_name = "あ".repeat(MAX_ID_LEN + 1);
        assert!(matches!(
            dlp.validate(),
            Err(ValidationError::FieldTooLong {
                field: "rules[].ruleName",
                max: MAX_ID_LEN
            })
        ));

        let mut ext: ExtractTextRequest =
            serde_json::from_value(valid_extract_request_json()).unwrap();
        ext.file_name = "書".repeat(MAX_PATH_LEN);
        assert!(ext.validate().is_ok());
        ext.file_name = "書".repeat(MAX_PATH_LEN + 1);
        assert!(matches!(
            ext.validate(),
            Err(ValidationError::FieldTooLong {
                field: "fileName",
                max: MAX_PATH_LEN
            })
        ));

        let mut zip: ZipBuildRequest = serde_json::from_value(valid_zip_request_json()).unwrap();
        zip.entries[0].archive_path = "書".repeat(MAX_ARCHIVE_PATH_LEN);
        zip.entries[0].object_key = Some("鍵".repeat(MAX_OBJECT_KEY_LEN));
        assert!(zip.validate().is_ok());

        zip.entries[0].archive_path = "書".repeat(MAX_ARCHIVE_PATH_LEN + 1);
        assert!(matches!(
            zip.validate(),
            Err(ValidationError::FieldTooLong {
                field: "entries[].archivePath",
                max: MAX_ARCHIVE_PATH_LEN
            })
        ));

        zip.entries[0].archive_path = "docs/ok.txt".to_string();
        zip.entries[0].object_key = Some("鍵".repeat(MAX_OBJECT_KEY_LEN + 1));
        assert!(matches!(
            zip.validate(),
            Err(ValidationError::FieldTooLong {
                field: "entries[].objectKey",
                max: MAX_OBJECT_KEY_LEN
            })
        ));
    }
}
