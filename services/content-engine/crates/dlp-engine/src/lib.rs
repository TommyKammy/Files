//! Linear-time deterministic DLP / PII scanner (`SEC-10` / `SEC-12`)
//! without HTTP/Tokio dependencies (`ARC-03`).

use files_content_engine_contracts::{
    DlpAction, DlpOutcome, DlpPatternType, DlpRuleMatchEvidence, DlpScanRequest, DlpScanResponse,
    InspectionProfile, SCHEMA_VERSION,
};
use regex::{Regex, RegexBuilder};
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::LazyLock;
use thiserror::Error;

static CREDIT_CARD_RUN_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\d(?:[ -]?\d)*").expect("valid builtin credit card run regex"));
static MYNUMBER_CANDIDATE_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\d{4}[ -]?\d{4}[ -]?\d{4}").expect("valid builtin mynumber regex")
});
static EMAIL_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9-]{1,63}(?:\.[A-Za-z0-9-]{1,63}){1,5}")
        .expect("valid builtin email regex")
});

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DlpLimits {
    pub max_scan_bytes: usize,
    pub max_regex_size_bytes: usize,
    pub max_matches_per_rule: usize,
    pub email_bulk_threshold: usize,
}

impl Default for DlpLimits {
    fn default() -> Self {
        Self {
            max_scan_bytes: 4 * 1024 * 1024,
            max_regex_size_bytes: 256 * 1024,
            max_matches_per_rule: 1000,
            email_bulk_threshold: 5,
        }
    }
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum DlpError {
    #[error("DLP scan limit exceeded: {0}")]
    LimitExceeded(String),
    #[error("invalid custom regex in rule '{rule_id}': {message}")]
    InvalidRulePattern { rule_id: String, message: String },
    #[error("DLP scan cancelled")]
    Cancelled,
}

fn check_cancelled(cancel: Option<&AtomicBool>) -> Result<(), DlpError> {
    if cancel.is_some_and(|flag| flag.load(Ordering::Relaxed)) {
        return Err(DlpError::Cancelled);
    }
    Ok(())
}

pub fn luhn_valid(digits: &[u8]) -> bool {
    if !(13..=19).contains(&digits.len()) || !digits.iter().all(|b| b.is_ascii_digit()) {
        return false;
    }
    let mut sum = 0u32;
    let mut double = false;
    for &b in digits.iter().rev() {
        let mut d = (b - b'0') as u32;
        if double {
            d *= 2;
            if d > 9 {
                d -= 9;
            }
        }
        sum += d;
        double = !double;
    }
    sum % 10 == 0
}

/// Japanese Individual Number (My Number) Mod-11 check digit validation.
pub fn my_number_valid(digits: &[u8]) -> bool {
    if digits.len() != 12 || !digits.iter().all(|b| b.is_ascii_digit()) {
        return false;
    }
    let check = (digits[11] - b'0') as u32;
    let mut sum = 0u32;
    for n in 1..=11_usize {
        let p = (digits[11 - n] - b'0') as u32;
        let q = if n <= 6 { n as u32 + 1 } else { n as u32 - 5 };
        sum += p * q;
    }
    let rem = sum % 11;
    let expected = if rem <= 1 { 0 } else { 11 - rem };
    check == expected
}

fn scan_credit_cards(text: &str, max_matches: usize) -> usize {
    let mut count = 0usize;

    for m in CREDIT_CARD_RUN_RE.find_iter(text) {
        let run = m.as_str().as_bytes();
        // Collect contiguous digit groups inside this run; boundaries between groups
        // are spaces/hyphens, so a valid 13..=19 digit card must start at the start
        // of a group and end at the end of a group (never splitting inside a group).
        let mut groups: Vec<(usize, usize)> = Vec::new();
        let mut i = 0usize;
        while i < run.len() {
            if run[i].is_ascii_digit() {
                let g_start = i;
                while i < run.len() && run[i].is_ascii_digit() {
                    i += 1;
                }
                groups.push((g_start, i));
            } else {
                i += 1;
            }
        }

        let mut g_idx = 0usize;
        while g_idx < groups.len() && count < max_matches {
            let mut total_digits = 0usize;
            let mut end_candidates: Vec<usize> = Vec::new();

            for (end_g, &(gs, ge)) in groups.iter().enumerate().skip(g_idx) {
                total_digits += ge - gs;
                if (13..=19).contains(&total_digits) {
                    end_candidates.push(end_g);
                } else if total_digits > 19 {
                    break;
                }
            }

            let mut matched_end: Option<usize> = None;
            for &end_g in end_candidates.iter().rev() {
                let slice = &run[groups[g_idx].0..groups[end_g].1];
                let digits: Vec<u8> = slice
                    .iter()
                    .copied()
                    .filter(|b| b.is_ascii_digit())
                    .collect();
                if luhn_valid(&digits) {
                    matched_end = Some(end_g);
                    break;
                }
            }

            if let Some(end_g) = matched_end {
                count += 1;
                g_idx = end_g + 1;
            } else {
                g_idx += 1;
            }
        }

        if count >= max_matches {
            break;
        }
    }
    count
}

fn is_sep(b: u8) -> bool {
    b == b' ' || b == b'-'
}

fn scan_my_numbers(text: &str, max_matches: usize) -> usize {
    let bytes = text.as_bytes();
    let mut count = 0usize;

    for m in MYNUMBER_CANDIDATE_RE.find_iter(text) {
        let start = m.start();
        let end = m.end();
        if start > 0 && bytes[start - 1].is_ascii_digit() {
            continue;
        }
        if start >= 2 && is_sep(bytes[start - 1]) && bytes[start - 2].is_ascii_digit() {
            continue;
        }
        if end < bytes.len() && bytes[end].is_ascii_digit() {
            continue;
        }
        if end + 1 < bytes.len() && is_sep(bytes[end]) && bytes[end + 1].is_ascii_digit() {
            continue;
        }

        let digits: Vec<u8> = m.as_str().bytes().filter(|b| b.is_ascii_digit()).collect();
        if my_number_valid(&digits) {
            count += 1;
            if count >= max_matches {
                break;
            }
        }
    }
    count
}

fn scan_distinct_emails(text: &str) -> usize {
    let mut seen = HashSet::new();
    for m in EMAIL_RE.find_iter(text) {
        seen.insert(m.as_str().to_ascii_lowercase());
    }
    seen.len()
}

fn scan_custom_regex(
    rule_id: &str,
    pattern: &str,
    text: &str,
    limits: &DlpLimits,
    cancel: Option<&AtomicBool>,
) -> Result<usize, DlpError> {
    let re = RegexBuilder::new(pattern)
        .size_limit(limits.max_regex_size_bytes)
        .dfa_size_limit(limits.max_regex_size_bytes)
        .build()
        .map_err(|err| {
            let message = match err {
                regex::Error::Syntax(_) => "invalid custom regex syntax",
                regex::Error::CompiledTooBig(_) => "custom regex exceeds compiled size limit",
                _ => "invalid custom regex pattern",
            };
            DlpError::InvalidRulePattern {
                rule_id: rule_id.to_string(),
                message: message.to_string(),
            }
        })?;

    if re.is_match("") {
        return Err(DlpError::InvalidRulePattern {
            rule_id: rule_id.to_string(),
            message: "custom regex must not match empty string".to_string(),
        });
    }

    let mut count = 0usize;
    for m in re.find_iter(text) {
        check_cancelled(cancel)?;
        if m.as_str().is_empty() {
            return Err(DlpError::InvalidRulePattern {
                rule_id: rule_id.to_string(),
                message: "custom regex must not produce zero-length matches".to_string(),
            });
        }
        count += 1;
        if count >= limits.max_matches_per_rule {
            break;
        }
    }
    Ok(count)
}

pub fn scan_dlp(
    req: &DlpScanRequest,
    limits: &DlpLimits,
    cancel: Option<&AtomicBool>,
) -> Result<DlpScanResponse, DlpError> {
    check_cancelled(cancel)?;
    let input_sha256 = hex_lower(&Sha256::digest(req.text.as_bytes()));

    if req.profile == InspectionProfile::NotRequired {
        return Ok(DlpScanResponse {
            schema_version: SCHEMA_VERSION,
            operation_id: req.operation_id.clone(),
            profile: req.profile,
            outcome: DlpOutcome::Uninspected,
            input_sha256,
            matched: false,
            findings: Vec::new(),
        });
    }

    if req.text.len() > limits.max_scan_bytes {
        return Err(DlpError::LimitExceeded(format!(
            "text exceeds max_scan_bytes ({})",
            limits.max_scan_bytes
        )));
    }

    let mut findings = Vec::new();
    let mut escalate = false;

    for rule in &req.rules {
        check_cancelled(cancel)?;
        let match_count = match rule.pattern_type {
            DlpPatternType::BuiltinCreditCard => {
                scan_credit_cards(&req.text, limits.max_matches_per_rule)
            }
            DlpPatternType::BuiltinMynumber => {
                scan_my_numbers(&req.text, limits.max_matches_per_rule)
            }
            DlpPatternType::BuiltinEmailBulk => {
                let distinct = scan_distinct_emails(&req.text);
                if distinct >= limits.email_bulk_threshold {
                    distinct
                } else {
                    0
                }
            }
            DlpPatternType::CustomRegex => {
                let pat =
                    rule.custom_pattern
                        .as_deref()
                        .ok_or_else(|| DlpError::InvalidRulePattern {
                            rule_id: rule.rule_id.clone(),
                            message: "missing customPattern".to_string(),
                        })?;
                scan_custom_regex(&rule.rule_id, pat, &req.text, limits, cancel)?
            }
        };

        if match_count > 0 {
            if rule.action == DlpAction::EscalateConfidential {
                escalate = true;
            }
            findings.push(DlpRuleMatchEvidence {
                rule_id: rule.rule_id.clone(),
                rule_name: rule.rule_name.clone(),
                pattern_type: rule.pattern_type,
                action: rule.action,
                match_count,
            });
        }
    }

    let matched = !findings.is_empty();
    let outcome = if !matched {
        DlpOutcome::Allow
    } else if escalate {
        DlpOutcome::Escalate
    } else {
        DlpOutcome::Alert
    };

    Ok(DlpScanResponse {
        schema_version: SCHEMA_VERSION,
        operation_id: req.operation_id.clone(),
        profile: req.profile,
        outcome,
        input_sha256,
        matched,
        findings,
    })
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

#[cfg(test)]
mod tests {
    use super::*;
    use files_content_engine_contracts::{ClassificationLabel, DlpRuleSpec};
    use std::time::Instant;

    fn make_req(profile: InspectionProfile, text: &str, rules: Vec<DlpRuleSpec>) -> DlpScanRequest {
        DlpScanRequest {
            schema_version: SCHEMA_VERSION,
            tenant_id: "tenant-1".to_string(),
            operation_id: "op-dlp-test".to_string(),
            classification: ClassificationLabel::Confidential,
            profile,
            text: text.to_string(),
            rules,
        }
    }

    #[test]
    fn validates_luhn_and_mynumber_with_boundary_checks() {
        // Test credit card (standard Luhn-valid synthetic PAN: 4111111111111111)
        assert!(luhn_valid(b"4111111111111111"));
        assert!(!luhn_valid(b"4111111111111112"));

        // Construct valid 12-digit My Number (first 11 digits = 12345678901 -> check digit)
        let mut my_digits = *b"123456789010";
        for check in b'0'..=b'9' {
            my_digits[11] = check;
            if my_number_valid(&my_digits) {
                break;
            }
        }
        assert!(my_number_valid(&my_digits));
        let valid_my_str = format!(
            "{}-{}-{}",
            std::str::from_utf8(&my_digits[0..4]).unwrap(),
            std::str::from_utf8(&my_digits[4..8]).unwrap(),
            std::str::from_utf8(&my_digits[8..12]).unwrap()
        );

        let text = format!(
            "Card: 4111-1111-1111-1111 BadCard: 4111-1111-1111-1112 TooLong: 94111111111111111111 AdjacentCards: 4111111111111111 4111111111111111 GroupedCards: 4111 1111 1111 1111 4111 1111 1111 1111 MyNum: {valid_my_str} Adjacent: 1-{valid_my_str}"
        );
        let req = make_req(
            InspectionProfile::Required,
            &text,
            vec![
                DlpRuleSpec {
                    rule_id: "cc".to_string(),
                    rule_name: "CC".to_string(),
                    pattern_type: DlpPatternType::BuiltinCreditCard,
                    custom_pattern: None,
                    action: DlpAction::Alert,
                },
                DlpRuleSpec {
                    rule_id: "mn".to_string(),
                    rule_name: "MyNumber".to_string(),
                    pattern_type: DlpPatternType::BuiltinMynumber,
                    custom_pattern: None,
                    action: DlpAction::EscalateConfidential,
                },
            ],
        );

        let resp = scan_dlp(&req, &DlpLimits::default(), None).unwrap();
        assert!(resp.matched);
        assert_eq!(resp.outcome, DlpOutcome::Escalate);
        assert_eq!(resp.findings.len(), 2);
        assert_eq!(resp.findings[0].match_count, 5);
        assert_eq!(resp.findings[1].match_count, 1);

        // Verify raw PII values never appear in serialized response JSON
        let json = serde_json::to_string(&resp).unwrap();
        assert!(!json.contains("4111"));
        assert!(!json.contains(&valid_my_str));
    }

    #[test]
    fn enforces_bulk_email_threshold_and_deduplication() {
        let rules = vec![DlpRuleSpec {
            rule_id: "eb".to_string(),
            rule_name: "Emails".to_string(),
            pattern_type: DlpPatternType::BuiltinEmailBulk,
            custom_pattern: None,
            action: DlpAction::Alert,
        }];

        // 4 distinct emails (with duplicates in mixed case) -> below threshold 5
        let under = "a@ex.com A@EX.COM b@ex.com c@ex.com d@ex.com";
        let resp_under = scan_dlp(
            &make_req(InspectionProfile::Advisory, under, rules.clone()),
            &DlpLimits::default(),
            None,
        )
        .unwrap();
        assert!(!resp_under.matched);
        assert_eq!(resp_under.outcome, DlpOutcome::Allow);

        // 5 distinct emails -> matched
        let over = "a@ex.com b@ex.com c@ex.com d@ex.com e@ex.com a@ex.com";
        let resp_over = scan_dlp(
            &make_req(InspectionProfile::Advisory, over, rules),
            &DlpLimits::default(),
            None,
        )
        .unwrap();
        assert!(resp_over.matched);
        assert_eq!(resp_over.outcome, DlpOutcome::Alert);
        assert_eq!(resp_over.findings[0].match_count, 5);
    }

    #[test]
    fn custom_regex_is_linear_time_against_redos_and_rejects_invalid_patterns() {
        let adversarial = format!("{}!", "a".repeat(100_000));
        for pat in ["^(a+)+$", "^(a|aa)+$"] {
            let req = make_req(
                InspectionProfile::Required,
                &adversarial,
                vec![DlpRuleSpec {
                    rule_id: "redos".to_string(),
                    rule_name: "ReDoS test".to_string(),
                    pattern_type: DlpPatternType::CustomRegex,
                    custom_pattern: Some(pat.to_string()),
                    action: DlpAction::Alert,
                }],
            );
            let start = Instant::now();
            let resp = scan_dlp(&req, &DlpLimits::default(), None).unwrap();
            let elapsed = start.elapsed();
            assert!(!resp.matched);
            assert!(
                elapsed.as_millis() < 200,
                "Rust regex must finish adversarial input in <200ms (took {:?})",
                elapsed
            );
        }

        // Lookaround / invalid syntax / zero-length matches must fail closed in linear time
        // without echoing raw regex syntax/literals into error messages
        for bad_pat in ["(?=secret)abc", "(unclosed", "(4111-1111-1111-1111"] {
            let req = make_req(
                InspectionProfile::Required,
                "secret abc",
                vec![DlpRuleSpec {
                    rule_id: "bad-rule".to_string(),
                    rule_name: "Bad".to_string(),
                    pattern_type: DlpPatternType::CustomRegex,
                    custom_pattern: Some(bad_pat.to_string()),
                    action: DlpAction::Alert,
                }],
            );
            let res = scan_dlp(&req, &DlpLimits::default(), None);
            assert!(matches!(res, Err(DlpError::InvalidRulePattern { .. })));
            let msg = res.unwrap_err().to_string();
            assert!(
                !msg.contains("4111") && !msg.contains("secret") && !msg.contains("(unclosed"),
                "error message must not echo raw custom pattern: {msg}"
            );
        }

        let zero_len_cases = [
            ("a.*b|", "a".repeat(100_000)),
            (r"a.*b|\b", "a ".repeat(50_000)),
        ];
        for (bad_pat, input_text) in zero_len_cases {
            let req = make_req(
                InspectionProfile::Required,
                &input_text,
                vec![DlpRuleSpec {
                    rule_id: "zero-len-rule".to_string(),
                    rule_name: "ZeroLen".to_string(),
                    pattern_type: DlpPatternType::CustomRegex,
                    custom_pattern: Some(bad_pat.to_string()),
                    action: DlpAction::Alert,
                }],
            );
            let start = Instant::now();
            let err = scan_dlp(&req, &DlpLimits::default(), None);
            let elapsed = start.elapsed();
            assert!(matches!(err, Err(DlpError::InvalidRulePattern { .. })));
            assert!(
                elapsed.as_millis() < 200,
                "zero-length regex rejection must finish in <200ms (took {:?})",
                elapsed
            );
        }
    }

    #[test]
    fn respects_inspection_profiles_and_never_downgrades_required() {
        let rules = vec![DlpRuleSpec {
            rule_id: "cc".to_string(),
            rule_name: "CC".to_string(),
            pattern_type: DlpPatternType::BuiltinCreditCard,
            custom_pattern: None,
            action: DlpAction::Alert,
        }];

        // NotRequired returns Uninspected without scanning
        let resp_nr = scan_dlp(
            &make_req(
                InspectionProfile::NotRequired,
                "4111-1111-1111-1111",
                rules.clone(),
            ),
            &DlpLimits::default(),
            None,
        )
        .unwrap();
        assert_eq!(resp_nr.outcome, DlpOutcome::Uninspected);
        assert!(!resp_nr.matched);

        // Required over max_scan_bytes fails closed (never truncates or downgrades)
        let oversized = "x".repeat(64);
        let tiny_limits = DlpLimits {
            max_scan_bytes: 32,
            ..DlpLimits::default()
        };
        assert!(matches!(
            scan_dlp(
                &make_req(InspectionProfile::Required, &oversized, rules),
                &tiny_limits,
                None
            ),
            Err(DlpError::LimitExceeded(_))
        ));
    }

    #[test]
    fn scans_400k_japanese_chars_over_1mib_utf8() {
        let mut jp_text = "日本語機密仕様テキスト".repeat(40_000);
        assert!(jp_text.chars().count() >= 400_000);
        assert!(jp_text.len() > 1024 * 1024);
        assert!(jp_text.len() < 4 * 1024 * 1024);
        jp_text.push_str(" カード番号 4111-1111-1111-1111");

        let resp = scan_dlp(
            &make_req(
                InspectionProfile::Required,
                &jp_text,
                vec![DlpRuleSpec {
                    rule_id: "cc-jp".to_string(),
                    rule_name: "CC".to_string(),
                    pattern_type: DlpPatternType::BuiltinCreditCard,
                    custom_pattern: None,
                    action: DlpAction::EscalateConfidential,
                }],
            ),
            &DlpLimits::default(),
            None,
        )
        .expect("400k Japanese chars (~1.2 MiB UTF-8) must scan within 4 MiB default limit");
        assert!(resp.matched);
        assert_eq!(resp.outcome, DlpOutcome::Escalate);
        assert_eq!(resp.findings[0].match_count, 1);
    }
}
