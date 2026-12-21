//! Pure-Rust AWS Signature Version 4 (`AWS4-HMAC-SHA256`) signer over `sha2::Sha256`.

use crate::hex_lower;
use sha2::{Digest, Sha256};

pub const EMPTY_PAYLOAD_SHA256: &str =
    "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedS3Headers {
    pub amz_date: String,
    pub content_sha256: String,
    pub authorization: String,
    pub security_token: Option<String>,
}

/// RFC 2104 HMAC-SHA256 over `sha2::Sha256`.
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

pub fn sha256_hex(data: &[u8]) -> String {
    hex_lower(&Sha256::digest(data))
}

/// Converts Unix timestamp seconds into `(YYYYMMDDTHHMMSSZ, YYYYMMDD)` UTC
/// using Howard Hinnant's exact `civil_from_days` algorithm.
pub fn format_amz_date(unix_secs: u64) -> (String, String) {
    let days = (unix_secs / 86_400) as i64;
    let secs_of_day = unix_secs % 86_400;
    let hour = secs_of_day / 3_600;
    let minute = (secs_of_day % 3_600) / 60;
    let second = secs_of_day % 60;

    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let mut y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    if m <= 2 {
        y += 1;
    }

    let date_stamp = format!("{y:04}{m:02}{d:02}");
    let amz_date = format!("{date_stamp}T{hour:02}{minute:02}{second:02}Z");
    (amz_date, date_stamp)
}

/// AWS SigV4 RFC 3986 URI encoding. Unreserved: `A-Z a-z 0-9 - _ . ~`.
pub fn uri_encode(input: &str, encode_slash: bool) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(input.len());
    for &b in input.as_bytes() {
        let is_unreserved =
            b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'.' || b == b'~';
        if is_unreserved || (!encode_slash && b == b'/') {
            out.push(b as char);
        } else {
            out.push('%');
            out.push(HEX[(b >> 4) as usize] as char);
            out.push(HEX[(b & 0x0f) as usize] as char);
        }
    }
    out
}

pub fn canonical_query_string(params: &[(&str, &str)]) -> String {
    let mut encoded: Vec<(String, String)> = params
        .iter()
        .map(|(k, v)| (uri_encode(k, true), uri_encode(v, true)))
        .collect();
    encoded.sort();
    encoded
        .into_iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join("&")
}

pub struct SignS3Params<'a> {
    pub method: &'a str,
    pub canonical_uri: &'a str,
    pub query: &'a [(&'a str, &'a str)],
    pub host_header: &'a str,
    pub range_header: Option<&'a str>,
    pub region: &'a str,
    pub access_key_id: &'a str,
    pub secret_access_key: &'a str,
    pub session_token: Option<&'a str>,
    pub payload_sha256: &'a str,
    pub unix_secs: u64,
}

fn trim_all_header_value(value: &str) -> String {
    value.split_whitespace().collect::<Vec<_>>().join(" ")
}

pub fn sign_s3_request(params: &SignS3Params<'_>) -> SignedS3Headers {
    let (amz_date, date_stamp) = format_amz_date(params.unix_secs);
    let canonical_query = canonical_query_string(params.query);
    let normalized_token = params
        .session_token
        .map(trim_all_header_value)
        .filter(|s| !s.is_empty());

    let mut headers: Vec<(&str, String)> = vec![
        ("host", trim_all_header_value(params.host_header)),
        ("x-amz-content-sha256", params.payload_sha256.to_string()),
        ("x-amz-date", amz_date.clone()),
    ];
    if let Some(range) = params.range_header {
        headers.push(("range", trim_all_header_value(range)));
    }
    if let Some(ref token) = normalized_token {
        headers.push(("x-amz-security-token", token.clone()));
    }
    headers.sort_by(|a, b| a.0.cmp(b.0));

    let canonical_headers: String = headers.iter().map(|(k, v)| format!("{k}:{v}\n")).collect();
    let signed_headers: String = headers
        .iter()
        .map(|(k, _)| *k)
        .collect::<Vec<_>>()
        .join(";");

    let canonical_request = format!(
        "{}\n{}\n{}\n{}\n{}\n{}",
        params.method,
        params.canonical_uri,
        canonical_query,
        canonical_headers,
        signed_headers,
        params.payload_sha256,
    );

    let scope = format!("{date_stamp}/{}/s3/aws4_request", params.region);
    let string_to_sign = format!(
        "AWS4-HMAC-SHA256\n{amz_date}\n{scope}\n{}",
        sha256_hex(canonical_request.as_bytes()),
    );

    let k_secret = format!("AWS4{}", params.secret_access_key);
    let k_date = hmac_sha256(k_secret.as_bytes(), date_stamp.as_bytes());
    let k_region = hmac_sha256(&k_date, params.region.as_bytes());
    let k_service = hmac_sha256(&k_region, b"s3");
    let k_signing = hmac_sha256(&k_service, b"aws4_request");
    let signature = hex_lower(&hmac_sha256(&k_signing, string_to_sign.as_bytes()));

    let authorization = format!(
        "AWS4-HMAC-SHA256 Credential={}/{scope}, SignedHeaders={signed_headers}, Signature={signature}",
        params.access_key_id
    );

    SignedS3Headers {
        amz_date,
        content_sha256: params.payload_sha256.to_string(),
        authorization,
        security_token: normalized_token,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_amz_dates_accurately_including_leap_years() {
        assert_eq!(
            format_amz_date(0),
            ("19700101T000000Z".to_string(), "19700101".to_string())
        );
        // 2000-02-29T12:34:56Z
        assert_eq!(
            format_amz_date(951_827_696),
            ("20000229T123456Z".to_string(), "20000229".to_string())
        );
        // 2013-05-24T00:00:00Z (AWS SigV4 docs example)
        assert_eq!(
            format_amz_date(1_369_353_600),
            ("20130524T000000Z".to_string(), "20130524".to_string())
        );
        // 2024-02-29T23:59:59Z
        assert_eq!(
            format_amz_date(1_709_251_199),
            ("20240229T235959Z".to_string(), "20240229".to_string())
        );
        // 2026-12-19T00:00:00Z
        assert_eq!(
            format_amz_date(1_797_638_400),
            ("20261219T000000Z".to_string(), "20261219".to_string())
        );
    }

    #[test]
    fn matches_aws_sigv4_get_object_test_vector() {
        // Official AWS S3 SigV4 GET Object example (us-east-1, 2013-05-24T00:00:00Z)
        let signed = sign_s3_request(&SignS3Params {
            method: "GET",
            canonical_uri: "/test.txt",
            query: &[],
            host_header: "examplebucket.s3.amazonaws.com",
            range_header: Some("bytes=0-9"),
            region: "us-east-1",
            access_key_id: "AKIAIOSFODNN7EXAMPLE",
            secret_access_key: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
            session_token: None,
            payload_sha256: EMPTY_PAYLOAD_SHA256,
            unix_secs: 1_369_353_600,
        });

        assert_eq!(signed.amz_date, "20130524T000000Z");
        assert_eq!(
            signed.authorization,
            "AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20130524/us-east-1/s3/aws4_request, SignedHeaders=host;range;x-amz-content-sha256;x-amz-date, Signature=f0e8bdb87c964420e857bd35b5d6ed310bd44f0170aba48dd91039c6036bdb41"
        );
    }

    #[test]
    fn uri_encodes_utf8_and_reserved_chars() {
        assert_eq!(
            uri_encode("tenants/t1/設計書/a b+c.txt", false),
            "tenants/t1/%E8%A8%AD%E8%A8%88%E6%9B%B8/a%20b%2Bc.txt"
        );
        assert_eq!(uri_encode("a/b", true), "a%2Fb");
    }
}
