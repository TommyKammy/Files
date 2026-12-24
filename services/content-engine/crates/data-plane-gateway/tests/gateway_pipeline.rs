use axum::body::Body;
use axum::http::{header, Request, StatusCode};
use files_content_engine_contracts::{
    ClassificationLabel, DlpAction, DlpPatternType, DlpRuleSpec, InspectionProfile,
};
use files_data_plane_gateway::app::{build_gateway_router, GatewayState};
use files_data_plane_gateway::object_store::FsObjectStore;
use files_data_plane_gateway::reauthz::{
    BoxReauthzFuture, ReauthzClient, ReauthzDecision, ReauthzError, ReauthzRequest,
};
use files_data_plane_gateway::ticket::{sign_ticket, DeliveryIntent, DeliveryTicketPayload};
use http_body_util::BodyExt;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::sync::Semaphore;
use tower::ServiceExt;

const TEST_SECRET: &[u8] = b"gateway-test-secret-0123456789abcdef0123456789abcdef";

fn sha256_hex(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

fn minimal_pdf(text: &str) -> Vec<u8> {
    let stream = format!("BT /F1 12 Tf 72 720 Td ({text}) Tj ET\n");
    let objs = vec![
        "1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n".to_string(),
        "2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n".to_string(),
        "3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R /Resources << /Font << /F1 5 0 R >> >> >>\nendobj\n".to_string(),
        format!(
            "4 0 obj\n<< /Length {} >>\nstream\n{stream}endstream\nendobj\n",
            stream.len()
        ),
        "5 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>\nendobj\n".to_string(),
    ];
    let mut pdf = b"%PDF-1.4\n".to_vec();
    let mut offsets = vec![0usize];
    for obj in &objs {
        offsets.push(pdf.len());
        pdf.extend_from_slice(obj.as_bytes());
    }
    let xref_offset = pdf.len();
    pdf.extend_from_slice(format!("xref\n0 {}\n0000000000 65535 f \n", objs.len() + 1).as_bytes());
    for off in &offsets[1..] {
        pdf.extend_from_slice(format!("{off:010} 00000 n \n").as_bytes());
    }
    pdf.extend_from_slice(
        format!(
            "trailer\n<< /Size {} /Root 1 0 R >>\nstartxref\n{xref_offset}\n%%EOF\n",
            objs.len() + 1
        )
        .as_bytes(),
    );
    pdf
}

struct MockReauthz {
    responses: Mutex<HashMap<String, Result<ReauthzDecision, ReauthzError>>>,
}

impl ReauthzClient for MockReauthz {
    fn reauthorize<'a>(
        &'a self,
        req: &'a ReauthzRequest,
    ) -> BoxReauthzFuture<'a, Result<ReauthzDecision, ReauthzError>> {
        let res = match self.responses.lock().unwrap().remove(&req.file_id) {
            Some(r) => r,
            None => Err(ReauthzError::Unavailable("not configured".to_string())),
        };
        Box::pin(async move { res })
    }
}

fn make_ticket(file_id: &str, intent: DeliveryIntent, exp_offset_secs: i64) -> String {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    let payload = DeliveryTicketPayload {
        v: 1,
        jti: format!("jti-{file_id}"),
        tenant_id: "tenant-1".to_string(),
        actor_id: "u-viewer".to_string(),
        actor_email: "viewer@tenant.test".to_string(),
        file_id: file_id.to_string(),
        file_version: "1".to_string(),
        authz_epoch: "1:1".to_string(),
        intent,
        share_grant_id: None,
        api_token_id: None,
        pinned_version_id: None,
        exp: (now + exp_offset_secs) as u64,
    };
    sign_ticket(&payload, TEST_SECRET).unwrap()
}

#[tokio::test]
async fn enforces_reauthz_integrity_required_dlp_and_pdf_watermark_fail_closed() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(dir.path().join("tenant-1")).unwrap();

    let clean_pdf = minimal_pdf("Confidential Board Deck");
    std::fs::write(dir.path().join("tenant-1/clean.pdf"), &clean_pdf).unwrap();

    let pii_txt = b"Customer card: 4111-1111-1111-1111 confidential";
    std::fs::write(dir.path().join("tenant-1/pii.txt"), pii_txt).unwrap();

    let opaque_bin = b"\x00\x01\x02\x03\xfe\xff";
    std::fs::write(dir.path().join("tenant-1/opaque.bin"), opaque_bin).unwrap();

    let corrupt_txt = b"tampered-on-disk";
    std::fs::write(dir.path().join("tenant-1/corrupt.txt"), corrupt_txt).unwrap();

    let mut map = HashMap::new();
    map.insert(
        "f-clean-pdf".to_string(),
        Ok(ReauthzDecision {
            allowed: true,
            tenant_id: "tenant-1".to_string(),
            file_id: "f-clean-pdf".to_string(),
            file_version: "1".to_string(),
            pinned_version_id: None,
            file_name: "board.pdf".to_string(),
            mime_type: "application/pdf".to_string(),
            classification: ClassificationLabel::Confidential,
            object_key: "tenant-1/clean.pdf".to_string(),
            expected_sha256: sha256_hex(&clean_pdf),
            expected_size_bytes: clean_pdf.len() as u64,
            inspection_profile: InspectionProfile::Required,
            dlp_rules: vec![DlpRuleSpec {
                rule_id: "builtin-cc".to_string(),
                rule_name: "Credit Card".to_string(),
                pattern_type: DlpPatternType::BuiltinCreditCard,
                custom_pattern: None,
                action: DlpAction::EscalateConfidential,
            }],
            watermark_required: true,
            watermark_text: Some("viewer@tenant.test | CONFIDENTIAL".to_string()),
        }),
    );
    map.insert(
        "f-pii".to_string(),
        Ok(ReauthzDecision {
            allowed: true,
            tenant_id: "tenant-1".to_string(),
            file_id: "f-pii".to_string(),
            file_version: "1".to_string(),
            pinned_version_id: None,
            file_name: "pii.txt".to_string(),
            mime_type: "text/plain".to_string(),
            classification: ClassificationLabel::Confidential,
            object_key: "tenant-1/pii.txt".to_string(),
            expected_sha256: sha256_hex(pii_txt),
            expected_size_bytes: pii_txt.len() as u64,
            inspection_profile: InspectionProfile::Required,
            dlp_rules: vec![DlpRuleSpec {
                rule_id: "builtin-cc".to_string(),
                rule_name: "Credit Card".to_string(),
                pattern_type: DlpPatternType::BuiltinCreditCard,
                custom_pattern: None,
                action: DlpAction::EscalateConfidential,
            }],
            watermark_required: false,
            watermark_text: None,
        }),
    );
    map.insert(
        "f-opaque".to_string(),
        Ok(ReauthzDecision {
            allowed: true,
            tenant_id: "tenant-1".to_string(),
            file_id: "f-opaque".to_string(),
            file_version: "1".to_string(),
            pinned_version_id: None,
            file_name: "secret.bin".to_string(),
            mime_type: "application/octet-stream".to_string(),
            classification: ClassificationLabel::Confidential,
            object_key: "tenant-1/opaque.bin".to_string(),
            expected_sha256: sha256_hex(opaque_bin),
            expected_size_bytes: opaque_bin.len() as u64,
            inspection_profile: InspectionProfile::Required,
            dlp_rules: vec![],
            watermark_required: false,
            watermark_text: None,
        }),
    );
    map.insert(
        "f-corrupt".to_string(),
        Ok(ReauthzDecision {
            allowed: true,
            tenant_id: "tenant-1".to_string(),
            file_id: "f-corrupt".to_string(),
            file_version: "1".to_string(),
            pinned_version_id: None,
            file_name: "corrupt.txt".to_string(),
            mime_type: "text/plain".to_string(),
            classification: ClassificationLabel::Internal,
            object_key: "tenant-1/corrupt.txt".to_string(),
            expected_sha256: "0".repeat(64),
            expected_size_bytes: corrupt_txt.len() as u64,
            inspection_profile: InspectionProfile::NotRequired,
            dlp_rules: vec![],
            watermark_required: false,
            watermark_text: None,
        }),
    );
    map.insert(
        "f-revoked".to_string(),
        Err(ReauthzError::Denied {
            status: 403,
            code: "FORBIDDEN".to_string(),
            message: "permission revoked".to_string(),
        }),
    );

    let app = build_gateway_router(GatewayState {
        ticket_secret: Arc::new(TEST_SECRET.to_vec()),
        max_object_bytes: 10 * 1024 * 1024,
        reauthz: Arc::new(MockReauthz {
            responses: Mutex::new(map),
        }),
        object_store: Arc::new(FsObjectStore::new(dir.path()).unwrap()),
        concurrency: Arc::new(Semaphore::new(8)),
    });

    // 1. Clean confidential PDF preview -> 200 watermarked with security headers
    let t_clean = make_ticket("f-clean-pdf", DeliveryIntent::Preview, 60);
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/v1/delivery")
                .header(header::AUTHORIZATION, format!("Bearer {t_clean}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(resp.headers()["x-files-watermarked"], "true");
    assert_eq!(resp.headers()["x-files-dlp-outcome"], "allow");
    assert_eq!(
        resp.headers()["content-security-policy"],
        "default-src 'none'; sandbox"
    );
    assert_eq!(resp.headers()["x-content-type-options"], "nosniff");
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    assert!(String::from_utf8_lossy(&body).contains("viewer@tenant.test | CONFIDENTIAL"));

    // 2. PII under required DLP -> 403 DLP_BLOCKED, zero raw card digits leaked
    let t_pii = make_ticket("f-pii", DeliveryIntent::Download, 60);
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/v1/delivery")
                .header(header::AUTHORIZATION, format!("Bearer {t_pii}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    assert_eq!(resp.headers()["x-files-dlp-outcome"], "blocked");
    let body_text = String::from_utf8(
        resp.into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .to_vec(),
    )
    .unwrap();
    assert!(body_text.contains("DLP_BLOCKED"));
    assert!(!body_text.contains("4111"));

    // 3. Opaque binary under required DLP -> 422 INSPECTION_REQUIRED_FAILED
    let t_opaque = make_ticket("f-opaque", DeliveryIntent::Download, 60);
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/v1/delivery")
                .header(header::AUTHORIZATION, format!("Bearer {t_opaque}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::UNPROCESSABLE_ENTITY);

    // 4. Integrity mismatch -> 502 INTEGRITY_MISMATCH
    let t_corrupt = make_ticket("f-corrupt", DeliveryIntent::Download, 60);
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/v1/delivery")
                .header(header::AUTHORIZATION, format!("Bearer {t_corrupt}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_GATEWAY);

    // 5. Revoked permission -> 403
    let t_revoked = make_ticket("f-revoked", DeliveryIntent::Preview, 60);
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/v1/delivery")
                .header(header::AUTHORIZATION, format!("Bearer {t_revoked}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);

    // 6. Control plane unavailable -> 503
    let t_down = make_ticket("f-missing-cp", DeliveryIntent::Preview, 60);
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/v1/delivery")
                .header(header::AUTHORIZATION, format!("Bearer {t_down}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);

    // 7. Expired ticket -> 401
    let t_exp = make_ticket("f-clean-pdf", DeliveryIntent::Preview, -10);
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/v1/delivery")
                .header(header::AUTHORIZATION, format!("Bearer {t_exp}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

    // 8. URL path ticket route `/v1/delivery/{ticket}` is removed -> 404
    let resp = app
        .oneshot(
            Request::builder()
                .uri(format!("/v1/delivery/{t_clean}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn rejects_truncated_pdf_extraction_under_required_inspection() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(dir.path().join("tenant-1")).unwrap();

    // Exceed DlpLimits::default().max_scan_bytes (4 MiB) so extract_text sets truncated=true
    let chunk = "A".repeat(1000);
    let mut stream = String::with_capacity(4_300_000);
    stream.push_str("BT /F1 12 Tf 72 720 Td\n");
    for _ in 0..4_250 {
        stream.push('(');
        stream.push_str(&chunk);
        stream.push_str(") Tj\n");
    }
    stream.push_str("ET\n");
    let objs = vec![
        "1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n".to_string(),
        "2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n".to_string(),
        "3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R /Resources << /Font << /F1 5 0 R >> >> >>\nendobj\n".to_string(),
        format!(
            "4 0 obj\n<< /Length {} >>\nstream\n{stream}endstream\nendobj\n",
            stream.len()
        ),
        "5 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>\nendobj\n".to_string(),
    ];
    let mut big_pdf = b"%PDF-1.4\n".to_vec();
    let mut offsets = vec![0usize];
    for obj in &objs {
        offsets.push(big_pdf.len());
        big_pdf.extend_from_slice(obj.as_bytes());
    }
    let xref_offset = big_pdf.len();
    big_pdf
        .extend_from_slice(format!("xref\n0 {}\n0000000000 65535 f \n", objs.len() + 1).as_bytes());
    for off in &offsets[1..] {
        big_pdf.extend_from_slice(format!("{off:010} 00000 n \n").as_bytes());
    }
    big_pdf.extend_from_slice(
        format!(
            "trailer\n<< /Size {} /Root 1 0 R >>\nstartxref\n{xref_offset}\n%%EOF\n",
            objs.len() + 1
        )
        .as_bytes(),
    );
    std::fs::write(dir.path().join("tenant-1/big.pdf"), &big_pdf).unwrap();

    let mut map = HashMap::new();
    map.insert(
        "f-big-pdf".to_string(),
        Ok(ReauthzDecision {
            allowed: true,
            tenant_id: "tenant-1".to_string(),
            file_id: "f-big-pdf".to_string(),
            file_version: "1".to_string(),
            pinned_version_id: None,
            file_name: "big.pdf".to_string(),
            mime_type: "application/pdf".to_string(),
            classification: ClassificationLabel::Confidential,
            object_key: "tenant-1/big.pdf".to_string(),
            expected_sha256: sha256_hex(&big_pdf),
            expected_size_bytes: big_pdf.len() as u64,
            inspection_profile: InspectionProfile::Required,
            dlp_rules: vec![DlpRuleSpec {
                rule_id: "builtin-cc".to_string(),
                rule_name: "Credit Card".to_string(),
                pattern_type: DlpPatternType::BuiltinCreditCard,
                custom_pattern: None,
                action: DlpAction::EscalateConfidential,
            }],
            watermark_required: false,
            watermark_text: None,
        }),
    );

    let app = build_gateway_router(GatewayState {
        ticket_secret: Arc::new(TEST_SECRET.to_vec()),
        max_object_bytes: 16 * 1024 * 1024,
        reauthz: Arc::new(MockReauthz {
            responses: Mutex::new(map),
        }),
        object_store: Arc::new(FsObjectStore::new(dir.path()).unwrap()),
        concurrency: Arc::new(Semaphore::new(4)),
    });

    let ticket = make_ticket("f-big-pdf", DeliveryIntent::Download, 60);
    let resp = app
        .oneshot(
            Request::builder()
                .uri("/v1/delivery")
                .header(header::AUTHORIZATION, format!("Bearer {ticket}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::UNPROCESSABLE_ENTITY);
    let body_text = String::from_utf8(
        resp.into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .to_vec(),
    )
    .unwrap();
    assert!(body_text.contains("INSPECTION_REQUIRED_FAILED"));
}

#[tokio::test]
async fn retains_concurrency_permit_until_response_body_is_released() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(dir.path().join("tenant-1")).unwrap();
    let payload = b"hello permit-held response";
    std::fs::write(dir.path().join("tenant-1/p.txt"), payload).unwrap();

    let decision = ReauthzDecision {
        allowed: true,
        tenant_id: "tenant-1".to_string(),
        file_id: "f-permit".to_string(),
        file_version: "1".to_string(),
        pinned_version_id: None,
        file_name: "p.txt".to_string(),
        mime_type: "text/plain".to_string(),
        classification: ClassificationLabel::Internal,
        object_key: "tenant-1/p.txt".to_string(),
        expected_sha256: sha256_hex(payload),
        expected_size_bytes: payload.len() as u64,
        inspection_profile: InspectionProfile::NotRequired,
        dlp_rules: vec![],
        watermark_required: false,
        watermark_text: None,
    };

    struct RepeatReauthz(ReauthzDecision);
    impl ReauthzClient for RepeatReauthz {
        fn reauthorize<'a>(
            &'a self,
            _req: &'a ReauthzRequest,
        ) -> BoxReauthzFuture<'a, Result<ReauthzDecision, ReauthzError>> {
            let out = self.0.clone();
            Box::pin(async move { Ok(out) })
        }
    }

    let app = build_gateway_router(GatewayState {
        ticket_secret: Arc::new(TEST_SECRET.to_vec()),
        max_object_bytes: 1024 * 1024,
        reauthz: Arc::new(RepeatReauthz(decision)),
        object_store: Arc::new(FsObjectStore::new(dir.path()).unwrap()),
        concurrency: Arc::new(Semaphore::new(1)),
    });

    let ticket = make_ticket("f-permit", DeliveryIntent::Download, 60);
    let resp1 = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/v1/delivery")
                .header(header::AUTHORIZATION, format!("Bearer {ticket}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp1.status(), StatusCode::OK);

    // While resp1's body is still alive (not drained/dropped), permit must remain held.
    let resp2 = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/v1/delivery")
                .header(header::AUTHORIZATION, format!("Bearer {ticket}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp2.status(), StatusCode::TOO_MANY_REQUESTS);

    // Collecting and dropping resp1 releases the underlying Bytes owner and permit.
    let body1 = resp1.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(body1.as_ref(), payload);
    drop(body1);

    let resp3 = app
        .oneshot(
            Request::builder()
                .uri("/v1/delivery")
                .header(header::AUTHORIZATION, format!("Bearer {ticket}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp3.status(), StatusCode::OK);
}

#[tokio::test]
async fn rejects_spoofed_text_mime_for_pdf_payload_and_falls_back_on_invalid_mime_header() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(dir.path().join("tenant-1")).unwrap();
    let spoofed_pdf = b"%PDF-1.4\n<34313131313131313131313131313131> Tj\n%%EOF\n";
    let clean_txt = b"safe-content";
    std::fs::write(dir.path().join("tenant-1/spoof.pdf"), spoofed_pdf).unwrap();
    std::fs::write(dir.path().join("tenant-1/badmime.txt"), clean_txt).unwrap();

    let mut map = HashMap::new();
    map.insert(
        "f-spoof".to_string(),
        Ok(ReauthzDecision {
            allowed: true,
            tenant_id: "tenant-1".to_string(),
            file_id: "f-spoof".to_string(),
            file_version: "1".to_string(),
            pinned_version_id: None,
            file_name: "spoof.pdf".to_string(),
            mime_type: "text/plain".to_string(),
            classification: ClassificationLabel::Confidential,
            object_key: "tenant-1/spoof.pdf".to_string(),
            expected_sha256: sha256_hex(spoofed_pdf),
            expected_size_bytes: spoofed_pdf.len() as u64,
            inspection_profile: InspectionProfile::Required,
            dlp_rules: vec![],
            watermark_required: false,
            watermark_text: None,
        }),
    );
    map.insert(
        "f-badmime".to_string(),
        Ok(ReauthzDecision {
            allowed: true,
            tenant_id: "tenant-1".to_string(),
            file_id: "f-badmime".to_string(),
            file_version: "1".to_string(),
            pinned_version_id: None,
            file_name: "badmime.txt".to_string(),
            mime_type: "text/plain\r\nX-Injected: evil".to_string(),
            classification: ClassificationLabel::Internal,
            object_key: "tenant-1/badmime.txt".to_string(),
            expected_sha256: sha256_hex(clean_txt),
            expected_size_bytes: clean_txt.len() as u64,
            inspection_profile: InspectionProfile::NotRequired,
            dlp_rules: vec![],
            watermark_required: false,
            watermark_text: None,
        }),
    );

    let app = build_gateway_router(GatewayState {
        ticket_secret: Arc::new(TEST_SECRET.to_vec()),
        max_object_bytes: 1024 * 1024,
        reauthz: Arc::new(MockReauthz {
            responses: Mutex::new(map),
        }),
        object_store: Arc::new(FsObjectStore::new(dir.path()).unwrap()),
        concurrency: Arc::new(Semaphore::new(4)),
    });

    // 1. `%PDF-` bytes labeled `text/plain` under required DLP -> 422 fail-closed
    let t_spoof = make_ticket("f-spoof", DeliveryIntent::Download, 60);
    let r_spoof = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/v1/delivery")
                .header(header::AUTHORIZATION, format!("Bearer {t_spoof}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r_spoof.status(), StatusCode::UNPROCESSABLE_ENTITY);

    // 2. Invalid MIME header bytes do not panic and fall back to `application/octet-stream`
    let t_badmime = make_ticket("f-badmime", DeliveryIntent::Download, 60);
    let r_badmime = app
        .oneshot(
            Request::builder()
                .uri("/v1/delivery")
                .header(header::AUTHORIZATION, format!("Bearer {t_badmime}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r_badmime.status(), StatusCode::OK);
    assert_eq!(
        r_badmime.headers()[header::CONTENT_TYPE],
        "application/octet-stream"
    );
}

#[tokio::test]
async fn delivers_confidential_watermarked_pdf_from_sigv4_s3_and_blocks_cross_tenant_keys() {
    use axum::extract::{Path as AxumPath, State as AxumState};
    use axum::http::HeaderMap;
    use axum::response::IntoResponse;
    use axum::routing::get;
    use axum::Router;
    use files_data_plane_gateway::object_store::{S3Config, S3ObjectStore};
    use std::collections::HashMap;
    use tokio::net::TcpListener;

    let clean_pdf = minimal_pdf("S3 Confidential Report");
    let mut objects = HashMap::new();
    objects.insert(
        "gw-bucket/tenants/tenant-1/files/secret.pdf".to_string(),
        clean_pdf.clone(),
    );
    objects.insert(
        "gw-bucket/tenants/tenant-2/files/other.pdf".to_string(),
        clean_pdf.clone(),
    );
    objects.insert(
        "gw-bucket/_chunks/sess-1/0.part".to_string(),
        clean_pdf.clone(),
    );
    let obj_map = Arc::new(objects);

    let s3_app = Router::new()
        .route(
            "/{bucket}/{*key}",
            get(
                |AxumState(map): AxumState<Arc<HashMap<String, Vec<u8>>>>,
                 AxumPath((bucket, key)): AxumPath<(String, String)>,
                 headers: HeaderMap| async move {
                    let auth = headers
                        .get(header::AUTHORIZATION)
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("");
                    if !auth.starts_with("AWS4-HMAC-SHA256 Credential=gw-ak/") {
                        return (StatusCode::FORBIDDEN, "Missing SigV4").into_response();
                    }
                    match map.get(&format!("{bucket}/{key}")).cloned() {
                        Some(b) => (
                            StatusCode::OK,
                            [(header::CONTENT_LENGTH, b.len().to_string())],
                            b,
                        )
                            .into_response(),
                        None => (StatusCode::NOT_FOUND, "NoSuchKey").into_response(),
                    }
                },
            ),
        )
        .with_state(obj_map);

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let _srv = tokio::spawn(async move {
        axum::serve(listener, s3_app).await.unwrap();
    });

    let mut map = HashMap::new();
    map.insert(
        "f-s3-ok".to_string(),
        Ok(ReauthzDecision {
            allowed: true,
            tenant_id: "tenant-1".to_string(),
            file_id: "f-s3-ok".to_string(),
            file_version: "1".to_string(),
            pinned_version_id: None,
            file_name: "secret.pdf".to_string(),
            mime_type: "application/pdf".to_string(),
            classification: ClassificationLabel::Confidential,
            object_key: "tenants/tenant-1/files/secret.pdf".to_string(),
            expected_sha256: sha256_hex(&clean_pdf),
            expected_size_bytes: clean_pdf.len() as u64,
            inspection_profile: InspectionProfile::Required,
            dlp_rules: vec![],
            watermark_required: true,
            watermark_text: Some("CONFIDENTIAL s3@example.com".to_string()),
        }),
    );
    map.insert(
        "f-xtenant".to_string(),
        Ok(ReauthzDecision {
            allowed: true,
            tenant_id: "tenant-1".to_string(),
            file_id: "f-xtenant".to_string(),
            file_version: "1".to_string(),
            pinned_version_id: None,
            file_name: "other.pdf".to_string(),
            mime_type: "application/pdf".to_string(),
            classification: ClassificationLabel::Internal,
            object_key: "tenants/tenant-2/files/other.pdf".to_string(),
            expected_sha256: sha256_hex(&clean_pdf),
            expected_size_bytes: clean_pdf.len() as u64,
            inspection_profile: InspectionProfile::NotRequired,
            dlp_rules: vec![],
            watermark_required: false,
            watermark_text: None,
        }),
    );
    map.insert(
        "f-chunk".to_string(),
        Ok(ReauthzDecision {
            allowed: true,
            tenant_id: "tenant-1".to_string(),
            file_id: "f-chunk".to_string(),
            file_version: "1".to_string(),
            pinned_version_id: None,
            file_name: "0.part".to_string(),
            mime_type: "application/pdf".to_string(),
            classification: ClassificationLabel::Internal,
            object_key: "_chunks/sess-1/0.part".to_string(),
            expected_sha256: sha256_hex(&clean_pdf),
            expected_size_bytes: clean_pdf.len() as u64,
            inspection_profile: InspectionProfile::NotRequired,
            dlp_rules: vec![],
            watermark_required: false,
            watermark_text: None,
        }),
    );
    map.insert(
        "f-abbrev".to_string(),
        Ok(ReauthzDecision {
            allowed: true,
            tenant_id: "tenant-1".to_string(),
            file_id: "f-abbrev".to_string(),
            file_version: "1".to_string(),
            pinned_version_id: None,
            file_name: "abbrev.pdf".to_string(),
            mime_type: "application/pdf".to_string(),
            classification: ClassificationLabel::Internal,
            object_key: "t1/abbrev.pdf".to_string(),
            expected_sha256: sha256_hex(&clean_pdf),
            expected_size_bytes: clean_pdf.len() as u64,
            inspection_profile: InspectionProfile::NotRequired,
            dlp_rules: vec![],
            watermark_required: false,
            watermark_text: None,
        }),
    );

    let s3_store = S3ObjectStore::new(S3Config {
        endpoint: format!("http://{addr}"),
        connect_proxy: None,
        bucket: "gw-bucket".to_string(),
        region: "us-east-1".to_string(),
        access_key_id: "gw-ak".to_string(),
        secret_access_key: "gw-sk".to_string(),
        session_token: None,
        force_path_style: true,
        timeout_ms: 5_000,
        allow_non_loopback: false,
    })
    .unwrap();

    let app = build_gateway_router(GatewayState {
        ticket_secret: Arc::new(TEST_SECRET.to_vec()),
        max_object_bytes: 1024 * 1024,
        reauthz: Arc::new(MockReauthz {
            responses: Mutex::new(map),
        }),
        object_store: Arc::new(s3_store),
        concurrency: Arc::new(Semaphore::new(4)),
    });

    // 1. Valid S3 PDF -> 200 with dynamic watermark
    let ok_ticket = make_ticket("f-s3-ok", DeliveryIntent::Download, 60);
    let ok_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/v1/delivery")
                .header(header::AUTHORIZATION, format!("Bearer {ok_ticket}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(ok_resp.status(), StatusCode::OK);
    assert_eq!(ok_resp.headers()["x-files-watermarked"], "true");
    let body = ok_resp.into_body().collect().await.unwrap().to_bytes();
    assert!(String::from_utf8_lossy(&body).contains("CONFIDENTIAL s3@example.com"));

    // 2. Cross-tenant, `_chunks/`, and mismatched abbreviated prefix all rejected with 400
    for bad_file in ["f-xtenant", "f-chunk", "f-abbrev"] {
        let ticket = make_ticket(bad_file, DeliveryIntent::Download, 60);
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/v1/delivery")
                    .header(header::AUTHORIZATION, format!("Bearer {ticket}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            resp.status(),
            StatusCode::BAD_REQUEST,
            "expected 400 for {bad_file}"
        );
    }
}

#[tokio::test]
async fn forwards_api_token_id_from_ticket_to_reauthz_request() {
    type CapturedReauthzFields = Arc<Mutex<Option<(Option<String>, Option<String>)>>>;
    struct CapturingReauthz {
        captured: CapturedReauthzFields,
    }
    impl ReauthzClient for CapturingReauthz {
        fn reauthorize<'a>(
            &'a self,
            req: &'a ReauthzRequest,
        ) -> BoxReauthzFuture<'a, Result<ReauthzDecision, ReauthzError>> {
            *self.captured.lock().unwrap() =
                Some((req.api_token_id.clone(), req.pinned_version_id.clone()));
            Box::pin(async {
                Err(ReauthzError::Denied {
                    status: 403,
                    code: "TOKEN_REVOKED_OR_OUT_OF_SCOPE".to_string(),
                    message: "revoked".to_string(),
                })
            })
        }
    }

    let dir = tempfile::tempdir().unwrap();
    let captured = Arc::new(Mutex::new(None));
    let app = build_gateway_router(GatewayState {
        ticket_secret: Arc::new(TEST_SECRET.to_vec()),
        max_object_bytes: 1024 * 1024,
        reauthz: Arc::new(CapturingReauthz {
            captured: Arc::clone(&captured),
        }),
        object_store: Arc::new(FsObjectStore::new(dir.path()).unwrap()),
        concurrency: Arc::new(Semaphore::new(2)),
    });

    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let payload = DeliveryTicketPayload {
        v: 1,
        jti: "jti-apitok".to_string(),
        tenant_id: "tenant-1".to_string(),
        actor_id: "u-viewer".to_string(),
        actor_email: "viewer@tenant.test".to_string(),
        file_id: "f-apitok".to_string(),
        file_version: "1".to_string(),
        authz_epoch: "1:1".to_string(),
        intent: DeliveryIntent::Download,
        share_grant_id: None,
        api_token_id: Some("tok-fwd-001".to_string()),
        pinned_version_id: Some("ver-fwd-001".to_string()),
        exp: now + 60,
    };
    let ticket = sign_ticket(&payload, TEST_SECRET).unwrap();
    let resp = app
        .oneshot(
            Request::builder()
                .uri("/v1/delivery")
                .header(header::AUTHORIZATION, format!("Bearer {ticket}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        *captured.lock().unwrap(),
        Some((
            Some("tok-fwd-001".to_string()),
            Some("ver-fwd-001".to_string())
        ))
    );
}

#[tokio::test]
async fn verifies_pinned_version_id_binding_in_reauthz_decision() {
    use sha2::{Digest, Sha256};

    let dir = tempfile::tempdir().unwrap();
    let payload_bytes = b"pinned historical bytes";
    let key = "tenant-1/f-pin/v1.txt";
    let full = dir.path().join(key);
    std::fs::create_dir_all(full.parent().unwrap()).unwrap();
    std::fs::write(&full, payload_bytes).unwrap();
    let sha = format!("{:x}", Sha256::digest(payload_bytes));

    let reauthz = Arc::new(MockReauthz {
        responses: Mutex::new(HashMap::new()),
    });
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();

    let make_decision = |pinned_version_id: Option<String>| ReauthzDecision {
        allowed: true,
        tenant_id: "tenant-1".to_string(),
        file_id: "f-pin".to_string(),
        file_version: "1".to_string(),
        pinned_version_id,
        file_name: "v1.txt".to_string(),
        mime_type: "text/plain".to_string(),
        classification: ClassificationLabel::Internal,
        object_key: key.to_string(),
        expected_sha256: sha.clone(),
        expected_size_bytes: payload_bytes.len() as u64,
        inspection_profile: InspectionProfile::NotRequired,
        dlp_rules: vec![],
        watermark_required: false,
        watermark_text: None,
    };

    let make_pinned_ticket = |pinned_version_id: Option<String>| {
        sign_ticket(
            &DeliveryTicketPayload {
                v: 1,
                jti: "jti-pin-check".to_string(),
                tenant_id: "tenant-1".to_string(),
                actor_id: "u-viewer".to_string(),
                actor_email: "viewer@tenant.test".to_string(),
                file_id: "f-pin".to_string(),
                file_version: "1".to_string(),
                authz_epoch: "1:1".to_string(),
                intent: DeliveryIntent::Download,
                share_grant_id: None,
                api_token_id: None,
                pinned_version_id,
                exp: now + 60,
            },
            TEST_SECRET,
        )
        .unwrap()
    };

    let app = build_gateway_router(GatewayState {
        ticket_secret: Arc::new(TEST_SECRET.to_vec()),
        max_object_bytes: 1024 * 1024,
        reauthz: Arc::clone(&reauthz) as Arc<dyn ReauthzClient>,
        object_store: Arc::new(FsObjectStore::new(dir.path()).unwrap()),
        concurrency: Arc::new(Semaphore::new(4)),
    });

    // 1. Omitted pinnedVersionId from outdated Control Plane -> 403 REAUTHZ_BINDING_MISMATCH
    reauthz
        .responses
        .lock()
        .unwrap()
        .insert("f-pin".to_string(), Ok(make_decision(None)));
    let ticket_pinned = make_pinned_ticket(Some("ver-uuid-1".to_string()));
    let resp_omitted = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/v1/delivery")
                .header(header::AUTHORIZATION, format!("Bearer {ticket_pinned}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp_omitted.status(), StatusCode::FORBIDDEN);
    let body_omitted = axum::body::to_bytes(resp_omitted.into_body(), 4096)
        .await
        .unwrap();
    assert!(std::str::from_utf8(&body_omitted)
        .unwrap()
        .contains("REAUTHZ_BINDING_MISMATCH"));

    // 2. Mismatched pinnedVersionId -> 403 REAUTHZ_BINDING_MISMATCH
    reauthz.responses.lock().unwrap().insert(
        "f-pin".to_string(),
        Ok(make_decision(Some("ver-uuid-2".to_string()))),
    );
    let resp_mismatch = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/v1/delivery")
                .header(header::AUTHORIZATION, format!("Bearer {ticket_pinned}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp_mismatch.status(), StatusCode::FORBIDDEN);

    // 3. Exact match -> 200 OK with historical bytes
    reauthz.responses.lock().unwrap().insert(
        "f-pin".to_string(),
        Ok(make_decision(Some("ver-uuid-1".to_string()))),
    );
    let resp_ok = app
        .oneshot(
            Request::builder()
                .uri("/v1/delivery")
                .header(header::AUTHORIZATION, format!("Bearer {ticket_pinned}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp_ok.status(), StatusCode::OK);
    let body_ok = axum::body::to_bytes(resp_ok.into_body(), 4096)
        .await
        .unwrap();
    assert_eq!(&body_ok[..], payload_bytes);
}
