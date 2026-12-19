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
        exp: (now + exp_offset_secs) as u64,
    };
    sign_ticket(&payload, TEST_SECRET).unwrap()
}

#[tokio::test]
async fn enforces_reauthz_integrity_required_dlp_and_pdf_watermark_fail_closed() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(dir.path().join("t1")).unwrap();

    let clean_pdf = minimal_pdf("Confidential Board Deck");
    std::fs::write(dir.path().join("t1/clean.pdf"), &clean_pdf).unwrap();

    let pii_txt = b"Customer card: 4111-1111-1111-1111 confidential";
    std::fs::write(dir.path().join("t1/pii.txt"), pii_txt).unwrap();

    let opaque_bin = b"\x00\x01\x02\x03\xfe\xff";
    std::fs::write(dir.path().join("t1/opaque.bin"), opaque_bin).unwrap();

    let corrupt_txt = b"tampered-on-disk";
    std::fs::write(dir.path().join("t1/corrupt.txt"), corrupt_txt).unwrap();

    let mut map = HashMap::new();
    map.insert(
        "f-clean-pdf".to_string(),
        Ok(ReauthzDecision {
            allowed: true,
            tenant_id: "tenant-1".to_string(),
            file_id: "f-clean-pdf".to_string(),
            file_version: "1".to_string(),
            file_name: "board.pdf".to_string(),
            mime_type: "application/pdf".to_string(),
            classification: ClassificationLabel::Confidential,
            object_key: "t1/clean.pdf".to_string(),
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
            file_name: "pii.txt".to_string(),
            mime_type: "text/plain".to_string(),
            classification: ClassificationLabel::Confidential,
            object_key: "t1/pii.txt".to_string(),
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
            file_name: "secret.bin".to_string(),
            mime_type: "application/octet-stream".to_string(),
            classification: ClassificationLabel::Confidential,
            object_key: "t1/opaque.bin".to_string(),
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
            file_name: "corrupt.txt".to_string(),
            mime_type: "text/plain".to_string(),
            classification: ClassificationLabel::Internal,
            object_key: "t1/corrupt.txt".to_string(),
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
                .uri(format!("/v1/delivery/{t_pii}"))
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
                .uri(format!("/v1/delivery/{t_opaque}"))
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
                .uri(format!("/v1/delivery/{t_corrupt}"))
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
                .uri(format!("/v1/delivery/{t_revoked}"))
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
                .uri(format!("/v1/delivery/{t_down}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);

    // 7. Expired ticket -> 401
    let t_exp = make_ticket("f-clean-pdf", DeliveryIntent::Preview, -10);
    let resp = app
        .oneshot(
            Request::builder()
                .uri(format!("/v1/delivery/{t_exp}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
}
