use axum::body::Body;
use axum::http::{header, Request, StatusCode};
use files_content_engine_contracts::{
    ApiErrorResponse, DlpOutcome, DlpScanResponse, ExtractTextResponse, HealthResponse,
    SCHEMA_VERSION,
};
use files_content_engine_server::app::{build_router, AppState, CORRELATION_ID_HEADER};
use files_content_engine_server::config::{BindTarget, ServerConfig};
use http_body_util::BodyExt;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use tower::ServiceExt;

const TEST_TOKEN: &str = "integration-test-token-with-at-least-32-chars";

fn make_config(max_body_bytes: usize, max_concurrency: usize) -> ServerConfig {
    ServerConfig {
        bind: BindTarget::Tcp(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 8790)),
        allow_non_loopback: false,
        internal_token: TEST_TOKEN.to_string(),
        max_body_bytes,
        request_timeout_ms: 5_000,
        max_concurrency,
        object_store: None,
    }
}

fn valid_zip_payload() -> serde_json::Value {
    serde_json::json!({
        "schemaVersion": 1,
        "tenantId": "tenant-1",
        "operationId": "op-zip-1",
        "compression": "deflate",
        "maxTotalBytes": 4096,
        "entries": [
            {
                "archivePath": "folder/doc.txt",
                "objectKey": "tenants/tenant-1/files/f1",
                "sizeBytes": 128
            }
        ]
    })
}

fn valid_extract_payload() -> serde_json::Value {
    serde_json::json!({
        "schemaVersion": 1,
        "tenantId": "tenant-1",
        "operationId": "op-ext-1",
        "mimeType": "text/plain",
        "fileName": "doc.txt",
        "maxOutputChars": 3000,
        "payloadBase64": "aGVsbG8="
    })
}

fn valid_dlp_payload(profile: &str) -> serde_json::Value {
    serde_json::json!({
        "schemaVersion": 1,
        "tenantId": "tenant-1",
        "operationId": "op-dlp-1",
        "classification": "confidential",
        "profile": profile,
        "text": "sample text",
        "rules": []
    })
}

#[tokio::test]
async fn health_returns_200_without_auth() {
    let app = build_router(AppState::new(make_config(1024 * 1024, 8)));

    let resp = app
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/health")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(resp.status(), StatusCode::OK);
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    let health: HealthResponse = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(health.schema_version, SCHEMA_VERSION);
    assert_eq!(health.status, "ok");
    assert!(health.capabilities.zip);
    assert!(health.capabilities.extract);
    assert!(health.capabilities.dlp);
    assert_eq!(health.limits.max_body_bytes, 1024 * 1024);
    assert_eq!(health.limits.max_concurrency, 8);
}

#[tokio::test]
async fn v1_routes_require_valid_bearer_token() {
    let app = build_router(AppState::new(make_config(1024 * 1024, 8)));

    for path in ["/v1/zip", "/v1/extract", "/v1/dlp/scan"] {
        let missing = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(path)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from("{}"))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(missing.status(), StatusCode::UNAUTHORIZED);
        let err: ApiErrorResponse =
            serde_json::from_slice(&missing.into_body().collect().await.unwrap().to_bytes())
                .unwrap();
        assert_eq!(err.code, "UNAUTHORIZED");

        let wrong = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(path)
                    .header(header::AUTHORIZATION, "Bearer wrong-token")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from("{}"))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(wrong.status(), StatusCode::UNAUTHORIZED);
    }
}

#[tokio::test]
async fn rejects_unknown_fields_malformed_json_and_wrong_content_type() {
    let app = build_router(AppState::new(make_config(1024 * 1024, 8)));

    let mut unknown = valid_dlp_payload("required");
    unknown["unexpectedField"] = serde_json::json!("bad");
    let resp_unknown = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/dlp/scan")
                .header(header::AUTHORIZATION, format!("Bearer {TEST_TOKEN}"))
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(serde_json::to_vec(&unknown).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp_unknown.status(), StatusCode::BAD_REQUEST);
    let err: ApiErrorResponse =
        serde_json::from_slice(&resp_unknown.into_body().collect().await.unwrap().to_bytes())
            .unwrap();
    assert_eq!(err.code, "INVALID_REQUEST");

    let resp_malformed = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/zip")
                .header(header::AUTHORIZATION, format!("Bearer {TEST_TOKEN}"))
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from("{not-json"))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp_malformed.status(), StatusCode::BAD_REQUEST);

    let resp_ct = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/extract")
                .header(header::AUTHORIZATION, format!("Bearer {TEST_TOKEN}"))
                .header(header::CONTENT_TYPE, "text/plain")
                .body(Body::from(
                    serde_json::to_vec(&valid_extract_payload()).unwrap(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp_ct.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn oversized_body_returns_413_payload_too_large() {
    let app = build_router(AppState::new(make_config(64, 8)));
    let body = serde_json::to_vec(&valid_dlp_payload("required")).unwrap();
    assert!(body.len() > 64);

    let resp = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/dlp/scan")
                .header(header::AUTHORIZATION, format!("Bearer {TEST_TOKEN}"))
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(body))
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(resp.status(), StatusCode::PAYLOAD_TOO_LARGE);
    let err: ApiErrorResponse =
        serde_json::from_slice(&resp.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(err.code, "PAYLOAD_TOO_LARGE");
}

#[tokio::test]
async fn object_key_requests_return_501_and_echo_correlation_id() {
    let app = build_router(AppState::new(make_config(1024 * 1024, 8)));
    let extract_with_key = serde_json::json!({
        "schemaVersion": 1,
        "tenantId": "tenant-1",
        "operationId": "op-ext-key",
        "mimeType": "text/plain",
        "fileName": "doc.txt",
        "maxOutputChars": 3000,
        "objectKey": "tenants/tenant-1/files/f1"
    });

    let cases = [
        ("/v1/zip", valid_zip_payload(), "corr-zip-1"),
        ("/v1/extract", extract_with_key, "corr-ext-1"),
    ];

    for (path, payload, corr) in cases {
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(path)
                    .header(header::AUTHORIZATION, format!("Bearer {TEST_TOKEN}"))
                    .header(header::CONTENT_TYPE, "application/json")
                    .header(CORRELATION_ID_HEADER, corr)
                    .body(Body::from(serde_json::to_vec(&payload).unwrap()))
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(resp.status(), StatusCode::NOT_IMPLEMENTED);
        assert_eq!(
            resp.headers()
                .get(CORRELATION_ID_HEADER)
                .unwrap()
                .to_str()
                .unwrap(),
            corr
        );
        let err: ApiErrorResponse =
            serde_json::from_slice(&resp.into_body().collect().await.unwrap().to_bytes()).unwrap();
        assert_eq!(err.code, "NOT_IMPLEMENTED");
        assert_eq!(err.correlation_id, corr);
    }
}

#[tokio::test]
async fn concurrency_exhaustion_returns_503_service_busy() {
    let state = AppState::new(make_config(1024 * 1024, 1));
    let held_permit = state.concurrency.clone().acquire_owned().await.unwrap();
    let app = build_router(state);

    let resp = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/dlp/scan")
                .header(header::AUTHORIZATION, format!("Bearer {TEST_TOKEN}"))
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    serde_json::to_vec(&valid_dlp_payload("required")).unwrap(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);
    let err: ApiErrorResponse =
        serde_json::from_slice(&resp.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(err.code, "SERVICE_BUSY");

    drop(held_permit);
}

#[cfg(unix)]
#[tokio::test]
async fn unix_socket_serves_health_and_v1_with_0600_mode_and_cleans_up() {
    use files_content_engine_server::server::serve_unix;
    use std::os::unix::fs::PermissionsExt;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::UnixStream;
    use tokio::sync::oneshot;

    let tmp_dir = tempfile::tempdir().unwrap();
    let sock_path = tmp_dir.path().join("content-engine.sock");
    let app = build_router(AppState::new(make_config(1024 * 1024, 4)));

    let (tx, rx) = oneshot::channel::<()>();
    let sock_clone = sock_path.clone();
    let server_handle = tokio::spawn(async move {
        serve_unix(&sock_clone, app, async move {
            let _ = rx.await;
        })
        .await
    });

    // Wait briefly for the Unix socket file to be created.
    for _ in 0..50 {
        if sock_path.exists() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    assert!(sock_path.exists(), "unix socket should exist");

    let mode = std::fs::metadata(&sock_path).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600);

    // 1. GET /health over UDS
    let mut stream = UnixStream::connect(&sock_path).await.unwrap();
    stream
        .write_all(b"GET /health HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut buf = Vec::new();
    stream.read_to_end(&mut buf).await.unwrap();
    let health_resp = String::from_utf8(buf).unwrap();
    assert!(health_resp.starts_with("HTTP/1.1 200 OK"));
    assert!(health_resp.contains("\"files-content-engine\""));

    // 2. POST /v1/dlp/scan over UDS
    let body = serde_json::to_vec(&valid_dlp_payload("required")).unwrap();
    let req_head = format!(
        "POST /v1/dlp/scan HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {TEST_TOKEN}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    let mut stream2 = UnixStream::connect(&sock_path).await.unwrap();
    stream2.write_all(req_head.as_bytes()).await.unwrap();
    stream2.write_all(&body).await.unwrap();
    let mut buf2 = Vec::new();
    stream2.read_to_end(&mut buf2).await.unwrap();
    let dlp_resp = String::from_utf8(buf2).unwrap();
    assert!(dlp_resp.starts_with("HTTP/1.1 200 OK"));
    assert!(dlp_resp.contains("\"outcome\":\"allow\""));

    // Graceful shutdown and cleanup verification
    let _ = tx.send(());
    server_handle.await.unwrap().unwrap();
    assert!(
        !sock_path.exists(),
        "unix socket should be removed on shutdown"
    );
}

#[cfg(unix)]
#[tokio::test]
async fn unix_socket_refuses_to_overwrite_regular_file() {
    use files_content_engine_server::server::serve_unix;

    let tmp_dir = tempfile::tempdir().unwrap();
    let regular_path = tmp_dir.path().join("important-file.txt");
    std::fs::write(&regular_path, b"do-not-delete").unwrap();

    let app = build_router(AppState::new(make_config(1024 * 1024, 4)));
    let err = serve_unix(&regular_path, app, std::future::pending::<()>())
        .await
        .expect_err("serve_unix must refuse to overwrite a regular file");

    assert_eq!(err.kind(), std::io::ErrorKind::AlreadyExists);
    assert_eq!(std::fs::read(&regular_path).unwrap(), b"do-not-delete");
}

#[cfg(unix)]
#[tokio::test]
async fn unix_socket_refuses_to_unlink_active_listener_and_cleans_stale_socket() {
    use files_content_engine_server::server::serve_unix;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::UnixStream;
    use tokio::sync::oneshot;

    let tmp_dir = tempfile::tempdir().unwrap();
    let sock_path = tmp_dir.path().join("active.sock");

    // 1. Start active listener #1
    let app1 = build_router(AppState::new(make_config(1024 * 1024, 4)));
    let (tx1, rx1) = oneshot::channel::<()>();
    let sock1 = sock_path.clone();
    let handle1 = tokio::spawn(async move {
        serve_unix(&sock1, app1, async move {
            let _ = rx1.await;
        })
        .await
    });

    for _ in 0..50 {
        if sock_path.exists() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    assert!(sock_path.exists());

    // 2. Second instance on same socket path must fail with AddrInUse without disrupting #1
    let app2 = build_router(AppState::new(make_config(1024 * 1024, 4)));
    let err2 = serve_unix(&sock_path, app2, std::future::pending::<()>())
        .await
        .expect_err("second serve_unix on active socket must fail");
    assert_eq!(err2.kind(), std::io::ErrorKind::AddrInUse);

    // Listener #1 must still be alive and serving /health
    let mut stream = UnixStream::connect(&sock_path).await.unwrap();
    stream
        .write_all(b"GET /health HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut buf = Vec::new();
    stream.read_to_end(&mut buf).await.unwrap();
    assert!(String::from_utf8(buf)
        .unwrap()
        .starts_with("HTTP/1.1 200 OK"));

    let _ = tx1.send(());
    handle1.await.unwrap().unwrap();
    assert!(!sock_path.exists());

    // 3. Create a verified stale socket file (bound and dropped without unlinking)
    {
        let _stale = std::os::unix::net::UnixListener::bind(&sock_path).unwrap();
    }
    assert!(sock_path.exists());

    let app3 = build_router(AppState::new(make_config(1024 * 1024, 4)));
    let (tx3, rx3) = oneshot::channel::<()>();
    let sock3 = sock_path.clone();
    let handle3 = tokio::spawn(async move {
        serve_unix(&sock3, app3, async move {
            let _ = rx3.await;
        })
        .await
    });

    let mut connected = false;
    for _ in 0..50 {
        if UnixStream::connect(&sock_path).await.is_ok() {
            connected = true;
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    assert!(
        connected,
        "serve_unix should replace a verified stale socket"
    );

    let _ = tx3.send(());
    handle3.await.unwrap().unwrap();
    assert!(!sock_path.exists());
}

fn sha256_hex(bytes: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    let digest = Sha256::digest(bytes);
    digest.iter().map(|b| format!("{b:02x}")).collect()
}

#[tokio::test]
async fn v1_zip_builds_deflate_and_store_archives_with_sha256_seal() {
    use base64::engine::general_purpose::STANDARD as B64;
    use base64::Engine;

    let app = build_router(AppState::new(make_config(1024 * 1024, 8)));
    let text_a = "Hello Enterprise Files! ".repeat(200);
    let text_b = "日本語ドキュメント本文\n".repeat(50);

    for compression in ["deflate", "store"] {
        let payload = serde_json::json!({
            "schemaVersion": 1,
            "tenantId": "tenant-1",
            "operationId": format!("op-zip-{compression}"),
            "compression": compression,
            "maxTotalBytes": 1024 * 1024,
            "entries": [
                {
                    "archivePath": "docs/hello.txt",
                    "sizeBytes": text_a.len(),
                    "modifiedAt": "2026-12-16T09:00:00+09:00",
                    "payloadBase64": B64.encode(text_a.as_bytes())
                },
                {
                    "archivePath": "設計書/メモ.txt",
                    "sizeBytes": text_b.len(),
                    "payloadBase64": B64.encode(text_b.as_bytes())
                },
                {
                    "archivePath": "empty.txt",
                    "sizeBytes": 0,
                    "payloadBase64": ""
                }
            ]
        });

        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/v1/zip")
                    .header(header::AUTHORIZATION, format!("Bearer {TEST_TOKEN}"))
                    .header(header::CONTENT_TYPE, "application/json")
                    .header(CORRELATION_ID_HEADER, format!("zip-{compression}-1"))
                    .body(Body::from(serde_json::to_vec(&payload).unwrap()))
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(
            resp.headers().get(header::CONTENT_TYPE).unwrap(),
            "application/zip"
        );
        assert_eq!(
            resp.headers().get(header::CACHE_CONTROL).unwrap(),
            "no-store"
        );
        assert_eq!(resp.headers().get("x-zip-entry-count").unwrap(), "3");
        assert_eq!(
            resp.headers().get("x-zip-compression").unwrap(),
            compression
        );
        let header_sha = resp
            .headers()
            .get("x-content-sha256")
            .unwrap()
            .to_str()
            .unwrap()
            .to_string();

        let body_bytes = resp.into_body().collect().await.unwrap().to_bytes();
        assert!(body_bytes.starts_with(b"PK\x03\x04"));
        assert_eq!(sha256_hex(&body_bytes), header_sha);
        if compression == "deflate" {
            assert!(body_bytes.len() < text_a.len() + text_b.len());
        }
    }
}

#[tokio::test]
async fn v1_zip_rejects_invalid_base64_size_mismatch_zip_slip_and_bad_timestamp() {
    use base64::engine::general_purpose::STANDARD as B64;
    use base64::Engine;

    let app = build_router(AppState::new(make_config(1024 * 1024, 8)));

    let invalid_cases = [
        serde_json::json!({
            "schemaVersion": 1,
            "tenantId": "t1",
            "operationId": "op-bad-b64",
            "compression": "deflate",
            "maxTotalBytes": 1024,
            "entries": [{
                "archivePath": "a.txt",
                "sizeBytes": 3,
                "payloadBase64": "!!!not-base64!!!"
            }]
        }),
        serde_json::json!({
            "schemaVersion": 1,
            "tenantId": "t1",
            "operationId": "op-size-mismatch",
            "compression": "deflate",
            "maxTotalBytes": 1024,
            "entries": [{
                "archivePath": "a.txt",
                "sizeBytes": 999,
                "payloadBase64": B64.encode(b"abc")
            }]
        }),
        serde_json::json!({
            "schemaVersion": 1,
            "tenantId": "t1",
            "operationId": "op-zip-slip",
            "compression": "store",
            "maxTotalBytes": 1024,
            "entries": [{
                "archivePath": "../escape.txt",
                "sizeBytes": 3,
                "payloadBase64": B64.encode(b"abc")
            }]
        }),
        serde_json::json!({
            "schemaVersion": 1,
            "tenantId": "t1",
            "operationId": "op-bad-ts",
            "compression": "store",
            "maxTotalBytes": 1024,
            "entries": [{
                "archivePath": "a.txt",
                "sizeBytes": 3,
                "modifiedAt": "not-an-iso-timestamp",
                "payloadBase64": B64.encode(b"abc")
            }]
        }),
        serde_json::json!({
            "schemaVersion": 1,
            "tenantId": "t1",
            "operationId": "op-non-ascii-ts",
            "compression": "store",
            "maxTotalBytes": 1024,
            "entries": [{
                "archivePath": "a.txt",
                "sizeBytes": 3,
                "modifiedAt": "2026-01-01T00:00:0éZ",
                "payloadBase64": B64.encode(b"abc")
            }]
        }),
    ];

    for bad in invalid_cases {
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/v1/zip")
                    .header(header::AUTHORIZATION, format!("Bearer {TEST_TOKEN}"))
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(serde_json::to_vec(&bad).unwrap()))
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
        let err: ApiErrorResponse =
            serde_json::from_slice(&resp.into_body().collect().await.unwrap().to_bytes()).unwrap();
        assert_eq!(err.code, "INVALID_REQUEST");
    }
}

#[tokio::test]
async fn v1_extract_handles_plain_text_ooxml_pdf_and_negative_cases() {
    use base64::engine::general_purpose::STANDARD as B64;
    use base64::Engine;

    let app = build_router(AppState::new(make_config(4 * 1024 * 1024, 8)));

    // 1. Plain text
    let plain_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/extract")
                .header(header::AUTHORIZATION, format!("Bearer {TEST_TOKEN}"))
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    serde_json::to_vec(&valid_extract_payload()).unwrap(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(plain_resp.status(), StatusCode::OK);
    let extracted: ExtractTextResponse =
        serde_json::from_slice(&plain_resp.into_body().collect().await.unwrap().to_bytes())
            .unwrap();
    assert_eq!(extracted.extractor, "plain_text");
    assert_eq!(extracted.excerpt, "hello");

    // 2. Build a real .docx via /v1/zip and feed it into /v1/extract
    let docx_xml =
        "<w:document><w:body><w:p><w:t>Extracted DOCX 本文</w:t></w:p></w:body></w:document>";
    let zip_req = serde_json::json!({
        "schemaVersion": 1,
        "tenantId": "tenant-1",
        "operationId": "op-mk-docx",
        "compression": "deflate",
        "maxTotalBytes": 1024 * 1024,
        "entries": [{
            "archivePath": "word/document.xml",
            "sizeBytes": docx_xml.len(),
            "payloadBase64": B64.encode(docx_xml.as_bytes())
        }]
    });
    let docx_zip_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/zip")
                .header(header::AUTHORIZATION, format!("Bearer {TEST_TOKEN}"))
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(serde_json::to_vec(&zip_req).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(docx_zip_resp.status(), StatusCode::OK);
    let docx_bytes = docx_zip_resp
        .into_body()
        .collect()
        .await
        .unwrap()
        .to_bytes();

    let ext_docx_req = serde_json::json!({
        "schemaVersion": 1,
        "tenantId": "tenant-1",
        "operationId": "op-ext-docx",
        "mimeType": "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
        "fileName": "spec.docx",
        "maxOutputChars": 1000,
        "payloadBase64": B64.encode(&docx_bytes)
    });
    let ext_docx_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/extract")
                .header(header::AUTHORIZATION, format!("Bearer {TEST_TOKEN}"))
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(serde_json::to_vec(&ext_docx_req).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(ext_docx_resp.status(), StatusCode::OK);
    let ext_docx: ExtractTextResponse = serde_json::from_slice(
        &ext_docx_resp
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes(),
    )
    .unwrap();
    assert_eq!(ext_docx.extractor, "ooxml_docx");
    assert_eq!(ext_docx.excerpt, "Extracted DOCX 本文");

    // 3. PDF
    let pdf_bytes =
        b"%PDF-1.4\n1 0 obj\n<< /Length 25 >>\nstream\nBT (PDF OK) Tj ET\nendstream\nendobj\n";
    let ext_pdf_req = serde_json::json!({
        "schemaVersion": 1,
        "tenantId": "tenant-1",
        "operationId": "op-ext-pdf",
        "mimeType": "application/pdf",
        "fileName": "report.pdf",
        "maxOutputChars": 1000,
        "payloadBase64": B64.encode(pdf_bytes)
    });
    let ext_pdf_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/extract")
                .header(header::AUTHORIZATION, format!("Bearer {TEST_TOKEN}"))
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(serde_json::to_vec(&ext_pdf_req).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(ext_pdf_resp.status(), StatusCode::OK);
    let ext_pdf: ExtractTextResponse =
        serde_json::from_slice(&ext_pdf_resp.into_body().collect().await.unwrap().to_bytes())
            .unwrap();
    assert_eq!(ext_pdf.extractor, "pdf");
    assert_eq!(ext_pdf.excerpt, "PDF OK");

    // 4. Invalid UTF-8 -> 400 INVALID_REQUEST
    let bad_utf8_req = serde_json::json!({
        "schemaVersion": 1,
        "tenantId": "tenant-1",
        "operationId": "op-bad-utf8",
        "mimeType": "text/plain",
        "fileName": "bad.txt",
        "maxOutputChars": 1000,
        "payloadBase64": B64.encode([0xff_u8, 0xfe])
    });
    let bad_utf8_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/extract")
                .header(header::AUTHORIZATION, format!("Bearer {TEST_TOKEN}"))
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(serde_json::to_vec(&bad_utf8_req).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(bad_utf8_resp.status(), StatusCode::BAD_REQUEST);

    // 5. Unsupported binary -> 422 UNSUPPORTED_FORMAT
    let img_req = serde_json::json!({
        "schemaVersion": 1,
        "tenantId": "tenant-1",
        "operationId": "op-img",
        "mimeType": "image/png",
        "fileName": "img.png",
        "maxOutputChars": 1000,
        "payloadBase64": B64.encode(b"\x89PNG\r\n\x1a\n")
    });
    let img_resp = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/extract")
                .header(header::AUTHORIZATION, format!("Bearer {TEST_TOKEN}"))
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(serde_json::to_vec(&img_req).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(img_resp.status(), StatusCode::UNPROCESSABLE_ENTITY);
}

#[tokio::test]
async fn v1_dlp_scan_enforces_profiles_redos_safety_and_pii_non_leakage() {
    let app = build_router(AppState::new(make_config(8 * 1024 * 1024, 8)));

    // 1. Required profile escalates on credit card without echoing raw PAN
    let req_cc = serde_json::json!({
        "schemaVersion": 1,
        "tenantId": "tenant-1",
        "operationId": "op-dlp-cc",
        "classification": "confidential",
        "profile": "required",
        "text": "Sensitive PAN 4111-1111-1111-1111 attached",
        "rules": [{
            "ruleId": "r-cc",
            "ruleName": "Credit Card",
            "patternType": "builtin_credit_card",
            "action": "escalate_confidential"
        }]
    });
    let resp_cc = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/dlp/scan")
                .header(header::AUTHORIZATION, format!("Bearer {TEST_TOKEN}"))
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(serde_json::to_vec(&req_cc).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp_cc.status(), StatusCode::OK);
    let body_bytes = resp_cc.into_body().collect().await.unwrap().to_bytes();
    let body_str = String::from_utf8(body_bytes.to_vec()).unwrap();
    assert!(!body_str.contains("4111"));
    let parsed: DlpScanResponse = serde_json::from_slice(&body_bytes).unwrap();
    assert_eq!(parsed.outcome, DlpOutcome::Escalate);
    assert!(parsed.matched);
    assert_eq!(parsed.findings[0].match_count, 1);

    // 2. not-required returns uninspected
    let resp_nr = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/dlp/scan")
                .header(header::AUTHORIZATION, format!("Bearer {TEST_TOKEN}"))
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    serde_json::to_vec(&valid_dlp_payload("not-required")).unwrap(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp_nr.status(), StatusCode::OK);
    let nr_parsed: DlpScanResponse =
        serde_json::from_slice(&resp_nr.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(nr_parsed.outcome, DlpOutcome::Uninspected);

    // 3. Invalid custom regex fails closed with 400 INVALID_REQUEST
    let req_bad_re = serde_json::json!({
        "schemaVersion": 1,
        "tenantId": "tenant-1",
        "operationId": "op-dlp-bad-re",
        "classification": "confidential",
        "profile": "required",
        "text": "abc",
        "rules": [{
            "ruleId": "r-bad",
            "ruleName": "Lookaround",
            "patternType": "custom_regex",
            "customPattern": "(?=abc)abc",
            "action": "alert"
        }]
    });
    let resp_bad_re = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/dlp/scan")
                .header(header::AUTHORIZATION, format!("Bearer {TEST_TOKEN}"))
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(serde_json::to_vec(&req_bad_re).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp_bad_re.status(), StatusCode::BAD_REQUEST);
    let bad_re_body = String::from_utf8(
        resp_bad_re
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .to_vec(),
    )
    .unwrap();
    assert!(!bad_re_body.contains("(?=abc)abc"));

    // Invalid regex containing PII-like literal must not echo pattern in 400 response
    let req_bad_pii_re = serde_json::json!({
        "schemaVersion": 1,
        "tenantId": "tenant-1",
        "operationId": "op-dlp-bad-pii-re",
        "classification": "confidential",
        "profile": "required",
        "text": "abc",
        "rules": [{
            "ruleId": "r-bad-pii",
            "ruleName": "BadPii",
            "patternType": "custom_regex",
            "customPattern": "(4111-1111-1111-1111",
            "action": "alert"
        }]
    });
    let resp_bad_pii_re = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/dlp/scan")
                .header(header::AUTHORIZATION, format!("Bearer {TEST_TOKEN}"))
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(serde_json::to_vec(&req_bad_pii_re).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp_bad_pii_re.status(), StatusCode::BAD_REQUEST);
    let bad_pii_body = String::from_utf8(
        resp_bad_pii_re
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .to_vec(),
    )
    .unwrap();
    assert!(!bad_pii_body.contains("4111"));

    // 4. Oversized text under required profile (> 4 MiB) fails closed with 413 LIMIT_EXCEEDED
    let big_text = "a".repeat(4 * 1024 * 1024 + 1);
    let req_big = serde_json::json!({
        "schemaVersion": 1,
        "tenantId": "tenant-1",
        "operationId": "op-dlp-big",
        "classification": "confidential",
        "profile": "required",
        "text": big_text,
        "rules": []
    });
    let resp_big = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/dlp/scan")
                .header(header::AUTHORIZATION, format!("Bearer {TEST_TOKEN}"))
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(serde_json::to_vec(&req_big).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp_big.status(), StatusCode::PAYLOAD_TOO_LARGE);
}

#[tokio::test]
async fn dlp_route_enforces_tighter_8mib_body_limit_under_144mib_default_config() {
    use files_content_engine_server::config::DEFAULT_MAX_BODY_BYTES;
    assert_eq!(DEFAULT_MAX_BODY_BYTES, 144 * 1024 * 1024);

    let app = build_router(AppState::new(make_config(DEFAULT_MAX_BODY_BYTES, 8)));
    let oversized_for_dlp_route = "a".repeat(8 * 1024 * 1024 + 1024);
    let req_body = serde_json::json!({
        "schemaVersion": 1,
        "tenantId": "tenant-1",
        "operationId": "op-dlp-route-cap",
        "classification": "confidential",
        "profile": "required",
        "text": oversized_for_dlp_route,
        "rules": []
    });

    let resp = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/dlp/scan")
                .header(header::AUTHORIZATION, format!("Bearer {TEST_TOKEN}"))
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(serde_json::to_vec(&req_body).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::PAYLOAD_TOO_LARGE);
}

#[tokio::test]
async fn v1_zip_accepts_nested_archive_paths_longer_than_512_chars() {
    use base64::Engine as _;

    let app = build_router(AppState::new(make_config(1024 * 1024, 8)));
    let deep_path = format!("{}/report.txt", "nested-folder-name".repeat(35));
    assert!(deep_path.chars().count() > 600);

    let payload = serde_json::json!({
        "schemaVersion": 1,
        "tenantId": "tenant-1",
        "operationId": "op-zip-long-path",
        "compression": "deflate",
        "maxTotalBytes": 4096,
        "entries": [{
            "archivePath": deep_path,
            "sizeBytes": 5,
            "payloadBase64": base64::engine::general_purpose::STANDARD.encode(b"hello")
        }]
    });

    let resp = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/zip")
                .header(header::AUTHORIZATION, format!("Bearer {TEST_TOKEN}"))
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(serde_json::to_vec(&payload).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
}

#[tokio::test]
async fn v1_zip_and_extract_stream_object_key_from_fs_store_and_enforce_tenant_prefix() {
    use base64::engine::general_purpose::STANDARD as B64;
    use base64::Engine;
    use files_object_store::FsObjectStore;
    use std::sync::Arc;

    let tmp = tempfile::tempdir().unwrap();
    let t1_dir = tmp.path().join("tenants/tenant-1/files");
    let t2_dir = tmp.path().join("tenants/tenant-2/files");
    std::fs::create_dir_all(&t1_dir).unwrap();
    std::fs::create_dir_all(&t2_dir).unwrap();

    let hello_bytes = "Streaming FS objectKey ZIP entry! ".repeat(3000); // > 64 KiB
    std::fs::write(t1_dir.join("hello.txt"), hello_bytes.as_bytes()).unwrap();
    std::fs::write(t2_dir.join("secret.txt"), b"other tenant secret").unwrap();
    let pdf_bytes =
        b"%PDF-1.4\n1 0 obj\n<< /Length 28 >>\nstream\nBT (FS Key PDF) Tj ET\nendstream\nendobj\n";
    std::fs::write(t1_dir.join("report.pdf"), pdf_bytes).unwrap();

    let store = Arc::new(FsObjectStore::new(tmp.path()).unwrap());
    let app = build_router(AppState::with_object_store(
        make_config(1024 * 1024, 8),
        store,
    ));

    // 1. Mixed objectKey + payloadBase64 ZIP DEFLATE
    let zip_payload = serde_json::json!({
        "schemaVersion": 1,
        "tenantId": "tenant-1",
        "operationId": "op-zip-fs-stream",
        "compression": "deflate",
        "maxTotalBytes": 1024 * 1024,
        "entries": [
            {
                "archivePath": "docs/hello.txt",
                "sizeBytes": hello_bytes.len(),
                "objectKey": "tenants/tenant-1/files/hello.txt"
            },
            {
                "archivePath": "docs/inline.txt",
                "sizeBytes": 5,
                "payloadBase64": B64.encode(b"world")
            }
        ]
    });
    let zip_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/zip")
                .header(header::AUTHORIZATION, format!("Bearer {TEST_TOKEN}"))
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(serde_json::to_vec(&zip_payload).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(zip_resp.status(), StatusCode::OK);
    let expected_sha = zip_resp
        .headers()
        .get("x-content-sha256")
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    let archive_bytes = zip_resp.into_body().collect().await.unwrap().to_bytes();
    assert!(archive_bytes.starts_with(b"PK\x03\x04"));
    assert_eq!(sha256_hex(&archive_bytes), expected_sha);
    assert!(archive_bytes.len() < hello_bytes.len());

    // 2. Cross-tenant objectKey rejected -> 400
    let xtenant_zip = serde_json::json!({
        "schemaVersion": 1,
        "tenantId": "tenant-1",
        "operationId": "op-zip-xtenant",
        "compression": "store",
        "maxTotalBytes": 1024,
        "entries": [{
            "archivePath": "steal.txt",
            "sizeBytes": 19,
            "objectKey": "tenants/tenant-2/files/secret.txt"
        }]
    });
    let xtenant_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/zip")
                .header(header::AUTHORIZATION, format!("Bearer {TEST_TOKEN}"))
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(serde_json::to_vec(&xtenant_zip).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(xtenant_resp.status(), StatusCode::BAD_REQUEST);

    // 3. Missing objectKey -> 404
    let missing_zip = serde_json::json!({
        "schemaVersion": 1,
        "tenantId": "tenant-1",
        "operationId": "op-zip-missing",
        "compression": "store",
        "maxTotalBytes": 1024,
        "entries": [{
            "archivePath": "missing.txt",
            "sizeBytes": 5,
            "objectKey": "tenants/tenant-1/files/missing.txt"
        }]
    });
    let missing_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/zip")
                .header(header::AUTHORIZATION, format!("Bearer {TEST_TOKEN}"))
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(serde_json::to_vec(&missing_zip).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(missing_resp.status(), StatusCode::NOT_FOUND);

    // 4. Size mismatch -> 400
    let mismatch_zip = serde_json::json!({
        "schemaVersion": 1,
        "tenantId": "tenant-1",
        "operationId": "op-zip-mismatch",
        "compression": "store",
        "maxTotalBytes": 1024,
        "entries": [{
            "archivePath": "docs/report.pdf",
            "sizeBytes": pdf_bytes.len() - 5,
            "objectKey": "tenants/tenant-1/files/report.pdf"
        }]
    });
    let mismatch_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/zip")
                .header(header::AUTHORIZATION, format!("Bearer {TEST_TOKEN}"))
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(serde_json::to_vec(&mismatch_zip).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(mismatch_resp.status(), StatusCode::BAD_REQUEST);

    // 5. /v1/extract with objectKey
    let extract_req = serde_json::json!({
        "schemaVersion": 1,
        "tenantId": "tenant-1",
        "operationId": "op-ext-fs-pdf",
        "mimeType": "application/pdf",
        "fileName": "report.pdf",
        "maxOutputChars": 1000,
        "objectKey": "tenants/tenant-1/files/report.pdf"
    });
    let extract_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/extract")
                .header(header::AUTHORIZATION, format!("Bearer {TEST_TOKEN}"))
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(serde_json::to_vec(&extract_req).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(extract_resp.status(), StatusCode::OK);
    assert_eq!(
        extract_resp
            .headers()
            .get("x-object-etag")
            .and_then(|v| v.to_str().ok()),
        Some(format!("\"{}\"", sha256_hex(pdf_bytes)).as_str())
    );
    let ext: ExtractTextResponse =
        serde_json::from_slice(&extract_resp.into_body().collect().await.unwrap().to_bytes())
            .unwrap();
    assert_eq!(ext.extractor, "pdf");
    assert_eq!(ext.excerpt, "FS Key PDF");
    assert_eq!(ext.input_sha256, sha256_hex(pdf_bytes));

    // 6. /v1/extract cross-tenant rejected -> 400
    let xtenant_ext = serde_json::json!({
        "schemaVersion": 1,
        "tenantId": "tenant-1",
        "operationId": "op-ext-xtenant",
        "mimeType": "text/plain",
        "fileName": "secret.txt",
        "maxOutputChars": 1000,
        "objectKey": "tenants/tenant-2/files/secret.txt"
    });
    let xtenant_ext_resp = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/extract")
                .header(header::AUTHORIZATION, format!("Bearer {TEST_TOKEN}"))
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(serde_json::to_vec(&xtenant_ext).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(xtenant_ext_resp.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn v1_zip_and_extract_stream_object_key_from_sigv4_s3_store() {
    use axum::extract::{Path as AxumPath, State as AxumState};
    use axum::http::HeaderMap;
    use axum::response::IntoResponse;
    use axum::routing::get;
    use axum::Router;
    use files_object_store::{S3Config, S3ObjectStore};
    use std::collections::HashMap;
    use std::sync::Arc;
    use tokio::net::TcpListener;

    let pdf_bytes =
        b"%PDF-1.4\n1 0 obj\n<< /Length 28 >>\nstream\nBT (S3 Key PDF) Tj ET\nendstream\nendobj\n"
            .to_vec();
    let txt_bytes = "S3 direct streaming text! ".repeat(4000).into_bytes();

    let mut objects = HashMap::new();
    objects.insert(
        "test-bucket/tenants/tenant-1/files/s3.pdf".to_string(),
        pdf_bytes.clone(),
    );
    objects.insert(
        "test-bucket/tenants/tenant-1/files/big.txt".to_string(),
        txt_bytes.clone(),
    );
    let obj_map = Arc::new(objects);

    let s3_router = Router::new()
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
                    if !auth.starts_with("AWS4-HMAC-SHA256 Credential=ce-ak/") {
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
        axum::serve(listener, s3_router).await.unwrap();
    });

    let store = Arc::new(
        S3ObjectStore::new(S3Config {
            endpoint: format!("http://{addr}"),
            connect_proxy: None,
            bucket: "test-bucket".to_string(),
            region: "us-east-1".to_string(),
            access_key_id: "ce-ak".to_string(),
            secret_access_key: "ce-sk".to_string(),
            session_token: None,
            force_path_style: true,
            timeout_ms: 5_000,
            allow_non_loopback: false,
        })
        .unwrap(),
    );

    let app = build_router(AppState::with_object_store(
        make_config(1024 * 1024, 8),
        store,
    ));

    let zip_payload = serde_json::json!({
        "schemaVersion": 1,
        "tenantId": "tenant-1",
        "operationId": "op-zip-s3-1",
        "compression": "deflate",
        "maxTotalBytes": 1024 * 1024,
        "entries": [
            {
                "archivePath": "docs/big.txt",
                "sizeBytes": txt_bytes.len(),
                "objectKey": "tenants/tenant-1/files/big.txt"
            },
            {
                "archivePath": "docs/s3.pdf",
                "sizeBytes": pdf_bytes.len(),
                "objectKey": "tenants/tenant-1/files/s3.pdf"
            }
        ]
    });
    let zip_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/zip")
                .header(header::AUTHORIZATION, format!("Bearer {TEST_TOKEN}"))
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(serde_json::to_vec(&zip_payload).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(zip_resp.status(), StatusCode::OK);
    let sha_hdr = zip_resp
        .headers()
        .get("x-content-sha256")
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    let archive = zip_resp.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(sha256_hex(&archive), sha_hdr);

    let ext_req = serde_json::json!({
        "schemaVersion": 1,
        "tenantId": "tenant-1",
        "operationId": "op-ext-s3-pdf",
        "mimeType": "application/pdf",
        "fileName": "s3.pdf",
        "maxOutputChars": 1000,
        "objectKey": "tenants/tenant-1/files/s3.pdf"
    });
    let ext_resp = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/extract")
                .header(header::AUTHORIZATION, format!("Bearer {TEST_TOKEN}"))
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(serde_json::to_vec(&ext_req).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(ext_resp.status(), StatusCode::OK);
    let ext: ExtractTextResponse =
        serde_json::from_slice(&ext_resp.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(ext.excerpt, "S3 Key PDF");
    assert_eq!(ext.input_sha256, sha256_hex(&pdf_bytes));
}
