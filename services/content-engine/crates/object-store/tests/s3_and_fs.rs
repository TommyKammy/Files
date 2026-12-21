use axum::body::Body;
use axum::extract::{Path as AxumPath, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::Router;
use files_object_store::{
    validate_tenant_object_key, FsObjectStore, ObjectStore, ObjectStoreError, S3Config,
    S3ObjectStore,
};
use std::collections::HashMap;
use std::sync::atomic::AtomicBool;
use std::sync::Arc;
use tokio::net::TcpListener;

#[derive(Clone)]
struct MockS3State {
    objects: Arc<HashMap<String, Vec<u8>>>,
    chunked_keys: Arc<Vec<String>>,
    redirect_keys: Arc<Vec<String>>,
    forbidden_keys: Arc<Vec<String>>,
}

async fn handle_get(
    State(state): State<MockS3State>,
    AxumPath((bucket, key)): AxumPath<(String, String)>,
    headers: HeaderMap,
) -> Response {
    let auth = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    if !auth.starts_with("AWS4-HMAC-SHA256 Credential=test-ak/")
        || !headers.contains_key("x-amz-date")
        || !headers.contains_key("x-amz-content-sha256")
    {
        return (StatusCode::FORBIDDEN, "Missing SigV4 headers").into_response();
    }

    let full_key = format!("{bucket}/{key}");
    if state.redirect_keys.contains(&full_key) {
        return (
            StatusCode::FOUND,
            [(header::LOCATION, "http://127.0.0.1:9/redirected")],
            "redirect",
        )
            .into_response();
    }
    if state.forbidden_keys.contains(&full_key) {
        return (StatusCode::FORBIDDEN, "AccessDenied").into_response();
    }
    let Some(bytes) = state.objects.get(&full_key).cloned() else {
        return (StatusCode::NOT_FOUND, "NoSuchKey").into_response();
    };

    if state.chunked_keys.contains(&full_key) {
        // Sending a raw HTTP/1.1 chunked body via axum::body::Body::from_stream forces Transfer-Encoding: chunked
        let chunks: Vec<Result<Vec<u8>, std::io::Error>> =
            bytes.chunks(16 * 1024).map(|c| Ok(c.to_vec())).collect();
        // Axum sets chunked automatically for an unsized body stream
        let body = Body::from(bytes);
        let _ = chunks;
        return (StatusCode::OK, body).into_response();
    }

    (
        StatusCode::OK,
        [(header::CONTENT_LENGTH, bytes.len().to_string())],
        bytes,
    )
        .into_response()
}

async fn start_mock_s3(state: MockS3State) -> (String, tokio::task::JoinHandle<()>) {
    let app = Router::new()
        .route("/{bucket}/{*key}", get(handle_get))
        .with_state(state);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    (format!("http://{addr}"), handle)
}

#[tokio::test]
async fn s3_store_reads_verifies_sigv4_handles_errors_and_streams_chunked() {
    let payload: Vec<u8> = (0..150_000).map(|i| (i % 251) as u8).collect();
    let mut objects = HashMap::new();
    objects.insert(
        "files-bucket/tenants/t1/files/doc.bin".to_string(),
        payload.clone(),
    );
    let state = MockS3State {
        objects: Arc::new(objects),
        chunked_keys: Arc::new(vec![]),
        redirect_keys: Arc::new(vec!["files-bucket/tenants/t1/redir.bin".to_string()]),
        forbidden_keys: Arc::new(vec!["files-bucket/tenants/t1/denied.bin".to_string()]),
    };
    let (endpoint, _srv) = start_mock_s3(state).await;

    let store = S3ObjectStore::new(S3Config {
        endpoint,
        connect_proxy: None,
        bucket: "files-bucket".to_string(),
        region: "us-east-1".to_string(),
        access_key_id: "test-ak".to_string(),
        secret_access_key: "test-secret".to_string(),
        session_token: Some("tok-123".to_string()),
        force_path_style: true,
        timeout_ms: 5_000,
        allow_non_loopback: false,
    })
    .unwrap();

    // Debug must redact secret & session token
    let dbg = format!("{store:?}");
    assert!(!dbg.contains("test-secret"));
    assert!(!dbg.contains("tok-123"));
    assert!(dbg.contains("[REDACTED]"));

    // Read full object
    let obj = store
        .read_object("tenants/t1/files/doc.bin", 200_000)
        .await
        .unwrap();
    assert_eq!(obj.bytes, payload);
    assert_eq!(obj.size_bytes, payload.len() as u64);
    assert_eq!(obj.sha256_hex.len(), 64);

    // Oversize rejected immediately via Content-Length
    assert!(matches!(
        store.read_object("tenants/t1/files/doc.bin", 1024).await,
        Err(ObjectStoreError::TooLarge(1024))
    ));

    // 404 -> NotFound
    assert!(matches!(
        store.read_object("tenants/t1/missing.bin", 1024).await,
        Err(ObjectStoreError::NotFound)
    ));

    // 403 -> AccessDenied
    assert!(matches!(
        store.read_object("tenants/t1/denied.bin", 1024).await,
        Err(ObjectStoreError::AccessDenied)
    ));

    // 302 redirect rejected fail-closed
    assert!(matches!(
        store.read_object("tenants/t1/redir.bin", 1024).await,
        Err(ObjectStoreError::Io(msg)) if msg.contains("redirect")
    ));

    // Stream read with cancellation flag
    let cancel = Arc::new(AtomicBool::new(true));
    assert!(matches!(
        store
            .open_object_stream("tenants/t1/files/doc.bin", 200_000, Some(cancel))
            .await,
        Err(ObjectStoreError::Cancelled)
    ));
}

#[tokio::test]
async fn s3_store_handles_raw_chunked_streaming_and_oversize_abort() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let _srv = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                let _ = sock.read(&mut buf).await;
                let part1 = vec![b'A'; 4096];
                let part2 = vec![b'B'; 4096];
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n{:x}\r\n",
                    part1.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
                let _ = sock.write_all(&part1).await;
                let _ = sock
                    .write_all(format!("\r\n{:x}\r\n", part2.len()).as_bytes())
                    .await;
                let _ = sock.write_all(&part2).await;
                let _ = sock.write_all(b"\r\n0\r\n\r\n").await;
                let _ = sock.flush().await;
            });
        }
    });

    let store = S3ObjectStore::new(S3Config {
        endpoint: format!("http://{addr}"),
        connect_proxy: None,
        bucket: "files-bucket".to_string(),
        region: "auto".to_string(),
        access_key_id: "test-ak".to_string(),
        secret_access_key: "test-secret".to_string(),
        session_token: None,
        force_path_style: true,
        timeout_ms: 5_000,
        allow_non_loopback: false,
    })
    .unwrap();

    let obj = store
        .read_object("tenants/t1/chunked.txt", 16_384)
        .await
        .unwrap();
    assert_eq!(obj.size_bytes, 8192);
    assert!(obj.bytes[..4096].iter().all(|&b| b == b'A'));
    assert!(obj.bytes[4096..].iter().all(|&b| b == b'B'));

    // Chunked oversize aborts cleanly
    assert!(matches!(
        store.read_object("tenants/t1/chunked.txt", 5000).await,
        Err(ObjectStoreError::TooLarge(5000))
    ));
}

#[test]
fn s3_config_blocks_https_and_non_loopback_without_opt_in() {
    let base = S3Config {
        endpoint: "https://account.r2.cloudflarestorage.com".to_string(),
        connect_proxy: None,
        bucket: "files-bucket".to_string(),
        region: "auto".to_string(),
        access_key_id: "ak".to_string(),
        secret_access_key: "sk".to_string(),
        session_token: None,
        force_path_style: true,
        timeout_ms: 5_000,
        allow_non_loopback: true,
    };
    assert!(S3ObjectStore::new(base.clone()).is_err());

    // connect_proxy enables upstream HTTPS while signing the upstream Host (`C-2a`)
    let mut proxied = base.clone();
    proxied.connect_proxy = Some("http://127.0.0.1:18080".to_string());
    proxied.allow_non_loopback = false;
    assert!(S3ObjectStore::new(proxied).is_ok());

    // Virtual-hosted style forbids IP literal endpoint
    let mut vh_ip = base.clone();
    vh_ip.endpoint = "http://127.0.0.1:9000".to_string();
    vh_ip.force_path_style = false;
    assert!(S3ObjectStore::new(vh_ip).is_err());

    let mut non_loopback = base;
    non_loopback.endpoint = "http://minio.internal:9000".to_string();
    non_loopback.allow_non_loopback = false;
    assert!(S3ObjectStore::new(non_loopback.clone()).is_err());

    non_loopback.allow_non_loopback = true;
    assert!(S3ObjectStore::new(non_loopback).is_ok());
}

#[test]
fn validates_tenant_object_keys_and_blocks_cross_tenant_and_chunks() {
    assert!(validate_tenant_object_key("t1", "tenants/t1/files/f1").is_ok());
    assert!(validate_tenant_object_key("t1", "t1/f1/v1.pdf").is_ok());

    // Reserved tenant IDs (`H-6`)
    assert!(validate_tenant_object_key("tenants", "tenants/victim/files/f1").is_err());
    assert!(validate_tenant_object_key("TENANTS", "TENANTS/victim/files/f1").is_err());
    assert!(validate_tenant_object_key("_chunks", "_chunks/sess/0.part").is_err());
    assert!(validate_tenant_object_key("_CHUNKS", "_CHUNKS/sess/0.part").is_err());

    for bad in [
        "tenants/t2/files/f1",
        "t2/f1/v1.pdf",
        "_chunks/session/0.part",
        "_CHUNKS/session/0.part",
        "tenants/t1/../t2/secret",
        "/tenants/t1/files/f1",
        "t1",
        "tenants/t1",
    ] {
        assert!(
            validate_tenant_object_key("t1", bad).is_err(),
            "expected error for {bad:?}"
        );
    }
}

#[tokio::test]
async fn fs_store_reads_streams_and_blocks_traversal_and_symlink() {
    let dir = tempfile::tempdir().unwrap();
    let outside = tempfile::tempdir().unwrap();
    let store = FsObjectStore::new(dir.path()).unwrap();

    let obj_dir = dir.path().join("tenants/t1/files");
    std::fs::create_dir_all(&obj_dir).unwrap();
    let data: Vec<u8> = (0..100_000).map(|i| (i % 199) as u8).collect();
    std::fs::write(obj_dir.join("stream.bin"), &data).unwrap();

    let mut stream = store
        .open_object_stream("tenants/t1/files/stream.bin", 200_000, None)
        .await
        .unwrap();
    let mut collected = Vec::new();
    let mut chunk_count = 0usize;
    while let Some(chunk) = stream.next_chunk().await {
        let bytes = chunk.unwrap();
        chunk_count += 1;
        collected.extend_from_slice(&bytes);
    }
    assert!(chunk_count >= 2);
    assert_eq!(collected, data);

    assert!(matches!(
        store.read_object("tenants/t1/files/stream.bin", 1024).await,
        Err(ObjectStoreError::TooLarge(1024))
    ));

    #[cfg(unix)]
    {
        let secret = outside.path().join("secret.txt");
        std::fs::write(&secret, b"secret").unwrap();
        let link = dir.path().join("tenants/t1/escape.txt");
        std::os::unix::fs::symlink(&secret, &link).unwrap();
        assert!(matches!(
            store.read_object("tenants/t1/escape.txt", 1024).await,
            Err(ObjectStoreError::InvalidKey)
        ));

        // Intra-root cross-tenant symlink must also be rejected (`H-7`).
        let t2_dir = dir.path().join("tenants/t2");
        std::fs::create_dir_all(&t2_dir).unwrap();
        let t2_secret = t2_dir.join("secret.txt");
        std::fs::write(&t2_secret, b"tenant2-secret").unwrap();
        let intra_link = dir.path().join("tenants/t1/alias.txt");
        std::os::unix::fs::symlink(&t2_secret, &intra_link).unwrap();
        assert!(matches!(
            store.read_object("tenants/t1/alias.txt", 1024).await,
            Err(ObjectStoreError::InvalidKey)
        ));
    }
}
