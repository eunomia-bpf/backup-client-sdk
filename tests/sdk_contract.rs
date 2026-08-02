use std::{collections::BTreeMap, sync::Arc, time::Duration};

use akeep_backup_client_sdk::{
    AkeepClient, AkeepSdkError, CredentialStatus, DevicePairingInput, DownloadEncryptedFileInput,
    ListObjectsOptions, MemoryCredentialStore, StoredDeviceCredential, UploadEncryptedFileInput,
    WaitOptions,
};
use axum::{
    Json, Router,
    body::{Body, to_bytes},
    extract::{Request, State},
    http::{HeaderMap, Method, StatusCode},
    response::{IntoResponse, Response},
    routing::any,
};
use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
use md5::{Digest, Md5};
use serde_json::{Value, json};
use tokio::{fs::File, io::AsyncWriteExt, net::TcpListener, sync::Mutex};
use tokio_util::sync::CancellationToken;

const PART_BYTES: usize = 64 * 1024 * 1024;
const DEVICE_TOKEN: &str = "test-device-token-never-log";

#[derive(Clone, Default)]
struct MockState {
    inner: Arc<Mutex<MockInner>>,
}

#[derive(Default)]
struct MockInner {
    expected_bytes: usize,
    object_id: String,
    uploaded: Vec<u8>,
    parts: BTreeMap<u32, Vec<u8>>,
    force_internal_error: bool,
}

async fn spawn_server() -> (String, MockState) {
    let state = MockState::default();
    let app = Router::new()
        .fallback(any(mock_handler))
        .with_state(state.clone());
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind mock");
    let address = listener.local_addr().expect("mock address");
    tokio::spawn(async move {
        axum::serve(listener, app).await.expect("serve mock");
    });
    (format!("http://{address}/"), state)
}

async fn mock_handler(State(state): State<MockState>, request: Request) -> Response {
    let method = request.method().clone();
    let path = request.uri().path().to_owned();
    let headers = request.headers().clone();
    let body = match to_bytes(request.into_body(), 80 * 1024 * 1024).await {
        Ok(body) => body,
        Err(_) => return StatusCode::PAYLOAD_TOO_LARGE.into_response(),
    };

    if method == Method::POST && path == "/api/v1/device-authorizations" {
        return response(
            StatusCode::CREATED,
            json!({
                "authorization_id": "auth_1",
                "code": "AK-ABCD-EFGH",
                "poll_secret": "poll-secret-with-at-least-thirty-two-characters",
                "status": "pending",
                "expires_at": "2099-01-01T00:00:00Z"
            }),
        );
    }
    if method == Method::GET && path == "/api/v1/device-authorizations/AK-ABCD-EFGH" {
        if header(&headers, "x-akeep-poll-secret")
            != Some("poll-secret-with-at-least-thirty-two-characters")
        {
            return api_error(StatusCode::UNAUTHORIZED, "bad_poll_secret");
        }
        return response(
            StatusCode::OK,
            json!({
                "authorization_id": "auth_1",
                "status": "approved",
                "device_name": "Integration Mac",
                "platform": "macOS",
                "expires_at": "2099-01-01T00:00:00Z"
            }),
        );
    }
    if method == Method::POST && path == "/api/v1/device-authorizations/AK-ABCD-EFGH/exchange" {
        return response(
            StatusCode::OK,
            json!({
                "device_id": "dev_1",
                "token": DEVICE_TOKEN,
                "token_type": "Bearer",
                "scopes": ["objects:read", "objects:write"]
            }),
        );
    }

    if path.starts_with("/api/v1/") && !authorized(&headers) {
        return api_error(StatusCode::UNAUTHORIZED, "device_credential_invalid");
    }
    if method == Method::GET && path == "/api/v1/me" {
        if state.inner.lock().await.force_internal_error {
            return response(
                StatusCode::INTERNAL_SERVER_ERROR,
                json!({
                    "error": {
                        "code": "internal_error",
                        "message": "do not expose ak_dev_secret or https://r2.example/signed?secret=yes",
                        "request_id": "req_redaction"
                    }
                }),
            );
        }
        return response(
            StatusCode::OK,
            json!({
                "id": "user_1",
                "name": "SDK Test",
                "email": "sdk@example.invalid",
                "status": "active",
                "is_admin": false,
                "plan": "pro",
                "created_at": "2026-08-01T00:00:00Z",
                "source": "local_d1"
            }),
        );
    }
    if method == Method::GET && path == "/api/v1/usage" {
        let inner = state.inner.lock().await;
        return response(
            StatusCode::OK,
            json!({
                "quota_bytes": 5368709120_i64,
                "used_bytes": inner.uploaded.len() as i64,
                "reserved_bytes": 0,
                "object_count": if inner.uploaded.is_empty() { 0 } else { 1 },
                "source": "local_d1"
            }),
        );
    }
    if method == Method::POST && path == "/api/v1/uploads" {
        let value: Value = serde_json::from_slice(&body).expect("create upload JSON");
        let expected = value["expected_bytes"].as_u64().expect("expected bytes") as usize;
        let content_md5 = value["content_md5"].as_str().expect("content MD5");
        let content_type = value["content_type"].as_str().expect("content type");
        let object_id = if expected > PART_BYTES {
            "obj_multipart"
        } else {
            "obj_single"
        };
        {
            let mut inner = state.inner.lock().await;
            inner.expected_bytes = expected;
            inner.object_id = object_id.to_owned();
            inner.uploaded.clear();
            inner.parts.clear();
        }
        if expected > PART_BYTES {
            return response(
                StatusCode::CREATED,
                json!({
                    "upload_id": "upl_multipart",
                    "object_id": object_id,
                    "upload_mode": "multipart",
                    "part_size": PART_BYTES,
                    "part_count": expected.div_ceil(PART_BYTES),
                    "expires_at": "2099-01-01T00:00:00Z"
                }),
            );
        }
        return response(
            StatusCode::CREATED,
            json!({
                "upload_id": "upl_single",
                "object_id": object_id,
                "upload_mode": "single",
                "method": "PUT",
                "upload_url": absolute_url(&headers, "/storage/single"),
                "required_headers": {
                    "content-length": expected.to_string(),
                    "content-md5": content_md5,
                    "content-type": content_type,
                    "if-none-match": "*"
                },
                "expires_at": "2099-01-01T00:00:00Z"
            }),
        );
    }
    if method == Method::PUT && path == "/storage/single" {
        if header(&headers, "if-none-match") != Some("*") {
            return StatusCode::PRECONDITION_FAILED.into_response();
        }
        let mut inner = state.inner.lock().await;
        if body.len() != inner.expected_bytes
            || header(&headers, "content-md5") != Some(&md5(&body))
        {
            return StatusCode::BAD_REQUEST.into_response();
        }
        inner.uploaded = body.to_vec();
        return (StatusCode::OK, [("etag", "\"single-etag\"")]).into_response();
    }
    if method == Method::POST && path.contains("/parts/") && path.ends_with("/url") {
        let part_number = path
            .split('/')
            .nth(6)
            .and_then(|value| value.parse::<u32>().ok())
            .expect("part number");
        let value: Value = serde_json::from_slice(&body).expect("part JSON");
        let content_md5 = value["content_md5"].as_str().expect("part MD5");
        let expected_total = state.inner.lock().await.expected_bytes;
        let offset = (part_number as usize - 1) * PART_BYTES;
        let expected = (expected_total - offset).min(PART_BYTES);
        return response(
            StatusCode::OK,
            json!({
                "upload_id": "upl_multipart",
                "part_number": part_number,
                "expected_bytes": expected,
                "method": "PUT",
                "upload_url": absolute_url(&headers, &format!("/storage/part/{part_number}")),
                "required_headers": {
                    "content-length": expected.to_string(),
                    "content-md5": content_md5,
                    "content-type": "application/octet-stream"
                },
                "expires_at": "2099-01-01T00:00:00Z"
            }),
        );
    }
    if method == Method::PUT && path.starts_with("/storage/part/") {
        let part_number = path
            .rsplit('/')
            .next()
            .and_then(|value| value.parse::<u32>().ok())
            .expect("part number");
        if header(&headers, "content-md5") != Some(&md5(&body)) {
            return StatusCode::BAD_REQUEST.into_response();
        }
        state
            .inner
            .lock()
            .await
            .parts
            .insert(part_number, body.to_vec());
        return (
            StatusCode::OK,
            [("etag", format!("\"part-{part_number}\""))],
        )
            .into_response();
    }
    if method == Method::POST && path.ends_with("/complete") {
        let mut inner = state.inner.lock().await;
        if !inner.parts.is_empty() {
            inner.uploaded = inner
                .parts
                .values()
                .flat_map(|part| part.iter().copied())
                .collect();
        }
        if inner.uploaded.len() != inner.expected_bytes {
            return api_error(StatusCode::CONFLICT, "upload_size_mismatch");
        }
        return response(StatusCode::OK, object_response(&inner));
    }
    if method == Method::POST && path.ends_with("/abort") {
        return response(
            StatusCode::OK,
            json!({
                "upload_id": if path.contains("multipart") { "upl_multipart" } else { "upl_single" },
                "status": "aborted",
                "source": "local_mock"
            }),
        );
    }
    if method == Method::GET && path == "/api/v1/objects" {
        let inner = state.inner.lock().await;
        let items = if inner.uploaded.is_empty() {
            Vec::new()
        } else {
            vec![object_record(&inner, Some("Integration Mac"))]
        };
        return response(
            StatusCode::OK,
            json!({"items": items, "next_cursor": null, "source": "local_d1"}),
        );
    }
    if method == Method::GET && path.starts_with("/api/v1/objects/") {
        let inner = state.inner.lock().await;
        return response(StatusCode::OK, object_response(&inner));
    }
    if method == Method::POST && path.ends_with("/download-url") {
        let inner = state.inner.lock().await;
        return response(
            StatusCode::OK,
            json!({
                "object_id": inner.object_id,
                "method": "GET",
                "download_url": absolute_url(&headers, "/storage/download"),
                "expires_at": "2099-01-01T00:00:00Z",
                "source": "local_mock"
            }),
        );
    }
    if method == Method::GET && path == "/storage/download" {
        return Body::from(state.inner.lock().await.uploaded.clone()).into_response();
    }
    if method == Method::DELETE && path.starts_with("/api/v1/objects/") {
        state.inner.lock().await.uploaded.clear();
        return StatusCode::NO_CONTENT.into_response();
    }
    StatusCode::NOT_FOUND.into_response()
}

fn authorized(headers: &HeaderMap) -> bool {
    header(headers, "authorization") == Some(&format!("Bearer {DEVICE_TOKEN}"))
}

fn header<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    headers.get(name).and_then(|value| value.to_str().ok())
}

fn absolute_url(headers: &HeaderMap, path: &str) -> String {
    format!("http://{}{path}", header(headers, "host").expect("host"))
}

fn md5(bytes: &[u8]) -> String {
    BASE64.encode(Md5::digest(bytes))
}

fn object_record(inner: &MockInner, device_name: Option<&str>) -> Value {
    json!({
        "id": inner.object_id,
        "user_id": "user_1",
        "display_name": "integration.akp",
        "source": "backup-client",
        "size_bytes": inner.uploaded.len(),
        "content_type": "application/octet-stream",
        "status": "verified",
        "created_at": "2026-08-01T00:00:00Z",
        "integrity": {"algorithm": "aead"},
        "device_name": device_name
    })
}

fn object_response(inner: &MockInner) -> Value {
    let mut object = object_record(inner, None);
    object
        .as_object_mut()
        .expect("object")
        .remove("device_name");
    json!({"object": object, "source": "local_mock"})
}

fn response(status: StatusCode, value: Value) -> Response {
    (status, Json(value)).into_response()
}

fn api_error(status: StatusCode, code: &str) -> Response {
    response(
        status,
        json!({
            "error": {
                "code": code,
                "message": "stable test message",
                "request_id": "req_test"
            }
        }),
    )
}

fn authenticated_client(base_url: &str) -> AkeepClient {
    AkeepClient::builder()
        .base_url(base_url)
        .credential_store(Arc::new(MemoryCredentialStore::new(Some(
            StoredDeviceCredential::new("dev_1", DEVICE_TOKEN),
        ))))
        .max_attempts(2)
        .retry_base_delay(Duration::from_millis(1))
        .build()
        .expect("client")
}

#[tokio::test]
async fn pairing_identity_usage_and_secret_redaction() {
    let (base_url, state) = spawn_server().await;
    let store = Arc::new(MemoryCredentialStore::default());
    let client = AkeepClient::builder()
        .base_url(&base_url)
        .credential_store(store)
        .max_attempts(1)
        .build()
        .expect("client");

    let pairing = client
        .auth()
        .start_device_pairing(DevicePairingInput {
            device_name: "Integration Mac".to_owned(),
            platform: "macOS".to_owned(),
        })
        .await
        .expect("pairing");
    assert_eq!(pairing.user_code(), "AK-ABCD-EFGH");
    assert!(!format!("{pairing:?}").contains("poll-secret-with"));
    client
        .auth()
        .wait_for_approval(pairing, WaitOptions::default())
        .await
        .expect("approval");
    assert_eq!(
        client.auth().credential_status().await.expect("status"),
        CredentialStatus::Present {
            device_id: "dev_1".to_owned()
        }
    );
    let identity = client.account().identity().await.expect("identity");
    assert_eq!(identity.email, "sdk@example.invalid");
    let usage = client.account().usage().await.expect("usage");
    assert_eq!(usage.quota_bytes, 5_368_709_120);

    state.inner.lock().await.force_internal_error = true;
    let error = client
        .account()
        .identity()
        .await
        .expect_err("internal error");
    let debug = format!("{error:?}");
    assert!(matches!(error, AkeepSdkError::Internal { .. }));
    assert!(!debug.contains("ak_dev_secret"));
    assert!(!debug.contains("r2.example"));
    assert!(!debug.contains("secret=yes"));
}

#[tokio::test]
async fn single_upload_list_download_and_delete_round_trip() {
    let (base_url, _state) = spawn_server().await;
    let client = authenticated_client(&base_url);
    let directory = tempfile::tempdir().expect("tempdir");
    let source = directory.path().join("encrypted.akp");
    let destination = directory.path().join("downloaded.akp");
    let payload = b"opaque encrypted backup body";
    tokio::fs::write(&source, payload)
        .await
        .expect("write source");

    let object = client
        .objects()
        .upload_encrypted_file(UploadEncryptedFileInput::encrypted_archive(
            &source,
            "snapshot-single",
            "integration.akp",
        ))
        .await
        .expect("upload");
    assert_eq!(object.size_bytes, payload.len() as u64);
    let listed = client
        .objects()
        .list(ListObjectsOptions::default())
        .await
        .expect("list");
    assert_eq!(listed.items.len(), 1);

    client
        .objects()
        .download_encrypted_file(DownloadEncryptedFileInput {
            object_id: object.id.clone(),
            destination: destination.clone(),
            progress: None,
            cancellation: CancellationToken::new(),
        })
        .await
        .expect("download");
    assert_eq!(tokio::fs::read(&destination).await.expect("read"), payload);
    client.objects().delete(&object.id).await.expect("delete");
    assert!(
        client
            .objects()
            .list(ListObjectsOptions::default())
            .await
            .expect("list empty")
            .items
            .is_empty()
    );
}

#[tokio::test]
async fn multipart_upload_uses_fixed_bounded_parts() {
    let (base_url, state) = spawn_server().await;
    let client = authenticated_client(&base_url);
    let directory = tempfile::tempdir().expect("tempdir");
    let source = directory.path().join("multipart.akp");
    let mut file = File::create(&source).await.expect("create source");
    let chunk = vec![0xA5; 1024 * 1024];
    for _ in 0..64 {
        file.write_all(&chunk).await.expect("write chunk");
    }
    file.write_all(&[0x5A]).await.expect("write tail");
    file.flush().await.expect("flush");

    let object = client
        .objects()
        .upload_encrypted_file(UploadEncryptedFileInput::encrypted_archive(
            &source,
            "snapshot-multipart",
            "multipart.akp",
        ))
        .await
        .expect("multipart upload");
    assert_eq!(object.size_bytes, PART_BYTES as u64 + 1);
    let inner = state.inner.lock().await;
    assert_eq!(inner.parts.len(), 2);
    assert_eq!(inner.parts[&1].len(), PART_BYTES);
    assert_eq!(inner.parts[&2].len(), 1);
}

#[tokio::test]
async fn cancellation_and_configuration_fail_closed() {
    let invalid = AkeepClient::builder()
        .base_url("http://example.com")
        .credential_store(Arc::new(MemoryCredentialStore::default()))
        .build();
    assert!(matches!(invalid, Err(AkeepSdkError::Configuration(_))));

    let (base_url, _state) = spawn_server().await;
    let client = authenticated_client(&base_url);
    let directory = tempfile::tempdir().expect("tempdir");
    let source = directory.path().join("cancel.akp");
    tokio::fs::write(&source, b"cancelled")
        .await
        .expect("write");
    let cancellation = CancellationToken::new();
    cancellation.cancel();
    let mut input =
        UploadEncryptedFileInput::encrypted_archive(source, "snapshot-cancelled", "cancel.akp");
    input.cancellation = cancellation;
    assert!(matches!(
        client.objects().upload_encrypted_file(input).await,
        Err(AkeepSdkError::Cancelled)
    ));

    let credential = StoredDeviceCredential::new("dev_secret", "ak_dev_super_secret");
    let debug = format!("{credential:?}");
    assert!(!debug.contains("ak_dev_super_secret"));
}
