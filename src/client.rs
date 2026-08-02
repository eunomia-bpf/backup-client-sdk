use std::{
    collections::HashMap,
    fmt,
    path::Path,
    sync::Arc,
    sync::atomic::{AtomicU64, Ordering},
    time::{Duration, SystemTime},
};

use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
use chrono::{DateTime, FixedOffset, Utc};
use futures_util::{StreamExt, TryStreamExt};
use md5::{Digest, Md5};
use reqwest::{
    Method, StatusCode,
    header::{
        AUTHORIZATION, CONTENT_LENGTH, COOKIE, ETAG, HeaderMap, HeaderName, HeaderValue,
        PROXY_AUTHORIZATION, RETRY_AFTER,
    },
};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use tokio::{
    fs::{self, File, OpenOptions},
    io::{AsyncReadExt, AsyncWriteExt},
};
use tokio_util::{io::ReaderStream, sync::CancellationToken};
use url::Url;
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::{
    AkeepSdkError, CredentialStatus, CredentialStore, DevicePairingInput,
    DownloadEncryptedFileInput, DownloadedObject, ListObjectsOptions, ObjectList, ObjectRecord,
    PairingStatus, StoredDeviceCredential, TransferPhase, TransferProgress,
    UploadEncryptedFileInput, UsageSummary, WaitOptions,
    models::{self},
    types::{AccountPlan, AccountStatus, AccountSummary, Integrity, ProgressCallback},
};

const MAX_CONTROL_RESPONSE_BYTES: usize = 64 * 1024;
const MULTIPART_PART_BYTES: u64 = 64 * 1024 * 1024;

// OpenAPI Generator 7.24.0 emits an invalid nested `upload_mode` requirement
// for this tagged oneOf. Keep the generator output private for drift evidence,
// but deserialize this single affected wire union with the documented fallback
// allowed by ADR 0002.
#[derive(Deserialize)]
#[serde(tag = "upload_mode")]
enum UploadAuthorization {
    #[serde(rename = "single")]
    Single {
        upload_id: String,
        object_id: String,
        method: String,
        upload_url: String,
        required_headers: HashMap<String, String>,
        expires_at: DateTime<FixedOffset>,
    },
    #[serde(rename = "multipart")]
    Multipart {
        upload_id: String,
        object_id: String,
        part_size: u64,
        part_count: i32,
        expires_at: DateTime<FixedOffset>,
    },
}

#[derive(Clone)]
pub struct AkeepClient {
    base_url: Url,
    http: reqwest::Client,
    credential_store: Arc<dyn CredentialStore>,
    max_attempts: u8,
    retry_base_delay: Duration,
}

impl fmt::Debug for AkeepClient {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("AkeepClient")
            .field("base_origin", &self.base_url.origin().ascii_serialization())
            .field("max_attempts", &self.max_attempts)
            .finish_non_exhaustive()
    }
}

impl AkeepClient {
    pub fn builder() -> AkeepClientBuilder {
        AkeepClientBuilder::default()
    }

    pub fn auth(&self) -> AuthApi<'_> {
        AuthApi { client: self }
    }

    pub fn account(&self) -> AccountApi<'_> {
        AccountApi { client: self }
    }

    pub fn objects(&self) -> ObjectsApi<'_> {
        ObjectsApi { client: self }
    }

    async fn device_token(&self) -> Result<Zeroizing<String>, AkeepSdkError> {
        let credential = self
            .credential_store
            .load_device_credential()
            .await?
            .ok_or(AkeepSdkError::Authentication { request_id: None })?;
        Ok(Zeroizing::new(credential.token().to_owned()))
    }

    fn endpoint(&self, path: &str) -> Result<Url, AkeepSdkError> {
        self.base_url
            .join(path.trim_start_matches('/'))
            .map_err(|_| AkeepSdkError::Configuration("base URL cannot resolve API paths"))
    }

    async fn send_json<T, B>(
        &self,
        method: Method,
        path: &str,
        body: Option<&B>,
        authenticated: bool,
        extra_headers: &HeaderMap,
        retry_safe: bool,
    ) -> Result<T, AkeepSdkError>
    where
        T: DeserializeOwned,
        B: Serialize + ?Sized,
    {
        let body = body
            .map(serde_json::to_value)
            .transpose()
            .map_err(|_| AkeepSdkError::InvalidResponse("request serialization failed"))?;
        let bytes = self
            .send_control(
                method,
                path,
                body.as_ref(),
                authenticated,
                extra_headers,
                retry_safe,
            )
            .await?
            .ok_or(AkeepSdkError::InvalidResponse("expected a JSON response"))?;
        serde_json::from_slice(&bytes)
            .map_err(|_| AkeepSdkError::InvalidResponse("response did not match the API contract"))
    }

    async fn send_empty<B>(
        &self,
        method: Method,
        path: &str,
        body: Option<&B>,
        authenticated: bool,
        retry_safe: bool,
    ) -> Result<(), AkeepSdkError>
    where
        B: Serialize + ?Sized,
    {
        let body = body
            .map(serde_json::to_value)
            .transpose()
            .map_err(|_| AkeepSdkError::InvalidResponse("request serialization failed"))?;
        self.send_control(
            method,
            path,
            body.as_ref(),
            authenticated,
            &HeaderMap::new(),
            retry_safe,
        )
        .await?;
        Ok(())
    }

    async fn send_control(
        &self,
        method: Method,
        path: &str,
        body: Option<&serde_json::Value>,
        authenticated: bool,
        extra_headers: &HeaderMap,
        retry_safe: bool,
    ) -> Result<Option<Vec<u8>>, AkeepSdkError> {
        let endpoint = self.endpoint(path)?;
        let token = if authenticated {
            Some(self.device_token().await?)
        } else {
            None
        };
        let mut last_retry_after = None;

        for attempt in 0..self.max_attempts {
            let mut request = self
                .http
                .request(method.clone(), endpoint.clone())
                .headers(extra_headers.clone());
            if let Some(token) = token.as_ref() {
                request = request.bearer_auth(token.as_str());
            }
            if let Some(body) = body {
                request = request.json(body);
            }

            let response = match request.send().await {
                Ok(response) => response,
                Err(_) if retry_safe && attempt + 1 < self.max_attempts => {
                    tokio::time::sleep(self.retry_delay(attempt)).await;
                    continue;
                }
                Err(_) => return Err(AkeepSdkError::RetryableTransport),
            };

            let status = response.status();
            let retry_after = parse_retry_after(response.headers());
            if retry_safe && retryable_status(status) && attempt + 1 < self.max_attempts {
                last_retry_after = retry_after;
                tokio::time::sleep(
                    retry_after
                        .unwrap_or_else(|| self.retry_delay(attempt))
                        .min(Duration::from_secs(15)),
                )
                .await;
                continue;
            }

            let bytes = read_limited(response).await?;
            if status.is_success() {
                return if status == StatusCode::NO_CONTENT || bytes.is_empty() {
                    Ok(None)
                } else {
                    Ok(Some(bytes))
                };
            }
            return Err(map_api_error(
                status,
                &bytes,
                retry_after.or(last_retry_after),
            ));
        }

        Err(AkeepSdkError::RetryableTransport)
    }

    fn retry_delay(&self, attempt: u8) -> Duration {
        let multiplier = 1_u32 << u32::from(attempt.min(5));
        self.retry_base_delay
            .saturating_mul(multiplier)
            .min(Duration::from_secs(8))
    }
}

#[derive(Default)]
pub struct AkeepClientBuilder {
    base_url: Option<String>,
    credential_store: Option<Arc<dyn CredentialStore>>,
    http: Option<reqwest::Client>,
    max_attempts: Option<u8>,
    retry_base_delay: Option<Duration>,
}

impl fmt::Debug for AkeepClientBuilder {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("AkeepClientBuilder")
            .field("base_url_configured", &self.base_url.is_some())
            .field(
                "credential_store_configured",
                &self.credential_store.is_some(),
            )
            .field("http_client_configured", &self.http.is_some())
            .field("max_attempts", &self.max_attempts)
            .field("retry_base_delay", &self.retry_base_delay)
            .finish()
    }
}

impl AkeepClientBuilder {
    pub fn base_url(mut self, value: impl Into<String>) -> Self {
        self.base_url = Some(value.into());
        self
    }

    pub fn credential_store(mut self, value: Arc<dyn CredentialStore>) -> Self {
        self.credential_store = Some(value);
        self
    }

    pub fn http_client(mut self, value: reqwest::Client) -> Self {
        self.http = Some(value);
        self
    }

    pub fn max_attempts(mut self, value: u8) -> Self {
        self.max_attempts = Some(value);
        self
    }

    pub fn retry_base_delay(mut self, value: Duration) -> Self {
        self.retry_base_delay = Some(value);
        self
    }

    pub fn build(self) -> Result<AkeepClient, AkeepSdkError> {
        let raw_url = self
            .base_url
            .ok_or(AkeepSdkError::Configuration("base URL is required"))?;
        let mut base_url = Url::parse(&raw_url)
            .map_err(|_| AkeepSdkError::Configuration("base URL is invalid"))?;
        if !base_url.username().is_empty()
            || base_url.password().is_some()
            || base_url.query().is_some()
            || base_url.fragment().is_some()
        {
            return Err(AkeepSdkError::Configuration(
                "base URL cannot contain credentials, query, or fragment",
            ));
        }
        let host = base_url
            .host_str()
            .ok_or(AkeepSdkError::Configuration("base URL must contain a host"))?;
        let local_http =
            base_url.scheme() == "http" && matches!(host, "localhost" | "127.0.0.1" | "::1");
        if base_url.scheme() != "https" && !local_http {
            return Err(AkeepSdkError::Configuration(
                "base URL must use HTTPS except for loopback tests",
            ));
        }
        let normalized_path = if base_url.path().ends_with('/') {
            base_url.path().to_owned()
        } else {
            format!("{}/", base_url.path())
        };
        base_url.set_path(&normalized_path);

        let max_attempts = self.max_attempts.unwrap_or(3);
        if !(1..=5).contains(&max_attempts) {
            return Err(AkeepSdkError::Configuration(
                "max attempts must be between 1 and 5",
            ));
        }
        let http = self.http.unwrap_or_else(|| {
            reqwest::Client::builder()
                .connect_timeout(Duration::from_secs(10))
                .timeout(Duration::from_secs(180))
                .user_agent(concat!(
                    "akeep-backup-client-sdk/",
                    env!("CARGO_PKG_VERSION")
                ))
                .build()
                .expect("static reqwest configuration must be valid")
        });

        Ok(AkeepClient {
            base_url,
            http,
            credential_store: self
                .credential_store
                .ok_or(AkeepSdkError::Configuration("credential store is required"))?,
            max_attempts,
            retry_base_delay: self
                .retry_base_delay
                .unwrap_or_else(|| Duration::from_millis(250)),
        })
    }
}

#[derive(Clone)]
pub struct PairingSession {
    authorization_id: String,
    user_code: String,
    poll_secret: Zeroizing<String>,
    verification_uri: Url,
    expires_at: DateTime<FixedOffset>,
}

impl PairingSession {
    pub fn authorization_id(&self) -> &str {
        &self.authorization_id
    }

    pub fn user_code(&self) -> &str {
        &self.user_code
    }

    pub fn verification_uri(&self) -> &Url {
        &self.verification_uri
    }

    pub fn expires_at(&self) -> DateTime<FixedOffset> {
        self.expires_at
    }
}

impl fmt::Debug for PairingSession {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("PairingSession")
            .field("authorization_id", &self.authorization_id)
            .field("user_code", &self.user_code)
            .field("poll_secret", &"[REDACTED]")
            .field("verification_uri", &self.verification_uri)
            .field("expires_at", &self.expires_at)
            .finish()
    }
}

#[derive(Clone, Copy, Debug)]
pub struct AuthApi<'a> {
    client: &'a AkeepClient,
}

impl AuthApi<'_> {
    pub async fn start_device_pairing(
        &self,
        input: DevicePairingInput,
    ) -> Result<PairingSession, AkeepSdkError> {
        let request =
            models::CreateDeviceAuthorizationRequest::new(input.device_name, input.platform);
        let response: models::CreateDeviceAuthorizationResponse = self
            .client
            .send_json(
                Method::POST,
                "/api/v1/device-authorizations",
                Some(&request),
                false,
                &HeaderMap::new(),
                false,
            )
            .await?;
        Ok(PairingSession {
            authorization_id: response.authorization_id,
            user_code: response.code,
            poll_secret: Zeroizing::new(response.poll_secret),
            verification_uri: self.client.endpoint("/devices")?,
            expires_at: response.expires_at,
        })
    }

    pub async fn wait_for_approval(
        &self,
        session: PairingSession,
        options: WaitOptions,
    ) -> Result<StoredDeviceCredential, AkeepSdkError> {
        let poll_interval = options.poll_interval.max(Duration::from_millis(250));
        loop {
            if options.cancellation.is_cancelled() {
                return Err(AkeepSdkError::Cancelled);
            }
            if Utc::now() >= session.expires_at.with_timezone(&Utc) {
                return Err(AkeepSdkError::Validation {
                    code: "pairing_expired".to_owned(),
                    request_id: None,
                });
            }

            let mut headers = HeaderMap::new();
            headers.insert(
                HeaderName::from_static("x-akeep-poll-secret"),
                HeaderValue::from_str(session.poll_secret.as_str())
                    .map_err(|_| AkeepSdkError::InvalidResponse("poll secret was invalid"))?,
            );
            let path = format!(
                "/api/v1/device-authorizations/{}",
                encode_path(&session.user_code)
            );
            let poll = self
                .client
                .send_json::<models::DeviceAuthorizationStatus, ()>(
                    Method::GET,
                    &path,
                    None,
                    false,
                    &headers,
                    true,
                );
            let status = tokio::select! {
                () = options.cancellation.cancelled() => return Err(AkeepSdkError::Cancelled),
                result = poll => result?,
            };
            match convert_pairing_status(status.status) {
                PairingStatus::Pending => {
                    tokio::select! {
                        () = options.cancellation.cancelled() => return Err(AkeepSdkError::Cancelled),
                        () = tokio::time::sleep(poll_interval) => {}
                    }
                }
                PairingStatus::Approved => {
                    let request = models::ExchangeDeviceAuthorizationRequest::new(
                        session.poll_secret.as_str().to_owned(),
                    );
                    let path = format!(
                        "/api/v1/device-authorizations/{}/exchange",
                        encode_path(&session.user_code)
                    );
                    let response: models::DeviceCredential = self
                        .client
                        .send_json(
                            Method::POST,
                            &path,
                            Some(&request),
                            false,
                            &HeaderMap::new(),
                            false,
                        )
                        .await?;
                    let credential =
                        StoredDeviceCredential::new(response.device_id, response.token);
                    self.client
                        .credential_store
                        .save_device_credential(&credential)
                        .await?;
                    return Ok(credential);
                }
                PairingStatus::Denied => {
                    return Err(AkeepSdkError::Validation {
                        code: "pairing_denied".to_owned(),
                        request_id: None,
                    });
                }
                PairingStatus::Consumed => {
                    return Err(AkeepSdkError::Validation {
                        code: "pairing_already_consumed".to_owned(),
                        request_id: None,
                    });
                }
                PairingStatus::Expired => {
                    return Err(AkeepSdkError::Validation {
                        code: "pairing_expired".to_owned(),
                        request_id: None,
                    });
                }
            }
        }
    }

    pub async fn credential_status(&self) -> Result<CredentialStatus, AkeepSdkError> {
        Ok(
            match self
                .client
                .credential_store
                .load_device_credential()
                .await?
            {
                Some(credential) => CredentialStatus::Present {
                    device_id: credential.device_id().to_owned(),
                },
                None => CredentialStatus::SignedOut,
            },
        )
    }

    pub async fn sign_out(&self) -> Result<(), AkeepSdkError> {
        self.client
            .credential_store
            .delete_device_credential()
            .await?;
        Ok(())
    }
}

#[derive(Clone, Copy, Debug)]
pub struct AccountApi<'a> {
    client: &'a AkeepClient,
}

impl AccountApi<'_> {
    pub async fn identity(&self) -> Result<AccountSummary, AkeepSdkError> {
        let response: models::AccountSummary = self
            .client
            .send_json::<_, ()>(
                Method::GET,
                "/api/v1/me",
                None,
                true,
                &HeaderMap::new(),
                true,
            )
            .await?;
        Ok(AccountSummary {
            id: response.id,
            name: response.name,
            email: response.email,
            status: match response.status {
                models::account_summary::Status::Active => AccountStatus::Active,
                models::account_summary::Status::Suspended => AccountStatus::Suspended,
                models::account_summary::Status::Deleted => AccountStatus::Deleted,
            },
            is_admin: response.is_admin,
            plan: match response.plan {
                models::account_summary::Plan::Free => AccountPlan::Free,
                models::account_summary::Plan::Pro => AccountPlan::Pro,
                models::account_summary::Plan::Power => AccountPlan::Power,
            },
            created_at: response.created_at,
        })
    }

    pub async fn usage(&self) -> Result<UsageSummary, AkeepSdkError> {
        let response: models::UsageSummary = self
            .client
            .send_json::<_, ()>(
                Method::GET,
                "/api/v1/usage",
                None,
                true,
                &HeaderMap::new(),
                true,
            )
            .await?;
        Ok(UsageSummary {
            quota_bytes: nonnegative(response.quota_bytes)?,
            used_bytes: nonnegative(response.used_bytes)?,
            reserved_bytes: nonnegative(response.reserved_bytes)?,
            object_count: nonnegative(response.object_count)?,
        })
    }
}

#[derive(Clone, Copy, Debug)]
pub struct ObjectsApi<'a> {
    client: &'a AkeepClient,
}

impl ObjectsApi<'_> {
    pub async fn upload_encrypted_file(
        &self,
        input: UploadEncryptedFileInput,
    ) -> Result<ObjectRecord, AkeepSdkError> {
        check_cancelled(&input.cancellation)?;
        let (expected_bytes, content_md5) =
            hash_file(&input.path, input.progress.as_ref(), &input.cancellation).await?;
        if expected_bytes == 0 || expected_bytes > i64::MAX as u64 {
            return Err(AkeepSdkError::Validation {
                code: "invalid_upload_size".to_owned(),
                request_id: None,
            });
        }
        let metadata = upload_metadata(&input);
        let mut request = models::CreateUploadRequest::new(
            input.client_upload_id.clone(),
            expected_bytes as i64,
            input.content_type.clone(),
            content_md5.clone(),
            input.metadata_version.clone(),
            metadata.clone(),
        );
        request.external_ref.clone_from(&input.external_ref);

        let created: UploadAuthorization = self
            .client
            .send_json(
                Method::POST,
                "/api/v1/uploads",
                Some(&request),
                true,
                &HeaderMap::new(),
                true,
            )
            .await?;
        let upload_id = match &created {
            UploadAuthorization::Single { upload_id, .. }
            | UploadAuthorization::Multipart { upload_id, .. } => upload_id.clone(),
        };

        let transfer: Result<Vec<models::MultipartPart>, AkeepSdkError> = match created {
            UploadAuthorization::Single {
                method,
                upload_url,
                required_headers,
                object_id,
                expires_at,
                ..
            } => {
                if method != "PUT" || object_id.is_empty() || expires_at <= Utc::now() {
                    Err(AkeepSdkError::InvalidResponse(
                        "single upload authorization was invalid or expired",
                    ))
                } else {
                    self.upload_single(
                        &input,
                        expected_bytes,
                        &content_md5,
                        &upload_url,
                        &required_headers,
                    )
                    .await
                    .map(|()| Vec::new())
                }
            }
            UploadAuthorization::Multipart {
                upload_id,
                object_id,
                part_size,
                part_count,
                expires_at,
            } => {
                if part_size != MULTIPART_PART_BYTES
                    || object_id.is_empty()
                    || expires_at <= Utc::now()
                {
                    Err(AkeepSdkError::InvalidResponse(
                        "multipart upload authorization was invalid or expired",
                    ))
                } else {
                    self.upload_multipart(&input, expected_bytes, &upload_id, part_count)
                        .await
                }
            }
        };

        let parts = match transfer {
            Ok(parts) => parts,
            Err(error) => {
                let _ = self.abort_upload(&upload_id).await;
                return Err(error);
            }
        };
        emit_progress(
            input.progress.as_ref(),
            TransferPhase::Finalizing,
            expected_bytes,
            expected_bytes,
            None,
        );
        if let Err(error) = check_cancelled(&input.cancellation) {
            let _ = self.abort_upload(&upload_id).await;
            return Err(error);
        }

        let mut complete = models::CompleteUploadRequest::new(input.metadata_version, metadata);
        complete.integrity = input.integrity.map(|integrity| {
            let mut generated = models::Integrity::new(integrity.algorithm);
            generated.value = integrity.value;
            Box::new(generated)
        });
        if !parts.is_empty() {
            complete.parts = Some(parts);
        }
        let path = format!("/api/v1/uploads/{}/complete", encode_path(&upload_id));
        let completion: Result<models::ObjectResponse, AkeepSdkError> = self
            .client
            .send_json(
                Method::POST,
                &path,
                Some(&complete),
                true,
                &HeaderMap::new(),
                true,
            )
            .await;
        match completion {
            Ok(response) => convert_object(*response.object, None),
            Err(error) => {
                let _ = self.abort_upload(&upload_id).await;
                Err(error)
            }
        }
    }

    async fn upload_single(
        &self,
        input: &UploadEncryptedFileInput,
        expected_bytes: u64,
        content_md5: &str,
        upload_url: &str,
        required_headers: &HashMap<String, String>,
    ) -> Result<(), AkeepSdkError> {
        let headers = validate_signed_headers(required_headers, expected_bytes, content_md5, true)?;
        self.put_file(
            upload_url,
            headers,
            &input.path,
            expected_bytes,
            input.progress.as_ref(),
            &input.cancellation,
        )
        .await
    }

    async fn upload_multipart(
        &self,
        input: &UploadEncryptedFileInput,
        expected_bytes: u64,
        upload_id: &str,
        part_count: i32,
    ) -> Result<Vec<models::MultipartPart>, AkeepSdkError> {
        if part_count < 2
            || u64::try_from(part_count).ok() != Some(expected_bytes.div_ceil(MULTIPART_PART_BYTES))
        {
            return Err(AkeepSdkError::InvalidResponse(
                "multipart plan did not match the fixed part size",
            ));
        }
        let mut file = File::open(&input.path).await?;
        let mut completed = Vec::with_capacity(part_count as usize);
        let mut transferred = 0_u64;

        for part_number in 1..=part_count {
            check_cancelled(&input.cancellation)?;
            let expected_part_bytes = (expected_bytes - transferred).min(MULTIPART_PART_BYTES);
            let mut bytes = vec![0_u8; expected_part_bytes as usize];
            file.read_exact(&mut bytes).await?;
            let content_md5 = BASE64.encode(Md5::digest(&bytes));
            let request = models::CreateMultipartPartRequest::new(content_md5.clone());
            let path = format!(
                "/api/v1/uploads/{}/parts/{}/url",
                encode_path(upload_id),
                part_number
            );
            let authorization: models::CreateMultipartPartResponse = self
                .client
                .send_json(
                    Method::POST,
                    &path,
                    Some(&request),
                    true,
                    &HeaderMap::new(),
                    true,
                )
                .await?;
            if authorization.expected_bytes != expected_part_bytes as i32
                || authorization.part_number != part_number
                || authorization.upload_id != upload_id
            {
                return Err(AkeepSdkError::InvalidResponse(
                    "multipart authorization did not match the requested part",
                ));
            }
            let headers = validate_signed_headers(
                &authorization.required_headers,
                expected_part_bytes,
                &content_md5,
                false,
            )?;
            let etag = self
                .put_bytes(
                    &authorization.upload_url,
                    headers,
                    bytes,
                    &input.cancellation,
                )
                .await?
                .ok_or(AkeepSdkError::InvalidResponse(
                    "multipart PUT did not return an ETag",
                ))?;
            transferred += expected_part_bytes;
            emit_progress(
                input.progress.as_ref(),
                TransferPhase::Uploading,
                transferred,
                expected_bytes,
                Some(part_number as u32),
            );
            completed.push(models::MultipartPart::new(part_number, etag));
        }
        Ok(completed)
    }

    async fn put_file(
        &self,
        upload_url: &str,
        headers: HeaderMap,
        path: &Path,
        expected_bytes: u64,
        progress: Option<&ProgressCallback>,
        cancellation: &CancellationToken,
    ) -> Result<(), AkeepSdkError> {
        for attempt in 0..self.client.max_attempts {
            check_cancelled(cancellation)?;
            let file = File::open(path).await?;
            let progress = progress.cloned();
            let transferred = Arc::new(AtomicU64::new(0));
            let stream = ReaderStream::new(file).map_ok(move |chunk| {
                if let Some(callback) = progress.as_ref() {
                    let current = transferred.fetch_add(chunk.len() as u64, Ordering::Relaxed)
                        + chunk.len() as u64;
                    callback(TransferProgress {
                        phase: TransferPhase::Uploading,
                        transferred_bytes: current,
                        total_bytes: expected_bytes,
                        part_number: None,
                    });
                }
                chunk
            });
            let request = self
                .client
                .http
                .put(upload_url)
                .headers(headers.clone())
                .body(reqwest::Body::wrap_stream(stream));
            let response = tokio::select! {
                () = cancellation.cancelled() => return Err(AkeepSdkError::Cancelled),
                result = request.send() => result,
            };
            match response {
                Ok(response) if response.status().is_success() => return Ok(()),
                Ok(response) if response.status() == StatusCode::PRECONDITION_FAILED => {
                    return Ok(());
                }
                Ok(response)
                    if retryable_status(response.status())
                        && attempt + 1 < self.client.max_attempts =>
                {
                    let delay = parse_retry_after(response.headers())
                        .unwrap_or_else(|| self.client.retry_delay(attempt));
                    tokio::time::sleep(delay.min(Duration::from_secs(15))).await;
                }
                Ok(_) => {
                    return Err(AkeepSdkError::Integrity {
                        code: "object_storage_put_rejected".to_owned(),
                    });
                }
                Err(_) if attempt + 1 < self.client.max_attempts => {
                    tokio::time::sleep(self.client.retry_delay(attempt)).await;
                }
                Err(_) => return Err(AkeepSdkError::RetryableTransport),
            }
        }
        Err(AkeepSdkError::RetryableTransport)
    }

    async fn put_bytes(
        &self,
        upload_url: &str,
        headers: HeaderMap,
        bytes: Vec<u8>,
        cancellation: &CancellationToken,
    ) -> Result<Option<String>, AkeepSdkError> {
        for attempt in 0..self.client.max_attempts {
            check_cancelled(cancellation)?;
            let request = self
                .client
                .http
                .put(upload_url)
                .headers(headers.clone())
                .body(bytes.clone());
            let response = tokio::select! {
                () = cancellation.cancelled() => return Err(AkeepSdkError::Cancelled),
                result = request.send() => result,
            };
            match response {
                Ok(response) if response.status().is_success() => {
                    return Ok(response
                        .headers()
                        .get(ETAG)
                        .and_then(|value| value.to_str().ok())
                        .map(str::to_owned));
                }
                Ok(response)
                    if retryable_status(response.status())
                        && attempt + 1 < self.client.max_attempts =>
                {
                    let delay = parse_retry_after(response.headers())
                        .unwrap_or_else(|| self.client.retry_delay(attempt));
                    tokio::time::sleep(delay.min(Duration::from_secs(15))).await;
                }
                Ok(_) => {
                    return Err(AkeepSdkError::Integrity {
                        code: "object_storage_part_rejected".to_owned(),
                    });
                }
                Err(_) if attempt + 1 < self.client.max_attempts => {
                    tokio::time::sleep(self.client.retry_delay(attempt)).await;
                }
                Err(_) => return Err(AkeepSdkError::RetryableTransport),
            }
        }
        Err(AkeepSdkError::RetryableTransport)
    }

    async fn abort_upload(&self, upload_id: &str) -> Result<(), AkeepSdkError> {
        let path = format!("/api/v1/uploads/{}/abort", encode_path(upload_id));
        let _: models::AbortUploadResponse = self
            .client
            .send_json::<_, ()>(Method::POST, &path, None, true, &HeaderMap::new(), true)
            .await?;
        Ok(())
    }

    pub async fn list(&self, _options: ListObjectsOptions) -> Result<ObjectList, AkeepSdkError> {
        let response: models::ObjectListResponse = self
            .client
            .send_json::<_, ()>(
                Method::GET,
                "/api/v1/objects",
                None,
                true,
                &HeaderMap::new(),
                true,
            )
            .await?;
        let items = response
            .items
            .into_iter()
            .map(|item| {
                let device_name = item.device_name.clone();
                convert_object_summary(item, device_name)
            })
            .collect::<Result<Vec<_>, _>>()?;
        Ok(ObjectList {
            items,
            next_cursor: response.next_cursor,
        })
    }

    pub async fn get(&self, object_id: &str) -> Result<ObjectRecord, AkeepSdkError> {
        let path = format!("/api/v1/objects/{}", encode_path(object_id));
        let response: models::ObjectResponse = self
            .client
            .send_json::<_, ()>(Method::GET, &path, None, true, &HeaderMap::new(), true)
            .await?;
        convert_object(*response.object, None)
    }

    pub async fn download_encrypted_file(
        &self,
        input: DownloadEncryptedFileInput,
    ) -> Result<DownloadedObject, AkeepSdkError> {
        check_cancelled(&input.cancellation)?;
        if fs::try_exists(&input.destination).await? {
            return Err(AkeepSdkError::Validation {
                code: "destination_exists".to_owned(),
                request_id: None,
            });
        }
        let object = self.get(&input.object_id).await?;
        let path = format!(
            "/api/v1/objects/{}/download-url",
            encode_path(&input.object_id)
        );
        let authorization: models::CreateDownloadResponse = self
            .client
            .send_json::<_, ()>(Method::POST, &path, None, true, &HeaderMap::new(), true)
            .await?;
        if authorization.object_id != input.object_id {
            return Err(AkeepSdkError::InvalidResponse(
                "download authorization referenced another object",
            ));
        }
        let parent = input.destination.parent().unwrap_or_else(|| Path::new("."));
        let temporary = parent.join(format!(".akeep-download-{}.part", Uuid::new_v4()));
        let result = self
            .download_to_temporary(
                &authorization.download_url,
                &temporary,
                object.size_bytes,
                input.progress.as_ref(),
                &input.cancellation,
            )
            .await;
        if let Err(error) = result {
            let _ = fs::remove_file(&temporary).await;
            return Err(error);
        }
        fs::rename(&temporary, &input.destination).await?;
        Ok(DownloadedObject {
            object,
            path: input.destination,
        })
    }

    async fn download_to_temporary(
        &self,
        download_url: &str,
        temporary: &Path,
        expected_bytes: u64,
        progress: Option<&ProgressCallback>,
        cancellation: &CancellationToken,
    ) -> Result<(), AkeepSdkError> {
        for attempt in 0..self.client.max_attempts {
            check_cancelled(cancellation)?;
            let request = self.client.http.get(download_url);
            let response = tokio::select! {
                () = cancellation.cancelled() => return Err(AkeepSdkError::Cancelled),
                result = request.send() => result,
            };
            let response = match response {
                Ok(response) if response.status().is_success() => response,
                Ok(response)
                    if retryable_status(response.status())
                        && attempt + 1 < self.client.max_attempts =>
                {
                    let delay = parse_retry_after(response.headers())
                        .unwrap_or_else(|| self.client.retry_delay(attempt));
                    tokio::time::sleep(delay.min(Duration::from_secs(15))).await;
                    continue;
                }
                Ok(_) => {
                    return Err(AkeepSdkError::Integrity {
                        code: "object_storage_get_rejected".to_owned(),
                    });
                }
                Err(_) if attempt + 1 < self.client.max_attempts => {
                    tokio::time::sleep(self.client.retry_delay(attempt)).await;
                    continue;
                }
                Err(_) => return Err(AkeepSdkError::RetryableTransport),
            };

            let mut output = OpenOptions::new()
                .create(true)
                .truncate(true)
                .write(true)
                .open(temporary)
                .await?;
            let mut received = 0_u64;
            let mut stream = response.bytes_stream();
            let transfer = async {
                while let Some(chunk) = stream.next().await {
                    let chunk = chunk.map_err(|_| AkeepSdkError::RetryableTransport)?;
                    received = received.saturating_add(chunk.len() as u64);
                    if received > expected_bytes {
                        return Err(AkeepSdkError::Integrity {
                            code: "download_too_large".to_owned(),
                        });
                    }
                    output.write_all(&chunk).await?;
                    emit_progress(
                        progress,
                        TransferPhase::Downloading,
                        received,
                        expected_bytes,
                        None,
                    );
                }
                output.flush().await?;
                output.sync_all().await?;
                Ok::<(), AkeepSdkError>(())
            };
            let transfer = tokio::select! {
                () = cancellation.cancelled() => Err(AkeepSdkError::Cancelled),
                result = transfer => result,
            };
            match transfer {
                Ok(()) if received == expected_bytes => return Ok(()),
                Ok(()) => {
                    return Err(AkeepSdkError::Integrity {
                        code: "download_size_mismatch".to_owned(),
                    });
                }
                Err(AkeepSdkError::RetryableTransport)
                    if attempt + 1 < self.client.max_attempts =>
                {
                    tokio::time::sleep(self.client.retry_delay(attempt)).await;
                }
                Err(error) => return Err(error),
            }
        }
        Err(AkeepSdkError::RetryableTransport)
    }

    pub async fn delete(&self, object_id: &str) -> Result<(), AkeepSdkError> {
        let path = format!("/api/v1/objects/{}", encode_path(object_id));
        self.client
            .send_empty::<()>(Method::DELETE, &path, None, true, true)
            .await
    }
}

async fn hash_file(
    path: &Path,
    progress: Option<&ProgressCallback>,
    cancellation: &CancellationToken,
) -> Result<(u64, String), AkeepSdkError> {
    let metadata = fs::metadata(path).await?;
    if !metadata.is_file() {
        return Err(AkeepSdkError::Validation {
            code: "upload_source_not_file".to_owned(),
            request_id: None,
        });
    }
    let total = metadata.len();
    let mut file = File::open(path).await?;
    let mut digest = Md5::new();
    let mut buffer = vec![0_u8; 1024 * 1024];
    let mut read = 0_u64;
    loop {
        check_cancelled(cancellation)?;
        let count = file.read(&mut buffer).await?;
        if count == 0 {
            break;
        }
        digest.update(&buffer[..count]);
        read += count as u64;
        emit_progress(progress, TransferPhase::Hashing, read, total, None);
    }
    if read != total {
        return Err(AkeepSdkError::Integrity {
            code: "source_changed_while_hashing".to_owned(),
        });
    }
    Ok((total, BASE64.encode(digest.finalize())))
}

fn upload_metadata(input: &UploadEncryptedFileInput) -> models::UploadMetadata {
    let mut metadata = models::UploadMetadata::new(input.source.clone());
    metadata.display_name.clone_from(&input.display_name);
    metadata
}

fn convert_pairing_status(status: models::device_authorization_status::Status) -> PairingStatus {
    match status {
        models::device_authorization_status::Status::Pending => PairingStatus::Pending,
        models::device_authorization_status::Status::Approved => PairingStatus::Approved,
        models::device_authorization_status::Status::Denied => PairingStatus::Denied,
        models::device_authorization_status::Status::Consumed => PairingStatus::Consumed,
        models::device_authorization_status::Status::Expired => PairingStatus::Expired,
    }
}

fn convert_object(
    object: models::ObjectRecord,
    device_name: Option<String>,
) -> Result<ObjectRecord, AkeepSdkError> {
    Ok(ObjectRecord {
        id: object.id,
        user_id: object.user_id,
        display_name: object.display_name,
        source: object.source,
        size_bytes: nonnegative(object.size_bytes)?,
        content_type: object.content_type,
        created_at: object.created_at,
        integrity: object.integrity.map(|value| Integrity {
            algorithm: value.algorithm,
            value: value.value,
        }),
        device_name,
    })
}

fn convert_object_summary(
    object: models::ObjectSummary,
    device_name: Option<String>,
) -> Result<ObjectRecord, AkeepSdkError> {
    Ok(ObjectRecord {
        id: object.id,
        user_id: object.user_id,
        display_name: object.display_name,
        source: object.source,
        size_bytes: nonnegative(object.size_bytes)?,
        content_type: object.content_type,
        created_at: object.created_at,
        integrity: object.integrity.map(|value| Integrity {
            algorithm: value.algorithm,
            value: value.value,
        }),
        device_name,
    })
}

fn nonnegative(value: i64) -> Result<u64, AkeepSdkError> {
    u64::try_from(value).map_err(|_| AkeepSdkError::InvalidResponse("negative count or byte size"))
}

fn validate_signed_headers(
    required: &HashMap<String, String>,
    expected_bytes: u64,
    expected_md5: &str,
    require_create_only: bool,
) -> Result<HeaderMap, AkeepSdkError> {
    let mut headers = HeaderMap::new();
    for (name, value) in required {
        let name = HeaderName::from_bytes(name.as_bytes())
            .map_err(|_| AkeepSdkError::InvalidResponse("invalid signed header name"))?;
        if matches!(name, AUTHORIZATION | COOKIE | PROXY_AUTHORIZATION)
            || name.as_str().eq_ignore_ascii_case("host")
        {
            return Err(AkeepSdkError::InvalidResponse(
                "control plane returned a forbidden signed header",
            ));
        }
        let value = HeaderValue::from_str(value)
            .map_err(|_| AkeepSdkError::InvalidResponse("invalid signed header value"))?;
        headers.insert(name, value);
    }
    let length = headers
        .get(CONTENT_LENGTH)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.parse::<u64>().ok());
    if length != Some(expected_bytes) {
        return Err(AkeepSdkError::InvalidResponse(
            "signed Content-Length did not match the local file",
        ));
    }
    if headers
        .get(HeaderName::from_static("content-md5"))
        .and_then(|value| value.to_str().ok())
        != Some(expected_md5)
    {
        return Err(AkeepSdkError::InvalidResponse(
            "signed Content-MD5 did not match the local file",
        ));
    }
    if require_create_only
        && headers
            .get(HeaderName::from_static("if-none-match"))
            .and_then(|value| value.to_str().ok())
            != Some("*")
    {
        return Err(AkeepSdkError::InvalidResponse(
            "single PUT was not protected against overwrite",
        ));
    }
    Ok(headers)
}

fn check_cancelled(cancellation: &CancellationToken) -> Result<(), AkeepSdkError> {
    if cancellation.is_cancelled() {
        Err(AkeepSdkError::Cancelled)
    } else {
        Ok(())
    }
}

fn emit_progress(
    callback: Option<&ProgressCallback>,
    phase: TransferPhase,
    transferred_bytes: u64,
    total_bytes: u64,
    part_number: Option<u32>,
) {
    if let Some(callback) = callback {
        callback(TransferProgress {
            phase,
            transferred_bytes,
            total_bytes,
            part_number,
        });
    }
}

fn encode_path(value: &str) -> String {
    url::form_urlencoded::byte_serialize(value.as_bytes()).collect()
}

fn retryable_status(status: StatusCode) -> bool {
    status == StatusCode::TOO_MANY_REQUESTS
        || matches!(
            status,
            StatusCode::INTERNAL_SERVER_ERROR
                | StatusCode::BAD_GATEWAY
                | StatusCode::SERVICE_UNAVAILABLE
                | StatusCode::GATEWAY_TIMEOUT
        )
}

fn parse_retry_after(headers: &HeaderMap) -> Option<Duration> {
    let value = headers.get(RETRY_AFTER)?.to_str().ok()?;
    if let Ok(seconds) = value.parse::<u64>() {
        return Some(Duration::from_secs(seconds));
    }
    let when = httpdate::parse_http_date(value).ok()?;
    when.duration_since(SystemTime::now()).ok()
}

async fn read_limited(mut response: reqwest::Response) -> Result<Vec<u8>, AkeepSdkError> {
    if response
        .content_length()
        .is_some_and(|size| size > MAX_CONTROL_RESPONSE_BYTES as u64)
    {
        return Err(AkeepSdkError::InvalidResponse(
            "control-plane response exceeded the size limit",
        ));
    }
    let mut bytes = Vec::new();
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|_| AkeepSdkError::RetryableTransport)?
    {
        if bytes.len().saturating_add(chunk.len()) > MAX_CONTROL_RESPONSE_BYTES {
            return Err(AkeepSdkError::InvalidResponse(
                "control-plane response exceeded the size limit",
            ));
        }
        bytes.extend_from_slice(&chunk);
    }
    Ok(bytes)
}

fn map_api_error(status: StatusCode, body: &[u8], retry_after: Option<Duration>) -> AkeepSdkError {
    let parsed = serde_json::from_slice::<models::ApiError>(body).ok();
    let code = parsed
        .as_ref()
        .map(|response| response.error.code.clone())
        .unwrap_or_else(|| "unknown_api_error".to_owned());
    let request_id = parsed.map(|response| response.error.request_id);

    match status {
        StatusCode::UNAUTHORIZED => AkeepSdkError::Authentication { request_id },
        StatusCode::FORBIDDEN => AkeepSdkError::Entitlement { code, request_id },
        StatusCode::PAYLOAD_TOO_LARGE => AkeepSdkError::Quota { request_id },
        StatusCode::TOO_MANY_REQUESTS => AkeepSdkError::RateLimited { retry_after },
        status if status.is_server_error() => AkeepSdkError::Internal { request_id },
        _ if code.contains("quota") => AkeepSdkError::Quota { request_id },
        _ => AkeepSdkError::Validation { code, request_id },
    }
}
