use std::{path::PathBuf, sync::Arc, time::Duration};

use chrono::{DateTime, FixedOffset};
use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PairingStatus {
    Pending,
    Approved,
    Denied,
    Consumed,
    Expired,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DevicePairingInput {
    pub device_name: String,
    pub platform: String,
}

#[derive(Clone, Debug)]
pub struct WaitOptions {
    pub poll_interval: Duration,
    pub cancellation: tokio_util::sync::CancellationToken,
}

impl Default for WaitOptions {
    fn default() -> Self {
        Self {
            poll_interval: Duration::from_secs(2),
            cancellation: tokio_util::sync::CancellationToken::new(),
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum CredentialStatus {
    SignedOut,
    Present { device_id: String },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AccountStatus {
    Active,
    Suspended,
    Deleted,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AccountPlan {
    Free,
    Pro,
    Power,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AccountSummary {
    pub id: String,
    pub name: String,
    pub email: String,
    pub status: AccountStatus,
    pub is_admin: bool,
    pub plan: AccountPlan,
    pub created_at: DateTime<FixedOffset>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct UsageSummary {
    pub quota_bytes: u64,
    pub used_bytes: u64,
    pub reserved_bytes: u64,
    pub object_count: u64,
}

impl UsageSummary {
    pub fn available_bytes(&self) -> u64 {
        self.quota_bytes
            .saturating_sub(self.used_bytes.saturating_add(self.reserved_bytes))
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct Integrity {
    pub algorithm: String,
    pub value: Option<String>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ObjectRecord {
    pub id: String,
    pub user_id: String,
    pub display_name: String,
    pub source: String,
    pub size_bytes: u64,
    pub content_type: String,
    pub created_at: DateTime<FixedOffset>,
    pub integrity: Option<Integrity>,
    pub device_name: Option<String>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ObjectList {
    pub items: Vec<ObjectRecord>,
    pub next_cursor: Option<String>,
}

#[derive(Clone)]
pub struct UploadEncryptedFileInput {
    pub path: PathBuf,
    pub client_upload_id: String,
    pub content_type: String,
    pub metadata_version: String,
    pub source: String,
    pub display_name: Option<String>,
    pub external_ref: Option<String>,
    pub integrity: Option<Integrity>,
    pub progress: Option<ProgressCallback>,
    pub cancellation: tokio_util::sync::CancellationToken,
}

impl UploadEncryptedFileInput {
    pub fn encrypted_archive(
        path: impl Into<PathBuf>,
        client_upload_id: impl Into<String>,
        display_name: impl Into<String>,
    ) -> Self {
        Self {
            path: path.into(),
            client_upload_id: client_upload_id.into(),
            content_type: "application/octet-stream".to_owned(),
            metadata_version: "1".to_owned(),
            source: "backup-client".to_owned(),
            display_name: Some(display_name.into()),
            external_ref: None,
            integrity: None,
            progress: None,
            cancellation: tokio_util::sync::CancellationToken::new(),
        }
    }
}

impl std::fmt::Debug for UploadEncryptedFileInput {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("UploadEncryptedFileInput")
            .field("path", &self.path)
            .field("client_upload_id", &self.client_upload_id)
            .field("content_type", &self.content_type)
            .field("metadata_version", &self.metadata_version)
            .field("source", &self.source)
            .field("display_name", &self.display_name)
            .field("external_ref", &self.external_ref)
            .field("integrity", &self.integrity)
            .field("progress", &self.progress.as_ref().map(|_| "configured"))
            .field("cancellation", &self.cancellation)
            .finish()
    }
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
#[non_exhaustive]
pub struct ListObjectsOptions {}

#[derive(Clone)]
pub struct DownloadEncryptedFileInput {
    pub object_id: String,
    pub destination: PathBuf,
    pub progress: Option<ProgressCallback>,
    pub cancellation: tokio_util::sync::CancellationToken,
}

impl std::fmt::Debug for DownloadEncryptedFileInput {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("DownloadEncryptedFileInput")
            .field("object_id", &self.object_id)
            .field("destination", &self.destination)
            .field("progress", &self.progress.as_ref().map(|_| "configured"))
            .field("cancellation", &self.cancellation)
            .finish()
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TransferPhase {
    Hashing,
    Uploading,
    Finalizing,
    Downloading,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TransferProgress {
    pub phase: TransferPhase,
    pub transferred_bytes: u64,
    pub total_bytes: u64,
    pub part_number: Option<u32>,
}

pub type ProgressCallback = Arc<dyn Fn(TransferProgress) + Send + Sync>;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DownloadedObject {
    pub object: ObjectRecord,
    pub path: PathBuf,
}
