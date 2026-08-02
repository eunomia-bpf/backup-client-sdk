//! Stable, handwritten Akeep Backup Client API.
//!
//! The OpenAPI-generated transport and models stay private. Callers use
//! [`AkeepClient`] and the types re-exported here, so generator churn does not
//! become a public compatibility promise.

#![forbid(unsafe_code)]

#[allow(dead_code, unused_imports, clippy::all)]
mod apis;
mod client;
mod credential_store;
mod error;
#[allow(dead_code, unused_imports, clippy::all)]
mod models;
mod types;

pub use client::{
    AccountApi, AkeepClient, AkeepClientBuilder, AuthApi, ObjectsApi, PairingSession,
};
pub use credential_store::{
    CredentialStore, CredentialStoreError, MemoryCredentialStore, StoredDeviceCredential,
};
pub use error::AkeepSdkError;
pub use types::{
    AccountPlan, AccountStatus, AccountSummary, CredentialStatus, DevicePairingInput,
    DownloadEncryptedFileInput, DownloadedObject, Integrity, ListObjectsOptions, ObjectList,
    ObjectRecord, PairingStatus, ProgressCallback, TransferPhase, TransferProgress,
    UploadEncryptedFileInput, UsageSummary, WaitOptions,
};
