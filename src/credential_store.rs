use std::{fmt, sync::Arc};

use async_trait::async_trait;
use tokio::sync::RwLock;
use zeroize::Zeroizing;

/// A device credential held by a Backup Client.
///
/// `Debug` is intentionally redacted and the Bearer token has no public
/// accessor. The SDK can read it only while constructing an authenticated
/// control-plane request.
#[derive(Clone)]
pub struct StoredDeviceCredential {
    device_id: String,
    token: Zeroizing<String>,
}

impl StoredDeviceCredential {
    pub fn new(device_id: impl Into<String>, token: impl Into<String>) -> Self {
        Self {
            device_id: device_id.into(),
            token: Zeroizing::new(token.into()),
        }
    }

    pub fn device_id(&self) -> &str {
        &self.device_id
    }

    pub(crate) fn token(&self) -> &str {
        self.token.as_str()
    }
}

impl fmt::Debug for StoredDeviceCredential {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("StoredDeviceCredential")
            .field("device_id", &self.device_id)
            .field("token", &"[REDACTED]")
            .finish()
    }
}

#[derive(Debug, thiserror::Error)]
#[error("{operation} failed")]
pub struct CredentialStoreError {
    operation: &'static str,
}

impl CredentialStoreError {
    pub const fn new(operation: &'static str) -> Self {
        Self { operation }
    }
}

#[async_trait]
pub trait CredentialStore: Send + Sync {
    async fn load_device_credential(
        &self,
    ) -> Result<Option<StoredDeviceCredential>, CredentialStoreError>;
    async fn save_device_credential(
        &self,
        credential: &StoredDeviceCredential,
    ) -> Result<(), CredentialStoreError>;
    async fn delete_device_credential(&self) -> Result<(), CredentialStoreError>;
}

/// In-memory store for tests and short-lived command-line processes.
///
/// Production Backup Clients should implement [`CredentialStore`] using the
/// platform keychain or an equivalently protected secret store.
#[derive(Clone, Default)]
pub struct MemoryCredentialStore {
    credential: Arc<RwLock<Option<StoredDeviceCredential>>>,
}

impl fmt::Debug for MemoryCredentialStore {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("MemoryCredentialStore")
            .finish_non_exhaustive()
    }
}

impl MemoryCredentialStore {
    pub fn new(credential: Option<StoredDeviceCredential>) -> Self {
        Self {
            credential: Arc::new(RwLock::new(credential)),
        }
    }
}

#[async_trait]
impl CredentialStore for MemoryCredentialStore {
    async fn load_device_credential(
        &self,
    ) -> Result<Option<StoredDeviceCredential>, CredentialStoreError> {
        Ok(self.credential.read().await.clone())
    }

    async fn save_device_credential(
        &self,
        credential: &StoredDeviceCredential,
    ) -> Result<(), CredentialStoreError> {
        *self.credential.write().await = Some(credential.clone());
        Ok(())
    }

    async fn delete_device_credential(&self) -> Result<(), CredentialStoreError> {
        *self.credential.write().await = None;
        Ok(())
    }
}
