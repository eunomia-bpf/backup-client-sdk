use std::time::Duration;

use thiserror::Error;

use crate::CredentialStoreError;

/// Stable errors returned by the handwritten SDK surface.
///
/// Presigned URLs, device tokens, poll secrets, response bodies, and signed
/// headers are deliberately never fields or sources of this type.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum AkeepSdkError {
    #[error("invalid SDK configuration: {0}")]
    Configuration(&'static str),

    #[error("device authentication failed")]
    Authentication { request_id: Option<String> },

    #[error("account is not entitled to perform this operation ({code})")]
    Entitlement {
        code: String,
        request_id: Option<String>,
    },

    #[error("storage quota is unavailable")]
    Quota { request_id: Option<String> },

    #[error("request validation failed ({code})")]
    Validation {
        code: String,
        request_id: Option<String>,
    },

    #[error("request was rate limited")]
    RateLimited { retry_after: Option<Duration> },

    #[error("network request failed after bounded retries")]
    RetryableTransport,

    #[error("transfer integrity check failed ({code})")]
    Integrity { code: String },

    #[error("transfer was cancelled")]
    Cancelled,

    #[error("Akeep service failed the request")]
    Internal { request_id: Option<String> },

    #[error("invalid response from Akeep or object storage: {0}")]
    InvalidResponse(&'static str),

    #[error("local I/O failed")]
    Io(#[source] std::io::Error),

    #[error("device credential store failed")]
    CredentialStore(#[source] CredentialStoreError),
}

impl From<std::io::Error> for AkeepSdkError {
    fn from(value: std::io::Error) -> Self {
        Self::Io(value)
    }
}

impl From<CredentialStoreError> for AkeepSdkError {
    fn from(value: CredentialStoreError) -> Self {
        Self::CredentialStore(value)
    }
}
