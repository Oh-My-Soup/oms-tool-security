//! Typed error hierarchy for `oms-tool-security` (`CS-32`, `CS-34`).

use oms_platform_fs_safe::{FsSafeError, WorkspacePathError};
use oms_redaction_kernel::RedactionKernelError;
use oms_sdk::SdkError;
use thiserror::Error;

/// Unified typed error returned by `oms-tool-security` components.
#[derive(Debug, Error)]
pub enum SecurityError {
    /// Required capability grant was absent, empty, or insufficient (`CS-34`, `R13`).
    #[error("capability denied: {0}")]
    CapabilityDenied(String),

    /// Input argument failed structural or policy validation.
    #[error("invalid argument: {0}")]
    InvalidArgument(String),

    /// Requested scan, plan, finding, or operation was not found.
    #[error("not found: {0}")]
    NotFound(String),

    /// Scan plan fingerprint no longer matches current repository or configuration state.
    #[error(
        "security scan plan is stale (expected `{expected}`, observed `{actual}`); re-run preflight"
    )]
    StalePlan {
        /// Fingerprint captured during `preflight`.
        expected: String,
        /// Fingerprint observed when `start` validated the workspace.
        actual: String,
    },

    /// Path escaped the workspace boundary or violated symlink/confinement policy.
    #[error("path confinement violation: {0}")]
    PathViolation(String),

    /// Input or output exceeded a configured resource bound (`CS-37`).
    #[error("resource limit exceeded: {0}")]
    LimitExceeded(String),

    /// Outbound cloud URL, DNS resolution, pinning, or redirect check failed closed (`B5`, `R19`).
    #[error("cloud transport security policy violation: {0}")]
    TransportSecurity(String),

    /// Upstream cloud API returned a non-success HTTP status or unexpected payload shape.
    #[error("cloud API error (status {status:?}): {message}")]
    CloudApi {
        /// Optional HTTP status code from the remote control plane.
        status: Option<u16>,
        /// Redacted diagnostic message.
        message: String,
    },

    /// SARIF 2.1.0 decoding, validation, or encoding failed.
    #[error("SARIF codec error: {0}")]
    Sarif(String),

    /// Redaction kernel rejected a literal secret rule (`CS-55`).
    #[error("redaction kernel error: {0}")]
    Redaction(String),

    /// SQLite finding store failed to open, migrate, or execute a query.
    #[error("finding store error: {0}")]
    Store(String),

    /// Operation was cooperatively cancelled.
    #[error("operation cancelled: {0}")]
    Cancelled(String),

    /// Operation exceeded its timeout or deadline.
    #[error("operation timed out: {0}")]
    TimedOut(String),

    /// Underlying filesystem or I/O error.
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

impl From<WorkspacePathError> for SecurityError {
    fn from(err: WorkspacePathError) -> Self {
        Self::PathViolation(err.to_string())
    }
}

impl From<FsSafeError> for SecurityError {
    fn from(err: FsSafeError) -> Self {
        Self::PathViolation(err.to_string())
    }
}

impl From<RedactionKernelError> for SecurityError {
    fn from(err: RedactionKernelError) -> Self {
        Self::Redaction(format!("{err:?}"))
    }
}

impl From<rusqlite::Error> for SecurityError {
    fn from(err: rusqlite::Error) -> Self {
        Self::Store(err.to_string())
    }
}

impl From<SecurityError> for SdkError {
    fn from(err: SecurityError) -> Self {
        match err {
            SecurityError::CapabilityDenied(msg)
            | SecurityError::PathViolation(msg)
            | SecurityError::TransportSecurity(msg) => Self::CapabilityDenied(msg),
            SecurityError::InvalidArgument(msg)
            | SecurityError::Sarif(msg)
            | SecurityError::LimitExceeded(msg) => Self::InvalidArgument(msg),
            SecurityError::NotFound(msg) => Self::NotFound(msg),
            SecurityError::Cancelled(msg) => Self::Cancelled(msg),
            SecurityError::TimedOut(msg) => Self::TimedOut(msg),
            SecurityError::StalePlan { expected, actual } => Self::InvalidArgument(format!(
                "security scan plan is stale (expected `{expected}`, observed `{actual}`); re-run preflight"
            )),
            SecurityError::CloudApi { status, message } => Self::Internal(match status {
                Some(code) => format!("cloud API error (HTTP {code}): {message}"),
                None => format!("cloud API error: {message}"),
            }),
            SecurityError::Redaction(msg) => Self::Internal(format!("redaction error: {msg}")),
            SecurityError::Store(msg) => Self::Internal(format!("finding store error: {msg}")),
            SecurityError::Io(io_err) => Self::Internal(format!("I/O error: {io_err}")),
        }
    }
}
