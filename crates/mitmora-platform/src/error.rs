//! Error type for OS integration operations.

/// Errors returned by [`crate`] platform operations.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum PlatformError {
    /// Operation is not implemented on the current operating system.
    #[error("operation is not supported on this platform")]
    Unsupported,
    /// The user dismissed or cancelled an OS authorization prompt.
    #[error("authorization cancelled by user")]
    Cancelled,
    /// No interactive OS authorization agent (e.g. Polkit agent on Linux) is available.
    #[error("no authorization agent available")]
    AuthUnavailable,
    /// Filesystem or IPC I/O failure.
    #[error("platform I/O error: {0}")]
    Io(#[from] std::io::Error),
    /// Reading or writing system proxy settings failed.
    #[error("system proxy error: {0}")]
    SystemProxy(String),
    /// Reading or updating the OS certificate trust store failed.
    #[error("certificate trust store error: {0}")]
    CertTrust(String),
    /// Single-instance synchronization failed.
    #[error("single-instance error: {0}")]
    SingleInstance(String),
    /// Requesting elevation failed.
    #[error("elevation error: {0}")]
    Elevation(String),
}
