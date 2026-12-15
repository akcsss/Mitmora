//! Errors of the TLS building blocks.

use thiserror::Error;

/// An error loading the certificate authority or issuing a certificate.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum Error {
    /// The CA file has no private key, or the key is in an unsupported format.
    #[error(
        "no supported private key found in CA file (expected a PKCS#8, PKCS#1 or SEC1 PEM block)"
    )]
    MissingKey,
    /// The CA file has no certificate.
    #[error("no certificate found in CA file")]
    MissingCertificate,
    /// The PEM data is malformed.
    #[error("malformed PEM data: {0}")]
    Pem(String),
    /// The private key does not belong to the CA certificate.
    #[error("the private key does not match the CA certificate")]
    KeyMismatch,
    /// A certificate could not be parsed.
    #[error("cannot parse certificate: {0}")]
    Certificate(String),
    /// Key generation or signing failed.
    #[error("certificate generation failed: {0}")]
    Generate(#[from] rcgen::Error),
    /// rustls rejected the key or configuration.
    #[error("TLS setup failed: {0}")]
    Rustls(#[from] rustls::Error),
    /// PKCS#12 encoding or decoding failed.
    #[error("PKCS#12 error: {0}")]
    Pkcs12(String),
}
