//! Operating system CA certificate trust store inspection and installation (FR-TLS-009).

use crate::PlatformError;

#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "macos")]
mod macos;

#[cfg(any(target_os = "macos", target_os = "linux"))]
fn fingerprint(der: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    Sha256::digest(der)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

/// Whether the Mitmora root CA is trusted by the platform's certificate store.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CertTrustStatus {
    /// Found in the OS trusted root store.
    Trusted,
    /// Not yet installed in the OS trusted root store.
    NotTrusted,
    /// Platform does not provide automatic trust store management.
    Unsupported,
}

/// OS certificate trust store backend (CurrentUser `ROOT` on Windows; mockable in tests).
pub trait CertTrust: Send + Sync {
    /// Whether changing trust affects every account on this computer.
    fn is_system_wide(&self) -> bool;

    /// Checks whether the DER-encoded CA certificate `cert_der` is currently trusted.
    fn is_trusted(&self, cert_der: &[u8]) -> Result<CertTrustStatus, PlatformError>;

    /// Installs `cert_der` into the platform trust store (system-wide on Linux).
    fn install(&self, cert_der: &[u8]) -> Result<(), PlatformError>;

    /// Removes `cert_der` from the platform trust store. Returns `true` if removed.
    fn uninstall(&self, cert_der: &[u8]) -> Result<bool, PlatformError>;
}

/// Fallback implementation for unsupported operating systems.
#[derive(Debug, Default, Clone, Copy)]
pub struct UnsupportedCertTrust;

impl CertTrust for UnsupportedCertTrust {
    fn is_system_wide(&self) -> bool {
        false
    }

    fn is_trusted(&self, _cert_der: &[u8]) -> Result<CertTrustStatus, PlatformError> {
        Ok(CertTrustStatus::Unsupported)
    }

    fn install(&self, _cert_der: &[u8]) -> Result<(), PlatformError> {
        Err(PlatformError::Unsupported)
    }

    fn uninstall(&self, _cert_der: &[u8]) -> Result<bool, PlatformError> {
        Err(PlatformError::Unsupported)
    }
}

/// Returns the default OS [`CertTrust`] backend for this platform.
pub fn default_cert_trust() -> Box<dyn CertTrust> {
    #[cfg(windows)]
    {
        Box::new(WindowsCertTrust)
    }
    #[cfg(target_os = "macos")]
    {
        Box::new(macos::Keychain)
    }
    #[cfg(target_os = "linux")]
    {
        linux::default_store()
    }
    #[cfg(not(any(windows, target_os = "macos", target_os = "linux")))]
    {
        Box::new(UnsupportedCertTrust)
    }
}

/// Windows CurrentUser `ROOT` certificate store backend via CryptoAPI.
#[cfg(windows)]
#[derive(Debug, Default, Clone, Copy)]
pub struct WindowsCertTrust;

#[cfg(windows)]
#[expect(
    unsafe_code,
    reason = "Win32 CryptoAPI calls for CurrentUser ROOT certificate store"
)]
impl WindowsCertTrust {
    fn open_root_store(read_only: bool) -> Result<*mut core::ffi::c_void, PlatformError> {
        use windows_sys::Win32::Security::Cryptography::{
            CERT_STORE_OPEN_EXISTING_FLAG, CERT_STORE_PROV_SYSTEM_W, CERT_STORE_READONLY_FLAG,
            CERT_SYSTEM_STORE_CURRENT_USER, CertOpenStore,
        };
        let store_name: Vec<u16> = "ROOT\0".encode_utf16().collect();
        let mut flags = CERT_SYSTEM_STORE_CURRENT_USER | CERT_STORE_OPEN_EXISTING_FLAG;
        if read_only {
            flags |= CERT_STORE_READONLY_FLAG;
        }
        // SAFETY: `store_name` is a valid NUL-terminated UTF-16 string and `CertOpenStore`
        // returns either a valid HCERTSTORE handle or NULL on error.
        let handle = unsafe {
            CertOpenStore(
                CERT_STORE_PROV_SYSTEM_W,
                0,
                0,
                flags,
                store_name.as_ptr().cast(),
            )
        };
        if handle.is_null() {
            return Err(PlatformError::CertTrust(format!(
                "CertOpenStore(ROOT) failed: {}",
                std::io::Error::last_os_error()
            )));
        }
        Ok(handle)
    }
}

#[cfg(windows)]
#[expect(
    unsafe_code,
    reason = "Win32 CryptoAPI calls for CurrentUser ROOT certificate store"
)]
impl CertTrust for WindowsCertTrust {
    fn is_system_wide(&self) -> bool {
        false
    }

    fn is_trusted(&self, cert_der: &[u8]) -> Result<CertTrustStatus, PlatformError> {
        use windows_sys::Win32::Security::Cryptography::{
            CertCloseStore, CertEnumCertificatesInStore, CertFreeCertificateContext,
        };
        let store = Self::open_root_store(true)?;
        let mut found = false;
        let mut prev = std::ptr::null();
        loop {
            // SAFETY: `store` is an open HCERTSTORE; `CertEnumCertificatesInStore` frees `prev`
            // and returns the next context or NULL when finished.
            let ctx = unsafe { CertEnumCertificatesInStore(store, prev) };
            if ctx.is_null() {
                break;
            }
            // SAFETY: Non-null `ctx` points to a valid CERT_CONTEXT whose `pbCertEncoded` slice
            // has length `cbCertEncoded` bytes.
            let encoded = unsafe {
                std::slice::from_raw_parts((*ctx).pbCertEncoded, (*ctx).cbCertEncoded as usize)
            };
            if encoded == cert_der {
                found = true;
                // SAFETY: Early exit from enumeration requires freeing the current context.
                unsafe {
                    CertFreeCertificateContext(ctx);
                }
                break;
            }
            prev = ctx;
        }
        // SAFETY: `store` was opened by `open_root_store` and is closed exactly once.
        unsafe {
            CertCloseStore(store, 0);
        }
        Ok(if found {
            CertTrustStatus::Trusted
        } else {
            CertTrustStatus::NotTrusted
        })
    }

    fn install(&self, cert_der: &[u8]) -> Result<(), PlatformError> {
        use windows_sys::Win32::Security::Cryptography::{
            CERT_STORE_ADD_REPLACE_EXISTING, CertAddEncodedCertificateToStore, CertCloseStore,
            PKCS_7_ASN_ENCODING, X509_ASN_ENCODING,
        };
        let len = u32::try_from(cert_der.len())
            .map_err(|_| PlatformError::CertTrust("certificate DER too large".into()))?;
        let store = Self::open_root_store(false)?;
        // SAFETY: `store` is a valid writable HCERTSTORE and `cert_der` is a valid byte slice.
        let ok = unsafe {
            CertAddEncodedCertificateToStore(
                store,
                X509_ASN_ENCODING | PKCS_7_ASN_ENCODING,
                cert_der.as_ptr(),
                len,
                CERT_STORE_ADD_REPLACE_EXISTING,
                std::ptr::null_mut(),
            )
        };
        let err = std::io::Error::last_os_error();
        // SAFETY: Close the store handle unconditionally.
        unsafe {
            CertCloseStore(store, 0);
        }
        if ok == 0 {
            return Err(PlatformError::CertTrust(format!(
                "CertAddEncodedCertificateToStore failed: {err}"
            )));
        }
        Ok(())
    }

    fn uninstall(&self, cert_der: &[u8]) -> Result<bool, PlatformError> {
        use windows_sys::Win32::Security::Cryptography::{
            CertCloseStore, CertDeleteCertificateFromStore, CertEnumCertificatesInStore,
        };
        let store = Self::open_root_store(false)?;
        let mut removed = false;
        let mut prev = std::ptr::null();
        loop {
            // SAFETY: `store` is an open writable HCERTSTORE.
            let ctx = unsafe { CertEnumCertificatesInStore(store, prev) };
            if ctx.is_null() {
                break;
            }
            // SAFETY: Non-null `ctx` holds a valid DER byte slice of length `cbCertEncoded`.
            let encoded = unsafe {
                std::slice::from_raw_parts((*ctx).pbCertEncoded, (*ctx).cbCertEncoded as usize)
            };
            if encoded == cert_der {
                // SAFETY: `CertDeleteCertificateFromStore` deletes and frees `ctx`.
                let ok = unsafe { CertDeleteCertificateFromStore(ctx) };
                if ok == 0 {
                    let err = std::io::Error::last_os_error();
                    // SAFETY: Close store before returning error.
                    unsafe {
                        CertCloseStore(store, 0);
                    }
                    return Err(PlatformError::CertTrust(format!(
                        "CertDeleteCertificateFromStore failed: {err}"
                    )));
                }
                removed = true;
                break;
            }
            prev = ctx;
        }
        // SAFETY: Close the store handle exactly once.
        unsafe {
            CertCloseStore(store, 0);
        }
        Ok(removed)
    }
}
