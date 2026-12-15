//! TLS trust in the interactive user's keychain. No administrator-domain writes.
use std::io::Write as _;
use std::path::PathBuf;
use std::process::Command;

use security_framework::certificate::SecCertificate;
use security_framework::policy::SecPolicy;
use security_framework::secure_transport::SslProtocolSide;
use security_framework::trust::SecTrust;
use security_framework::trust_settings::{Domain, TrustSettings, TrustSettingsForCertificate};
use security_framework_sys::base::{errSecItemNotFound, errSecNoTrustSettings};

use super::{CertTrust, CertTrustStatus, PlatformError, fingerprint};

pub(super) struct Keychain;

fn security(command: &mut Command) -> Result<String, PlatformError> {
    let result = command.output()?;
    if !result.status.success() {
        let stderr = String::from_utf8_lossy(&result.stderr).trim().to_owned();
        let lower = stderr.to_ascii_lowercase();
        if lower.contains("canceled by the user") || lower.contains("user canceled") {
            return Err(PlatformError::Cancelled);
        }
        return Err(PlatformError::CertTrust(stderr));
    }
    Ok(String::from_utf8_lossy(&result.stdout).trim().to_owned())
}

fn user_keychain() -> Result<PathBuf, PlatformError> {
    let path =
        security(Command::new("/usr/bin/security").args(["default-keychain", "-d", "user"]))?;
    let keychain = PathBuf::from(path.trim_matches('"'));
    if !keychain.is_absolute() {
        return Err(PlatformError::CertTrust("no default user keychain".into()));
    }
    Ok(keychain)
}

impl CertTrust for Keychain {
    fn is_system_wide(&self) -> bool {
        false
    }

    fn is_trusted(&self, der: &[u8]) -> Result<CertTrustStatus, PlatformError> {
        let cert =
            SecCertificate::from_der(der).map_err(|e| PlatformError::CertTrust(e.to_string()))?;
        let settings = TrustSettings::new(Domain::User);
        match settings.tls_trust_settings_for_certificate(&cert) {
            Ok(Some(
                TrustSettingsForCertificate::TrustRoot | TrustSettingsForCertificate::TrustAsRoot,
            )) => Ok(CertTrustStatus::Trusted),
            // An empty settings array means "always trust". The aggregate API also
            // returns None for non-TLS policies, so distinguish them with a local check.
            Ok(None) => {
                let policy = SecPolicy::create_ssl(SslProtocolSide::SERVER, None);
                let mut trust = SecTrust::create_with_certificates(&[cert], &[policy])
                    .map_err(|e| PlatformError::CertTrust(e.to_string()))?;
                trust
                    .set_network_fetch_allowed(false)
                    .map_err(|e| PlatformError::CertTrust(e.to_string()))?;
                Ok(if trust.evaluate_with_error().is_ok() {
                    CertTrustStatus::Trusted
                } else {
                    CertTrustStatus::Unsupported
                })
            }
            // Preserve explicitly restricted or denied settings instead of replacing them.
            Ok(_) => Ok(CertTrustStatus::Unsupported),
            Err(e) if e.code() == errSecItemNotFound || e.code() == errSecNoTrustSettings => {
                Ok(CertTrustStatus::NotTrusted)
            }
            Err(e) => Err(PlatformError::CertTrust(e.to_string())),
        }
    }

    fn install(&self, der: &[u8]) -> Result<(), PlatformError> {
        match self.is_trusted(der)? {
            CertTrustStatus::Trusted => return Ok(()),
            CertTrustStatus::Unsupported => return Err(PlatformError::Unsupported),
            CertTrustStatus::NotTrusted => {}
        }
        let mut cert = tempfile::Builder::new().suffix(".cer").tempfile()?;
        cert.write_all(der)?;
        security(
            Command::new("/usr/bin/security")
                .args(["add-trusted-cert", "-r", "trustRoot", "-p", "ssl", "-k"])
                .arg(user_keychain()?)
                .arg(cert.path()),
        )?;
        if self.is_trusted(der)? != CertTrustStatus::Trusted {
            return Err(PlatformError::CertTrust(
                "user TLS trust was not applied".into(),
            ));
        }
        Ok(())
    }

    fn uninstall(&self, der: &[u8]) -> Result<bool, PlatformError> {
        match self.is_trusted(der)? {
            CertTrustStatus::NotTrusted => return Ok(false),
            CertTrustStatus::Unsupported => return Err(PlatformError::Unsupported),
            CertTrustStatus::Trusted => {}
        }
        // Never select a certificate by its non-unique common name.
        security(
            Command::new("/usr/bin/security")
                .args(["delete-certificate", "-t", "-Z"])
                .arg(fingerprint(der))
                .arg(user_keychain()?),
        )?;
        if self.is_trusted(der)? != CertTrustStatus::NotTrusted {
            return Err(PlatformError::CertTrust(
                "user trust settings remain".into(),
            ));
        }
        Ok(true)
    }
}
