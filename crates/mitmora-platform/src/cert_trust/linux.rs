//! Distribution trust bundles. Only the packaged helper runs under Polkit.
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use rustls_pki_types::{CertificateDer, pem::PemObject};

use super::{CertTrust, CertTrustStatus, PlatformError, UnsupportedCertTrust, fingerprint};

const HELPER: &str = "/usr/libexec/mitmora/ca-trust";
const PKEXEC: &str = "/usr/bin/pkexec";

struct Store {
    anchors: PathBuf,
    bundle: PathBuf,
}

pub(super) fn default_store() -> Box<dyn CertTrust> {
    let (anchors, bundle) = if Path::new("/usr/sbin/update-ca-certificates").is_file() {
        (
            "/usr/local/share/ca-certificates",
            "/etc/ssl/certs/ca-certificates.crt",
        )
    } else if Path::new("/usr/bin/update-ca-trust").is_file() {
        if Path::new("/etc/pki/ca-trust").is_dir() {
            (
                "/etc/pki/ca-trust/source/anchors",
                "/etc/pki/tls/certs/ca-bundle.crt",
            )
        } else {
            (
                "/etc/ca-certificates/trust-source/anchors",
                "/etc/ssl/certs/ca-certificates.crt",
            )
        }
    } else {
        return Box::new(UnsupportedCertTrust);
    };
    Box::new(Store {
        anchors: anchors.into(),
        bundle: bundle.into(),
    })
}

fn contains(path: &Path, der: &[u8]) -> Result<bool, PlatformError> {
    let mut certificates =
        CertificateDer::pem_file_iter(path).map_err(|e| PlatformError::CertTrust(e.to_string()))?;
    Ok(certificates.any(|item| item.is_ok_and(|cert| cert.as_ref() == der)))
}

impl Store {
    fn anchor(&self, der: &[u8]) -> PathBuf {
        self.anchors
            .join(format!("mitmora-{}.crt", fingerprint(der)))
    }

    fn change(&self, der: &[u8], install: bool) -> Result<(), PlatformError> {
        if !Path::new(HELPER).is_file() || !Path::new(PKEXEC).is_file() {
            return Err(PlatformError::Unsupported);
        }
        // Pass only the in-memory public certificate. The privileged process never opens
        // a user-supplied path or receives private key material.
        let mut child = Command::new(PKEXEC)
            .arg(HELPER)
            .arg(if install { "install" } else { "remove" })
            .arg(fingerprint(der))
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()?;
        let written = child
            .stdin
            .take()
            .ok_or_else(|| PlatformError::CertTrust("missing certificate input".into()))?
            .write_all(der);
        let output = child.wait_with_output()?;
        if !output.status.success() {
            return Err(match output.status.code() {
                Some(126) => PlatformError::Cancelled,
                Some(127) => PlatformError::AuthUnavailable,
                _ => PlatformError::CertTrust(
                    String::from_utf8_lossy(&output.stderr).trim().to_owned(),
                ),
            });
        }
        written?;
        if contains(&self.bundle, der)? != install {
            return Err(PlatformError::CertTrust(
                "system CA bundle does not reflect the requested change".into(),
            ));
        }
        Ok(())
    }
}

impl CertTrust for Store {
    fn is_system_wide(&self) -> bool {
        true
    }

    fn is_trusted(&self, der: &[u8]) -> Result<CertTrustStatus, PlatformError> {
        if contains(&self.bundle, der)? {
            Ok(CertTrustStatus::Trusted)
        } else if Path::new(HELPER).is_file() && Path::new(PKEXEC).is_file() {
            Ok(CertTrustStatus::NotTrusted)
        } else {
            Ok(CertTrustStatus::Unsupported)
        }
    }

    fn install(&self, der: &[u8]) -> Result<(), PlatformError> {
        if contains(&self.bundle, der)? {
            return Ok(());
        }
        self.change(der, true)
    }

    fn uninstall(&self, der: &[u8]) -> Result<bool, PlatformError> {
        let anchor = self.anchor(der);
        if !anchor.try_exists()? {
            if contains(&self.bundle, der)? {
                return Err(PlatformError::CertTrust(
                    "CA managed outside Mitmora".into(),
                ));
            }
            return Ok(false);
        }
        if !contains(&anchor, der)? {
            return Err(PlatformError::CertTrust("CA fingerprint mismatch".into()));
        }
        self.change(der, false)?;
        Ok(true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn matches_exact_der_and_never_removes_an_external_anchor() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store {
            anchors: dir.path().to_owned(),
            bundle: dir.path().join("bundle.pem"),
        };
        let first = "-----BEGIN CERTIFICATE-----\nYWJj\n-----END CERTIFICATE-----\n";
        let second = "-----BEGIN CERTIFICATE-----\nZGVm\n-----END CERTIFICATE-----\n";
        fs::write(&store.bundle, format!("{first}{second}")).unwrap();
        assert_eq!(store.is_trusted(b"def").unwrap(), CertTrustStatus::Trusted);
        assert!(!contains(&store.bundle, b"de").unwrap());
        assert_eq!(
            fingerprint(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert!(store.uninstall(b"abc").is_err());
        fs::write(store.anchor(b"abc"), second).unwrap();
        assert!(store.uninstall(b"abc").is_err());
        assert_eq!(fs::read_to_string(store.anchor(b"abc")).unwrap(), second);
        assert!(!store.uninstall(b"missing").unwrap());
    }
}
