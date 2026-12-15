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
    refresh_cmd: &'static str,
}

pub(super) fn default_store() -> Box<dyn CertTrust> {
    let (anchors, bundle, refresh_cmd) = if Path::new("/usr/sbin/update-ca-certificates").is_file()
    {
        (
            "/usr/local/share/ca-certificates",
            "/etc/ssl/certs/ca-certificates.crt",
            "/usr/sbin/update-ca-certificates",
        )
    } else if Path::new("/usr/bin/update-ca-trust").is_file() {
        if Path::new("/etc/pki/ca-trust").is_dir() {
            (
                "/etc/pki/ca-trust/source/anchors",
                "/etc/pki/tls/certs/ca-bundle.crt",
                "/usr/bin/update-ca-trust",
            )
        } else {
            (
                "/etc/ca-certificates/trust-source/anchors",
                "/etc/ssl/certs/ca-certificates.crt",
                "/usr/bin/update-ca-trust",
            )
        }
    } else {
        return Box::new(UnsupportedCertTrust);
    };
    Box::new(Store {
        anchors: anchors.into(),
        bundle: bundle.into(),
        refresh_cmd,
    })
}

/// Returns `true` when the current process runs with effective UID 0 (`root`).
fn is_root() -> bool {
    let Ok(status) = std::fs::read_to_string("/proc/self/status") else {
        return false;
    };
    status
        .lines()
        .find_map(|line| line.strip_prefix("Uid:"))
        .and_then(|rest| rest.split_whitespace().nth(1))
        == Some("0")
}

fn der_to_pem(der: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut b64 = String::with_capacity(der.len().div_ceil(3) * 4);
    for chunk in der.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = *chunk.get(1).unwrap_or(&0) as u32;
        let b2 = *chunk.get(2).unwrap_or(&0) as u32;
        let n = (b0 << 16) | (b1 << 8) | b2;
        b64.push(TABLE[((n >> 18) & 0x3f) as usize] as char);
        b64.push(TABLE[((n >> 12) & 0x3f) as usize] as char);
        b64.push(if chunk.len() > 1 {
            TABLE[((n >> 6) & 0x3f) as usize] as char
        } else {
            '='
        });
        b64.push(if chunk.len() > 2 {
            TABLE[(n & 0x3f) as usize] as char
        } else {
            '='
        });
    }
    let mut pem = String::from("-----BEGIN CERTIFICATE-----\n");
    for line in b64.as_bytes().chunks(64) {
        pem.push_str(std::str::from_utf8(line).unwrap_or_default());
        pem.push('\n');
    }
    pem.push_str("-----END CERTIFICATE-----\n");
    pem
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

    fn can_modify(&self) -> bool {
        is_root() || (Path::new(HELPER).is_file() && Path::new(PKEXEC).is_file())
    }

    fn change(&self, der: &[u8], install: bool) -> Result<(), PlatformError> {
        if is_root() {
            if Path::new(HELPER).is_file() {
                self.run_helper(false, der, install)?;
            } else {
                self.change_as_root(der, install)?;
            }
        } else if Path::new(HELPER).is_file() && Path::new(PKEXEC).is_file() {
            self.run_helper(true, der, install)?;
        } else {
            return Err(PlatformError::Unsupported);
        }
        if contains(&self.bundle, der)? != install {
            return Err(PlatformError::CertTrust(
                "system CA bundle does not reflect the requested change".into(),
            ));
        }
        Ok(())
    }

    fn run_helper(&self, via_pkexec: bool, der: &[u8], install: bool) -> Result<(), PlatformError> {
        // Pass only the in-memory public certificate. The privileged process never opens
        // a user-supplied path or receives private key material.
        let mut cmd = if via_pkexec {
            let mut c = Command::new(PKEXEC);
            c.arg(HELPER);
            c
        } else {
            Command::new(HELPER)
        };
        let mut child = cmd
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
                Some(126) if via_pkexec => PlatformError::Cancelled,
                Some(127) if via_pkexec => PlatformError::AuthUnavailable,
                _ => PlatformError::CertTrust(
                    String::from_utf8_lossy(&output.stderr).trim().to_owned(),
                ),
            });
        }
        written?;
        Ok(())
    }

    fn change_as_root(&self, der: &[u8], install: bool) -> Result<(), PlatformError> {
        let anchor = self.anchor(der);
        let previous = if anchor.is_file() {
            Some(std::fs::read(&anchor)?)
        } else {
            None
        };
        if install {
            std::fs::create_dir_all(&self.anchors)?;
            std::fs::write(&anchor, der_to_pem(der))?;
        } else if anchor.is_file() {
            std::fs::remove_file(&anchor)?;
        }
        let output = Command::new(self.refresh_cmd)
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .output()?;
        if !output.status.success() {
            // Roll back the anchor change on trust-store refresh failure.
            match previous {
                Some(bytes) => {
                    let _ = std::fs::write(&anchor, bytes);
                }
                None => {
                    let _ = std::fs::remove_file(&anchor);
                }
            }
            return Err(PlatformError::CertTrust(
                String::from_utf8_lossy(&output.stderr).trim().to_owned(),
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
        } else if self.can_modify() {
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
            refresh_cmd: "/bin/true",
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
