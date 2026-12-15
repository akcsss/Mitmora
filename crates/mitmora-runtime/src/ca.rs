//! The certificate authority's files, in mitmproxy's layout (FR-TLS-001/002).
//!
//! Behaviour ported from mitmproxy `certs.py` (`CertStore.from_store`, `create_store`, v12.2.3,
//! MIT): `mitmproxy-ca.pem` holds the private key and certificate, `mitmproxy-ca-cert.pem` and
//! `mitmproxy-ca-cert.cer` the certificate alone for installing on clients. The PKCS#12 files
//! are produced for clients that import PKCS#12.
//!
//! Existing files are never overwritten, and an imported mitmproxy CA is copied, never moved.

use std::fs::{self, OpenOptions};
use std::io::{self, Write as _};
use std::path::{Path, PathBuf};

use mitmora_tls::CertificateAuthority;

use crate::Error;

/// The private key and certificate.
const KEY_FILE: &str = "mitmproxy-ca.pem";
/// The private key and certificate in PKCS#12 format (empty password, mitmproxy-compatible).
const KEY_P12_FILE: &str = "mitmproxy-ca.p12";
/// The certificate alone, PEM-encoded under both names (`.cer` is what Android expects).
const CERTIFICATE_FILES: [&str; 2] = ["mitmproxy-ca-cert.pem", "mitmproxy-ca-cert.cer"];
/// The certificate alone in PKCS#12 format (Windows/macOS/Android import).
const CERTIFICATE_P12_FILE: &str = "mitmproxy-ca-cert.p12";
/// The name of a newly generated CA.
const CA_NAME: &str = "Mitmora";

/// Where the CA comes from.
#[derive(Debug, Clone, Default)]
pub enum CaSource {
    /// A CA generated for this run only; clients must trust it again after a restart.
    #[default]
    Ephemeral,
    /// The CA files in `dir`, created on first use.
    Directory {
        /// Holds the CA files; created if missing.
        dir: PathBuf,
        /// A mitmproxy configuration directory (usually `~/.mitmproxy`) whose CA is copied
        /// into `dir` when `dir` has none yet.
        import_from: Option<PathBuf>,
    },
}

impl CaSource {
    /// Use the profile CA, importing the user's mitmproxy CA only on first use.
    pub fn for_profile(paths: &crate::DataPaths) -> Self {
        Self::Directory {
            dir: paths.root.clone(),
            import_from: crate::mitmproxy_dir(),
        }
    }

    /// Loads the CA, importing or generating it first if needed.
    pub(crate) fn load(&self) -> Result<CertificateAuthority, Error> {
        match self {
            Self::Ephemeral => Ok(CertificateAuthority::generate(CA_NAME)?),
            Self::Directory { dir, import_from } => load_or_create(dir, import_from.as_deref()),
        }
    }
}

fn load_or_create(dir: &Path, import_from: Option<&Path>) -> Result<CertificateAuthority, Error> {
    let key_file = dir.join(KEY_FILE);
    let authority = match read_if_exists(&key_file)? {
        Some(pem) => parse(&key_file, &pem)?,
        None => {
            let authority = match import(import_from)? {
                Some(authority) => authority,
                None => {
                    tracing::info!("generating a new certificate authority");
                    CertificateAuthority::generate(CA_NAME)?
                }
            };
            fs::create_dir_all(dir).map_err(|source| file_error(dir, source))?;
            write_new(&key_file, &authority.to_pem(), true)?;
            authority
        }
    };
    for name in CERTIFICATE_FILES {
        let path = dir.join(name);
        if !path.exists() {
            write_new_bytes(&path, authority.certificate_pem().as_bytes(), false)?;
        }
    }
    // PKCS#12 bundles are a convenience for clients; failing to produce them must never stop
    // the proxy from starting.
    let key_p12 = dir.join(KEY_P12_FILE);
    if !key_p12.exists() {
        match authority.to_pkcs12("") {
            Ok(bytes) => write_new_bytes(&key_p12, &bytes, true)?,
            Err(err) => tracing::warn!(%err, "skipping {KEY_P12_FILE}"),
        }
    }
    let cert_p12 = dir.join(CERTIFICATE_P12_FILE);
    if !cert_p12.exists() {
        match authority.certificate_pkcs12("") {
            Ok(bytes) => write_new_bytes(&cert_p12, &bytes, false)?,
            Err(err) => tracing::warn!(%err, "skipping {CERTIFICATE_P12_FILE}"),
        }
    }
    tracing::info!(
        path = %dir.join(CERTIFICATE_FILES[0]).display(),
        "CA certificate for clients"
    );
    Ok(authority)
}

/// Reads a mitmproxy CA, if `from` has one.
fn import(from: Option<&Path>) -> Result<Option<CertificateAuthority>, Error> {
    let Some(dir) = from else { return Ok(None) };
    let key_file = dir.join(KEY_FILE);
    let Some(pem) = read_if_exists(&key_file)? else {
        return Ok(None);
    };
    tracing::info!(from = %key_file.display(), "importing the mitmproxy certificate authority");
    parse(&key_file, &pem).map(Some)
}

fn parse(path: &Path, pem: &[u8]) -> Result<CertificateAuthority, Error> {
    CertificateAuthority::from_pem(pem).map_err(|source| Error::InvalidCa {
        path: path.to_owned(),
        source,
    })
}

fn read_if_exists(path: &Path) -> Result<Option<Vec<u8>>, Error> {
    match fs::read(path) {
        Ok(bytes) => Ok(Some(bytes)),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(source) => Err(file_error(path, source)),
    }
}

/// Creates `path`, failing if it exists.
fn write_new(path: &Path, contents: &str, secret: bool) -> Result<(), Error> {
    write_new_bytes(path, contents.as_bytes(), secret)
}

fn write_new_bytes(path: &Path, contents: &[u8], secret: bool) -> Result<(), Error> {
    let result = if secret {
        write_private(path, contents)
    } else {
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(path)
            .and_then(|mut file| file.write_all(contents))
    };
    result.map_err(|source| file_error(path, source))
}

fn write_private(path: &Path, contents: &[u8]) -> io::Result<()> {
    let directory = path
        .parent()
        .ok_or_else(|| io::Error::other("missing CA data directory"))?;
    // The temporary file is owner-only on Unix. On Windows, explicitly remove inherited ACLs
    // before writing even one byte, including when --data-dir points outside the user profile.
    let mut temp = tempfile::NamedTempFile::new_in(directory)?;
    #[cfg(windows)]
    mitmora_platform::restrict_new_secret(temp.path())?;
    temp.write_all(contents)?;
    temp.persist_noclobber(path)?;
    Ok(())
}

fn file_error(path: &Path, source: io::Error) -> Error {
    Error::CaFile {
        path: path.to_owned(),
        source,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(name: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("mitmora-ca-test-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        dir
    }

    fn source(dir: &Path, import_from: Option<&Path>) -> CaSource {
        CaSource::Directory {
            dir: dir.to_owned(),
            import_from: import_from.map(Path::to_owned),
        }
    }

    #[test]
    fn first_load_creates_the_files_and_later_loads_reuse_them() {
        let dir = temp_dir("create");

        let created = source(&dir, None).load().unwrap();
        let loaded = source(&dir, None).load().unwrap();

        assert_eq!(created.certificate_der(), loaded.certificate_der());
        for name in [
            KEY_FILE,
            KEY_P12_FILE,
            CERTIFICATE_FILES[0],
            CERTIFICATE_FILES[1],
            CERTIFICATE_P12_FILE,
        ] {
            assert!(dir.join(name).is_file(), "{name}");
        }
        let certificate = fs::read_to_string(dir.join(CERTIFICATE_FILES[1])).unwrap();
        assert_eq!(certificate, created.certificate_pem());
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn a_mitmproxy_ca_is_copied_and_left_in_place() {
        let (mitmproxy_dir, dir) = (temp_dir("import-from"), temp_dir("import-to"));
        fs::create_dir_all(&mitmproxy_dir).unwrap();
        let original = CertificateAuthority::generate("mitmproxy")
            .unwrap()
            .to_pem();
        fs::write(mitmproxy_dir.join(KEY_FILE), &original).unwrap();

        let imported = source(&dir, Some(&mitmproxy_dir)).load().unwrap();

        assert_eq!(fs::read_to_string(dir.join(KEY_FILE)).unwrap(), original);
        assert_eq!(
            fs::read_to_string(mitmproxy_dir.join(KEY_FILE)).unwrap(),
            original
        );
        assert_eq!(imported.to_pem(), original);
        fs::remove_dir_all(dir).unwrap();
        fs::remove_dir_all(mitmproxy_dir).unwrap();
    }

    #[test]
    fn an_existing_ca_wins_over_the_import() {
        let (mitmproxy_dir, dir) = (temp_dir("ignored-import"), temp_dir("existing"));
        let existing = source(&dir, None).load().unwrap();
        fs::create_dir_all(&mitmproxy_dir).unwrap();
        let other = CertificateAuthority::generate("mitmproxy")
            .unwrap()
            .to_pem();
        fs::write(mitmproxy_dir.join(KEY_FILE), other).unwrap();

        let loaded = source(&dir, Some(&mitmproxy_dir)).load().unwrap();

        assert_eq!(loaded.certificate_der(), existing.certificate_der());
        fs::remove_dir_all(dir).unwrap();
        fs::remove_dir_all(mitmproxy_dir).unwrap();
    }

    #[test]
    fn a_corrupt_ca_file_is_reported_and_kept() {
        let dir = temp_dir("corrupt");
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join(KEY_FILE), "not a pem").unwrap();

        let result = source(&dir, None).load();

        assert!(matches!(result, Err(Error::InvalidCa { .. })));
        assert_eq!(fs::read_to_string(dir.join(KEY_FILE)).unwrap(), "not a pem");
        fs::remove_dir_all(dir).unwrap();
    }
}
