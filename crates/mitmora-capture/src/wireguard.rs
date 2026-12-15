use std::fs;
use std::io::{self, Write as _};
use std::net::SocketAddr;
use std::path::Path;

use base64::{Engine as _, engine::general_purpose::STANDARD};
use boringtun::x25519::{PublicKey, StaticSecret};
use mitmproxy::packet_sources::wireguard::WireGuardConf;
use serde::{Deserialize, Serialize};
use tempfile::NamedTempFile;

use crate::CaptureError;

/// Private keys for the WireGuard listener and its paired client.
pub struct WireGuardKeys {
    server: StaticSecret,
    client: StaticSecret,
}

#[derive(Serialize, Deserialize)]
struct KeyFile {
    server_key: String,
    client_key: String,
}

impl WireGuardKeys {
    /// Reads the mitmproxy JSON key format, or generates a fresh pair in memory.
    ///
    /// If a supplied path does not exist, persists the pair without replacing any existing file.
    pub fn load_or_create(path: Option<&Path>) -> Result<Self, CaptureError> {
        let Some(path) = path else {
            return Self::generate();
        };
        match fs::read(path) {
            Ok(data) => Self::parse(&data, path),
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                let keys = Self::generate()?;
                match keys.persist(path) {
                    Ok(()) => Ok(keys),
                    Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {
                        let data = fs::read(path).map_err(|err| keys_error(path, err))?;
                        Self::parse(&data, path)
                    }
                    Err(err) => Err(keys_error(path, err)),
                }
            }
            Err(err) => Err(keys_error(path, err)),
        }
    }

    fn generate() -> Result<Self, CaptureError> {
        let mut server = [0; 32];
        let mut client = [0; 32];
        getrandom::fill(&mut server)
            .and_then(|()| getrandom::fill(&mut client))
            .map_err(|err| {
                CaptureError::Source(format!("cannot generate WireGuard keys: {err}"))
            })?;
        Ok(Self {
            server: StaticSecret::from(server),
            client: StaticSecret::from(client),
        })
    }

    fn parse(data: &[u8], path: &Path) -> Result<Self, CaptureError> {
        let file: KeyFile = serde_json::from_slice(data)
            .map_err(|_| keys_error(path, "expected server_key and client_key"))?;
        let decode = |value: &str| {
            let mut key = [0; 32];
            STANDARD
                .decode_slice(value, &mut key)
                .ok()
                .filter(|len| *len == 32)
                .map(|_| StaticSecret::from(key))
                .ok_or_else(|| keys_error(path, "expected a base64-encoded 32-byte key"))
        };
        Ok(Self {
            server: decode(&file.server_key)?,
            client: decode(&file.client_key)?,
        })
    }

    fn persist(&self, path: &Path) -> io::Result<()> {
        let parent = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        fs::create_dir_all(parent)?;
        let mut tmp = NamedTempFile::new_in(parent)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            tmp.as_file()
                .set_permissions(fs::Permissions::from_mode(0o600))?;
        }
        let keys = KeyFile {
            server_key: STANDARD.encode(self.server.to_bytes()),
            client_key: STANDARD.encode(self.client.to_bytes()),
        };
        serde_json::to_writer_pretty(tmp.as_file_mut(), &keys)?;
        tmp.write_all(b"\n")?;
        tmp.as_file().sync_all()?;
        tmp.persist_noclobber(path)?;
        Ok(())
    }

    /// Returns a WireGuard client configuration. The caller must treat it as a secret.
    pub fn client_config(&self, endpoint: SocketAddr) -> String {
        let client = STANDARD.encode(self.client.to_bytes());
        let server = STANDARD.encode(PublicKey::from(&self.server).as_bytes());
        format!(
            "[Interface]\nPrivateKey = {client}\nAddress = 10.0.0.1/32\nDNS = 10.0.0.53\n\n\
             [Peer]\nPublicKey = {server}\nAllowedIPs = 0.0.0.0/0\nEndpoint = {endpoint}\n"
        )
    }

    pub(crate) fn listener(&self, listen_addr: SocketAddr) -> WireGuardConf {
        WireGuardConf {
            listen_addr,
            private_key: self.server.clone(),
            peer_public_keys: vec![PublicKey::from(&self.client)],
        }
    }
}

fn keys_error(path: &Path, reason: impl std::fmt::Display) -> CaptureError {
    CaptureError::Keys {
        path: path.to_owned(),
        reason: reason.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn key_pair_is_reused_and_bad_files_are_preserved() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("wireguard.conf");
        let endpoint = "192.0.2.1:51820".parse().unwrap();
        let first = WireGuardKeys::load_or_create(Some(&path)).unwrap();
        let stored = fs::read(&path).unwrap();
        let second = WireGuardKeys::load_or_create(Some(&path)).unwrap();
        assert_eq!(
            first.client_config(endpoint),
            second.client_config(endpoint)
        );
        assert_eq!(stored, fs::read(&path).unwrap());
        fs::write(&path, b"invalid").unwrap();
        assert!(WireGuardKeys::load_or_create(Some(&path)).is_err());
        assert_eq!(fs::read(&path).unwrap(), b"invalid");
    }
}
