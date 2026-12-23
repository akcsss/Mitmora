use std::net::{IpAddr, Ipv4Addr, SocketAddr};

use base64::{Engine as _, engine::general_purpose::STANDARD};
use boringtun::x25519::{PublicKey, StaticSecret};
use mitmproxy::packet_sources::wireguard::WireGuardConf;
use serde::Deserialize;

use crate::CaptureError;

// Both addresses exist only inside the tunnel. They are in the benchmarking range (RFC 2544), as
// a private address may be in use around the device: 10.0.0.1 is the router of many homes. The
// lower half of the range, 198.18.0.0/16, is left to proxy tools that map names to it.

/// The address of a client in the tunnel.
const CLIENT_ADDRESS: Ipv4Addr = Ipv4Addr::new(198, 19, 0, 1);
/// The DNS server in the client configuration. Whoever serves the connections answers it.
const CLIENT_DNS: Ipv4Addr = Ipv4Addr::new(198, 19, 0, 53);
/// The one in configurations up to version 1.4.1, which devices keep until they scan a new one.
const EARLIER_CLIENT_DNS: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 53);

/// Whether `address` is the DNS server that a WireGuard client was configured with.
pub fn is_wireguard_dns(address: IpAddr) -> bool {
    address == CLIENT_DNS || address == EARLIER_CLIENT_DNS
}

/// Private keys for the WireGuard listener and its paired client.
pub struct WireGuardKeys {
    server: StaticSecret,
    client: StaticSecret,
}

/// mitmproxy's key format.
#[derive(Deserialize)]
struct KeyFile {
    server_key: String,
    client_key: String,
}

impl WireGuardKeys {
    /// Generates a new pair.
    pub fn generate() -> Result<Self, CaptureError> {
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

    /// Reads a pair in mitmproxy's JSON format.
    pub fn from_json(json: &[u8]) -> Result<Self, CaptureError> {
        // What is wrong is told without quoting any of the file, as it holds secrets.
        let file: KeyFile = serde_json::from_slice(json)
            .map_err(|_| CaptureError::Keys("expected server_key and client_key"))?;
        let decode = |value: &str| {
            let mut key = [0; 32];
            STANDARD
                .decode_slice(value, &mut key)
                .ok()
                .filter(|len| *len == 32)
                .map(|_| StaticSecret::from(key))
                .ok_or(CaptureError::Keys("expected a base64-encoded 32-byte key"))
        };
        Ok(Self {
            server: decode(&file.server_key)?,
            client: decode(&file.client_key)?,
        })
    }

    /// The pair in mitmproxy's JSON format. The caller must treat it as a secret.
    pub fn to_json(&self) -> String {
        format!(
            "{{\n  \"server_key\": \"{}\",\n  \"client_key\": \"{}\"\n}}\n",
            STANDARD.encode(self.server.to_bytes()),
            STANDARD.encode(self.client.to_bytes()),
        )
    }

    /// Returns a WireGuard client configuration. The caller must treat it as a secret.
    pub fn client_config(&self, endpoint: SocketAddr) -> String {
        let client = STANDARD.encode(self.client.to_bytes());
        let server = STANDARD.encode(PublicKey::from(&self.server).as_bytes());
        format!(
            "[Interface]\nPrivateKey = {client}\nAddress = {CLIENT_ADDRESS}/32\nDNS = {CLIENT_DNS}\n\n\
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_saved_pair_is_the_same_pair() {
        let endpoint = "192.0.2.1:51820".parse().unwrap();
        let keys = WireGuardKeys::generate().unwrap();
        let read = WireGuardKeys::from_json(keys.to_json().as_bytes()).unwrap();
        assert_eq!(keys.client_config(endpoint), read.client_config(endpoint));
        for invalid in ["", "{}", r#"{"server_key":"AAAA","client_key":"AAAA"}"#] {
            assert!(WireGuardKeys::from_json(invalid.as_bytes()).is_err());
        }
    }
}
