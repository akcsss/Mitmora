//! TLS settings of the engine and recording of handshake details.

use std::sync::Arc;

use bytes::Bytes;
use mitmora_model::TlsInfo;
use mitmora_tls::{CertStore, ClientHello};
use rustls::{CipherSuite, CommonState, ProtocolVersion, RootCertStore};

use crate::clock::now;

/// What the engine needs to intercept TLS.
#[derive(Debug)]
pub struct TlsSettings {
    /// Issues the certificates presented to clients.
    pub certificates: Arc<CertStore>,
    /// Roots for verifying upstream servers, unless `ssl_insecure` is set.
    pub trusted_roots: RootCertStore,
}

/// The offers of a ClientHello, before the handshake ran.
pub(crate) fn offered(hello: &ClientHello) -> TlsInfo {
    TlsInfo {
        sni: hello.server_name.clone(),
        alpn_offers: hello
            .alpn_protocols
            .iter()
            .map(|protocol| Bytes::copy_from_slice(protocol))
            .collect(),
        cipher_list: hello
            .cipher_suites
            .iter()
            .map(|&suite| cipher_name(CipherSuite::from(suite)))
            .collect(),
        ..TlsInfo::default()
    }
}

/// Records what a completed handshake negotiated.
pub(crate) fn record_handshake(info: &mut TlsInfo, connection: &CommonState) {
    info.alpn = connection.alpn_protocol().map(Bytes::copy_from_slice);
    info.tls_version = connection.protocol_version().map(version_name);
    info.cipher = connection
        .negotiated_cipher_suite()
        .map(|suite| cipher_name(suite.suite()));
    info.certificate_list = connection
        .peer_certificates()
        .unwrap_or_default()
        .iter()
        .map(|certificate| Bytes::copy_from_slice(certificate))
        .collect();
    info.timestamp_tls_setup = Some(now());
}

fn cipher_name(suite: CipherSuite) -> String {
    suite
        .as_str()
        .map_or_else(|| format!("0x{:04x}", u16::from(suite)), str::to_owned)
}

/// Version names as mitmproxy (OpenSSL) spells them.
fn version_name(version: ProtocolVersion) -> String {
    match version {
        ProtocolVersion::TLSv1_2 => "TLSv1.2".to_owned(),
        ProtocolVersion::TLSv1_3 => "TLSv1.3".to_owned(),
        other => format!("{other:?}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn offers_are_named_like_rustls_and_unknown_suites_in_hex() {
        let hello = ClientHello {
            legacy_version: 0x0303,
            cipher_suites: vec![0x1301, 0x1a1a],
            server_name: Some("mitmora.com".to_owned()),
            alpn_protocols: vec![b"h2".to_vec()],
            supported_versions: vec![0x0304],
        };
        let info = offered(&hello);
        assert_eq!(info.cipher_list, ["TLS13_AES_128_GCM_SHA256", "0x1a1a"]);
        assert_eq!(info.alpn_offers, [Bytes::from_static(b"h2")]);
        assert_eq!(info.sni.as_deref(), Some("mitmora.com"));
        assert!(!info.established());
    }
}
