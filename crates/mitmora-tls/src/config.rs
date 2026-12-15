//! rustls configurations for both sides of an intercepted connection.

use std::sync::Arc;

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{CryptoProvider, aws_lc_rs, verify_tls12_signature, verify_tls13_signature};
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use rustls::{ClientConfig, DigitallySignedStruct, RootCertStore, ServerConfig, SignatureScheme};
use rustls_pki_types::{CertificateDer, ServerName, UnixTime};

use crate::error::Error;

fn provider() -> Arc<CryptoProvider> {
    Arc::new(aws_lc_rs::default_provider())
}

/// Root certificates for verifying upstream servers: Mozilla's bundle plus the operating
/// system's store, so that corporate and locally trusted roots work as in a browser.
///
/// Reads the OS certificate store; call it once at startup.
pub fn trusted_roots() -> RootCertStore {
    let mut roots = RootCertStore {
        roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
    };
    let native = rustls_native_certs::load_native_certs();
    for error in &native.errors {
        tracing::warn!(%error, "cannot read system root certificates");
    }
    let (added, ignored) = roots.add_parsable_certificates(native.certs);
    tracing::debug!(added, ignored, "loaded system root certificates");
    roots
}

/// TLS settings for connections to upstream servers.
#[derive(Debug, Clone)]
pub struct UpstreamTls {
    config: Arc<ClientConfig>,
}

impl UpstreamTls {
    /// Verifies server certificates against `roots` (the default).
    pub fn verified(roots: RootCertStore) -> Result<Self, Error> {
        let config = ClientConfig::builder_with_provider(provider())
            .with_safe_default_protocol_versions()?
            .with_root_certificates(roots)
            .with_no_client_auth();
        Ok(Self {
            config: Arc::new(config),
        })
    }

    /// Accepts any server certificate (mitmproxy `ssl_insecure`). Handshake signatures are
    /// still checked, so the connection is encrypted, just not authenticated.
    pub fn insecure() -> Result<Self, Error> {
        let provider = provider();
        let config = ClientConfig::builder_with_provider(Arc::clone(&provider))
            .with_safe_default_protocol_versions()?
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(AcceptAnyCertificate { provider }))
            .with_no_client_auth();
        Ok(Self {
            config: Arc::new(config),
        })
    }

    /// The client configuration offering `alpn_protocols`.
    pub fn client_config(&self, alpn_protocols: Vec<Vec<u8>>) -> Arc<ClientConfig> {
        let mut config = ClientConfig::clone(&self.config);
        config.alpn_protocols = alpn_protocols;
        Arc::new(config)
    }
}

/// The server configuration presenting `certificate` to the client and selecting
/// `alpn_protocol` if the client offered it.
pub fn server_config(
    certificate: Arc<CertifiedKey>,
    alpn_protocol: Option<Vec<u8>>,
) -> Result<Arc<ServerConfig>, Error> {
    let mut config = ServerConfig::builder_with_provider(provider())
        .with_safe_default_protocol_versions()?
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(FixedCertificate(certificate)));
    config.alpn_protocols = alpn_protocol.into_iter().collect();
    Ok(Arc::new(config))
}

/// Always presents the same certificate; it was issued for this connection beforehand.
#[derive(Debug)]
struct FixedCertificate(Arc<CertifiedKey>);

impl ResolvesServerCert for FixedCertificate {
    fn resolve(&self, _client_hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        Some(Arc::clone(&self.0))
    }
}

#[derive(Debug)]
struct AcceptAnyCertificate {
    provider: Arc<CryptoProvider>,
}

impl ServerCertVerifier for AcceptAnyCertificate {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        certificate: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        let algorithms = &self.provider.signature_verification_algorithms;
        verify_tls12_signature(message, certificate, signature, algorithms)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        certificate: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        let algorithms = &self.provider.signature_verification_algorithms;
        verify_tls13_signature(message, certificate, signature, algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

#[cfg(test)]
mod tests {
    use rustls::{ClientConnection, ServerConnection};

    use super::*;
    use crate::{AltName, CertificateAuthority, LeafSpec};

    fn intercepting_server(authority: &CertificateAuthority) -> Arc<ServerConfig> {
        let spec = LeafSpec {
            common_name: Some("mitmora.com".to_owned()),
            alt_names: vec![AltName::from_host("mitmora.com")],
            organization: None,
        };
        let leaf = authority.issue(&spec).unwrap();
        server_config(leaf, Some(b"http/1.1".to_vec())).unwrap()
    }

    /// Runs a handshake in memory and returns the negotiated ALPN protocol.
    fn handshake(
        client: Arc<ClientConfig>,
        server: Arc<ServerConfig>,
    ) -> Result<Option<Vec<u8>>, rustls::Error> {
        let name = ServerName::try_from("mitmora.com").unwrap();
        let mut client = ClientConnection::new(client, name)?;
        let mut server = ServerConnection::new(server)?;
        while client.is_handshaking() || server.is_handshaking() {
            transfer(&mut client, &mut server)?;
            transfer(&mut server, &mut client)?;
        }
        Ok(client.alpn_protocol().map(<[u8]>::to_vec))
    }

    fn transfer(
        from: &mut impl std::ops::DerefMut<Target = rustls::ConnectionCommon<impl Sized>>,
        to: &mut impl std::ops::DerefMut<Target = rustls::ConnectionCommon<impl Sized>>,
    ) -> Result<(), rustls::Error> {
        let mut bytes = Vec::new();
        from.write_tls(&mut bytes).unwrap();
        let mut reader = bytes.as_slice();
        while !reader.is_empty() {
            to.read_tls(&mut reader).unwrap();
            to.process_new_packets()?;
        }
        Ok(())
    }

    #[test]
    fn clients_trusting_the_ca_accept_intercepted_connections() {
        let authority = CertificateAuthority::generate("test").unwrap();
        let mut roots = RootCertStore::empty();
        roots.add(authority.certificate_der().clone()).unwrap();
        let client = UpstreamTls::verified(roots)
            .unwrap()
            .client_config(vec![b"http/1.1".to_vec()]);

        let alpn = handshake(client, intercepting_server(&authority)).unwrap();

        assert_eq!(alpn.as_deref(), Some(&b"http/1.1"[..]));
    }

    #[test]
    fn verified_upstream_rejects_unknown_issuers() {
        let authority = CertificateAuthority::generate("test").unwrap();
        let client = UpstreamTls::verified(RootCertStore::empty())
            .unwrap()
            .client_config(vec![]);

        let result = handshake(client, intercepting_server(&authority));

        assert!(matches!(result, Err(rustls::Error::InvalidCertificate(_))));
    }

    #[test]
    fn insecure_upstream_accepts_unknown_issuers() {
        let authority = CertificateAuthority::generate("test").unwrap();
        let client = UpstreamTls::insecure().unwrap().client_config(vec![]);

        let alpn = handshake(client, intercepting_server(&authority)).unwrap();

        assert_eq!(alpn, None);
    }
}
