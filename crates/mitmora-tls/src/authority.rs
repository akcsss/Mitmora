//! The certificate authority that signs per-host certificates.
//!
//! Behaviour ported from mitmproxy `certs.py` (`create_ca`, `dummy_cert`, `CertStore.from_files`,
//! v12.2.3, MIT). As in mitmproxy, issued certificates reuse the CA key pair, so issuing only
//! costs one signature, and new CAs are RSA-2048 for the widest client support.

use std::sync::Arc;

use pem::{EncodeConfig, LineEnding, Pem};
use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa,
    Issuer, KeyPair, KeyUsagePurpose, RsaKeySize, SerialNumber,
};
use rustls::crypto::aws_lc_rs::sign::any_supported_type;
use rustls::sign::{CertifiedKey, SigningKey};
use rustls_pki_types::{
    CertificateDer, PrivateKeyDer, PrivatePkcs1KeyDer, PrivatePkcs8KeyDer, PrivateSec1KeyDer,
};
use time::{Duration, OffsetDateTime};

use crate::error::Error;
use crate::leaf_spec::{AltName, LeafSpec};

/// Validity of a new CA (mitmproxy `CA_EXPIRY`).
const CA_VALIDITY: Duration = Duration::days(10 * 365);
/// Validity of an issued certificate (mitmproxy `CERT_EXPIRY`; browsers cap this anyway).
const LEAF_VALIDITY: Duration = Duration::days(199);
/// Certificates are backdated for clients with slightly wrong clocks.
const BACKDATE: Duration = Duration::days(2);
/// Longest common name X.509 allows (RFC 5280 `ub-common-name`).
const MAX_COMMON_NAME: usize = 64;

/// A CA certificate together with its private key.
pub struct CertificateAuthority {
    certificate: CertificateDer<'static>,
    /// The key as it was loaded, so that it is written back in the same format.
    key: PrivateKeyDer<'static>,
    issuer: Issuer<'static, KeyPair>,
    signing_key: Arc<dyn SigningKey>,
}

impl std::fmt::Debug for CertificateAuthority {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Never print key material.
        f.debug_struct("CertificateAuthority")
            .finish_non_exhaustive()
    }
}

impl CertificateAuthority {
    /// Creates a new self-signed CA whose common name and organization are `name`.
    pub fn generate(name: &str) -> Result<Self, Error> {
        let key = KeyPair::generate_rsa_for(&rcgen::PKCS_RSA_SHA256, RsaKeySize::_2048)?;
        let mut params = CertificateParams::default();
        params.distinguished_name = distinguished_name(Some(name), Some(name));
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        set_validity(&mut params, CA_VALIDITY);
        params.serial_number = Some(random_serial()?);
        let certificate = params.self_signed(&key)?;
        let key = PrivatePkcs8KeyDer::from(key.serialize_der()).into();
        Self::from_parts(certificate.der().clone(), key)
    }

    /// Loads a CA from PEM data holding a private key and the CA certificate, such as
    /// mitmproxy's `mitmproxy-ca.pem`. The first certificate is the CA.
    pub fn from_pem(data: &[u8]) -> Result<Self, Error> {
        let blocks = pem::parse_many(data).map_err(|error| Error::Pem(error.to_string()))?;
        let key = blocks
            .iter()
            .find_map(private_key)
            .ok_or(Error::MissingKey)?;
        let certificate = blocks
            .iter()
            .find(|block| block.tag() == "CERTIFICATE")
            .map(|block| CertificateDer::from(block.contents().to_vec()))
            .ok_or(Error::MissingCertificate)?;
        Self::from_parts(certificate, key)
    }

    fn from_parts(
        certificate: CertificateDer<'static>,
        key: PrivateKeyDer<'static>,
    ) -> Result<Self, Error> {
        let key_pair = KeyPair::try_from(&key).map_err(|_| Error::MissingKey)?;
        ensure_key_matches(&certificate, &key_pair)?;
        let signing_key = any_supported_type(&key)?;
        let issuer = Issuer::from_ca_cert_der(&certificate, key_pair)?;
        Ok(Self {
            certificate,
            key,
            issuer,
            signing_key,
        })
    }

    /// The private key followed by the certificate, as stored in `mitmproxy-ca.pem`.
    pub fn to_pem(&self) -> String {
        let tag = match &self.key {
            PrivateKeyDer::Pkcs1(_) => "RSA PRIVATE KEY",
            PrivateKeyDer::Sec1(_) => "EC PRIVATE KEY",
            _ => "PRIVATE KEY",
        };
        let key = Pem::new(tag, self.key.secret_der());
        format!("{}{}", encode_pem(&key), self.certificate_pem())
    }

    /// The CA certificate alone, as stored in `mitmproxy-ca-cert.pem` and `.cer`.
    pub fn certificate_pem(&self) -> String {
        encode_pem(&Pem::new("CERTIFICATE", self.certificate.as_ref()))
    }

    /// The CA certificate in DER form.
    pub fn certificate_der(&self) -> &CertificateDer<'static> {
        &self.certificate
    }

    /// Exports the CA private key and certificate in PKCS#12 format (`mitmproxy-ca.p12`,
    /// empty password by default matching mitmproxy, FR-TLS-001).
    pub fn to_pkcs12(&self, password: &str) -> Result<Vec<u8>, Error> {
        let cert = p12_keystore::Certificate::from_der(self.certificate.as_ref())
            .map_err(|e| Error::Pkcs12(e.to_string()))?;
        let pkcs8_der = self.private_key_pkcs8_der();
        let key = p12_keystore::PrivateKey::from_der(&pkcs8_der)
            .map_err(|e| Error::Pkcs12(e.to_string()))?;
        let mut ks = p12_keystore::KeyStore::new();
        let chain = p12_keystore::PrivateKeyChain::new(vec![0x01], key, vec![cert]);
        ks.add_entry(
            "mitmora",
            p12_keystore::KeyStoreEntry::PrivateKeyChain(chain),
        );
        ks.writer(password)
            .write()
            .map_err(|e| Error::Pkcs12(e.to_string()))
    }

    /// Returns the CA private key encoded as PKCS#8 `PrivateKeyInfo` DER.
    ///
    /// Imported mitmproxy CAs frequently store a PKCS#1 `RSA PRIVATE KEY`, whereas
    /// `p12-keystore` expects PKCS#8 `PrivateKeyInfo`. Wrapping PKCS#1 inside the standard
    /// `rsaEncryption` `PrivateKeyInfo` envelope handles both formats cleanly.
    fn private_key_pkcs8_der(&self) -> Vec<u8> {
        match &self.key {
            PrivateKeyDer::Pkcs8(pkcs8) => pkcs8.secret_pkcs8_der().to_vec(),
            PrivateKeyDer::Pkcs1(pkcs1) => wrap_rsa_pkcs1_as_pkcs8(pkcs1.secret_pkcs1_der()),
            _ => self.issuer.key().serialize_der(),
        }
    }

    /// Exports the CA certificate alone in PKCS#12 format (`mitmproxy-ca-cert.p12`, FR-TLS-001).
    pub fn certificate_pkcs12(&self, password: &str) -> Result<Vec<u8>, Error> {
        let cert = p12_keystore::Certificate::from_der(self.certificate.as_ref())
            .map_err(|e| Error::Pkcs12(e.to_string()))?;
        let mut ks = p12_keystore::KeyStore::new();
        ks.add_entry("mitmora", p12_keystore::KeyStoreEntry::Certificate(cert));
        ks.writer(password)
            .write()
            .map_err(|e| Error::Pkcs12(e.to_string()))
    }

    /// Issues a server certificate for `spec`, ready for use by a rustls server.
    pub fn issue(&self, spec: &LeafSpec) -> Result<Arc<CertifiedKey>, Error> {
        let mut params = CertificateParams::default();
        let common_name = spec
            .common_name
            .as_deref()
            .filter(|cn| cn.len() < MAX_COMMON_NAME);
        params.distinguished_name = distinguished_name(common_name, spec.organization.as_deref());
        params.subject_alt_names = spec
            .alt_names
            .iter()
            .map(AltName::to_san)
            .collect::<Result<_, _>>()?;
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        params.use_authority_key_identifier_extension = true;
        set_validity(&mut params, LEAF_VALIDITY);
        params.serial_number = Some(random_serial()?);
        let certificate = params.signed_by(self.issuer.key(), &self.issuer)?;
        let chain = vec![certificate.der().clone()];
        Ok(Arc::new(CertifiedKey::new(
            chain,
            Arc::clone(&self.signing_key),
        )))
    }
}

/// Extracts a private key from a PEM block (PKCS#8, PKCS#1 RSA or SEC1 EC).
fn private_key(block: &Pem) -> Option<PrivateKeyDer<'static>> {
    let der = block.contents().to_vec();
    match block.tag() {
        "PRIVATE KEY" => Some(PrivatePkcs8KeyDer::from(der).into()),
        "RSA PRIVATE KEY" => Some(PrivatePkcs1KeyDer::from(der).into()),
        "EC PRIVATE KEY" => Some(PrivateSec1KeyDer::from(der).into()),
        _ => None,
    }
}

fn ensure_key_matches(certificate: &CertificateDer<'_>, key: &KeyPair) -> Result<(), Error> {
    let (_, parsed) = x509_parser::parse_x509_certificate(certificate)
        .map_err(|error| Error::Certificate(error.to_string()))?;
    if parsed.public_key().subject_public_key.data.as_ref() == key.public_key_raw() {
        Ok(())
    } else {
        Err(Error::KeyMismatch)
    }
}

fn distinguished_name(common_name: Option<&str>, organization: Option<&str>) -> DistinguishedName {
    let mut name = DistinguishedName::new();
    if let Some(common_name) = common_name {
        name.push(DnType::CommonName, common_name);
    }
    if let Some(organization) = organization {
        name.push(DnType::OrganizationName, organization);
    }
    name
}

fn set_validity(params: &mut CertificateParams, validity: Duration) {
    params.not_before = OffsetDateTime::now_utc() - BACKDATE;
    params.not_after = params.not_before + validity;
}

/// A random positive 128-bit serial number. Serials must differ between certificates from the
/// same issuer, or Firefox rejects them (`SEC_ERROR_REUSED_ISSUER_AND_SERIAL`).
fn random_serial() -> Result<SerialNumber, Error> {
    let mut bytes = [0u8; 16];
    rustls::crypto::aws_lc_rs::default_provider()
        .secure_random
        .fill(&mut bytes)
        .map_err(|_| rustls::Error::FailedToGetRandomBytes)?;
    // Clear the sign bit and make the first byte non-zero, keeping the DER integer minimal.
    bytes[0] = (bytes[0] & 0x7f) | 0x01;
    Ok(SerialNumber::from_slice(&bytes))
}

fn encode_pem(block: &Pem) -> String {
    pem::encode_config(block, EncodeConfig::new().set_line_ending(LineEnding::LF))
}

/// DER `AlgorithmIdentifier` for `rsaEncryption` (OID 1.2.840.113549.1.1.1) with NULL params.
const RSA_ENCRYPTION_ALGORITHM: [u8; 15] = [
    0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01, 0x05, 0x00,
];

/// Wraps a PKCS#1 `RSAPrivateKey` in a PKCS#8 `PrivateKeyInfo` (RFC 5208 §5).
fn wrap_rsa_pkcs1_as_pkcs8(pkcs1: &[u8]) -> Vec<u8> {
    let mut body = vec![0x02, 0x01, 0x00]; // version INTEGER 0
    body.extend_from_slice(&RSA_ENCRYPTION_ALGORITHM);
    body.push(0x04); // OCTET STRING
    push_der_len(&mut body, pkcs1.len());
    body.extend_from_slice(pkcs1);
    let mut out = vec![0x30]; // SEQUENCE
    push_der_len(&mut out, body.len());
    out.extend_from_slice(&body);
    out
}

fn push_der_len(out: &mut Vec<u8>, len: usize) {
    if len < 0x80 {
        out.push(len as u8);
        return;
    }
    let bytes = len.to_be_bytes();
    let first = bytes
        .iter()
        .position(|&b| b != 0)
        .unwrap_or(bytes.len() - 1);
    let significant = &bytes[first..];
    out.push(0x80 | significant.len() as u8);
    out.extend_from_slice(significant);
}

#[cfg(test)]
mod tests {
    use x509_parser::prelude::{FromDer, GeneralName, X509Certificate};

    use super::*;

    fn parse(der: &[u8]) -> X509Certificate<'_> {
        X509Certificate::from_der(der).unwrap().1
    }

    fn key_pem(ca: &CertificateAuthority) -> String {
        ca.to_pem().replace(&ca.certificate_pem(), "")
    }

    #[test]
    fn generated_ca_is_rsa_and_round_trips_through_pem() {
        let ca = CertificateAuthority::generate("Mitmora").unwrap();
        let pem = ca.to_pem();
        assert!(pem.starts_with("-----BEGIN PRIVATE KEY-----\n"));
        assert!(!pem.contains('\r'));
        let loaded = CertificateAuthority::from_pem(pem.as_bytes()).unwrap();
        assert_eq!(loaded.certificate_der(), ca.certificate_der());

        let certificate = parse(ca.certificate_der());
        assert!(certificate.is_ca());
        assert_eq!(certificate.subject().to_string(), "CN=Mitmora, O=Mitmora");
        assert_eq!(
            certificate.public_key().algorithm.algorithm.to_id_string(),
            "1.2.840.113549.1.1.1"
        );
    }

    #[test]
    fn issued_certificate_is_signed_by_the_ca_and_names_the_host() {
        let ca = CertificateAuthority::generate("Mitmora").unwrap();
        let spec = LeafSpec {
            common_name: Some("mitmora.com".into()),
            alt_names: vec![
                AltName::from_host("mitmora.com"),
                AltName::from_host("127.0.0.1"),
            ],
            organization: None,
        };
        let issued = ca.issue(&spec).unwrap();
        let leaf = parse(&issued.cert[0]);
        let issuer = parse(ca.certificate_der());

        assert!(leaf.verify_signature(Some(issuer.public_key())).is_ok());
        assert_eq!(leaf.issuer(), issuer.subject());
        let names = &leaf
            .subject_alternative_name()
            .unwrap()
            .unwrap()
            .value
            .general_names;
        assert!(matches!(names[0], GeneralName::DNSName("mitmora.com")));
        assert!(matches!(names[1], GeneralName::IPAddress(&[127, 0, 0, 1])));
        assert_ne!(
            ca.issue(&spec).unwrap().cert[0],
            issued.cert[0],
            "serials differ"
        );
    }

    #[test]
    fn mismatched_key_is_rejected() {
        let ca = CertificateAuthority::generate("one").unwrap();
        let other = CertificateAuthority::generate("two").unwrap();
        let mixed = format!("{}{}", key_pem(&other), ca.certificate_pem());
        assert!(matches!(
            CertificateAuthority::from_pem(mixed.as_bytes()),
            Err(Error::KeyMismatch)
        ));
    }

    #[test]
    fn exports_valid_pkcs12_key_and_certificate_bundles() {
        let ca = CertificateAuthority::generate("Mitmora").unwrap();
        let full = ca.to_pkcs12("").unwrap();
        let parsed_full =
            p12_keystore::KeyStore::from_pkcs12(&full, "", Default::default()).unwrap();
        assert_eq!(parsed_full.entries().count(), 1);

        let cert_only = ca.certificate_pkcs12("").unwrap();
        let parsed_cert =
            p12_keystore::KeyStore::from_pkcs12(&cert_only, "", Default::default()).unwrap();
        assert_eq!(parsed_cert.entries().count(), 1);
    }

    #[test]
    fn incomplete_pem_is_rejected() {
        let ca = CertificateAuthority::generate("Mitmora").unwrap();
        assert!(matches!(
            CertificateAuthority::from_pem(ca.certificate_pem().as_bytes()),
            Err(Error::MissingKey)
        ));
        assert!(matches!(
            CertificateAuthority::from_pem(key_pem(&ca).as_bytes()),
            Err(Error::MissingCertificate)
        ));
    }
}
