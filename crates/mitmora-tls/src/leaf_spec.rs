//! What goes into a certificate issued for an intercepted connection.
//!
//! Behaviour ported from mitmproxy `addons/tlsconfig.py` `TlsConfig.get_cert` (v12.2.3, MIT):
//! names are taken from the upstream server's certificate (when `upstream_cert` is on), the
//! client's SNI (or the proxy's own address when there is none) and the server address.

use std::net::IpAddr;

use rcgen::SanType;
use rustls_pki_types::CertificateDer;
use x509_parser::prelude::{AttributeTypeAndValue, FromDer, GeneralName, X509Certificate};

use crate::error::Error;

/// A subject alternative name of an issued certificate.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum AltName {
    /// A DNS name, possibly with a leading wildcard label.
    Dns(String),
    /// An IP address.
    Ip(IpAddr),
}

impl AltName {
    /// Classifies a host the way mitmproxy's `_ip_or_dns_name` does.
    pub fn from_host(host: &str) -> Self {
        let unbracketed = host.trim_start_matches('[').trim_end_matches(']');
        match unbracketed.parse() {
            Ok(ip) => Self::Ip(ip),
            Err(_) => Self::Dns(host.to_ascii_lowercase()),
        }
    }

    pub(crate) fn to_san(&self) -> Result<SanType, Error> {
        Ok(match self {
            Self::Dns(name) => SanType::DnsName(name.as_str().try_into()?),
            Self::Ip(ip) => SanType::IpAddress(*ip),
        })
    }

    /// Whether a certificate can carry the name: a `dNSName` is ASCII text.
    fn is_encodable(&self) -> bool {
        match self {
            Self::Dns(name) => name.is_ascii(),
            Self::Ip(_) => true,
        }
    }

    fn to_text(&self) -> String {
        match self {
            Self::Dns(name) => name.clone(),
            Self::Ip(ip) => ip.to_string(),
        }
    }
}

/// What an issued certificate should contain.
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash)]
pub struct LeafSpec {
    /// Subject common name; omitted from the certificate when 64 characters or longer.
    pub common_name: Option<String>,
    /// Subject alternative names, which is what clients actually check.
    pub alt_names: Vec<AltName>,
    /// Subject organization, copied from the upstream certificate when known.
    pub organization: Option<String>,
}

/// The facts about a connection that determine its certificate.
#[derive(Debug, Clone, Copy)]
pub struct ConnectionNames<'a> {
    /// The upstream server's leaf certificate, if it was fetched and `upstream_cert` is on.
    pub upstream_certificate: Option<&'a CertificateDer<'a>>,
    /// The SNI the client sent.
    pub sni: Option<&'a str>,
    /// The proxy's address on the client connection, used when there is no SNI.
    pub local_ip: IpAddr,
    /// The host the client asked to connect to, if known.
    pub server_host: Option<&'a str>,
}

impl LeafSpec {
    /// Derives the certificate contents for a connection, like mitmproxy.
    pub fn for_connection(names: &ConnectionNames<'_>) -> Self {
        let mut spec = Self::default();
        if let Some(upstream) = names.upstream_certificate.and_then(UpstreamNames::parse) {
            spec.alt_names
                .extend(upstream.common_name.as_deref().map(AltName::from_host));
            spec.alt_names.extend(upstream.alt_names);
            spec.organization = upstream.organization;
        }
        spec.alt_names.push(match names.sni {
            Some(sni) => AltName::from_host(sni),
            None => AltName::Ip(names.local_ip),
        });
        spec.alt_names
            .extend(names.server_host.map(AltName::from_host));
        // The common name of an upstream certificate can be any text. The names clients check
        // do not depend on it.
        spec.alt_names.retain(AltName::is_encodable);
        dedup_keep_first(&mut spec.alt_names);
        // RFC 2818: clients check the SANs, so the common name is merely informative.
        spec.common_name = spec.alt_names.first().map(AltName::to_text);
        spec
    }
}

/// Names found in an upstream certificate. Unparsable certificates are ignored, as the
/// issued certificate then still names the SNI and server host.
struct UpstreamNames {
    common_name: Option<String>,
    alt_names: Vec<AltName>,
    organization: Option<String>,
}

impl UpstreamNames {
    fn parse(der: &CertificateDer<'_>) -> Option<Self> {
        let (_, certificate) = X509Certificate::from_der(der).ok()?;
        let subject = certificate.subject();
        let alt_names = certificate
            .subject_alternative_name()
            .ok()
            .flatten()
            .map(|san| {
                san.value
                    .general_names
                    .iter()
                    .filter_map(alt_name)
                    .collect()
            })
            .unwrap_or_default();
        Some(Self {
            common_name: first_text(subject.iter_common_name()),
            alt_names,
            organization: first_text(subject.iter_organization()),
        })
    }
}

fn first_text<'a, 'b: 'a>(
    mut values: impl Iterator<Item = &'a AttributeTypeAndValue<'b>>,
) -> Option<String> {
    values
        .next()
        .and_then(|value| value.as_str().ok())
        .map(str::to_owned)
}

fn alt_name(name: &GeneralName<'_>) -> Option<AltName> {
    match name {
        GeneralName::DNSName(dns) => Some(AltName::Dns(dns.to_ascii_lowercase())),
        GeneralName::IPAddress(bytes) => ip_from_octets(bytes).map(AltName::Ip),
        _ => None,
    }
}

fn ip_from_octets(octets: &[u8]) -> Option<IpAddr> {
    if let Ok(v4) = <[u8; 4]>::try_from(octets) {
        return Some(IpAddr::from(v4));
    }
    <[u8; 16]>::try_from(octets).ok().map(IpAddr::from)
}

fn dedup_keep_first(names: &mut Vec<AltName>) {
    let mut seen = std::collections::HashSet::new();
    names.retain(|name| seen.insert(name.clone()));
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::CertificateAuthority;

    fn local() -> IpAddr {
        "127.0.0.1".parse().unwrap()
    }

    #[test]
    fn hosts_are_classified_as_ip_or_dns() {
        assert_eq!(
            AltName::from_host("[::1]"),
            AltName::Ip("::1".parse().unwrap())
        );
        assert_eq!(
            AltName::from_host("Mitmora.COM"),
            AltName::Dns("mitmora.com".into())
        );
    }

    #[test]
    fn sni_and_server_host_name_the_certificate() {
        let spec = LeafSpec::for_connection(&ConnectionNames {
            upstream_certificate: None,
            sni: Some("www.mitmora.com"),
            local_ip: local(),
            server_host: Some("www.mitmora.com"),
        });
        assert_eq!(spec.common_name.as_deref(), Some("www.mitmora.com"));
        assert_eq!(spec.alt_names, [AltName::Dns("www.mitmora.com".into())]);
    }

    #[test]
    fn without_sni_the_local_address_is_used() {
        let spec = LeafSpec::for_connection(&ConnectionNames {
            upstream_certificate: None,
            sni: None,
            local_ip: local(),
            server_host: Some("10.0.0.1"),
        });
        assert_eq!(
            spec.alt_names,
            [AltName::Ip(local()), AltName::from_host("10.0.0.1")]
        );
    }

    #[test]
    fn an_upstream_name_that_is_not_a_host_does_not_prevent_interception() {
        let upstream = CertificateAuthority::generate("测试服务器").unwrap();
        let spec = LeafSpec::for_connection(&ConnectionNames {
            upstream_certificate: Some(upstream.certificate_der()),
            sni: Some("dev.test"),
            local_ip: local(),
            server_host: Some("10.0.0.1"),
        });
        assert_eq!(
            spec.alt_names,
            [
                AltName::Dns("dev.test".into()),
                AltName::from_host("10.0.0.1")
            ]
        );
        assert_eq!(spec.common_name.as_deref(), Some("dev.test"));
        assert_eq!(spec.organization.as_deref(), Some("测试服务器"));
        let ca = CertificateAuthority::generate("Mitmora").unwrap();
        assert!(ca.issue(&spec).is_ok());
    }

    #[test]
    fn upstream_certificate_names_come_first() {
        let upstream_ca = CertificateAuthority::generate("Upstream Org").unwrap();
        let upstream = upstream_ca
            .issue(&LeafSpec {
                common_name: Some("mitmora.com".into()),
                alt_names: vec![
                    AltName::from_host("mitmora.com"),
                    AltName::from_host("*.mitmora.com"),
                ],
                organization: Some("Mitmora Test Org".into()),
            })
            .unwrap();
        let spec = LeafSpec::for_connection(&ConnectionNames {
            upstream_certificate: Some(&upstream.cert[0]),
            sni: Some("api.mitmora.com"),
            local_ip: local(),
            server_host: Some("api.mitmora.com"),
        });
        assert_eq!(spec.organization.as_deref(), Some("Mitmora Test Org"));
        assert_eq!(
            spec.alt_names,
            [
                AltName::Dns("mitmora.com".into()),
                AltName::Dns("*.mitmora.com".into()),
                AltName::Dns("api.mitmora.com".into()),
            ]
        );
    }
}
