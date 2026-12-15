//! SOCKS5 handshake messages (RFC 1928) for the proxy's SOCKS mode: method negotiation and the
//! `CONNECT` request. Parsers take the bytes received so far and return `Ok(None)` until a
//! message is complete. Username/password authentication (RFC 1929) comes with the
//! `proxyauth` option.
//!
//! Behaviour ported from mitmproxy `proxy/layers/modes.py` (`Socks5Proxy`, v12.2.3, MIT), with
//! its error messages. Unlike mitmproxy, a rejected method negotiation is answered with the
//! two-byte method selection message RFC 1928 defines rather than a ten-byte reply.

use std::net::{Ipv4Addr, Ipv6Addr};

use crate::Error;

/// The protocol version byte.
pub const VERSION: u8 = 0x05;

/// Authentication method: none.
pub const METHOD_NO_AUTHENTICATION: u8 = 0x00;
/// Method selection answer when the client offers no usable method.
pub const METHOD_NO_ACCEPTABLE: u8 = 0xFF;

const COMMAND_CONNECT: u8 = 0x01;
const ADDRESS_IPV4: u8 = 0x01;
const ADDRESS_DOMAIN: u8 = 0x03;
const ADDRESS_IPV6: u8 = 0x04;

/// The reply code to a `CONNECT` request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Reply {
    /// The connection to the destination is established.
    Succeeded = 0x00,
    /// The destination cannot be reached.
    HostUnreachable = 0x04,
    /// Only `CONNECT` is supported.
    CommandNotSupported = 0x07,
    /// The address type is not IPv4, IPv6 or a domain name.
    AddressTypeNotSupported = 0x08,
}

impl Reply {
    /// The reply message, with an all-zero IPv4 bound address like mitmproxy sends.
    pub fn encode(self) -> [u8; 10] {
        [VERSION, self as u8, 0x00, ADDRESS_IPV4, 0, 0, 0, 0, 0, 0]
    }

    /// The reply to send for a request that failed to parse with `error`, if any.
    pub fn for_error(error: &Error) -> Option<Self> {
        match error {
            Error::SocksUnsupportedRequest(_) => Some(Self::CommandNotSupported),
            Error::SocksAddressType(_) => Some(Self::AddressTypeNotSupported),
            _ => None,
        }
    }
}

/// The client's greeting: the authentication methods it offers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Greeting {
    /// The offered methods.
    pub methods: Vec<u8>,
    /// Length of the message in bytes.
    pub len: usize,
}

impl Greeting {
    /// Whether the client offers `method`.
    pub fn offers(&self, method: u8) -> bool {
        self.methods.contains(&method)
    }
}

/// Parses the greeting (`VER NMETHODS METHODS…`).
pub fn parse_greeting(buf: &[u8]) -> Result<Option<Greeting>, Error> {
    let [version, count, ..] = *buf else {
        return Ok(None);
    };
    if version != VERSION {
        // Python's `bytes.isupper` on the first three bytes, as mitmproxy checks.
        let start = &buf[..buf.len().min(3)];
        let looks_like_http =
            start.iter().any(u8::is_ascii_uppercase) && !start.iter().any(u8::is_ascii_lowercase);
        return Err(Error::SocksVersion {
            version,
            looks_like_http,
        });
    }
    let len = 2 + usize::from(count);
    Ok(buf.get(2..len).map(|methods| Greeting {
        methods: methods.to_vec(),
        len,
    }))
}

/// The method selection message.
pub fn method_selection(method: u8) -> [u8; 2] {
    [VERSION, method]
}

/// A `CONNECT` request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConnectRequest {
    /// The destination host: an IP address or a domain name (invalid ASCII replaced).
    pub host: String,
    /// The destination port.
    pub port: u16,
    /// Length of the message in bytes.
    pub len: usize,
}

/// Parses a request (`VER CMD RSV ATYP DST.ADDR DST.PORT`); only `CONNECT` is accepted.
pub fn parse_connect(buf: &[u8]) -> Result<Option<ConnectRequest>, Error> {
    if buf.len() < 5 {
        return Ok(None);
    }
    if buf[..3] != [VERSION, COMMAND_CONNECT, 0x00] {
        return Err(Error::SocksUnsupportedRequest(escape(buf)));
    }
    let address_len = match buf[3] {
        ADDRESS_IPV4 => 4,
        ADDRESS_IPV6 => 16,
        ADDRESS_DOMAIN => 1 + usize::from(buf[4]),
        other => return Err(Error::SocksAddressType(other)),
    };
    let len = 4 + address_len + 2;
    let Some(message) = buf.get(..len) else {
        return Ok(None);
    };
    let address = &message[4..len - 2];
    let host = match (buf[3], address) {
        (ADDRESS_IPV4, &[a, b, c, d]) => Ipv4Addr::new(a, b, c, d).to_string(),
        (ADDRESS_IPV6, address) => match <[u8; 16]>::try_from(address) {
            Ok(octets) => Ipv6Addr::from(octets).to_string(),
            Err(_) => return Err(Error::SocksAddressType(buf[3])),
        },
        (_, domain) => domain[1..]
            .iter()
            .map(|&b| {
                if b.is_ascii() {
                    char::from(b)
                } else {
                    '\u{FFFD}'
                }
            })
            .collect(),
    };
    let port = u16::from_be_bytes([message[len - 2], message[len - 1]]);
    Ok(Some(ConnectRequest { host, port, len }))
}

/// The bytes as Python's `repr` of `bytes` shows them, for error messages.
fn escape(bytes: &[u8]) -> String {
    let mut text = String::from("b'");
    for &b in bytes {
        match b {
            b'\\' => text.push_str("\\\\"),
            b'\'' => text.push_str("\\'"),
            b'\t' => text.push_str("\\t"),
            b'\n' => text.push_str("\\n"),
            b'\r' => text.push_str("\\r"),
            0x20..0x7f => text.push(char::from(b)),
            _ => text.push_str(&format!("\\x{b:02x}")),
        }
    }
    text.push('\'');
    text
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn greetings_wait_for_all_methods() {
        assert_eq!(parse_greeting(b"\x05").unwrap(), None);
        assert_eq!(parse_greeting(b"\x05\x02\x00").unwrap(), None);
        let greeting = parse_greeting(b"\x05\x02\x00\x02rest").unwrap().unwrap();
        assert_eq!(greeting.len, 4);
        assert!(greeting.offers(METHOD_NO_AUTHENTICATION) && greeting.offers(0x02));
        assert!(!greeting.offers(0x01));
    }

    #[test]
    fn other_protocols_are_rejected_like_mitmproxy() {
        let error = |data: &[u8]| parse_greeting(data).unwrap_err().to_string();
        assert_eq!(
            error(b"GET / HTTP/1.1"),
            "Probably not a SOCKS request but a regular HTTP request. \
             Invalid SOCKS version. Expected 0x05, got 0x47"
        );
        assert_eq!(
            error(b"abcd"),
            "Invalid SOCKS version. Expected 0x05, got 0x61"
        );
    }

    #[test]
    fn connect_requests_carry_every_address_type() {
        let ipv4 = parse_connect(b"\x05\x01\x00\x01\x7f\x00\x00\x01\x12\x34more").unwrap();
        let request = ipv4.unwrap();
        assert_eq!(
            (request.host.as_str(), request.port, request.len),
            ("127.0.0.1", 0x1234, 10)
        );
        let mut ipv6 = b"\x05\x01\x00\x04".to_vec();
        ipv6.extend_from_slice(&Ipv6Addr::LOCALHOST.octets());
        ipv6.extend_from_slice(b"\x00\x50");
        assert_eq!(parse_connect(&ipv6).unwrap().unwrap().host, "::1");
        let domain = parse_connect(b"\x05\x01\x00\x03\x0bmitmora.com\x01\xbb").unwrap();
        let request = domain.unwrap();
        assert_eq!((request.host.as_str(), request.port), ("mitmora.com", 443));
        assert_eq!(parse_connect(b"\x05\x01\x00\x03\x0bexample").unwrap(), None);
        assert_eq!(parse_connect(b"\x05\x01\x00\x01").unwrap(), None);
    }

    #[test]
    fn unsupported_requests_get_a_reply_code() {
        let error = parse_connect(b"\x05\x02\x00\x01\x7f\x00\x00\x01\x12\x34").unwrap_err();
        assert_eq!(
            error.to_string(),
            r"Unsupported SOCKS5 request: b'\x05\x02\x00\x01\x7f\x00\x00\x01\x124'"
        );
        assert_eq!(Reply::for_error(&error), Some(Reply::CommandNotSupported));
        let error = parse_connect(b"\x05\x01\x00\xff\x00\x00").unwrap_err();
        assert_eq!(error.to_string(), "Unknown address type: 255");
        let reply = Reply::for_error(&error).unwrap().encode();
        assert_eq!(reply, *b"\x05\x08\x00\x01\x00\x00\x00\x00\x00\x00");
    }
}
