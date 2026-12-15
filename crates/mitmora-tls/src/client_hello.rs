//! Parsing of the TLS ClientHello a client sends first, without consuming it.
//!
//! The proxy peeks at the first bytes of a connection to decide whether to intercept it (SNI,
//! ALPN) before any TLS library sees them. Behaviour ported from mitmproxy
//! `proxy/layers/tls.py` (`starts_like_tls_record`, `get_client_hello`, `parse_client_hello`)
//! and `tls.py` `ClientHello` (v12.2.3, MIT). The ClientHello may span several TLS records.

use thiserror::Error;

/// TLS record type of handshake messages.
const HANDSHAKE_RECORD: u8 = 0x16;
/// Handshake message type of ClientHello.
const CLIENT_HELLO: u8 = 0x01;
const RECORD_HEADER_LEN: usize = 5;
/// Largest ClientHello accepted; real ones are a few hundred bytes (post-quantum key shares
/// push them past 1 KiB).
const MAX_CLIENT_HELLO: usize = 64 * 1024;
/// Upper bound on total buffered record bytes (payload plus 5-byte TLS record headers) while
/// waiting for the ClientHello to finish.
const MAX_CLIENT_HELLO_RECORD_BYTES: usize = MAX_CLIENT_HELLO + 4 * 1024;

const EXTENSION_SERVER_NAME: u16 = 0;
const EXTENSION_ALPN: u16 = 16;
const EXTENSION_SUPPORTED_VERSIONS: u16 = 43;

/// The parts of a ClientHello that matter for interception decisions and display.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ClientHello {
    /// `legacy_version` field, e.g. `0x0303` for TLS 1.2.
    pub legacy_version: u16,
    /// Offered cipher suites, in client preference order.
    pub cipher_suites: Vec<u16>,
    /// Server Name Indication, if the client sent a host name.
    pub server_name: Option<String>,
    /// Offered ALPN protocols, e.g. `h2`, `http/1.1`.
    pub alpn_protocols: Vec<Vec<u8>>,
    /// Versions from the `supported_versions` extension (TLS 1.3 clients).
    pub supported_versions: Vec<u16>,
}

/// The bytes are TLS, but not a well-formed ClientHello.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error("invalid ClientHello: {0}")]
pub struct InvalidClientHello(&'static str);

/// Whether `data` (at least three bytes) starts like a TLS handshake record.
pub fn starts_like_tls_record(data: &[u8]) -> bool {
    matches!(data, [HANDSHAKE_RECORD, 0x03, minor, ..] if *minor <= 0x03)
}

/// Parses the ClientHello at the start of `data`.
///
/// Returns `Ok(None)` while more bytes are needed.
pub fn parse_client_hello(data: &[u8]) -> Result<Option<ClientHello>, InvalidClientHello> {
    let Some(message) = handshake_message(data)? else {
        return Ok(None);
    };
    let mut reader = Reader::new(&message);
    if reader.u8()? != CLIENT_HELLO {
        return Err(InvalidClientHello(
            "first handshake message is not a ClientHello",
        ));
    }
    let body_len = reader.u24()?;
    parse_body(Reader::new(reader.bytes(body_len)?)).map(Some)
}

/// Concatenates handshake record payloads until one complete handshake message is available.
fn handshake_message(data: &[u8]) -> Result<Option<Vec<u8>>, InvalidClientHello> {
    if data.len() > MAX_CLIENT_HELLO_RECORD_BYTES {
        return Err(InvalidClientHello("ClientHello is too large"));
    }
    let mut message = Vec::new();
    let mut rest = data;
    while rest.len() >= RECORD_HEADER_LEN {
        if !starts_like_tls_record(rest) {
            return Err(InvalidClientHello("expected a TLS handshake record"));
        }
        let length = usize::from(u16::from_be_bytes([rest[3], rest[4]]));
        if length == 0 {
            return Err(InvalidClientHello("empty TLS handshake record"));
        }
        if message.len() + length > MAX_CLIENT_HELLO {
            return Err(InvalidClientHello("ClientHello is too large"));
        }
        let Some(payload) = rest.get(RECORD_HEADER_LEN..RECORD_HEADER_LEN + length) else {
            break;
        };
        message.extend_from_slice(payload);
        rest = &rest[RECORD_HEADER_LEN + length..];
        if let [_, b0, b1, b2, ..] = message[..] {
            let total = 4 + be_u24([b0, b1, b2]);
            if total > MAX_CLIENT_HELLO {
                return Err(InvalidClientHello("ClientHello is too large"));
            }
            if message.len() >= total {
                message.truncate(total);
                return Ok(Some(message));
            }
        }
    }
    Ok(None)
}

fn parse_body(mut body: Reader<'_>) -> Result<ClientHello, InvalidClientHello> {
    let mut hello = ClientHello {
        legacy_version: body.u16()?,
        ..ClientHello::default()
    };
    body.skip(32)?; // random
    body.vec8()?; // legacy_session_id
    let mut suites = body.vec16()?;
    while !suites.is_empty() {
        hello.cipher_suites.push(suites.u16()?);
    }
    body.vec8()?; // legacy_compression_methods
    if body.is_empty() {
        return Ok(hello); // Very old clients send no extensions at all.
    }
    let mut extensions = body.vec16()?;
    while !extensions.is_empty() {
        let kind = extensions.u16()?;
        let data = extensions.vec16()?;
        match kind {
            EXTENSION_SERVER_NAME => hello.server_name = server_name(data)?,
            EXTENSION_ALPN => hello.alpn_protocols = alpn_protocols(data)?,
            EXTENSION_SUPPORTED_VERSIONS => hello.supported_versions = supported_versions(data)?,
            _ => {}
        }
    }
    Ok(hello)
}

fn server_name(mut data: Reader<'_>) -> Result<Option<String>, InvalidClientHello> {
    let mut names = data.vec16()?;
    while !names.is_empty() {
        let name_type = names.u8()?;
        let name = names.vec16()?.rest();
        if name_type == 0 {
            // Host names are ASCII (RFC 6066 §3); anything else is ignored.
            return Ok(std::str::from_utf8(name)
                .ok()
                .filter(|n| n.is_ascii())
                .map(str::to_owned));
        }
    }
    Ok(None)
}

fn alpn_protocols(mut data: Reader<'_>) -> Result<Vec<Vec<u8>>, InvalidClientHello> {
    let mut list = data.vec16()?;
    let mut protocols = Vec::new();
    while !list.is_empty() {
        protocols.push(list.vec8()?.rest().to_vec());
    }
    Ok(protocols)
}

fn supported_versions(mut data: Reader<'_>) -> Result<Vec<u16>, InvalidClientHello> {
    let mut list = data.vec8()?;
    let mut versions = Vec::new();
    while !list.is_empty() {
        versions.push(list.u16()?);
    }
    Ok(versions)
}

fn be_u24(bytes: [u8; 3]) -> usize {
    usize::from(bytes[0]) << 16 | usize::from(bytes[1]) << 8 | usize::from(bytes[2])
}

/// A bounds-checked big-endian reader over a byte slice.
struct Reader<'a> {
    data: &'a [u8],
}

impl<'a> Reader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data }
    }

    fn is_empty(&self) -> bool {
        self.data.is_empty()
    }

    fn rest(self) -> &'a [u8] {
        self.data
    }

    fn bytes(&mut self, count: usize) -> Result<&'a [u8], InvalidClientHello> {
        if count > self.data.len() {
            return Err(InvalidClientHello("truncated"));
        }
        let (head, tail) = self.data.split_at(count);
        self.data = tail;
        Ok(head)
    }

    fn skip(&mut self, count: usize) -> Result<(), InvalidClientHello> {
        self.bytes(count).map(drop)
    }

    fn u8(&mut self) -> Result<u8, InvalidClientHello> {
        Ok(self.bytes(1)?[0])
    }

    fn u16(&mut self) -> Result<u16, InvalidClientHello> {
        let bytes = self.bytes(2)?;
        Ok(u16::from_be_bytes([bytes[0], bytes[1]]))
    }

    fn u24(&mut self) -> Result<usize, InvalidClientHello> {
        let bytes = self.bytes(3)?;
        Ok(be_u24([bytes[0], bytes[1], bytes[2]]))
    }

    /// A sub-reader over a vector with a one-byte length prefix.
    fn vec8(&mut self) -> Result<Reader<'a>, InvalidClientHello> {
        let length = usize::from(self.u8()?);
        Ok(Reader::new(self.bytes(length)?))
    }

    /// A sub-reader over a vector with a two-byte length prefix.
    fn vec16(&mut self) -> Result<Reader<'a>, InvalidClientHello> {
        let length = usize::from(self.u16()?);
        Ok(Reader::new(self.bytes(length)?))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Builds a ClientHello with the given SNI and ALPN, split into records of `record_size`.
    fn client_hello(sni: &str, alpn: &[&[u8]], record_size: usize) -> Vec<u8> {
        let mut extensions = Vec::new();
        let mut sni_entry = vec![0u8];
        push_vec16(&mut sni_entry, sni.as_bytes());
        let mut sni_list = Vec::new();
        push_vec16(&mut sni_list, &sni_entry);
        push_extension(&mut extensions, EXTENSION_SERVER_NAME, &sni_list);
        let mut protocols = Vec::new();
        for protocol in alpn {
            protocols.push(protocol.len() as u8);
            protocols.extend_from_slice(protocol);
        }
        let mut alpn_list = Vec::new();
        push_vec16(&mut alpn_list, &protocols);
        push_extension(&mut extensions, EXTENSION_ALPN, &alpn_list);
        push_extension(
            &mut extensions,
            EXTENSION_SUPPORTED_VERSIONS,
            &[4, 0x03, 0x04, 0x03, 0x03],
        );

        let mut body = vec![0x03, 0x03];
        body.extend_from_slice(&[0xab; 32]);
        body.push(0);
        push_vec16(&mut body, &[0x13, 0x01, 0xc0, 0x2f]);
        body.extend_from_slice(&[1, 0]);
        push_vec16(&mut body, &extensions);

        let mut message = vec![CLIENT_HELLO, 0];
        message.extend_from_slice(&(body.len() as u16).to_be_bytes());
        message.extend_from_slice(&body);
        message
            .chunks(record_size)
            .flat_map(|chunk| {
                let mut record = vec![HANDSHAKE_RECORD, 0x03, 0x01];
                record.extend_from_slice(&(chunk.len() as u16).to_be_bytes());
                record.extend_from_slice(chunk);
                record
            })
            .collect()
    }

    fn push_vec16(out: &mut Vec<u8>, data: &[u8]) {
        out.extend_from_slice(&(data.len() as u16).to_be_bytes());
        out.extend_from_slice(data);
    }

    fn push_extension(out: &mut Vec<u8>, kind: u16, data: &[u8]) {
        out.extend_from_slice(&kind.to_be_bytes());
        push_vec16(out, data);
    }

    #[test]
    fn parses_sni_alpn_versions_and_suites() {
        let data = client_hello("mitmora.com", &[b"h2", b"http/1.1"], 16 * 1024);
        let hello = parse_client_hello(&data).unwrap().unwrap();
        assert_eq!(hello.server_name.as_deref(), Some("mitmora.com"));
        assert_eq!(hello.alpn_protocols, [b"h2".to_vec(), b"http/1.1".to_vec()]);
        assert_eq!(hello.supported_versions, [0x0304, 0x0303]);
        assert_eq!(hello.cipher_suites, [0x1301, 0xc02f]);
        assert_eq!(hello.legacy_version, 0x0303);
    }

    #[test]
    fn client_hello_may_span_records_and_arrive_in_pieces() {
        let data = client_hello("mitmora.com", &[b"http/1.1"], 20);
        for end in 0..data.len() {
            assert_eq!(
                parse_client_hello(&data[..end]),
                Ok(None),
                "prefix of {end} bytes"
            );
        }
        assert!(parse_client_hello(&data).unwrap().is_some());
    }

    #[test]
    fn non_tls_and_malformed_input_is_rejected() {
        assert!(!starts_like_tls_record(b"GET / HTTP/1.1"));
        assert!(starts_like_tls_record(&[0x16, 0x03, 0x01]));
        assert!(parse_client_hello(b"GET / HTTP/1.1\r\n\r\n").is_err());
        let mut data = client_hello("mitmora.com", &[], 1024);
        data[5] = 0x02; // ServerHello
        assert!(parse_client_hello(&data).is_err());
    }

    #[test]
    fn arbitrary_bytes_never_panic() {
        let data = client_hello("mitmora.com", &[b"h2"], 30);
        for index in 0..data.len() {
            let mut mutated = data.clone();
            mutated[index] ^= 0xff;
            let _ = parse_client_hello(&mutated);
        }
    }

    #[test]
    fn empty_handshake_records_and_oversized_buffers_are_rejected() {
        let empty_record = [0x16, 0x03, 0x01, 0x00, 0x00];
        assert!(parse_client_hello(&empty_record).is_err());

        let mut repeated = Vec::new();
        for _ in 0..20_000 {
            repeated.extend_from_slice(&[0x16, 0x03, 0x01, 0x00, 0x01, 0x00]);
        }
        assert!(parse_client_hello(&repeated).is_err());
    }
}
