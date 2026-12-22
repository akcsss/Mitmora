//! Turning a received request head into a request the proxy can forward, and the failures
//! that end a flow.
//!
//! Behaviour ported from mitmproxy `proxy/layers/http/__init__.py` (`validate_request`,
//! `HttpStream.state_wait_for_request_headers`, v12.2.3, MIT).

use bytes::Bytes;
use mitmora_model::authority::parse_authority;
use mitmora_model::{FlowError, HttpFlow, Request};
use mitmora_proto::http1::{MessageKind, parse_request_head, validate_headers};

use super::Destination;
use crate::body::{ReadError, RelayError};
use crate::closing::{Closing, STOPPED};
use crate::network;
use crate::options::Options;

/// Why a flow ended without a regular response.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Failure {
    /// Status of the error response sent to the client; `None` when the client is gone.
    pub(crate) status: Option<u16>,
    /// Recorded as the flow error.
    pub(crate) message: String,
}

impl Failure {
    pub(crate) fn respond(status: u16, message: impl Into<String>) -> Self {
        Self {
            status: Some(status),
            message: message.into(),
        }
    }

    pub(crate) fn silent(message: impl Into<String>) -> Self {
        Self {
            status: None,
            message: message.into(),
        }
    }

    /// The client left before it got its response.
    pub(crate) fn client_gone() -> Self {
        Self::silent("Client disconnected.")
    }

    /// The failure as recorded: when the server is stopping, that is why the client is gone.
    pub(crate) fn or_stopped(self, closing: &Closing) -> Self {
        if self == Self::client_gone() && closing.is_requested() {
            return Self::silent(STOPPED);
        }
        self
    }

    /// Maps an error writing the response to the client.
    pub(crate) fn from_delivery(error: &std::io::Error) -> Self {
        network::delivery_error(error).map_or_else(Self::client_gone, Self::silent)
    }

    /// Maps an interrupted response stream. Part of the response is out already, so no error
    /// response is possible.
    pub(crate) fn from_response_relay(error: RelayError) -> Self {
        match error {
            RelayError::Read(error) => Self::silent(format!("Server connection failed: {error}")),
            RelayError::Write(error) => Self::from_delivery(&error),
        }
    }

    /// Ends a flow an addon killed: nothing more is forwarded and the client gets no response
    /// (mitmproxy `HttpStream.check_killed`).
    pub(crate) fn unless_killed(flow: &HttpFlow) -> Result<(), Self> {
        if flow.is_killed() {
            return Err(Self::silent(FlowError::KILLED_MESSAGE));
        }
        Ok(())
    }

    /// Maps an error reading from the client.
    pub(crate) fn from_client_read(error: ReadError) -> Self {
        match error {
            ReadError::Protocol(error) => Self::respond(400, error.to_string()),
            ReadError::TooLarge => {
                Self::respond(413, "Request body exceeds the body_size_limit option.")
            }
            ReadError::Io(_) | ReadError::Closed => Self::client_gone(),
        }
    }
}

/// Parses and validates a request head and resolves its destination: from the request itself
/// in regular proxy mode, or the tunnel's destination inside a `CONNECT` tunnel. Except for
/// `CONNECT`, the returned request has origin-form (empty authority), which is what the
/// upstream server receives.
pub(crate) fn prepare_request(
    head: &[u8],
    options: &Options,
    tunnel: Option<&Destination>,
) -> Result<Request, Failure> {
    let mut request =
        parse_request_head(head).map_err(|error| Failure::respond(400, error.to_string()))?;
    match tunnel {
        None => route_proxy_request(&mut request)?,
        Some(destination) => route_tunneled_request(&mut request, destination)?,
    }
    if options.validate_inbound_headers {
        validate_headers(
            &request.headers,
            &request.http_version,
            MessageKind::Request,
        )
        .map_err(|error| {
            Failure::respond(
                400,
                format!(
                    "Received {error} from client, refusing to prevent request smuggling \
                     attacks. Disable the validate_inbound_headers option to skip this \
                     security check."
                ),
            )
        })?;
    }
    if !request.is_method("CONNECT") {
        // Some servers do not support absolute-form requests (mitmproxy issue #1759).
        request.authority = Bytes::new();
    }
    Ok(request)
}

/// Regular mode: absolute-form, `CONNECT` authority-form, or origin-form with a Host header.
fn route_proxy_request(request: &mut Request) -> Result<(), Failure> {
    match &request.scheme[..] {
        b"" | b"http" | b"https" => {}
        other => {
            let scheme = String::from_utf8_lossy(other);
            return Err(Failure::respond(
                400,
                format!("Invalid request scheme: {scheme}"),
            ));
        }
    }
    if request.host.is_empty() {
        let (host, port) = request
            .host_header()
            .and_then(|value| parse_authority(value).ok())
            .ok_or_else(|| {
                Failure::respond(400, "HTTP request has no host header, destination unknown.")
            })?;
        request.host = host;
        request.port = port.unwrap_or(80);
        request.scheme = Bytes::from_static(b"http");
    }
    Ok(())
}

/// Inside a tunnel the destination is fixed and requests must be origin-form.
fn route_tunneled_request(request: &mut Request, destination: &Destination) -> Result<(), Failure> {
    if !request.host.is_empty() {
        let form = if request.scheme.is_empty() {
            "authority"
        } else {
            "absolute"
        };
        return Err(Failure::respond(
            400,
            format!("Invalid HTTP request form (expected: relative, got: {form})"),
        ));
    }
    (request.host, request.port) = destination.address.clone();
    request.scheme = Bytes::from_static(if destination.server_name.is_some() {
        b"https"
    } else {
        b"http"
    });
    Ok(())
}

#[cfg(test)]
mod tests {
    use rustls_pki_types::ServerName;

    use super::*;

    fn prepare(head: &[u8]) -> Result<Request, Failure> {
        prepare_request(head, &Options::default(), None)
    }

    #[test]
    fn absolute_form_becomes_origin_form() {
        let request = prepare(b"GET http://mitmora.com:81/x HTTP/1.1\r\nHost: a\r\n\r\n").unwrap();
        assert_eq!((request.host.as_str(), request.port), ("mitmora.com", 81));
        assert!(request.authority.is_empty());
        assert_eq!(&request.path[..], b"/x");
    }

    #[test]
    fn origin_form_uses_host_header() {
        let request = prepare(b"GET /x HTTP/1.1\r\nHost: mitmora.com\r\n\r\n").unwrap();
        assert_eq!((request.host.as_str(), request.port), ("mitmora.com", 80));
        assert_eq!(request.url(), "http://mitmora.com/x");
    }

    #[test]
    fn rejects_requests_the_proxy_cannot_handle() {
        let status = |head: &[u8]| prepare(head).unwrap_err().status;
        assert_eq!(status(b"GET /x HTTP/1.1\r\n\r\n"), Some(400));
        assert_eq!(status(b"GET ftp://a/ HTTP/1.1\r\n\r\n"), Some(400));
        assert_eq!(
            status(
                b"POST http://a/ HTTP/1.1\r\nContent-Length: 1\r\nTransfer-Encoding: chunked\r\n\r\n"
            ),
            Some(400)
        );
    }

    #[test]
    fn connect_keeps_its_authority() {
        let request = prepare(b"CONNECT mitmora.com:443 HTTP/1.1\r\n\r\n").unwrap();
        assert_eq!((request.host.as_str(), request.port), ("mitmora.com", 443));
        assert_eq!(&request.authority[..], b"mitmora.com:443");
    }

    #[test]
    fn tunneled_requests_go_to_the_tunnel_destination() {
        let destination = Destination {
            address: ("mitmora.com".to_owned(), 8443),
            server_name: Some(ServerName::try_from("mitmora.com").unwrap()),
        };
        let tunneled = |head: &[u8]| prepare_request(head, &Options::default(), Some(&destination));

        let request = tunneled(b"GET /x HTTP/1.1\r\nHost: other\r\n\r\n").unwrap();
        assert_eq!(request.url(), "https://mitmora.com:8443/x");

        let failure = tunneled(b"GET http://a/ HTTP/1.1\r\n\r\n").unwrap_err();
        assert_eq!(
            failure.message,
            "Invalid HTTP request form (expected: relative, got: absolute)"
        );
    }
}
