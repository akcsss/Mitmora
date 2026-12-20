//! Raw TCP connections that are not HTTP.
//!
//! Behaviour ported from mitmproxy `tcp.py` (v12.2.3, MIT). TCP is a byte stream; a message is
//! whatever arrived in one read, so boundaries carry no meaning.

use bytes::Bytes;

use crate::message_log::{LoggedMessage, MessageLog};
use crate::{ClientConn, FlowError, FlowId, ServerConn};

/// Bytes received from one side of a transport, in one read or datagram.
#[derive(Clone, Debug, PartialEq)]
pub struct TcpMessage {
    /// Whether the client sent the bytes.
    pub from_client: bool,
    /// The bytes; an addon may change them before they are forwarded.
    pub content: Bytes,
    /// When the bytes arrived (seconds since the Unix epoch).
    pub timestamp: f64,
}

impl LoggedMessage for TcpMessage {
    fn content_len(&self) -> usize {
        self.content.len()
    }
}

/// Common metadata and message log for raw transports.
#[derive(Clone, Debug, PartialEq)]
pub struct TransportFlow {
    /// Identifier.
    pub id: FlowId,
    /// The client side.
    pub client_conn: ClientConn,
    /// The server side.
    pub server_conn: ServerConn,
    /// Messages in the order they arrived.
    pub messages: MessageLog<TcpMessage>,
    /// The error that ended the connection, if any.
    pub error: Option<FlowError>,
    /// Marker set by the user (empty when unmarked), as in mitmproxy.
    pub marked: String,
    /// Free-form user comment.
    pub comment: String,
    /// Whether the connection is still open.
    pub live: bool,
    /// Whether the connection was admitted by the recording policy when it started.
    pub record: bool,
    /// When the flow was created (seconds since the Unix epoch).
    pub timestamp_created: f64,
}

impl TransportFlow {
    /// A live flow for a connection that just started.
    pub fn new(client_conn: ClientConn, server_conn: ServerConn, timestamp_created: f64) -> Self {
        Self {
            id: FlowId::new(),
            client_conn,
            server_conn,
            messages: MessageLog::new(),
            error: None,
            marked: String::new(),
            comment: String::new(),
            live: true,
            record: true,
            timestamp_created,
        }
    }
}

/// A TCP connection the proxy relayed without understanding its protocol.
pub type TcpFlow = TransportFlow;
