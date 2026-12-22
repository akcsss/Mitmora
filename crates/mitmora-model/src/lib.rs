//! Shared data model for Mitmora (layer L0).
//!
//! Flows, requests, responses, order- and case-preserving headers, bodies and connection
//! metadata. This crate performs no IO and does not depend on tokio; timestamps are supplied by
//! the caller.
//!
//! Behaviour ported from mitmproxy `flow.py`, `http.py`, `connection.py`,
//! `websocket.py`, `tcp.py` (v12.2.3, MIT).
//!
//! See `docs/ARCHITECTURE.md` for the layering rules this crate follows.
#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod authority;
mod body;
mod connection;
pub mod cookies;
mod flow;
mod headers;
mod message;
pub mod message_log;
mod rules;
pub mod status;
mod tcp;
mod text;
pub mod urlencoded;
mod websocket;

pub use body::Body;
pub use connection::{ClientConn, ConnectionId, ProcessInfo, ServerConn, TlsInfo, format_address};
pub use flow::{Annotations, Flow, FlowError, FlowId, HttpFlow, Replay};
pub use headers::{Headers, encode_line_part};
pub use message::{HTTP_2, Request, Response};
pub use message_log::{MessageLog, Omitted};
pub use rules::{NetworkEffects, RuleKey, RuleOutcome, RuleSource, RuleStage, RuleStep, RuleTrace};
pub use tcp::{TcpFlow, TcpMessage, TransportFlow};
pub use text::utf8_prefix;
pub use websocket::{MessageKind, WebSocketData, WebSocketMessage};
