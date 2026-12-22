//! Flows: one recorded exchange (for HTTP: a request and its response).
//!
//! Behaviour ported from mitmproxy `flow.py` and `http.py` `HTTPFlow` (v12.2.3, MIT). UDP and
//! DNS flows are added with the milestones that capture them; TCP flows are in [`crate::tcp`].

use std::fmt;

use uuid::Uuid;

use crate::{ClientConn, Request, Response, ServerConn, TcpFlow, WebSocketData};

/// Unique identifier of a flow.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct FlowId(Uuid);

impl FlowId {
    /// Creates a new random identifier.
    pub fn new() -> Self {
        Self(Uuid::new_v4())
    }
}

impl Default for FlowId {
    fn default() -> Self {
        Self::new()
    }
}

impl fmt::Display for FlowId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

impl std::str::FromStr for FlowId {
    type Err = uuid::Error;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Uuid::parse_str(s).map(Self)
    }
}

/// An error that ended a flow, e.g. a failed upstream connection.
#[derive(Clone, Debug, PartialEq)]
pub struct FlowError {
    /// Human-readable message.
    pub msg: String,
    /// When the error happened (seconds since the Unix epoch).
    pub timestamp: f64,
}

impl FlowError {
    /// The message of the error recorded when a flow is killed, as in mitmproxy.
    pub const KILLED_MESSAGE: &'static str = "Connection killed.";

    /// The error recorded when an addon or the user kills a flow.
    pub fn killed(timestamp: f64) -> Self {
        Self {
            msg: Self::KILLED_MESSAGE.to_owned(),
            timestamp,
        }
    }

    /// Whether this error records that the flow was killed.
    pub fn is_kill(&self) -> bool {
        self.msg == Self::KILLED_MESSAGE
    }
}

/// What a replayed flow replays (mitmproxy `Flow.is_replay`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Replay {
    /// The request was sent again by the proxy (client replay).
    Request,
    /// The response was answered from a saved flow (server replay).
    Response,
}

/// An HTTP request/response exchange.
#[derive(Clone, Debug, PartialEq)]
pub struct HttpFlow {
    /// Identifier.
    pub id: FlowId,
    /// The client connection the request arrived on.
    pub client_conn: ClientConn,
    /// The upstream connection used (or to be used) for the request.
    pub server_conn: ServerConn,
    /// The request.
    pub request: Request,
    /// The response, once received or set by an addon.
    pub response: Option<Response>,
    /// The WebSocket connection that followed an upgrade, if any.
    ///
    /// Set before the `response` hook runs so addons know a WebSocket connection follows.
    pub websocket: Option<WebSocketData>,
    /// Decisions made by rules during this run of the request.
    pub rule_trace: crate::RuleTrace,
    /// Applies to this exchange only, never inherited by a replay.
    pub network: crate::NetworkEffects,
    /// The error that ended the flow, if any.
    pub error: Option<FlowError>,
    /// Marker set by the user (empty when unmarked), as in mitmproxy.
    pub marked: String,
    /// Free-form user comment.
    pub comment: String,
    /// Whether the flow is still being processed by the proxy.
    pub live: bool,
    /// The snapshot was saved before completion. Reopening never revives the connection.
    pub saved_in_progress: bool,
    /// Whether the connection was admitted by the recording policy when it started.
    pub record: bool,
    /// Whether the proxy holds the flow until it is resumed or killed (interception).
    pub intercepted: bool,
    /// Set while and after the flow is replayed.
    pub is_replay: Option<Replay>,
    /// When the flow was created (seconds since the Unix epoch).
    pub timestamp_created: f64,
}

impl HttpFlow {
    /// Creates a live flow for a freshly received request.
    pub fn new(
        client_conn: ClientConn,
        server_conn: ServerConn,
        request: Request,
        timestamp_created: f64,
    ) -> Self {
        Self {
            id: FlowId::new(),
            client_conn,
            server_conn,
            request,
            response: None,
            websocket: None,
            rule_trace: crate::RuleTrace::default(),
            network: Default::default(),
            error: None,
            marked: String::new(),
            comment: String::new(),
            live: true,
            saved_in_progress: false,
            record: true,
            intercepted: false,
            is_replay: None,
            timestamp_created,
        }
    }

    /// Whether a copy saved now would represent an unfinished exchange.
    pub fn in_progress_at_capture(&self) -> bool {
        self.live || self.intercepted || self.saved_in_progress
    }

    /// Resets the flow for another run of its request (client replay): the response, error and
    /// WebSocket data of the last run are dropped and the request is sent anew at `timestamp`.
    pub fn start_replay(&mut self, timestamp: f64) {
        self.is_replay = Some(Replay::Request);
        self.saved_in_progress = false;
        self.record = true;
        self.server_conn = ServerConn::new(None);
        self.rule_trace = crate::RuleTrace::default();
        self.network = Default::default();
        self.response = None;
        self.error = None;
        self.websocket = None;
        self.live = true;
        self.intercepted = false;
        self.request.timestamp_start = Some(timestamp);
        self.request.timestamp_end = Some(timestamp);
    }

    /// Asks the proxy to hold the flow after the current `request` or `response` hook, until
    /// it is resumed or killed through the engine's flow control.
    pub fn intercept(&mut self) {
        // A held request needs a visible record from which the user can release it.
        if self.record && self.killable() {
            self.intercepted = true;
        }
    }

    /// Whether the flow can still be killed: it has not ended with an error (or a kill) yet.
    ///
    /// Unlike mitmproxy's `Flow.killable` this does not look at `live`, which Mitmora clears
    /// before the `response` hook so that the hook sees the final flow; a flow can still be
    /// killed in that hook.
    pub fn killable(&self) -> bool {
        self.error.is_none()
    }

    /// Kills the flow: the proxy forwards nothing more, runs the `error` hook and closes the
    /// client connection (or resets the HTTP/2 stream) once the current hook returns. Returns
    /// whether the flow was killable.
    pub fn kill(&mut self, timestamp: f64) -> bool {
        if !self.killable() {
            return false;
        }
        self.error = Some(FlowError::killed(timestamp));
        self.live = false;
        self.intercepted = false;
        true
    }

    /// Whether the flow was killed.
    pub fn is_killed(&self) -> bool {
        self.error.as_ref().is_some_and(FlowError::is_kill)
    }
}

/// What users (and plugins on their behalf) write on a flow.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Annotations {
    /// The marker, empty when unmarked.
    pub marked: String,
    /// The free-form comment.
    pub comment: String,
}

impl Annotations {
    /// These annotations, but `other`'s wherever they have not changed since `base`.
    #[must_use]
    pub fn unless_unchanged(self, base: &Self, other: Self) -> Self {
        let pick = |own: String, base: &str, other| if own == base { other } else { own };
        Self {
            marked: pick(self.marked, &base.marked, other.marked),
            comment: pick(self.comment, &base.comment, other.comment),
        }
    }
}

/// Any kind of recorded flow.
#[derive(Clone, Debug, PartialEq)]
#[non_exhaustive]
#[expect(
    clippy::large_enum_variant,
    reason = "flows are stored behind an Arc already; boxing a variant would add an allocation \
              to every snapshot"
)]
pub enum Flow {
    /// An HTTP exchange.
    Http(HttpFlow),
    /// A raw TCP connection.
    Tcp(TcpFlow),
    /// A UDP session preserving datagram boundaries.
    Udp(crate::TransportFlow),
    /// A DNS session over UDP.
    Dns(crate::TransportFlow),
}

impl Flow {
    /// Observed client address without the ephemeral port, across all capture protocols.
    pub fn client_ip(&self) -> std::net::IpAddr {
        let client = match self {
            Self::Http(http) => &http.client_conn,
            Self::Tcp(tcp) | Self::Udp(tcp) | Self::Dns(tcp) => &tcp.client_conn,
        };
        client.peername.ip().to_canonical()
    }

    /// Start of an exchange or transport connection.
    pub fn timestamp_created(&self) -> f64 {
        match self {
            Self::Http(http) => http.timestamp_created,
            Self::Tcp(tcp) | Self::Udp(tcp) | Self::Dns(tcp) => tcp.timestamp_created,
        }
    }

    /// The flow's identifier.
    pub fn id(&self) -> FlowId {
        match self {
            Flow::Http(flow) => flow.id,
            Flow::Tcp(flow) | Flow::Udp(flow) | Flow::Dns(flow) => flow.id,
        }
    }

    /// The marker and comment.
    pub fn annotations(&self) -> Annotations {
        let (marked, comment) = match self {
            Flow::Http(flow) => (&flow.marked, &flow.comment),
            Flow::Tcp(flow) | Flow::Udp(flow) | Flow::Dns(flow) => (&flow.marked, &flow.comment),
        };
        Annotations {
            marked: marked.clone(),
            comment: comment.clone(),
        }
    }

    /// Replaces the marker and comment.
    pub fn set_annotations(&mut self, annotations: Annotations) {
        let (marked, comment) = match self {
            Flow::Http(flow) => (&mut flow.marked, &mut flow.comment),
            Flow::Tcp(flow) | Flow::Udp(flow) | Flow::Dns(flow) => {
                (&mut flow.marked, &mut flow.comment)
            }
        };
        *marked = annotations.marked;
        *comment = annotations.comment;
    }

    /// Approximate memory held by message bodies and connection messages, used for storage
    /// limits.
    pub fn body_size(&self) -> usize {
        match self {
            Flow::Http(flow) => {
                let messages = flow.websocket.as_ref();
                flow.request.body.len()
                    + flow.response.as_ref().map_or(0, |r| r.body.len())
                    + messages.map_or(0, |websocket| websocket.messages.memory_size())
            }
            Flow::Tcp(flow) | Flow::Udp(flow) | Flow::Dns(flow) => flow.messages.memory_size(),
        }
    }

    /// Lowercase identifier of the recorded protocol.
    pub fn protocol(&self) -> &'static str {
        match self {
            Flow::Http(_) => "http",
            Flow::Tcp(_) => "tcp",
            Flow::Udp(_) => "udp",
            Flow::Dns(_) => "dns",
        }
    }
}

#[cfg(test)]
mod tests {
    use bytes::Bytes;

    use super::*;
    use crate::{Body, Headers};

    fn flow() -> HttpFlow {
        let peer = "127.0.0.1:1".parse().unwrap();
        let request = Request {
            host: "mitmora.com".into(),
            port: 80,
            method: Bytes::from_static(b"GET"),
            scheme: Bytes::from_static(b"http"),
            authority: Bytes::new(),
            path: Bytes::from_static(b"/"),
            http_version: Bytes::from_static(b"HTTP/1.1"),
            headers: Headers::new(),
            body: Body::Empty,
            trailers: None,
            stream: false,
            timestamp_start: None,
            timestamp_end: None,
        };
        let server = ServerConn::new(Some(("mitmora.com".into(), 80)));
        HttpFlow::new(ClientConn::new(peer, peer, 0.0), server, request, 0.0)
    }

    #[test]
    fn killing_records_the_kill_once() {
        let mut flow = flow();
        assert!(flow.killable());
        assert!(flow.kill(1.0));
        assert!(flow.is_killed());
        assert!(!flow.live);
        assert_eq!(flow.error, Some(FlowError::killed(1.0)));
        assert!(!flow.kill(2.0), "a killed flow cannot be killed again");
    }

    #[test]
    fn failed_flows_are_not_killable() {
        let mut flow = flow();
        flow.error = Some(FlowError {
            msg: "Server connection failed.".into(),
            timestamp: 1.0,
        });
        assert!(!flow.kill(2.0));
        assert!(!flow.is_killed());
    }

    #[test]
    fn replays_start_from_the_request_alone() {
        let mut flow = flow();
        flow.response = Some(Response::new(200, Headers::new(), "old"));
        assert!(flow.kill(1.0));
        flow.start_replay(2.0);
        assert_eq!(flow.is_replay, Some(Replay::Request));
        assert!(flow.response.is_none() && flow.error.is_none());
        assert!(flow.live && flow.killable());
        assert_eq!(flow.request.timestamp_start, Some(2.0));
    }
}
