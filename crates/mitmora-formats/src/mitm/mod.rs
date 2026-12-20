//! Native mitmproxy flow files, a sequence of tnetstring records (flow format version 21).
//!
//! State mappings follow mitmproxy's `io/io.py`, `flow.py` and protocol classes (v12.2.3).

mod connection;
mod dns;
mod http;
mod tnetstring;

use std::io::{self, Read, Write};

use bytes::Bytes;
use mitmora_model::{
    Body, ClientConn, Flow, FlowError, FlowId, HttpFlow, Replay, ServerConn, TcpMessage,
    TransportFlow,
};

use self::tnetstring::{Fields, Map, Value, invalid, map};

const VERSION: i64 = 21;

/// Writes one flow to a mitmproxy file. Call repeatedly to write multiple flows.
///
/// `body_bytes` supplies raw HTTP bytes, including bodies spilled to disk.
pub fn write_flow(
    output: &mut impl Write,
    flow: &Flow,
    body_bytes: impl Fn(&Body) -> io::Result<Bytes>,
) -> io::Result<()> {
    let state = match flow {
        Flow::Http(http) => {
            let mut state = Common::from_http(http).state("http");
            let mut metadata = Map::new();
            if http.in_progress_at_capture() {
                metadata.insert("mitmora.in_progress".into(), true.into());
            }
            if let Some(ws) = &http.websocket {
                let omitted = ws.messages.omitted();
                if omitted.messages > 0 {
                    for (key, counter) in [
                        ("mitmora.ws_omitted", omitted.messages),
                        ("mitmora.ws_omitted_bytes", omitted.bytes),
                    ] {
                        let count = i64::try_from(counter)
                            .map_err(|_| invalid("WebSocket omission count too large"))?;
                        metadata.insert(key.into(), count.into());
                    }
                }
            }
            state.insert("metadata".into(), metadata.into());
            let time = http.timestamp_created;
            let response = http
                .response
                .as_ref()
                .map(|response| http::response_state(response, time, &body_bytes))
                .transpose()?;
            state.extend(map([
                (
                    "request",
                    http::request_state(&http.request, time, &body_bytes)?,
                ),
                ("response", response.into()),
                (
                    "websocket",
                    http.websocket.as_ref().map(http::websocket_state).into(),
                ),
                (
                    "is_replay",
                    http.is_replay
                        .map(|replay| match replay {
                            Replay::Request => "request",
                            Replay::Response => "response",
                        })
                        .into(),
                ),
            ]));
            state
        }
        Flow::Tcp(transport) => transport_state(transport, "tcp"),
        Flow::Udp(transport) => transport_state(transport, "udp"),
        Flow::Dns(transport) => dns::flow_state(transport).unwrap_or_else(|| {
            // mitmproxy DNS records hold just one request and its response. A UDP
            // record can preserve all the datagrams of a longer or malformed session.
            let mut state = transport_state(transport, "udp");
            state.insert(
                "metadata".into(),
                map([("mitmora.dns", true.into())]).into(),
            );
            state
        }),
        _ => return Err(invalid("unsupported flow type")),
    };
    tnetstring::write(output, state.into())
}

/// Reads the next flow, returning `None` only at the clean end of the stream.
///
/// Buffer file readers before calling this method. A damaged or unsupported record returns
/// an error. Imported flows are historical snapshots, with interception and live state cleared.
pub fn read_flow(input: &mut impl Read) -> io::Result<Option<Flow>> {
    tnetstring::read(input)?.map(decode_flow).transpose()
}

fn decode_flow(value: Value) -> io::Result<Flow> {
    let mut state = value.map()?;
    let version: i64 = state.field("version")?.integer()?;
    if version != VERSION {
        return Err(invalid(format!(
            "unsupported mitmproxy flow format version {version} (expected {VERSION})"
        )));
    }
    let kind = state.field("type")?.text()?;
    let common = DecodedCommon {
        id: state
            .field("id")?
            .text()?
            .parse()
            .map_err(|_| invalid("invalid flow ID"))?,
        client: connection::read_client(state.field("client_conn")?)?,
        server: connection::read_server(state.field("server_conn")?)?,
        error: state.optional("error", read_error)?,
        marked: state.field("marked")?.text()?,
        comment: state.field("comment")?.text()?,
        timestamp: state.field("timestamp_created")?.time()?,
    };
    match kind.as_str() {
        "http" => {
            let mut flow = HttpFlow::new(
                common.client,
                common.server,
                http::read_request(state.field("request")?)?,
                common.timestamp,
            );
            flow.id = common.id;
            flow.live = false;
            flow.error = common.error;
            flow.marked = common.marked;
            flow.comment = common.comment;
            flow.response = state.optional("response", http::read_response)?;
            flow.websocket = state.optional("websocket", http::read_websocket)?;
            if let Some(mut metadata) = state.optional("metadata", Value::map)? {
                flow.saved_in_progress = metadata
                    .optional("mitmora.in_progress", Value::boolean)?
                    .unwrap_or(false);
                if let Some(ws) = &mut flow.websocket {
                    ws.messages.restore_omitted(mitmora_model::Omitted {
                        messages: metadata
                            .optional("mitmora.ws_omitted", Value::integer)?
                            .unwrap_or(0),
                        bytes: metadata
                            .optional("mitmora.ws_omitted_bytes", Value::integer)?
                            .unwrap_or(0),
                    });
                }
            }
            flow.is_replay = match state.optional("is_replay", Value::text)?.as_deref() {
                Some("request") => Some(Replay::Request),
                Some("response") => Some(Replay::Response),
                _ => None,
            };
            Ok(Flow::Http(flow))
        }
        "tcp" | "udp" | "dns" => {
            let mut flow = TransportFlow::new(common.client, common.server, common.timestamp);
            flow.id = common.id;
            flow.live = false;
            flow.error = common.error;
            flow.marked = common.marked;
            flow.comment = common.comment;
            if kind == "dns" {
                dns::read_messages(&mut flow, state)?;
                return Ok(Flow::Dns(flow));
            }
            for entry in state.field("messages")?.list()? {
                let [from_client, content, timestamp] = entry.tuple()?;
                flow.messages.push(TcpMessage {
                    from_client: from_client.boolean()?,
                    content: content.bytes()?,
                    timestamp: timestamp.time()?,
                });
            }
            let dns = state
                .optional("metadata", Value::map)?
                .is_some_and(|metadata| {
                    matches!(metadata.get("mitmora.dns"), Some(Value::Bool(true)))
                });
            Ok(match kind.as_str() {
                "tcp" => Flow::Tcp(flow),
                _ if dns => Flow::Dns(flow),
                _ => Flow::Udp(flow),
            })
        }
        _ => Err(invalid(format!("unsupported mitmproxy flow type {kind}"))),
    }
}

struct DecodedCommon {
    id: FlowId,
    client: ClientConn,
    server: ServerConn,
    error: Option<FlowError>,
    marked: String,
    comment: String,
    timestamp: f64,
}

struct Common<'a> {
    id: FlowId,
    client: &'a ClientConn,
    server: &'a ServerConn,
    error: Option<&'a FlowError>,
    marked: &'a str,
    comment: &'a str,
    timestamp: f64,
}

impl<'a> Common<'a> {
    fn from_http(flow: &'a HttpFlow) -> Self {
        Self {
            id: flow.id,
            client: &flow.client_conn,
            server: &flow.server_conn,
            error: flow.error.as_ref(),
            marked: &flow.marked,
            comment: &flow.comment,
            timestamp: flow.timestamp_created,
        }
    }

    fn from_transport(flow: &'a TransportFlow) -> Self {
        Self {
            id: flow.id,
            client: &flow.client_conn,
            server: &flow.server_conn,
            error: flow.error.as_ref(),
            marked: &flow.marked,
            comment: &flow.comment,
            timestamp: flow.timestamp_created,
        }
    }

    fn state(&self, kind: &str) -> Map {
        let protocol = if matches!(kind, "udp" | "dns") {
            "udp"
        } else {
            "tcp"
        };
        map([
            ("version", VERSION.into()),
            ("type", kind.into()),
            ("id", self.id.to_string().into()),
            (
                "client_conn",
                connection::client_state(self.client, protocol),
            ),
            (
                "server_conn",
                connection::server_state(self.server, protocol),
            ),
            ("error", self.error.map(error_state).into()),
            ("marked", self.marked.into()),
            ("comment", self.comment.into()),
            ("intercepted", false.into()),
            ("is_replay", Value::Null),
            ("metadata", Map::new().into()),
            ("backup", Value::Null),
            ("timestamp_created", self.timestamp.into()),
        ])
    }
}

fn error_state(error: &FlowError) -> Value {
    map([
        ("msg", error.msg.clone().into()),
        ("timestamp", error.timestamp.into()),
    ])
    .into()
}

fn read_error(value: Value) -> io::Result<FlowError> {
    let mut state = value.map()?;
    Ok(FlowError {
        msg: state.field("msg")?.text()?,
        timestamp: state.field("timestamp")?.time()?,
    })
}

fn transport_state(flow: &TransportFlow, kind: &str) -> Map {
    let mut state = Common::from_transport(flow).state(kind);
    let messages = flow
        .messages
        .iter()
        .map(|message| {
            vec![
                message.from_client.into(),
                message.content.clone().into(),
                message.timestamp.into(),
            ]
            .into()
        })
        .collect::<Vec<Value>>();
    state.insert("messages".into(), messages.into());
    state
}
