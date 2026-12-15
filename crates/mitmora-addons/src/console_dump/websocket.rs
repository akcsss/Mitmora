//! WebSocket lines of the console dump, ported from mitmproxy `addons/dumper.py`
//! (`websocket_message`, `websocket_end`; v12.2.3, MIT).

use mitmora_model::{HttpFlow, WebSocketData, format_address};

use super::{ConsoleDump, RED, escape, push_content, server_address};

impl ConsoleDump {
    /// Formats the newest WebSocket message of `flow`.
    pub fn format_websocket_message(&self, flow: &HttpFlow) -> Vec<String> {
        let Some(message) = flow.websocket.as_ref().and_then(|ws| ws.messages.last()) else {
            return Vec::new();
        };
        let direction = if message.from_client { "->" } else { "<-" };
        let mut lines = vec![format!(
            "{} {direction} WebSocket {} message {direction} {}{}",
            format_address(&flow.client_conn.peername),
            message.kind.name(),
            server_address(&flow.server_conn),
            escape(&String::from_utf8_lossy(&flow.request.path)),
        )];
        if self.options.flow_detail >= 3 {
            push_content(&mut lines, &message.content);
        }
        lines
    }

    /// Formats how the WebSocket connection of `flow` ended.
    pub fn format_websocket_end(&self, flow: &HttpFlow) -> Vec<String> {
        let Some(websocket) = &flow.websocket else {
            return Vec::new();
        };
        let reason = escape(websocket.close_reason.as_deref().unwrap_or_default());
        let line = match websocket.close_code {
            Some(code @ (1000 | 1001 | 1005)) => {
                let side = match websocket.closed_by_client {
                    Some(true) => "client",
                    _ => "server",
                };
                format!("WebSocket connection closed by {side}: {code} {reason}")
            }
            _ => self.style(
                &format!(
                    "Error in WebSocket connection to {}: WebSocket Error: {}",
                    server_address(&flow.server_conn),
                    close_error(websocket, &reason)
                ),
                Some(RED),
                false,
            ),
        };
        vec![line]
    }
}

/// The close code by its wsproto `CloseReason` name, as mitmproxy prints it.
fn close_error(websocket: &WebSocketData, reason: &str) -> String {
    let code = websocket.close_code.unwrap_or_default();
    let name = match code {
        1000 => "NORMAL_CLOSURE",
        1001 => "GOING_AWAY",
        1002 => "PROTOCOL_ERROR",
        1003 => "UNSUPPORTED_DATA",
        1005 => "NO_STATUS_RCVD",
        1006 => "ABNORMAL_CLOSURE",
        1007 => "INVALID_FRAME_PAYLOAD_DATA",
        1008 => "POLICY_VIOLATION",
        1009 => "MESSAGE_TOO_BIG",
        1010 => "MANDATORY_EXT",
        1011 => "INTERNAL_ERROR",
        1012 => "SERVICE_RESTART",
        1013 => "TRY_AGAIN_LATER",
        1014 => "BAD_GATEWAY",
        1015 => "TLS_HANDSHAKE_FAILED",
        _ => "",
    };
    let mut error = match name {
        "" => format!("UNKNOWN_ERROR={code}"),
        name => name.to_owned(),
    };
    if !reason.is_empty() {
        error.push_str(&format!(" (reason: {reason})"));
    }
    error
}

#[cfg(test)]
mod tests {
    use mitmora_model::{MessageKind, WebSocketMessage};

    use super::super::tests::{dump, flow};
    use super::*;

    fn websocket_flow(websocket: WebSocketData) -> HttpFlow {
        let mut flow = flow(None);
        flow.server_conn.address = Some(("mitmora.com".into(), 80));
        flow.websocket = Some(websocket);
        flow
    }

    #[test]
    fn messages_show_their_direction_and_content_at_detail_three() {
        let message = WebSocketMessage::new(MessageKind::Text, false, "hi there".into(), 0.0);
        let flow = websocket_flow(WebSocketData {
            messages: [message].into_iter().collect(),
            ..WebSocketData::default()
        });
        assert_eq!(
            dump(3).format_websocket_message(&flow),
            [
                "127.0.0.1:59519 <- WebSocket text message <- mitmora.com:80/",
                "    hi there"
            ]
        );
        assert_eq!(dump(1).format_websocket_message(&flow).len(), 1);
    }

    #[test]
    fn normal_closes_name_the_side_and_others_are_errors() {
        let closed = |code, reason: &str| WebSocketData {
            close_code: Some(code),
            close_reason: Some(reason.into()),
            closed_by_client: Some(true),
            ..WebSocketData::default()
        };
        let lines = dump(1).format_websocket_end(&websocket_flow(closed(1000, "bye")));
        assert_eq!(lines, ["WebSocket connection closed by client: 1000 bye"]);
        let lines = dump(1).format_websocket_end(&websocket_flow(closed(1006, "")));
        assert_eq!(
            lines,
            ["Error in WebSocket connection to mitmora.com:80: WebSocket Error: ABNORMAL_CLOSURE"]
        );
        let error = close_error(&closed(4000, "x"), "x");
        assert_eq!(error, "UNKNOWN_ERROR=4000 (reason: x)");
    }
}
