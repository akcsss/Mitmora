//! TCP lines of the console dump, ported from mitmproxy `addons/dumper.py`
//! (`_proto_message`, `_proto_error`; v12.2.3, MIT).

use mitmora_model::{TcpFlow, format_address};

use super::{ConsoleDump, RED, push_content, server_address};

impl ConsoleDump {
    /// Formats the newest message of `flow`.
    pub fn format_tcp_message(&self, flow: &TcpFlow) -> Vec<String> {
        let Some(message) = flow.messages.last() else {
            return Vec::new();
        };
        let direction = if message.from_client { "->" } else { "<-" };
        let mut lines = vec![format!(
            "{} {direction} tcp {direction} {}",
            format_address(&flow.client_conn.peername),
            server_address(&flow.server_conn),
        )];
        if self.options.flow_detail >= 3 {
            push_content(&mut lines, &message.content);
        }
        lines
    }

    /// Formats the error that ended `flow`.
    pub fn format_tcp_error(&self, flow: &TcpFlow) -> Vec<String> {
        let Some(error) = &flow.error else {
            return Vec::new();
        };
        let line = format!(
            "Error in TCP connection to {}: {}",
            server_address(&flow.server_conn),
            error.msg
        );
        vec![self.style(&line, Some(RED), false)]
    }
}

#[cfg(test)]
mod tests {
    use mitmora_model::{FlowError, TcpMessage};

    use super::super::tests::{dump, flow};
    use super::*;

    fn tcp_flow() -> TcpFlow {
        let http = flow(None);
        let mut flow = TcpFlow::new(http.client_conn, http.server_conn, 0.0);
        flow.server_conn.address = Some(("mitmora.com".into(), 25));
        flow
    }

    #[test]
    fn messages_show_their_direction_and_content_at_detail_three() {
        let mut flow = tcp_flow();
        flow.messages.push(TcpMessage {
            from_client: true,
            content: "EHLO x".into(),
            timestamp: 0.0,
        });
        assert_eq!(
            dump(3).format_tcp_message(&flow),
            ["127.0.0.1:59519 -> tcp -> mitmora.com:25", "    EHLO x"]
        );
        assert_eq!(dump(1).format_tcp_message(&flow).len(), 1);
    }

    #[test]
    fn errors_name_the_server() {
        let mut flow = tcp_flow();
        flow.error = Some(FlowError {
            msg: "connection reset".into(),
            timestamp: 0.0,
        });
        assert_eq!(
            dump(1).format_tcp_error(&flow),
            ["Error in TCP connection to mitmora.com:25: connection reset"]
        );
    }
}
