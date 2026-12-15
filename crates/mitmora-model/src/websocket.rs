//! WebSocket messages exchanged after an HTTP upgrade.
//!
//! Behaviour ported from mitmproxy `websocket.py` (v12.2.3, MIT).

use bytes::Bytes;

use crate::message_log::{LoggedMessage, MessageLog};

/// The kind of a WebSocket data message (RFC 6455 opcodes 1 and 2).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum MessageKind {
    /// UTF-8 text.
    Text,
    /// Arbitrary bytes.
    Binary,
}

impl MessageKind {
    /// Lowercase name, as mitmproxy prints it (`text`, `binary`).
    pub fn name(self) -> &'static str {
        match self {
            MessageKind::Text => "text",
            MessageKind::Binary => "binary",
        }
    }
}

/// A complete WebSocket message, reassembled from its fragments.
///
/// Contents are kept as bytes even for text messages, so modifying a message can never
/// fail; [`WebSocketMessage::text`] decodes on demand.
#[derive(Clone, Debug, PartialEq)]
pub struct WebSocketMessage {
    /// Text or binary.
    pub kind: MessageKind,
    /// Whether the client sent the message.
    pub from_client: bool,
    /// The (decompressed) payload.
    pub content: Bytes,
    /// When the message was received or created (seconds since the Unix epoch).
    pub timestamp: f64,
    /// Set by an addon to keep the message from being forwarded.
    pub dropped: bool,
    /// Whether the message was injected instead of received from a peer.
    pub injected: bool,
}

impl WebSocketMessage {
    /// A message received from a peer.
    pub fn new(kind: MessageKind, from_client: bool, content: Bytes, timestamp: f64) -> Self {
        Self {
            kind,
            from_client,
            content,
            timestamp,
            dropped: false,
            injected: false,
        }
    }

    /// Whether this is a text message.
    pub fn is_text(&self) -> bool {
        self.kind == MessageKind::Text
    }

    /// The content as text, replacing invalid UTF-8.
    pub fn text(&self) -> std::borrow::Cow<'_, str> {
        String::from_utf8_lossy(&self.content)
    }

    /// Prevents the message from being forwarded to the other peer.
    pub fn drop_message(&mut self) {
        self.dropped = true;
    }
}

impl LoggedMessage for WebSocketMessage {
    fn content_len(&self) -> usize {
        self.content.len()
    }
}

/// The WebSocket part of an HTTP flow whose request was upgraded.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct WebSocketData {
    /// Messages in the order they were received.
    pub messages: MessageLog<WebSocketMessage>,
    /// Whether the client initiated the close (unknown while open or after an abort).
    pub closed_by_client: Option<bool>,
    /// The close code (RFC 6455 section 7.4) once closed.
    pub close_code: Option<u16>,
    /// The close reason once closed.
    pub close_reason: Option<String>,
    /// When the connection closed (seconds since the Unix epoch).
    pub timestamp_end: Option<f64>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn messages_decode_text_lossily_and_can_be_dropped() {
        let mut message = WebSocketMessage::new(MessageKind::Text, true, "h\u{e9}".into(), 1.0);
        assert!(message.is_text());
        assert_eq!(message.text(), "h\u{e9}");
        message.content = Bytes::from_static(b"\xff");
        assert_eq!(message.text(), "\u{fffd}");
        message.drop_message();
        assert!(message.dropped && !message.injected);
        assert_eq!(MessageKind::Binary.name(), "binary");
    }
}
