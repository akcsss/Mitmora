//! Decoding captured DNS packets for display and for agents.

use std::fmt::Write as _;

use hickory_proto::op::{Message, MessageType};
use serde::Serialize;

/// A decoded DNS query or response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DnsPacket {
    /// The first question's name, e.g. `mitmora.com.`.
    pub name: String,
    /// The first question's record type, e.g. `A`.
    pub query_type: String,
    /// The response code (`NoError`, `NXDomain`…); `None` for a query.
    pub response_code: Option<String>,
    /// The answer records of a response.
    pub answers: Vec<DnsAnswer>,
}

/// One answer record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DnsAnswer {
    /// Owner name.
    pub name: String,
    /// Record type, e.g. `CNAME`.
    pub record_type: String,
    /// Time to live in seconds.
    pub ttl: u32,
    /// Record data in presentation format, e.g. an address.
    pub data: String,
}

impl DnsPacket {
    /// One line for lists: question, type and, for a response, the response code.
    pub fn summary(&self) -> String {
        let mut summary = format!("{} {}", self.name, self.query_type);
        if let Some(code) = &self.response_code {
            let _ = write!(summary, " · {code}");
        }
        summary
    }
}

/// Decodes a DNS packet that has at least one question; `None` if it is not one.
pub fn decode_dns(packet: &[u8]) -> Option<DnsPacket> {
    let message = Message::from_vec(packet).ok()?;
    let question = message.queries.first()?;
    let response = message.message_type == MessageType::Response;
    Some(DnsPacket {
        name: question.name().to_string(),
        query_type: question.query_type().to_string(),
        response_code: response.then(|| message.response_code.to_string()),
        answers: message
            .answers
            .iter()
            .map(|record| DnsAnswer {
                name: record.name.to_string(),
                record_type: record.record_type().to_string(),
                ttl: record.ttl,
                data: record.data.to_string(),
            })
            .collect(),
    })
}

/// Decodes the first DNS question and, for responses, the response code for display.
pub fn dns_message_summary(packet: &[u8]) -> Option<String> {
    decode_dns(packet).map(|packet| packet.summary())
}
