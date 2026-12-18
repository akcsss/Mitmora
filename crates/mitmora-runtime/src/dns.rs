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

/// Answers a standard query for one of `hosts` with [`mitmora_proxy::VIRTUAL_HOST_IP`], so
/// a tunneled client reaches proxy-local pages without public DNS (`.local` names, offline).
/// Other record types for those hosts get an empty answer; `None` for any other query,
/// including other classes than `IN`. The answer carries no EDNS OPT record, which tells an
/// EDNS client the responder does not speak EDNS (RFC 6891 §7); that is enough for one A record.
pub(crate) fn virtual_host_answer(packet: &[u8], hosts: &[String]) -> Option<Vec<u8>> {
    use hickory_proto::op::OpCode;
    use hickory_proto::rr::{DNSClass, RData, Record, RecordType};

    let query = Message::from_vec(packet).ok()?;
    let [question] = &query.queries[..] else {
        return None;
    };
    if query.metadata.message_type != MessageType::Query || query.metadata.op_code != OpCode::Query
    {
        return None;
    }
    if question.query_class() != DNSClass::IN {
        return None;
    }
    let name = question.name().to_ascii();
    let name = name.trim_end_matches('.');
    if !hosts.iter().any(|host| host.eq_ignore_ascii_case(name)) {
        return None;
    }
    let mut response = Message::response(query.metadata.id, OpCode::Query);
    response.metadata.authoritative = true;
    response.metadata.recursion_desired = query.metadata.recursion_desired;
    response.metadata.recursion_available = true;
    response.metadata.checking_disabled = query.metadata.checking_disabled;
    response.add_query(question.clone());
    if question.query_type() == RecordType::A
        && let std::net::IpAddr::V4(ip) = mitmora_proxy::VIRTUAL_HOST_IP
    {
        response.add_answer(Record::from_rdata(
            question.name().clone(),
            60,
            RData::A(ip.into()),
        ));
    }
    response.to_vec().ok()
}

#[cfg(test)]
mod tests {
    use hickory_proto::op::{Message, MessageType, OpCode, Query, ResponseCode};
    use hickory_proto::rr::{DNSClass, Name, RecordType};

    use super::virtual_host_answer;

    fn hosts() -> Vec<String> {
        vec!["c.mitmora.com".into()]
    }

    fn query(name: &str, kind: RecordType, class: DNSClass) -> Message {
        let mut query = Query::query(Name::from_ascii(name).unwrap(), kind);
        query.set_query_class(class);
        let mut message = Message::query();
        message.metadata.id = 77;
        message.metadata.recursion_desired = true;
        message.metadata.checking_disabled = true;
        message.add_query(query);
        message
    }

    #[test]
    fn answers_in_class_a_queries_with_the_virtual_host_and_echoes_the_header() {
        let packet = query("C.Mitmora.com.", RecordType::A, DNSClass::IN);
        let answer = virtual_host_answer(&packet.to_vec().unwrap(), &hosts()).unwrap();
        let answer = Message::from_vec(&answer).unwrap();
        let meta = &answer.metadata;
        assert_eq!(meta.id, 77);
        assert_eq!(meta.message_type, MessageType::Response);
        assert_eq!(meta.op_code, OpCode::Query);
        assert_eq!(meta.response_code, ResponseCode::NoError);
        assert!(meta.authoritative && meta.recursion_desired && meta.recursion_available);
        assert!(meta.checking_disabled);
        assert_eq!(answer.queries, packet.queries);
        let data: Vec<_> = answer.answers.iter().map(|r| r.data.to_string()).collect();
        assert_eq!(data, ["198.18.0.1"]);
    }

    #[test]
    fn leaves_other_names_classes_responses_and_garbage_to_the_real_resolver() {
        let other = query("mitmora.com.", RecordType::A, DNSClass::IN);
        let chaos = query("c.mitmora.com.", RecordType::A, DNSClass::CH);
        let mut response = query("c.mitmora.com.", RecordType::A, DNSClass::IN);
        response.metadata.message_type = MessageType::Response;
        for message in [other, chaos, response] {
            assert!(virtual_host_answer(&message.to_vec().unwrap(), &hosts()).is_none());
        }
        assert!(virtual_host_answer(&[0, 1, 2], &hosts()).is_none());
        assert!(virtual_host_answer(&[], &hosts()).is_none());
    }
}
