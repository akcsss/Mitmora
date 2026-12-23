//! Decoding captured DNS packets for display and for agents.

use std::fmt::Write as _;
use std::net::IpAddr;

use hickory_proto::op::{Message, MessageType, OpCode, ResponseCode};
use hickory_proto::rr::{DNSClass, RData, Record, RecordType};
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

    /// Whether this is a response without a result, such as "no such domain".
    pub fn failed(&self) -> bool {
        let success = ResponseCode::NoError.to_str();
        self.response_code
            .as_deref()
            .is_some_and(|code| code != success)
    }

    /// Everything decoded on one line, for display and search: the summary and the answers.
    pub fn text(&self) -> String {
        let mut text = self.summary();
        for answer in &self.answers {
            let _ = write!(text, "; {} {}", answer.record_type, answer.data);
        }
        text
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
/// `None` for any other query.
pub(crate) fn virtual_host_answer(packet: &[u8], hosts: &[String]) -> Option<Vec<u8>> {
    known_host_answer(packet, |name| {
        let known = hosts.iter().any(|host| host.eq_ignore_ascii_case(name));
        known
            .then_some(mitmora_proxy::VIRTUAL_HOST_IP)
            .into_iter()
            .collect()
    })
}

/// Answers a standard query for a name in `hosts`, the text of a hosts file. `None` for any
/// other query.
pub(crate) fn hosts_file_answer(packet: &[u8], hosts: &str) -> Option<Vec<u8>> {
    known_host_answer(packet, |name| {
        hosts
            .lines()
            .filter_map(|line| {
                let mut words = line.split('#').next()?.split_whitespace();
                let address = words.next()?;
                words
                    .any(|host| host.eq_ignore_ascii_case(name))
                    .then_some(address)
            })
            .filter_map(|address| address.parse().ok())
            .collect()
    })
}

/// Answers a standard query for the addresses of a name if `addresses` has any for it. Other
/// record types for that name get an empty answer; `None` for any other query, including other
/// classes than `IN`.
fn known_host_answer(
    packet: &[u8],
    addresses: impl FnOnce(&str) -> Vec<IpAddr>,
) -> Option<Vec<u8>> {
    let query = Message::from_vec(packet).ok()?;
    if query.metadata.message_type != MessageType::Query {
        return None;
    }
    address_answer(&query, &addresses(&asked_name(&query)?))
}

/// A response that says a name does not exist.
pub(crate) struct UnknownName {
    response: Message,
    /// The name, without the final dot.
    pub(crate) name: String,
}

impl UnknownName {
    /// `None` if `packet` is anything else.
    pub(crate) fn from_response(packet: &[u8]) -> Option<Self> {
        let response = Message::from_vec(packet).ok()?;
        if response.metadata.message_type != MessageType::Response
            || response.metadata.response_code != ResponseCode::NXDomain
        {
            return None;
        }
        let name = asked_name(&response)?;
        Some(Self { response, name })
    }

    /// The response to send instead when the name does have `addresses`.
    pub(crate) fn corrected(&self, addresses: &[IpAddr]) -> Option<Vec<u8>> {
        address_answer(&self.response, addresses)
    }
}

/// The name a standard query, or the response to one, is about: without the final dot, and only
/// in class `IN`.
fn asked_name(message: &Message) -> Option<String> {
    let [question] = &message.queries[..] else {
        return None;
    };
    if message.metadata.op_code != OpCode::Query || question.query_class() != DNSClass::IN {
        return None;
    }
    let name = question.name().to_ascii();
    Some(name.trim_end_matches('.').to_owned())
}

/// The response with `addresses`, except loopback ones: they mean this computer, but the device
/// that asks would connect to itself. `about` is the query or another response to it. `None`
/// without addresses. The response carries no EDNS OPT record, which tells an EDNS client the
/// responder does not speak EDNS (RFC 6891 §7); that is enough for a few addresses.
fn address_answer(about: &Message, addresses: &[IpAddr]) -> Option<Vec<u8>> {
    let question = about.queries.first()?;
    let mut addresses = addresses.iter().filter(|ip| !ip.is_loopback()).peekable();
    addresses.peek()?;
    let mut response = Message::response(about.metadata.id, OpCode::Query);
    response.metadata.authoritative = true;
    response.metadata.recursion_desired = about.metadata.recursion_desired;
    response.metadata.recursion_available = true;
    response.metadata.checking_disabled = about.metadata.checking_disabled;
    response.add_query(question.clone());
    for address in addresses {
        let data = match (question.query_type(), *address) {
            (RecordType::A, IpAddr::V4(ip)) => RData::A(ip.into()),
            (RecordType::AAAA, IpAddr::V6(ip)) => RData::AAAA(ip.into()),
            _ => continue,
        };
        response.add_answer(Record::from_rdata(question.name().clone(), 60, data));
    }
    response.to_vec().ok()
}

#[cfg(test)]
mod tests {
    use hickory_proto::op::Query;
    use hickory_proto::rr::Name;

    use super::*;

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
    fn a_hosts_file_answers_for_its_names() {
        let hosts = "# 127.0.0.1 comment.test\r\n\
            192.0.2.7\tm.mitmora.test  www.mitmora.test # m2.mitmora.test\r\n\
            2001:db8::7 M.mitmora.test\r\n\
            127.0.0.1 local.mitmora.test\r\n\
            not-an-address broken.mitmora.test\r\n";
        let ask = |name: &str, kind| {
            let packet = query(name, kind, DNSClass::IN).to_vec().unwrap();
            let answer = decode_dns(&hosts_file_answer(&packet, hosts)?).unwrap();
            assert_eq!(answer.response_code.as_deref(), Some("No Error"));
            Some(answer.answers.into_iter().map(|a| a.data).collect())
        };
        let known = |addresses: &[&str]| -> Option<Vec<String>> {
            Some(addresses.iter().map(ToString::to_string).collect())
        };
        assert_eq!(ask("m.mitmora.test.", RecordType::A), known(&["192.0.2.7"]));
        assert_eq!(
            ask("M.Mitmora.test.", RecordType::AAAA),
            known(&["2001:db8::7"])
        );
        assert_eq!(
            ask("www.mitmora.test.", RecordType::A),
            known(&["192.0.2.7"])
        );
        // The name exists, so "no such domain" of the DNS server must not contradict it.
        assert_eq!(ask("m.mitmora.test.", RecordType::HTTPS), known(&[]));
        for unknown in [
            "comment.test.",
            "m2.mitmora.test.",
            "mitmora.test.",
            "local.mitmora.test.",
            "broken.mitmora.test.",
        ] {
            assert_eq!(ask(unknown, RecordType::A), None, "{unknown}");
        }
    }

    #[test]
    fn a_name_the_dns_server_does_not_know_gets_the_addresses_known_here() {
        let mut response = query("m.mitmora.test.", RecordType::A, DNSClass::IN);
        response.metadata.message_type = MessageType::Response;
        response.metadata.response_code = ResponseCode::NXDomain;
        let packet = response.to_vec().unwrap();
        assert!(decode_dns(&packet).unwrap().failed());
        let unknown = UnknownName::from_response(&packet).unwrap();
        assert_eq!(unknown.name, "m.mitmora.test");
        assert!(unknown.corrected(&[]).is_none());
        assert!(unknown.corrected(&[[127, 0, 0, 1].into()]).is_none());
        let corrected = unknown.corrected(&[[192, 0, 2, 7].into()]).unwrap();
        assert_eq!(Message::from_vec(&corrected).unwrap().metadata.id, 77);
        let corrected = decode_dns(&corrected).unwrap();
        assert!(!corrected.failed());
        assert_eq!(corrected.answers[0].data, "192.0.2.7");

        response.metadata.response_code = ResponseCode::NoError;
        assert!(UnknownName::from_response(&response.to_vec().unwrap()).is_none());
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
