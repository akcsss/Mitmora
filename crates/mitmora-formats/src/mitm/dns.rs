//! Converts between mitmproxy DNS message dictionaries and DNS wire packets.

use std::io;

use bytes::Bytes;
use hickory_proto::op::Message;
use hickory_proto::rr::{Name, Record};
use hickory_proto::serialize::binary::{BinEncodable, BinEncoder, NameEncoding};
use mitmora_model::{TcpMessage, TransportFlow};

use super::Common;
use super::tnetstring::{Fields, Map, Value, invalid, map};

pub(super) fn flow_state(flow: &TransportFlow) -> Option<Map> {
    let mut messages = flow.messages.iter();
    let request = messages.next().filter(|message| message.from_client)?;
    let response = messages.next();
    if messages.next().is_some()
        || response.is_some_and(|response| {
            response.from_client || response.content.get(..2) != request.content.get(..2)
        })
    {
        return None;
    }
    let mut state = Common::from_transport(flow).state("dns");
    state.insert("request".into(), packet_state(request).ok()?);
    let response = response.map(packet_state).transpose().ok()?;
    state.insert("response".into(), response.into());
    Some(state)
}

fn packet_state(message: &TcpMessage) -> io::Result<Value> {
    let packet = Message::from_vec(&message.content).map_err(dns_error)?;
    if packet.signature().is_some() {
        return Err(invalid("signed DNS packet requires the original datagrams"));
    }
    let flags = u16::from_be_bytes([message.content[2], message.content[3]]);
    let questions = packet
        .queries
        .iter()
        .map(|question| {
            map([
                ("name", name_state(&question.name)),
                ("type", u16::from(question.query_type).into()),
                ("class_", u16::from(question.query_class).into()),
            ])
            .into()
        })
        .collect::<Vec<Value>>();
    let mut additionals = records_state(&packet.additionals)?;
    if let Some(edns) = packet.edns {
        let mut data = Vec::new();
        edns.options()
            .emit(&mut BinEncoder::new(&mut data))
            .map_err(dns_error)?;
        let ttl = (u32::from(edns.rcode_high()) << 24)
            | (u32::from(edns.version()) << 16)
            | u32::from(u16::from(*edns.flags()));
        additionals.push(resource_state("".into(), 41, edns.max_payload(), ttl, data));
    }
    Ok(map([
        ("id", packet.metadata.id.into()),
        ("query", (flags & 0x8000 == 0).into()),
        ("op_code", ((flags >> 11) & 0xf).into()),
        ("authoritative_answer", (flags & 0x400 != 0).into()),
        ("truncation", (flags & 0x200 != 0).into()),
        ("recursion_desired", (flags & 0x100 != 0).into()),
        ("recursion_available", (flags & 0x80 != 0).into()),
        ("reserved", ((flags >> 4) & 7).into()),
        ("response_code", (flags & 0xf).into()),
        ("questions", questions.into()),
        ("answers", records_state(&packet.answers)?.into()),
        ("authorities", records_state(&packet.authorities)?.into()),
        ("additionals", additionals.into()),
        ("timestamp", message.timestamp.into()),
    ])
    .into())
}

fn name_state(name: &Name) -> Value {
    let mut name = name.to_ascii();
    if name.ends_with('.') {
        name.pop();
    }
    name.into()
}

fn records_state(records: &[Record]) -> io::Result<Vec<Value>> {
    records
        .iter()
        .map(|record| {
            let mut data = Vec::new();
            let mut encoder = BinEncoder::new(&mut data);
            encoder.set_name_encoding(NameEncoding::Uncompressed);
            record.data.emit(&mut encoder).map_err(dns_error)?;
            Ok(resource_state(
                name_state(&record.name),
                u16::from(record.record_type()),
                u16::from(record.dns_class),
                record.ttl,
                data,
            ))
        })
        .collect()
}

fn resource_state(name: Value, kind: u16, class: u16, ttl: u32, data: Vec<u8>) -> Value {
    map([
        ("name", name),
        ("type", kind.into()),
        ("class_", class.into()),
        ("ttl", ttl.into()),
        ("data", Bytes::from(data).into()),
    ])
    .into()
}

pub(super) fn read_messages(flow: &mut TransportFlow, mut state: Map) -> io::Result<()> {
    let (packet, timestamp) = read_packet(state.field("request")?)?;
    flow.messages.push(TcpMessage {
        from_client: true,
        content: packet,
        timestamp: timestamp.unwrap_or(flow.timestamp_created),
    });
    if let Some((packet, timestamp)) = state.optional("response", read_packet)? {
        flow.messages.push(TcpMessage {
            from_client: false,
            content: packet,
            timestamp: timestamp.unwrap_or(flow.timestamp_created),
        });
    }
    Ok(())
}

fn read_packet(value: Value) -> io::Result<(Bytes, Option<f64>)> {
    let mut state = value.map()?;
    let id = state.field("id")?.integer::<u16>()?;
    let flags = (u16::from(!state.field("query")?.boolean()?) << 15)
        | (flag_value(&mut state, "op_code", 15)? << 11)
        | (u16::from(state.field("authoritative_answer")?.boolean()?) << 10)
        | (u16::from(state.field("truncation")?.boolean()?) << 9)
        | (u16::from(state.field("recursion_desired")?.boolean()?) << 8)
        | (u16::from(state.field("recursion_available")?.boolean()?) << 7)
        | (flag_value(&mut state, "reserved", 7)? << 4)
        | flag_value(&mut state, "response_code", 15)?;
    let questions = state.field("questions")?.list()?;
    let answers = state.field("answers")?.list()?;
    let authorities = state.field("authorities")?.list()?;
    let additionals = state.field("additionals")?.list()?;
    let mut packet = Vec::new();
    let mut encoder = BinEncoder::new(&mut packet);
    encoder.set_name_encoding(NameEncoding::Uncompressed);
    for field in [
        id,
        flags,
        wire_size(questions.len())?,
        wire_size(answers.len())?,
        wire_size(authorities.len())?,
        wire_size(additionals.len())?,
    ] {
        encoder.emit_u16(field).map_err(dns_error)?;
    }
    for question in questions {
        emit_entry(&mut encoder, question.map()?, false)?;
    }
    for record in answers.into_iter().chain(authorities).chain(additionals) {
        emit_entry(&mut encoder, record.map()?, true)?;
    }
    Ok((packet.into(), state.optional("timestamp", Value::time)?))
}

fn emit_entry(encoder: &mut BinEncoder<'_>, mut entry: Map, resource: bool) -> io::Result<()> {
    let text = entry.field("name")?.text()?;
    let name = if text.is_empty() {
        Name::root()
    } else {
        text.parse().map_err(dns_error)?
    };
    name.emit(encoder).map_err(dns_error)?;
    encoder
        .emit_u16(entry.field("type")?.integer()?)
        .map_err(dns_error)?;
    encoder
        .emit_u16(entry.field("class_")?.integer()?)
        .map_err(dns_error)?;
    if resource {
        let data = entry.field("data")?.bytes()?;
        encoder
            .emit_u32(entry.field("ttl")?.integer()?)
            .map_err(dns_error)?;
        encoder
            .emit_u16(wire_size(data.len())?)
            .map_err(dns_error)?;
        encoder.emit_vec(&data).map_err(dns_error)?;
    }
    Ok(())
}

fn flag_value(state: &mut Map, key: &str, max: u16) -> io::Result<u16> {
    let value = state.field(key)?.integer()?;
    if value > max {
        return Err(invalid(format!("DNS {key} out of range")));
    }
    Ok(value)
}

fn wire_size(size: usize) -> io::Result<u16> {
    u16::try_from(size).map_err(|_| invalid("DNS entry exceeds wire format limits"))
}

fn dns_error(error: impl std::fmt::Display) -> io::Error {
    invalid(format!("invalid DNS message: {error}"))
}
