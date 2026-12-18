//! Interoperability checks with a userspace WireGuard peer and local UDP targets.
#![allow(
    clippy::unwrap_used,
    clippy::panic,
    reason = "integration-test packet construction fails by panicking"
)]

use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use base64::{Engine as _, engine::general_purpose::STANDARD};
use boringtun::noise::{Tunn, TunnResult};
use boringtun::x25519::{PublicKey, StaticSecret};
use mitmora_model::Flow;
use mitmora_runtime::{
    DnsAnswer, FlowService, ModeService, PluginService, Runtime, RuntimeConfig, decode_dns,
    dns_message_summary,
};
use tokio::net::UdpSocket;
use tokio::time::timeout;

#[tokio::test]
async fn wireguard_datagrams_reach_the_original_destination_and_are_recorded() {
    timeout(Duration::from_secs(8), async {
        let runtime = Runtime::build(RuntimeConfig::default()).unwrap();
        let spec = "wireguard@127.0.0.1:0";
        let status = runtime.start_mode(spec).await.unwrap();
        let addr = status.listen_addr.unwrap();
        let config = runtime.wireguard_client_config(spec).unwrap();
        assert!(config.contains(&format!("Endpoint = {addr}")));
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        client.connect(addr).await.unwrap();
        let mut tunnel = client_tunnel(&config);
        let mut wire = [0; 4096];
        let mut scratch = [0; 4096];
        let TunnResult::WriteToNetwork(handshake) =
            tunnel.format_handshake_initiation(&mut scratch, false)
        else {
            panic!("WireGuard client could not generate its handshake");
        };
        client.send(handshake).await.unwrap();
        let len = client.recv(&mut wire).await.unwrap();
        if let TunnResult::WriteToNetwork(reply) =
            tunnel.decapsulate(None, &wire[..len], &mut scratch)
        {
            client.send(reply).await.unwrap();
        }

        let upstream = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let packet = udp_packet(upstream.local_addr().unwrap(), b"request");
        let TunnResult::WriteToNetwork(encrypted) = tunnel.encapsulate(&packet, &mut scratch)
        else {
            panic!("WireGuard client did not establish a session");
        };
        client.send(encrypted).await.unwrap();
        let (len, from) = upstream.recv_from(&mut wire).await.unwrap();
        assert_eq!(&wire[..len], b"request");
        upstream.send_to(b"reply", from).await.unwrap();

        loop {
            let len = client.recv(&mut wire).await.unwrap();
            if let TunnResult::WriteToTunnelV4(packet, _) =
                tunnel.decapsulate(None, &wire[..len], &mut scratch)
            {
                let header = usize::from(packet[0] & 0x0f) * 4;
                assert_eq!(&packet[header + 8..], b"reply");
                break;
            }
        }

        runtime.stop_mode(spec).await.unwrap();
        assert!(runtime.wireguard_client_config(spec).is_none());
        let flows = runtime.list(Some("~udp"), 0, 10).unwrap();
        assert_eq!(flows.len(), 1);
        let Flow::Udp(flow) = flows[0].as_ref() else {
            panic!("expected a UDP flow");
        };
        assert_eq!(flow.messages.len(), 2);
        assert!(!flow.live);
        assert_eq!(runtime.count(Some("~tcp")).unwrap(), 0);
        let restarted = runtime.start_mode(spec).await.unwrap();
        assert!(restarted.listen_addr.is_some());
        runtime.stop_all_modes().await;
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn wireguard_resolver_answers_the_certificate_page_locally() {
    use hickory_proto::op::{Message, Query};
    use hickory_proto::rr::{Name, RecordType};

    timeout(Duration::from_secs(8), async {
        let runtime = Runtime::build(RuntimeConfig::default()).unwrap();
        let spec = "wireguard@127.0.0.1:0";
        let status = runtime.start_mode(spec).await.unwrap();
        let config = runtime.wireguard_client_config(spec).unwrap();
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        client.connect(status.listen_addr.unwrap()).await.unwrap();
        let mut tunnel = client_tunnel(&config);
        handshake(&client, &mut tunnel).await;
        let (mut wire, mut scratch) = ([0; 4096], [0; 4096]);

        for (id, name, kind, expected) in [
            (1, "c.mitmora.com.", RecordType::A, Some("198.18.0.1")),
            (2, "MITMORA.local.", RecordType::A, Some("198.18.0.1")),
            (3, "c.mitmora.com.", RecordType::AAAA, None),
        ] {
            let mut query = Message::query();
            query.metadata.id = id;
            query.metadata.recursion_desired = true;
            query.add_query(Query::query(Name::from_ascii(name).unwrap(), kind));
            let packet = udp_packet(([10, 0, 0, 53], 53).into(), &query.to_vec().unwrap());
            let TunnResult::WriteToNetwork(encrypted) = tunnel.encapsulate(&packet, &mut scratch)
            else {
                panic!("WireGuard client did not establish a session");
            };
            client.send(encrypted).await.unwrap();
            let answer = loop {
                let len = client.recv(&mut wire).await.unwrap();
                if let TunnResult::WriteToTunnelV4(packet, _) =
                    tunnel.decapsulate(None, &wire[..len], &mut scratch)
                {
                    let header = usize::from(packet[0] & 0x0f) * 4;
                    break Message::from_vec(&packet[header + 8..]).unwrap();
                }
            };
            assert_eq!(answer.metadata.id, id);
            let data: Vec<_> = answer.answers.iter().map(|r| r.data.to_string()).collect();
            assert_eq!(
                data,
                expected.into_iter().collect::<Vec<_>>(),
                "{name} {kind}"
            );
        }
        // Answered without any DNS server: no upstream socket was ever opened.
        let flows = runtime.list(Some("~dns"), 0, 5).unwrap();
        let [flow] = &flows[..] else {
            panic!("expected one DNS flow, got {}", flows.len());
        };
        let Flow::Dns(flow) = flow.as_ref() else {
            panic!("expected a DNS flow");
        };
        assert_eq!(flow.messages.len(), 6, "each query and answer is recorded");
        assert!(flow.server_conn.peername.is_none());

        // With the certificate page plugin off the names are left to the real resolver.
        let onboarding = mitmora_runtime::ONBOARDING_PLUGIN_ID.parse().unwrap();
        PluginService::set_plugin_enabled(&runtime, &onboarding, false).unwrap();
        let mut query = Message::query();
        query.metadata.id = 9;
        query.add_query(Query::query(
            Name::from_ascii("mitmora.local.").unwrap(),
            RecordType::A,
        ));
        let packet = udp_packet(([10, 0, 0, 53], 53).into(), &query.to_vec().unwrap());
        let TunnResult::WriteToNetwork(encrypted) = tunnel.encapsulate(&packet, &mut scratch)
        else {
            panic!("WireGuard session lost");
        };
        client.send(encrypted).await.unwrap();
        let reply = timeout(Duration::from_secs(2), async {
            loop {
                let len = client.recv(&mut wire).await.unwrap();
                if let TunnResult::WriteToTunnelV4(packet, _) =
                    tunnel.decapsulate(None, &wire[..len], &mut scratch)
                {
                    let header = usize::from(packet[0] & 0x0f) * 4;
                    break Message::from_vec(&packet[header + 8..]).unwrap();
                }
            }
        })
        .await;
        // The system resolver may answer NXDOMAIN or not at all; never the virtual host.
        if let Ok(reply) = reply {
            assert!(
                reply
                    .answers
                    .iter()
                    .all(|r| r.data.to_string() != "198.18.0.1")
            );
        }
        runtime.stop_all_modes().await;
    })
    .await
    .unwrap();
}

async fn handshake(client: &UdpSocket, tunnel: &mut Tunn) {
    let (mut wire, mut scratch) = ([0; 4096], [0; 4096]);
    let TunnResult::WriteToNetwork(handshake) =
        tunnel.format_handshake_initiation(&mut scratch, false)
    else {
        panic!("WireGuard client could not generate its handshake");
    };
    client.send(handshake).await.unwrap();
    let len = client.recv(&mut wire).await.unwrap();
    if let TunnResult::WriteToNetwork(reply) = tunnel.decapsulate(None, &wire[..len], &mut scratch)
    {
        client.send(reply).await.unwrap();
    }
}

#[test]
fn dns_preview_decodes_question_and_type() {
    let query = [
        0, 1, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 4, b't', b'e', b's', b't', 7, b'i', b'n', b'v', b'a',
        b'l', b'i', b'd', 0, 0, 1, 0, 1,
    ];
    assert_eq!(
        dns_message_summary(&query).as_deref(),
        Some("test.invalid. A")
    );
    assert!(dns_message_summary(&query[..12]).is_none());
}

#[test]
fn dns_responses_decode_their_answers() {
    use hickory_proto::op::{Message, OpCode, Query};
    use hickory_proto::rr::{Name, RData, Record, RecordType, rdata::A};

    let name = Name::from_ascii("mitmora.com.").unwrap();
    let mut message = Message::response(7, OpCode::Query);
    message.add_query(Query::query(name.clone(), RecordType::A));
    message.add_answer(Record::from_rdata(
        name,
        300,
        RData::A(A::new(192, 0, 2, 7)),
    ));
    let packet = decode_dns(&message.to_vec().unwrap()).unwrap();

    assert_eq!(packet.summary(), "mitmora.com. A · No Error");
    assert_eq!(packet.response_code.as_deref(), Some("No Error"));
    assert_eq!(
        packet.answers,
        [DnsAnswer {
            name: "mitmora.com.".into(),
            record_type: "A".into(),
            ttl: 300,
            data: "192.0.2.7".into(),
        }]
    );
}

#[tokio::test]
async fn reverse_dns_relays_datagrams_and_only_matches_the_dns_filter() {
    timeout(Duration::from_secs(5), async {
        let runtime = Runtime::build(RuntimeConfig::default()).unwrap();
        let upstream = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let spec = format!(
            "reverse:dns://{}@127.0.0.1:0",
            upstream.local_addr().unwrap()
        );
        let status = runtime.start_mode(&spec).await.unwrap();
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        client.connect(status.listen_addr.unwrap()).await.unwrap();
        let query = [0, 1, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 1];
        client.send(&query).await.unwrap();
        let mut bytes = [0; 256];
        let (len, peer) = upstream.recv_from(&mut bytes).await.unwrap();
        assert_eq!(&bytes[..len], query);
        bytes[2] |= 0x80;
        upstream.send_to(&bytes[..len], peer).await.unwrap();
        let len = client.recv(&mut bytes).await.unwrap();
        assert_eq!(len, query.len());
        assert_eq!(bytes[2], 0x81);

        runtime.stop_all_modes().await;
        assert_eq!(runtime.count(Some("~udp")).unwrap(), 0);
        let flows = runtime.list(Some("~dns"), 0, 5).unwrap();
        let [flow] = &flows[..] else {
            panic!("expected one DNS flow");
        };
        let Flow::Dns(flow) = flow.as_ref() else {
            panic!("expected DNS transport");
        };
        assert_eq!(flow.messages.len(), 2);
        assert!(!flow.live);
    })
    .await
    .unwrap();
}

fn client_tunnel(config: &str) -> Tunn {
    let key = |prefix| {
        let encoded = config
            .lines()
            .find_map(|line| line.strip_prefix(prefix))
            .unwrap();
        <[u8; 32]>::try_from(STANDARD.decode(encoded).unwrap()).unwrap()
    };
    Tunn::new(
        StaticSecret::from(key("PrivateKey = ")),
        PublicKey::from(key("PublicKey = ")),
        None,
        None,
        1,
        None,
    )
}

fn udp_packet(destination: SocketAddr, payload: &[u8]) -> Vec<u8> {
    let IpAddr::V4(ip) = destination.ip() else {
        panic!("WireGuard test target must be IPv4");
    };
    let len = (28 + payload.len()) as u16;
    let mut packet = vec![0; usize::from(len)];
    packet[0] = 0x45;
    packet[2..4].copy_from_slice(&len.to_be_bytes());
    packet[8] = 64;
    packet[9] = 17;
    packet[12..16].copy_from_slice(&[10, 0, 0, 1]);
    packet[16..20].copy_from_slice(&ip.octets());

    let mut sum: u32 = packet[..20]
        .as_chunks::<2>()
        .0
        .iter()
        .map(|word| u32::from(u16::from_be_bytes(*word)))
        .sum();
    while sum >> 16 != 0 {
        sum = (sum >> 16) + (sum & 0xffff);
    }
    packet[10..12].copy_from_slice(&(!(sum as u16)).to_be_bytes());
    packet[20..22].copy_from_slice(&49152u16.to_be_bytes());
    packet[22..24].copy_from_slice(&destination.port().to_be_bytes());
    packet[24..26].copy_from_slice(&(len - 20).to_be_bytes());
    packet[28..].copy_from_slice(payload);
    packet
}
