//! Connection state used by mitmproxy's `connection.py` (v12.2.3).

use std::io;
use std::net::{IpAddr, SocketAddr, SocketAddrV6};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use bytes::Bytes;
use mitmora_model::{ClientConn, ConnectionId, ServerConn, TlsInfo};

use super::tnetstring::{Fields, Map, Value, invalid, map};

pub(super) fn client_state(conn: &ClientConn, protocol: &str) -> Value {
    let mut state = common(conn.id, conn.tls.as_ref(), protocol);
    state.extend(map([
        ("peername", socket(conn.peername)),
        ("sockname", socket(conn.sockname)),
        ("timestamp_start", conn.timestamp_start.into()),
        ("timestamp_end", conn.timestamp_end.into()),
        ("proxy_mode", "regular".into()),
        ("mitmcert", Value::Null),
    ]));
    state.into()
}

pub(super) fn server_state(conn: &ServerConn, protocol: &str) -> Value {
    let mut state = common(conn.id, conn.tls.as_ref(), protocol);
    state.extend(map([
        ("peername", conn.peername.map(socket).into()),
        ("sockname", conn.sockname.map(socket).into()),
        ("timestamp_start", conn.timestamp_start.into()),
        ("timestamp_end", conn.timestamp_end.into()),
        ("timestamp_tcp_setup", conn.timestamp_tcp_setup.into()),
        (
            "address",
            conn.address
                .as_ref()
                .map(|(host, port)| address(host.clone(), *port))
                .into(),
        ),
        ("via", Value::Null),
    ]));
    state.into()
}

fn common(id: ConnectionId, tls: Option<&TlsInfo>, protocol: &str) -> Map {
    let empty = TlsInfo::default();
    let details = tls.unwrap_or(&empty);
    map([
        ("id", id.to_string().into()),
        ("transport_protocol", protocol.into()),
        ("error", Value::Null),
        ("tls", tls.is_some().into()),
        (
            "certificate_list",
            details
                .certificate_list
                .iter()
                .map(|der| pem(der).into())
                .collect::<Vec<Value>>()
                .into(),
        ),
        ("alpn", details.alpn.clone().into()),
        (
            "alpn_offers",
            details
                .alpn_offers
                .iter()
                .cloned()
                .map(Value::from)
                .collect::<Vec<_>>()
                .into(),
        ),
        ("cipher", details.cipher.clone().into()),
        (
            "cipher_list",
            details
                .cipher_list
                .iter()
                .cloned()
                .map(Value::from)
                .collect::<Vec<_>>()
                .into(),
        ),
        ("tls_version", details.tls_version.clone().into()),
        ("sni", details.sni.clone().into()),
        ("timestamp_tls_setup", details.timestamp_tls_setup.into()),
    ])
}

fn address(host: String, port: u16) -> Value {
    vec![host.into(), port.into()].into()
}

fn socket(addr: SocketAddr) -> Value {
    match addr {
        SocketAddr::V4(addr) => address(addr.ip().to_string(), addr.port()),
        SocketAddr::V6(addr) => vec![
            addr.ip().to_string().into(),
            addr.port().into(),
            addr.flowinfo().into(),
            addr.scope_id().into(),
        ]
        .into(),
    }
}

fn read_address(value: Value) -> io::Result<(String, u16)> {
    let [host, port] = value.tuple()?;
    Ok((host.text()?, port.integer()?))
}

fn read_socket(value: Value) -> io::Result<SocketAddr> {
    let mut values = value.list()?.into_iter();
    let mut next = || {
        values
            .next()
            .ok_or_else(|| invalid("incomplete socket address"))
    };
    let host = next()?.text()?;
    let port: u16 = next()?.integer()?;
    let ip: IpAddr = host.parse().map_err(|_| invalid("invalid IP address"))?;
    match (ip, values.len()) {
        (_, 0) => Ok(SocketAddr::new(ip, port)),
        (IpAddr::V6(ip), 2) => {
            let flowinfo = values.next().unwrap_or(Value::Null).integer()?;
            let scope = values.next().unwrap_or(Value::Null).integer()?;
            Ok(SocketAddrV6::new(ip, port, flowinfo, scope).into())
        }
        _ => Err(invalid("invalid socket address")),
    }
}

pub(super) fn read_client(value: Value) -> io::Result<ClientConn> {
    let mut state = value.map()?;
    let mut conn = ClientConn::new(
        read_socket(state.field("peername")?)?,
        read_socket(state.field("sockname")?)?,
        state.field("timestamp_start")?.time()?,
    );
    conn.id = read_id(&mut state)?;
    conn.timestamp_end = state.optional("timestamp_end", Value::time)?;
    conn.tls = read_tls(&mut state)?;
    Ok(conn)
}

pub(super) fn read_server(value: Value) -> io::Result<ServerConn> {
    let mut state = value.map()?;
    let mut conn = ServerConn::new(state.optional("address", read_address)?);
    conn.id = read_id(&mut state)?;
    conn.peername = state.optional("peername", read_socket)?;
    conn.sockname = state.optional("sockname", read_socket)?;
    conn.timestamp_start = state.optional("timestamp_start", Value::time)?;
    conn.timestamp_end = state.optional("timestamp_end", Value::time)?;
    conn.timestamp_tcp_setup = state.optional("timestamp_tcp_setup", Value::time)?;
    conn.tls = read_tls(&mut state)?;
    Ok(conn)
}

fn read_id(state: &mut Map) -> io::Result<ConnectionId> {
    state
        .field("id")?
        .text()?
        .parse()
        .map_err(|_| invalid("invalid connection ID"))
}

fn read_tls(state: &mut Map) -> io::Result<Option<TlsInfo>> {
    if !state.field("tls")?.boolean()? {
        return Ok(None);
    }
    Ok(Some(TlsInfo {
        sni: state.optional("sni", Value::text)?,
        alpn_offers: state
            .field("alpn_offers")?
            .list()?
            .into_iter()
            .map(Value::bytes)
            .collect::<io::Result<_>>()?,
        cipher_list: state
            .field("cipher_list")?
            .list()?
            .into_iter()
            .map(Value::text)
            .collect::<io::Result<_>>()?,
        alpn: state.optional("alpn", Value::bytes)?,
        tls_version: state.optional("tls_version", Value::text)?,
        cipher: state.optional("cipher", Value::text)?,
        certificate_list: state
            .field("certificate_list")?
            .list()?
            .into_iter()
            .map(read_pem)
            .collect::<io::Result<_>>()?,
        timestamp_tls_setup: state.optional("timestamp_tls_setup", Value::time)?,
    }))
}

fn pem(der: &[u8]) -> Bytes {
    let encoded = STANDARD.encode(der);
    let mut pem = b"-----BEGIN CERTIFICATE-----\n".to_vec();
    for line in encoded.as_bytes().chunks(64) {
        pem.extend_from_slice(line);
        pem.push(b'\n');
    }
    pem.extend_from_slice(b"-----END CERTIFICATE-----\n");
    pem.into()
}

fn read_pem(value: Value) -> io::Result<Bytes> {
    let text = value.text()?;
    let data = text
        .trim()
        .strip_prefix("-----BEGIN CERTIFICATE-----")
        .and_then(|text| text.strip_suffix("-----END CERTIFICATE-----"))
        .ok_or_else(|| invalid("invalid certificate PEM"))?;
    let encoded: Vec<_> = data
        .bytes()
        .filter(|byte| !byte.is_ascii_whitespace())
        .collect();
    STANDARD
        .decode(encoded)
        .map(Bytes::from)
        .map_err(|_| invalid("invalid certificate encoding"))
}
