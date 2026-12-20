//! SOCKS5 outbound tunnels. Local DNS and the full handshake share one deadline.

use std::io;

use bytes::Buf;
use mitmora_proto::socks5::{
    METHOD_NO_AUTHENTICATION, METHOD_PASSWORD, VERSION, connect_request, parse_reply,
    password_request,
};
use tokio::time::{Instant, timeout_at};

use super::connect_proxy;
use crate::http1::{CONNECT_TIMEOUT, Upstream, resolve_checked};
use crate::mode::{Scheme, ServerSpec};
use crate::server::Context;

pub(super) async fn tunnel(
    context: &Context,
    server: &ServerSpec,
    credentials: Option<&str>,
    address: &(String, u16),
) -> Result<Upstream, String> {
    let deadline = Instant::now() + CONNECT_TIMEOUT;
    let (host, port) = address;
    let host = host.trim_matches(['[', ']']);
    // Remote DNS must never resolve a name locally. Literal IPs still get the loop check.
    let targets = if server.scheme == Scheme::Socks5h && host.parse::<std::net::IpAddr>().is_err() {
        vec![host.to_owned()]
    } else {
        resolve_checked(address, Some(&context.listeners), deadline)
            .await
            .map_err(|err| format!("SOCKS5 local resolution for {server} failed: {err}"))?
            .into_iter()
            .map(|addr| addr.ip().to_string())
            .collect()
    };

    let mut last_error = String::new();
    for target in targets {
        let request = connect_request(&target, *port)
            .map_err(|err| format!("SOCKS5 CONNECT through {server} failed: {err}"))?;
        let mut upstream = timeout_at(deadline, connect_proxy(context, server))
            .await
            .map_err(|_| format!("SOCKS5 connection to {server} timed out"))??;
        timeout_at(deadline, authenticate(&mut upstream, credentials))
            .await
            .map_err(|_| format!("SOCKS5 authentication at {server} timed out"))?
            .map_err(|err| format!("SOCKS5 authentication at {server} failed: {err}"))?;
        match timeout_at(deadline, connect(&mut upstream, &request)).await {
            Ok(Ok(())) => {
                upstream.info.address = Some(address.clone());
                return Ok(upstream);
            }
            // A local name may have both IPv6 and IPv4 addresses. A refused CONNECT
            // consumes the tunnel, so retry the next address on a fresh socket.
            Ok(Err(err)) => last_error = err.to_string(),
            Err(_) => return Err(format!("SOCKS5 CONNECT through {server} timed out")),
        }
    }
    Err(format!(
        "SOCKS5 CONNECT through {server} failed: {last_error}"
    ))
}

async fn authenticate(upstream: &mut Upstream, credentials: Option<&str>) -> io::Result<()> {
    let method = if credentials.is_some() {
        METHOD_PASSWORD
    } else {
        METHOD_NO_AUTHENTICATION
    };
    let reply = exchange(upstream, &[VERSION, 1, method]).await?;
    if reply != [VERSION, method] {
        return Err(io::Error::other(
            "proxy rejected the offered authentication method",
        ));
    }
    if let Some(credentials) = credentials {
        let (user, password) = credentials
            .split_once(':')
            .ok_or_else(|| io::Error::other("expected username:password"))?;
        let request = password_request(user, password).map_err(io::Error::other)?;
        if exchange(upstream, &request).await? != [1, 0] {
            return Err(io::Error::other("proxy rejected username or password"));
        }
    }
    Ok(())
}

async fn send(upstream: &mut Upstream, request: &[u8]) -> io::Result<()> {
    upstream.conn.write(request).await?;
    upstream.conn.flush().await
}

async fn exchange(upstream: &mut Upstream, request: &[u8]) -> io::Result<[u8; 2]> {
    send(upstream, request).await?;
    let conn = &mut upstream.conn;
    while conn.buf.len() < 2 {
        if !conn.fill().await? {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "connection closed before reply",
            ));
        }
    }
    let reply = [conn.buf[0], conn.buf[1]];
    conn.buf.advance(2);
    Ok(reply)
}

async fn connect(upstream: &mut Upstream, request: &[u8]) -> io::Result<()> {
    send(upstream, request).await?;
    let conn = &mut upstream.conn;
    loop {
        if let Some(len) = parse_reply(&conn.buf).map_err(io::Error::other)? {
            conn.buf.advance(len);
            return Ok(());
        }
        if !conn.fill().await? {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "connection closed before reply",
            ));
        }
    }
}
