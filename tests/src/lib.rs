//! Test support for Mitmora's end-to-end tests: local upstream servers and proxy clients.
//!
//! Everything listens on `127.0.0.1:0`; nothing touches the network outside the machine or
//! the system proxy settings.
#![forbid(unsafe_code)]

use std::convert::Infallible;
use std::net::SocketAddr;

use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Request, Response};
use hyper_util::rt::TokioIo;
use mitmora_runtime::{CaSource, Options, RunningProxy, Runtime, RuntimeConfig};
use mitmora_tls::{AltName, CertificateAuthority, LeafSpec, server_config};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;

/// Starts a hyper HTTP/1 server that answers every request with
/// `"<METHOD> <path> <body>"` and an `X-Upstream: hyper` header.
pub async fn spawn_echo_upstream() -> std::io::Result<SocketAddr> {
    spawn_upstream(None, None).await
}

/// Starts a local HTTP server with a fixed, shared response body for throughput tests.
pub async fn spawn_download_upstream(payload: Bytes) -> std::io::Result<SocketAddr> {
    spawn_upstream(None, Some(payload)).await
}

/// Like [`spawn_echo_upstream`], over TLS with a certificate for `localhost` issued by
/// `authority`.
pub async fn spawn_echo_upstream_tls(
    authority: &CertificateAuthority,
) -> Result<SocketAddr, Box<dyn std::error::Error>> {
    let spec = LeafSpec {
        common_name: Some("localhost".to_owned()),
        alt_names: vec![AltName::from_host("localhost")],
        organization: None,
    };
    let config = server_config(authority.issue(&spec)?, Some(b"http/1.1".to_vec()))?;
    Ok(spawn_upstream(Some(TlsAcceptor::from(config)), None).await?)
}

async fn spawn_upstream(
    tls: Option<TlsAcceptor>,
    payload: Option<Bytes>,
) -> std::io::Result<SocketAddr> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let address = listener.local_addr()?;
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let tls = tls.clone();
            let payload = payload.clone();
            tokio::spawn(async move {
                match tls {
                    None => serve(stream, payload).await,
                    Some(tls) => {
                        if let Ok(stream) = tls.accept(stream).await {
                            serve(stream, payload).await;
                        }
                    }
                }
            });
        }
    });
    Ok(address)
}

async fn serve(
    stream: impl AsyncRead + AsyncWrite + Unpin + Send + 'static,
    payload: Option<Bytes>,
) {
    // Connection errors only mean the client went away.
    let _ = http1::Builder::new()
        .serve_connection(
            TokioIo::new(stream),
            service_fn(move |request| {
                let payload = payload.clone();
                async move {
                    match payload {
                        Some(payload) => Ok(Response::new(Full::new(payload))),
                        None => echo(request).await,
                    }
                }
            }),
        )
        .await;
}

async fn echo(request: Request<Incoming>) -> Result<Response<Full<Bytes>>, Infallible> {
    let method = request.method().to_string();
    let path = request
        .uri()
        .path_and_query()
        .map(ToString::to_string)
        .unwrap_or_default();
    let body = match request.into_body().collect().await {
        Ok(collected) => collected.to_bytes(),
        Err(_) => Bytes::new(),
    };
    let text = format!("{method} {path} {}", String::from_utf8_lossy(&body));
    let mut response = Response::new(Full::new(Bytes::from(text)));
    response.headers_mut().insert(
        "x-upstream",
        hyper::header::HeaderValue::from_static("hyper"),
    );
    Ok(response)
}

/// Builds a runtime listening on an ephemeral loopback port, without console output and with
/// a throwaway CA, and starts its proxy.
pub async fn start_runtime() -> Result<(Runtime, RunningProxy), mitmora_runtime::Error> {
    start_runtime_with(Options::default(), CaSource::Ephemeral).await
}

/// Like [`start_runtime`], with the given options (the listen address is overridden) and CA.
pub async fn start_runtime_with(
    options: Options,
    ca: CaSource,
) -> Result<(Runtime, RunningProxy), mitmora_runtime::Error> {
    let options = Options {
        listen_host: "127.0.0.1".into(),
        listen_port: Some(0),
        ..options
    };
    let runtime = Runtime::build(RuntimeConfig {
        options,
        ca,
        ..RuntimeConfig::default()
    })?;
    let proxy = runtime.start().await?;
    Ok((runtime, proxy))
}
