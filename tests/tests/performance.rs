//! Opt-in release-mode measurements on local HTTP/1 sockets.

use std::io::Write as _;
use std::net::SocketAddr;
use std::time::{Duration, Instant};

use bytes::Bytes;
use mitmora_runtime::{CaSource, Options};
use mitmora_tests::{spawn_download_upstream, spawn_echo_upstream, start_runtime_with};
use reqwest::{Client, Proxy};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinSet;

#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
#[ignore = "opt-in performance benchmark"]
async fn performance_loopback_http() -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let upstream = spawn_echo_upstream().await?;
    let options = Options {
        stream_large_bodies: Some(64 * 1024),
        ..Options::default()
    };
    let (_runtime, proxy) = start_runtime_with(options, CaSource::Ephemeral).await?;
    let via = Client::builder()
        .http1_only()
        .timeout(Duration::from_secs(30))
        .proxy(Proxy::http(format!("http://{}", proxy.local_addr()))?)
        .build()?;
    let direct = Client::builder()
        .http1_only()
        .timeout(Duration::from_secs(30))
        .no_proxy()
        .build()?;
    let url = format!("http://{upstream}/m10");
    for _ in 0..100 {
        small(&direct, &url).await?;
        small(&via, &url).await?;
    }

    let mut overhead = Vec::with_capacity(1_500);
    for index in 0..1_500 {
        let (direct, proxied) = if index % 2 == 0 {
            (small(&direct, &url).await?, small(&via, &url).await?)
        } else {
            let proxied = small(&via, &url).await?;
            (small(&direct, &url).await?, proxied)
        };
        overhead.push((proxied.as_secs_f64() - direct.as_secs_f64()) * 1_000.0);
    }
    overhead.sort_by(f64::total_cmp);
    writeln!(
        std::io::stdout(),
        "HTTP overhead ms p50={:.3} p99={:.3} (n={})",
        overhead[749],
        overhead[1_484],
        overhead.len()
    )?;

    // Every proxied byte crosses the loopback stack twice, so the reference for the proxy is
    // an ideal relay (a plain byte copy between two sockets), not the direct download.
    const PAYLOAD: usize = 128 * 1024 * 1024;
    const ROUNDS: usize = 9;
    let mib = (PAYLOAD / (1024 * 1024)) as f64;
    let download_host = spawn_download_upstream(Bytes::from(vec![b'x'; PAYLOAD])).await?;
    let relay_host = spawn_relay(download_host).await?;
    let direct_url = format!("http://{download_host}/download");
    let relay_url = format!("http://{relay_host}/download");
    for (client, url) in [
        (&direct, &direct_url),
        (&direct, &relay_url),
        (&via, &direct_url),
    ] {
        download(client, url, PAYLOAD).await?;
    }
    let (mut ratios, mut direct_rates, mut relay_rates, mut proxy_rates) =
        (Vec::new(), Vec::new(), Vec::new(), Vec::new());
    for index in 0..ROUNDS {
        direct_rates.push(mib / download(&direct, &direct_url, PAYLOAD).await?.as_secs_f64());
        let (relay_time, proxy_time) = if index % 2 == 0 {
            let relay = download(&direct, &relay_url, PAYLOAD).await?;
            (relay, download(&via, &direct_url, PAYLOAD).await?)
        } else {
            let proxy = download(&via, &direct_url, PAYLOAD).await?;
            (download(&direct, &relay_url, PAYLOAD).await?, proxy)
        };
        relay_rates.push(mib / relay_time.as_secs_f64());
        proxy_rates.push(mib / proxy_time.as_secs_f64());
        ratios.push(relay_time.as_secs_f64() / proxy_time.as_secs_f64() * 100.0);
    }
    for values in [
        &mut ratios,
        &mut direct_rates,
        &mut relay_rates,
        &mut proxy_rates,
    ] {
        values.sort_by(f64::total_cmp);
    }
    let mid = ROUNDS / 2;
    writeln!(
        std::io::stdout(),
        "Streaming MiB/s median direct={:.1} relay={:.1} via={:.1}; via/relay={:.1}% \
         ({ROUNDS} × {mib} MiB; range {:.1}–{:.1}%)",
        direct_rates[mid],
        relay_rates[mid],
        proxy_rates[mid],
        ratios[mid],
        ratios[0],
        ratios[ROUNDS - 1]
    )?;
    let routes = (proxy.local_addr(), upstream);
    let completed = tokio::time::timeout(Duration::from_secs(45), concurrent(routes)).await??;
    writeln!(
        std::io::stdout(),
        "Concurrent TCP connections completed={completed}"
    )?;
    proxy.shutdown().await;
    Ok(())
}

/// A plain TCP relay to `target`: the throughput ceiling of any user-space proxy.
async fn spawn_relay(target: SocketAddr) -> std::io::Result<SocketAddr> {
    const BUFFER: usize = 512 * 1024;
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let address = listener.local_addr()?;
    tokio::spawn(async move {
        while let Ok((mut client, _)) = listener.accept().await {
            tokio::spawn(async move {
                if let Ok(mut server) = TcpStream::connect(target).await {
                    let copy = tokio::io::copy_bidirectional_with_sizes(
                        &mut client,
                        &mut server,
                        BUFFER,
                        BUFFER,
                    );
                    drop(copy.await);
                }
            });
        }
    });
    Ok(address)
}

async fn small(client: &Client, url: &str) -> reqwest::Result<Duration> {
    let start = Instant::now();
    client
        .get(url)
        .send()
        .await?
        .error_for_status()?
        .bytes()
        .await?;
    Ok(start.elapsed())
}

async fn download(client: &Client, url: &str, expected: usize) -> Result<Duration, std::io::Error> {
    let start = Instant::now();
    let mut response = client
        .get(url)
        .send()
        .await
        .and_then(reqwest::Response::error_for_status)
        .map_err(std::io::Error::other)?;
    let mut received = 0;
    while let Some(chunk) = response.chunk().await.map_err(std::io::Error::other)? {
        received += chunk.len();
    }
    if received != expected {
        return Err(std::io::Error::other(format!(
            "downloaded {received} of {expected} bytes"
        )));
    }
    Ok(start.elapsed())
}

async fn concurrent((proxy, upstream): (SocketAddr, SocketAddr)) -> std::io::Result<usize> {
    const CONNECTIONS: usize = 2_000;
    let mut connecting = JoinSet::new();
    for _ in 0..CONNECTIONS {
        connecting.spawn(TcpStream::connect(proxy));
    }
    let mut streams = Vec::with_capacity(CONNECTIONS);
    while let Some(stream) = connecting.join_next().await {
        streams.push(stream??);
    }

    let request = format!(
        "GET http://{upstream}/parallel HTTP/1.1\r\nHost: {upstream}\r\nConnection: close\r\n\r\n"
    );
    let request = Bytes::from(request);
    let mut active = JoinSet::new();
    for mut stream in streams {
        let request = request.clone();
        active.spawn(async move {
            stream.write_all(&request).await?;
            let mut response = Vec::new();
            stream.read_to_end(&mut response).await?;
            if !response.starts_with(b"HTTP/1.1 200 ") || !response.ends_with(b"GET /parallel ") {
                return Err(std::io::Error::other("unexpected concurrent response"));
            }
            Ok(())
        });
    }
    let mut completed = 0;
    while let Some(result) = active.join_next().await {
        result??;
        completed += 1;
    }
    Ok(completed)
}
