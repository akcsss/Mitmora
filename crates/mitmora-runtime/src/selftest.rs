//! Built-in self-test (`mitmora selftest`, FR-CLI-005, `docs/PACKAGING.md` §5).
//!
//! Starts an ephemeral loopback proxy and local HTTP server, sends a real request through the
//! proxy, verifies the flow was recorded in memory, checks CA export integrity and inspects
//! read-only OS status without modifying system proxy or trust store.

use std::sync::Arc;
use std::time::Duration;

use mitmora_platform::{DataPaths, NetInfo, SystemNetInfo};
use mitmora_proxy::Options;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

use crate::{CaSource, FlowService, Runtime, RuntimeConfig, SystemService};

/// Result of one individual diagnostic check.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SelftestCheck {
    /// Short identifier (e.g. `"ca"`, `"proxy_roundtrip"`).
    pub name: &'static str,
    /// Whether the check succeeded.
    pub ok: bool,
    /// Human-readable diagnostic summary.
    pub detail: String,
}

/// Complete report returned by [`run_selftest`].
#[derive(Clone, Debug)]
pub struct SelftestReport {
    /// `true` when every required check passed.
    pub passed: bool,
    /// Ordered list of diagnostic checks.
    pub checks: Vec<SelftestCheck>,
}

/// Executes the Mitmora self-test against `ca` (never modifies system proxy or OS trust store).
pub async fn run_selftest(ca: CaSource, data_paths: Option<&DataPaths>) -> SelftestReport {
    let mut checks = Vec::new();

    // 1. Build ephemeral runtime with the configured CA and check PEM/PKCS#12 export.
    let runtime = match Runtime::build(RuntimeConfig {
        options: Options {
            listen_port: Some(0),
            ..Options::default()
        },
        ca,
        cert_trust: mitmora_platform::default_cert_trust(),
        ..RuntimeConfig::default()
    }) {
        Ok(rt) => {
            let p12_ok = rt.ca_certificate_p12().is_ok();
            let trust = rt.cert_trust_status();
            checks.push(SelftestCheck {
                name: "ca",
                ok: p12_ok,
                detail: format!(
                    "CA ready ({} bytes DER, PKCS#12 ok={p12_ok}, trust={trust:?})",
                    rt.ca_certificate_der().len()
                ),
            });
            Arc::new(rt)
        }
        Err(err) => {
            checks.push(SelftestCheck {
                name: "ca",
                ok: false,
                detail: format!("failed to build runtime/CA: {err}"),
            });
            return SelftestReport {
                passed: false,
                checks,
            };
        }
    };

    // 2. Start local upstream + loopback proxy, send a real HTTP request and verify recording.
    let roundtrip = tokio::time::timeout(Duration::from_secs(5), proxy_roundtrip(&runtime)).await;
    match roundtrip {
        Ok(Ok(count)) => checks.push(SelftestCheck {
            name: "proxy_roundtrip",
            ok: count >= 1,
            detail: format!("proxied HTTP request succeeded and recorded {count} flow(s)"),
        }),
        Ok(Err(err)) => checks.push(SelftestCheck {
            name: "proxy_roundtrip",
            ok: false,
            detail: err,
        }),
        Err(_) => checks.push(SelftestCheck {
            name: "proxy_roundtrip",
            ok: false,
            detail: "proxy roundtrip timed out after 5s".into(),
        }),
    }

    // 3. Report data layout & LAN addresses (informational, always succeeds).
    let lan: Vec<String> = SystemNetInfo
        .lan_ipv4_addresses()
        .into_iter()
        .map(|ip| ip.to_string())
        .collect();
    let mode_str =
        data_paths.map_or_else(|| "ephemeral".to_owned(), |p| p.root.display().to_string());
    let cert_trust_status = runtime.cert_trust_status();
    checks.push(SelftestCheck {
        name: "environment",
        ok: true,
        detail: format!(
            "data={mode_str}, lan_ipv4=[{}], cert_trust={cert_trust_status:?}",
            lan.join(", "),
        ),
    });

    let passed = checks.iter().all(|c| c.ok);
    SelftestReport { passed, checks }
}

async fn proxy_roundtrip(runtime: &Arc<Runtime>) -> Result<usize, String> {
    let upstream = TcpListener::bind("127.0.0.1:0")
        .await
        .map_err(|e| format!("bind upstream: {e}"))?;
    let upstream_addr = upstream
        .local_addr()
        .map_err(|e| format!("upstream addr: {e}"))?;
    let upstream_task = tokio::spawn(async move {
        if let Ok((mut sock, _)) = upstream.accept().await {
            let mut buf = [0u8; 1024];
            let _ = sock.read(&mut buf).await;
            let _ = sock
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
                .await;
        }
    });

    let proxy = runtime
        .start()
        .await
        .map_err(|e| format!("start proxy: {e}"))?;
    let proxy_addr = proxy.local_addr();

    let mut client = TcpStream::connect(proxy_addr)
        .await
        .map_err(|e| format!("connect proxy: {e}"))?;
    let req = format!(
        "GET http://{upstream_addr}/selftest HTTP/1.1\r\nHost: {upstream_addr}\r\nConnection: close\r\n\r\n"
    );
    client
        .write_all(req.as_bytes())
        .await
        .map_err(|e| format!("write proxy: {e}"))?;
    let mut resp = Vec::new();
    client
        .read_to_end(&mut resp)
        .await
        .map_err(|e| format!("read proxy: {e}"))?;

    proxy.shutdown().await;
    upstream_task.abort();

    let text = String::from_utf8_lossy(&resp);
    if !text.contains("200 OK") || !text.ends_with("ok") {
        return Err(format!("unexpected proxy response: {text:?}"));
    }
    runtime
        .count(None)
        .map_err(|e| format!("count recorded flows: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn selftest_passes_end_to_end_without_touching_host_os() {
        let report = run_selftest(CaSource::Ephemeral, None).await;
        assert!(report.passed, "{:?}", report.checks);
    }
}
