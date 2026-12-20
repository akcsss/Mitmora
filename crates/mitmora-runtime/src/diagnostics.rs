//! Bounded, in-memory transport observations for the device setup page.
//!
//! The observation belongs to the client IP, never the desktop's CA trust state. Only
//! destinations and outcomes are retained. A flow ID links to content in the normal store.

use std::collections::VecDeque;
use std::net::IpAddr;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Instant;

use async_trait::async_trait;
use mitmora_addons::HTTPS_CHECK_PATH;
use mitmora_model::{ClientConn, FlowId, HttpFlow};
use mitmora_proxy::{Addon, TlsFailedData, TunnelEvent};

use crate::local_pages::LocalPages;

const MAX_SOURCES: usize = 32;
const MAX_TARGETS: usize = 64;

/// The last event actually observed for one destination.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConnectionOutcome {
    /// The client requested a tunnel. Nothing inside it has been observed yet.
    Requested,
    /// The client reached the proxy over plain HTTP.
    Http,
    /// A request was received inside an established client TLS connection.
    Https,
    /// The proxy forwarded bytes without inspecting HTTP.
    PassedThrough,
    /// A virtual host was excluded by capture rules and could not be served.
    Excluded,
    /// The client TLS handshake failed. The message does not establish a root cause.
    ClientTlsFailed(String),
    /// Establishing the upstream tunnel or server TLS connection failed.
    UpstreamFailed(String),
    /// The proxy received the request, but processing it failed.
    RequestFailed,
}

/// A recent destination, independent of the current table filter.
#[derive(Debug, Clone)]
pub struct ConnectionReport {
    /// Host or server name, without the request path.
    pub host: String,
    /// Target port.
    pub port: u16,
    /// Last known status.
    pub outcome: ConnectionOutcome,
    /// Stored request if one was received. It may have since expired.
    pub flow: Option<FlowId>,
    /// When this status was observed in the current session.
    pub observed: Instant,
}

/// A snapshot for one source IP. Several devices may share an address.
#[derive(Debug, Clone)]
pub struct DeviceReport {
    /// Client IP as seen by the proxy.
    pub source: IpAddr,
    /// The browser test is independent of traffic from other applications.
    pub probe: Option<ConnectionReport>,
    /// Most recent destination first, excluding the certificate page.
    pub targets: VecDeque<ConnectionReport>,
}

/// Collects only real proxy events. Imports and replays do not establish client trust.
pub(crate) struct DeviceLog {
    pages: LocalPages,
    reports: Mutex<VecDeque<Arc<DeviceReport>>>,
}

impl DeviceLog {
    pub(crate) fn new(pages: LocalPages) -> Self {
        Self {
            pages,
            reports: Mutex::default(),
        }
    }

    fn record(
        &self,
        client: &ClientConn,
        host: &str,
        port: u16,
        outcome: ConnectionOutcome,
        flow: Option<FlowId>,
    ) {
        let onboarding = self.pages.serves(host);
        let source = client.peername.ip().to_canonical();
        let report = ConnectionReport {
            host: host.to_owned(),
            port,
            outcome,
            flow,
            observed: Instant::now(),
        };
        let mut reports = self.reports.lock().unwrap_or_else(PoisonError::into_inner);
        let mut device = reports
            .iter()
            .position(|item| item.source == source)
            .and_then(|index| reports.remove(index))
            .unwrap_or_else(|| {
                Arc::new(DeviceReport {
                    source,
                    probe: None,
                    targets: VecDeque::new(),
                })
            });
        let current = Arc::make_mut(&mut device);
        if onboarding {
            // A preconnect or a separate favicon request is not another HTTPS test.
            if port == 443
                && (current.probe.is_none() || report.outcome != ConnectionOutcome::Requested)
            {
                current.probe = Some(report);
            }
        } else {
            let targets = &mut current.targets;
            if let Some(index) = targets
                .iter()
                .position(|item| item.port == port && host.eq_ignore_ascii_case(&item.host))
            {
                targets.remove(index);
            }
            targets.push_front(report);
            targets.truncate(MAX_TARGETS);
        }
        reports.push_front(device);
        reports.truncate(MAX_SOURCES);
    }

    pub(crate) fn clear(&self) {
        self.reports
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clear();
    }
}

impl crate::Runtime {
    /// Recent live client observations by source IP, most recent first.
    pub fn device_reports(&self) -> Vec<Arc<DeviceReport>> {
        self.devices
            .reports
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .cloned()
            .collect()
    }
}

#[async_trait]
impl Addon for DeviceLog {
    fn name(&self) -> &str {
        "device_diagnostics"
    }

    fn tunnel_event(&self, client: &ClientConn, host: &str, port: u16, event: TunnelEvent<'_>) {
        let outcome = match event {
            TunnelEvent::Requested => ConnectionOutcome::Requested,
            TunnelEvent::PassedThrough => ConnectionOutcome::PassedThrough,
            TunnelEvent::Excluded => ConnectionOutcome::Excluded,
            TunnelEvent::UpstreamFailed(message) => {
                ConnectionOutcome::UpstreamFailed(message.to_owned())
            }
            _ => return,
        };
        self.record(client, host, port, outcome, None);
    }

    async fn tls_failed_client(&self, data: &TlsFailedData) {
        let host = data.sni.as_deref().unwrap_or(&data.host);
        self.record(
            &data.client,
            host,
            data.port,
            ConnectionOutcome::ClientTlsFailed(data.error.clone()),
            None,
        );
    }

    async fn request_headers(&self, flow: &mut HttpFlow) {
        if flow.is_replay.is_some() {
            return;
        }
        let request = &flow.request;
        let onboarding = self.pages.serves(&request.host);
        if !flow.record && !onboarding {
            return;
        }
        let secure = flow
            .client_conn
            .tls
            .as_ref()
            .is_some_and(|tls| tls.timestamp_tls_setup.is_some());
        if onboarding && request.port == 443 {
            let path = request
                .path
                .split(|&byte| byte == b'?')
                .next()
                .unwrap_or_default();
            if !secure || path != HTTPS_CHECK_PATH.as_bytes() || !request.is_method("GET") {
                return;
            }
        }
        let outcome = if secure {
            ConnectionOutcome::Https
        } else {
            ConnectionOutcome::Http
        };
        self.record(
            &flow.client_conn,
            &request.host,
            request.port,
            outcome,
            flow.record.then_some(flow.id),
        );
    }

    async fn error(&self, flow: &mut HttpFlow) {
        if flow.is_replay.is_none()
            && flow.record
            && !flow.is_killed()
            && !self.pages.serves(&flow.request.host)
        {
            self.record(
                &flow.client_conn,
                &flow.request.host,
                flow.request.port,
                ConnectionOutcome::RequestFailed,
                Some(flow.id),
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clients_do_not_share_probe_failures_or_target_history()
    -> Result<(), Box<dyn std::error::Error>> {
        let runtime = crate::Runtime::build(crate::RuntimeConfig::default())?;
        let client = |suffix| {
            ClientConn::new(
                ([192, 0, 2, suffix], 8081).into(),
                ([127, 0, 0, 1], 8080).into(),
                0.0,
            )
        };
        let a = client(1);
        let b = client(2);
        let devices = &runtime.devices;
        devices.tunnel_event(&a, "c.mitmora.com", 443, TunnelEvent::Excluded);
        devices.tunnel_event(&b, "example.org", 443, TunnelEvent::PassedThrough);
        devices.tunnel_event(
            &a,
            "example.org",
            443,
            TunnelEvent::UpstreamFailed("connection refused"),
        );
        let reports = runtime.device_reports();
        assert_eq!(reports.len(), 2);
        assert_eq!(reports[0].source, a.peername.ip());
        assert_eq!(
            reports[0].probe.as_ref().map(|p| &p.outcome),
            Some(&ConnectionOutcome::Excluded)
        );
        assert!(matches!(
            reports[0].targets[0].outcome,
            ConnectionOutcome::UpstreamFailed(_)
        ));
        assert_eq!(reports[1].source, b.peername.ip());
        assert!(reports[1].probe.is_none());
        assert_eq!(
            reports[1].targets[0].outcome,
            ConnectionOutcome::PassedThrough
        );
        Ok(())
    }
}
