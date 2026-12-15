use std::net::{IpAddr, SocketAddr};

use mitmproxy::messages::{TransportCommand, TransportEvent, TunnelInfo};
use mitmproxy::packet_sources::{PacketSourceConf, PacketSourceTask};
use tokio::sync::{mpsc, watch};
use tokio::task::JoinHandle;

use crate::{CaptureError, CapturedStream, WireGuardKeys};

/// Metadata about the origin process of a locally captured connection.
#[derive(Debug, Clone)]
pub struct CapturedProcess {
    /// Process identifier, if known.
    pub pid: Option<u32>,
    /// Process image, if known.
    pub name: Option<String>,
}

/// A transparent connection accepted by a packet source.
pub struct CapturedConnection {
    /// Original source address inside the tunnel.
    pub peer: SocketAddr,
    /// Original destination of the intercepted connection.
    pub destination: SocketAddr,
    /// Process information for a local capture, when available.
    pub process: Option<CapturedProcess>,
    /// The captured transport stream or datagram session.
    pub stream: CapturedStream,
}

/// Owns a capture source and accepts the connections it reconstructs.
#[derive(Debug)]
pub struct CaptureServer {
    events: mpsc::Receiver<TransportEvent>,
    commands: mpsc::UnboundedSender<TransportCommand>,
    shutdown: watch::Sender<()>,
    task: JoinHandle<Result<(), CaptureError>>,
    #[cfg(all(windows, target_arch = "x86_64", embedded_redirector))]
    _helper: Option<tempfile::TempDir>,
}

impl CaptureServer {
    /// Binds a raw UDP listener for reverse datagram proxying.
    pub async fn udp(bind: SocketAddr) -> Result<(Self, SocketAddr), CaptureError> {
        Self::start(mitmproxy::packet_sources::udp::UdpConf { listen_addr: bind }).await
    }

    /// Starts a WireGuard listener on one address and reports its actual bind address.
    pub async fn wireguard(
        keys: &WireGuardKeys,
        bind: SocketAddr,
    ) -> Result<(Self, SocketAddr), CaptureError> {
        Self::start(keys.listener(bind)).await
    }

    pub(crate) async fn start<C: PacketSourceConf>(
        config: C,
    ) -> Result<(Self, C::Data), CaptureError> {
        let (events_tx, events) = mpsc::channel(128);
        let (commands, commands_rx) = mpsc::unbounded_channel();
        let (shutdown, shutdown_rx) = mitmproxy::shutdown::channel();
        let mut cancel = shutdown_rx.clone();
        let name = config.name();
        let (task, data) = config
            .build(events_tx, commands_rx, shutdown_rx)
            .await
            .map_err(|err| CaptureError::Source(format!("{name}: {err:#}")))?;
        let task = tokio::spawn(async move {
            tokio::select! {
                result = task.run() => result.map_err(|err| CaptureError::Source(format!("{name}: {err:#}"))),
                _ = cancel.recv() => Ok(()),
            }
        });
        Ok((
            Self {
                events,
                commands,
                shutdown,
                task,
                #[cfg(all(windows, target_arch = "x86_64", embedded_redirector))]
                _helper: None,
            },
            data,
        ))
    }

    #[cfg(all(windows, target_arch = "x86_64", embedded_redirector))]
    pub(crate) fn keep_helper(&mut self, helper: tempfile::TempDir) {
        self._helper = Some(helper);
    }

    /// Accepts the next connection, or returns `None` when the source stops.
    pub async fn accept(&mut self) -> Option<CapturedConnection> {
        let TransportEvent::ConnectionEstablished {
            connection_id,
            src_addr,
            dst_addr,
            tunnel_info,
            command_tx,
        } = self.events.recv().await?;
        let process = match tunnel_info {
            TunnelInfo::LocalRedirector {
                pid, process_name, ..
            } => Some(CapturedProcess {
                pid,
                name: process_name,
            }),
            _ => None,
        };
        Some(CapturedConnection {
            peer: src_addr,
            destination: dst_addr,
            process,
            stream: CapturedStream::new(
                connection_id,
                command_tx.unwrap_or_else(|| self.commands.clone()),
            ),
        })
    }

    /// Signals capture and waits for its socket or helper connection to be released.
    pub async fn shutdown(mut self) -> Result<(), CaptureError> {
        let _ = self.shutdown.send(());
        self.events.close();
        self.task
            .await
            .map_err(|err| CaptureError::Source(err.to_string()))?
    }
}

/// First system-configured UDP DNS server, used for the WireGuard client's virtual resolver.
pub fn system_dns_endpoint() -> Option<SocketAddr> {
    mitmproxy::dns::DNS_SERVERS
        .as_ref()
        .ok()?
        .iter()
        .filter_map(|server| server.parse::<IpAddr>().ok())
        .find(|ip| !ip.is_unspecified())
        .map(|ip| SocketAddr::new(ip, 53))
}
