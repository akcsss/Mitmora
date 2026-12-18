//! Connects the packet-source layer to the proxy and runtime flow recorder.

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use mitmora_capture::{CaptureServer, CapturedConnection, WireGuardKeys, system_dns_endpoint};
use mitmora_model::{
    ClientConn, Flow, FlowError, ProcessInfo, ServerConn, TcpMessage, TransportFlow,
};
use mitmora_proxy::{Mode, ModeSpec, Proxy, Scheme};
use mitmora_store::FlowStore;
use tokio::net::{UdpSocket, lookup_host};
use tokio::sync::watch;
use tokio::task::{JoinHandle, JoinSet};

use crate::dns::virtual_host_answer;
use crate::service::{ServiceError, SystemService as _};
use crate::{FlowRecording, Runtime};

const WIREGUARD_DNS: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 53);
const UDP_IDLE_TIMEOUT: Duration = Duration::from_secs(60);
const UDP_RECORD_LIMIT: usize = 1024 * 1024;
const MAX_CAPTURE_CONNECTIONS: usize = 512;

#[derive(Clone, Copy)]
enum CaptureRoute {
    WireGuard,
    Local,
    Reverse { upstream: SocketAddr, dns: bool },
}

pub(crate) struct RunningCapture {
    pub(crate) spec: String,
    pub(crate) listen_addr: Option<SocketAddr>,
    pub(crate) client_config: Option<String>,
    stop: watch::Sender<()>,
    task: JoinHandle<()>,
}

impl fmt::Debug for RunningCapture {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RunningCapture")
            .field("spec", &self.spec)
            .field("listen_addr", &self.listen_addr)
            .finish_non_exhaustive()
    }
}

impl RunningCapture {
    pub(crate) async fn shutdown(self) {
        let _ = self.stop.send(());
        let _ = self.task.await;
    }

    pub(crate) fn is_finished(&self) -> bool {
        self.task.is_finished()
    }
}

impl Runtime {
    pub(crate) async fn start_capture(
        &self,
        spec: ModeSpec,
    ) -> Result<RunningCapture, ServiceError> {
        let (source, listen_addr, client_config, route) = match spec.mode() {
            Mode::WireGuard(key_file) => {
                let bind = self.wireguard_bind(&spec).await?;
                let path = key_path(self.ca_dir.as_deref(), key_file);
                let existed = path.as_ref().is_some_and(|p| p.exists());
                let keys = WireGuardKeys::load_or_create(path.as_deref()).map_err(start_error)?;
                #[cfg(windows)]
                if !existed
                    && let Some(path) = path.as_deref()
                    && let Err(err) = mitmora_platform::restrict_new_secret(path)
                {
                    tracing::warn!(path = %path.display(), %err, "cannot tighten WireGuard key file ACL");
                }
                #[cfg(not(windows))]
                let _ = existed;
                let (capture, bound) = CaptureServer::wireguard(&keys, bind)
                    .await
                    .map_err(start_error)?;
                let endpoint = if bound.ip().is_unspecified() {
                    self.lan_ipv4_addresses()
                        .first()
                        .copied()
                        .map(|ip| SocketAddr::new(ip.into(), bound.port()))
                } else {
                    Some(bound)
                };
                (
                    capture,
                    Some(bound),
                    endpoint.map(|addr| keys.client_config(addr)),
                    CaptureRoute::WireGuard,
                )
            }
            Mode::Local(selector) => (
                CaptureServer::local(selector).await.map_err(start_error)?,
                None,
                None,
                CaptureRoute::Local,
            ),
            Mode::Reverse(target) if spec.mode().is_datagram_reverse() => {
                let upstream = resolve(&target.host, target.port).await?;
                let (host, port) = self
                    .proxy
                    .options()
                    .listen_address(&spec)
                    .ok_or_else(|| start_error("no reverse proxy bind address"))?;
                let host = if host.is_empty() { "0.0.0.0" } else { &host };
                let (source, bound) = CaptureServer::udp(resolve(host, port).await?)
                    .await
                    .map_err(start_error)?;
                (
                    source,
                    Some(bound),
                    None,
                    CaptureRoute::Reverse {
                        upstream,
                        dns: target.scheme == Scheme::Dns,
                    },
                )
            }
            _ => return Err(start_error("not a capture mode")),
        };
        let (stop, stop_rx) = watch::channel(());
        let recorder = DatagramRecorder {
            store: Arc::clone(&self.store),
            recording: self.recording.clone(),
            local_pages: LocalPages {
                hosts: Arc::clone(&self.virtual_hosts),
                plugins: Arc::clone(&self.plugins),
            },
        };
        let spec_text = spec.to_string();
        let task = tokio::spawn(run_capture(
            source,
            self.proxy.clone(),
            Arc::new(spec),
            route,
            recorder,
            stop_rx,
        ));
        tracing::info!(spec = %spec_text, ?listen_addr, "capture mode started");
        Ok(RunningCapture {
            spec: spec_text,
            listen_addr,
            client_config,
            stop,
            task,
        })
    }

    async fn wireguard_bind(&self, spec: &ModeSpec) -> Result<SocketAddr, ServiceError> {
        let port = spec
            .listen_port(self.proxy.options().listen_port)
            .unwrap_or(51820);
        let host = spec.listen_host("");
        if host.is_empty() {
            let ip = self.lan_ipv4_addresses().first().copied().ok_or_else(|| {
                start_error("no LAN address is available; specify the WireGuard listen address")
            })?;
            return Ok(SocketAddr::new(ip.into(), port));
        }
        resolve(host, port).await
    }
}

async fn resolve(host: &str, port: u16) -> Result<SocketAddr, ServiceError> {
    lookup_host((host.trim_matches(['[', ']']), port))
        .await
        .map_err(start_error)?
        .next()
        .ok_or_else(|| start_error("no matching address found"))
}

fn key_path(root: Option<&Path>, parameter: &str) -> Option<PathBuf> {
    if parameter.is_empty() {
        root.map(|dir| dir.join("wireguard.conf"))
    } else {
        Some(PathBuf::from(parameter))
    }
}

fn start_error(error: impl fmt::Display) -> ServiceError {
    ServiceError::new("mode_start_failed", error.to_string())
}

async fn run_capture(
    mut source: CaptureServer,
    proxy: Proxy,
    spec: Arc<ModeSpec>,
    route: CaptureRoute,
    recorder: DatagramRecorder,
    mut stop: watch::Receiver<()>,
) {
    let (cancel, cancel_rx) = watch::channel(());
    let mut connections = JoinSet::new();
    loop {
        tokio::select! {
            _ = stop.changed() => break,
            _ = connections.join_next(), if !connections.is_empty() => {}
            next = source.accept(), if connections.len() < MAX_CAPTURE_CONNECTIONS => {
                let Some(connection) = next else { break };
                let (proxy, spec, recorder) = (proxy.clone(), Arc::clone(&spec), recorder.clone());
                let mut cancel = cancel_rx.clone();
                connections.spawn(async move {
                    if connection.stream.is_tcp() {
                        let process = process_info(connection.process);
                        tokio::select! {
                            _ = cancel.changed() => {}
                            () = proxy.serve_captured(spec, connection.stream, connection.peer, connection.destination, process) => {}
                        }
                    } else {
                        recorder.serve(connection, route, cancel).await;
                    }
                });
            }
        }
    }
    let _ = cancel.send(());
    while connections.join_next().await.is_some() {}
    if let Err(err) = source.shutdown().await {
        tracing::warn!(%err, mode = %spec, "capture source stopped");
    }
}

fn process_info(process: Option<mitmora_capture::CapturedProcess>) -> Option<ProcessInfo> {
    process.map(|process| ProcessInfo {
        pid: process.pid,
        name: process.name,
    })
}

#[derive(Clone)]
struct DatagramRecorder {
    store: Arc<FlowStore>,
    recording: Option<Arc<FlowRecording>>,
    local_pages: LocalPages,
}

/// Names the WireGuard resolver answers itself while the certificate page plugin is on.
#[derive(Clone)]
struct LocalPages {
    hosts: Arc<[String]>,
    plugins: Arc<crate::plugins::PluginManager>,
}

impl LocalPages {
    fn answer(&self, packet: &[u8]) -> Option<Vec<u8>> {
        let answer = virtual_host_answer(packet, &self.hosts)?;
        // Only a query for one of the names gets here, so the plugin lookup stays off the
        // path of ordinary DNS traffic.
        let active = self
            .plugins
            .host()
            .loaded()
            .any(|plugin| plugin.descriptor().id().as_str() == crate::ONBOARDING_PLUGIN_ID);
        active.then_some(answer)
    }
}

async fn connect_udp(endpoint: SocketAddr) -> std::io::Result<UdpSocket> {
    let bind = if endpoint.is_ipv4() {
        IpAddr::V4(Ipv4Addr::UNSPECIFIED)
    } else {
        IpAddr::V6(Ipv6Addr::UNSPECIFIED)
    };
    let socket = UdpSocket::bind(SocketAddr::new(bind, 0)).await?;
    socket.connect(endpoint).await?;
    Ok(socket)
}

impl DatagramRecorder {
    async fn serve(
        &self,
        mut connection: CapturedConnection,
        route: CaptureRoute,
        cancel: watch::Receiver<()>,
    ) {
        let (destination, dns) = match route {
            CaptureRoute::Reverse { upstream, dns } => (upstream, dns || upstream.port() == 53),
            _ => (connection.destination, connection.destination.port() == 53),
        };
        let mut client = ClientConn::new(connection.peer, connection.destination, now());
        client.process = process_info(connection.process.take());
        let upstream = ServerConn::new(Some((destination.ip().to_string(), destination.port())));
        let mut flow = TransportFlow::new(client, upstream, now());
        let resolver = matches!(route, CaptureRoute::WireGuard)
            && destination == SocketAddr::new(WIREGUARD_DNS.into(), 53);
        // The WireGuard client's virtual resolver answers local pages itself and forwards the
        // rest to the system's DNS server, which may be missing (offline).
        let (endpoint, local) = if resolver {
            (system_dns_endpoint(), Some(&self.local_pages))
        } else {
            (Some(destination), None)
        };
        let result = self
            .relay(&mut connection, &mut flow, endpoint, dns, local, cancel)
            .await;
        flow.live = false;
        flow.client_conn.timestamp_end = Some(now());
        flow.server_conn.timestamp_end = flow.client_conn.timestamp_end;
        if let Err(err) = result {
            flow.error = Some(FlowError {
                msg: err.to_string(),
                timestamp: now(),
            });
        }
        self.record(&flow, dns);
    }

    /// Relays datagrams until idle or cancelled. The upstream socket is opened with the first
    /// datagram that `local` does not answer, so local answers need no network at all.
    async fn relay(
        &self,
        connection: &mut CapturedConnection,
        flow: &mut TransportFlow,
        endpoint: Option<SocketAddr>,
        dns: bool,
        local: Option<&LocalPages>,
        mut cancel: watch::Receiver<()>,
    ) -> std::io::Result<()> {
        enum Event {
            Client(Option<Vec<u8>>),
            Server(std::io::Result<usize>),
            Stop,
        }
        let mut socket: Option<UdpSocket> = None;
        let mut bytes = vec![0; 65535];
        loop {
            let idle = tokio::time::sleep(UDP_IDLE_TIMEOUT);
            let from_server = async {
                match &socket {
                    Some(socket) => socket.recv(&mut bytes).await,
                    None => std::future::pending().await,
                }
            };
            let event = tokio::select! {
                _ = cancel.changed() => Event::Stop,
                () = idle => Event::Stop,
                packet = connection.stream.recv_packet() => Event::Client(packet),
                read = from_server => Event::Server(read),
            };
            match event {
                Event::Stop | Event::Client(None) => break,
                Event::Client(Some(packet)) => {
                    if let Some(answer) = local.and_then(|pages| pages.answer(&packet)) {
                        self.keep(flow, true, packet, dns);
                        connection.stream.send_packet(answer.clone())?;
                        self.keep(flow, false, answer, dns);
                        continue;
                    }
                    let upstream = match socket.as_ref() {
                        Some(socket) => socket,
                        None => {
                            let endpoint = endpoint.ok_or_else(|| {
                                std::io::Error::new(
                                    std::io::ErrorKind::NotFound,
                                    "no system DNS server available",
                                )
                            })?;
                            let opened = connect_udp(endpoint).await?;
                            flow.server_conn.peername = Some(endpoint);
                            flow.server_conn.sockname = opened.local_addr().ok();
                            socket.insert(opened)
                        }
                    };
                    upstream.send(&packet).await?;
                    self.keep(flow, true, packet, dns);
                }
                Event::Server(read) => {
                    let packet = bytes[..read?].to_vec();
                    connection.stream.send_packet(packet.clone())?;
                    self.keep(flow, false, packet, dns);
                }
            }
        }
        Ok(())
    }

    fn keep(&self, flow: &mut TransportFlow, from_client: bool, payload: Vec<u8>, dns: bool) {
        if flow.messages.len() < 4096
            && flow.messages.content_len() + payload.len() <= UDP_RECORD_LIMIT
        {
            flow.messages.push(TcpMessage {
                from_client,
                content: Bytes::from(payload),
                timestamp: now(),
            });
            self.record(flow, dns);
        }
    }

    fn record(&self, flow: &TransportFlow, dns: bool) {
        let snapshot = if dns {
            Flow::Dns(flow.clone())
        } else {
            Flow::Udp(flow.clone())
        };
        if let Some(recording) = self.recording.as_ref().filter(|_| !flow.live) {
            recording.record(&self.store, &snapshot);
        }
        self.store.upsert(snapshot);
    }
}

fn now() -> f64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs_f64()
}
