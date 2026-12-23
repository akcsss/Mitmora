//! Connects the packet-source layer to the proxy and runtime flow recorder.

use std::io::{self, ErrorKind};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use std::{fmt, fs};

use bytes::Bytes;
use mitmora_capture::{
    CaptureServer, CapturedConnection, WireGuardKeys, is_wireguard_dns, system_dns_endpoint,
};
use mitmora_model::{
    ClientConn, Flow, FlowError, ProcessInfo, ServerConn, TcpMessage, TransportFlow,
};
use mitmora_proxy::{Closer, Closing, Mode, ModeSpec, Proxy, Scheme, closing};
use mitmora_store::FlowStore;
use tokio::net::{UdpSocket, lookup_host};
use tokio::task::{JoinHandle, JoinSet};

use crate::dns::{UnknownName, hosts_file_answer};
use crate::local_pages::LocalPages;
use crate::service::{ServiceError, SystemService as _};
use crate::{FlowRecording, Runtime};

/// How long this computer may look for a name its DNS server does not know.
const SYSTEM_LOOKUP_TIMEOUT: Duration = Duration::from_secs(2);
const UDP_IDLE_TIMEOUT: Duration = Duration::from_secs(60);
const UDP_RECORD_LIMIT: usize = 1024 * 1024;
const MAX_CAPTURE_CONNECTIONS: usize = 512;

#[derive(Clone, Copy)]
enum CaptureRoute {
    WireGuard,
    Local,
    Reverse { upstream: SocketAddr, dns: bool },
}

impl CaptureRoute {
    fn datagram_target(self, destination: SocketAddr) -> Option<(SocketAddr, bool)> {
        match self {
            Self::Reverse { upstream, dns } => Some((upstream, dns || upstream.port() == 53)),
            // The virtual host serves local pages over TCP only.
            _ if destination.ip() == mitmora_proxy::VIRTUAL_HOST_IP => None,
            _ => Some((destination, destination.port() == 53)),
        }
    }
}

pub(crate) struct RunningCapture {
    pub(crate) spec: String,
    pub(crate) listen_addr: Option<SocketAddr>,
    pub(crate) client_config: Option<String>,
    closer: Closer,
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
        self.closer.close();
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
                let keys = match &path {
                    Some(path) => wireguard_keys(path)?,
                    None => WireGuardKeys::generate().map_err(start_error)?,
                };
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
                    .current_options()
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
        let (closer, closing) = closing();
        let recorder = DatagramRecorder::new(self);
        let spec_text = spec.to_string();
        let task = tokio::spawn(run_capture(
            source,
            self.proxy.clone(),
            Arc::new(spec),
            route,
            recorder,
            closing,
        ));
        tracing::info!(spec = %spec_text, ?listen_addr, "capture mode started");
        Ok(RunningCapture {
            spec: spec_text,
            listen_addr,
            client_config,
            closer,
            task,
        })
    }

    async fn wireguard_bind(&self, spec: &ModeSpec) -> Result<SocketAddr, ServiceError> {
        let port = spec
            .listen_port(self.proxy.current_options().listen_port)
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

/// Reads the keys at `path`, creating them on first use.
fn wireguard_keys(path: &Path) -> Result<WireGuardKeys, ServiceError> {
    let read = || WireGuardKeys::from_json(&fs::read(path)?).map_err(io::Error::other);
    let create = || {
        let keys = WireGuardKeys::generate().map_err(io::Error::other)?;
        if let Some(directory) = path.parent() {
            fs::create_dir_all(directory)?;
        }
        mitmora_platform::create_secret_file(path, keys.to_json().as_bytes())?;
        Ok(keys)
    };
    let mut keys = read();
    if matches!(&keys, Err(error) if error.kind() == ErrorKind::NotFound) {
        keys = create();
    }
    if matches!(&keys, Err(error) if error.kind() == ErrorKind::AlreadyExists) {
        // Another instance was faster.
        keys = read();
    }
    keys.map_err(|error| {
        start_error(format!(
            "WireGuard configuration {}: {error}",
            path.display()
        ))
    })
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
    closing: Closing,
) {
    // The connections also end when the packet source does.
    let (end, ending) = mitmora_proxy::closing();
    let mut connections = JoinSet::new();
    loop {
        tokio::select! {
            () = closing.requested() => break,
            _ = connections.join_next(), if !connections.is_empty() => {}
            next = source.accept(), if connections.len() < MAX_CAPTURE_CONNECTIONS => {
                let Some(connection) = next else { break };
                let (proxy, spec, recorder) = (proxy.clone(), Arc::clone(&spec), recorder.clone());
                let ending = ending.clone();
                connections.spawn(async move {
                    if connection.stream.is_tcp() {
                        let process = process_info(connection.process);
                        let (peer, destination) = (connection.peer, connection.destination);
                        proxy
                            .serve_captured(
                                spec,
                                connection.stream,
                                peer,
                                destination,
                                process,
                                ending,
                            )
                            .await;
                    } else {
                        recorder.serve(connection, route, ending).await;
                    }
                });
            }
        }
    }
    end.close();
    ending.join(connections).await;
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

/// What a WireGuard client's virtual resolver knows besides the DNS server it asks.
struct KnownNames<'a> {
    pages: &'a LocalPages,
    /// This computer's hosts file, read for each query so that edits apply at once. `None` when
    /// the user chose a DNS server instead of resolving names like this computer.
    hosts: Option<PathBuf>,
}

impl KnownNames<'_> {
    async fn answer(&self, packet: &[u8]) -> Option<Vec<u8>> {
        if let Some(answer) = self.pages.answer(packet) {
            return Some(answer);
        }
        let hosts = tokio::fs::read(self.hosts.as_deref()?).await.ok()?;
        hosts_file_answer(packet, &String::from_utf8_lossy(&hosts))
    }

    /// The response to send instead of one that says a name does not exist, if this computer
    /// finds it after all. The system has more to ask than its first DNS server, such as those
    /// of its other networks while a VPN is up.
    async fn correct(&self, response: &[u8]) -> Option<Vec<u8>> {
        self.hosts.as_ref()?;
        let unknown = UnknownName::from_response(response)?;
        // The final dot keeps the system from trying the name in its own domain.
        let lookup = lookup_host((format!("{}.", unknown.name), 0));
        let found = tokio::time::timeout(SYSTEM_LOOKUP_TIMEOUT, lookup).await;
        let addresses: Vec<_> = found.ok()?.ok()?.map(|address| address.ip()).collect();
        unknown.corrected(&addresses)
    }
}

#[derive(Clone)]
struct DatagramRecorder {
    proxy: Proxy,
    admission: Arc<crate::recording::Admission>,
    store: Arc<FlowStore>,
    recording: Option<Arc<FlowRecording>>,
    local_pages: LocalPages,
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
    fn new(runtime: &Runtime) -> Self {
        Self {
            proxy: runtime.proxy.clone(),
            admission: Arc::clone(&runtime.admission),
            store: Arc::clone(&runtime.store),
            recording: runtime.recording.clone(),
            local_pages: runtime.local_pages.clone(),
        }
    }

    async fn serve(
        &self,
        mut connection: CapturedConnection,
        route: CaptureRoute,
        closing: Closing,
    ) {
        let Some((destination, dns)) = route.datagram_target(connection.destination) else {
            return;
        };
        let mut client = ClientConn::new(connection.peer, connection.destination, now());
        client.process = process_info(connection.process.take());
        let upstream = ServerConn::new(Some((destination.ip().to_string(), destination.port())));
        let mut flow = TransportFlow::new(client, upstream, now());
        flow.record = self.admission.accepts(if dns {
            mitmora_filter::FlowRef::Dns(&flow)
        } else {
            mitmora_filter::FlowRef::Udp(&flow)
        });
        if flow.record {
            self.store.upsert(snapshot(&flow, dns));
        }
        let resolver = matches!(route, CaptureRoute::WireGuard)
            && destination.port() == 53
            && is_wireguard_dns(destination.ip());
        // The WireGuard client's virtual resolver answers local pages itself. It asks the DNS
        // server the user chose for the rest, or else resolves names like this computer does:
        // with the hosts file and the system's DNS server, which may be missing (offline).
        let (endpoint, known) = if resolver {
            let chosen = self.proxy.current_options().dns_server;
            let known = KnownNames {
                pages: &self.local_pages,
                hosts: chosen.is_none().then(mitmora_platform::hosts_file),
            };
            (chosen.or_else(system_dns_endpoint), Some(known))
        } else {
            (Some(destination), None)
        };
        let result = self
            .relay(&mut connection, &mut flow, endpoint, dns, known, closing)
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
    /// datagram that `known` does not answer, so those answers need no network at all.
    async fn relay(
        &self,
        connection: &mut CapturedConnection,
        flow: &mut TransportFlow,
        endpoint: Option<SocketAddr>,
        dns: bool,
        known: Option<KnownNames<'_>>,
        closing: Closing,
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
                () = closing.requested() => Event::Stop,
                () = idle => Event::Stop,
                packet = connection.stream.recv_packet() => Event::Client(packet),
                read = from_server => Event::Server(read),
            };
            match event {
                Event::Stop | Event::Client(None) => break,
                Event::Client(Some(packet)) => {
                    let answer = match &known {
                        Some(known) => known.answer(&packet).await,
                        None => None,
                    };
                    if let Some(answer) = answer {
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
                    let mut packet = bytes[..read?].to_vec();
                    if let Some(known) = &known
                        && let Some(corrected) = known.correct(&packet).await
                    {
                        packet = corrected;
                    }
                    connection.stream.send_packet(packet.clone())?;
                    self.keep(flow, false, packet, dns);
                }
            }
        }
        Ok(())
    }

    fn keep(&self, flow: &mut TransportFlow, from_client: bool, payload: Vec<u8>, dns: bool) {
        if flow.record
            && flow.messages.len() < 4096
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
        if !flow.record {
            return;
        }
        let snapshot = snapshot(flow, dns);
        if let Some(recording) = self.recording.as_ref().filter(|_| !flow.live) {
            let _ = recording.add(&snapshot);
        }
        self.store.refresh(snapshot);
    }
}

fn snapshot(flow: &TransportFlow, dns: bool) -> Flow {
    if dns {
        Flow::Dns(flow.clone())
    } else {
        Flow::Udp(flow.clone())
    }
}

fn now() -> f64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs_f64()
}

#[cfg(test)]
mod tests {
    use hickory_proto::op::{Message, Query};
    use hickory_proto::rr::{Name, RecordType};
    use tokio::time::timeout;

    use super::*;
    use crate::{ONBOARDING_PLUGIN_ID, PluginService, RuntimeConfig};

    #[test]
    fn transparent_udp_never_dials_the_virtual_host() {
        let target = SocketAddr::new(mitmora_proxy::VIRTUAL_HOST_IP, 443);
        for route in [CaptureRoute::WireGuard, CaptureRoute::Local] {
            assert_eq!(route.datagram_target(target), None);
        }
    }

    #[test]
    fn wireguard_keys_are_reused_and_bad_files_are_preserved() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("data").join("wireguard.conf");
        let endpoint = "192.0.2.1:51820".parse().unwrap();
        let first = wireguard_keys(&path).unwrap();
        let again = wireguard_keys(&path).unwrap();
        assert_eq!(first.client_config(endpoint), again.client_config(endpoint));
        fs::write(&path, b"invalid").unwrap();
        let Err(error) = wireguard_keys(&path) else {
            panic!("invalid keys must not be used")
        };
        assert!(error.message.contains("wireguard.conf"), "{error}");
        assert_eq!(fs::read(&path).unwrap(), b"invalid");
    }

    #[tokio::test]
    async fn local_dns_works_offline() {
        check_dns_relay(None).await;
    }

    #[tokio::test]
    async fn disabling_onboarding_forwards_the_next_query_on_the_same_socket() {
        let upstream = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        check_dns_relay(Some(upstream)).await;
    }

    #[tokio::test]
    async fn edits_of_the_hosts_file_apply_to_the_next_query() {
        let runtime = Runtime::build(RuntimeConfig::default()).unwrap();
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("hosts");
        let known = KnownNames {
            pages: &runtime.local_pages,
            hosts: Some(path.clone()),
        };
        let mut query = Message::query();
        query.add_query(Query::query(
            Name::from_ascii("m.mitmora.test.").unwrap(),
            RecordType::A,
        ));
        let packet = query.to_vec().unwrap();
        assert_eq!(known.answer(&packet).await, None, "no hosts file");
        for address in ["192.0.2.7", "192.0.2.8"] {
            // Comments are often written in the legacy encoding of the system.
            let mut hosts = b"# \xb2\xe2\xca\xd4\r\n".to_vec();
            hosts.extend_from_slice(format!("{address} m.mitmora.test\r\n").as_bytes());
            fs::write(&path, hosts).unwrap();
            let answer = Message::from_vec(&known.answer(&packet).await.unwrap()).unwrap();
            assert_eq!(answer.answers[0].data.to_string(), address);
        }
    }

    async fn check_dns_relay(upstream: Option<UdpSocket>) {
        let runtime = Runtime::build(RuntimeConfig::default()).unwrap();
        let recorder = DatagramRecorder::new(&runtime);
        let endpoint = upstream.as_ref().map(|socket| socket.local_addr().unwrap());
        let (mut source, addr) = CaptureServer::udp(([127, 0, 0, 1], 0).into())
            .await
            .unwrap();
        let client = connect_udp(addr).await.unwrap();
        let mut query = Message::query();
        query.add_query(Query::query(
            Name::from_ascii("c.mitmora.com.").unwrap(),
            RecordType::A,
        ));
        let packet = query.to_vec().unwrap();
        client.send(&packet).await.unwrap();

        timeout(Duration::from_secs(5), async {
            let mut connection = source.accept().await.unwrap();
            let mut flow = TransportFlow::new(
                ClientConn::new(connection.peer, connection.destination, now()),
                ServerConn::new(Some(("198.19.0.53".into(), 53))),
                now(),
            );
            let (closer, closing) = closing();
            let relay = recorder.relay(
                &mut connection,
                &mut flow,
                endpoint,
                true,
                Some(KnownNames {
                    pages: &recorder.local_pages,
                    hosts: None,
                }),
                closing,
            );
            let exchange = async {
                let mut buf = [0; 512];
                let len = client.recv(&mut buf).await.unwrap();
                let answer = Message::from_vec(&buf[..len]).unwrap();
                assert_eq!(answer.answers[0].data.to_string(), "198.18.0.1");

                if let Some(server) = &upstream {
                    let id = ONBOARDING_PLUGIN_ID.parse().unwrap();
                    runtime.set_plugin_enabled(&id, false).unwrap();
                    client.send(&packet).await.unwrap();
                    let (len, peer) = server.recv_from(&mut buf).await.unwrap();
                    assert_eq!(&buf[..len], packet);
                    let mut reply = answer;
                    reply.answers.clear();
                    let reply = reply.to_vec().unwrap();
                    server.send_to(&reply, peer).await.unwrap();
                    let len = client.recv(&mut buf).await.unwrap();
                    assert_eq!(&buf[..len], reply);
                }
                closer.close();
            };
            let (result, ()) = tokio::join!(relay, exchange);
            result.unwrap();
            assert_eq!(flow.server_conn.peername, endpoint);
            assert_eq!(flow.messages.len(), if upstream.is_some() { 4 } else { 2 });
        })
        .await
        .unwrap();
        source.shutdown().await.unwrap();
    }
}
