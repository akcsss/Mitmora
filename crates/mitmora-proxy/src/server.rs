//! Listening socket, accept loop and connection tasks.
//!
//! Plays the role of mitmproxy `addons/proxyserver.py` + `proxy/mode_servers.py` for the
//! regular mode.

use std::collections::HashSet;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, PoisonError, RwLock};
use std::time::Duration;

use mitmora_model::{ClientConn, ProcessInfo};
use mitmora_proto::http2::ALPN_H2;
use mitmora_tls::{CertStore, UpstreamTls};
use rustls::{ClientConfig, RootCertStore};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::{TcpListener, lookup_host};
use tokio::task::{JoinHandle, JoinSet};

use crate::clock::now;
use crate::closing::{Closable, Closer, Closing, closing};
use crate::error::Error;
use crate::hooks::AddonChain;
use crate::http1::{HTTP_1_1, Session};
use crate::ignore::HostFilter;
use crate::mode::ModeSpec;
use crate::options::Options;
use crate::tls::TlsSettings;

/// Active listener addresses owned by a [`Proxy`], used to reject self-connect loops.
#[derive(Debug, Default)]
pub(crate) struct ListenerRegistry {
    bound: RwLock<Vec<(SocketAddr, crate::Mode)>>,
    accepted_locals: RwLock<HashSet<SocketAddr>>,
}

impl ListenerRegistry {
    /// Registers a newly bound listener address; dropping the returned guard removes it.
    pub(crate) fn register(
        self: &Arc<Self>,
        addr: SocketAddr,
        mode: &crate::Mode,
    ) -> ListenerGuard {
        self.bound
            .write()
            .unwrap_or_else(PoisonError::into_inner)
            .push((addr, mode.clone()));
        ListenerGuard {
            registry: Arc::clone(self),
            addr,
        }
    }

    /// Matches the listener that accepted this client. Archived flows with no matching
    /// listener fall back to the default outbound route rather than an arbitrary upstream.
    pub(crate) fn replay_mode(&self, local: SocketAddr) -> Option<crate::Mode> {
        let local = canonical_addr(local);
        let bound = self.bound.read().unwrap_or_else(PoisonError::into_inner);
        bound
            .iter()
            .find(|(addr, _)| {
                let addr = canonical_addr(*addr);
                addr.port() == local.port()
                    && (addr.ip().is_unspecified() || addr.ip() == local.ip())
            })
            .map(|(_, mode)| mode.clone())
    }

    /// Records the local interface address of an accepted client socket so wildcard listeners
    /// (`0.0.0.0` / `::`) also recognize requests targeting this host's LAN or container IPs.
    pub(crate) fn record_local(&self, addr: SocketAddr) {
        if self
            .accepted_locals
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .contains(&addr)
        {
            return;
        }
        self.accepted_locals
            .write()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(addr);
    }

    /// Returns `true` if `candidate` resolves to one of this proxy's own listening sockets.
    pub(crate) fn is_self(&self, candidate: SocketAddr) -> bool {
        let candidate = canonical_addr(candidate);
        if self
            .accepted_locals
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .any(|&addr| canonical_addr(addr) == candidate)
        {
            return true;
        }
        let bound = self.bound.read().unwrap_or_else(PoisonError::into_inner);
        bound.iter().any(|&(listener, _)| {
            let listener = canonical_addr(listener);
            if listener.port() != candidate.port() {
                return false;
            }
            if listener.ip() == candidate.ip() {
                return true;
            }
            listener.ip().is_unspecified()
                && (candidate.ip().is_loopback() || candidate.ip().is_unspecified())
        })
    }
}

/// RAII guard removing a listener from [`ListenerRegistry`] when its socket closes.
pub(crate) struct ListenerGuard {
    registry: Arc<ListenerRegistry>,
    addr: SocketAddr,
}

impl Drop for ListenerGuard {
    fn drop(&mut self) {
        let mut bound = self
            .registry
            .bound
            .write()
            .unwrap_or_else(PoisonError::into_inner);
        if let Some(pos) = bound.iter().position(|(addr, _)| *addr == self.addr) {
            bound.swap_remove(pos);
        }
        let port = self.addr.port();
        if !bound.iter().any(|(addr, _)| addr.port() == port) {
            self.registry
                .accepted_locals
                .write()
                .unwrap_or_else(PoisonError::into_inner)
                .retain(|addr| addr.port() != port);
        }
    }
}

fn canonical_addr(addr: SocketAddr) -> SocketAddr {
    match addr {
        SocketAddr::V6(v6) => match v6.ip().to_ipv4_mapped() {
            Some(v4) => SocketAddr::new(IpAddr::V4(v4), v6.port()),
            None => SocketAddr::V6(v6),
        },
        SocketAddr::V4(_) => addr,
    }
}

/// Shared, read-only state of all connection tasks.
#[derive(Debug)]
pub(crate) struct Context {
    pub(crate) options: Options,
    pub(crate) addons: AddonChain,
    pub(crate) hosts: RwLock<HostFilter>,
    pub(crate) certificates: Arc<CertStore>,
    /// TLS settings for connections to servers.
    pub(crate) upstream_tls: UpstreamConfigs,
    /// Active listening sockets of this proxy instance (prevents self-connect loops).
    pub(crate) listeners: Arc<ListenerRegistry>,
}

/// TLS settings for connections to servers, by the protocols offered with ALPN.
#[derive(Debug)]
pub(crate) struct UpstreamConfigs {
    http1: Arc<ClientConfig>,
    http2: Arc<ClientConfig>,
}

impl UpstreamConfigs {
    /// Offers `h2` and `http/1.1` if `http2` is set, `http/1.1` alone otherwise.
    pub(crate) fn offering(&self, http2: bool) -> Arc<ClientConfig> {
        Arc::clone(if http2 { &self.http2 } else { &self.http1 })
    }
}

/// Finds the local process behind a client connection from this machine, given the client's
/// address and the proxy listener's address it connected to (see [`Proxy::with_process_lookup`]).
/// Used only while the `client_process` option is on.
#[derive(Clone)]
pub struct ProcessLookup(Arc<dyn Fn(SocketAddr, SocketAddr) -> Option<ProcessInfo> + Send + Sync>);

impl ProcessLookup {
    /// Wraps `lookup`, which may block briefly (it runs on the blocking thread pool).
    pub fn new(
        lookup: impl Fn(SocketAddr, SocketAddr) -> Option<ProcessInfo> + Send + Sync + 'static,
    ) -> Self {
        Self(Arc::new(lookup))
    }
}

impl std::fmt::Debug for ProcessLookup {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ProcessLookup")
    }
}

/// The proxy engine: options plus addons. Cheap to clone; clones share the live configuration.
#[derive(Debug, Clone)]
pub struct Proxy {
    /// The options the engine was created with.
    initial: Arc<Options>,
    /// The configuration new connections start with. Each connection keeps the snapshot it was
    /// accepted with, so reconfiguring never changes a connection half-way.
    live: Arc<RwLock<Arc<Context>>>,
    addons: AddonChain,
    trusted_roots: Arc<RootCertStore>,
    listeners: Arc<ListenerRegistry>,
    process_lookup: Option<ProcessLookup>,
}

impl Context {
    fn build(
        options: Options,
        addons: AddonChain,
        certificates: Arc<CertStore>,
        trusted_roots: &RootCertStore,
        listeners: Arc<ListenerRegistry>,
    ) -> Result<Self, Error> {
        options.validate()?;
        let upstream_tls = if options.ssl_insecure {
            UpstreamTls::insecure()
        } else {
            UpstreamTls::verified(trusted_roots.clone())
        }?;
        let upstream_tls = UpstreamConfigs {
            http1: upstream_tls.client_config(vec![HTTP_1_1.to_vec()]),
            http2: upstream_tls.client_config(vec![ALPN_H2.to_vec(), HTTP_1_1.to_vec()]),
        };
        Ok(Self {
            hosts: RwLock::new(HostFilter::new(&options)?),
            options,
            addons,
            certificates,
            upstream_tls,
            listeners,
        })
    }
}

impl Proxy {
    /// Creates an engine. Fails if the options cannot be run.
    pub fn new(options: Options, addons: AddonChain, tls: TlsSettings) -> Result<Self, Error> {
        let initial = Arc::new(options.clone());
        let listeners = Arc::new(ListenerRegistry::default());
        let context = Context::build(
            options,
            addons.clone(),
            tls.certificates,
            &tls.trusted_roots,
            Arc::clone(&listeners),
        )?;
        Ok(Self {
            initial,
            live: Arc::new(RwLock::new(Arc::new(context))),
            addons,
            trusted_roots: Arc::new(tls.trusted_roots),
            listeners,
            process_lookup: None,
        })
    }

    /// Attributes clients that connect from this machine to their process while the
    /// `client_process` option is on, once per accepted connection (requests on it share the
    /// result). Clients on other hosts are never looked up.
    #[must_use]
    pub fn with_process_lookup(mut self, lookup: ProcessLookup) -> Self {
        self.process_lookup = Some(lookup);
        self
    }

    /// The configuration new connections use.
    pub(crate) fn context(&self) -> Arc<Context> {
        Arc::clone(&self.live.read().unwrap_or_else(PoisonError::into_inner))
    }

    /// The options the engine was created with. What applies now is in
    /// [`Proxy::current_options`].
    pub fn initial_options(&self) -> &Options {
        &self.initial
    }

    /// The options new connections use (see [`Proxy::reconfigure`]).
    pub fn current_options(&self) -> Options {
        self.context().options.clone()
    }

    /// Applies new options to every connection accepted from now on, including the upstream
    /// TLS verification policy (`ssl_insecure`). Connections already open keep the options
    /// they started with; listeners already running keep their address. Fails, changing
    /// nothing, if the options cannot be run.
    pub fn reconfigure(&self, options: Options) -> Result<(), Error> {
        let certificates = Arc::clone(&self.context().certificates);
        let context = Context::build(
            options,
            self.addons.clone(),
            certificates,
            &self.trusted_roots,
            Arc::clone(&self.listeners),
        )?;
        *self.live.write().unwrap_or_else(PoisonError::into_inner) = Arc::new(context);
        Ok(())
    }

    /// Compiles and applies updated `ignore_hosts`, `allow_hosts` and `tcp_hosts` patterns
    /// immediately for subsequent connections (e.g. one-click ignore on TLS failure).
    pub fn update_host_filters(&self, options: &Options) -> Result<(), Error> {
        let compiled = HostFilter::new(options)?;
        let context = self.context();
        let mut guard = context
            .hosts
            .write()
            .unwrap_or_else(PoisonError::into_inner);
        *guard = compiled;
        Ok(())
    }

    /// The handle for resuming and killing intercepted flows.
    pub fn flow_control(&self) -> &crate::FlowControl {
        self.addons.flow_control()
    }

    /// Starts a server for each mode of the `mode` option. Fails, stopping the servers
    /// already started, if one cannot start.
    pub async fn start(&self) -> Result<RunningProxy, Error> {
        let mut servers = Vec::new();
        for spec in self.context().options.modes()? {
            match self.start_mode(spec).await {
                Ok(server) => servers.push(server),
                Err(error) => {
                    for server in servers {
                        server.shutdown().await;
                    }
                    return Err(error);
                }
            }
        }
        Ok(RunningProxy { servers })
    }

    /// Starts a server for one mode, listening where the specification (or else the options)
    /// says, and accepts connections in a background task until it is shut down.
    pub async fn start_mode(&self, spec: ModeSpec) -> Result<RunningServer, Error> {
        if matches!(
            spec.mode(),
            crate::Mode::WireGuard(_) | crate::Mode::Local(_)
        ) || spec.mode().is_datagram_reverse()
        {
            return Err(Error::UnsupportedMode(spec.to_string()));
        }
        let Some((host, port)) = self.context().options.listen_address(&spec) else {
            return Err(Error::UnsupportedMode(spec.to_string()));
        };
        // An empty host listens on all (IPv4) interfaces, like mitmproxy's default.
        let host = if host.is_empty() { "0.0.0.0" } else { &host };
        let address = mitmora_model::authority::host_port(b"", host, port);
        let resolve = |source| Error::Resolve {
            address: address.clone(),
            source,
        };
        let socket_addr = lookup_host((host, port))
            .await
            .map_err(resolve)?
            .next()
            .ok_or_else(|| resolve(std::io::ErrorKind::NotFound.into()))?;
        let bind = |source| Error::Bind {
            address: socket_addr,
            source,
        };
        let listener = listen(socket_addr).await.map_err(bind)?;
        let local_addr = listener.local_addr().map_err(bind)?;
        let (holding, released) = closing();
        let listener = Listener {
            socket: listener,
            _registration: self.listeners.register(local_addr, spec.mode()),
            _holding: holding,
        };
        let (closer, closing) = closing();
        let accepting = accept_loop(self.clone(), Arc::new(spec.clone()), listener, closing);
        let task = tokio::spawn(accepting);
        tracing::info!(%local_addr, mode = %spec, "proxy server listening");
        Ok(RunningServer {
            spec,
            local_addr,
            closer,
            released,
            task,
        })
    }

    /// Serves one already-accepted client connection in the mode `spec` until it closes.
    async fn serve_connection<S>(
        &self,
        spec: Arc<ModeSpec>,
        stream: S,
        peername: SocketAddr,
        sockname: SocketAddr,
        closing: Closing,
    ) where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let context = self.context();
        let mut client = ClientConn::new(peername, sockname, now());
        let local = peername.ip().to_canonical().is_loopback()
            || peername.ip().to_canonical() == sockname.ip().to_canonical();
        if local
            && context.options.client_process
            && let Some(ProcessLookup(lookup)) = &self.process_lookup
        {
            let lookup = Arc::clone(lookup);
            let found = tokio::task::spawn_blocking(move || lookup(peername, sockname)).await;
            client.process = found.ok().flatten();
        }
        context
            .serve_stream(spec, stream, client, None, closing)
            .await;
    }

    /// Serves a transparently captured TCP connection to its original destination, until it
    /// closes or `closing` asks for its end.
    pub async fn serve_captured<S>(
        &self,
        spec: Arc<ModeSpec>,
        stream: S,
        peername: SocketAddr,
        destination: SocketAddr,
        process: Option<mitmora_model::ProcessInfo>,
        closing: Closing,
    ) where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let mut client = ClientConn::new(peername, destination, now());
        client.process = process;
        self.context()
            .serve_stream(spec, stream, client, Some(destination), closing)
            .await;
    }
}

impl Context {
    async fn serve_stream<S>(
        self: Arc<Self>,
        spec: Arc<ModeSpec>,
        stream: S,
        client: ClientConn,
        destination: Option<SocketAddr>,
        closing: Closing,
    ) where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let addons = self.addons.clone();
        addons.client_connected(&client).await;
        let stream = Box::new(Closable::new(stream, closing.clone()));
        let mut client = Session::new(self, spec, stream, client, closing)
            .run(destination)
            .await;
        client.timestamp_end = Some(now());
        addons.client_disconnected(&client).await;
    }
}

/// The servers started for the `mode` option.
#[derive(Debug)]
pub struct RunningProxy {
    servers: Vec<RunningServer>,
}

impl RunningProxy {
    /// The address the first server is listening on (useful when its port was 0).
    pub fn local_addr(&self) -> SocketAddr {
        // `Options::validate` requires a mode and `start` fails unless every mode started.
        self.servers.first().map_or(
            SocketAddr::from(([0, 0, 0, 0], 0)),
            RunningServer::local_addr,
        )
    }

    /// The running servers, in the order of the `mode` option.
    pub fn servers(&self) -> &[RunningServer] {
        &self.servers
    }

    /// Shuts every server down (see [`RunningServer::shutdown`]).
    pub async fn shutdown(self) {
        for server in self.servers {
            server.shutdown().await;
        }
    }
}

/// A server running one proxy mode. Dropping it stops it like [`RunningServer::shutdown`], but
/// without waiting for its connections to end.
#[derive(Debug)]
pub struct RunningServer {
    spec: ModeSpec,
    local_addr: SocketAddr,
    closer: Closer,
    /// Resolves once the server has let go of its [`Listener`].
    released: Closing,
    task: JoinHandle<()>,
}

impl RunningServer {
    /// The mode the server runs.
    pub fn spec(&self) -> &ModeSpec {
        &self.spec
    }

    /// The address the server is listening on.
    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Stops accepting connections and returns as soon as the address is free, so that another
    /// server can take it over while the open connections end. [`RunningServer::shutdown`]
    /// waits for those.
    pub async fn release(&self) {
        self.closer.close();
        self.released.requested().await;
    }

    /// Stops accepting connections, closes the server's client connections and waits until
    /// every flow on them has ended.
    pub async fn shutdown(self) {
        self.closer.close();
        if let Err(error) = self.task.await {
            tracing::warn!(%error, "proxy accept task failed");
        }
    }
}

/// Opens a listening socket. An address that is in use gets a moment to become free: a listener
/// closed just now can linger, as on Unix a program being started, to read the system settings
/// for example, holds copies of all our sockets until it runs.
async fn listen(address: SocketAddr) -> std::io::Result<TcpListener> {
    for _ in 0..20 {
        match TcpListener::bind(address).await {
            Err(error) if error.kind() == std::io::ErrorKind::AddrInUse => {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            result => return result,
        }
    }
    TcpListener::bind(address).await
}

/// Most client connections one listener serves at once.
const MAX_CONNECTIONS: usize = 4096;

/// The listening socket of a server and what tells others about it, given up together.
struct Listener {
    socket: TcpListener,
    _registration: ListenerGuard,
    _holding: Closer,
}

async fn accept_loop(proxy: Proxy, spec: Arc<ModeSpec>, listener: Listener, closing: Closing) {
    let mut connections = JoinSet::new();
    loop {
        tokio::select! {
            () = closing.requested() => break,
            Some(_) = connections.join_next(), if !connections.is_empty() => {}
            // At the connection limit new clients wait in the listen backlog.
            accepted = listener.socket.accept(),
                if connections.len() < MAX_CONNECTIONS => match accepted {
                Ok((stream, peername)) => {
                    let sockname = stream.local_addr().unwrap_or(peername);
                    proxy.listeners.record_local(sockname);
                    if let Err(error) = stream.set_nodelay(true) {
                        tracing::debug!(%error, "cannot disable Nagle's algorithm");
                    }
                    let (proxy, spec) = (proxy.clone(), Arc::clone(&spec));
                    let closing = closing.clone();
                    connections.spawn(async move {
                        proxy
                            .serve_connection(spec, stream, peername, sockname, closing)
                            .await;
                    });
                }
                Err(error) => {
                    // Typically a per-connection error (reset before accept) or fd exhaustion;
                    // back off briefly so the latter does not spin.
                    tracing::warn!(%error, "accept failed");
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
            },
        }
    }
    // New clients are refused while the open connections end.
    drop(listener);
    closing.join(connections).await;
}
