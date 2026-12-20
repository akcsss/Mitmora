//! Service trait implementations (`ModeService`, `OptionService`, `SystemService`,
//! `EventService`, `PluginService`) on [`Runtime`].

pub(crate) mod batch;
pub(crate) mod flows;
pub(crate) mod har;
pub(crate) mod payload;

use std::collections::BTreeMap;
use std::net::{Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::PoisonError;

use async_trait::async_trait;
use mitmora_platform::{CertTrustStatus, DEFAULT_PROXY_BYPASS};
use mitmora_plugin_api::{ExtensionPointName, PluginId, PluginUpdate, RawExtension};
use mitmora_plugins::{
    BusEvent, InstallPreview, LoadedKeymap, LoadedLocale, LoadedTheme, PluginLogEntry,
};
use mitmora_proxy::{Mode, ModeSpec, Options, RunningServer};
use tokio::sync::broadcast;

use crate::capture::RunningCapture;
use crate::plugins::catalog::PluginCatalog;
use crate::service::{
    EventService, MCP_RESTRICTED_OPTIONS, ModeService, ModeState, ModeStatus, OptionGroup,
    OptionKind, OptionMeta, OptionService, OptionValue, PluginService, PluginSummary, ServiceError,
    SystemProxyStatus, SystemService, TlsFailureRecord,
};
use crate::{FlowService, Runtime};

/// Tracks dynamically started/stopped mode servers for [`ModeService`].
#[derive(Debug, Default)]
pub(crate) struct ModeTracker {
    entries: BTreeMap<String, ModeEntry>,
}

#[derive(Debug)]
struct ModeEntry {
    server: Option<RunningMode>,
    state: ModeState,
    listen_addr: Option<SocketAddr>,
}

#[derive(Debug)]
pub(crate) enum RunningMode {
    Proxy(RunningServer),
    Capture(RunningCapture),
}

impl RunningMode {
    pub(crate) async fn shutdown(self) {
        match self {
            Self::Proxy(server) => server.shutdown().await,
            Self::Capture(server) => server.shutdown().await,
        }
    }
}

impl ModeTracker {
    pub(crate) fn with_configured(specs: &[String]) -> Self {
        let mut entries = BTreeMap::new();
        for spec in specs {
            entries.insert(
                spec.clone(),
                ModeEntry {
                    server: None,
                    state: ModeState::Stopped,
                    listen_addr: None,
                },
            );
        }
        Self { entries }
    }

    pub(crate) fn statuses(&self) -> Vec<ModeStatus> {
        self.entries
            .iter()
            .map(|(spec, entry)| ModeStatus {
                spec: spec.clone(),
                state: match &entry.server {
                    Some(RunningMode::Capture(server)) if server.is_finished() => {
                        ModeState::Failed {
                            reason: "capture source stopped".into(),
                        }
                    }
                    _ => entry.state.clone(),
                },
                listen_addr: entry.listen_addr,
            })
            .collect()
    }

    pub(crate) fn register_running(&mut self, server: RunningMode) -> ModeStatus {
        let (spec, addr) = match &server {
            RunningMode::Proxy(server) => (server.spec().to_string(), Some(server.local_addr())),
            RunningMode::Capture(server) => (server.spec.clone(), server.listen_addr),
        };
        let status = ModeStatus {
            spec: spec.clone(),
            state: ModeState::Running,
            listen_addr: addr,
        };
        self.entries.insert(
            spec,
            ModeEntry {
                server: Some(server),
                state: ModeState::Running,
                listen_addr: addr,
            },
        );
        status
    }

    pub(crate) fn record_failure(&mut self, spec: &str, reason: String) {
        self.entries.insert(
            spec.to_owned(),
            ModeEntry {
                server: None,
                state: ModeState::Failed { reason },
                listen_addr: None,
            },
        );
    }

    pub(crate) fn take_running(&mut self, spec: &str) -> Option<RunningMode> {
        let entry = self.entries.get_mut(spec)?;
        entry.state = ModeState::Stopped;
        entry.listen_addr = None;
        entry.server.take()
    }

    pub(crate) fn take_all_running(&mut self) -> Vec<RunningMode> {
        let mut servers = Vec::new();
        for entry in self.entries.values_mut() {
            entry.state = ModeState::Stopped;
            entry.listen_addr = None;
            if let Some(server) = entry.server.take() {
                servers.push(server);
            }
        }
        servers
    }
}

#[async_trait]
impl ModeService for Runtime {
    fn modes(&self) -> Vec<ModeStatus> {
        self.modes
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .statuses()
    }

    async fn start_mode(&self, spec: &str) -> Result<ModeStatus, ServiceError> {
        let _change = self.mode_changes.lock().await;
        let parsed = ModeSpec::parse(spec)
            .map_err(|err| ServiceError::new("invalid_mode", err.to_string()))?;
        let canonical = parsed.to_string();
        {
            let guard = self.modes.lock().unwrap_or_else(PoisonError::into_inner);
            let active = guard.statuses();
            if let Some(existing) = active
                .iter()
                .find(|s| s.spec == canonical && s.state == ModeState::Running)
            {
                return Ok(existing.clone());
            }
            if matches!(parsed.mode(), Mode::Local(_))
                && active.iter().any(|status| {
                    status.state == ModeState::Running
                        && ModeSpec::parse(&status.spec)
                            .is_ok_and(|spec| matches!(spec.mode(), Mode::Local(_)))
                })
            {
                return Err(ServiceError::new(
                    "mode_already_running",
                    "stop the running local capture first",
                ));
            }
        }
        let server = match parsed.mode() {
            mode if matches!(mode, Mode::WireGuard(_) | Mode::Local(_))
                || mode.is_datagram_reverse() =>
            {
                self.start_capture(parsed).await.map(RunningMode::Capture)
            }
            _ => self
                .proxy
                .start_mode(parsed)
                .await
                .map(RunningMode::Proxy)
                .map_err(|err| ServiceError::new("mode_start_failed", err.to_string())),
        };
        match server {
            Ok(server) => {
                let status = self
                    .modes
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .register_running(server);
                self.bus.publish(BusEvent::ModeChanged {
                    spec: status.spec.clone(),
                });
                Ok(status)
            }
            Err(err) => {
                let reason = err.message.clone();
                self.modes
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .record_failure(&canonical, reason);
                self.bus.publish(BusEvent::ModeChanged { spec: canonical });
                Err(err)
            }
        }
    }

    fn wireguard_client_config(&self, spec: &str) -> Option<String> {
        let modes = self.modes.lock().unwrap_or_else(PoisonError::into_inner);
        match modes.entries.get(spec)?.server.as_ref()? {
            RunningMode::Capture(server) if !server.is_finished() => server.client_config.clone(),
            _ => None,
        }
    }

    fn local_capture_available(&self) -> bool {
        mitmora_capture::local_capture_available()
    }

    fn capture_processes(&self) -> Vec<crate::CaptureProcess> {
        mitmora_capture::capture_processes()
    }

    async fn stop_mode(&self, spec: &str) -> Result<(), ServiceError> {
        let _change = self.mode_changes.lock().await;
        let server = self
            .modes
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take_running(spec);
        let Some(server) = server else {
            return Err(ServiceError::new(
                "mode_not_running",
                format!("mode `{spec}` is not running"),
            ));
        };
        server.shutdown().await;
        self.bus.publish(BusEvent::ModeChanged {
            spec: spec.to_owned(),
        });
        drop(_change);
        self.release_system_proxy_without_listener();
        self.settle_orphaned_flows_if_idle();
        Ok(())
    }
}

enum HttpChange<'a> {
    Lan(bool),
    Port(u16),
    Upstream(&'a str),
}

fn mode_head(spec: &str) -> &str {
    spec.rsplit_once('@').map_or(spec, |(head, _)| head)
}

fn parse_mode(spec: &str) -> Result<ModeSpec, ServiceError> {
    ModeSpec::parse(spec).map_err(|err| ServiceError::new("invalid_mode", err.to_string()))
}

fn http_spec(spec: &str) -> bool {
    ModeSpec::parse(spec).is_ok_and(|spec| matches!(spec.mode(), Mode::Regular | Mode::Upstream(_)))
}

impl Runtime {
    /// Settles any `live` or `intercepted` flows left in the store after all capture/proxy
    /// modes have stopped so aborted connection tasks never leave permanently live flows.
    pub(crate) fn settle_orphaned_flows_if_idle(&self) {
        let any_running = ModeService::modes(self)
            .iter()
            .any(|m| m.state == ModeState::Running);
        if any_running {
            return;
        }
        for id in self.interception.intercepted() {
            let _ = self.interception.kill(id);
        }
        let now_secs = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0.0, |d| d.as_secs_f64());
        for flow in self.store.all() {
            let stale = match flow.as_ref() {
                mitmora_model::Flow::Http(http) => http.live || http.intercepted,
                mitmora_model::Flow::Tcp(t)
                | mitmora_model::Flow::Udp(t)
                | mitmora_model::Flow::Dns(t) => t.live,
                _ => false,
            };
            if stale {
                self.store.update_runtime_state(flow.id(), |f| match f {
                    mitmora_model::Flow::Http(http) => {
                        http.live = false;
                        http.intercepted = false;
                        if http.response.is_none() && http.error.is_none() {
                            http.error = Some(mitmora_model::FlowError {
                                msg: "Proxy stopped.".to_owned(),
                                timestamp: now_secs,
                            });
                        }
                    }
                    mitmora_model::Flow::Tcp(t)
                    | mitmora_model::Flow::Udp(t)
                    | mitmora_model::Flow::Dns(t) => {
                        t.live = false;
                    }
                    _ => {}
                });
            }
        }
    }

    /// Changes only the HTTP listener. An upstream chain remains session-local.
    pub async fn set_proxy_lan(&self, enabled: bool) -> Result<ModeStatus, ServiceError> {
        self.change_http_listener(HttpChange::Lan(enabled)).await
    }

    /// Binds the new port before retiring the old listener.
    pub async fn set_proxy_port(&self, port: u16) -> Result<ModeStatus, ServiceError> {
        if port == 0 {
            return Err(ServiceError::new(
                "invalid_option",
                "Expected a port from 1 to 65535",
            ));
        }
        self.change_http_listener(HttpChange::Port(port)).await
    }

    /// Forwards the primary HTTP listener through the detected upstream.
    pub async fn start_chained_upstream(&self, url: &str) -> Result<ModeStatus, ServiceError> {
        self.change_http_listener(HttpChange::Upstream(url)).await
    }

    /// User-facing fallback when the configured proxy is stopped or failed to bind.
    pub fn configured_http_address(&self) -> Option<(String, u16)> {
        let options = self
            .options_state
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        options.mode.iter().find_map(|name| {
            let spec = ModeSpec::parse(name).ok()?;
            matches!(spec.mode(), Mode::Regular | Mode::Upstream(_))
                .then(|| options.listen_address(&spec))?
        })
    }

    async fn change_http_listener(
        &self,
        change: HttpChange<'_>,
    ) -> Result<ModeStatus, ServiceError> {
        let _change = self.mode_changes.lock().await;
        let current = self.primary_proxy_mode();
        let mut options = self
            .options_state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        let previous = current.as_ref().map(|(_, addr)| *addr);
        let (old_spec, mut host, mut port) = if let Some((mode, addr)) = current {
            (mode.spec, addr.ip().to_string(), addr.port())
        } else {
            if let HttpChange::Upstream(url) = change {
                drop(_change);
                return self.start_mode(&format!("upstream:{url}")).await;
            }
            let failed = self
                .modes()
                .into_iter()
                .find(|mode| {
                    matches!(change, HttpChange::Port(_))
                        && matches!(mode.state, ModeState::Failed { .. })
                        && options.mode.contains(&mode.spec)
                        && http_spec(&mode.spec)
                })
                .ok_or_else(|| {
                    ServiceError::new("mode_not_running", "HTTP proxy is not running")
                })?;
            let parsed = parse_mode(&failed.spec)?;
            (
                failed.spec,
                parsed.listen_host(&options.listen_host).to_owned(),
                0,
            )
        };
        let head = match change {
            HttpChange::Upstream(url) => format!("upstream:{url}"),
            HttpChange::Lan(enabled) => {
                host = if enabled { "0.0.0.0" } else { "127.0.0.1" }.into();
                mode_head(&old_spec).to_owned()
            }
            HttpChange::Port(next) => {
                port = next;
                mode_head(&old_spec).to_owned()
            }
        };
        let parsed = parse_mode(&format!("{head}@{host}:{port}"))?;
        // Persist the configured HTTP mode, never the temporary chain or global defaults.
        let saved = if matches!(change, HttpChange::Upstream(_)) {
            None
        } else {
            let index = options
                .mode
                .iter()
                .position(|s| s == &old_spec)
                .or_else(|| options.mode.iter().position(|s| http_spec(s)))
                .ok_or_else(|| ServiceError::new("invalid_mode", "No configured HTTP proxy"))?;
            options.mode[index] = format!("{}@{host}:{port}", mode_head(&options.mode[index]));
            options
                .validate()
                .map_err(|err| ServiceError::new("invalid_option", err.to_string()))?;
            Some(options.mode)
        };
        let same_port = previous.is_some_and(|old| old.port() == port);
        if same_port {
            self.retire_http(&old_spec).await;
        }
        let result = self.bind_http(parsed, previous, saved).await;
        let server = match result {
            Ok(server) => server,
            Err(err) => {
                if let Some(old) = previous.filter(|_| same_port) {
                    let restore = parse_mode(&format!(
                        "{}@{}:{}",
                        mode_head(&old_spec),
                        old.ip(),
                        old.port()
                    ))?;
                    match self.proxy.start_mode(restore).await {
                        Ok(server) => {
                            self.publish_http(server);
                        }
                        Err(restore) => {
                            let reason = format!("{}; restore failed: {restore}", err.message);
                            self.modes
                                .lock()
                                .unwrap_or_else(PoisonError::into_inner)
                                .record_failure(&old_spec, reason.clone());
                            self.bus.publish(BusEvent::ModeChanged { spec: old_spec });
                            self.release_system_proxy_without_listener();
                            return Err(ServiceError::new("mode_start_failed", reason));
                        }
                    }
                }
                return Err(err);
            }
        };
        if !same_port {
            self.retire_http(&old_spec).await;
        }
        Ok(self.publish_http(server))
    }

    async fn retire_http(&self, spec: &str) {
        let old = self
            .modes
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .entries
            .remove(spec);
        if let Some(server) = old.and_then(|entry| entry.server) {
            server.shutdown().await;
        }
    }

    fn publish_http(&self, server: RunningServer) -> ModeStatus {
        let status = self
            .modes
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .register_running(RunningMode::Proxy(server));
        self.bus.publish(BusEvent::ModeChanged {
            spec: status.spec.clone(),
        });
        status
    }

    async fn bind_http(
        &self,
        parsed: ModeSpec,
        previous: Option<SocketAddr>,
        saved: Option<Vec<String>>,
    ) -> Result<RunningServer, ServiceError> {
        let server = self
            .proxy
            .start_mode(parsed)
            .await
            .map_err(|err| ServiceError::new("mode_start_failed", err.to_string()))?;
        let next = server.local_addr();
        let apply = || -> Result<(), ServiceError> {
            let mut target = self
                .system_proxy_target_addr
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            let owned = target.is_some() && *target == previous;
            let manager = self.system_proxy.as_ref().filter(|_| {
                owned
                    && previous
                        .is_some_and(|old| system_proxy_target(old) != system_proxy_target(next))
            });
            if let Some(mgr) = manager {
                mgr.enable(&system_proxy_target(next), DEFAULT_PROXY_BYPASS)
                    .map_err(|err| map_platform_error("system_proxy_enable_failed", err))?;
            }
            if let Some(modes) = saved
                && let Err(err) = self.set_option("mode", modes, false)
            {
                if let (Some(mgr), Some(old)) = (manager, previous) {
                    mgr.enable(&system_proxy_target(old), DEFAULT_PROXY_BYPASS)
                        .map_err(|err| map_platform_error("system_proxy_enable_failed", err))?;
                }
                return Err(err);
            }
            if owned {
                *target = Some(next);
            }
            Ok(())
        };
        if let Err(err) = apply() {
            server.shutdown().await;
            return Err(err);
        }
        Ok(server)
    }

    /// Restores the user's system proxy once the exact listener it points to is no longer
    /// running, so the OS is never left pointing at a closed port.
    pub(crate) fn release_system_proxy_without_listener(&self) {
        let Some(mgr) = &self.system_proxy else {
            return;
        };
        if !mgr.is_owned_by_mitmora() {
            return;
        }
        let bound_addr = *self
            .system_proxy_target_addr
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let still_serving = match bound_addr {
            Some(target) => ModeService::modes(self).iter().any(|m| {
                m.state == ModeState::Running
                    && m.listen_addr == Some(target)
                    && ModeSpec::parse(&m.spec).is_ok_and(|spec| {
                        matches!(
                            spec.mode(),
                            mitmora_proxy::Mode::Regular | mitmora_proxy::Mode::Upstream(_)
                        )
                    })
            }),
            None => self.primary_proxy_mode().is_some(),
        };
        if still_serving {
            return;
        }
        match mgr.disable() {
            Ok(_) => {
                *self
                    .system_proxy_target_addr
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner) = None;
                tracing::info!("listener stopped; restored the previous system proxy");
            }
            Err(err) => tracing::warn!(%err, "cannot restore the system proxy"),
        }
    }
}

fn option_metas(
    opts: &Options,
    rules: &crate::RuleOptions,
    intercept: Option<String>,
    intercept_active: bool,
) -> Vec<OptionMeta> {
    let defaults = Options::default();
    let rule_defaults = crate::RuleOptions::default();
    let restricted = |name: &str| MCP_RESTRICTED_OPTIONS.contains(&name);
    let item = |name: &str,
                group: OptionGroup,
                kind: OptionKind,
                value: OptionValue,
                default: OptionValue,
                desc: &str| OptionMeta {
        name: name.to_owned(),
        group,
        kind,
        value,
        default,
        description: desc.to_owned(),
        mcp_restricted: restricted(name),
    };
    vec![
        item(
            "listen_host",
            OptionGroup::Proxy,
            OptionKind::String,
            OptionValue::String(opts.listen_host.clone()),
            OptionValue::String(defaults.listen_host.clone()),
            "Address the proxy binds to.",
        ),
        item(
            "listen_port",
            OptionGroup::Proxy,
            OptionKind::OptionalString,
            OptionValue::OptionalString(opts.listen_port.map(|p| p.to_string())),
            OptionValue::OptionalString(defaults.listen_port.map(|p| p.to_string())),
            "Override default listen port for proxy modes.",
        ),
        item(
            "mode",
            OptionGroup::Proxy,
            OptionKind::StringList,
            OptionValue::StringList(opts.mode.clone()),
            OptionValue::StringList(defaults.mode.clone()),
            "Active proxy mode specifications.",
        ),
        item(
            "upstream_proxy",
            OptionGroup::Proxy,
            OptionKind::OptionalString,
            OptionValue::OptionalString(opts.upstream_proxy.as_ref().map(ToString::to_string)),
            OptionValue::OptionalString(None),
            "Outbound proxy for regular and SOCKS5 listeners. Leave empty for direct connections.",
        ),
        item(
            "upstream_auth",
            OptionGroup::Proxy,
            OptionKind::OptionalString,
            OptionValue::OptionalString(opts.upstream_auth.as_ref().map(|_| "****".to_owned())),
            OptionValue::OptionalString(None),
            "HTTP Basic or SOCKS5 credentials for the upstream proxy.",
        ),
        item(
            "ssl_insecure",
            OptionGroup::Tls,
            OptionKind::Bool,
            OptionValue::Bool(opts.ssl_insecure),
            OptionValue::Bool(defaults.ssl_insecure),
            "Do not verify upstream TLS certificates.",
        ),
        item(
            "upstream_cert",
            OptionGroup::Tls,
            OptionKind::Bool,
            OptionValue::Bool(opts.upstream_cert),
            OptionValue::Bool(defaults.upstream_cert),
            "Connect to upstream server to copy certificate names.",
        ),
        item(
            "http2",
            OptionGroup::Protocol,
            OptionKind::Bool,
            OptionValue::Bool(opts.http2),
            OptionValue::Bool(defaults.http2),
            "Enable HTTP/2 support.",
        ),
        item(
            "websocket",
            OptionGroup::Protocol,
            OptionKind::Bool,
            OptionValue::Bool(opts.websocket),
            OptionValue::Bool(defaults.websocket),
            "Intercept and record WebSocket messages.",
        ),
        item(
            "rawtcp",
            OptionGroup::Protocol,
            OptionKind::Bool,
            OptionValue::Bool(opts.rawtcp),
            OptionValue::Bool(defaults.rawtcp),
            "Record non-HTTP TCP streams as TCP flows.",
        ),
        #[cfg(windows)]
        item(
            "client_process",
            OptionGroup::Protocol,
            OptionKind::Bool,
            OptionValue::Bool(opts.client_process),
            OptionValue::Bool(defaults.client_process),
            "Attribute proxy clients on this machine to their process (Windows).",
        ),
        item(
            "validate_inbound_headers",
            OptionGroup::Protocol,
            OptionKind::Bool,
            OptionValue::Bool(opts.validate_inbound_headers),
            OptionValue::Bool(defaults.validate_inbound_headers),
            "Reject malformed headers that could allow request smuggling.",
        ),
        item(
            "store_streamed_bodies",
            OptionGroup::Protocol,
            OptionKind::Bool,
            OptionValue::Bool(opts.store_streamed_bodies),
            OptionValue::Bool(defaults.store_streamed_bodies),
            "Keep full streamed bodies and connection messages in memory.",
        ),
        item(
            "body_size_limit",
            OptionGroup::Protocol,
            OptionKind::OptionalString,
            OptionValue::OptionalString(opts.body_size_limit.map(|n| n.to_string())),
            OptionValue::OptionalString(defaults.body_size_limit.map(|n| n.to_string())),
            "Maximum buffered body size in bytes.",
        ),
        item(
            "stream_large_bodies",
            OptionGroup::Protocol,
            OptionKind::OptionalString,
            OptionValue::OptionalString(opts.stream_large_bodies.map(|n| n.to_string())),
            OptionValue::OptionalString(defaults.stream_large_bodies.map(|n| n.to_string())),
            "Stream bodies larger than this size without buffering.",
        ),
        item(
            "show_ignored_hosts",
            OptionGroup::Hosts,
            OptionKind::Bool,
            OptionValue::Bool(opts.show_ignored_hosts),
            OptionValue::Bool(defaults.show_ignored_hosts),
            "Record ignored connections as raw TCP flows.",
        ),
        item(
            "ignore_hosts",
            OptionGroup::Hosts,
            OptionKind::StringList,
            OptionValue::StringList(opts.ignore_hosts.clone()),
            OptionValue::StringList(defaults.ignore_hosts.clone()),
            "Regex patterns of host:port destinations passed through without TLS interception.",
        ),
        item(
            "allow_hosts",
            OptionGroup::Hosts,
            OptionKind::StringList,
            OptionValue::StringList(opts.allow_hosts.clone()),
            OptionValue::StringList(defaults.allow_hosts.clone()),
            "Opposite of ignore_hosts: only matching host:port destinations are intercepted.",
        ),
        item(
            "tcp_hosts",
            OptionGroup::Hosts,
            OptionKind::StringList,
            OptionValue::StringList(opts.tcp_hosts.clone()),
            OptionValue::StringList(defaults.tcp_hosts.clone()),
            "Regex patterns of hosts handled as raw TCP.",
        ),
        item(
            "intercept",
            OptionGroup::Interception,
            OptionKind::OptionalString,
            OptionValue::OptionalString(intercept),
            OptionValue::OptionalString(None),
            "Filter expression for flows paused at interception breakpoints.",
        ),
        item(
            "intercept_active",
            OptionGroup::Interception,
            OptionKind::Bool,
            OptionValue::Bool(intercept_active),
            OptionValue::Bool(false),
            "Whether interception breakpoints are active.",
        ),
        item(
            "stickycookie",
            OptionGroup::Rules,
            OptionKind::OptionalString,
            OptionValue::OptionalString(rules.stickycookie.clone()),
            OptionValue::OptionalString(rule_defaults.stickycookie.clone()),
            "Filter expression for requests that automatically receive remembered cookies.",
        ),
        item(
            "anticache",
            OptionGroup::Rules,
            OptionKind::Bool,
            OptionValue::Bool(rules.anticache),
            OptionValue::Bool(rule_defaults.anticache),
            "Strip conditional request headers (If-Modified-Since / If-None-Match).",
        ),
        item(
            "anticomp",
            OptionGroup::Rules,
            OptionKind::Bool,
            OptionValue::Bool(rules.anticomp),
            OptionValue::Bool(rule_defaults.anticomp),
            "Request uncompressed responses (Accept-Encoding: identity).",
        ),
        item(
            "modify_headers",
            OptionGroup::Rules,
            OptionKind::StringList,
            OptionValue::StringList(rules.modify_headers.clone()),
            OptionValue::StringList(rule_defaults.modify_headers.clone()),
            "Header modification rules (`[/filter]/name/value`).",
        ),
        item(
            "modify_body",
            OptionGroup::Rules,
            OptionKind::StringList,
            OptionValue::StringList(rules.modify_body.clone()),
            OptionValue::StringList(rule_defaults.modify_body.clone()),
            "Body rewrite rules (`[/filter]/regex/replacement`).",
        ),
        item(
            "map_remote",
            OptionGroup::Rules,
            OptionKind::StringList,
            OptionValue::StringList(rules.map_remote.clone()),
            OptionValue::StringList(rule_defaults.map_remote.clone()),
            "Remote URL rewrite rules (`[/filter]/url-regex/replacement`).",
        ),
        item(
            "map_local",
            OptionGroup::Rules,
            OptionKind::StringList,
            OptionValue::StringList(rules.map_local.clone()),
            OptionValue::StringList(rule_defaults.map_local.clone()),
            "Local file mapping rules (`[/filter]/url-regex/path`).",
        ),
        item(
            "block_list",
            OptionGroup::Rules,
            OptionKind::StringList,
            OptionValue::StringList(rules.block_list.clone()),
            OptionValue::StringList(rule_defaults.block_list.clone()),
            "Request blocking rules (`/filter/status`).",
        ),
    ]
}

impl OptionService for Runtime {
    fn list_options(&self) -> Vec<OptionMeta> {
        let opts = self
            .options_state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        let rules = self.plugins.rule_options();
        option_metas(
            &opts,
            &rules,
            self.interception.filter(),
            self.is_intercept_active(),
        )
    }

    fn get_option(&self, name: &str) -> Result<OptionMeta, ServiceError> {
        self.list_options()
            .into_iter()
            .find(|opt| opt.name == name)
            .ok_or_else(|| ServiceError::new("unknown_option", format!("unknown option `{name}`")))
    }

    fn set_option(
        &self,
        name: &str,
        values: Vec<String>,
        enforce_mcp_restrictions: bool,
    ) -> Result<OptionMeta, ServiceError> {
        if enforce_mcp_restrictions && MCP_RESTRICTED_OPTIONS.contains(&name) {
            return Err(ServiceError::new(
                "option_restricted",
                format!(
                    "option `{name}` cannot be modified via MCP. {}",
                    crate::service::options::desktop_hint(name)
                ),
            ));
        }

        if name == "intercept" {
            let filter = values.first().map(String::as_str);
            FlowService::set_intercept_filter(
                self,
                filter.map(str::trim).filter(|s| !s.is_empty()),
            )?;
            return self.get_option(name);
        }
        if name == "intercept_active" {
            let raw = values.first().map(String::as_str).unwrap_or("");
            let active = match raw.to_ascii_lowercase().as_str() {
                "true" | "1" | "yes" | "on" => true,
                "false" | "0" | "no" | "off" => false,
                _ => {
                    return Err(ServiceError::new(
                        "invalid_option",
                        format!("invalid boolean `{raw}` for `intercept_active`"),
                    ));
                }
            };
            if active && !self.is_plugin_active(crate::INTERCEPT_PLUGIN_ID) {
                return Err(ServiceError::new(
                    "plugin_inactive",
                    "the interception plugin is inactive",
                ));
            }
            FlowService::set_intercept_active(self, active);
            return self.get_option(name);
        }

        if crate::RuleOptions::NAMES.contains(&name) {
            let refs: Vec<&str> = values.iter().map(String::as_str).collect();
            if enforce_mcp_restrictions {
                let uses_file = crate::RuleOptions::references_local_file(name, &refs)
                    .map_err(|err| ServiceError::new("invalid_option", err.to_string()))?;
                if uses_file {
                    return Err(ServiceError::new(
                        "option_restricted",
                        format!(
                            "local file references in `{name}` are not permitted via MCP. Use Settings → Rules on the desktop."
                        ),
                    ));
                }
            }
            self.plugins.set_rule_option(name, &refs)?;
            self.bus.publish(BusEvent::OptionChanged {
                name: name.to_owned(),
            });
            return self.get_option(name);
        }

        let refs: Vec<&str> = values.iter().map(String::as_str).collect();
        {
            let mut guard = self
                .options_state
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            let mut candidate = guard.clone();
            candidate
                .set(name, &refs)
                .map_err(|err| ServiceError::new("invalid_option", err.to_string()))?;
            candidate
                .validate()
                .map_err(|err| ServiceError::new("invalid_option", err.to_string()))?;
            // A password for one endpoint must never follow a switch to another one.
            if name == "upstream_proxy" && guard.upstream_proxy != candidate.upstream_proxy {
                candidate.upstream_auth = None;
                candidate.upstream_auth_server = None;
            }
            if name == "upstream_auth"
                && candidate.upstream_auth.is_some()
                && candidate.upstream_auth_server.is_none()
            {
                let running = self
                    .modes
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .statuses();
                let mut unique = None;
                let mut ambiguous = false;
                for status in running {
                    if status.state == ModeState::Running
                        && let Ok(spec) = ModeSpec::parse(&status.spec)
                        && let Mode::Upstream(target) = spec.mode()
                    {
                        match &unique {
                            None => unique = Some(target.clone()),
                            Some(existing) if existing == target => {}
                            Some(_) => {
                                ambiguous = true;
                                break;
                            }
                        }
                    }
                }
                if !ambiguous {
                    candidate.upstream_auth_server = unique;
                }
            }
            // New connections use the new value at once, so the value shown is the value in
            // effect; open connections keep the options they started with.
            self.proxy
                .reconfigure(candidate.clone())
                .map_err(|err| ServiceError::new("invalid_option", err.to_string()))?;
            *guard = candidate;
        }
        // Agents change options for a task; only the user's own choices outlive the session.
        if !enforce_mcp_restrictions {
            // The option is in effect; a failed save shows in `settings_save_error`.
            let _ = self.settings.update(|settings| {
                // Even explicit user credentials are memory-only.
                settings.options.remove("upstream_auth");
                if name != "upstream_auth" {
                    settings.options.insert(name.to_owned(), values);
                }
            });
        }
        self.bus.publish(BusEvent::OptionChanged {
            name: name.to_owned(),
        });
        self.get_option(name)
    }

    fn add_ignore_host(&self, host: &str, port: u16) -> Result<String, ServiceError> {
        let escaped = escape_regex_literal(host);
        let pattern = format!("^{escaped}:{port}$");
        {
            let mut guard = self
                .options_state
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            if !guard.ignore_hosts.contains(&pattern) {
                let mut candidate = guard.clone();
                candidate.ignore_hosts.push(pattern.clone());
                self.proxy
                    .update_host_filters(&candidate)
                    .map_err(|err| ServiceError::new("invalid_option", err.to_string()))?;
                let _ = self.settings.update(|settings| {
                    let hosts = candidate.ignore_hosts.clone();
                    settings.options.insert("ignore_hosts".into(), hosts);
                });
                *guard = candidate;
            }
        }
        self.tls_failures.mark_ignored(host, port);
        self.bus.publish(BusEvent::OptionChanged {
            name: "ignore_hosts".into(),
        });
        Ok(pattern)
    }
}

/// The address other programs use to reach a listener: a wildcard bind is reached through
/// the loopback address.
fn system_proxy_target(addr: std::net::SocketAddr) -> String {
    let ip = match addr.ip() {
        std::net::IpAddr::V4(ip) if ip.is_unspecified() => std::net::Ipv4Addr::LOCALHOST.into(),
        std::net::IpAddr::V6(ip) if ip.is_unspecified() => std::net::Ipv6Addr::LOCALHOST.into(),
        ip => ip,
    };
    std::net::SocketAddr::new(ip, addr.port()).to_string()
}

fn escape_regex_literal(input: &str) -> String {
    let mut out = String::with_capacity(input.len() + 8);
    for ch in input.chars() {
        if matches!(
            ch,
            '\\' | '.' | '+' | '*' | '?' | '(' | ')' | '|' | '[' | ']' | '{' | '}' | '^' | '$'
        ) {
            out.push('\\');
        }
        out.push(ch);
    }
    out
}

impl Runtime {
    fn save_plugin_settings(&self) {
        let plugins = self.plugins.settings();
        let _ = self.settings.update(|settings| settings.plugins = plugins);
    }
}

impl SystemService for Runtime {
    fn ui_preferences(&self) -> serde_json::Value {
        self.settings.snapshot().ui
    }

    fn set_ui_preferences(&self, preferences: serde_json::Value) -> Result<(), ServiceError> {
        self.settings
            .update(|settings| settings.ui = preferences)
            .map_err(|message| ServiceError::new("settings_save_failed", message))
    }

    fn settings_save_error(&self) -> Option<String> {
        self.settings.save_error()
    }

    fn ca_certificate_pem(&self) -> String {
        self.ca_pem.clone()
    }

    fn ca_certificate_der(&self) -> Vec<u8> {
        self.ca_der.clone()
    }

    fn ca_certificate_p12(&self) -> Result<Vec<u8>, ServiceError> {
        self.ca_p12
            .clone()
            .map_err(|msg| ServiceError::new("ca_p12_failed", msg))
    }

    fn ca_dir(&self) -> Option<PathBuf> {
        self.ca_dir.clone()
    }

    fn cert_trust_is_system_wide(&self) -> bool {
        self.cert_trust.is_system_wide()
    }

    fn cert_trust_status(&self) -> CertTrustStatus {
        self.cert_trust
            .is_trusted(&self.ca_der)
            .unwrap_or(CertTrustStatus::Unsupported)
    }

    fn install_ca_cert(&self) -> Result<(), ServiceError> {
        self.cert_trust
            .install(&self.ca_der)
            .map_err(|e| map_platform_error("cert_install_failed", e))
    }

    fn uninstall_ca_cert(&self) -> Result<bool, ServiceError> {
        self.cert_trust
            .uninstall(&self.ca_der)
            .map_err(|e| map_platform_error("cert_uninstall_failed", e))
    }

    fn system_proxy_status(&self) -> SystemProxyStatus {
        let Some(mgr) = &self.system_proxy else {
            return SystemProxyStatus::default();
        };
        let detected = self
            .detected_upstream
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        match mgr.current() {
            Ok(snap) => SystemProxyStatus {
                supported: true,
                enabled: snap.enabled,
                owned_by_mitmora: mgr.is_owned_by_mitmora(),
                server: snap.server,
                detected_upstream: detected,
            },
            Err(_) => SystemProxyStatus {
                supported: false,
                enabled: false,
                owned_by_mitmora: false,
                server: None,
                detected_upstream: detected,
            },
        }
    }

    fn enable_system_proxy(&self) -> Result<SystemProxyStatus, ServiceError> {
        let Some(mgr) = &self.system_proxy else {
            return Err(ServiceError::new(
                "system_proxy_unsupported",
                "system proxy control is not configured on this runtime",
            ));
        };
        // Only a listener that is actually running may receive the OS traffic.
        let Some((_, listen_addr)) = self.primary_proxy_mode() else {
            return Err(ServiceError::new(
                "proxy_not_running",
                "start the regular proxy before enabling the system proxy",
            ));
        };
        let addr = system_proxy_target(listen_addr);
        let detected = mgr
            .enable(&addr, DEFAULT_PROXY_BYPASS)
            .map_err(|e| map_platform_error("system_proxy_enable_failed", e))?;
        *self
            .system_proxy_target_addr
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Some(listen_addr);
        *self
            .detected_upstream
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = detected;
        Ok(self.system_proxy_status())
    }

    fn disable_system_proxy(&self) -> Result<bool, ServiceError> {
        let Some(mgr) = &self.system_proxy else {
            return Ok(false);
        };
        let restored = mgr
            .disable()
            .map_err(|e| map_platform_error("system_proxy_disable_failed", e))?
            .restored();
        *self
            .system_proxy_target_addr
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = None;
        *self
            .detected_upstream
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = None;
        Ok(restored)
    }

    fn lan_ipv4_addresses(&self) -> Vec<Ipv4Addr> {
        self.net_info.lan_ipv4_addresses()
    }

    fn is_elevated(&self) -> bool {
        self.elevation.is_elevated()
    }

    fn data_dir(&self) -> Option<PathBuf> {
        self.data_dir.clone()
    }

    fn needs_onboarding(&self) -> bool {
        let done = *self
            .onboarding_done
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        !done
    }

    fn complete_onboarding(&self) {
        *self
            .onboarding_done
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = true;
        if let Some(marker) = &self.onboarding_marker {
            if let Some(parent) = marker.parent() {
                let _ = std::fs::create_dir_all(parent);
            }
            let _ = std::fs::write(marker, "done\n");
        }
    }

    fn cjk_font_paths(&self) -> Vec<PathBuf> {
        self.fonts.cjk_fonts()
    }

    fn tls_failures(&self) -> Vec<TlsFailureRecord> {
        self.tls_failures.list()
    }

    fn dismiss_tls_failure(&self, host: &str, port: u16) {
        self.tls_failures.mark_ignored(host, port);
    }

    fn onboarding_url(&self) -> String {
        format!("http://{}/", self.onboarding_host)
    }
}

impl EventService for Runtime {
    fn subscribe(&self) -> broadcast::Receiver<BusEvent> {
        self.bus.subscribe()
    }

    fn publish(&self, event: BusEvent) {
        self.bus.publish(event);
    }
}

impl PluginService for Runtime {
    fn plugins(&self) -> Vec<PluginSummary> {
        self.plugins.summaries()
    }

    fn extensions(&self, point: &str) -> Result<Vec<(PluginId, RawExtension)>, ServiceError> {
        let name = point
            .parse::<ExtensionPointName>()
            .map_err(|err| ServiceError::new("invalid_extension_point", err.to_string()))?;
        Ok(self.extensions_by_name(&name))
    }

    fn extensions_by_name(&self, point: &ExtensionPointName) -> Vec<(PluginId, RawExtension)> {
        self.plugins.extensions(point)
    }

    fn plugin_locales(&self) -> Vec<LoadedLocale> {
        self.plugins.locales()
    }

    fn plugin_themes(&self) -> Vec<LoadedTheme> {
        self.plugins.themes()
    }

    fn plugin_actions(&self) -> Vec<(PluginId, mitmora_plugin_api::Action)> {
        self.plugins.actions()
    }

    fn plugin_keymaps(&self) -> Vec<LoadedKeymap> {
        self.plugins.keymaps()
    }

    fn plugin_logs(&self, id: &PluginId) -> Vec<PluginLogEntry> {
        self.plugins.logs(id)
    }

    fn clear_plugin_logs(&self, id: &PluginId) {
        self.plugins.clear_logs(id);
    }

    fn set_plugin_enabled(&self, id: &PluginId, enabled: bool) -> Result<(), ServiceError> {
        if !enabled && id.as_str() == crate::INTERCEPT_PLUGIN_ID {
            self.interception.set_active(false);
        }
        self.plugins.set_enabled(id, enabled)?;
        self.save_plugin_settings();
        Ok(())
    }

    fn set_plugin_order(&self, order: Vec<PluginId>) {
        self.plugins.set_order(order);
        self.save_plugin_settings();
    }

    fn inspect_plugin_archive(&self, path: &Path) -> Result<InstallPreview, ServiceError> {
        self.plugins.inspect_archive(path)
    }

    fn permission_deltas_for_install(
        &self,
        preview: &InstallPreview,
    ) -> Vec<crate::PermissionDelta> {
        self.plugins.permission_deltas_for(preview)
    }

    fn plugin_fetch_hosts(&self, id: &PluginId) -> Vec<crate::HostPattern> {
        self.plugins.fetch_hosts(id)
    }

    fn set_plugin_fetch_hosts(
        &self,
        id: &PluginId,
        hosts: Vec<crate::HostPattern>,
    ) -> Result<(), ServiceError> {
        self.plugins.set_fetch_hosts(id, hosts)?;
        self.save_plugin_settings();
        Ok(())
    }

    fn install_plugin_archive(&self, path: &Path) -> Result<PluginSummary, ServiceError> {
        self.plugins.install_archive(path)
    }

    fn install_plugin_dir(&self, path: &Path) -> Result<PluginSummary, ServiceError> {
        self.plugins.install_dir(path)
    }

    fn add_dev_plugin_dir(&self, path: PathBuf) -> Result<(), ServiceError> {
        self.plugins.add_dev_dir(path)
    }

    fn uninstall_plugin(&self, id: &PluginId) -> Result<bool, ServiceError> {
        let removed = self.plugins.uninstall(id)?;
        self.save_plugin_settings();
        Ok(removed)
    }

    fn reload_plugins(&self) {
        self.plugins.reload();
    }

    fn plugin_repositories(&self) -> Vec<String> {
        self.plugins.repositories()
    }

    fn set_plugin_repositories(&self, urls: Vec<String>) {
        self.plugins.set_repositories(urls);
        self.save_plugin_settings();
    }

    fn check_plugin_updates(&self) -> Vec<PluginUpdate> {
        self.plugins.check_updates()
    }

    fn browse_plugin_repositories(&self) -> PluginCatalog {
        self.plugins.browse()
    }

    fn download_repository_plugin(
        &self,
        repository: &str,
        id: &PluginId,
    ) -> Result<PathBuf, ServiceError> {
        self.plugins.download(repository, id)
    }
}

fn map_platform_error(
    fallback_code: &'static str,
    error: mitmora_platform::PlatformError,
) -> ServiceError {
    match error {
        mitmora_platform::PlatformError::Cancelled => {
            ServiceError::new("auth_cancelled", error.to_string())
        }
        mitmora_platform::PlatformError::AuthUnavailable => {
            ServiceError::new("auth_unavailable", error.to_string())
        }
        other => ServiceError::new(fallback_code, other.to_string()),
    }
}
