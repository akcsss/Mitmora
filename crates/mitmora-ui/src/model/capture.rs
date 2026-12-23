//! Capture modes view-model: WireGuard (bind address, port, client QR/config) and Windows
//! local process capture.
//!
//! Starting and stopping modes runs on the ambient Tokio runtime; results come back through a
//! oneshot channel collected by [`AppViewModel::poll_capture_tasks`], so the UI thread never
//! waits on a listener or an elevation prompt. The WireGuard client configuration contains
//! the client's private key: it is only kept in memory, never logged, and not shown as text.

use std::fmt;
use std::net::Ipv4Addr;
use std::sync::Arc;

use mitmora_runtime::{
    CaptureProcess, ModeService, ModeState, ModeStatus, OptionService, Runtime, ServiceError,
    SystemService,
};
use qrcode::{Color, QrCode};
use tokio::sync::oneshot;

use crate::model::process_picker::ProcessPicker;
use crate::model::state::AppViewModel;
use crate::model::system::SystemNotice;
use crate::model::toast::ToastLevel;

#[derive(Clone, Copy)]
enum ListenerChange {
    Lan(bool),
    Port(u16),
}

struct ListenerTask {
    change: ListenerChange,
    rx: oneshot::Receiver<Result<ModeStatus, ServiceError>>,
}

/// The option with the DNS server of WireGuard devices.
const DNS_SERVER: &str = "dns_server";

/// Default WireGuard listen port (same as mitmproxy).
pub const DEFAULT_WIREGUARD_PORT: u16 = 51820;

/// Which capture mode a control or notice belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CaptureKind {
    /// `wireguard@<host>:<port>`.
    WireGuard,
    /// `local:<process>` (Windows only).
    Local,
}

impl CaptureKind {
    /// Mode name used in mitmproxy mode specifications.
    pub fn mode_name(self) -> &'static str {
        match self {
            Self::WireGuard => "wireguard",
            Self::Local => "local",
        }
    }

    /// Whether `spec` describes a mode of this kind (e.g. `wireguard@10.0.0.2:51820`).
    pub fn matches(self, spec: &str) -> bool {
        let name = spec.split([':', '@']).next().unwrap_or_default();
        name.eq_ignore_ascii_case(self.mode_name())
    }
}

/// WireGuard listen address choice.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WireGuardBind {
    /// One LAN IPv4 address (the default; works while a full-tunnel VPN is active).
    Lan(Ipv4Addr),
    /// `0.0.0.0`: every interface. Replies may leave through a VPN tunnel instead of the LAN.
    AllInterfaces,
}

impl WireGuardBind {
    /// Listen host written into the mode specification.
    pub fn host(self) -> Ipv4Addr {
        match self {
            Self::Lan(ip) => ip,
            Self::AllInterfaces => Ipv4Addr::UNSPECIFIED,
        }
    }
}

/// Dark/light module matrix of a QR code, row-major.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QrMatrix {
    /// Modules per side.
    pub width: usize,
    /// `true` for dark modules; `width * width` entries.
    pub dark: Vec<bool>,
}

impl QrMatrix {
    /// Encodes `text`, or `None` if it does not fit into a QR code.
    pub fn encode(text: &str) -> Option<Self> {
        let code = QrCode::new(text.as_bytes()).ok()?;
        let dark = code
            .to_colors()
            .into_iter()
            .map(|c| c == Color::Dark)
            .collect();
        Some(Self {
            width: code.width(),
            dark,
        })
    }
}

/// Client configuration of the running WireGuard mode, cached per mode spec.
struct ClientConfig {
    spec: String,
    text: Option<String>,
    qr: Option<QrMatrix>,
}

type ModeTaskResult = Result<Option<ModeStatus>, ServiceError>;

/// A start/stop request running in the background.
struct ModeTask {
    kind: CaptureKind,
    stopping: bool,
    rx: oneshot::Receiver<ModeTaskResult>,
}

/// Stable choices while new destinations arrive in the diagnostic dialog.
#[derive(Debug, Default)]
pub(crate) struct DeviceSelection {
    pub(crate) source: Option<std::net::IpAddr>,
    pub(crate) target: Option<(String, u16)>,
}

/// The DNS server of connected devices while it is being chosen.
#[derive(Debug)]
pub(crate) struct DnsServerDraft {
    /// Whether to use `address` instead of resolving names like this computer.
    pub(crate) custom: bool,
    pub(crate) address: String,
    /// `address` was refused.
    pub(crate) invalid: bool,
    /// The dialog just opened.
    pub(crate) focus: bool,
}

/// Settings → Capture state.
pub struct CaptureState {
    pub(crate) dns_draft: Option<DnsServerDraft>,
    pub(crate) diagnostics: Option<DeviceSelection>,
    /// Selected WireGuard listen address; `None` until LAN addresses are known.
    pub wg_bind: Option<WireGuardBind>,
    /// Editable WireGuard port.
    pub wg_port: String,
    /// Processes picked for local capture.
    pub picker: ProcessPicker,
    /// Whether this build/platform supports local process capture.
    pub local_available: bool,
    /// Last listed processes.
    pub processes: Vec<CaptureProcess>,
    /// Inline feedback of the WireGuard card.
    pub wg_notice: Option<SystemNotice>,
    /// Inline feedback of the local capture card.
    pub local_notice: Option<SystemNotice>,
    config: Option<ClientConfig>,
    task: Option<ModeTask>,
    listener_task: Option<ListenerTask>,
    processes_listed: bool,
    process_task: Option<oneshot::Receiver<Vec<CaptureProcess>>>,
}

impl fmt::Debug for CaptureState {
    // Hand-written so the cached client configuration (private key) never reaches a log.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CaptureState")
            .field("wg_bind", &self.wg_bind)
            .field("wg_port", &self.wg_port)
            .field("picker", &self.picker)
            .field("local_available", &self.local_available)
            .field("processes", &self.processes.len())
            .field("busy", &self.task.as_ref().map(|t| t.kind))
            .finish_non_exhaustive()
    }
}

impl CaptureState {
    /// Initial state for `runtime`.
    pub fn new(runtime: &Runtime) -> Self {
        Self {
            dns_draft: None,
            diagnostics: None,
            wg_bind: None,
            wg_port: DEFAULT_WIREGUARD_PORT.to_string(),
            picker: ProcessPicker::default(),
            local_available: runtime.local_capture_available(),
            processes: Vec::new(),
            wg_notice: None,
            local_notice: None,
            config: None,
            task: None,
            listener_task: None,
            processes_listed: false,
            process_task: None,
        }
    }

    /// Whether a start/stop or process listing request is still running.
    pub fn pending(&self) -> bool {
        self.task.is_some() || self.process_task.is_some() || self.lan_pending()
    }

    /// Whether the HTTP listener is changing address.
    pub fn lan_pending(&self) -> bool {
        self.listener_task.is_some()
    }

    /// The kind and direction (`true` = stopping) of the running start/stop request.
    pub fn busy(&self) -> Option<(CaptureKind, bool)> {
        self.task.as_ref().map(|task| (task.kind, task.stopping))
    }

    /// Whether the process list is being refreshed.
    pub fn listing_processes(&self) -> bool {
        self.process_task.is_some()
    }

    /// Whether the process list was requested at least once.
    pub fn processes_listed(&self) -> bool {
        self.processes_listed
    }

    /// QR matrix of the running WireGuard mode's client configuration.
    pub fn client_qr(&self) -> Option<&QrMatrix> {
        self.config.as_ref()?.qr.as_ref()
    }

    /// Client configuration text of the running WireGuard mode (contains a private key).
    pub fn client_config(&self) -> Option<&str> {
        self.config.as_ref()?.text.as_deref()
    }
}

impl AppViewModel {
    /// The running (or most recently failed) mode of `kind`, preferring running ones.
    pub fn capture_mode(&self, kind: CaptureKind) -> Option<&ModeStatus> {
        let matching = || self.modes.iter().filter(move |m| kind.matches(&m.spec));
        matching()
            .find(|m| m.state == ModeState::Running)
            .or_else(|| matching().find(|m| matches!(m.state, ModeState::Failed { .. })))
    }

    /// Whether a mode of `kind` is listening.
    pub fn capture_running(&self, kind: CaptureKind) -> bool {
        self.capture_mode(kind)
            .is_some_and(|m| m.state == ModeState::Running)
    }

    /// The DNS server chosen for WireGuard devices; `None` resolves names like this computer.
    pub fn dns_server(&self) -> Option<String> {
        let option = self.options.iter().find(|option| option.name == DNS_SERVER);
        option
            .map(|option| option.value.display_text())
            .filter(|server| !server.is_empty())
    }

    /// Opens the dialog that chooses the DNS server.
    pub fn edit_dns_server(&mut self) {
        let server = self.dns_server();
        self.capture.dns_draft = Some(DnsServerDraft {
            custom: server.is_some(),
            address: server.unwrap_or_default(),
            invalid: false,
            focus: true,
        });
    }

    /// Applies the choice. Returns `false` if it has to be corrected.
    pub(crate) fn apply_dns_server(&mut self, draft: &mut DnsServerDraft) -> bool {
        let address = if draft.custom {
            draft.address.trim()
        } else {
            ""
        };
        draft.invalid = draft.custom && address.is_empty()
            || self
                .runtime()
                .set_option(DNS_SERVER, vec![address.to_owned()], false)
                .is_err();
        if draft.invalid {
            return false;
        }
        self.option_applied(DNS_SERVER);
        true
    }

    /// Selected WireGuard bind address, defaulting to the primary LAN address.
    pub fn wireguard_bind(&self) -> Option<WireGuardBind> {
        self.capture.wg_bind.or_else(|| {
            self.system
                .lan_addresses
                .first()
                .copied()
                .map(WireGuardBind::Lan)
        })
    }

    /// WireGuard mode specification for the current inputs, or the i18n key of the problem.
    pub fn wireguard_spec(&self) -> Result<String, &'static str> {
        let port = self
            .capture
            .wg_port
            .trim()
            .parse::<u16>()
            .ok()
            .filter(|port| *port != 0)
            .ok_or("capture-port-invalid")?;
        let bind = self.wireguard_bind().ok_or("capture-wg-no-bind")?;
        Ok(format!("wireguard@{}:{port}", bind.host()))
    }

    /// Local capture specification for the current target, or the i18n key of the problem.
    pub fn local_spec(&self) -> Result<String, &'static str> {
        match self.capture.picker.selector() {
            Some(selector) => Ok(format!("local:{selector}")),
            None => Err("capture-local-empty-target"),
        }
    }

    /// Starts the mode of `kind` from the current inputs, or stops it if it is running.
    pub fn toggle_capture(&mut self, kind: CaptureKind) {
        if self.capture.task.is_some() {
            return;
        }
        if let Some(spec) = self
            .capture_mode(kind)
            .filter(|m| m.state == ModeState::Running)
            .map(|m| m.spec.clone())
        {
            self.spawn_mode_task(kind, true, spec);
            return;
        }
        let spec = match kind {
            CaptureKind::WireGuard => self.wireguard_spec(),
            CaptureKind::Local => self.local_spec(),
        };
        match spec {
            Ok(spec) => self.spawn_mode_task(kind, false, spec),
            Err(key) => self.report_capture(kind, true, self.i18n.t(key)),
        }
    }

    /// Changes the HTTP listener without stopping other capture modes.
    pub fn set_proxy_lan(&mut self, enabled: bool) {
        self.change_listener(ListenerChange::Lan(enabled));
    }

    /// Changes the live HTTP port without blocking the UI.
    pub fn set_proxy_port(&mut self, port: u16) {
        self.change_listener(ListenerChange::Port(port));
    }

    fn change_listener(&mut self, change: ListenerChange) {
        if self.capture.lan_pending() {
            return;
        }
        let Ok(handle) = tokio::runtime::Handle::try_current() else {
            self.toasts
                .push(ToastLevel::Error, self.i18n.t("system-chain-no-runtime"));
            return;
        };
        let (tx, rx) = oneshot::channel();
        let runtime = Arc::clone(self.runtime());
        handle.spawn(async move {
            let result = match change {
                ListenerChange::Port(port) => runtime.set_proxy_port(port).await,
                ListenerChange::Lan(enabled) => runtime.set_proxy_lan(enabled).await,
            };
            let _ = tx.send(result);
        });
        self.capture.listener_task = Some(ListenerTask { change, rx });
    }

    fn spawn_mode_task(&mut self, kind: CaptureKind, stopping: bool, spec: String) {
        let Ok(handle) = tokio::runtime::Handle::try_current() else {
            self.report_capture(kind, true, self.i18n.t("system-chain-no-runtime"));
            return;
        };
        let (tx, rx) = oneshot::channel();
        let runtime = Arc::clone(self.runtime());
        handle.spawn(async move {
            let result = if stopping {
                runtime.stop_mode(&spec).await.map(|()| None)
            } else {
                runtime.start_mode(&spec).await.map(Some)
            };
            // The receiver is gone only if the UI shut down; nothing left to report to.
            let _ = tx.send(result);
        });
        self.notice_slot(kind).take();
        self.capture.task = Some(ModeTask { kind, stopping, rx });
    }

    /// Lists capturable processes in the background (synchronously without a Tokio runtime).
    pub fn refresh_capture_processes(&mut self) {
        if self.capture.process_task.is_some() || !self.capture.local_available {
            return;
        }
        let runtime = Arc::clone(self.runtime());
        let (tx, rx) = oneshot::channel();
        match tokio::runtime::Handle::try_current() {
            Ok(handle) => {
                handle.spawn_blocking(move || {
                    let _ = tx.send(runtime.capture_processes());
                });
            }
            Err(_) => {
                let _ = tx.send(runtime.capture_processes());
            }
        }
        self.capture.process_task = Some(rx);
        self.capture.processes_listed = true;
        self.poll_capture_tasks();
    }

    /// Collects finished capture work and keeps the client configuration in sync with the
    /// running WireGuard mode. Returns `true` if state changed.
    pub fn poll_capture_tasks(&mut self) -> bool {
        let mut changed = self.poll_process_task();
        if let Some(task) = self.capture.listener_task.as_mut() {
            let change = task.change;
            let result = match task.rx.try_recv() {
                Ok(result) => Some(result),
                Err(oneshot::error::TryRecvError::Empty) => None,
                Err(oneshot::error::TryRecvError::Closed) => Some(Err(ServiceError::new(
                    "mode_task_cancelled",
                    "HTTP proxy task ended without a result",
                ))),
            };
            if let Some(result) = result {
                self.capture.listener_task = None;
                self.modes = self.runtime().modes();
                self.refresh_system_state();
                self.options = self.runtime().list_options();
                if matches!(change, ListenerChange::Port(_)) && result.is_ok() {
                    self.option_edits.remove("listen_port");
                }
                if let Err(err) = result {
                    self.toasts.push(ToastLevel::Error, err.message);
                } else if let Some(error) = self.runtime().settings_save_error() {
                    self.toasts.push(
                        ToastLevel::Error,
                        format!("{} · {error}", self.i18n.t("settings-applied-unsaved")),
                    );
                }
                changed = true;
            }
        }
        if let Some(task) = self.capture.task.as_mut() {
            let outcome = match task.rx.try_recv() {
                Err(oneshot::error::TryRecvError::Empty) => None,
                Ok(outcome) => Some(outcome),
                Err(oneshot::error::TryRecvError::Closed) => Some(Err(ServiceError::new(
                    "mode_task_cancelled",
                    "mode task ended without a result",
                ))),
            };
            if let Some(outcome) = outcome {
                let (kind, stopping) = (task.kind, task.stopping);
                self.capture.task = None;
                self.modes = self.runtime().modes();
                self.apply_mode_outcome(kind, stopping, outcome);
                changed = true;
            }
        }
        self.sync_client_config() || changed
    }

    fn poll_process_task(&mut self) -> bool {
        let Some(rx) = self.capture.process_task.as_mut() else {
            return false;
        };
        match rx.try_recv() {
            Err(oneshot::error::TryRecvError::Empty) => false,
            Ok(processes) => {
                self.capture.processes = processes;
                self.capture.process_task = None;
                true
            }
            Err(oneshot::error::TryRecvError::Closed) => {
                self.capture.process_task = None;
                true
            }
        }
    }

    fn apply_mode_outcome(&mut self, kind: CaptureKind, stopping: bool, outcome: ModeTaskResult) {
        match (outcome, stopping) {
            (Ok(_), false) => self.report_capture(kind, false, self.i18n.t("capture-started")),
            (Ok(_), true) => self.report_capture(kind, false, self.i18n.t("capture-stopped")),
            (Err(err), stopping) => {
                let key = if stopping {
                    "capture-stop-failed"
                } else {
                    "capture-start-failed"
                };
                let message = format!("{}: {}", self.i18n.t(key), err.message);
                self.report_capture(kind, true, message);
            }
        }
    }

    /// Re-reads the client configuration when the running WireGuard mode changes.
    fn sync_client_config(&mut self) -> bool {
        let running = self
            .capture_mode(CaptureKind::WireGuard)
            .filter(|m| m.state == ModeState::Running)
            .map(|m| m.spec.clone());
        let cached = self.capture.config.as_ref().map(|c| c.spec.as_str());
        if running.as_deref() == cached {
            return false;
        }
        self.capture.config = running.map(|spec| {
            let text = self.runtime().wireguard_client_config(&spec);
            let qr = text.as_deref().and_then(QrMatrix::encode);
            ClientConfig { spec, text, qr }
        });
        true
    }

    fn notice_slot(&mut self, kind: CaptureKind) -> &mut Option<SystemNotice> {
        match kind {
            CaptureKind::WireGuard => &mut self.capture.wg_notice,
            CaptureKind::Local => &mut self.capture.local_notice,
        }
    }

    fn report_capture(&mut self, kind: CaptureKind, error: bool, message: String) {
        let level = if error {
            ToastLevel::Error
        } else {
            ToastLevel::Info
        };
        // The live endpoint and Start/Stop control already confirm success here.
        // Keep the QR dialog clear, but still report completion on other pages.
        if error
            || kind != CaptureKind::WireGuard
            || self.active_page != crate::model::ActivePage::Capture
        {
            self.toasts.push(level, message.clone());
        }
        *self.notice_slot(kind) = Some(SystemNotice {
            error,
            neutral: false,
            message,
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn capture_kind_matches_spec_prefix_case_insensitively() {
        assert!(CaptureKind::WireGuard.matches("wireguard@10.0.0.2:51820"));
        assert!(CaptureKind::WireGuard.matches("WireGuard:conf.json@51820"));
        assert!(CaptureKind::Local.matches("local:chrome"));
        assert!(!CaptureKind::Local.matches("regular@8080"));
        assert!(!CaptureKind::WireGuard.matches("wireguardx"));
    }

    #[test]
    fn qr_matrix_is_square_and_has_dark_modules() {
        let qr = QrMatrix::encode("[Interface]\nPrivateKey = abc\n").unwrap();
        assert_eq!(qr.dark.len(), qr.width * qr.width);
        assert!(qr.dark.iter().any(|d| *d));
    }

    #[test]
    fn all_interfaces_bind_uses_unspecified_host() {
        assert_eq!(WireGuardBind::AllInterfaces.host(), Ipv4Addr::UNSPECIFIED);
    }
}
