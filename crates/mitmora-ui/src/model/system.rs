//! Windows/desktop integration view-model: OS system proxy, CA certificate trust, LAN
//! addresses and the first-run onboarding guide (FR-SYS-001..005, FR-TLS-009, FR-UI-005).
//!
//! Everything here goes through the `mitmora-runtime` [`SystemService`] trait, so tests run
//! against in-memory fakes and never touch the developer's real proxy or certificate store.
//!
//! Asking the operating system can mean starting several programs (GNOME and KDE settings), so
//! after start-up it happens on a worker thread and [`AppViewModel::poll_system_tasks`] takes
//! in the answers.

use std::net::Ipv4Addr;
use std::path::PathBuf;
use std::sync::Arc;

use mitmora_runtime::{
    CertTrustStatus, ModeService, ModeStatus, Runtime, ServiceError, SystemProxyStatus,
    SystemService,
};
use tokio::sync::oneshot::{self, error::TryRecvError};

use crate::model::state::AppViewModel;
use crate::model::toast::ToastLevel;
use crate::model::worker;

/// Inline feedback shown inside the system integration cards.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SystemNotice {
    /// Whether the notice reports a failure (rendered in the error tone).
    pub error: bool,
    /// Whether the notice is neutral (e.g. user cancelled authorization) rather than a success.
    pub neutral: bool,
    /// Localized message text.
    pub message: String,
}

/// What the operating system says at one moment.
#[derive(Debug)]
struct Reading {
    proxy: SystemProxyStatus,
    cert_trust: CertTrustStatus,
    lan_addresses: Vec<Ipv4Addr>,
}

impl Reading {
    fn take(runtime: &Runtime) -> Self {
        Self {
            proxy: runtime.system_proxy_status(),
            cert_trust: runtime.cert_trust_status(),
            lan_addresses: runtime.lan_ipv4_addresses(),
        }
    }
}

/// The system proxy being switched on or off.
#[derive(Debug)]
struct ProxySwitch {
    on: bool,
    done: oneshot::Receiver<(Result<(), ServiceError>, Reading)>,
}

/// Cached snapshot of the operating system integration state.
#[derive(Debug)]
pub struct SystemState {
    /// OS system proxy status.
    pub proxy: SystemProxyStatus,
    /// Whether the Mitmora CA is trusted by the OS certificate store.
    pub cert_trust: CertTrustStatus,
    cert_system_wide: bool,
    /// Directory holding the persisted CA files, if any.
    pub ca_dir: Option<PathBuf>,
    /// Discovered LAN IPv4 addresses (primary route first).
    pub lan_addresses: Vec<Ipv4Addr>,
    /// Directory holding Mitmora's data, if persisted.
    pub data_dir: Option<PathBuf>,
    /// Whether the process runs elevated.
    pub elevated: bool,
    /// Certificate download page served through the proxy (e.g. `http://c.mitmora.com/`).
    pub onboarding_url: String,
    /// Last inline notice of a system action.
    pub notice: Option<SystemNotice>,
    /// Whether the user dismissed the "upstream proxy detected" banner.
    pub upstream_dismissed: bool,
    /// Armed second-click confirmation before triggering OS CA removal authorization.
    pub confirm_cert_uninstall: bool,
    reading: Option<oneshot::Receiver<Reading>>,
    proxy_switch: Option<ProxySwitch>,
    chain_task: Option<oneshot::Receiver<Result<ModeStatus, ServiceError>>>,
    cert_task: Option<oneshot::Receiver<Result<&'static str, ServiceError>>>,
}

impl SystemState {
    /// Show the all-users warning only when the user can install the CA.
    pub fn needs_system_trust_warning(&self) -> bool {
        self.cert_system_wide && self.cert_trust == CertTrustStatus::NotTrusted
    }

    /// Reads a fresh snapshot from `runtime`.
    pub fn snapshot(runtime: &Runtime) -> Self {
        let Reading {
            proxy,
            cert_trust,
            lan_addresses,
        } = Reading::take(runtime);
        Self {
            proxy,
            cert_trust,
            cert_system_wide: runtime.cert_trust_is_system_wide(),
            ca_dir: runtime.ca_dir(),
            lan_addresses,
            data_dir: runtime.data_dir(),
            elevated: runtime.is_elevated(),
            onboarding_url: runtime.onboarding_url(),
            notice: None,
            upstream_dismissed: false,
            confirm_cert_uninstall: false,
            reading: None,
            proxy_switch: None,
            chain_task: None,
            cert_task: None,
        }
    }

    /// Whether the OS system proxy currently points at Mitmora (enabled by Mitmora, not by
    /// another proxy client such as a VPN).
    pub fn proxy_active(&self) -> bool {
        self.proxy.enabled && self.proxy.owned_by_mitmora
    }

    /// Whether the system proxy is being switched on or off.
    pub fn proxy_pending(&self) -> bool {
        self.proxy_switch.is_some()
    }

    /// Whether answers of the operating system are on their way.
    pub fn waiting(&self) -> bool {
        self.reading.is_some() || self.proxy_pending() || self.task_pending() || self.cert_pending()
    }

    fn apply(&mut self, reading: Reading) {
        if reading.proxy.detected_upstream != self.proxy.detected_upstream {
            self.upstream_dismissed = false;
        }
        self.proxy = reading.proxy;
        self.cert_trust = reading.cert_trust;
        self.lan_addresses = reading.lan_addresses;
    }

    /// Whether an upstream chaining request is still running in the background.
    pub fn task_pending(&self) -> bool {
        self.chain_task.is_some()
    }

    /// Whether the OS is processing a certificate change or awaiting authorization.
    pub fn cert_pending(&self) -> bool {
        self.cert_task.is_some()
    }
}

impl AppViewModel {
    /// Asks for the proxy, certificate and LAN state again.
    pub fn refresh_system_state(&mut self) {
        // Switching the proxy ends with a reading of its own.
        if self.system.proxy_pending() {
            return;
        }
        let runtime = Arc::clone(self.runtime());
        // Replaces a reading on its way, which may not show the latest change.
        self.system.reading = Some(worker::run(move || Reading::take(&runtime)));
        self.poll_system_tasks();
    }

    /// Flips whether the OS system proxy points at Mitmora.
    pub fn toggle_system_proxy(&mut self) {
        self.set_system_proxy_enabled(!self.system.proxy_active());
    }

    /// Enables or disables the OS system proxy, reporting failures as an inline notice and
    /// status toast instead of panicking.
    pub fn set_system_proxy_enabled(&mut self, enabled: bool) {
        if !self.system.proxy.supported {
            self.report_system(true, self.i18n.t("system-proxy-unsupported-note"));
            return;
        }
        if self.system.proxy_pending() {
            return;
        }
        let runtime = Arc::clone(self.runtime());
        let done = worker::run(move || {
            let result = if enabled {
                runtime.enable_system_proxy().map(|_| ())
            } else {
                runtime.disable_system_proxy().map(|_| ())
            };
            (result, Reading::take(&runtime))
        });
        self.system.reading = None;
        self.system.proxy_switch = Some(ProxySwitch { on: enabled, done });
        self.poll_system_tasks();
    }

    fn poll_proxy_switch(&mut self) -> bool {
        let Some(ProxySwitch { on, done }) = &mut self.system.proxy_switch else {
            return false;
        };
        let on = *on;
        let result = match done.try_recv() {
            Err(TryRecvError::Empty) => return false,
            Ok((result, reading)) => {
                self.system.apply(reading);
                result
            }
            Err(TryRecvError::Closed) => Err(ServiceError::new(
                "proxy_worker",
                self.i18n.t("worker-stopped"),
            )),
        };
        self.system.proxy_switch = None;
        match result {
            Ok(()) => {
                let key = if on {
                    "system-proxy-on-toast"
                } else {
                    "system-proxy-off-toast"
                };
                self.report_system(false, self.i18n.t(key));
            }
            Err(err) => self.report_error("system-proxy-failed", &err),
        }
        true
    }

    fn poll_reading(&mut self) -> bool {
        let Some(reading) = &mut self.system.reading else {
            return false;
        };
        let outcome = match reading.try_recv() {
            Err(TryRecvError::Empty) => return false,
            outcome => outcome,
        };
        self.system.reading = None;
        if let Ok(reading) = outcome {
            self.system.apply(reading);
        }
        true
    }

    /// Requests installation without blocking the UI on an OS authorization dialog.
    pub fn install_ca_cert(&mut self) {
        self.system.confirm_cert_uninstall = false;
        self.change_cert(true);
    }

    /// Requests removal from the platform trust store.
    pub fn uninstall_ca_cert(&mut self) {
        self.system.confirm_cert_uninstall = false;
        self.change_cert(false);
    }

    /// Arms or confirms in-app certificate removal so a single click never triggers an OS
    /// authorization prompt unexpectedly.
    pub fn request_uninstall_ca_cert(&mut self) {
        if self.system.confirm_cert_uninstall {
            self.uninstall_ca_cert();
        } else {
            self.system.confirm_cert_uninstall = true;
        }
    }

    fn change_cert(&mut self, install: bool) {
        if self.system.cert_pending() {
            return;
        }
        let runtime = Arc::clone(self.runtime());
        let (tx, rx) = oneshot::channel();
        let worker = std::thread::Builder::new()
            .name("mitmora-ca-trust".into())
            .spawn(move || {
                let result = if install {
                    runtime.install_ca_cert().map(|()| "system-cert-installed")
                } else {
                    runtime.uninstall_ca_cert().map(|removed| {
                        if removed {
                            "system-cert-removed"
                        } else {
                            "system-cert-not-installed"
                        }
                    })
                };
                let _ = tx.send(result);
            });
        match worker {
            Ok(_) => self.system.cert_task = Some(rx),
            Err(err) => self.report_error(
                "system-cert-failed",
                &ServiceError::new("cert_worker", err.to_string()),
            ),
        }
    }

    /// Detected pre-existing upstream proxy that should still be offered for chaining.
    pub fn pending_upstream(&self) -> Option<&str> {
        if self.system.upstream_dismissed || self.system.task_pending() {
            return None;
        }
        self.system.proxy.detected_upstream.as_deref()
    }

    /// Hides the "upstream proxy detected" banner until a different upstream is detected.
    pub fn dismiss_upstream_banner(&mut self) {
        self.system.upstream_dismissed = true;
    }

    /// Starts an upstream-chained proxy mode towards the detected upstream proxy on the
    /// ambient Tokio runtime. Without one, reports an error instead of blocking the UI.
    pub fn chain_detected_upstream(&mut self) {
        let Some(upstream) = self.system.proxy.detected_upstream.clone() else {
            return;
        };
        let Ok(handle) = tokio::runtime::Handle::try_current() else {
            self.report_system(true, self.i18n.t("system-chain-no-runtime"));
            return;
        };
        let (tx, rx) = oneshot::channel();
        let runtime = Arc::clone(self.runtime());
        handle.spawn(async move {
            let result = runtime.start_chained_upstream(&upstream).await;
            // The receiver is gone only if the UI shut down; nothing left to report to.
            let _ = tx.send(result);
        });
        self.system.chain_task = Some(rx);
        self.report_system(false, self.i18n.t("system-chain-started"));
    }

    /// Collects finished background system work. Returns `true` if state changed.
    pub fn poll_system_tasks(&mut self) -> bool {
        self.poll_reading()
            | self.poll_proxy_switch()
            | self.poll_cert_task()
            | self.poll_chain_task()
    }

    fn poll_cert_task(&mut self) -> bool {
        let Some(task) = &mut self.system.cert_task else {
            return false;
        };
        let result = match task.try_recv() {
            Err(TryRecvError::Empty) => return false,
            Ok(result) => result,
            Err(TryRecvError::Closed) => {
                Err(ServiceError::new("cert_worker", "certificate task stopped"))
            }
        };
        self.system.cert_task = None;
        self.refresh_system_state();
        match result {
            Ok(key) => self.report_system(false, self.i18n.t(key)),
            Err(err) => self.report_error("system-cert-failed", &err),
        }
        true
    }

    fn poll_chain_task(&mut self) -> bool {
        let Some(rx) = self.system.chain_task.as_mut() else {
            return false;
        };
        let outcome = match rx.try_recv() {
            Err(TryRecvError::Empty) => return false,
            Ok(outcome) => outcome,
            Err(TryRecvError::Closed) => Err(ServiceError::new(
                "chain_cancelled",
                "upstream chaining task ended without a result",
            )),
        };
        self.system.chain_task = None;
        match outcome {
            Ok(_) => {
                self.modes = self.runtime().modes();
                self.system.upstream_dismissed = true;
                self.report_system(false, self.i18n.t("system-chain-done"));
            }
            Err(err) => self.report_error("system-chain-failed", &err),
        }
        true
    }

    /// LAN proxy endpoints (`<ip>:<port>`) other devices can configure.
    ///
    /// Returns addresses only when the active proxy listener is actually reachable from the LAN
    /// (bound to a wildcard `0.0.0.0`/`::` address or a specific non-loopback interface).
    pub fn lan_proxy_addresses(&self) -> Vec<String> {
        let Some(listen) = self.running_proxy_addr() else {
            return Vec::new();
        };
        let ip = listen.ip();
        if ip.is_loopback() {
            return Vec::new();
        }
        if !ip.is_unspecified() {
            return vec![listen.to_string()];
        }
        let port = listen.port();
        self.system
            .lan_addresses
            .iter()
            .map(|lan_ip| format!("{lan_ip}:{port}"))
            .collect()
    }

    /// Opens the first-run setup guide with freshly read system state.
    pub fn open_onboarding(&mut self) {
        self.refresh_system_state();
        self.show_onboarding = true;
    }

    /// Closes the setup guide and records that onboarding is complete.
    pub fn complete_onboarding(&mut self) {
        self.runtime().complete_onboarding();
        self.show_onboarding = false;
    }

    fn report_error(&mut self, key: &str, err: &ServiceError) {
        match err.code {
            "auth_cancelled" => {
                let message = self.i18n.t("system-auth-cancelled");
                self.toasts.push(ToastLevel::Notice, message.clone());
                self.system.notice = Some(SystemNotice {
                    error: false,
                    neutral: true,
                    message,
                });
            }
            "auth_unavailable" => {
                self.report_system(true, self.i18n.t("system-auth-unavailable"));
            }
            _ => {
                let message = format!("{}: {}", self.i18n.t(key), err.message);
                self.report_system(true, message);
            }
        }
    }

    fn report_system(&mut self, error: bool, message: String) {
        let level = if error {
            ToastLevel::Error
        } else {
            ToastLevel::Info
        };
        self.toasts.push(level, message.clone());
        self.system.notice = Some(SystemNotice {
            error,
            neutral: false,
            message,
        });
    }
}
