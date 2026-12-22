//! The Mitmora desktop shell (layer L6).
//!
//! Builds the runtime with bundled UI/MCP plugins and OS platform services (system proxy with
//! crash recovery, certificate trust store, LAN discovery, single-instance lock, system tray and
//! the per-user data directory), then opens the native `eframe` window (ADR-0009, FR-SYS-*).
#![forbid(unsafe_code)]
#![cfg_attr(all(windows, not(debug_assertions)), windows_subsystem = "windows")]

mod dialogs;
mod tray;
mod updater;

use std::io::Write as _;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use mitmora_mcp::{McpConfig, McpPlugin, RunningMcpServer};
use mitmora_runtime::{
    DataPaths, ManagedSystemProxy, Runtime, RuntimeConfig, SingleInstanceGuard,
    SingleInstanceOutcome, SystemService, default_cert_trust, default_elevation,
    default_system_proxy,
};
use mitmora_ui::{
    DesktopHost, FileDialogRequest, HostCommand, McpController, McpStatus, PickedFiles,
};

const SINGLE_INSTANCE_NAME: &str = "Mitmora.Desktop.SingleInstance";

struct DesktopMcpController {
    runtime: Arc<Runtime>,
    tokio: tokio::runtime::Handle,
    state: Mutex<(Option<RunningMcpServer>, McpStatus)>,
}

impl DesktopMcpController {
    fn new(runtime: Arc<Runtime>, tokio: tokio::runtime::Handle) -> Self {
        Self {
            runtime,
            tokio,
            state: Mutex::new((None, McpStatus::default())),
        }
    }

    fn shutdown(&self) {
        let server = self
            .state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .0
            .take();
        if let Some(server) = server {
            self.tokio.block_on(server.shutdown());
        }
    }
}

impl McpController for DesktopMcpController {
    fn available(&self) -> bool {
        self.runtime.is_plugin_active(McpPlugin::ID)
    }

    fn status(&self) -> McpStatus {
        self.state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .1
            .clone()
    }

    fn start(&self, port: u16, read_only: bool, require_token: bool) -> McpStatus {
        if !self.available() {
            return self.stop();
        }
        let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(existing) = guard.0.take() {
            self.tokio.block_on(existing.shutdown());
        }
        let cfg = McpConfig {
            listen_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port),
            read_only,
            require_token,
            token: None,
        };
        let result = self
            .tokio
            .block_on(mitmora_mcp::start_server(Arc::clone(&self.runtime), cfg));
        match result {
            Ok(server) => {
                let status = McpStatus {
                    running: true,
                    port: server.local_addr().port(),
                    endpoint_url: server.endpoint_url(),
                    read_only: server.is_read_only(),
                    require_token: server.token().is_some(),
                    token: server.token().map(str::to_owned),
                    client_config_json: server.client_config_json(),
                    last_error: None,
                };
                guard.0 = Some(server);
                guard.1 = status.clone();
                status
            }
            Err(err) => {
                let status = McpStatus {
                    running: false,
                    port,
                    read_only,
                    require_token,
                    last_error: Some(err.to_string()),
                    ..McpStatus::default()
                };
                guard.1 = status.clone();
                status
            }
        }
    }

    fn stop(&self) -> McpStatus {
        let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(existing) = guard.0.take() {
            self.tokio.block_on(existing.shutdown());
        }
        guard.1.running = false;
        guard.1.last_error = None;
        guard.1.clone()
    }
}

type WakerFn = Arc<dyn Fn(HostCommand) + Send + Sync>;

/// Bridges tray events and second-instance activation signals into `mitmora-ui` via
/// [`DesktopHost`], waking the UI immediately even while hidden to the system tray.
struct DesktopShellHost {
    queue: Mutex<Vec<HostCommand>>,
    waker: Mutex<Option<WakerFn>>,
    single_instance: Option<Arc<SingleInstanceGuard>>,
    stop_watcher: AtomicBool,
    updater: Option<Arc<updater::Updater>>,
}

impl DesktopShellHost {
    fn new(single_instance: Option<Arc<SingleInstanceGuard>>, runtime: &Arc<Runtime>) -> Self {
        Self {
            queue: Mutex::new(Vec::new()),
            waker: Mutex::new(None),
            single_instance,
            stop_watcher: AtomicBool::new(false),
            updater: updater::Updater::new(Arc::clone(runtime)).map(Arc::new),
        }
    }

    fn push(&self, cmd: HostCommand) {
        tracing::debug!(target: "mitmora_render", ?cmd, "host wake");
        self.queue
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(cmd);
        let waker = self
            .waker
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        if let Some(wake) = waker {
            wake(cmd);
        }
    }

    fn spawn_activation_watcher(self: &Arc<Self>, tokio: &tokio::runtime::Handle) {
        let Some(guard) = self.single_instance.as_ref().map(Arc::clone) else {
            return;
        };
        let host = Arc::clone(self);
        tokio.spawn(async move {
            let mut interval = tokio::time::interval(Duration::from_millis(250));
            interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                interval.tick().await;
                if host.stop_watcher.load(Ordering::Relaxed) {
                    break;
                }
                if guard.take_activation_signal() {
                    host.push(HostCommand::ShowWindow);
                }
            }
        });
    }

    fn stop(&self) {
        self.stop_watcher.store(true, Ordering::Relaxed);
    }
}

impl DesktopHost for DesktopShellHost {
    fn poll_commands(&self) -> Vec<HostCommand> {
        let mut cmds =
            std::mem::take(&mut *self.queue.lock().unwrap_or_else(PoisonError::into_inner));
        if let Some(guard) = &self.single_instance
            && guard.take_activation_signal()
        {
            cmds.push(HostCommand::ShowWindow);
        }
        cmds
    }

    fn attach_waker(&self, wake: WakerFn) {
        *self.waker.lock().unwrap_or_else(PoisonError::into_inner) = Some(wake);
    }

    fn supports_file_dialogs(&self) -> bool {
        dialogs::AVAILABLE
    }

    fn pick_files(&self, request: FileDialogRequest, done: PickedFiles) {
        dialogs::pick(request, done);
    }

    fn supports_application_updates(&self) -> bool {
        self.updater.is_some()
    }

    fn checks_updates_on_start(&self) -> bool {
        true
    }

    fn stage_application_update(&self, version: String, done: mitmora_ui::UpdateStaged) {
        let Some(updater) = self.updater.clone() else {
            done(Err("update-error-package"));
            return;
        };
        let _ = std::thread::Builder::new()
            .name("mitmora-update-download".into())
            .spawn(move || {
                let result = updater.stage(&version).map_err(|error| {
                    tracing::warn!(%error, "could not stage application update");
                    match error
                        .downcast_ref::<mitmora_runtime::ServiceError>()
                        .map(|error| error.code)
                    {
                        Some("update_changed") => "update-error-changed",
                        Some("update_integrity") => "update-error-integrity",
                        Some("update_package") => "update-error-package",
                        Some("update_rate_limit") => "update-error-rate",
                        Some("update_network") => "update-error-network",
                        _ => "update-error-download",
                    }
                });
                done(result);
            });
    }

    fn needs_polling(&self) -> bool {
        // Tray callbacks and the single-instance watcher call the waker directly, so no idle
        // polling timer is required.
        false
    }
}

fn init_logging() -> anyhow::Result<()> {
    use std::io::IsTerminal as _;
    use tracing_subscriber::prelude::*;

    let diagnostics = std::env::var_os("MITMORA_RENDER_LOG")
        .map(|path| {
            std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(path)
        })
        .transpose()?
        .map(|file| {
            tracing_subscriber::fmt::layer()
                .with_ansi(false)
                .with_writer(Mutex::new(file))
                .with_filter(
                    tracing_subscriber::filter::Targets::new()
                        .with_target("mitmora_render", tracing::Level::DEBUG)
                        .with_target("egui_glow", tracing::Level::ERROR)
                        .with_target("egui_wgpu", tracing::Level::ERROR)
                        .with_target("eframe", tracing::Level::ERROR),
                )
        });
    let filter = tracing_subscriber::EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info,wgpu_hal=warn,naga=warn"));
    let console = tracing_subscriber::fmt::layer()
        .with_target(false)
        .with_ansi(std::io::stderr().is_terminal())
        .with_filter(filter);
    tracing_subscriber::registry()
        .with(console)
        .with(diagnostics)
        .try_init()?;
    Ok(())
}

fn restore_proxy_if_dirty() -> anyhow::Result<()> {
    let Some(paths) = DataPaths::resolve(None) else {
        return Ok(());
    };
    let manager = ManagedSystemProxy::new(default_system_proxy(), paths.proxy_restore_file);
    let _ = manager.recover_if_dirty()?;
    Ok(())
}

fn main() -> std::process::ExitCode {
    // Called by the uninstallers before they remove files (docs/PACKAGING.md §6). There may be
    // nobody to answer a dialog, so they get to know about a failure from the exit code.
    if std::env::args().any(|arg| arg == "--restore-proxy") {
        return match restore_proxy_if_dirty() {
            Ok(()) => std::process::ExitCode::SUCCESS,
            Err(err) => {
                let _ = writeln!(
                    std::io::stderr(),
                    "cannot restore the system proxy: {err:#}"
                );
                std::process::ExitCode::FAILURE
            }
        };
    }
    match run() {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(err) => {
            tracing::error!("{err:#}");
            mitmora_runtime::show_fatal_error(
                "Mitmora",
                &format!("Mitmora 启动失败 / failed to start:\n\n{err:#}"),
            );
            std::process::ExitCode::FAILURE
        }
    }
}

fn run() -> anyhow::Result<()> {
    #[cfg(windows)]
    if updater::handle_args(&std::env::args_os().collect::<Vec<_>>())? {
        return Ok(());
    }
    let args: Vec<String> = std::env::args().collect();

    // Support `--version` for smoke tests without launching a GUI window (docs/PACKAGING.md §5).
    if args.iter().any(|a| a == "--version" || a == "-V") {
        let mode = if cfg!(feature = "portable") {
            "portable"
        } else {
            "installed"
        };
        let _ = writeln!(
            std::io::stdout(),
            "mitmora-desktop {} ({mode})",
            env!("CARGO_PKG_VERSION")
        );
        return Ok(());
    }

    init_logging()?;

    // Single-instance guard: if another instance is running, signal it to activate and exit.
    let single_instance = match SingleInstanceGuard::acquire(SINGLE_INSTANCE_NAME) {
        Ok(SingleInstanceOutcome::Primary(guard)) => Some(Arc::new(guard)),
        Ok(SingleInstanceOutcome::AlreadyRunning) => {
            tracing::info!("another Mitmora instance is already running");
            return Ok(());
        }
        Err(err) => {
            tracing::warn!(%err, "single-instance guard unavailable; continuing");
            None
        }
    };

    let tokio_rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;
    let _enter = tokio_rt.enter();

    let profile = match DataPaths::resolve(None) {
        Some(paths) => {
            let config = RuntimeConfig::for_profile(&paths);
            RuntimeConfig {
                system_proxy: Some((default_system_proxy(), paths.proxy_restore_file)),
                onboarding_marker: Some(paths.onboarding_marker),
                settings_file: Some(paths.settings_file),
                ..config
            }
        }
        None => RuntimeConfig::default(),
    };
    let runtime = Arc::new(Runtime::build(RuntimeConfig {
        plugins: vec![Arc::new(McpPlugin)],
        official_plugin_repository: Some(mitmora_runtime::OFFICIAL_PLUGIN_REPOSITORY.into()),
        cert_trust: default_cert_trust(),
        elevation: Arc::from(default_elevation()),
        ..profile
    })?);
    let _bus_bridge = runtime.spawn_plugin_event_bridge();
    tokio_rt.block_on(runtime.start_managed_modes());

    let shell_host = Arc::new(DesktopShellHost::new(single_instance, &runtime));
    shell_host.spawn_activation_watcher(tokio_rt.handle());

    let tray_host = Arc::downgrade(&shell_host);
    let mut tray = None;
    let mcp = Arc::new(DesktopMcpController::new(
        Arc::clone(&runtime),
        tokio_rt.handle().clone(),
    ));
    tracing::debug!(target: "mitmora_render", pid = std::process::id(), "starting desktop");
    let ui_result = mitmora_ui::run_desktop_with_host(
        Arc::clone(&runtime),
        Arc::clone(&mcp) as _,
        Arc::clone(&shell_host) as _,
        |proxy_supported| {
            let dispatch = Arc::new(move |command| {
                if let Some(host) = tray_host.upgrade() {
                    host.push(command);
                }
            });
            tray = tray::start(proxy_supported, dispatch);
        },
    );
    tracing::debug!(target: "mitmora_render", ?ui_result, "desktop stopped");
    drop(tray);

    // Ensure system proxy is always restored on normal exit (crash recovery handles abnormal exit).
    if let Err(err) = runtime.disable_system_proxy() {
        tracing::warn!(%err, "failed to restore system proxy on shutdown");
    }
    shell_host.stop();
    drop(shell_host);
    mcp.shutdown();
    tokio_rt.block_on(runtime.stop_all_modes());
    ui_result?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use mitmora_runtime::PluginService;
    use mitmora_ui::{AppViewModel, SettingsCategory};

    #[test]
    fn disabling_the_mcp_plugin_stops_the_server_and_disables_its_entry() -> anyhow::Result<()> {
        let tokio = tokio::runtime::Runtime::new()?;
        let runtime = Arc::new(Runtime::build(RuntimeConfig {
            plugins: vec![Arc::new(McpPlugin)],
            ..RuntimeConfig::default()
        })?);
        let controller = Arc::new(DesktopMcpController::new(
            Arc::clone(&runtime),
            tokio.handle().clone(),
        ));
        let mut vm = AppViewModel::new(Arc::clone(&runtime), controller.clone());
        vm.open_mcp_settings();
        assert_eq!(vm.settings_category, SettingsCategory::Mcp);
        vm.mcp_port_input = "0".into();
        vm.toggle_mcp();
        assert!(
            controller.status().running,
            "{:?}",
            vm.mcp_status.last_error
        );

        let id = McpPlugin::ID.parse().map_err(anyhow::Error::msg)?;
        runtime.set_plugin_enabled(&id, false)?;
        vm.poll_events();
        assert!(!controller.status().running);
        vm.open_mcp_settings();
        assert_eq!(vm.settings_category, SettingsCategory::All);
        vm.toggle_mcp();
        assert!(!controller.start(0, true, true).running);

        runtime.set_plugin_enabled(&id, true)?;
        vm.poll_events();
        vm.open_mcp_settings();
        assert_eq!(vm.settings_category, SettingsCategory::Mcp);
        vm.toggle_mcp();
        assert!(controller.status().running);
        controller.shutdown();
        Ok(())
    }
}
