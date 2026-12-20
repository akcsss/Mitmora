//! `eframe::App` shell, system CJK + Phosphor icon font setup, keyboard shortcuts,
//! event-driven repaint wiring and the [`DesktopHost`] bridge to the system tray and
//! single-instance activation (ADR-0009, FR-UI-004, FR-UI-006, FR-SYS-003).

use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use egui::{
    FontData, FontDefinitions, FontFamily, Frame, Key, KeyboardShortcut, Margin, Modifiers,
    ViewportCommand,
};
use mitmora_runtime::{EventService, Runtime, SystemService};

use crate::extensions::UiActionId;
use crate::icon::app_icon;
use crate::model::{ActivePage, AppViewModel, McpController};
use crate::theme::{DesignTokens, ThemePreference, apply_theme};
use crate::views;

/// Error returned when launching the native desktop window fails.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    /// `eframe` failed to initialize or run the native window.
    #[error("native UI error: {0}")]
    Eframe(String),
    /// The renderer stopped without an application shutdown request.
    #[error("native event loop stopped unexpectedly")]
    UnexpectedExit,
}

/// How often the UI checks a polling [`DesktopHost`] for commands while otherwise idle.
const HOST_POLL_INTERVAL: Duration = Duration::from_millis(250);

/// Repaint interval while background system work (e.g. upstream chaining) is running.
const TASK_POLL_INTERVAL: Duration = Duration::from_millis(100);

mod desktop;
mod diagnostics;
#[cfg(windows)]
mod renderer;
pub use desktop::{DesktopHost, HostCommand, NoopDesktopHost, UpdateOutcome, UpdateStaged};

/// Top-level `egui` application wrapping [`AppViewModel`].
pub struct MitmoraApp {
    /// Publicly accessible view-model for testing and inspection.
    pub vm: AppViewModel,
    host: Arc<dyn DesktopHost>,
    /// Shared with the native event loop so it can distinguish shutdown from renderer failure.
    quitting: Arc<AtomicBool>,
    can_hide_window: bool,
    hidden_to_tray: bool,
    diagnostics: Option<diagnostics::RenderProbe>,
    /// System proxy state last reported to the host.
    reported_proxy: Option<bool>,
    /// Tracks window focus transitions so external cert/proxy changes refresh when returning.
    was_focused: bool,
    light_tokens: DesignTokens,
    dark_tokens: DesignTokens,
    /// Key of the theme last applied to the `egui` style (built-in light/dark or plugin key).
    last_applied: Option<String>,
    update_staging: Option<tokio::sync::oneshot::Receiver<Result<UpdateOutcome, &'static str>>>,
}

impl MitmoraApp {
    /// Builds the application without desktop shell integration.
    pub fn new(runtime: Arc<Runtime>, mcp: Arc<dyn McpController>) -> Self {
        Self::new_with_host(runtime, mcp, Arc::new(NoopDesktopHost))
    }

    /// Builds the application bound to a desktop shell `host` (tray, single instance).
    pub fn new_with_host(
        runtime: Arc<Runtime>,
        mcp: Arc<dyn McpController>,
        host: Arc<dyn DesktopHost>,
    ) -> Self {
        let mut vm = AppViewModel::new(runtime, mcp);
        vm.files.dialogs_available = host.supports_file_dialogs();
        vm.about.installs_available = host.supports_application_updates();
        Self {
            vm,
            host,
            quitting: Arc::default(),
            can_hide_window: true,
            hidden_to_tray: false,
            diagnostics: None,
            reported_proxy: None,
            was_focused: true,
            light_tokens: DesignTokens::light(),
            dark_tokens: DesignTokens::dark(),
            last_applied: None,
            update_staging: None,
        }
    }

    /// Whether the application accepted a request to exit.
    pub fn is_quitting(&self) -> bool {
        self.quitting.load(Ordering::Relaxed)
    }

    /// Applies one host command to the window and view-model.
    pub fn handle_host_command(&mut self, ctx: &egui::Context, command: HostCommand) {
        match command {
            HostCommand::TrayAvailable(available) => {
                self.vm.tray_available = available && self.can_hide_window;
                if !available && self.hidden_to_tray && !self.is_quitting() {
                    self.show_window(ctx);
                }
            }
            HostCommand::ShowWindow => {
                self.vm.refresh_system_state();
                self.show_window(ctx);
            }
            HostCommand::ToggleSystemProxy => {
                self.vm.toggle_system_proxy();
            }
            HostCommand::Quit => {
                self.quitting.store(true, Ordering::Relaxed);
                ctx.send_viewport_cmd(ViewportCommand::Close);
            }
        }
        ctx.request_repaint();
    }

    fn show_window(&mut self, ctx: &egui::Context) {
        self.hidden_to_tray = false;
        ctx.send_viewport_cmd(ViewportCommand::Visible(true));
        ctx.send_viewport_cmd(ViewportCommand::Minimized(false));
        ctx.send_viewport_cmd(ViewportCommand::Focus);
    }

    /// Processes host commands and close-to-tray before a frame, and reports system proxy
    /// changes back to the host. Called by [`eframe::App::update`]; tests may call it
    /// directly alongside [`MitmoraApp::render`].
    pub fn pump_host(&mut self, ctx: &egui::Context) {
        let focused = ctx.input(|i| i.focused);
        if focused && !self.was_focused {
            self.vm.refresh_system_state();
        }
        self.was_focused = focused;
        for command in self.host.poll_commands() {
            self.handle_host_command(ctx, command);
        }
        let close_requested = ctx.input(|i| i.viewport().close_requested());
        // Without a working tray a hidden window could not be brought back or quit.
        if close_requested && !self.is_quitting() {
            if self.vm.close_to_tray && self.vm.tray_available {
                self.hidden_to_tray = true;
                ctx.send_viewport_cmd(ViewportCommand::CancelClose);
                ctx.send_viewport_cmd(ViewportCommand::Visible(false));
            } else {
                self.quitting.store(true, Ordering::Relaxed);
            }
        }
        self.sync_host_proxy();
    }

    /// Reports the current system proxy state to the host whenever it changed.
    fn sync_host_proxy(&mut self) {
        let enabled = self.vm.system.proxy_active();
        if self.reported_proxy != Some(enabled) {
            self.host.set_proxy_enabled(enabled);
            self.reported_proxy = Some(enabled);
        }
    }

    /// Configures Phosphor icon font and optional OS CJK font on `ctx`.
    ///
    /// Putting the system CJK UI font (e.g. Microsoft YaHei) first in `Proportional` gives
    /// unified Chinese + Latin metrics and crisp baseline alignment.
    pub fn install_fonts(ctx: &egui::Context, cjk_paths: &[PathBuf]) {
        let mut fonts = FontDefinitions::default();
        egui_phosphor::add_to_fonts(&mut fonts, egui_phosphor::Variant::Regular);

        let mut loaded_cjk = false;
        for path in cjk_paths {
            if let Ok(bytes) = std::fs::read(path) {
                let name = "system_cjk".to_owned();
                fonts
                    .font_data
                    .insert(name.clone(), Arc::new(FontData::from_owned(bytes)));
                fonts
                    .families
                    .entry(FontFamily::Proportional)
                    .or_default()
                    .insert(0, name.clone());
                fonts
                    .families
                    .entry(FontFamily::Monospace)
                    .or_default()
                    .push(name);
                tracing::info!(path = %path.display(), "loaded system CJK font");
                loaded_cjk = true;
                break;
            }
        }
        if !loaded_cjk {
            tracing::info!("no system CJK font found; falling back to built-in Latin fonts");
        }
        ctx.set_fonts(fonts);
    }

    /// Spawns a lightweight Tokio listener that wakes `egui` whenever a [`BusEvent`] arrives,
    /// keeping idle CPU usage near zero (NFR-PERF-005).
    pub fn spawn_repaint_bridge(runtime: &Arc<Runtime>, ctx: egui::Context) {
        let Ok(handle) = tokio::runtime::Handle::try_current() else {
            return;
        };
        let mut rx = runtime.subscribe();
        handle.spawn(async move {
            while let Ok(_) | Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) =
                rx.recv().await
            {
                ctx.request_repaint();
            }
        });
    }

    /// Runs one full UI frame on `ctx` (also called directly by `egui_kittest` tests).
    pub fn render(&mut self, ctx: &egui::Context) {
        self.vm.poll_events();
        self.vm.poll_system_tasks();
        self.vm.poll_capture_tasks();
        self.vm.poll_file_tasks();
        self.vm.poll_sessions();
        let editing_rules = self.vm.poll_rule_editor();
        self.vm.replay_queue.poll();
        self.vm.poll_replay_tasks();
        self.vm.poll_recovery();
        if let Some(interval) = self.vm.recovery.poll_interval() {
            ctx.request_repaint_after(interval);
        }
        self.vm.poll_about_tasks();
        self.poll_application_update(ctx);
        self.vm.poll_plugin_calls();
        self.vm.poll_detail_jobs();
        if let Some(text) = self.vm.plugin_tasks.clipboard.take() {
            ctx.copy_text(text);
        }
        if let Some(text) = self.vm.poll_body_copy() {
            ctx.copy_text(text);
        }
        self.vm.persist_preferences();
        if self.vm.system.task_pending()
            || self.vm.system.cert_pending()
            || self.vm.capture.pending()
            || self.vm.files.busy()
            || self.vm.sessions.busy()
            || editing_rules
            || self.vm.replay_queue.running()
            || self.vm.replay_pending()
            || self.vm.about.pending()
            || self.update_staging.is_some()
            || self.vm.plugin_page.is_busy()
            || self.vm.plugin_tasks.busy()
            || self.vm.detail_jobs.pending()
        {
            ctx.request_repaint_after(TASK_POLL_INTERVAL);
        }
        if !self.vm.has_active_modal() {
            self.handle_shortcuts(ctx);
        }

        let (theme_key, tokens) = self.resolve_tokens(ctx);
        if self.last_applied.as_deref() != Some(theme_key.as_str()) {
            apply_theme(&tokens, ctx);
            self.last_applied = Some(theme_key);
        }

        // Left activity bar navigation.
        egui::SidePanel::left("mitmora_activity_bar")
            .exact_width(56.0)
            .resizable(false)
            .frame(
                Frame::new()
                    .fill(tokens.bg_canvas)
                    .inner_margin(Margin::symmetric(0, 4)),
            )
            .show(ctx, |ui| {
                views::panels::show_activity_bar(ui, &mut self.vm, &tokens);
            });

        // Bottom status bar.
        egui::TopBottomPanel::bottom("mitmora_status_bar")
            .exact_height(26.0)
            .frame(
                Frame::new()
                    .fill(tokens.bg_canvas)
                    .inner_margin(Margin::symmetric(12, 0)),
            )
            .show(ctx, |ui| {
                views::panels::show_status_bar(ui, &mut self.vm, &tokens);
            });

        match self.vm.active_page {
            ActivePage::Flows => views::flows_page::show_flows_page(ctx, &mut self.vm, &tokens),
            ActivePage::Settings => {
                egui::SidePanel::left("mitmora_settings_nav")
                    .exact_width(220.0)
                    .resizable(false)
                    .frame(
                        Frame::new()
                            .fill(tokens.bg_surface)
                            .inner_margin(Margin::symmetric(12, 16)),
                    )
                    .show(ctx, |ui| {
                        views::settings::show_settings_nav(ui, &mut self.vm, &tokens);
                    });
                egui::CentralPanel::default()
                    .frame(Frame::new().fill(tokens.bg_canvas))
                    .show(ctx, |ui| {
                        views::settings::show_settings_content(ui, &mut self.vm, &tokens);
                    });
            }
            ActivePage::Capture | ActivePage::Plugins | ActivePage::PluginTool => {
                egui::CentralPanel::default()
                    .frame(Frame::new().fill(tokens.bg_canvas))
                    .show(ctx, |ui| {
                        if self.vm.active_page == ActivePage::PluginTool {
                            views::plugin_tool::show(ui, &mut self.vm, &tokens);
                        } else {
                            views::workspace::show_workspace_page(ui, &mut self.vm, &tokens);
                        }
                    });
            }
        }

        if self.vm.show_onboarding {
            views::onboarding::show_onboarding(ctx, &mut self.vm, &tokens);
        } else if self.vm.group_editor.is_some() {
            views::groups::show(ctx, &mut self.vm, &tokens);
        } else if self.vm.replay_queue.visible {
            views::replay::show(ctx, &mut self.vm);
        } else if self.vm.sessions.visible {
            views::sessions::show(ctx, &mut self.vm);
        } else if self.vm.recording_editor.is_some() {
            views::recording::editor(ctx, &mut self.vm, &tokens);
        } else if self.vm.flow_review.is_some() {
            views::flow_review::show(ctx, &mut self.vm, &tokens);
        } else if self.vm.capture.diagnostics.is_some() {
            views::diagnostics::show(ctx, &mut self.vm, &tokens);
        } else {
            views::plugin_jobs::show(ctx, &mut self.vm, &tokens);
            views::plugin_actions::palette(ctx, &mut self.vm);
        }
        views::notices::show_toasts(ctx, &mut self.vm, &tokens);
        self.dispatch_file_work(ctx);
        self.dispatch_application_update(ctx);
    }

    fn dispatch_application_update(&mut self, ctx: &egui::Context) {
        let Some(version) = self.vm.about.take_install_request() else {
            return;
        };
        let (tx, rx) = tokio::sync::oneshot::channel();
        self.update_staging = Some(rx);
        let repaint = ctx.clone();
        self.host.stage_application_update(
            version,
            Box::new(move |result| {
                let _ = tx.send(result);
                repaint.request_repaint();
            }),
        );
    }

    fn poll_application_update(&mut self, ctx: &egui::Context) {
        let Some(staging) = &mut self.update_staging else {
            return;
        };
        let result = match staging.try_recv() {
            Err(tokio::sync::oneshot::error::TryRecvError::Empty) => return,
            Err(tokio::sync::oneshot::error::TryRecvError::Closed) => Err("update-error-download"),
            Ok(result) => result,
        };
        self.update_staging = None;
        match result {
            Ok(UpdateOutcome::Quit) => self.handle_host_command(ctx, HostCommand::Quit),
            Ok(outcome) => self.vm.about.finish_install(outcome),
            Err(key) => self.vm.about.fail_install(key),
        }
    }

    /// Hands a queued file dialog to the host and imports HAR files dropped on the window.
    fn dispatch_file_work(&mut self, ctx: &egui::Context) {
        if let Some((request, done)) = self.vm.files.take_dialog() {
            let repaint = ctx.clone();
            self.host.pick_files(
                request,
                Box::new(move |paths| {
                    done(paths);
                    repaint.request_repaint();
                }),
            );
        }
        let dropped: Vec<PathBuf> = ctx.input(|i| {
            i.raw
                .dropped_files
                .iter()
                .filter_map(|file| file.path.clone())
                .collect()
        });
        if !dropped.is_empty() {
            self.vm.import_dropped_files(dropped);
        }
    }

    /// The design tokens in effect: the selected plugin theme, else the built-in light or
    /// dark theme chosen by the preference (or the system setting).
    fn resolve_tokens(&self, ctx: &egui::Context) -> (String, DesignTokens) {
        if let Some(theme) = self.vm.active_plugin_theme() {
            return (format!("plugin:{}", theme.key), theme.tokens.clone());
        }
        let dark = match self.vm.theme_pref {
            ThemePreference::Light => false,
            ThemePreference::Dark => true,
            ThemePreference::System => ctx
                .system_theme()
                .map_or(ctx.style().visuals.dark_mode, |theme| {
                    theme == egui::Theme::Dark
                }),
        };
        if dark {
            ("builtin:dark".to_owned(), self.dark_tokens.clone())
        } else {
            ("builtin:light".to_owned(), self.light_tokens.clone())
        }
    }

    fn handle_shortcuts(&mut self, ctx: &egui::Context) {
        let palette = KeyboardShortcut::new(Modifiers::COMMAND | Modifiers::SHIFT, Key::P);
        if !self.vm.plugin_contributions.actions.is_empty()
            && ctx.input_mut(|input| input.consume_shortcut(&palette))
        {
            self.vm.plugin_tasks.palette = Some(String::new());
        }
        if self.vm.plugin_tasks.palette.is_some() {
            return;
        }
        if self.vm.active_page == ActivePage::Flows
            && self.vm.detail_matches.current().is_some()
            && ctx.input(|i| i.key_pressed(Key::F3))
        {
            self.vm.step_match(ctx.input(|i| i.modifiers.shift));
            return;
        }
        if ctx.wants_keyboard_input() {
            return;
        }
        let shortcuts: Vec<(KeyboardShortcut, UiActionId)> = self
            .vm
            .extensions
            .actions
            .iter()
            .filter_map(|entry| {
                let key = entry.shortcut?;
                Some((KeyboardShortcut::new(Modifiers::COMMAND, key), entry.id))
            })
            .collect();
        for (shortcut, action) in shortcuts {
            if ctx.input_mut(|i| i.consume_shortcut(&shortcut)) {
                self.vm.dispatch_action(action);
            }
        }
        if self.vm.active_page == ActivePage::Flows {
            self.handle_flow_shortcuts(ctx);
        }
    }

    /// Ctrl+A selects every visible flow, Delete removes the selection and Escape restores a
    /// maximized detail panel.
    fn handle_flow_shortcuts(&mut self, ctx: &egui::Context) {
        let (select_all, delete, escape) = ctx.input_mut(|i| {
            (
                i.consume_shortcut(&KeyboardShortcut::new(Modifiers::COMMAND, Key::A)),
                i.consume_key(Modifiers::NONE, Key::Delete),
                i.consume_key(Modifiers::NONE, Key::Escape),
            )
        });
        if select_all {
            self.vm.select_all_visible();
        }
        if delete && (!self.vm.selection.is_empty() || self.vm.selected_flow.is_some()) {
            self.vm.delete_selected();
        }
        if escape {
            self.vm.detail_maximized = false;
        }
    }
}

impl eframe::App for MitmoraApp {
    fn on_exit(&mut self, _gl: Option<&eframe::glow::Context>) {
        self.vm.flush_recovery();
    }

    fn update(&mut self, ctx: &egui::Context, frame: &mut eframe::Frame) {
        self.pump_host(ctx);
        self.render(ctx);
        if let Some(probe) = &mut self.diagnostics {
            probe.observe(ctx, frame, self.hidden_to_tray, self.vm.active_page);
        }
        self.sync_host_proxy();
        if self.host.needs_polling() {
            ctx.request_repaint_after(HOST_POLL_INTERVAL);
        }
    }
}

/// Launches the native `eframe` desktop window without desktop shell integration.
pub fn run_desktop(runtime: Arc<Runtime>, mcp: Arc<dyn McpController>) -> Result<(), Error> {
    run_desktop_with_host(runtime, mcp, Arc::new(NoopDesktopHost), |_| {})
}

/// Launches the native `eframe` desktop window bound to a desktop shell `host`.
/// Once the main event loop and waker are ready, `on_ready` receives system proxy availability.
pub fn run_desktop_with_host(
    runtime: Arc<Runtime>,
    mcp: Arc<dyn McpController>,
    host: Arc<dyn DesktopHost>,
    on_ready: impl FnOnce(bool),
) -> Result<(), Error> {
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title("Mitmora")
            .with_icon(Arc::new(app_icon()))
            .with_inner_size([1320.0, 840.0])
            .with_min_inner_size([900.0, 580.0]),
        ..eframe::NativeOptions::default()
    };
    let cjk_fonts = runtime.cjk_font_paths();
    let create = move |cc: &eframe::CreationContext<'_>| {
        tracing::debug!(target: "mitmora_render", renderer = if cc.gl.is_some() { "OpenGL" } else { "DX12" }, "renderer ready");
        MitmoraApp::install_fonts(&cc.egui_ctx, &cjk_fonts);
        MitmoraApp::spawn_repaint_bridge(&runtime, cc.egui_ctx.clone());
        desktop::attach_waker(cc, host.as_ref());
        let mut app = MitmoraApp::new_with_host(runtime, mcp, host);
        if std::env::var_os("MITMORA_RENDER_LOG").is_some() {
            app.diagnostics = Some(diagnostics::RenderProbe::default());
        }
        app.can_hide_window = desktop::can_hide_window(cc);
        on_ready(app.vm.system.proxy.supported);
        app
    };
    #[cfg(windows)]
    {
        renderer::run_native("Mitmora", options, create)
    }
    #[cfg(not(windows))]
    {
        eframe::run_native("Mitmora", options, Box::new(|cc| Ok(Box::new(create(cc)))))
            .map_err(|err| Error::Eframe(err.to_string()))
    }
}
