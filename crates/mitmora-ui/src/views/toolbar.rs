//! Top toolbar for the Flows workspace, one row when the window is wide enough:
//! capture, interception and clear · the search box (plain text searches, `~…` filters) ·
//! quick filters · TLS failure badge · system proxy and its address · more (HAR).
//! Narrower windows move the search box and quick filters to a second row.
//! Every control shares [`CONTROL_HEIGHT`] so baselines align at any window width.

use egui::{Align, CornerRadius, Frame, Layout, Margin, RichText, Stroke, TextEdit, Ui, vec2};
use egui_phosphor::regular as icons;
use mitmora_runtime::FlowService;

use crate::extensions::UiActionId;
use crate::model::{AppViewModel, FlowScope, QuickFilter};
use crate::theme::DesignTokens;
use crate::views::widgets::{CONTROL_HEIGHT, capture_pill_button, subtle_button};
use crate::views::{notices, system};

/// Toolbar width from which everything fits in one row.
const ONE_ROW_WIDTH: f32 = 1320.0;
/// Width of the intercept filter field, shown while interception is on.
const INTERCEPT_FIELD_WIDTH: f32 = 180.0;
/// Narrowest the search box gets.
const QUERY_MIN_WIDTH: f32 = 80.0;

/// Renders the toolbar above the traffic split view.
pub(crate) fn show_toolbar(ui: &mut Ui, vm: &mut AppViewModel, tokens: &DesignTokens) {
    let intercept_field = intercept_field_visible(vm);
    let needed = ONE_ROW_WIDTH
        + if intercept_field {
            INTERCEPT_FIELD_WIDTH
        } else {
            0.0
        };
    let one_row = ui.available_width() >= needed;
    let row = vec2(ui.available_width(), CONTROL_HEIGHT);
    ui.allocate_ui_with_layout(row, Layout::left_to_right(Align::Center), |ui| {
        ui.spacing_mut().item_spacing.x = 8.0;
        show_capture_controls(ui, vm, tokens);
        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
            show_more_menu(ui, vm, tokens);
            show_proxy_address(ui, vm, tokens);
            system::show_proxy_pill(ui, vm, tokens);
            notices::show_tls_failure_badge(ui, vm, tokens);
            if one_row {
                show_quick_filters(ui, vm, tokens);
                show_query_field(ui, vm, tokens);
            }
        });
    });
    if !one_row {
        ui.add_space(8.0);
        let row = vec2(ui.available_width(), CONTROL_HEIGHT);
        ui.allocate_ui_with_layout(row, Layout::right_to_left(Align::Center), |ui| {
            ui.spacing_mut().item_spacing.x = 8.0;
            show_quick_filters(ui, vm, tokens);
            show_query_field(ui, vm, tokens);
        });
    }
    if let Some(err) = &vm.filter_error {
        ui.add_space(4.0);
        ui.label(
            RichText::new(format!(
                "{} {} ({}) · {}",
                icons::WARNING_CIRCLE,
                vm.i18n.t("filter-error"),
                err.column + 1,
                err.kind
            ))
            .color(tokens.error_fg)
            .size(12.0),
        );
    }
}

fn show_capture_controls(ui: &mut Ui, vm: &mut AppViewModel, tokens: &DesignTokens) {
    let capturing = vm.runtime().recording_options().enabled;
    let cap_label = vm.i18n.t(if capturing {
        "toolbar-capturing"
    } else {
        "toolbar-paused"
    });
    if capture_pill_button(ui, capturing, &cap_label, tokens)
        .on_hover_text(vm.i18n.t("toolbar-capture-tip"))
        .clicked()
    {
        vm.dispatch_action(UiActionId::ToggleRecording);
    }
    if let Some((_, name, _)) = vm.mock_session()
        && subtle_button(ui, "Mock ×", true, tokens)
            .on_hover_text(format!("{} · {name}", vm.i18n.t("mock-stop")))
            .clicked()
    {
        vm.stop_mock_session();
    }
    let freeze = if vm.capture_paused {
        icons::PLAY
    } else {
        icons::PAUSE
    };
    if subtle_button(ui, freeze, vm.capture_paused, tokens)
        .on_hover_text(vm.i18n.t("record-freeze-tip"))
        .clicked()
    {
        vm.dispatch_action(UiActionId::TogglePauseCapture);
    }

    if vm
        .runtime()
        .is_plugin_active(mitmora_runtime::INTERCEPT_PLUGIN_ID)
    {
        show_intercept_button(ui, vm, tokens);
    }

    let held = vm.intercepted_count();
    if held > 0 {
        let label = format!(
            "{} {} ({held})",
            icons::FAST_FORWARD,
            vm.i18n.t("toolbar-resume-all")
        );
        if subtle_button(ui, &label, true, tokens).clicked() {
            vm.dispatch_action(UiActionId::ResumeAll);
        }
    }

    if intercept_field_visible(vm) {
        let resp = ui.add(
            TextEdit::singleline(&mut vm.intercept_filter_text)
                .desired_width(INTERCEPT_FIELD_WIDTH)
                .min_size(vec2(0.0, CONTROL_HEIGHT))
                .margin(Margin::symmetric(8, 5))
                .hint_text(vm.i18n.t("intercept-filter")),
        );
        // Typing only checks the expression; Enter applies it.
        if resp.changed() {
            vm.check_intercept_filter();
        }
        if resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) {
            vm.apply_intercept_filter();
        }
        if let Some(err) = &vm.intercept_error {
            ui.label(RichText::new(err).color(tokens.error_fg).size(12.0));
        }
    }

    let clear = format!("{} {}", icons::TRASH, vm.i18n.t("toolbar-clear"));
    if subtle_button(ui, &clear, false, tokens).clicked() {
        vm.dispatch_action(UiActionId::ClearFlows);
    }
}

fn intercept_field_visible(vm: &AppViewModel) -> bool {
    vm.runtime()
        .is_plugin_active(mitmora_runtime::INTERCEPT_PLUGIN_ID)
        && (vm.runtime().is_intercept_active() || !vm.intercept_filter_text.is_empty())
}

fn show_intercept_button(ui: &mut Ui, vm: &mut AppViewModel, tokens: &DesignTokens) {
    let intercept_on = vm.runtime().is_intercept_active();
    let label = format!("{} {}", icons::HAND_PALM, vm.i18n.t("toolbar-intercept"));
    let (fill, fg, stroke) = if intercept_on {
        (
            tokens.warning_bg,
            tokens.warning_fg,
            Stroke::new(1.0_f32, tokens.warning_fg.gamma_multiply(0.35)),
        )
    } else {
        (
            tokens.bg_surface,
            tokens.text_primary,
            Stroke::new(1.0_f32, tokens.border),
        )
    };
    let button = egui::Button::new(RichText::new(label).color(fg))
        .fill(fill)
        .stroke(stroke)
        .corner_radius(CornerRadius::same(tokens.radius_sm as u8))
        .min_size(vec2(0.0, CONTROL_HEIGHT));
    if ui.add(button).clicked() {
        vm.dispatch_action(UiActionId::ToggleIntercept);
    }
}

/// "More" menu: HAR export (selected / filtered / all) and import.
fn show_more_menu(ui: &mut Ui, vm: &mut AppViewModel, tokens: &DesignTokens) {
    let busy = vm.files.busy();
    let icon = if busy {
        icons::HOURGLASS_MEDIUM
    } else {
        icons::DOTS_THREE
    };
    let label =
        RichText::new(format!("{icon} {}", vm.i18n.t("har-menu"))).color(tokens.text_primary);
    let button = egui::Button::new(label)
        .fill(tokens.bg_surface)
        .stroke(Stroke::new(1.0_f32, tokens.border))
        .corner_radius(CornerRadius::same(tokens.radius_sm as u8))
        .min_size(vec2(0.0, CONTROL_HEIGHT));
    let enabled = vm.files.dialogs_available && !busy;
    egui::containers::menu::MenuButton::from_button(button).ui(ui, |ui| {
        for scope in FlowScope::ALL {
            let text = vm.export_menu_label(scope);
            if ui
                .add_enabled(enabled && vm.has_scope_rows(scope), egui::Button::new(text))
                .clicked()
            {
                vm.request_export(scope);
                ui.close();
            }
        }
        ui.separator();
        let import = format!("{} {}", icons::FILE_ARROW_UP, vm.i18n.t("har-import"));
        if ui.add_enabled(enabled, egui::Button::new(import)).clicked() {
            vm.request_capture_import();
            ui.close();
        }
        if !vm.plugin_contributions.importers.is_empty() {
            let importers: Vec<(usize, String)> = vm
                .plugin_contributions
                .importers
                .iter()
                .enumerate()
                .map(|(i, imp)| (i, imp.name.clone()))
                .collect();
            ui.menu_button(vm.i18n.t("plugin-import-menu"), |ui| {
                for (idx, name) in importers {
                    if ui.add_enabled(enabled, egui::Button::new(name)).clicked() {
                        vm.request_plugin_import(idx);
                        ui.close();
                    }
                }
            });
        }
        ui.label(
            RichText::new(vm.i18n.t("har-drop-hint"))
                .size(11.5)
                .color(tokens.text_muted),
        );
        ui.separator();
        if ui.button(vm.i18n.t("queue-title")).clicked() {
            if vm.replay_queue.running() {
                vm.replay_queue.visible = true;
            } else {
                vm.review_replay(FlowScope::Selected);
            }
            ui.close();
        }
        if ui.button(vm.i18n.t("sessions-title")).clicked() {
            vm.open_session_library();
            ui.close();
        }
        if ui.button(vm.i18n.t("record-settings")).clicked() {
            vm.open_recording_settings();
            ui.close();
        }
        if ui.button(vm.i18n.t("images-gallery")).clicked() {
            vm.set_quick_filter(QuickFilter::Image);
            vm.image_gallery = true;
            ui.close();
        }
        ui.menu_button(vm.i18n.t("flow-table-columns"), |ui| {
            crate::views::flow_table::show_column_choices(ui, vm);
        });
        crate::views::plugin_actions::menu(ui, vm);
        crate::views::plugin_columns::menu(ui, vm);
    });
}

fn show_proxy_address(ui: &mut Ui, vm: &mut AppViewModel, tokens: &DesignTokens) {
    let addr = vm.primary_proxy_addr();
    let resp = ui.add(
        egui::Button::new(icon_and_mono(icons::GLOBE_SIMPLE, &addr, tokens.text_muted))
            .fill(tokens.bg_elevated)
            .stroke(Stroke::NONE)
            .corner_radius(CornerRadius::same(tokens.radius_sm as u8))
            .min_size(vec2(0.0, CONTROL_HEIGHT)),
    );
    if resp
        .on_hover_text(vm.i18n.t("toolbar-copy-proxy"))
        .clicked()
    {
        ui.ctx().copy_text(format!("http://{addr}"));
        vm.notify(vm.i18n.t("mcp-copied"));
    }
}

/// The search box; fills the width the other controls leave. Text starting with `~`, `!` or
/// `(` is a filter expression, shown monospaced (red when invalid).
fn show_query_field(ui: &mut Ui, vm: &mut AppViewModel, tokens: &DesignTokens) {
    crate::views::search::saved_filters(ui, vm, tokens);
    if !vm.query_text.is_empty()
        && subtle_button(ui, icons::X, false, tokens)
            .on_hover_text(vm.i18n.t("flows-clear-query"))
            .clicked()
    {
        vm.set_query(String::new());
    }
    let mut buf = vm.query_text.clone();
    let expression = vm.query_is_expression();
    let icon = if expression {
        icons::FUNNEL_SIMPLE
    } else {
        icons::MAGNIFYING_GLASS
    };
    let mut edit = TextEdit::singleline(&mut buf)
        .desired_width(ui.available_width().max(QUERY_MIN_WIDTH))
        .min_size(vec2(0.0, CONTROL_HEIGHT))
        .margin(Margin::symmetric(8, 5))
        .hint_text(format!(
            "{} {}",
            icons::MAGNIFYING_GLASS,
            vm.i18n.t("toolbar-search-placeholder")
        ));
    if expression {
        edit = edit.font(egui::TextStyle::Monospace);
    }
    if vm.filter_error.is_some() {
        edit = edit.text_color(tokens.error_fg);
    }
    let tip = if expression {
        format!("{icon} {}", vm.i18n.t("toolbar-query-expression"))
    } else {
        vm.i18n.t("toolbar-search-tip")
    };
    let resp = ui.add(edit).on_hover_text(tip);
    if vm.focus_search_requested {
        resp.request_focus();
        vm.focus_search_requested = false;
    }
    if resp.changed() {
        vm.set_query(buf);
    }
}

/// Segmented capsule of quick filters. The parent row is right-to-left, so the capsule
/// inherits that direction and the filters are iterated in reverse to read left-to-right.
fn show_quick_filters(ui: &mut Ui, vm: &mut AppViewModel, tokens: &DesignTokens) {
    Frame::new()
        .fill(tokens.bg_elevated)
        .corner_radius(CornerRadius::same(tokens.radius_sm as u8 + 1))
        .inner_margin(Margin::same(2))
        .show(ui, |ui| {
            ui.spacing_mut().item_spacing.x = 2.0;
            for &quick in QuickFilter::ALL.iter().rev() {
                let selected = vm.quick_filter == quick;
                let text = RichText::new(vm.i18n.t(quick.label_key()))
                    .size(12.5)
                    .color(if selected {
                        tokens.text_primary
                    } else {
                        tokens.text_muted
                    });
                let btn = egui::Button::new(if selected { text.strong() } else { text })
                    .fill(if selected {
                        tokens.bg_surface
                    } else {
                        egui::Color32::TRANSPARENT
                    })
                    .stroke(if selected {
                        Stroke::new(1.0_f32, tokens.border)
                    } else {
                        Stroke::NONE
                    })
                    .corner_radius(CornerRadius::same(tokens.radius_sm as u8))
                    .min_size(vec2(0.0, CONTROL_HEIGHT - 4.0));
                if ui.add(btn).clicked() {
                    vm.set_quick_filter(quick);
                }
            }
        });
}

/// "icon  text" with the icon in the proportional font (the monospace font has no icon glyphs)
/// and the text in monospace, as one label.
fn icon_and_mono(icon: &str, text: &str, color: egui::Color32) -> egui::text::LayoutJob {
    let mut job = egui::text::LayoutJob::default();
    let format = |font| egui::TextFormat::simple(font, color);
    job.append(
        &format!("{icon}  "),
        0.0,
        format(egui::FontId::proportional(12.5)),
    );
    let mut mono = format(egui::FontId::monospace(12.0));
    mono.valign = egui::Align::Center;
    job.append(text, 0.0, mono);
    job
}
