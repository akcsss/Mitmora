//! Shell chrome: left activity bar and bottom status bar.

use egui::{CornerRadius, Rect, RichText, Sense, Ui, WidgetInfo, WidgetType, pos2, vec2};
use egui_phosphor::regular as icons;

use crate::extensions::UiActionId;
use crate::icon::paint_brand_mark;
use crate::model::{ActivePage, AppViewModel};
use crate::theme::{DesignTokens, ThemePreference};
use crate::views::widgets::status_dot;

/// Size of one square activity bar button.
const NAV_BUTTON: f32 = 38.0;

/// Left icon activity bar for switching top-level pages, theme and language.
pub(crate) fn show_activity_bar(ui: &mut Ui, vm: &mut AppViewModel, tokens: &DesignTokens) {
    let rail_left = ui.clip_rect().left();
    ui.vertical_centered(|ui| {
        ui.add_space(12.0);
        paint_brand_mark(ui, 28.0, tokens.accent);
        ui.add_space(18.0);

        let pages = [
            (ActivePage::Flows, icons::ARROWS_LEFT_RIGHT, "nav-flows"),
            (ActivePage::Capture, icons::BROADCAST, "nav-capture"),
            (ActivePage::Plugins, icons::PUZZLE_PIECE, "nav-plugins"),
        ];
        for (page, icon, key) in pages {
            page_button(ui, vm, tokens, rail_left, page, icon, key);
            ui.add_space(4.0);
        }
        show_plugin_tools(ui, vm, tokens, rail_left);

        ui.with_layout(egui::Layout::bottom_up(egui::Align::Center), |ui| {
            ui.add_space(10.0);
            page_button(
                ui,
                vm,
                tokens,
                rail_left,
                ActivePage::Settings,
                icons::GEAR_SIX,
                "nav-settings",
            );
            ui.add_space(3.0);
            let (divider, _) = ui.allocate_exact_size(vec2(26.0, 1.0), Sense::hover());
            ui.painter().hline(
                divider.x_range(),
                divider.center().y,
                egui::Stroke::new(1.0_f32, tokens.border),
            );
            ui.add_space(3.0);
            let (theme_icon, tip) = match (vm.active_plugin_theme(), vm.theme_pref) {
                (Some(theme), _) => (
                    icons::PALETTE,
                    format!("{} ({})", vm.i18n.t("appearance-theme"), theme.name),
                ),
                (None, ThemePreference::Dark) => (icons::MOON, vm.i18n.t("toolbar-theme-dark")),
                (None, ThemePreference::Light) => (icons::SUN, vm.i18n.t("toolbar-theme-light")),
                (None, ThemePreference::System) => {
                    (icons::CIRCLE_HALF, vm.i18n.t("toolbar-theme-system"))
                }
            };
            if NavButton::plain(theme_icon, &tip, rail_left)
                .show(ui, tokens)
                .clicked()
            {
                vm.dispatch_action(UiActionId::CycleTheme);
            }
            ui.add_space(4.0);
            let lang_tip = format!(
                "{} ({})",
                vm.i18n.t("toolbar-lang"),
                vm.i18n.language_name()
            );
            if NavButton::plain(icons::TRANSLATE, &lang_tip, rail_left)
                .show(ui, tokens)
                .clicked()
            {
                vm.dispatch_action(UiActionId::ToggleLocale);
            }
        });
    });
}

fn show_plugin_tools(ui: &mut Ui, vm: &mut AppViewModel, tokens: &DesignTokens, rail_left: f32) {
    let height = ui.available_height() - 160.0; // Keep Settings, theme and language in view.
    if vm.plugin_contributions.tools.is_empty() || height < NAV_BUTTON {
        return;
    }
    let active = vm.active_plugin_tool().map(|tool| tool.key.as_str());
    let mut clicked = None;
    egui::ScrollArea::vertical()
        .id_salt("plugin-tool-navigation")
        .max_height(height)
        .auto_shrink([false, true])
        .scroll_bar_visibility(egui::scroll_area::ScrollBarVisibility::AlwaysHidden)
        .show(ui, |ui| {
            ui.vertical_centered(|ui| {
                for tool in &vm.plugin_contributions.tools {
                    let selected = active == Some(tool.key.as_str());
                    let nav = NavButton {
                        icon: match tool.icon.as_deref() {
                            Some("chart") => icons::CHART_BAR,
                            Some("code") => icons::CODE,
                            Some("shield") => icons::SHIELD_CHECK,
                            Some("stream") => icons::WAVEFORM,
                            Some("search") => icons::MAGNIFYING_GLASS,
                            _ => icons::WRENCH,
                        },
                        label: &tool.title,
                        active: selected,
                        rail_left,
                    };
                    if ui
                        .push_id(&tool.key, |ui| nav.show(ui, tokens))
                        .inner
                        .clicked()
                        && !selected
                    {
                        clicked = Some(tool.key.clone());
                    }
                    ui.add_space(4.0);
                }
            });
        });
    if let Some(key) = clicked {
        vm.open_plugin_tool(&key);
    }
}

fn page_button(
    ui: &mut Ui,
    vm: &mut AppViewModel,
    tokens: &DesignTokens,
    rail_left: f32,
    page: ActivePage,
    icon: &str,
    key: &str,
) {
    let label = vm.i18n.t(key);
    let nav = NavButton {
        icon,
        label: &label,
        active: vm.active_page == page,
        rail_left,
    };
    if nav.show(ui, tokens).clicked() {
        vm.set_active_page(page);
    }
}

/// One square icon button in the activity bar.
struct NavButton<'a> {
    icon: &'a str,
    label: &'a str,
    active: bool,
    /// Left edge of the rail; the selection indicator sits flush against it.
    rail_left: f32,
}

impl<'a> NavButton<'a> {
    fn plain(icon: &'a str, label: &'a str, rail_left: f32) -> Self {
        Self {
            icon,
            label,
            active: false,
            rail_left,
        }
    }

    fn show(self, ui: &mut Ui, tokens: &DesignTokens) -> egui::Response {
        let (rect, resp) = ui.allocate_exact_size(vec2(NAV_BUTTON, NAV_BUTTON), Sense::click());
        resp.widget_info(|| {
            WidgetInfo::selected(WidgetType::Button, true, self.active, self.label)
        });
        let painter = ui.painter();
        let fill = if self.active {
            tokens.bg_selected
        } else if resp.hovered() {
            tokens.bg_hover
        } else {
            egui::Color32::TRANSPARENT
        };
        painter.rect_filled(rect, CornerRadius::same(tokens.radius_md as u8), fill);
        let fg = if self.active || resp.hovered() {
            if self.active {
                tokens.accent
            } else {
                tokens.text_primary
            }
        } else {
            tokens.text_muted
        };
        painter.text(
            rect.center(),
            egui::Align2::CENTER_CENTER,
            self.icon,
            egui::FontId::proportional(19.0),
            fg,
        );
        if self.active {
            let indicator = Rect::from_min_max(
                pos2(self.rail_left, rect.top() + 10.0),
                pos2(self.rail_left + 3.0, rect.bottom() - 10.0),
            );
            let radius = CornerRadius {
                nw: 0,
                sw: 0,
                ne: 2,
                se: 2,
            };
            painter.rect_filled(indicator, radius, tokens.accent);
        }
        resp.on_hover_text(self.label)
    }
}

/// Renders the bottom status bar.
pub(crate) fn show_status_bar(ui: &mut Ui, vm: &mut AppViewModel, tokens: &DesignTokens) {
    let small = |text: String| RichText::new(text).color(tokens.text_muted).size(11.5);
    ui.horizontal_centered(|ui| {
        ui.spacing_mut().item_spacing.x = 6.0;
        // The dot shows whether the HTTP proxy really listens, not just where it would.
        if vm.running_proxy_addr().is_some() {
            status_dot(ui, tokens.status_2xx);
            ui.label(small(format!(
                "{} {}",
                vm.i18n.t("status-proxy"),
                vm.primary_proxy_addr()
            )));
        } else {
            status_dot(ui, tokens.status_5xx);
            ui.label(small(format!(
                "{} {}",
                vm.i18n.t("status-proxy-stopped"),
                vm.primary_proxy_addr()
            )));
        }
        status_separator(ui, tokens);
        ui.label(small(format!(
            "{} {} / {}",
            vm.i18n.t("status-flows"),
            vm.visible.len(),
            vm.rows.len()
        )));
        if vm.filter_working() {
            ui.add(egui::Spinner::new().size(12.0))
                .on_hover_text(vm.i18n.t("status-filtering"));
        }

        let held = vm.intercepted_count();
        if held > 0 {
            status_separator(ui, tokens);
            ui.label(
                RichText::new(format!("{} {held}", vm.i18n.t("status-intercepted")))
                    .color(tokens.warning_fg)
                    .strong()
                    .size(11.5),
            );
        }

        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            if update_notice(ui, vm, tokens) {
                status_separator(ui, tokens);
            }
            if vm.mcp_available && mcp_status_link(ui, vm, tokens).clicked() {
                vm.open_mcp_settings();
            }
            crate::views::plugin_jobs::status(ui, vm);
        });
    });
}

/// Quiet "new version" notice at the right end of the status bar: the text opens Settings →
/// About, the close button hides it until a newer version is released. Returns whether it shows.
fn update_notice(ui: &mut Ui, vm: &mut AppViewModel, tokens: &DesignTokens) -> bool {
    let Some(version) = vm.about.update_notice() else {
        return false;
    };
    let text = format!(
        "{} {}",
        icons::ARROW_CIRCLE_UP,
        vm.i18n
            .t_text("status-update-available", &[("version", version)])
    );
    let close_label = vm.i18n.t("status-update-dismiss");
    let open_label = vm.i18n.t("status-update-open");
    // The parent layout is right-to-left, so the close button comes first to sit on the right.
    let close = ui
        .add(
            egui::Button::new(RichText::new(icons::X).size(11.0).color(tokens.text_muted))
                .frame(false),
        )
        .on_hover_text(&close_label);
    close.widget_info(|| WidgetInfo::labeled(WidgetType::Button, true, &close_label));
    let open = ui
        .add(
            egui::Label::new(RichText::new(&text).color(tokens.accent).size(11.5))
                .sense(Sense::click()),
        )
        .on_hover_cursor(egui::CursorIcon::PointingHand)
        .on_hover_text(&open_label);
    open.widget_info(|| WidgetInfo::labeled(WidgetType::Button, true, &text));
    if close.clicked() {
        vm.about.dismiss_update_notice();
    } else if open.clicked() {
        vm.open_about_settings();
    }
    true
}

/// Clickable MCP status indicator (dot + text) that opens Settings → MCP server.
fn mcp_status_link(ui: &mut Ui, vm: &AppViewModel, tokens: &DesignTokens) -> egui::Response {
    let running = vm.mcp_status.running;
    let color = if running {
        tokens.status_2xx
    } else {
        tokens.text_muted
    };
    let text = if running {
        format!(
            "{} · {}",
            vm.i18n.t("status-mcp-on"),
            vm.mcp_status.endpoint_url
        )
    } else {
        vm.i18n.t("status-mcp-off")
    };
    let inner = ui.horizontal(|ui| {
        ui.spacing_mut().item_spacing.x = 6.0;
        // The parent layout is right-to-left, so the label is added first to keep the dot
        // on its left.
        ui.label(RichText::new(&text).color(color).size(11.5));
        status_dot(ui, color);
    });
    let resp = ui
        .interact(
            inner.response.rect,
            ui.id().with("mcp_status_link"),
            Sense::click(),
        )
        .on_hover_cursor(egui::CursorIcon::PointingHand)
        .on_hover_text(vm.i18n.t("status-mcp-open"));
    resp.widget_info(|| WidgetInfo::labeled(WidgetType::Button, true, &text));
    resp
}

fn status_separator(ui: &mut Ui, tokens: &DesignTokens) {
    ui.add_space(4.0);
    let (rect, _) = ui.allocate_exact_size(vec2(1.0, 12.0), Sense::hover());
    ui.painter().vline(
        rect.center().x,
        rect.y_range(),
        egui::Stroke::new(1.0_f32, tokens.border),
    );
    ui.add_space(4.0);
}
