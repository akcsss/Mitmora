//! Source selection, naming and per-profile recording settings.

use std::collections::BTreeSet;

use egui::{ComboBox, Context, DragValue, TextEdit, Ui};
use egui_phosphor::regular as icons;

use crate::model::{AppViewModel, format_size};
use crate::theme::DesignTokens;
use crate::views::dialog;
use crate::views::widgets::{primary_button, subtle_button};

pub(super) fn sources(ui: &mut Ui, vm: &mut AppViewModel) {
    let all = vm.i18n.t("source-all");
    let mut selected = vm.sources.selected;
    ui.horizontal(|ui| {
        let name = selected.map_or_else(|| all.clone(), |ip| vm.sources.label(ip));
        ComboBox::from_id_salt("source-filter")
            .width((ui.available_width() - 32.0).max(64.0))
            .selected_text(name)
            .truncate()
            .show_ui(ui, |ui| {
                ui.selectable_value(&mut selected, None, all);
                let ips: BTreeSet<_> = vm
                    .rows
                    .iter()
                    .filter_map(|row| row.source)
                    .chain(vm.sources.aliases.keys().copied())
                    .collect();
                for ip in ips {
                    ui.selectable_value(&mut selected, Some(ip), vm.sources.label(ip))
                        .on_hover_text(ip.to_string());
                }
            });
        if let Some(ip) = selected
            && ui
                .small_button(icons::PENCIL_SIMPLE)
                .on_hover_text(vm.i18n.t("source-alias"))
                .clicked()
        {
            vm.sources.editing =
                Some((ip, vm.sources.aliases.get(&ip).cloned().unwrap_or_default()));
        }
    });
    if selected != vm.sources.selected {
        vm.sources.editing = None;
        vm.filter_source(selected);
    }
    let mut save = false;
    if let Some((ip, name)) = &mut vm.sources.editing {
        ui.horizontal(|ui| {
            let r = ui.add(
                TextEdit::singleline(name)
                    .char_limit(64)
                    .desired_width((ui.available_width() - 36.0).max(40.0))
                    .hint_text(ip.to_string()),
            );
            save = (r.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)))
                || ui.small_button(icons::CHECK).clicked();
        });
    }
    if save && let Some((ip, name)) = vm.sources.editing.take() {
        vm.sources.rename(ip, &name);
    }
}

pub(crate) fn editor(ctx: &Context, vm: &mut AppViewModel, tokens: &DesignTokens) {
    let Some(mut draft) = vm.recording_editor.take() else {
        return;
    };
    let t = &vm.i18n;
    let stats = vm.runtime().store().usage();
    let window = dialog::dialog(ctx, "record-settings", 420.0, tokens, |ui| {
        dialog::title(ui, &t.t("record-settings"), tokens);
        ui.checkbox(&mut draft.options.enabled, t.t("record-enabled"));
        ui.add_space(tokens.spacing_sm);
        dialog::note(ui, t.t("record-filter"), tokens);
        ui.add(
            TextEdit::singleline(&mut draft.options.filter)
                .hint_text("~d example.org & ~u /api/")
                .desired_width(f32::INFINITY),
        );
        ui.add_space(tokens.spacing_sm);
        ui.horizontal(|ui| {
            dialog::note(ui, t.t("record-limit"), tokens);
            ui.add(DragValue::new(&mut draft.options.max_flows).range(1..=usize::MAX));
        });
        let usage = t.t_text(
            "record-usage",
            &[
                ("count", &stats.flows.to_string()),
                ("evicted", &stats.evicted.to_string()),
                ("used", &format_size(stats.body_bytes as u64)),
                ("budget", &format_size(stats.limits.max_body_bytes as u64)),
            ],
        );
        dialog::note(ui, usage, tokens);
        if stats.flows > draft.options.max_flows {
            ui.colored_label(
                tokens.warning_fg,
                t.t_with(
                    "record-evict",
                    &[("count", (stats.flows - draft.options.max_flows) as i64)],
                ),
            );
        }
        if let Some(error) = &draft.error {
            ui.colored_label(tokens.error_fg, error);
        }
        dialog::actions(ui, tokens, |ui| {
            if primary_button(ui, &t.t("record-apply"), tokens).clicked() {
                return Some(true);
            }
            if subtle_button(ui, &t.t("plugin-cancel"), false, tokens).clicked() {
                return Some(false);
            }
            None
        })
    });
    if window.should_close() || window.inner == Some(false) {
        return;
    }
    if window.inner == Some(true) {
        match vm.apply_recording_settings(draft.options.clone()) {
            Ok(()) => return,
            Err(error) => draft.error = Some(error),
        }
    }
    vm.recording_editor = Some(draft);
}
