//! Preview one rule on an HTTP sample without publishing it.

use egui::{Button, ComboBox, ScrollArea, Ui};

use crate::{
    model::{AppViewModel, FlowRow, groups::RuleEditor},
    theme::DesignTokens,
    views::{
        diff,
        rules::{outcome_label, stage_label},
    },
};

fn label(row: &FlowRow) -> String {
    format!("#{} {} {}{}", row.index, row.method, row.host, row.path)
}

pub(super) fn show(ui: &mut Ui, vm: &AppViewModel, edit: &mut RuleEditor, tokens: &DesignTokens) {
    let sample = edit.sample.and_then(|id| vm.sample_row(id));
    ComboBox::from_id_salt("rule-sample")
        .width(ui.available_width())
        .selected_text(sample.map_or_else(|| vm.i18n.t("groups-sample"), label))
        .truncate()
        .show_ui(ui, |ui| {
            let height = ui.spacing().interact_size.y;
            ScrollArea::vertical().max_height(200.0).show_rows(
                ui,
                height,
                vm.rows.len(),
                |ui, range| {
                    for index in range {
                        let row = &vm.rows[vm.rows.len() - 1 - index];
                        let button =
                            Button::selectable(edit.sample == Some(row.id), label(row)).truncate();
                        if ui.add_enabled(row.is_http, button).clicked() {
                            edit.sample = Some(row.id);
                            ui.close();
                        }
                    }
                },
            );
        });
    ui.horizontal(|ui| {
        let button = Button::new(vm.i18n.t("groups-preview"));
        if ui
            .add_enabled(sample.is_some() && !edit.busy(), button)
            .clicked()
        {
            edit.preview(vm.runtime());
        }
        if edit.busy() {
            ui.spinner();
        }
    });
    match edit.result() {
        None => {}
        Some(Err(error)) => {
            ui.colored_label(tokens.error_fg, error);
        }
        Some(Ok(preview)) => {
            if preview.trace.steps().is_empty() {
                ui.weak(vm.i18n.t("groups-no-stage"));
            }
            for step in preview.trace.steps() {
                ui.label(format!(
                    "{} · {}",
                    vm.i18n.t(stage_label(step.stage)),
                    vm.i18n.t(outcome_label(step.outcome))
                ));
            }
            let effects = preview.network;
            if effects.delay_ms > 0 {
                ui.label(format!(
                    "{} · {} ms",
                    vm.i18n.t("groups-delay"),
                    effects.delay_ms
                ));
            }
            if let Some(ms) = effects.timeout_ms {
                ui.label(format!("{} · {ms} ms", vm.i18n.t("groups-timeout")));
            }
            if let Some(n) = effects.disconnect_after {
                ui.label(format!("{} · {n} B", vm.i18n.t("groups-cut")));
            }
            if effects.bytes_per_second > 0 {
                ui.label(format!(
                    "{} · {} KiB/s",
                    vm.i18n.t("groups-rate"),
                    effects.bytes_per_second / 1024
                ));
            }
            diff::show(ui, vm, &preview.diff, tokens);
        }
    }
}
