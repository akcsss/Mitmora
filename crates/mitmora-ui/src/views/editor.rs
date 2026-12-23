//! One editor for intercepted flows and replay, including draft-only export.

use egui::{FontId, RichText, TextBuffer, TextEdit, TextFormat, Ui, text::LayoutJob};
use mitmora_model::urlencoded;
use mitmora_runtime::ExportFormat;

use crate::model::{AppViewModel, draft::ReadOnly, format_size};
use crate::theme::DesignTokens;

use super::detail::{card, muted};
use super::detail_tabs::kv_rows;

pub(super) fn show(ui: &mut Ui, vm: &mut AppViewModel, response: bool, tokens: &DesignTokens) {
    if vm.draft.flow_id.is_none() {
        ui.spinner();
        return;
    }
    if response && vm.draft.status_code.is_empty() {
        muted(ui, &vm.i18n.t("detail-no-response"), tokens);
        return;
    }
    card(ui, &vm.i18n.t("edit-title"), tokens, |ui| {
        toolbar(ui, vm, response);
        let idx = usize::from(response);
        let draft = &mut vm.draft;
        let expand = draft.expand_variables;
        if let Some(text) = &mut draft.raw[idx] {
            field(ui, text, 18, expand, tokens);
            return;
        }
        ui.horizontal(|ui| {
            if response {
                ui.add(
                    TextEdit::singleline(&mut draft.status_code)
                        .hint_text(vm.i18n.t("edit-status"))
                        .desired_width(56.0),
                );
                field(ui, &mut draft.reason, 1, expand, tokens);
            } else {
                ui.add(
                    TextEdit::singleline(&mut draft.method)
                        .hint_text(vm.i18n.t("edit-method"))
                        .desired_width(76.0),
                );
                field(ui, &mut draft.url, 1, expand, tokens);
            }
        });
        let query = urlencoded::query_of(&draft.url).map_or_else(Vec::new, urlencoded::parse_pairs);
        if !response && !query.is_empty() {
            let title = format!("{} ({})", vm.i18n.t("detail-tab-query"), query.len());
            egui::CollapsingHeader::new(title)
                .id_salt("edit_query")
                .show(ui, |ui| kv_rows(ui, &query, tokens));
        }
        if !response && let Some(fields) = &mut draft.parts {
            for (index, headers) in fields.iter_mut().enumerate() {
                ui.label(format!("#{}", index + 1));
                field(ui, headers, 3, false, tokens);
            }
            return;
        }
        let headers = if response {
            &mut draft.resp_headers
        } else {
            &mut draft.req_headers
        };
        field(ui, headers, 5, expand, tokens);
        let body = draft.body_mut(response);
        if let Some(reason) = body.locked {
            let key = match reason {
                ReadOnly::Stream => "edit-stream",
                ReadOnly::Decode => "edit-decode",
                ReadOnly::Size => "edit-size",
            };
            muted(ui, &vm.i18n.t(key), tokens);
        } else if body.external {
            let size = format_size(body.text.len() as u64);
            muted(
                ui,
                &vm.i18n.t_text("edit-external", &[("size", &size)]),
                tokens,
            );
        } else {
            field(ui, &mut body.text, 10, expand && !body.hex, tokens);
        }
    });
}

fn toolbar(ui: &mut Ui, vm: &mut AppViewModel, response: bool) {
    ui.horizontal_wrapped(|ui| {
        let draft = &mut vm.draft;
        let raw = draft.raw[usize::from(response)].is_some();
        let body = draft.body_mut(response);
        let editable = body.locked.is_none();
        let (hex, external) = (body.hex, body.external);
        if editable {
            let key = if hex { "edit-raw-hex" } else { "edit-raw" };
            let toggle = egui::Button::selectable(raw, vm.i18n.t(key));
            if ui.add_enabled(raw || !external, toggle).clicked() {
                let result = if raw {
                    draft.finish_raw(response)
                } else {
                    draft.start_raw(response)
                };
                if let Err(err) = result {
                    vm.notify_error(err.localize(&vm.i18n));
                }
            }
            let parts = !response && vm.draft.parts.is_some();
            if !response
                && !raw
                && vm.draft.multipart()
                && ui
                    .selectable_label(parts, vm.i18n.t("edit-parts"))
                    .clicked()
            {
                let result = if parts {
                    vm.draft.finish_parts()
                } else {
                    vm.draft.start_parts()
                };
                if let Err(err) = result {
                    vm.notify_error(err.localize(&vm.i18n));
                }
            }
            if !raw && !parts {
                if ui.selectable_label(hex, "Hex").clicked()
                    && let Err(err) = vm.draft.body_mut(response).toggle_hex()
                {
                    vm.notify_error(err.localize(&vm.i18n));
                }
                if ui.button(vm.i18n.t("edit-load-body")).clicked() {
                    vm.request_body_file(response);
                }
                if ui.button(vm.i18n.t("edit-save-body")).clicked() {
                    match vm.draft.body_mut(response).bytes() {
                        Ok(bytes) => vm.save_bytes("body.bin".into(), bytes.into()),
                        Err(err) => vm.notify_error(err.localize(&vm.i18n)),
                    }
                }
            }
        }
        ui.menu_button(vm.i18n.t("edit-templates"), |ui| {
            templates(ui, vm, response)
        });
        ui.menu_button(vm.i18n.t("edit-copy-draft"), |ui| {
            if ui.button(vm.i18n.t("sessions-save-draft")).clicked() {
                vm.save_current_draft();
                ui.close();
            }
            ui.separator();
            for &fmt in ExportFormat::ALL {
                if ui.button(fmt.id()).clicked() {
                    match vm.export_draft(fmt) {
                        Ok(text) => ui.ctx().copy_text(text),
                        Err(err) => vm.notify_error(err),
                    }
                    ui.close();
                }
            }
            if !vm.plugin_contributions.code_generators.is_empty() {
                ui.separator();
                let generators: Vec<(usize, String)> = vm
                    .plugin_contributions
                    .code_generators
                    .iter()
                    .enumerate()
                    .map(|(i, g)| (i, g.name.clone()))
                    .collect();
                for (idx, name) in generators {
                    if ui.button(name).clicked() {
                        vm.copy_draft_with_plugin_generator(idx);
                        ui.close();
                    }
                }
            }
            ui.separator();
            if ui.button(vm.i18n.t("edit-save-message")).clicked() {
                vm.save_draft_message(response);
                ui.close();
            }
        });
    });
}

fn templates(ui: &mut Ui, vm: &mut AppViewModel, response: bool) {
    ui.set_min_width(260.0);
    ui.checkbox(&mut vm.draft.expand_variables, vm.i18n.t("edit-variables"));
    ui.add(
        TextEdit::multiline(&mut vm.templates.variables)
            .code_editor()
            .desired_rows(3)
            .hint_text("host=example.test\napi=v2"),
    );
    ui.label(
        RichText::new("{{timestamp}}  {{timestamp_ms}}")
            .monospace()
            .weak(),
    );
    if response {
        return;
    }
    ui.separator();
    ui.add(TextEdit::singleline(&mut vm.templates.name).hint_text(vm.i18n.t("edit-template-name")));
    ui.horizontal(|ui| {
        for (key, headers_only) in [("edit-save-headers", true), ("edit-save-request", false)] {
            if ui.button(vm.i18n.t(key)).clicked() {
                match vm.templates.save(&vm.draft, headers_only) {
                    Ok(()) => vm.templates.name.clear(),
                    Err(error) => vm.notify_error(error.localize(&vm.i18n)),
                }
            }
        }
    });
    for (name, template) in vm.templates.saved.clone().iter() {
        ui.horizontal(|ui| {
            if ui.button(name).clicked() {
                if let Err(err) = template.apply(&mut vm.draft) {
                    vm.notify_error(err.localize(&vm.i18n));
                }
                ui.close();
            }
            if ui.small_button("×").clicked() {
                std::sync::Arc::make_mut(&mut vm.templates.saved).remove(name);
            }
        });
    }
}

fn field(ui: &mut Ui, text: &mut String, rows: usize, highlight: bool, tokens: &DesignTokens) {
    let mut layout = |ui: &Ui, source: &dyn TextBuffer, width: f32| {
        let mut job = LayoutJob::default();
        job.wrap.max_width = width;
        let mut append = |s: &str, color| {
            job.append(
                s,
                0.0,
                TextFormat {
                    font_id: FontId::monospace(13.0),
                    color,
                    ..Default::default()
                },
            )
        };
        let mut rest = source.as_str();
        while let Some(start) = rest.find("{{") {
            let Some(end) = rest[start + 2..].find("}}") else {
                break;
            };
            append(&rest[..start], tokens.text_primary);
            let end = start + end + 4;
            append(&rest[start..end], tokens.accent);
            rest = &rest[end..];
        }
        append(rest, tokens.text_primary);
        ui.fonts_mut(|fonts| fonts.layout_job(job))
    };
    let editor = if rows == 1 {
        TextEdit::singleline(text)
    } else {
        TextEdit::multiline(text).desired_rows(rows)
    };
    let editor = editor.code_editor().desired_width(f32::INFINITY);
    ui.add(if highlight {
        editor.layouter(&mut layout)
    } else {
        editor
    });
}
