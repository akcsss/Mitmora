//! Profile session library, opened from the capture file menu.

use egui::{Context, Id, Modal, RichText, ScrollArea, TextEdit, Ui};
use mitmora_runtime::sessions::{Kind, Session};

use crate::i18n::I18n;
use crate::model::{
    AppViewModel, FlowScope,
    clock::{format_clock, local_time},
    format_size,
};

fn entry_title(i18n: &I18n, entry: &Session) -> String {
    match entry.kind {
        Kind::Named => entry.name.clone(),
        Kind::Autosave => i18n.t("sessions-latest"),
        Kind::Draft => format!("{} · {}", i18n.t("sessions-draft"), entry.name),
    }
}

pub(crate) fn show(ctx: &Context, vm: &mut AppViewModel) {
    let busy = vm.sessions.busy();
    let dialog = Modal::new(Id::new("sessions")).show(ctx, |ui| {
        ui.set_width((ctx.content_rect().width() - 56.0).clamp(280.0, 780.0));
        ui.horizontal(|ui| {
            ui.heading(vm.i18n.t("sessions-title"));
            if busy {
                ui.spinner();
            }
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if ui.button("×").clicked() {
                    vm.sessions.visible = false;
                }
            });
        });
        ui.add_enabled_ui(!busy, |ui| {
            save_row(ui, vm);
            if let Some((_, name, count)) = vm.mock_session() {
                ui.horizontal_wrapped(|ui| {
                    ui.label(vm.i18n.t_text(
                        "mock-source",
                        &[("name", &name), ("count", &count.to_string())],
                    ));
                    if ui.button(vm.i18n.t("mock-stop")).clicked() {
                        vm.stop_mock_session();
                    }
                });
            }
            ui.horizontal_wrapped(|ui| {
                if ui
                    .checkbox(&mut vm.recovery.autosave, vm.i18n.t("sessions-auto"))
                    .changed()
                {
                    vm.recovery.changed = true;
                }
                ui.checkbox(&mut vm.recovery.drafts, vm.i18n.t("sessions-drafts"));
            });
            ui.separator();
            search_row(ui, vm);
            let height = (ctx.content_rect().height() * 0.48).clamp(110.0, 520.0);
            ScrollArea::vertical()
                .id_salt("history")
                .max_height(height)
                .auto_shrink([false, false])
                .show(ui, |ui| {
                    if vm.sessions.hits.is_some() {
                        matches(ui, vm);
                    } else {
                        entries(ui, vm);
                    }
                });
            if let Some(error) = &vm.sessions.error {
                ui.colored_label(ui.visuals().error_fg_color, error);
            }
        });
    });
    if dialog.should_close() {
        vm.sessions.visible = false;
    }
}

fn save_row(ui: &mut Ui, vm: &mut AppViewModel) {
    ui.horizontal_wrapped(|ui| {
        ui.add(
            TextEdit::singleline(&mut vm.sessions.name)
                .desired_width(200.0)
                .hint_text(vm.i18n.t("sessions-name")),
        );
        ui.menu_button(vm.i18n.t("sessions-save"), |ui| {
            for scope in FlowScope::ALL {
                let (key, n) = match scope {
                    FlowScope::Selected => ("scope-selected", vm.scope_rows(scope).count()),
                    FlowScope::Filtered => ("scope-filtered", vm.visible.len()),
                    FlowScope::All => ("scope-all", vm.runtime().store().len()),
                };
                let title = vm.i18n.t_with(key, &[("count", n as i64)]);
                if ui.add_enabled(n > 0, egui::Button::new(title)).clicked() {
                    vm.save_named_session(scope);
                    ui.close();
                }
            }
        });
        ui.add_enabled_ui(vm.files.dialogs_available && !vm.files.busy(), |ui| {
            if ui.button(vm.i18n.t("sessions-import")).clicked() {
                vm.import_favorite();
            }
            if ui.button(vm.i18n.t("sessions-export")).clicked() {
                vm.export_saved_sessions(vm.sessions.ids(true));
            }
        });
    });
}

fn search_row(ui: &mut Ui, vm: &mut AppViewModel) {
    let p = &mut vm.sessions;
    if ui
        .horizontal_wrapped(|ui| {
            if p.hits.is_some() && ui.button(vm.i18n.t("sessions-back")).clicked() {
                p.hits = None;
            }
            if ui
                .checkbox(&mut p.favorites, vm.i18n.t("sessions-favorites"))
                .changed()
            {
                p.selected.clear();
                p.hits = None;
            }
            let hint = if p.selected.is_empty() {
                "sessions-all"
            } else {
                "sessions-selected"
            };
            let edit = ui.add(
                TextEdit::singleline(&mut p.query)
                    .desired_width(245.0)
                    .hint_text(vm.i18n.t(hint)),
            );
            ui.button(vm.i18n.t("sessions-search")).clicked()
                || (edit.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)))
        })
        .inner
    {
        vm.search_library();
    }
}

fn entries(ui: &mut Ui, vm: &mut AppViewModel) {
    let mut update = None;
    let mut mock = None;
    let mut remove = None;
    let mut open = None;
    let p = &mut vm.sessions;
    for entry in p
        .entries
        .iter()
        .filter(|s| !p.favorites || s.flags.favorite)
    {
        ui.push_id(&entry.id, |ui| {
            ui.horizontal_wrapped(|ui| {
                let mut selected = p.selected.contains(&entry.id);
                if ui.checkbox(&mut selected, "").changed() {
                    if selected {
                        p.selected.insert(entry.id.clone());
                    } else {
                        p.selected.remove(&entry.id);
                    }
                }
                let title = entry_title(&vm.i18n, entry);
                if ui.add(egui::Button::new(title).truncate()).clicked() {
                    open = Some(entry.id.clone());
                }
                let t = local_time(entry.flags.opened.max(entry.created) as f64 / 1000.0);
                ui.label(
                    RichText::new(format!(
                        "{:04}-{:02}-{:02} {:02}:{:02} · {} · {}",
                        t.year,
                        t.month,
                        t.day,
                        t.hour,
                        t.minute,
                        entry.count,
                        format_size(entry.bytes)
                    ))
                    .weak(),
                );
                if entry.kind == Kind::Named {
                    if ui
                        .button(vm.i18n.t("mock-use"))
                        .on_hover_text(vm.i18n.t("mock-policy"))
                        .clicked()
                    {
                        mock = Some(entry.id.clone());
                    }
                    let mut flags = entry.flags.clone();
                    let pin = ui
                        .selectable_label(flags.favorite, if flags.favorite { "★" } else { "☆" })
                        .on_hover_text(vm.i18n.t("sessions-favorites"))
                        .clicked();
                    if pin {
                        flags.favorite = !flags.favorite;
                    }
                    if ui
                        .checkbox(&mut flags.mcp, "MCP")
                        .on_hover_text(vm.i18n.t("sessions-share"))
                        .changed()
                        || pin
                    {
                        update = Some((entry.id.clone(), flags));
                    }
                }
                if p.deleting.as_deref() == Some(&entry.id) {
                    if ui.button(vm.i18n.t("sessions-confirm")).clicked() {
                        remove = Some(entry.id.clone());
                    }
                    if ui.button(vm.i18n.t("plugin-cancel")).clicked() {
                        p.deleting = None;
                    }
                } else if ui.small_button(vm.i18n.t("sessions-delete")).clicked() {
                    p.deleting = Some(entry.id.clone());
                }
            })
        });
    }
    if let Some(id) = open {
        vm.restore_session(id, 0);
    }
    if let Some(id) = mock {
        vm.activate_mock(id);
    }
    if let Some((id, flags)) = update {
        vm.update_session(id, flags.favorite, flags.mcp);
    }
    if let Some(id) = remove {
        vm.remove_session(id);
    }
}

fn matches(ui: &mut Ui, vm: &mut AppViewModel) {
    let mut open = None;
    let Some(hits) = &vm.sessions.hits else {
        return;
    };
    if hits.is_empty() {
        ui.weak(vm.i18n.t("sessions-empty"));
    }
    for hit in hits {
        let Some(entry) = vm.sessions.entries.iter().find(|s| s.id == hit.session_id) else {
            continue;
        };
        let label = format!(
            "{}  ·  {}  #{}   {}",
            entry_title(&vm.i18n, entry),
            format_clock(hit.timestamp),
            hit.index + 1,
            hit.summary
        );
        if ui.add(egui::Button::new(label).truncate()).clicked() {
            open = Some((entry.id.clone(), hit.index));
        }
    }
    if let Some((id, index)) = open {
        vm.restore_session(id, index);
    }
}
