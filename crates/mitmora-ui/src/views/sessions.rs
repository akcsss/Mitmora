//! Profile session library, opened from the capture file menu.

use egui::{Align, Button, Context, Layout, RichText, ScrollArea, TextEdit, Ui, vec2};
use mitmora_runtime::sessions::{Flags, Kind, Session};

use crate::i18n::I18n;
use crate::model::{
    AppViewModel, FlowScope,
    clock::{format_clock, local_time},
    format_size,
};
use crate::theme::DesignTokens;
use crate::views::dialog;
use crate::views::widgets::{CONTROL_HEIGHT, danger_button, row_divider, split_row, subtle_button};

/// Height of the title, save, option and search rows around the entry list.
const CHROME_HEIGHT: f32 = 230.0;
/// Width reserved for the actions at the right of an entry.
const CONTROLS_WIDTH: f32 = 340.0;
/// Below this list width the actions move under the entry's title.
const STACKED_WIDTH: f32 = 640.0;

fn entry_title(i18n: &I18n, entry: &Session) -> String {
    match entry.kind {
        Kind::Named => entry.name.clone(),
        Kind::Autosave => i18n.t("sessions-latest"),
        Kind::Draft => format!("{} · {}", i18n.t("sessions-draft"), entry.name),
    }
}

pub(crate) fn show(ctx: &Context, vm: &mut AppViewModel, tokens: &DesignTokens) {
    let busy = vm.sessions.busy();
    let dialog = dialog::dialog(ctx, "sessions", 780.0, tokens, |ui| {
        let (title, close) = (vm.i18n.t("sessions-title"), vm.i18n.t("toast-close"));
        if dialog::title_bar(ui, &title, &close, tokens, |ui| {
            if busy {
                ui.spinner();
            }
        }) {
            vm.sessions.visible = false;
        }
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
            row_divider(ui, tokens);
            search_row(ui, vm);
            ui.add_space(tokens.spacing_sm);
            let height = dialog::body_height(ctx, CHROME_HEIGHT, tokens).min(400.0);
            ScrollArea::vertical()
                .id_salt("history")
                .max_height(height)
                .auto_shrink([false, false])
                .show(ui, |ui| {
                    if vm.sessions.hits.is_some() {
                        matches(ui, vm);
                    } else {
                        entries(ui, vm, tokens);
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
                if ui.add_enabled(n > 0, Button::new(title)).clicked() {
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

/// What the user did to one library entry.
enum EntryAction {
    Open,
    Mock,
    Flags(Flags),
    Remove,
}

fn entries(ui: &mut Ui, vm: &mut AppViewModel, tokens: &DesignTokens) {
    let mut chosen = None;
    let i18n = &vm.i18n;
    let p = &mut vm.sessions;
    let shown = p
        .entries
        .iter()
        .filter(|s| !p.favorites || s.flags.favorite);
    for (index, entry) in shown.enumerate() {
        if index > 0 {
            ui.separator();
        }
        let mut selected = p.selected.contains(&entry.id);
        let (selected_ref, deleting) = (&mut selected, &mut p.deleting);
        let action = ui
            .push_id(&entry.id, |ui| {
                let mut left = |ui: &mut Ui| entry_summary(ui, i18n, entry, selected_ref, tokens);
                let right = |ui: &mut Ui| entry_controls(ui, i18n, entry, deleting, tokens);
                let layout = Layout::right_to_left(Align::Center);
                let total = ui.available_width();
                let (open, changed) = if total < STACKED_WIDTH {
                    let open = left(ui);
                    let row = vec2(total, CONTROL_HEIGHT);
                    (open, ui.allocate_ui_with_layout(row, layout, right).inner)
                } else {
                    let left_width = total - CONTROLS_WIDTH - 16.0;
                    split_row(ui, left_width, 16.0, CONTROL_HEIGHT, layout, left, right)
                };
                open.or(changed)
            })
            .inner;
        if selected {
            p.selected.insert(entry.id.clone());
        } else {
            p.selected.remove(&entry.id);
        }
        if let Some(action) = action {
            chosen = Some((entry.id.clone(), action));
        }
    }
    match chosen {
        Some((id, EntryAction::Open)) => vm.restore_session(id, 0),
        Some((id, EntryAction::Mock)) => vm.activate_mock(id),
        Some((id, EntryAction::Flags(flags))) => vm.update_session(id, flags.favorite, flags.mcp),
        Some((id, EntryAction::Remove)) => vm.remove_session(id),
        None => {}
    }
}

/// Selection box and title (opens the session) above its date and size.
fn entry_summary(
    ui: &mut Ui,
    i18n: &I18n,
    entry: &Session,
    selected: &mut bool,
    tokens: &DesignTokens,
) -> Option<EntryAction> {
    ui.horizontal_top(|ui| {
        ui.checkbox(selected, "");
        ui.vertical(|ui| {
            ui.spacing_mut().item_spacing.y = 0.0;
            let title = Button::new(entry_title(i18n, entry))
                .frame_when_inactive(false)
                .truncate();
            let open = ui.add(title).clicked();
            let t = local_time(entry.flags.opened.max(entry.created) as f64 / 1000.0);
            let details = format!(
                "{:04}-{:02}-{:02} {:02}:{:02} · {} · {}",
                t.year,
                t.month,
                t.day,
                t.hour,
                t.minute,
                entry.count,
                format_size(entry.bytes)
            );
            ui.horizontal(|ui| {
                // Line up with the title, which is inset by the button padding.
                ui.add_space(ui.spacing().button_padding.x);
                ui.label(RichText::new(details).small().color(tokens.text_muted));
            });
            open.then_some(EntryAction::Open)
        })
        .inner
    })
    .inner
}

/// Actions of one entry from the right edge; deleting asks for confirmation in their place.
fn entry_controls(
    ui: &mut Ui,
    i18n: &I18n,
    entry: &Session,
    deleting: &mut Option<String>,
    tokens: &DesignTokens,
) -> Option<EntryAction> {
    let mut action = None;
    if deleting.as_deref() == Some(&entry.id) {
        if danger_button(ui, &i18n.t("sessions-confirm"), tokens).clicked() {
            action = Some(EntryAction::Remove);
        }
        if subtle_button(ui, &i18n.t("plugin-cancel"), false, tokens).clicked() {
            *deleting = None;
        }
        return action;
    }
    if subtle_button(ui, &i18n.t("sessions-delete"), false, tokens).clicked() {
        *deleting = Some(entry.id.clone());
    }
    if entry.kind != Kind::Named {
        return action;
    }
    if subtle_button(ui, &i18n.t("mock-use"), false, tokens)
        .on_hover_text(i18n.t("mock-policy"))
        .clicked()
    {
        action = Some(EntryAction::Mock);
    }
    let mut flags = entry.flags.clone();
    let mut changed = ui
        .checkbox(&mut flags.mcp, "MCP")
        .on_hover_text(i18n.t("sessions-share"))
        .changed();
    if ui
        .selectable_label(flags.favorite, if flags.favorite { "★" } else { "☆" })
        .on_hover_text(i18n.t("sessions-favorites"))
        .clicked()
    {
        flags.favorite = !flags.favorite;
        changed = true;
    }
    if changed {
        action = Some(EntryAction::Flags(flags));
    }
    action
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
        if ui
            .add(Button::new(label).frame_when_inactive(false).truncate())
            .clicked()
        {
            open = Some((entry.id.clone(), hit.index));
        }
    }
    if let Some((id, index)) = open {
        vm.restore_session(id, index);
    }
}
