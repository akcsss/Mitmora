//! Named filters and the selected flow's source match.

use egui::{
    FontId, Popup, PopupCloseBehavior, RichText, ScrollArea, TextEdit, TextFormat, Ui,
    text::LayoutJob,
};
use egui_phosphor::regular as icons;
use mitmora_runtime::SearchPart;

use crate::model::AppViewModel;
use crate::model::search::MatchPreview;
use crate::theme::DesignTokens;
use crate::views::widgets::{primary_button, subtle_button, two_col_row};

pub(crate) fn saved_filters(ui: &mut Ui, vm: &mut AppViewModel, tokens: &DesignTokens) {
    let label = vm.i18n.t("saved-filters");
    let button = subtle_button(ui, icons::BOOKMARK_SIMPLE, false, tokens).on_hover_text(&label);
    Popup::menu(&button)
        .id(egui::Id::new("saved-filters"))
        .width(276.0)
        .close_behavior(PopupCloseBehavior::CloseOnClickOutside)
        .show(|ui| {
            ui.set_width(276.0);
            ui.strong(label);
            let mut apply = None;
            let mut remove = None;
            ScrollArea::vertical().max_height(220.0).show(ui, |ui| {
                for (index, filter) in vm.saved_filters.iter().enumerate() {
                    ui.push_id(index, |ui| {
                        let delete = two_col_row(
                            ui,
                            32.0,
                            |ui| {
                                let row = egui::Button::new(&filter.name).frame(false).truncate();
                                if ui.add(row).on_hover_text(&filter.query).clicked() {
                                    apply = Some(index);
                                }
                            },
                            |ui| {
                                ui.small_button(icons::TRASH)
                                    .on_hover_text(vm.i18n.t("saved-remove"))
                                    .clicked()
                            },
                        );
                        if delete {
                            remove = Some(index);
                        }
                    });
                }
            });
            if let Some(index) = apply {
                vm.apply_saved_filter(index);
                ui.close();
            }
            if let Some(index) = remove {
                vm.remove_saved_filter(index);
            }
            if !vm.saved_filters.is_empty() {
                ui.separator();
            }
            let name = ui.add(
                TextEdit::singleline(&mut vm.filter_name)
                    .hint_text(vm.i18n.t("saved-name"))
                    .desired_width(f32::INFINITY),
            );
            if button.clicked() {
                name.request_focus();
            }
            let enter = name.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
            let duplicate = vm
                .saved_filters
                .iter()
                .any(|filter| filter.name == vm.filter_name.trim());
            let enabled =
                !duplicate && !vm.filter_name.trim().is_empty() && vm.filter_error.is_none();
            ui.horizontal(|ui| {
                let save = ui
                    .add_enabled_ui(enabled, |ui| {
                        primary_button(ui, &vm.i18n.t("saved-add"), tokens).clicked()
                    })
                    .inner;
                if enabled && (save || enter) && vm.save_filter(&vm.filter_name.clone()) {
                    vm.filter_name.clear();
                    ui.close();
                }
                if duplicate {
                    ui.colored_label(tokens.warning_fg, vm.i18n.t("saved-duplicate"));
                }
            });
        });
}

/// The source excerpt is independent of syntax-highlighting, JSON reformatting, and
/// message preview limits. It always includes the entire occurrence.
pub(crate) fn matches(ui: &mut Ui, vm: &mut AppViewModel, tokens: &DesignTokens) {
    let (current, total) = vm.detail_matches.position();
    if total == 0 {
        return;
    }
    ui.horizontal_wrapped(|ui| {
        ui.monospace(format!("{current} / {total}"));
        for (backwards, icon, key) in [
            (true, icons::CARET_UP, "match-previous"),
            (false, icons::CARET_DOWN, "match-next"),
        ] {
            if ui
                .small_button(icon)
                .on_hover_text(vm.i18n.t(key))
                .clicked()
            {
                vm.step_match(backwards);
            }
        }
        if let Some(hit) = vm.detail_matches.current() {
            let label = location(vm, hit);
            if ui.link(RichText::new(label).size(12.0)).clicked() {
                vm.focus_match();
            }
        }
    });
    if let Some(hit) = vm.detail_matches.current() {
        let font = FontId::monospace(tokens.font_mono);
        let format = TextFormat::simple(font, tokens.text_primary);
        let mut job = LayoutJob::default();
        job.append(&hit.before, 0.0, format.clone());
        job.append(
            &hit.matched,
            0.0,
            TextFormat {
                background: tokens.warning_bg,
                color: tokens.warning_fg,
                ..format.clone()
            },
        );
        job.append(&hit.after, 0.0, format);
        ScrollArea::vertical()
            .id_salt(("match", current))
            .max_height(84.0)
            .auto_shrink([false, true])
            .show(ui, |ui| {
                ui.add(egui::Label::new(job).wrap().selectable(true));
            });
    }
    ui.add_space(tokens.spacing_sm);
}

fn location(vm: &AppViewModel, hit: &MatchPreview) -> String {
    let t = &vm.i18n;
    let key = match hit.part {
        SearchPart::Address => "ov-url",
        SearchPart::Method => "match-method",
        SearchPart::Comment => "detail-comment",
        SearchPart::RequestHeader(_) => "match-request-headers",
        SearchPart::ResponseHeader(_) => "match-response-headers",
        SearchPart::RequestBody => "match-request-body",
        SearchPart::ResponseBody => "match-response-body",
        SearchPart::WebSocket(index) => return format!("WebSocket #{}", index + 1),
        SearchPart::Message(index) => return format!("{} #{}", t.t("match-message"), index + 1),
    };
    if matches!(hit.part, SearchPart::RequestBody | SearchPart::ResponseBody) {
        format!(
            "{} · {}",
            t.t(key),
            t.t_with("match-line", &[("line", hit.line as i64)])
        )
    } else {
        t.t(key)
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use mitmora_runtime::{Runtime, RuntimeConfig};

    use super::*;
    use crate::NoopMcpController;

    #[test]
    fn websocket_and_message_match_labels_are_one_based() {
        let rt = Arc::new(Runtime::build(RuntimeConfig::default()).unwrap());
        let vm = AppViewModel::new(rt, Arc::new(NoopMcpController));
        let preview = |part| MatchPreview {
            part,
            offset: 0,
            line: 1,
            column: 0,
            before: String::new(),
            matched: "x".into(),
            after: String::new(),
        };
        assert_eq!(
            location(&vm, &preview(SearchPart::WebSocket(0))),
            "WebSocket #1"
        );
        assert!(location(&vm, &preview(SearchPart::Message(0))).ends_with("#1"));
    }
}
