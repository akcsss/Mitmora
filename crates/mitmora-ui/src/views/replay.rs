//! Schedule and progress for the current client replay queue.

use egui::{Context, DragValue, ScrollArea, TextEdit};

use crate::model::{AppViewModel, FlowScope};
use crate::theme::DesignTokens;
use crate::views::dialog;
use crate::views::widgets::{primary_button, row_divider, subtle_button};

/// Height of the title, schedule, error and action rows around the request list.
const CHROME_HEIGHT: f32 = 240.0;

pub(crate) fn show(ctx: &Context, vm: &mut AppViewModel, tokens: &DesignTokens) {
    let mut reveal = None;
    let mut start = false;
    let mut restart = false;
    let t = &vm.i18n;
    let p = &mut vm.replay_queue;
    let dialog = dialog::dialog(ctx, "replay-queue", 690.0, tokens, |ui| {
        let progress = format!("{} / {}", p.results.len(), p.total());
        let (title, close) = (t.t("queue-title"), t.t("toast-close"));
        if dialog::title_bar(ui, &title, &close, tokens, |ui| {
            dialog::note(ui, progress, tokens);
        }) {
            p.visible = false;
        }
        ui.add_enabled_ui(p.reviewing(), |ui| {
            ui.horizontal_wrapped(|ui| {
                ui.label(t.t("queue-repeat"));
                ui.add(DragValue::new(&mut p.repeats).range(1..=10_000));
                ui.label(t.t("queue-interval"));
                ui.add(
                    DragValue::new(&mut p.interval_ms)
                        .range(0..=86_400_000)
                        .suffix(" ms"),
                );
                ui.checkbox(&mut p.scheduled, t.t("queue-at"));
            });
            if p.scheduled {
                ui.horizontal_wrapped(|ui| {
                    ui.add(
                        TextEdit::singleline(&mut p.datetime)
                            .desired_width(200.0)
                            .hint_text("YYYY-MM-DD HH:MM:SS.sss"),
                    );
                    ui.label("UTC");
                    ui.add(
                        TextEdit::singleline(&mut p.offset)
                            .desired_width(65.0)
                            .hint_text("+08:00"),
                    );
                });
                ui.weak(t.t("queue-lifetime"));
            }
        });
        row_divider(ui, tokens);
        let row_height = ui.spacing().interact_size.y;
        ScrollArea::vertical()
            .max_height(dialog::body_height(ctx, CHROME_HEIGHT, tokens))
            .show_rows(ui, row_height, p.total().min(10_000), |ui, range| {
                for i in range {
                    ui.horizontal(|ui| {
                        ui.weak(format!("#{}", i + 1));
                        if let Some(step) = p.results.get(i) {
                            if let Some(err) = &step.error {
                                ui.colored_label(ui.visuals().error_fg_color, t.t("queue-failed"))
                                    .on_hover_text(err);
                            } else {
                                ui.monospace(
                                    step.status
                                        .map_or_else(|| "—".into(), |code| code.to_string()),
                                );
                            }
                        } else if p.cancelled {
                            ui.weak(t.t("queue-cancelled"));
                        } else if p.sending && i == p.results.len() {
                            ui.spinner();
                        } else {
                            ui.weak(t.t("queue-pending"));
                        }
                        let result = p.results.get(i).and_then(|r| r.result);
                        let label = &p.labels[i % p.labels.len()];
                        if ui
                            .add_enabled(
                                result.is_some(),
                                egui::Button::new(label).truncate().frame(false),
                            )
                            .on_hover_text(label)
                            .clicked()
                        {
                            reveal = result;
                        }
                    });
                }
            });
        if let Some(err) = &p.error {
            ui.colored_label(ui.visuals().error_fg_color, err);
        }
        let within_limit = (1..=10_000).contains(&p.total());
        if p.reviewing() && !within_limit {
            ui.colored_label(tokens.warning_fg, t.t("queue-limit"));
        }
        dialog::actions(ui, tokens, |ui| {
            if p.reviewing() {
                start = ui
                    .add_enabled_ui(within_limit, |ui| {
                        primary_button(ui, &t.t("queue-start"), tokens).clicked()
                    })
                    .inner;
            } else if p.running() {
                if subtle_button(ui, &t.t("queue-cancel"), false, tokens).clicked() {
                    p.cancel();
                }
            } else {
                restart = subtle_button(ui, &t.t("queue-new"), false, tokens).clicked();
            }
        });
    });
    if dialog.should_close() || reveal.is_some() {
        p.visible = false;
    }
    if start {
        vm.start_reviewed_replay();
    }
    if restart {
        vm.review_replay(FlowScope::Selected);
    }
    if let Some(id) = reveal {
        vm.reveal_flow(id);
    }
}
