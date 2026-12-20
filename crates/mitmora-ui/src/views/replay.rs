//! Schedule and progress for the current client replay queue.

use egui::{Context, DragValue, Id, Modal, ScrollArea, TextEdit};

use crate::model::{AppViewModel, FlowScope};

pub(crate) fn show(ctx: &Context, vm: &mut AppViewModel) {
    let mut reveal = None;
    let mut start = false;
    let mut restart = false;
    let t = &vm.i18n;
    let p = &mut vm.replay_queue;
    let dialog = Modal::new(Id::new("replay-queue")).show(ctx, |ui| {
        ui.set_width((ctx.content_rect().width() - 56.0).clamp(280.0, 690.0));
        ui.horizontal(|ui| {
            ui.heading(t.t("queue-title"));
            ui.label(format!("{} / {}", p.results.len(), p.total()));
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if ui.button("×").clicked() {
                    p.visible = false;
                }
            });
        });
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
        ui.separator();
        let row_height = ui.spacing().interact_size.y;
        ScrollArea::vertical()
            .max_height(ctx.content_rect().height() * 0.48)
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
        if p.reviewing() {
            start = ui
                .add_enabled(
                    (1..=10_000).contains(&p.total()),
                    egui::Button::new(t.t("queue-start")),
                )
                .clicked();
            if !(1..=10_000).contains(&p.total()) {
                ui.weak(t.t("queue-limit"));
            }
        } else if p.running() {
            if ui.button(t.t("queue-cancel")).clicked() {
                p.cancel();
            }
        } else {
            restart = ui.button(t.t("queue-new")).clicked();
        }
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
