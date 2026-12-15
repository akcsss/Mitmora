//! Background activity accessible from every workspace page.

use egui::{Context, ProgressBar, ScrollArea, Ui};

use crate::model::{AppViewModel, JobStatus};
use crate::theme::DesignTokens;
use crate::views::widgets::subtle_button;

pub(crate) fn status(ui: &mut Ui, vm: &mut AppViewModel) {
    if vm.plugin_tasks.jobs.is_empty() {
        return;
    }
    let active = vm
        .plugin_tasks
        .jobs
        .iter()
        .filter(|job| job.active())
        .count();
    let mut text = vm.i18n.t("plugin-jobs");
    if active != 0 {
        text.push_str(&format!(" ({active})"));
    }
    if ui.add(egui::Button::new(text).frame(false)).clicked() {
        vm.plugin_tasks.show_jobs = !vm.plugin_tasks.show_jobs;
    }
}

pub(crate) fn show(ctx: &Context, vm: &mut AppViewModel, tokens: &DesignTokens) {
    if !vm.plugin_tasks.show_jobs {
        return;
    }
    egui::Window::new(vm.i18n.t("plugin-jobs"))
        .id(egui::Id::new("plugin_jobs"))
        .open(&mut vm.plugin_tasks.show_jobs)
        .default_width(380.0)
        .show(ctx, |ui| {
            ScrollArea::vertical().max_height(340.0).show(ui, |ui| {
                for (index, job) in vm.plugin_tasks.jobs.iter_mut().enumerate().rev() {
                    ui.push_id(index, |ui| {
                        ui.label(egui::RichText::new(&job.label).strong());
                        ui.add(
                            ProgressBar::new(job.completed as f32 / job.total as f32)
                                .text(format!("{}/{}", job.completed, job.total)),
                        );
                        match &job.status {
                            JobStatus::Running => {
                                if subtle_button(ui, &vm.i18n.t("plugin-job-cancel"), false, tokens)
                                    .clicked()
                                {
                                    job.cancel();
                                }
                            }
                            JobStatus::Cancelling => {
                                ui.weak(vm.i18n.t("plugin-job-cancelling"));
                            }
                            JobStatus::Cancelled => {
                                ui.weak(vm.i18n.t("plugin-job-cancelled"));
                            }
                            JobStatus::Finished => {
                                ui.weak(vm.i18n.t("plugin-job-finished"));
                            }
                            JobStatus::Failed(error) => {
                                ui.colored_label(tokens.error_fg, error);
                            }
                        }
                        if !job.summaries.is_empty() {
                            egui::CollapsingHeader::new(vm.i18n.t("plugin-job-results")).show(
                                ui,
                                |ui| {
                                    for line in &job.summaries {
                                        ui.add(egui::Label::new(line).wrap());
                                    }
                                },
                            );
                        }
                        ui.separator();
                    });
                }
            });
        });
}
