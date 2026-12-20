//! A flow records decisions, while the settings page owns the live rule text.

use egui::{Align, Frame, Label, RichText, Ui};
use mitmora_model::{RuleOutcome, RuleSource, RuleStage, RuleTrace};
use mitmora_runtime::RuleDefinition;

use crate::model::{AppViewModel, rules::RuleCatalog};
use crate::theme::DesignTokens;
use crate::views::widgets::{status_dot, subtle_button, two_col_row};

pub(crate) fn show_trace(
    ui: &mut Ui,
    vm: &mut AppViewModel,
    trace: &RuleTrace,
    tokens: &DesignTokens,
) {
    if subtle_button(ui, &vm.i18n.t("groups-title"), false, tokens).clicked() {
        vm.open_rule_groups();
    }
    if trace.steps().is_empty() {
        ui.colored_label(tokens.text_muted, vm.i18n.t("rule-empty"));
        return;
    }
    let mut previous = None;
    for (index, step) in trace.steps().iter().enumerate() {
        if previous != Some(step.stage) {
            previous = Some(step.stage);
            ui.add_space(tokens.spacing_sm);
            ui.strong(vm.i18n.t(stage_label(step.stage)));
            ui.separator();
        }
        let name = format!(
            "{} · {}",
            vm.option_title(step.key.option),
            source_label(&step.key.source)
        );
        let color = match step.outcome {
            RuleOutcome::Applied => tokens.status_2xx,
            RuleOutcome::EncodingFailed
            | RuleOutcome::FileUnavailable
            | RuleOutcome::InvalidValue
            | RuleOutcome::InvalidUrl => tokens.warning_fg,
            _ => tokens.text_muted,
        };
        let open = two_col_row(
            ui,
            102.0,
            |ui| {
                ui.label(format!("{}. {name}", index + 1));
                ui.colored_label(color, vm.i18n.t(outcome_label(step.outcome)));
            },
            |ui| {
                if vm.rules.find(&step.key).is_some() {
                    subtle_button(ui, &vm.i18n.t("rule-locate"), false, tokens).clicked()
                } else {
                    ui.colored_label(tokens.text_muted, vm.i18n.t("rule-changed"));
                    false
                }
            },
        );
        if open {
            vm.open_rule(&step.key);
        }
    }
    if trace.omitted() > 0 {
        ui.colored_label(
            tokens.warning_fg,
            vm.i18n
                .t_with("rule-omitted", &[("count", trace.omitted() as i64)]),
        );
    }
}

pub(super) fn stage_label(stage: RuleStage) -> &'static str {
    match stage {
        RuleStage::RequestHeaders => "rule-request-headers",
        RuleStage::Request => "rule-request",
        RuleStage::ResponseHeaders => "rule-response-headers",
        RuleStage::Response => "rule-response",
    }
}

pub(super) fn outcome_label(outcome: RuleOutcome) -> &'static str {
    match outcome {
        RuleOutcome::Applied => "rule-applied",
        RuleOutcome::Disabled => "rule-disabled",
        RuleOutcome::FilterMismatch => "rule-filter-mismatch",
        RuleOutcome::PatternMismatch => "rule-pattern-mismatch",
        RuleOutcome::Unchanged => "rule-unchanged",
        RuleOutcome::Superseded => "rule-superseded",
        RuleOutcome::Answered => "rule-answered",
        RuleOutcome::Streamed => "rule-streamed",
        RuleOutcome::Truncated => "rule-truncated",
        RuleOutcome::EncodingFailed => "rule-encoding-failed",
        RuleOutcome::FileUnavailable => "rule-file-unavailable",
        RuleOutcome::InvalidUrl => "rule-invalid-url",
        RuleOutcome::NoCookies => "rule-no-cookies",
        RuleOutcome::InvalidValue => "rule-invalid-value",
    }
}

fn source_label(source: &RuleSource) -> String {
    match source {
        RuleSource::Setting(index) => format!("#{}", index + 1),
        RuleSource::Plugin(name) => name.to_string(),
        RuleSource::Group { group, rule } => format!("{group} / {rule}"),
    }
}

pub(super) fn matches_groups(vm: &AppViewModel, query: &str) -> bool {
    query.is_empty()
        || ["groups-title", "opt-field-title", "opt-network-title"]
            .iter()
            .any(|key| vm.i18n.t(key).to_lowercase().contains(query))
        || vm.rules.definitions().iter().any(|item| {
            matches!(&item.key.source, RuleSource::Group { group, rule }
                if group.to_lowercase().contains(query) || rule.to_lowercase().contains(query)
                || item.text.to_lowercase().contains(query))
        })
}

pub(super) fn show_groups(ui: &mut Ui, vm: &mut AppViewModel, tokens: &DesignTokens) {
    ui.horizontal_wrapped(|ui| {
        if subtle_button(ui, &vm.i18n.t("groups-title"), false, tokens).clicked() {
            vm.open_rule_groups();
        }
        show_count(ui, vm, tokens);
    });
}

fn show_count(ui: &mut Ui, vm: &AppViewModel, tokens: &DesignTokens) {
    let rules = vm.rules.definitions();
    let enabled = rules.iter().filter(|item| item.enabled).count();
    ui.colored_label(
        tokens.text_muted,
        vm.i18n.t_with(
            "rule-count",
            &[("enabled", enabled as i64), ("total", rules.len() as i64)],
        ),
    );
}

pub(crate) fn show_definition(
    ui: &mut Ui,
    vm: &mut AppViewModel,
    item: &RuleDefinition,
    tokens: &DesignTokens,
) {
    let (color, state) = if item.enabled {
        (tokens.status_2xx, "rule-enabled")
    } else {
        (tokens.text_muted, "rule-disabled")
    };
    highlight(ui, &mut vm.rules, Some(item), tokens, |ui| {
        ui.horizontal_top(|ui| {
            status_dot(ui, color);
            ui.colored_label(color, source_label(&item.key.source))
                .on_hover_text(vm.i18n.t(state));
            ui.add(
                Label::new(RichText::new(item.text.as_ref()).monospace())
                    .wrap()
                    .selectable(true),
            );
            if !item.enabled {
                ui.colored_label(color, vm.i18n.t(state));
            }
        });
    });
}

/// Highlight a setting switch or a single definition and scroll only on navigation.
pub(crate) fn highlight<R>(
    ui: &mut Ui,
    rules: &mut RuleCatalog,
    item: Option<&RuleDefinition>,
    tokens: &DesignTokens,
    contents: impl FnOnce(&mut Ui) -> R,
) -> R {
    if !item.is_some_and(|rule| rules.focused() == Some(&rule.key)) {
        return contents(ui);
    }
    let row = Frame::new()
        .fill(tokens.bg_selected)
        .corner_radius(4)
        .show(ui, contents);
    if rules.reveal {
        row.response.scroll_to_me(Some(Align::Center));
        rules.reveal = false;
    }
    row.inner
}
