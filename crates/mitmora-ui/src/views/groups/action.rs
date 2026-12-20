//! Structured fields, transport effects and the existing option-line syntax.

use egui::{ComboBox, DragValue, TextEdit, Ui};
use mitmora_runtime::{
    FieldKind, FieldRule, GroupAction, JsonCondition, MessageSide, NetworkAction, NetworkRule,
    RuleOptions,
};

use crate::model::AppViewModel;

pub(super) fn title(vm: &AppViewModel, action: &GroupAction) -> String {
    vm.option_title(match action {
        GroupAction::Field(_) => "field",
        GroupAction::Network(_) => "network",
        GroupAction::Standard { option, .. } => option,
    })
}

pub(super) fn show(ui: &mut Ui, vm: &AppViewModel, action: &mut GroupAction) {
    ComboBox::from_id_salt("action")
        .width(ui.available_width())
        .selected_text(title(vm, action))
        .show_ui(ui, |ui| {
            let field = matches!(action, GroupAction::Field(_));
            if ui
                .selectable_label(field, vm.option_title("field"))
                .clicked()
                && !field
            {
                *action = crate::model::groups::new_field();
            }
            let network = matches!(action, GroupAction::Network(_));
            if ui
                .selectable_label(network, vm.option_title("network"))
                .clicked()
                && !network
            {
                *action = GroupAction::Network(NetworkRule {
                    filter: "~all".into(),
                    tunnel: false,
                    action: NetworkAction::Delay,
                    amount: 500,
                });
            }
            ui.separator();
            for name in RuleOptions::NAMES {
                let selected =
                    matches!(action, GroupAction::Standard { option, .. } if option == name);
                if ui
                    .selectable_label(selected, vm.option_title(name))
                    .clicked()
                    && !selected
                {
                    let value = if matches!(name, "anticache" | "anticomp") {
                        "true"
                    } else {
                        ""
                    };
                    *action = GroupAction::Standard {
                        option: name.into(),
                        value: value.into(),
                    };
                }
            }
        });
    match action {
        GroupAction::Field(rule) => field(ui, vm, rule),
        GroupAction::Network(rule) => network(ui, vm, rule),
        GroupAction::Standard { option, value } => {
            ui.weak(vm.option_description(option, option));
            if !matches!(option.as_str(), "anticache" | "anticomp") {
                input(ui, value, option);
            }
        }
    }
    if action.uses_file().unwrap_or(false) {
        ui.colored_label(ui.visuals().warn_fg_color, vm.i18n.t("groups-local-file"));
    }
}

fn input(ui: &mut Ui, text: &mut String, hint: &str) {
    ui.add(
        TextEdit::singleline(text)
            .hint_text(hint)
            .desired_width(f32::INFINITY),
    );
}

fn filter(ui: &mut Ui, vm: &AppViewModel, text: &mut String) {
    ui.label(vm.i18n.t("groups-filter"));
    input(ui, text, "~u /api/ & ~m GET");
}

fn side(ui: &mut Ui, vm: &AppViewModel, value: &mut MessageSide) {
    ui.selectable_value(value, MessageSide::Request, vm.i18n.t("rule-request"));
    ui.selectable_value(value, MessageSide::Response, vm.i18n.t("rule-response"));
}

fn field(ui: &mut Ui, vm: &AppViewModel, rule: &mut FieldRule) {
    filter(ui, vm, &mut rule.filter);
    ui.horizontal_wrapped(|ui| {
        side(ui, vm, &mut rule.side);
        ui.separator();
        ui.selectable_value(
            &mut rule.field,
            FieldKind::Header,
            vm.i18n.t("groups-header"),
        );
        ui.selectable_value(&mut rule.field, FieldKind::Cookie, "Cookie");
        ui.selectable_value(&mut rule.field, FieldKind::Json, "JSON");
    });
    let (name, value) = match rule.field {
        FieldKind::Header => ("X-Debug", "{{method}} {{path}}"),
        FieldKind::Cookie => ("sid", "abc"),
        FieldKind::Json => ("/items/0/status", r#""ready""#),
    };
    ui.label(vm.i18n.t(if rule.field == FieldKind::Json {
        "groups-pointer"
    } else {
        "groups-name"
    }));
    input(ui, &mut rule.name, name);
    ui.horizontal(|ui| {
        ui.label(vm.i18n.t(if rule.field == FieldKind::Json {
            "groups-json-value"
        } else {
            "groups-value"
        }));
        if rule.field == FieldKind::Header {
            ui.menu_button(vm.i18n.t("groups-variables"), |ui| {
                for key in [
                    "client_ip",
                    "method",
                    "scheme",
                    "host",
                    "port",
                    "origin",
                    "url",
                    "path",
                    "timestamp",
                    "timestamp_ms",
                ] {
                    let template = format!("{{{{{key}}}}}");
                    if ui.button(&template).clicked() {
                        rule.value.push_str(&template);
                        ui.close();
                    }
                }
            });
        }
    });
    input(ui, &mut rule.value, value);
    let mut condition = rule.condition.is_some();
    if ui
        .checkbox(&mut condition, vm.i18n.t("groups-condition"))
        .changed()
    {
        rule.condition = condition.then(|| JsonCondition {
            side: MessageSide::Request,
            pointer: String::new(),
            value: String::new(),
        });
    }
    if let Some(test) = &mut rule.condition {
        ui.horizontal_wrapped(|ui| {
            side(ui, vm, &mut test.side);
            ui.add(
                TextEdit::singleline(&mut test.pointer)
                    .desired_width(145.0)
                    .hint_text("/id"),
            );
            ui.label("=");
            ui.add(
                TextEdit::singleline(&mut test.value)
                    .desired_width(120.0)
                    .hint_text("42"),
            );
        });
    }
    if rule.side == MessageSide::Request
        && rule
            .condition
            .as_ref()
            .is_some_and(|c| c.side == MessageSide::Response)
    {
        ui.colored_label(
            ui.visuals().error_fg_color,
            vm.i18n.t("groups-condition-order"),
        );
    } else if rule.side == MessageSide::Response {
        ui.weak(vm.i18n.t("groups-wait"));
    }
}

fn network(ui: &mut Ui, vm: &AppViewModel, rule: &mut NetworkRule) {
    use NetworkAction::{Delay, Disconnect, Download, Timeout};
    filter(ui, vm, &mut rule.filter);
    ui.horizontal_wrapped(|ui| {
        for (action, label) in [
            (Delay, "groups-delay"),
            (Timeout, "groups-timeout"),
            (Disconnect, "groups-cut"),
            (Download, "groups-rate"),
        ] {
            if ui
                .selectable_value(&mut rule.action, action, vm.i18n.t(label))
                .changed()
            {
                rule.amount = match action {
                    Delay => 500,
                    Timeout => 5000,
                    Disconnect => 0,
                    Download => 128,
                };
                if action == Download {
                    rule.tunnel = false;
                }
            }
        }
    });
    ui.horizontal_wrapped(|ui| {
        let (range, suffix) = match rule.action {
            Delay | Timeout => (1..=3_600_000, " ms"),
            Disconnect => (0..=u64::MAX, " B"),
            Download => (1..=1_048_576, " KiB/s"),
        };
        if rule.action != Download
            && ui.checkbox(&mut rule.tunnel, "CONNECT").changed()
            && rule.tunnel
            && rule.action == Disconnect
        {
            rule.amount = 0;
        }
        if rule.action != Disconnect || !rule.tunnel || rule.amount > 0 {
            ui.add(
                DragValue::new(&mut rule.amount)
                    .range(range)
                    .clamp_existing_to_range(false)
                    .suffix(suffix),
            );
        }
        match rule.action {
            Disconnect => {
                ui.weak(vm.i18n.t("groups-cut-hint"));
            }
            Timeout => {
                ui.weak(vm.i18n.t("groups-timeout-hint"));
            }
            _ => {}
        }
    });
}
