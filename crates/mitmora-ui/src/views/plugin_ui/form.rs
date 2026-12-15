//! Native controls for declarative plugin forms.

use egui::{TextEdit, Ui};
use mitmora_runtime::{FormControl, FormField};
use serde_json::{Map, Value, json};

use super::super::widgets::subtle_button;
use crate::theme::DesignTokens;
use crate::views::dropdown::drop_down;

pub(super) fn show(
    ui: &mut Ui,
    id: &str,
    fields: &[FormField],
    label: &str,
    tokens: &DesignTokens,
) -> Option<Map<String, Value>> {
    ui.push_id(id, |ui| {
        let mut values = Map::new();
        for field in fields.iter().take(32) {
            let id = ui.make_persistent_id(&field.id).with(&field.control);
            let value = ui.data_mut(|data| data.get_temp::<Value>(id));
            let value = ui.push_id(&field.id, |ui| control(ui, field, value)).inner;
            ui.data_mut(|data| data.insert_temp(id, value.clone()));
            values.insert(field.id.clone(), value);
        }
        subtle_button(ui, label, false, tokens)
            .clicked()
            .then_some(values)
    })
    .inner
}

fn control(ui: &mut Ui, field: &FormField, current: Option<Value>) -> Value {
    match &field.control {
        FormControl::Text { value } => {
            let mut text = current
                .and_then(|v| v.as_str().map(str::to_owned))
                .unwrap_or_else(|| value.clone());
            let label = ui.label(&field.label);
            ui.add(TextEdit::singleline(&mut text).char_limit(4096))
                .labelled_by(label.id);
            json!(text)
        }
        FormControl::Checkbox { value } => {
            let mut checked = current.and_then(|v| v.as_bool()).unwrap_or(*value);
            ui.checkbox(&mut checked, &field.label);
            json!(checked)
        }
        FormControl::Select { value, options } => {
            let mut selected = current
                .and_then(|v| v.as_str().map(str::to_owned))
                .unwrap_or_else(|| value.clone());
            let options = &options[..options.len().min(128)];
            let label = ui.label(&field.label);
            let text = options
                .iter()
                .find(|option| option.value == selected)
                .map_or("", |option| option.label.as_str());
            let width = ui.available_width().min(280.0);
            drop_down(ui, "options", text.to_owned(), width, |ui| {
                for option in options {
                    if ui
                        .selectable_value(&mut selected, option.value.clone(), &option.label)
                        .clicked()
                    {
                        ui.close();
                    }
                }
            })
            .labelled_by(label.id);
            json!(selected)
        }
    }
}
