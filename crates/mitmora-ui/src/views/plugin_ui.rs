//! Renderer for plugin declarative UI trees (ADR-0010 §3, §6).
//!
//! Plugins never draw with `egui`; they describe their interface as a [`UiNode`] tree and
//! the host renders it here with the active theme tokens. Trees are untrusted input: nesting
//! deeper than [`MAX_DEPTH`], trees larger than [`MAX_NODES`] and tables longer than
//! [`MAX_TABLE_ROWS`] are cut off, long texts and cells are truncated and every node stays
//! inside the width it is given.

use egui::{Align, CornerRadius, Frame, Layout, Margin, RichText, Sense, Stroke, Ui, vec2};
use mitmora_runtime::{TextTone, UiNode};
use serde_json::{Map, Value, json};

use crate::theme::DesignTokens;
use crate::views::widgets::{pill_badge, split_row, subtle_button};

mod form;

pub(crate) struct UiEvent {
    pub(crate) action: String,
    pub(crate) values: Map<String, Value>,
}

impl UiEvent {
    fn new(action: &str, values: Map<String, Value>) -> Self {
        Self {
            action: action.to_owned(),
            values,
        }
    }
}

/// Deepest nesting of `column` / `row` nodes rendered; deeper children are skipped.
pub(crate) const MAX_DEPTH: usize = 16;
/// Most table rows rendered; the rest are summarized as an ellipsis row.
pub(crate) const MAX_TABLE_ROWS: usize = 500;
/// Most nodes rendered per tree; the rest are cut off with an ellipsis, so an authorised
/// plugin cannot slow every frame down with a huge tree.
pub(crate) const MAX_NODES: usize = 2_000;
/// Longest text node shown, in characters.
pub(crate) const MAX_TEXT_CHARS: usize = 20_000;

/// The node budget of one tree.
struct Budget {
    left: usize,
    cut: bool,
}

/// `text` cut to [`MAX_TEXT_CHARS`] characters.
fn capped(text: &str) -> std::borrow::Cow<'_, str> {
    match text.char_indices().nth(MAX_TEXT_CHARS) {
        Some((end, _)) => format!("{}…", &text[..end]).into(),
        None => text.into(),
    }
}

/// Renders `node` with the theme `tokens`. `on_action` receives the callback id of every
/// clicked [`UiNode::Button`].
pub fn render_ui_node(
    ui: &mut Ui,
    node: &UiNode,
    tokens: &DesignTokens,
    mut on_action: impl FnMut(&str),
) {
    render_plugin_interaction(ui, node, tokens, |event| on_action(&event.action));
}

pub(crate) fn render_plugin_interaction(
    ui: &mut Ui,
    node: &UiNode,
    tokens: &DesignTokens,
    mut on_action: impl FnMut(UiEvent),
) {
    ui.with_layout(Layout::top_down(Align::Min), |ui| {
        let mut budget = Budget {
            left: MAX_NODES,
            cut: false,
        };
        render(ui, node, tokens, &mut on_action, 0, &mut budget);
        if budget.cut {
            ui.label(RichText::new("…").color(tokens.text_muted));
        }
    });
}

fn render(
    ui: &mut Ui,
    node: &UiNode,
    tokens: &DesignTokens,
    on_action: &mut dyn FnMut(UiEvent),
    depth: usize,
    budget: &mut Budget,
) {
    if budget.left == 0 {
        budget.cut = true;
        return;
    }
    budget.left -= 1;
    match node {
        UiNode::Text { text, tone } => {
            ui.add(egui::Label::new(toned_text(&capped(text), *tone, tokens)).wrap());
        }
        UiNode::Code { content, .. } => code_block(ui, content, tokens),
        UiNode::KeyValue { rows } => key_values(ui, rows, tokens),
        UiNode::Table { columns, rows } => table(ui, columns, rows, tokens),
        UiNode::Badge { label, tone } => {
            let fg = tone_color(*tone, tokens);
            pill_badge(ui, label, fg, tokens.soft_tint(fg));
        }
        UiNode::Button { label, action } => {
            if subtle_button(ui, label, false, tokens).clicked() {
                on_action(UiEvent::new(action, Map::new()));
            }
        }
        UiNode::Form {
            id,
            fields,
            label,
            action,
        } => {
            if let Some(values) = form::show(ui, id, fields, label, tokens) {
                on_action(UiEvent::new(action, values));
            }
        }
        UiNode::ActionTable {
            columns,
            rows,
            label,
            action,
        } => {
            if let Some(layout) = table_header(ui, columns, tokens) {
                for row in rows.iter().take(MAX_TABLE_ROWS) {
                    if table_row(ui, &row.cells, layout, tokens, Some(label)) {
                        on_action(UiEvent::new(
                            action,
                            Map::from_iter([("row".into(), json!(row.value))]),
                        ));
                    }
                }
                table_footer(ui, rows.len(), tokens);
            }
        }
        UiNode::Divider => divider(ui, tokens),
        UiNode::Column { children } if depth < MAX_DEPTH => {
            ui.vertical(|ui| {
                ui.spacing_mut().item_spacing.y = tokens.spacing_sm;
                for child in children {
                    render(ui, child, tokens, on_action, depth + 1, budget);
                }
            });
        }
        UiNode::Row { children } if depth < MAX_DEPTH => {
            ui.horizontal_wrapped(|ui| {
                ui.spacing_mut().item_spacing.x = tokens.spacing_sm;
                for child in children {
                    render(ui, child, tokens, on_action, depth + 1, budget);
                }
            });
        }
        // Too deep, or a node kind added to the schema after this renderer.
        _ => {}
    }
}

/// Foreground colour of a semantic tone.
fn tone_color(tone: TextTone, tokens: &DesignTokens) -> egui::Color32 {
    match tone {
        TextTone::Normal | TextTone::Strong => tokens.text_primary,
        TextTone::Muted => tokens.text_muted,
        TextTone::Accent => tokens.accent,
        TextTone::Success => tokens.status_2xx,
        TextTone::Warning => tokens.status_4xx,
        TextTone::Error => tokens.status_5xx,
    }
}

fn toned_text(text: &str, tone: TextTone, tokens: &DesignTokens) -> RichText {
    let rich = RichText::new(text)
        .size(tokens.font_body)
        .color(tone_color(tone, tokens));
    if tone == TextTone::Strong {
        rich.strong()
    } else {
        rich
    }
}

fn code_block(ui: &mut Ui, content: &str, tokens: &DesignTokens) {
    Frame::new()
        .fill(tokens.bg_elevated)
        .corner_radius(CornerRadius::same(tokens.radius_sm as u8))
        .inner_margin(Margin::symmetric(10, 8))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.add(
                egui::Label::new(
                    RichText::new(content)
                        .monospace()
                        .size(tokens.font_mono)
                        .color(tokens.text_primary),
                )
                .wrap(),
            );
        });
}

fn key_values(ui: &mut Ui, rows: &[(String, String)], tokens: &DesignTokens) {
    let key_width = (ui.available_width() * 0.35).clamp(60.0, 180.0);
    for (key, value) in rows.iter().take(MAX_TABLE_ROWS) {
        split_row(
            ui,
            key_width,
            12.0,
            18.0,
            Layout::top_down(Align::Min),
            |ui| {
                ui.add(
                    egui::Label::new(RichText::new(key).size(12.5).color(tokens.text_muted))
                        .truncate(),
                );
            },
            |ui| {
                ui.add(
                    egui::Label::new(
                        RichText::new(value)
                            .monospace()
                            .size(tokens.font_mono)
                            .color(tokens.text_primary),
                    )
                    .wrap(),
                );
            },
        );
        ui.add_space(2.0);
    }
}

fn table(ui: &mut Ui, columns: &[String], rows: &[Vec<String>], tokens: &DesignTokens) {
    let Some(layout) = table_header(ui, columns, tokens) else {
        return;
    };
    for row in rows.iter().take(MAX_TABLE_ROWS) {
        table_row(ui, row, layout, tokens, None);
    }
    table_footer(ui, rows.len(), tokens);
}

fn table_header(ui: &mut Ui, columns: &[String], tokens: &DesignTokens) -> Option<TableLayout> {
    let count = columns.len().min(16);
    if count == 0 {
        return None;
    }
    let layout = TableLayout {
        count,
        cell_width: ui.available_width() / count as f32,
    };
    ui.scope(|ui| {
        ui.visuals_mut().override_text_color = Some(tokens.text_muted);
        table_row(ui, columns, layout, tokens, None);
    });
    divider(ui, tokens);
    Some(layout)
}

fn table_footer(ui: &mut Ui, len: usize, tokens: &DesignTokens) {
    if len > MAX_TABLE_ROWS {
        ui.label(RichText::new("…").color(tokens.text_muted));
    }
}

/// Column count and the equal width every cell gets.
#[derive(Clone, Copy)]
struct TableLayout {
    count: usize,
    cell_width: f32,
}

/// One table row: equal-width cells that truncate, so wide tables never overflow. Missing
/// cells render empty and surplus cells are dropped.
fn table_row(
    ui: &mut Ui,
    cells: &[String],
    layout: TableLayout,
    tokens: &DesignTokens,
    button: Option<&str>,
) -> bool {
    let cell_width = layout.cell_width;
    let mut clicked = false;
    ui.horizontal(|ui| {
        ui.spacing_mut().item_spacing.x = 0.0;
        for idx in 0..layout.count {
            let text = cells.get(idx).map_or("", String::as_str);
            ui.allocate_ui_with_layout(
                vec2(cell_width, 22.0),
                Layout::left_to_right(Align::Center),
                |ui| {
                    ui.set_width(cell_width);
                    if let Some(label) = button.filter(|_| idx + 1 == layout.count) {
                        clicked |= ui.add(egui::Button::new(label).truncate()).clicked();
                    } else {
                        let color = ui
                            .visuals()
                            .override_text_color
                            .unwrap_or(tokens.text_primary);
                        ui.add(
                            egui::Label::new(RichText::new(text).size(12.5).color(color))
                                .truncate(),
                        )
                        .on_hover_text(text);
                    }
                },
            );
        }
    });
    clicked
}

fn divider(ui: &mut Ui, tokens: &DesignTokens) {
    let (rect, _) = ui.allocate_exact_size(vec2(ui.available_width(), 9.0), Sense::hover());
    ui.painter().hline(
        rect.x_range(),
        rect.center().y,
        Stroke::new(1.0_f32, tokens.border),
    );
}

#[cfg(test)]
mod budget_tests {
    use super::*;

    fn shapes_for(node: &UiNode) -> usize {
        let ctx = egui::Context::default();
        let output = ctx.run(egui::RawInput::default(), |ctx| {
            egui::CentralPanel::default().show(ctx, |ui| {
                render_ui_node(ui, node, &DesignTokens::dark(), |_| {});
            });
        });
        output.shapes.len()
    }

    #[test]
    fn huge_trees_are_cut_off_at_the_node_budget() {
        let text = |i: usize| UiNode::Text {
            text: format!("row {i}"),
            tone: TextTone::Normal,
        };
        let small = UiNode::Column {
            children: (0..MAX_NODES / 2).map(text).collect(),
        };
        let huge = UiNode::Column {
            children: (0..MAX_NODES * 10).map(text).collect(),
        };
        let (small_shapes, huge_shapes) = (shapes_for(&small), shapes_for(&huge));
        assert!(
            huge_shapes <= small_shapes * 2 + 16,
            "{huge_shapes} shapes for a tree 20× larger than one giving {small_shapes}"
        );
    }

    #[test]
    fn long_text_is_truncated() {
        let long = "x".repeat(MAX_TEXT_CHARS * 3);
        let cut = capped(&long);
        assert_eq!(cut.chars().count(), MAX_TEXT_CHARS + 1);
        assert_eq!(capped("short"), "short");
    }
}
