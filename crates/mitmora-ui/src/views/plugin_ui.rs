//! Renderer for plugin declarative UI trees (ADR-0010 §3, §6).
//!
//! Plugins never draw with `egui`; they describe their interface as a [`UiNode`] tree and
//! the host renders it here with the active theme tokens. Trees are untrusted input: nesting
//! deeper than [`MAX_DEPTH`], trees larger than [`MAX_NODES`] and tables longer than
//! [`MAX_TABLE_ROWS`] are cut off, long texts and cells are truncated and every node stays
//! inside the width it is given.

use std::borrow::Cow;

use egui::{Align, CornerRadius, Frame, Layout, Margin, RichText, Sense, Stroke, Ui, vec2};
use egui_phosphor::regular as icons;
use mitmora_runtime::{TabItem, TextTone, UiNode};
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

/// Deepest nesting of container nodes rendered; deeper children are skipped.
pub(crate) const MAX_DEPTH: usize = 16;
/// Most table rows rendered; the rest are summarized as an ellipsis row.
pub(crate) const MAX_TABLE_ROWS: usize = 500;
/// Most nodes rendered per tree; the rest are cut off with an ellipsis, so an authorised
/// plugin cannot slow every frame down with a huge tree.
pub(crate) const MAX_NODES: usize = 2_000;
/// Longest text node shown, in characters.
pub(crate) const MAX_TEXT_CHARS: usize = 20_000;
/// Maximum number of columns rendered in a single table.
const MAX_TABLE_COLS: usize = 16;

/// What drawing one tree needs besides the theme.
struct Pass<'a> {
    /// Nodes that may still be drawn.
    left: usize,
    /// Whether the tree was cut off.
    cut: bool,
    /// Tooltip of the buttons that copy code.
    copy_tip: &'a str,
}

/// `text` cut to [`MAX_TEXT_CHARS`] characters.
fn capped(text: &str) -> std::borrow::Cow<'_, str> {
    match text.char_indices().nth(MAX_TEXT_CHARS) {
        Some((end, _)) => format!("{}…", &text[..end]).into(),
        None => text.into(),
    }
}

/// Renders `node` with the theme `tokens`. `copy_tip` explains the buttons that copy code.
/// `on_action` receives the callback id of every
/// clicked [`UiNode::Button`].
pub fn render_ui_node(
    ui: &mut Ui,
    node: &UiNode,
    tokens: &DesignTokens,
    copy_tip: &str,
    mut on_action: impl FnMut(&str),
) {
    render_plugin_interaction(ui, node, tokens, copy_tip, |event| on_action(&event.action));
}

pub(crate) fn render_plugin_interaction(
    ui: &mut Ui,
    node: &UiNode,
    tokens: &DesignTokens,
    copy_tip: &str,
    mut on_action: impl FnMut(UiEvent),
) {
    ui.with_layout(Layout::top_down(Align::Min), |ui| {
        let mut pass = Pass {
            left: MAX_NODES,
            cut: false,
            copy_tip,
        };
        render(ui, node, tokens, &mut on_action, 0, &mut pass);
        if pass.cut {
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
    pass: &mut Pass<'_>,
) {
    if pass.left == 0 {
        pass.cut = true;
        return;
    }
    pass.left -= 1;
    match node {
        UiNode::Text { text, tone } => {
            ui.add(egui::Label::new(toned_text(&capped(text), *tone, tokens)).wrap());
        }
        UiNode::Code { language, content } => {
            code_block(ui, language.as_deref(), content, pass.copy_tip, tokens)
        }
        UiNode::KeyValue { rows } => key_values(ui, rows, tokens, pass),
        UiNode::Table {
            columns,
            rows,
            weights,
        } => table(ui, columns, rows, weights, tokens, pass),
        UiNode::Badge { label, tone } => {
            let fg = tone_color(*tone, tokens);
            pill_badge(ui, &capped(label), fg, tokens.soft_tint(fg));
        }
        UiNode::Button { label, action } => {
            if subtle_button(ui, &capped(label), false, tokens).clicked() {
                on_action(UiEvent::new(action, Map::new()));
            }
        }
        UiNode::Form {
            id,
            fields,
            label,
            action,
        } => {
            if let Some(values) = form::show(ui, id, fields, &capped(label), tokens) {
                on_action(UiEvent::new(action, values));
            }
        }
        UiNode::ActionTable {
            columns,
            rows,
            label,
            action,
            weights,
        } => {
            let max_cells = rows.iter().map(|r| r.cells.len()).max().unwrap_or(0);
            let mut effective_cols: Vec<String> = columns.to_vec();
            let has_action_header = effective_cols.len() > max_cells
                && effective_cols.last().is_some_and(|h| h.trim().is_empty());
            if !has_action_header && effective_cols.len() < MAX_TABLE_COLS {
                effective_cols.push(String::new());
            }
            let button_label = capped(label);
            if let Some(layout) = table_header(ui, &effective_cols, weights, tokens) {
                let mut shown = 0usize;
                for row in rows.iter().take(MAX_TABLE_ROWS) {
                    if pass.left == 0 {
                        pass.cut = true;
                        break;
                    }
                    pass.left -= 1;
                    shown += 1;
                    if table_row(ui, &row.cells, &layout, tokens, Some(button_label.as_ref())) {
                        on_action(UiEvent::new(
                            action,
                            Map::from_iter([("row".into(), json!(row.value))]),
                        ));
                    }
                }
                table_footer(ui, rows.len(), shown, tokens);
            }
        }
        UiNode::Collapsible {
            title,
            open,
            children,
        } if depth < MAX_DEPTH => {
            let heading = capped(title);
            egui::CollapsingHeader::new(
                RichText::new(heading.as_ref())
                    .strong()
                    .color(tokens.text_primary),
            )
            .id_salt(("plugin_collapsible", title))
            .default_open(*open)
            .show(ui, |ui| {
                ui.spacing_mut().item_spacing.y = tokens.spacing_sm;
                for (idx, child) in children.iter().enumerate() {
                    ui.push_id(idx, |ui| {
                        render(ui, child, tokens, on_action, depth + 1, pass);
                    });
                }
            });
        }
        UiNode::Tabs { id, tabs } if depth < MAX_DEPTH => {
            render_tabs(ui, id, tabs, tokens, on_action, depth, pass);
        }
        UiNode::Bar {
            label,
            value,
            detail,
            tone,
        } => progress_bar(ui, label, *value, detail.as_deref(), *tone, tokens),
        UiNode::Divider => divider(ui, tokens),
        UiNode::Column { children } if depth < MAX_DEPTH => {
            ui.vertical(|ui| {
                ui.spacing_mut().item_spacing.y = tokens.spacing_sm;
                for (idx, child) in children.iter().enumerate() {
                    ui.push_id(idx, |ui| {
                        render(ui, child, tokens, on_action, depth + 1, pass);
                    });
                }
            });
        }
        UiNode::Row { children } if depth < MAX_DEPTH => {
            ui.horizontal_wrapped(|ui| {
                ui.spacing_mut().item_spacing.x = tokens.spacing_sm;
                for (idx, child) in children.iter().enumerate() {
                    ui.push_id(idx, |ui| {
                        render(ui, child, tokens, on_action, depth + 1, pass);
                    });
                }
            });
        }
        // Too deep, or a node kind added to the schema after this renderer.
        _ => {}
    }
}

fn render_tabs(
    ui: &mut Ui,
    id: &str,
    tabs: &[TabItem],
    tokens: &DesignTokens,
    on_action: &mut dyn FnMut(UiEvent),
    depth: usize,
    pass: &mut Pass<'_>,
) {
    let tabs = &tabs[..tabs.len().min(16)];
    if tabs.is_empty() {
        return;
    }
    let state_id = ui.make_persistent_id(("plugin_ui_tabs", id));
    let mut selected_idx = ui
        .data_mut(|data| data.get_temp::<usize>(state_id))
        .filter(|&idx| idx < tabs.len())
        .unwrap_or(0);

    ui.horizontal_wrapped(|ui| {
        ui.spacing_mut().item_spacing.x = 6.0;
        for (idx, tab) in tabs.iter().enumerate() {
            let active = idx == selected_idx;
            let label = capped(&tab.label);
            if subtle_button(ui, &label, active, tokens).clicked() {
                selected_idx = idx;
            }
        }
    });
    ui.data_mut(|data| data.insert_temp(state_id, selected_idx));
    ui.add_space(tokens.spacing_sm);
    if let Some(tab) = tabs.get(selected_idx) {
        ui.push_id(("tab_body", selected_idx, &tab.id), |ui| {
            render(ui, &tab.content, tokens, on_action, depth + 1, pass);
        });
    }
}

fn progress_bar(
    ui: &mut Ui,
    label: &str,
    value: u8,
    detail: Option<&str>,
    tone: TextTone,
    tokens: &DesignTokens,
) {
    let pct = f32::from(value.min(100)) / 100.0;
    let fill = tone_color(tone, tokens);
    let label_text = capped(label);
    let detail_text = detail
        .map(capped)
        .unwrap_or_else(|| Cow::Owned(format!("{}%", value.min(100))));
    ui.vertical(|ui| {
        ui.spacing_mut().item_spacing.y = 3.0;
        // Allocate right-aligned detail first inside a single-line row so a long label truncates
        // cleanly without pushing the trailing metric outside the panel width.
        let row_width = ui.available_width().max(24.0);
        ui.allocate_ui_with_layout(
            vec2(row_width, 18.0),
            Layout::right_to_left(Align::Center),
            |ui| {
                ui.label(
                    RichText::new(detail_text.as_ref())
                        .monospace()
                        .size(11.5)
                        .color(tokens.text_muted),
                );
                ui.with_layout(Layout::left_to_right(Align::Center), |ui| {
                    ui.add(
                        egui::Label::new(
                            RichText::new(label_text.as_ref())
                                .size(12.5)
                                .color(tokens.text_primary),
                        )
                        .truncate(),
                    );
                });
            },
        );
        let width = ui.available_width().max(24.0);
        let (rect, _) = ui.allocate_exact_size(vec2(width, 6.0), Sense::hover());
        let radius = CornerRadius::same(3);
        ui.painter().rect_filled(rect, radius, tokens.bg_elevated);
        if pct > 0.0 {
            let mut bar = rect;
            bar.set_width((rect.width() * pct).max(3.0));
            ui.painter().rect_filled(bar, radius, fill);
        }
    });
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

fn code_block(
    ui: &mut Ui,
    language: Option<&str>,
    content: &str,
    copy_tip: &str,
    tokens: &DesignTokens,
) {
    let shown = capped(content);
    Frame::new()
        .fill(tokens.bg_elevated)
        .stroke(Stroke::new(1.0_f32, tokens.border))
        .corner_radius(CornerRadius::same(tokens.radius_sm as u8))
        .inner_margin(Margin::symmetric(10, 8))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            let header_width = ui.available_width().max(24.0);
            ui.allocate_ui_with_layout(
                vec2(header_width, 18.0),
                Layout::right_to_left(Align::Center),
                |ui| {
                    let copy = egui::Button::new(
                        RichText::new(icons::COPY)
                            .size(13.0)
                            .color(tokens.text_muted),
                    )
                    .frame(false);
                    if ui.add(copy).on_hover_text(copy_tip).clicked() {
                        ui.ctx().copy_text(content.to_owned());
                    }
                    ui.with_layout(Layout::left_to_right(Align::Center), |ui| {
                        if let Some(lang) = language.filter(|l| !l.trim().is_empty()) {
                            let lang = capped(lang);
                            ui.add(
                                egui::Label::new(
                                    RichText::new(lang.as_ref())
                                        .monospace()
                                        .size(11.0)
                                        .color(tokens.text_muted),
                                )
                                .truncate(),
                            );
                        }
                    });
                },
            );
            ui.add_space(2.0);
            ui.add(
                egui::Label::new(
                    RichText::new(shown.as_ref())
                        .monospace()
                        .size(tokens.font_mono)
                        .color(tokens.text_primary),
                )
                .selectable(true)
                .wrap(),
            );
        });
}

fn key_values(ui: &mut Ui, rows: &[(String, String)], tokens: &DesignTokens, pass: &mut Pass<'_>) {
    let key_width = (ui.available_width() * 0.35).clamp(60.0, 180.0);
    for (key, value) in rows.iter().take(MAX_TABLE_ROWS) {
        if pass.left == 0 {
            pass.cut = true;
            break;
        }
        pass.left -= 1;
        let k = capped(key);
        let v = capped(value);
        split_row(
            ui,
            key_width,
            12.0,
            18.0,
            Layout::top_down(Align::Min),
            |ui| {
                ui.add(
                    egui::Label::new(
                        RichText::new(k.as_ref())
                            .size(12.5)
                            .color(tokens.text_muted),
                    )
                    .truncate(),
                );
            },
            |ui| {
                ui.add(
                    egui::Label::new(
                        RichText::new(v.as_ref())
                            .monospace()
                            .size(tokens.font_mono)
                            .color(tokens.text_primary),
                    )
                    .selectable(true)
                    .wrap(),
                );
            },
        );
        ui.add_space(2.0);
    }
}

fn table(
    ui: &mut Ui,
    columns: &[String],
    rows: &[Vec<String>],
    weights: &[u8],
    tokens: &DesignTokens,
    pass: &mut Pass<'_>,
) {
    let Some(layout) = table_header(ui, columns, weights, tokens) else {
        return;
    };
    let mut shown = 0usize;
    for row in rows.iter().take(MAX_TABLE_ROWS) {
        if pass.left == 0 {
            pass.cut = true;
            break;
        }
        pass.left -= 1;
        shown += 1;
        table_row(ui, row, &layout, tokens, None);
    }
    table_footer(ui, rows.len(), shown, tokens);
}

fn table_header(
    ui: &mut Ui,
    columns: &[String],
    weights: &[u8],
    tokens: &DesignTokens,
) -> Option<TableLayout> {
    let count = columns.len().min(MAX_TABLE_COLS);
    if count == 0 {
        return None;
    }
    let total_width = ui.available_width().max(1.0);
    let widths = column_widths(count, weights, total_width);
    let layout = TableLayout { count, widths };
    ui.scope(|ui| {
        ui.visuals_mut().override_text_color = Some(tokens.text_muted);
        table_row(ui, columns, &layout, tokens, None);
    });
    divider(ui, tokens);
    Some(layout)
}

fn column_widths(count: usize, weights: &[u8], total_width: f32) -> [f32; MAX_TABLE_COLS] {
    let mut out = [0.0; MAX_TABLE_COLS];
    let has_weights = weights.iter().take(count).any(|&w| w > 0);
    if !has_weights {
        let equal = total_width / count as f32;
        for slot in out.iter_mut().take(count) {
            *slot = equal;
        }
        return out;
    }
    let resolved: Vec<f32> = (0..count)
        .map(|i| {
            let w = weights.get(i).copied().unwrap_or(1);
            f32::from(w.max(1))
        })
        .collect();
    let sum: f32 = resolved.iter().sum();
    for (slot, w) in out.iter_mut().zip(resolved) {
        *slot = total_width * (w / sum);
    }
    out
}

fn table_footer(ui: &mut Ui, len: usize, shown: usize, tokens: &DesignTokens) {
    if len > shown {
        ui.label(RichText::new("…").color(tokens.text_muted));
    }
}

/// Column count and the width of each column.
struct TableLayout {
    count: usize,
    widths: [f32; MAX_TABLE_COLS],
}

/// One table row: weighted cells that truncate, so wide tables never overflow. Missing
/// cells render empty and surplus cells are dropped.
fn table_row(
    ui: &mut Ui,
    cells: &[String],
    layout: &TableLayout,
    tokens: &DesignTokens,
    button: Option<&str>,
) -> bool {
    let mut clicked = false;
    ui.horizontal(|ui| {
        ui.spacing_mut().item_spacing.x = 0.0;
        for idx in 0..layout.count {
            let cell_width = layout.widths[idx];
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
                        let shown = capped(text);
                        ui.add(
                            egui::Label::new(RichText::new(shown.as_ref()).size(12.5).color(color))
                                .truncate(),
                        )
                        .on_hover_text(shown.as_ref());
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
                render_ui_node(ui, node, &DesignTokens::dark(), "Copy", |_| {});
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

    #[test]
    fn weighted_columns_preserve_total_width() {
        let widths = column_widths(3, &[1, 2, 1], 400.0);
        assert!((widths[0] - 100.0).abs() < 0.01);
        assert!((widths[1] - 200.0).abs() < 0.01);
        assert!((widths[2] - 100.0).abs() < 0.01);
    }
}
