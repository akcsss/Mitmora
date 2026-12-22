//! Virtualized, syntax-highlighted JSON with folding over the existing renderer's rows.

use egui::{FontId, RichText, ScrollArea, Ui};

use crate::i18n::I18n;
use crate::model::RenderedBody;
use crate::model::json_tree::Outline;
use crate::theme::DesignTokens;

pub(super) fn show(
    ui: &mut Ui,
    body: &RenderedBody,
    tree: &mut Outline,
    jump: Option<usize>,
    response: bool,
    i18n: &I18n,
    tokens: &DesignTokens,
) {
    let view = &body.view;
    ui.horizontal(|ui| {
        if ui.small_button(i18n.t("json-expand")).clicked() {
            tree.set_all(view, false);
        }
        if ui.small_button(i18n.t("json-collapse")).clicked() {
            tree.set_all(view, true);
        }
    });
    let height = ui
        .fonts_mut(|fonts| fonts.row_height(&FontId::monospace(tokens.font_mono)))
        .max(ui.spacing().interact_size.y);
    let mut scroll = ScrollArea::both()
        .id_salt(("json-tree", response))
        .auto_shrink([false, true]);
    if let Some(offset) = jump {
        let row = tree.reveal(body, offset);
        scroll = scroll.vertical_scroll_offset(
            row.saturating_sub(2) as f32 * (height + ui.spacing().item_spacing.y),
        );
    }
    let mut toggle = None;
    scroll.show_rows(ui, height, tree.rows(body).len(), |ui, range| {
        for i in range {
            let row = tree.rows(body)[i];
            let (line, first) = body.line_of(row);
            let end = view
                .source_rows
                .get(line)
                .and_then(|r| r.end)
                .filter(|&n| first && n < view.source_rows.len());
            ui.push_id(row, |ui| {
                ui.horizontal(|ui| {
                    ui.set_min_height(height);
                    let folded = tree.is_folded(line);
                    if let Some(end) = end {
                        let icon = if folded { "▸" } else { "▾" };
                        if ui
                            .add_sized([18.0, height], egui::Button::new(icon).frame(false))
                            .clicked()
                        {
                            toggle = Some(line);
                        }
                        super::detail_tabs::show_rows(ui, body, row..row + 1, tokens);
                        if folded {
                            let close = view.lines[end].text();
                            ui.label(
                                RichText::new(format!("… {}", close.trim_start()))
                                    .monospace()
                                    .color(tokens.text_muted),
                            );
                        }
                    } else {
                        ui.add_space(18.0 + ui.spacing().item_spacing.x);
                        super::detail_tabs::show_rows(ui, body, row..row + 1, tokens);
                    }
                });
            });
        }
    });
    if let Some(line) = toggle {
        tree.toggle(line);
    }
}
