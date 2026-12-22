//! Structured Markdown renderer for GitHub release notes shown on the About page.
//!
//! Renders headings, paragraphs, nested lists, tables, blockquotes, code blocks, clickable
//! `http`/`https` links, and inline formatting (`**bold**`, `*italic*`, `` `code` ``, `~~strike~~`)
//! without rendering images or raw HTML.

use std::sync::Arc;

use egui::cache::{ComputerMut, FrameCache};
use egui::{
    Color32, Context, CornerRadius, CursorIcon, FontId, Frame, Grid, Label, Margin, OpenUrl, Rect,
    RichText, Sense, Stroke, TextFormat, Ui, pos2, text::LayoutJob,
};
use pulldown_cmark::{Event, HeadingLevel, Options, Parser, Tag, TagEnd};

use crate::theme::DesignTokens;
use crate::views::widgets::row_divider;

#[derive(Debug, Clone, PartialEq, Eq)]
struct Span {
    text: String,
    bold: bool,
    italic: bool,
    code: bool,
    strike: bool,
    link: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Block {
    Heading {
        level: HeadingLevel,
        spans: Vec<Span>,
    },
    Paragraph(Vec<Span>),
    ListItem {
        depth: usize,
        ordered: Option<u64>,
        spans: Vec<Span>,
    },
    Quote(Vec<Span>),
    Code(String),
    Table {
        headers: Vec<Vec<Span>>,
        rows: Vec<Vec<Vec<Span>>>,
    },
    Rule,
}

#[derive(Default)]
struct StyleState {
    bold: bool,
    italic: bool,
    strike: bool,
    link: Option<String>,
}

fn sanitize_link_url(dest: &str) -> Option<String> {
    let trimmed = dest.trim();
    if trimmed.starts_with("https://") || trimmed.starts_with("http://") {
        Some(trimmed.to_owned())
    } else {
        None
    }
}

#[derive(Default)]
struct TableBuilder {
    in_head: bool,
    headers: Vec<Vec<Span>>,
    rows: Vec<Vec<Vec<Span>>>,
    current_row: Vec<Vec<Span>>,
    current_cell: Vec<Span>,
    in_cell: bool,
}

/// Parses published release-note Markdown into renderable blocks.
fn parse_blocks(notes: &str) -> Vec<Block> {
    let options = Options::ENABLE_TABLES | Options::ENABLE_STRIKETHROUGH;
    let mut blocks = Vec::new();
    let mut style = StyleState::default();
    let mut spans: Vec<Span> = Vec::new();
    let mut heading: Option<HeadingLevel> = None;
    let mut list_stack: Vec<Option<u64>> = Vec::new();
    let mut item_pending: Option<(usize, Option<u64>)> = None;
    let mut quote_depth: usize = 0;
    let mut in_code_block = false;
    let mut code_buf = String::new();
    let mut table: Option<TableBuilder> = None;

    let push_span = |target: &mut Vec<Span>, text: &str, style: &StyleState, code: bool| {
        if text.is_empty() {
            return;
        }
        if let Some(last) = target.last_mut()
            && !code
            && !last.code
            && last.bold == style.bold
            && last.italic == style.italic
            && last.strike == style.strike
            && last.link == style.link
        {
            last.text.push_str(text);
            return;
        }
        target.push(Span {
            text: text.to_owned(),
            bold: style.bold,
            italic: style.italic,
            code,
            strike: style.strike,
            link: style.link.clone(),
        });
    };

    let flush_pending_item =
        |blocks: &mut Vec<Block>,
         spans: &mut Vec<Span>,
         item_pending: &mut Option<(usize, Option<u64>)>| {
            if let Some((depth, ordered)) = item_pending.take() {
                let content = std::mem::take(spans);
                if !is_blank(&content) {
                    blocks.push(Block::ListItem {
                        depth,
                        ordered,
                        spans: content,
                    });
                }
            }
        };

    for event in Parser::new_ext(notes, options) {
        match event {
            Event::Start(Tag::Heading { level, .. }) => {
                flush_pending_item(&mut blocks, &mut spans, &mut item_pending);
                spans.clear();
                heading = Some(level);
            }
            Event::End(TagEnd::Heading(_)) => {
                let content = std::mem::take(&mut spans);
                if let Some(level) = heading.take()
                    && !is_blank(&content)
                {
                    blocks.push(Block::Heading {
                        level,
                        spans: content,
                    });
                }
            }
            Event::Start(Tag::List(start)) => {
                // Nested lists must start on a new line below their parent item's label.
                flush_pending_item(&mut blocks, &mut spans, &mut item_pending);
                list_stack.push(start);
            }
            Event::End(TagEnd::List(_)) => {
                flush_pending_item(&mut blocks, &mut spans, &mut item_pending);
                list_stack.pop();
            }
            Event::Start(Tag::Item) => {
                flush_pending_item(&mut blocks, &mut spans, &mut item_pending);
                let depth = list_stack.len().saturating_sub(1);
                let ordered = list_stack.last_mut().and_then(|counter| {
                    let current = (*counter)?;
                    *counter = Some(current + 1);
                    Some(current)
                });
                item_pending = Some((depth, ordered));
            }
            Event::End(TagEnd::Item) => {
                flush_pending_item(&mut blocks, &mut spans, &mut item_pending);
            }
            Event::Start(Tag::BlockQuote(_)) => {
                flush_pending_item(&mut blocks, &mut spans, &mut item_pending);
                quote_depth += 1;
            }
            Event::End(TagEnd::BlockQuote(_)) => {
                let content = std::mem::take(&mut spans);
                if !is_blank(&content) {
                    blocks.push(Block::Quote(content));
                }
                quote_depth = quote_depth.saturating_sub(1);
            }
            Event::Start(Tag::Paragraph) => {}
            Event::End(TagEnd::Paragraph) => {
                if item_pending.is_some() {
                    // Tight/loose list items flush when the item ends or a nested list begins.
                } else if quote_depth > 0 {
                    let content = std::mem::take(&mut spans);
                    if !is_blank(&content) {
                        blocks.push(Block::Quote(content));
                    }
                } else {
                    let content = std::mem::take(&mut spans);
                    if !is_blank(&content) {
                        blocks.push(Block::Paragraph(content));
                    }
                }
            }
            Event::Start(Tag::CodeBlock(_)) => {
                flush_pending_item(&mut blocks, &mut spans, &mut item_pending);
                in_code_block = true;
                code_buf.clear();
            }
            Event::End(TagEnd::CodeBlock) => {
                in_code_block = false;
                let code = std::mem::take(&mut code_buf);
                let trimmed = code.trim_end_matches(['\r', '\n']);
                if !trimmed.is_empty() {
                    blocks.push(Block::Code(trimmed.to_owned()));
                }
            }
            Event::Start(Tag::Table(_)) => {
                flush_pending_item(&mut blocks, &mut spans, &mut item_pending);
                table = Some(TableBuilder::default());
            }
            Event::End(TagEnd::Table) => {
                if let Some(tb) = table.take()
                    && (!tb.headers.is_empty() || !tb.rows.is_empty())
                {
                    blocks.push(Block::Table {
                        headers: tb.headers,
                        rows: tb.rows,
                    });
                }
            }
            Event::Start(Tag::TableHead) => {
                if let Some(tb) = &mut table {
                    tb.in_head = true;
                }
            }
            Event::End(TagEnd::TableHead) => {
                if let Some(tb) = &mut table {
                    tb.in_head = false;
                }
            }
            Event::Start(Tag::TableRow) => {
                if let Some(tb) = &mut table {
                    tb.current_row.clear();
                }
            }
            Event::End(TagEnd::TableRow) => {
                if let Some(tb) = &mut table {
                    let row = std::mem::take(&mut tb.current_row);
                    if !row.is_empty() {
                        tb.rows.push(row);
                    }
                }
            }
            Event::Start(Tag::TableCell) => {
                if let Some(tb) = &mut table {
                    tb.current_cell.clear();
                    tb.in_cell = true;
                }
            }
            Event::End(TagEnd::TableCell) => {
                if let Some(tb) = &mut table {
                    tb.in_cell = false;
                    let cell = std::mem::take(&mut tb.current_cell);
                    if tb.in_head {
                        tb.headers.push(cell);
                    } else {
                        tb.current_row.push(cell);
                    }
                }
            }
            Event::Start(Tag::Strong) => style.bold = true,
            Event::End(TagEnd::Strong) => style.bold = false,
            Event::Start(Tag::Emphasis) => style.italic = true,
            Event::End(TagEnd::Emphasis) => style.italic = false,
            Event::Start(Tag::Strikethrough) => style.strike = true,
            Event::End(TagEnd::Strikethrough) => style.strike = false,
            Event::Start(Tag::Link { dest_url, .. }) => {
                style.link = sanitize_link_url(&dest_url);
            }
            Event::End(TagEnd::Link) => style.link = None,
            Event::Rule => {
                flush_pending_item(&mut blocks, &mut spans, &mut item_pending);
                blocks.push(Block::Rule);
            }
            Event::SoftBreak => {
                if in_code_block {
                    code_buf.push('\n');
                } else if let Some(tb) = &mut table
                    && tb.in_cell
                {
                    push_span(&mut tb.current_cell, " ", &style, false);
                } else {
                    push_span(&mut spans, " ", &style, false);
                }
            }
            Event::HardBreak => {
                if in_code_block {
                    code_buf.push('\n');
                } else if let Some(tb) = &mut table
                    && tb.in_cell
                {
                    push_span(&mut tb.current_cell, "\n", &style, false);
                } else {
                    push_span(&mut spans, "\n", &style, false);
                }
            }
            Event::Text(text) => {
                if in_code_block {
                    code_buf.push_str(&text);
                } else if let Some(tb) = &mut table
                    && tb.in_cell
                {
                    push_span(&mut tb.current_cell, &text, &style, false);
                } else {
                    push_span(&mut spans, &text, &style, false);
                }
            }
            Event::Code(text) => {
                if let Some(tb) = &mut table
                    && tb.in_cell
                {
                    push_span(&mut tb.current_cell, &text, &style, true);
                } else {
                    push_span(&mut spans, &text, &style, true);
                }
            }
            _ => {}
        }
    }

    flush_pending_item(&mut blocks, &mut spans, &mut item_pending);
    if !is_blank(&spans) {
        blocks.push(Block::Paragraph(spans));
    }
    blocks
}

fn is_blank(spans: &[Span]) -> bool {
    spans.iter().all(|s| s.text.trim().is_empty())
}

/// Parsed release notes.
#[derive(Clone)]
pub(crate) struct Notes(Arc<[Block]>);

/// Parses notes once for all the frames that show them.
#[derive(Default)]
struct Reader;

impl ComputerMut<&str, Notes> for Reader {
    fn compute(&mut self, notes: &str) -> Notes {
        Notes(parse_blocks(notes).into())
    }
}

/// Reads published Markdown release notes, unless there is nothing visible in them.
pub(crate) fn read(ctx: &Context, notes: &str) -> Option<Notes> {
    let notes = ctx.memory_mut(|memory| {
        let cache = memory.caches.cache::<FrameCache<Notes, Reader>>();
        cache.get(notes)
    });
    (!notes.0.is_empty()).then_some(notes)
}

/// Renders release notes with clear hierarchy, nested lists, tables and callouts.
pub(crate) fn show(ui: &mut Ui, Notes(blocks): &Notes, tokens: &DesignTokens) {
    let body_color = blend(tokens.text_primary, tokens.text_muted, 0.22);
    let line_height = (tokens.font_body * 1.55).round();

    ui.vertical(|ui| {
        ui.spacing_mut().item_spacing.y = 0.0;
        for (idx, block) in blocks.iter().enumerate() {
            let prev = idx.checked_sub(1).and_then(|i| blocks.get(i));
            if let Some(prev) = prev {
                let gap = spacing_between(prev, block);
                if gap > 0.0 {
                    ui.add_space(gap);
                }
            }

            match block {
                Block::Heading { level, spans } => {
                    let size = match level {
                        HeadingLevel::H1 => tokens.font_body + 3.5,
                        HeadingLevel::H2 => tokens.font_body + 1.5,
                        _ => tokens.font_body + 0.5,
                    };
                    render_spans(
                        ui,
                        spans,
                        size,
                        tokens.text_primary,
                        tokens.text_primary,
                        tokens,
                        Some((size * 1.35).round()),
                    );
                }
                Block::Paragraph(spans) => {
                    render_spans(
                        ui,
                        spans,
                        tokens.font_body,
                        body_color,
                        tokens.text_primary,
                        tokens,
                        Some(line_height),
                    );
                }
                Block::ListItem {
                    depth,
                    ordered,
                    spans,
                } => {
                    let indent = (*depth as f32) * 16.0;
                    let (marker, marker_color) = match ordered {
                        Some(n) => (format!("{n}."), tokens.text_muted),
                        None if *depth == 0 => ("•".to_owned(), tokens.accent),
                        None => ("◦".to_owned(), tokens.text_muted),
                    };
                    ui.horizontal_top(|ui| {
                        ui.spacing_mut().item_spacing.x = 6.0;
                        if indent > 0.0 {
                            ui.add_space(indent);
                        }
                        let marker_width = if ordered.is_some() { 18.0 } else { 10.0 };
                        ui.add_sized(
                            [marker_width, line_height],
                            Label::new(
                                RichText::new(marker)
                                    .size(tokens.font_body)
                                    .color(marker_color),
                            ),
                        );
                        render_spans(
                            ui,
                            spans,
                            tokens.font_body,
                            body_color,
                            tokens.text_primary,
                            tokens,
                            Some(line_height),
                        );
                    });
                }
                Block::Quote(spans) => {
                    render_quote(ui, spans, body_color, line_height, tokens);
                }
                Block::Code(code) => {
                    Frame::new()
                        .fill(tokens.bg_canvas)
                        .stroke(Stroke::new(1.0_f32, tokens.border))
                        .corner_radius(CornerRadius::same(tokens.radius_sm as u8))
                        .inner_margin(Margin::symmetric(10, 8))
                        .show(ui, |ui| {
                            ui.set_width((ui.available_width()).max(0.0));
                            ui.add(
                                Label::new(
                                    RichText::new(code)
                                        .font(FontId::monospace(tokens.font_mono))
                                        .color(tokens.text_primary),
                                )
                                .wrap()
                                .selectable(true),
                            );
                        });
                }
                Block::Table { headers, rows } => {
                    render_table(ui, idx, headers, rows, body_color, line_height, tokens);
                }
                Block::Rule => {
                    row_divider(ui, tokens);
                }
            }
        }
    });
}

fn spacing_between(prev: &Block, next: &Block) -> f32 {
    match (prev, next) {
        (_, Block::Heading { level, .. }) => match level {
            HeadingLevel::H1 | HeadingLevel::H2 => 14.0,
            _ => 10.0,
        },
        (Block::Heading { .. }, _) => 5.0,
        (
            Block::ListItem { depth: d1, .. },
            Block::ListItem {
                depth: d2, spans, ..
            },
        ) => {
            if *d2 == 0 && *d1 > 0 {
                // Visual break between top-level feature groups.
                9.0
            } else if *d2 == 0 && spans.first().is_some_and(|s| s.bold) {
                7.0
            } else {
                3.0
            }
        }
        (Block::Quote(_), Block::Quote(_)) => 4.0,
        (_, Block::Table { .. } | Block::Quote(_) | Block::Code(_))
        | (Block::Table { .. } | Block::Quote(_) | Block::Code(_), _) => 9.0,
        _ => 7.0,
    }
}

fn render_quote(
    ui: &mut Ui,
    spans: &[Span],
    body_color: Color32,
    line_height: f32,
    tokens: &DesignTokens,
) {
    let resp = Frame::new()
        .fill(tokens.bg_elevated)
        .corner_radius(CornerRadius::same(tokens.radius_sm as u8))
        .inner_margin(Margin {
            left: 13,
            right: 10,
            top: 8,
            bottom: 8,
        })
        .show(ui, |ui| {
            ui.set_width(ui.available_width().max(0.0));
            render_spans(
                ui,
                spans,
                (tokens.font_body - 0.5).max(11.0),
                body_color,
                tokens.text_primary,
                tokens,
                Some(line_height),
            );
        });
    let bar = Rect::from_min_max(
        resp.response.rect.left_top(),
        pos2(resp.response.rect.left() + 3.0, resp.response.rect.bottom()),
    );
    ui.painter()
        .rect_filled(bar, CornerRadius::same(2), tokens.accent);
}

fn render_table(
    ui: &mut Ui,
    table_index: usize,
    headers: &[Vec<Span>],
    rows: &[Vec<Vec<Span>>],
    body_color: Color32,
    line_height: f32,
    tokens: &DesignTokens,
) {
    let col_count = headers
        .len()
        .max(rows.iter().map(Vec::len).max().unwrap_or(0))
        .max(1);
    Frame::new()
        .fill(tokens.bg_canvas)
        .stroke(Stroke::new(1.0_f32, tokens.border))
        .corner_radius(CornerRadius::same(tokens.radius_sm as u8))
        .inner_margin(Margin::symmetric(10, 8))
        .show(ui, |ui| {
            let avail = ui.available_width().max(120.0);
            ui.set_width(avail);
            let spacing_x = 14.0;
            let usable = (avail - spacing_x * (col_count.saturating_sub(1) as f32)).max(80.0);
            let col_widths: Vec<f32> = if col_count == 2 {
                let first = (usable * 0.30).clamp(96.0, 170.0);
                vec![first, (usable - first).max(80.0)]
            } else {
                vec![(usable / col_count as f32).max(60.0); col_count]
            };

            Grid::new(("release_notes_table", table_index))
                .num_columns(col_count)
                .striped(true)
                .spacing([spacing_x, 6.0])
                .show(ui, |ui| {
                    if !headers.is_empty() {
                        for (c, cell) in headers.iter().enumerate() {
                            let width = col_widths.get(c).copied().unwrap_or(100.0);
                            ui.scope(|ui| {
                                ui.set_width(width);
                                render_spans(
                                    ui,
                                    cell,
                                    tokens.font_body,
                                    tokens.text_primary,
                                    tokens.text_primary,
                                    tokens,
                                    Some(line_height),
                                );
                            });
                        }
                        ui.end_row();
                    }
                    for row in rows {
                        for c in 0..col_count {
                            let width = col_widths.get(c).copied().unwrap_or(100.0);
                            let cell = row.get(c).map(Vec::as_slice).unwrap_or(&[]);
                            let color = if c == 0 {
                                tokens.text_primary
                            } else {
                                body_color
                            };
                            ui.scope(|ui| {
                                ui.set_width(width);
                                render_spans(
                                    ui,
                                    cell,
                                    tokens.font_body,
                                    color,
                                    tokens.text_primary,
                                    tokens,
                                    Some(line_height),
                                );
                            });
                        }
                        ui.end_row();
                    }
                });
        });
}

fn render_spans(
    ui: &mut Ui,
    spans: &[Span],
    font_size: f32,
    normal_color: Color32,
    strong_color: Color32,
    tokens: &DesignTokens,
    line_height: Option<f32>,
) {
    if !spans.iter().any(|s| s.link.is_some()) {
        let job = build_inline_job(
            spans,
            font_size,
            normal_color,
            strong_color,
            tokens,
            line_height,
        );
        ui.add(Label::new(job).wrap().selectable(true));
        return;
    }

    ui.horizontal_wrapped(|ui| {
        ui.spacing_mut().item_spacing.x = 0.0;
        ui.spacing_mut().item_spacing.y = 2.0;
        let mut idx = 0;
        while idx < spans.len() {
            if let Some(url) = &spans[idx].link {
                let mut end = idx + 1;
                while end < spans.len() && spans[end].link.as_deref() == Some(url.as_str()) {
                    end += 1;
                }
                let job = build_link_job(&spans[idx..end], font_size, tokens, line_height);
                let resp = ui
                    .add(Label::new(job).wrap().sense(Sense::click()))
                    .on_hover_cursor(CursorIcon::PointingHand)
                    .on_hover_text(url);
                if resp.clicked() {
                    ui.ctx().open_url(OpenUrl::new_tab(url));
                }
                idx = end;
            } else {
                let mut end = idx + 1;
                while end < spans.len() && spans[end].link.is_none() {
                    end += 1;
                }
                let job = build_inline_job(
                    &spans[idx..end],
                    font_size,
                    normal_color,
                    strong_color,
                    tokens,
                    line_height,
                );
                ui.add(Label::new(job).wrap().selectable(true));
                idx = end;
            }
        }
    });
}

fn build_link_job(
    spans: &[Span],
    font_size: f32,
    tokens: &DesignTokens,
    line_height: Option<f32>,
) -> LayoutJob {
    let mut job = LayoutJob::default();
    let code_size = (font_size - 0.5).max(11.0);
    for span in spans {
        let fmt = TextFormat {
            font_id: if span.code {
                FontId::monospace(code_size)
            } else {
                FontId::proportional(font_size)
            },
            color: tokens.accent,
            background: if span.code {
                tokens.bg_elevated
            } else {
                Color32::TRANSPARENT
            },
            italics: span.italic,
            underline: Stroke::new(1.0_f32, tokens.accent),
            line_height,
            ..Default::default()
        };
        if span.code {
            job.append(&format!(" {} ", span.text), 0.0, fmt);
        } else {
            job.append(&span.text, 0.0, fmt);
        }
    }
    job
}

fn build_inline_job(
    spans: &[Span],
    font_size: f32,
    normal_color: Color32,
    strong_color: Color32,
    tokens: &DesignTokens,
    line_height: Option<f32>,
) -> LayoutJob {
    let mut job = LayoutJob::default();
    let code_size = (font_size - 0.5).max(11.0);
    for span in spans {
        let mut fmt = if span.code {
            TextFormat {
                font_id: FontId::monospace(code_size),
                color: tokens.accent,
                background: tokens.bg_elevated,
                line_height,
                ..Default::default()
            }
        } else {
            TextFormat {
                font_id: FontId::proportional(font_size),
                color: if span.bold {
                    strong_color
                } else {
                    normal_color
                },
                italics: span.italic,
                strikethrough: if span.strike {
                    Stroke::new(1.0_f32, normal_color)
                } else {
                    Stroke::NONE
                },
                line_height,
                ..Default::default()
            }
        };
        if span.code {
            // Small padding spaces make inline code badges visually distinct without extra widgets.
            fmt.background = tokens.bg_elevated;
            job.append(&format!(" {} ", span.text), 0.0, fmt);
        } else {
            job.append(&span.text, 0.0, fmt);
        }
    }
    job
}

fn blend(a: Color32, b: Color32, t: f32) -> Color32 {
    let lerp = |x: u8, y: u8| ((x as f32) * (1.0 - t) + (y as f32) * t).round() as u8;
    Color32::from_rgba_unmultiplied(
        lerp(a.r(), b.r()),
        lerp(a.g(), b.g()),
        lerp(a.b(), b.b()),
        a.a(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn plain_text(spans: &[Span]) -> String {
        spans.iter().map(|s| s.text.as_str()).collect()
    }

    #[test]
    fn nested_lists_split_parent_and_child_items() {
        let md = "- **Group A**\n  - Child one with `code`\n  - Child two\n- **Group B**\n  - Child three\n";
        let blocks = parse_blocks(md);
        assert_eq!(blocks.len(), 5);
        assert!(matches!(
            &blocks[0],
            Block::ListItem { depth: 0, spans, .. } if plain_text(spans) == "Group A" && spans[0].bold
        ));
        assert!(matches!(
            &blocks[1],
            Block::ListItem { depth: 1, spans, .. }
                if plain_text(spans) == "Child one with code" && spans.iter().any(|s| s.code && s.text == "code")
        ));
        assert!(matches!(
            &blocks[3],
            Block::ListItem { depth: 0, spans, .. } if plain_text(spans) == "Group B"
        ));
    }

    #[test]
    fn tables_and_blockquotes_parse_into_structured_blocks() {
        let md = "| Platform | Install |\n| --- | --- |\n| Windows | Setup EXE |\n| macOS | DMG |\n\n> **Note**: unsigned build.\n";
        let blocks = parse_blocks(md);
        assert_eq!(blocks.len(), 2);
        let Block::Table { headers, rows } = &blocks[0] else {
            panic!("expected table block, got {:?}", blocks[0]);
        };
        assert_eq!(headers.len(), 2);
        assert_eq!(plain_text(&headers[0]), "Platform");
        assert_eq!(rows.len(), 2);
        assert_eq!(plain_text(&rows[1][1]), "DMG");
        assert!(matches!(
            &blocks[1],
            Block::Quote(spans) if plain_text(spans) == "Note: unsigned build."
        ));
    }

    #[test]
    fn http_links_are_preserved_and_non_http_schemes_are_stripped() {
        let md =
            "- [Release details](https://example.invalid/path) and [bad](javascript:alert(1)).";
        let blocks = parse_blocks(md);
        assert_eq!(blocks.len(), 1);
        let Block::ListItem { spans, .. } = &blocks[0] else {
            panic!("expected list item");
        };
        let text = plain_text(spans);
        assert_eq!(text, "Release details and bad.");
        assert!(!text.contains("example.invalid"));
        assert!(spans.iter().any(|s| {
            s.text == "Release details" && s.link.as_deref() == Some("https://example.invalid/path")
        }));
        assert!(
            spans
                .iter()
                .any(|s| s.text.contains("bad") && s.link.is_none())
        );
    }
}
