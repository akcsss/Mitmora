//! Collapsible ranges over formatted rows, independent for each message side.

use std::collections::BTreeSet;

use mitmora_runtime::ContentViewOutput;

use super::view_rows::RenderedBody;

#[derive(Default)]
pub(crate) struct Outline {
    /// Lines whose contents are hidden.
    folded: BTreeSet<usize>,
    /// The rows on screen.
    visible: Vec<usize>,
}

impl Outline {
    pub(crate) fn is_folded(&self, line: usize) -> bool {
        self.folded.contains(&line)
    }

    pub(crate) fn toggle(&mut self, line: usize) {
        if !self.folded.remove(&line) {
            self.folded.insert(line);
        }
        self.visible.clear();
    }

    pub(crate) fn set_all(&mut self, view: &ContentViewOutput, folded: bool) {
        self.folded.clear();
        if folded {
            self.folded
                .extend(view.source_rows.iter().enumerate().filter_map(|(i, row)| {
                    row.end
                        .filter(|&end| end < view.source_rows.len())
                        .map(|_| i)
                }));
        }
        self.visible.clear();
    }

    /// Unfolds the line at a source offset and returns where it is among the visible rows. Uses
    /// original offsets so repeated keys, escaped strings and minified input work.
    pub(crate) fn reveal(&mut self, body: &RenderedBody, offset: usize) -> usize {
        let view = &body.view;
        let target = view
            .source_rows
            .partition_point(|row| row.offset <= offset)
            .saturating_sub(1);
        self.folded.retain(|&i| {
            view.source_rows
                .get(i)
                .and_then(|row| row.end)
                .is_some_and(|end| i > target || end < target)
        });
        self.visible.clear();
        let row = body.rows_of(target).start;
        self.rows(body).partition_point(|&other| other < row)
    }

    pub(crate) fn invalidate(&mut self) {
        self.visible.clear();
    }

    pub(crate) fn rows(&mut self, body: &RenderedBody) -> &[usize] {
        if self.visible.is_empty() {
            let view = &body.view;
            let mut i = 0;
            while i < view.lines.len() {
                self.visible.extend(body.rows_of(i));
                let end = view
                    .source_rows
                    .get(i)
                    .and_then(|row| row.end)
                    .filter(|&end| end < view.source_rows.len() && self.folded.contains(&i));
                i = end.unwrap_or(i) + 1;
            }
        }
        &self.visible
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use mitmora_runtime::{FlowService, Runtime, RuntimeConfig};

    #[test]
    fn search_unfolds_only_the_matching_path_even_for_duplicate_keys() {
        let raw = r#"{"a":[1,2],"a":{"escaped":"\u0041","inner":[{"value":"here"}]}}"#;
        let runtime = Runtime::build(RuntimeConfig::default()).unwrap();
        let (id, view) = runtime
            .render_content(Some("json"), raw.as_bytes(), None, None)
            .unwrap();
        let body = RenderedBody::new(id, view);
        let mut tree = Outline::default();
        tree.set_all(&body.view, true);
        assert_eq!(tree.rows(&body), &[0]);
        let visible = tree.reveal(&body, raw.find("here").unwrap());
        let source = tree.rows(&body)[visible];
        assert!(body.view.lines[source].text().contains("here"));
        assert!(tree.is_folded(1));
        tree.toggle(1);
        assert_eq!(tree.rows(&body).len(), body.view.lines.len());
        tree.set_all(&body.view, false);
        assert_eq!(tree.rows(&body).len(), body.view.lines.len());
    }

    #[test]
    fn a_long_string_takes_several_rows_and_folds_with_its_parent() {
        let raw = format!(r#"{{"long":["{}","x"],"last":1}}"#, "a".repeat(5000));
        let runtime = Runtime::build(RuntimeConfig::default()).unwrap();
        let (id, view) = runtime
            .render_content(Some("json"), raw.as_bytes(), None, None)
            .unwrap();
        let body = RenderedBody::new(id, view);
        let mut tree = Outline::default();
        let rows = tree.rows(&body).len();
        assert_eq!(rows, body.row_count());
        assert!(rows > body.view.lines.len());
        let last = tree.reveal(&body, raw.find("last").unwrap());
        assert_eq!(last, rows - 2);
        tree.toggle(1);
        let visible = tree.rows(&body).to_vec();
        let texts = visible.iter().map(|&row| {
            let (line, first) = body.line_of(row);
            assert!(first);
            body.view.lines[line].text()
        });
        assert_eq!(
            texts.collect::<Vec<_>>(),
            ["{", "  \"long\": [", "  \"last\": 1", "}"]
        );
    }
}
