//! Collapsible ranges over formatted rows, independent for each message side.

use std::collections::BTreeSet;

use mitmora_runtime::ContentViewOutput;

#[derive(Default)]
pub(crate) struct Outline {
    folded: BTreeSet<usize>,
    visible: Vec<usize>,
}

impl Outline {
    pub(crate) fn is_folded(&self, row: usize) -> bool {
        self.folded.contains(&row)
    }

    pub(crate) fn toggle(&mut self, row: usize) {
        if !self.folded.remove(&row) {
            self.folded.insert(row);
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

    /// Uses original offsets so repeated keys, escaped strings and minified input work.
    pub(crate) fn reveal(&mut self, view: &ContentViewOutput, offset: usize) -> usize {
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
        self.rows(view).partition_point(|&i| i < target)
    }

    pub(crate) fn invalidate(&mut self) {
        self.visible.clear();
    }

    pub(crate) fn rows(&mut self, view: &ContentViewOutput) -> &[usize] {
        if self.visible.is_empty() {
            let mut i = 0;
            while i < view.lines.len() {
                self.visible.push(i);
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
        let (_, view) = runtime
            .render_content(Some("json"), raw.as_bytes(), None, None)
            .unwrap();
        let mut tree = Outline::default();
        tree.set_all(&view, true);
        assert_eq!(tree.rows(&view), &[0]);
        let visible = tree.reveal(&view, raw.find("here").unwrap());
        let source = tree.rows(&view)[visible];
        assert!(view.lines[source].text().contains("here"));
        assert!(tree.is_folded(1));
        tree.toggle(1);
        assert_eq!(tree.rows(&view).len(), view.lines.len());
        tree.set_all(&view, false);
        assert_eq!(tree.rows(&view).len(), view.lines.len());
    }
}
