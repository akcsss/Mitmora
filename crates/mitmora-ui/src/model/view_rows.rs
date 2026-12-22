//! How rendered bodies are laid out on screen.

use std::ops::Range;

use mitmora_runtime::{ContentTokenKind, ContentViewOutput};

/// Longest row, in bytes. Laying out text takes time in proportion to its length, visible or
/// not, and minified JavaScript and JSON come in lines of megabytes.
const MAX_ROW: usize = 512;

/// A rendered body with the rows it takes on screen.
#[derive(Debug, Clone)]
pub struct RenderedBody {
    /// The content view that was used.
    pub view_id: String,
    /// What it rendered.
    pub view: ContentViewOutput,
    /// Where each row starts: a line, and a byte offset in its text. Empty while every line
    /// fits into one row.
    long: Vec<(usize, usize)>,
}

impl RenderedBody {
    /// Lays out the output of the view `view_id`.
    pub fn new(view_id: String, view: ContentViewOutput) -> Self {
        let length = |line: usize| -> usize {
            let spans = &view.lines[line].spans;
            spans.iter().map(|span| span.text.len()).sum()
        };
        let mut long = Vec::new();
        if (0..view.lines.len()).any(|line| length(line) > MAX_ROW) {
            for (index, line) in view.lines.iter().enumerate() {
                long.push((index, 0));
                let (mut start, mut at) = (0, 0);
                for span in &line.spans {
                    let end = at + span.text.len();
                    while end - start > MAX_ROW {
                        // Rows end between characters, and at the latest where the span does.
                        let cut = (start + MAX_ROW).max(at) - at;
                        start = at + span.text.floor_char_boundary(cut);
                        long.push((index, start));
                    }
                    at = end;
                }
            }
        }
        Self {
            view_id,
            view,
            long,
        }
    }

    /// Number of rows.
    pub(crate) fn row_count(&self) -> usize {
        if self.long.is_empty() {
            self.view.lines.len()
        } else {
            self.long.len()
        }
    }

    /// The line a row belongs to, and whether it is the first row of that line.
    pub(crate) fn line_of(&self, row: usize) -> (usize, bool) {
        self.long
            .get(row)
            .map_or((row, true), |&(line, start)| (line, start == 0))
    }

    /// The rows of a line.
    pub(crate) fn rows_of(&self, line: usize) -> Range<usize> {
        if self.long.is_empty() {
            return line..line + 1;
        }
        let first = self.long.partition_point(|&(other, _)| other < line);
        let count = self.long[first..].partition_point(|&(other, _)| other == line);
        first..first + count
    }

    /// The row that shows byte `column` of a line.
    pub(crate) fn row_at(&self, line: usize, column: usize) -> usize {
        let rows = self.rows_of(line);
        let starts = self.long.get(rows.clone()).unwrap_or_default();
        let passed = starts.partition_point(|&(_, start)| start <= column);
        rows.start + passed.saturating_sub(1)
    }

    /// The highlighted text of a row.
    pub(crate) fn spans(&self, row: usize) -> impl Iterator<Item = (ContentTokenKind, &str)> {
        let (line, start) = self.long.get(row).copied().unwrap_or((row, 0));
        let end = match self.long.get(row + 1) {
            Some(&(next, end)) if next == line => end,
            _ => usize::MAX,
        };
        let mut at = 0;
        self.view.lines[line].spans.iter().filter_map(move |span| {
            let length = span.text.len();
            let shown = start.saturating_sub(at).min(length)..end.saturating_sub(at).min(length);
            at += length;
            (!shown.is_empty()).then(|| (span.kind, &span.text[shown]))
        })
    }
}

#[cfg(test)]
mod tests {
    use mitmora_runtime::{ContentLine, ContentSpan};

    use super::*;

    fn body(lines: &[&[&str]]) -> RenderedBody {
        let lines = lines.iter().map(|spans| {
            let spans = spans.iter().enumerate().map(|(index, text)| {
                let kind = [ContentTokenKind::Key, ContentTokenKind::String][index % 2];
                ContentSpan::new(kind, *text)
            });
            ContentLine::new(spans.collect())
        });
        let view = ContentViewOutput::new("test", lines.collect());
        RenderedBody::new("test".into(), view)
    }

    fn text(body: &RenderedBody, row: usize) -> String {
        body.spans(row).map(|(_, text)| text).collect()
    }

    #[test]
    fn short_lines_are_rows() {
        let body = body(&[&["a", "b"], &[], &["c"]]);
        assert_eq!(body.row_count(), 3);
        assert_eq!(text(&body, 0), "ab");
        assert_eq!(text(&body, 1), "");
        assert_eq!(body.line_of(2), (2, true));
        assert_eq!(body.row_at(1, 99), 1);
    }

    #[test]
    fn long_lines_take_several_rows_between_characters() {
        let (first, second) = ("k".repeat(500), "中".repeat(1000));
        let body = body(&[&["short"], &[&first, &second, "end"], &["last"]]);
        let rows = body.rows_of(1);
        let lines: Vec<String> = rows.clone().map(|row| text(&body, row)).collect();
        assert_eq!(lines.concat(), format!("{first}{second}end"));
        assert!(
            lines
                .iter()
                .all(|row| !row.is_empty() && row.len() <= MAX_ROW)
        );
        assert_eq!(rows.start, 1);
        assert_eq!(body.row_count(), rows.end + 1);
        assert_eq!(text(&body, rows.end), "last");
        assert_eq!(body.line_of(1), (1, true));
        assert_eq!(body.line_of(2), (1, false));
        // The second row holds the end of the first span and the start of the second.
        assert_eq!(body.spans(1).count(), 2);

        assert_eq!(body.row_at(1, 0), 1);
        let column = first.len() + second.len();
        assert!(text(&body, body.row_at(1, column)).ends_with("end"));
        assert_eq!(body.row_at(2, 0), rows.end);
    }
}
