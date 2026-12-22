//! Collecting the lines of a view within the limit all views share.

use crate::{Line, MAX_RENDER_LINES};

/// The rendered lines of a view.
///
/// Views expand their input many times over, so they stop as soon as this
/// [is full](Self::is_full) instead of producing lines nobody sees. One line past the limit is
/// taken, which tells that there would have been more.
#[derive(Debug, Default)]
pub(crate) struct Lines(Vec<Line>);

impl Lines {
    /// Whether no further line is taken.
    pub(crate) fn is_full(&self) -> bool {
        self.0.len() > MAX_RENDER_LINES
    }

    /// Adds a line unless the limit is reached.
    pub(crate) fn push(&mut self, line: Line) {
        if !self.is_full() {
            self.0.push(line);
        }
    }

    pub(crate) fn into_vec(self) -> Vec<Line> {
        self.0
    }
}

impl FromIterator<Line> for Lines {
    fn from_iter<I: IntoIterator<Item = Line>>(lines: I) -> Self {
        Self(lines.into_iter().take(MAX_RENDER_LINES + 1).collect())
    }
}
