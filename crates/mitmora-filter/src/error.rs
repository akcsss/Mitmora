//! Syntax errors, with the position the interface points at (FR-VIEW-005).

/// Why an expression could not be parsed, and where.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[error("{kind} (at character {})", .column + 1)]
pub struct ParseError {
    /// Byte offset of the problem in the expression.
    pub offset: usize,
    /// The same position in characters, for pointing at it.
    pub column: usize,
    /// What is wrong; interfaces translate this.
    pub kind: ErrorKind,
}

impl ParseError {
    pub(crate) fn new(text: &str, offset: usize, kind: ErrorKind) -> Self {
        let offset = offset.min(text.len());
        let column = text
            .get(..offset)
            .map_or(offset, |before| before.chars().count());
        Self {
            offset,
            column,
            kind,
        }
    }
}

/// The kinds of syntax error.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum ErrorKind {
    /// Nothing but whitespace.
    #[error("the filter is empty")]
    Empty,
    /// `~name` is not a filter.
    #[error("unknown filter `~{0}`")]
    UnknownFilter(String),
    /// A filter that takes a value has none.
    #[error("`~{0}` needs a value")]
    MissingValue(&'static str),
    /// `~c` was given something other than digits.
    #[error("`~c` needs a status code")]
    InvalidStatusCode,
    /// The regular expression does not compile.
    #[error("invalid regular expression: {0}")]
    InvalidRegex(String),
    /// A quoted value has no closing quote on the same line.
    #[error("unclosed quote")]
    UnclosedQuote,
    /// A `(` has no matching `)`.
    #[error("unclosed parenthesis")]
    UnclosedParenthesis,
    /// A filter, value or `(` was expected here.
    #[error("expected a filter")]
    ExpectedFilter,
    /// Something follows a complete expression that cannot continue it, like a stray `)`.
    #[error("unexpected `{0}`")]
    Unexpected(char),
    /// Parentheses or `!` nest deeper than [`MAX_DEPTH`](crate::MAX_DEPTH).
    #[error("the filter nests too deeply")]
    TooDeep,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn positions_count_characters() {
        let error = ParseError::new("~d 中文 ~x", 10, ErrorKind::UnknownFilter("x".into()));
        assert_eq!((error.offset, error.column), (10, 6));
        assert_eq!(error.to_string(), "unknown filter `~x` (at character 7)");
    }
}
