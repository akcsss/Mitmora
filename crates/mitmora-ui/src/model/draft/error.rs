//! Structured validation errors for HTTP draft and template editing.

use std::fmt;

use crate::i18n::I18n;

/// Validation error produced while editing, parsing or expanding an HTTP draft.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DraftError {
    /// Request method is not a valid HTTP token.
    InvalidMethod,
    /// Request URL is empty or contains whitespace.
    InvalidUrl,
    /// HTTP status code is outside `100..=599`.
    InvalidStatusCode,
    /// A header line is missing a `:` separator (1-based line number).
    HeaderMissingColon(usize),
    /// A header name or value contains invalid bytes (1-based line number).
    InvalidHeader(usize),
    /// Attempted to replace a locked / read-only body.
    ReadOnlyReplace,
    /// Attempted to edit or extract bytes from a locked / read-only body.
    ReadOnlyEdit,
    /// Hex editor encountered an invalid character (1-based byte offset in text).
    InvalidHexDigit(usize),
    /// Hex editor ended with a lone nibble.
    IncompleteHexByte,
    /// Hex body cannot be losslessly converted to UTF-8 text.
    NotUtf8,
    /// Decoded body exceeds [`super::MAX_EDIT_BYTES`].
    BodyTooLarge,
    /// Multipart body does not contain 1–256 parseable parts.
    MultipartRange,
    /// A multipart part header block is not valid UTF-8.
    NonUtf8MimeHeaders,
    /// Multipart part count changed while editing headers.
    MultipartBoundaryChanged,
    /// A multipart header editor contains an unexpected blank line.
    BlankLineInMimeHeaders,
    /// Raw HTTP editing requires a complete, unlocked message with an HTTP version.
    RawRequiresCompleteMessage,
    /// Raw HTTP start line is malformed.
    InvalidStartLine,
    /// Raw HTTP edit attempted to change the transport HTTP version.
    HttpVersionLocked,
    /// Relative target in raw request cannot be resolved without an existing origin.
    MissingRequestOrigin,
    /// Raw HTTP buffer is missing the blank line separating headers and body.
    MissingBlankLine,
    /// Template name is blank.
    EmptyTemplateName,
    /// Template exceeds the 128 KiB limit.
    TemplateTooLarge,
    /// Variable binding line is not `name=value`.
    InvalidVariableLine,
    /// Variable name is empty, reserved (`timestamp` / `timestamp_ms`), or repeated.
    InvalidOrRepeatedVariable(String),
    /// `{{` without a matching `}}`.
    UnclosedVariable,
    /// Referenced variable is not defined.
    UnknownVariable(String),
    /// Expanded template output exceeds [`super::MAX_EDIT_BYTES`].
    ExpandedTemplateTooLarge,
}

impl DraftError {
    /// Formats the error using the active UI language pack.
    pub fn localize(&self, i18n: &I18n) -> String {
        match self {
            Self::InvalidMethod => i18n.t("edit-err-invalid-method"),
            Self::InvalidUrl => i18n.t("edit-err-invalid-url"),
            Self::InvalidStatusCode => i18n.t("edit-err-invalid-status"),
            Self::HeaderMissingColon(line) => {
                i18n.t_with("edit-err-header-format", &[("line", *line as i64)])
            }
            Self::InvalidHeader(line) => {
                i18n.t_with("edit-err-header-invalid", &[("line", *line as i64)])
            }
            Self::ReadOnlyReplace => i18n.t("edit-err-readonly-replace"),
            Self::ReadOnlyEdit => i18n.t("edit-err-readonly-edit"),
            Self::InvalidHexDigit(pos) => {
                i18n.t_with("edit-err-invalid-hex", &[("pos", *pos as i64)])
            }
            Self::IncompleteHexByte => i18n.t("edit-err-incomplete-hex"),
            Self::NotUtf8 => i18n.t("edit-err-not-utf8"),
            Self::BodyTooLarge => i18n.t("edit-err-body-limit"),
            Self::MultipartRange => i18n.t("edit-err-multipart-range"),
            Self::NonUtf8MimeHeaders => i18n.t("edit-err-mime-utf8"),
            Self::MultipartBoundaryChanged => i18n.t("edit-err-multipart-boundary"),
            Self::BlankLineInMimeHeaders => i18n.t("edit-err-mime-blank-line"),
            Self::RawRequiresCompleteMessage => i18n.t("edit-err-raw-incomplete"),
            Self::InvalidStartLine => i18n.t("edit-err-start-line"),
            Self::HttpVersionLocked => i18n.t("edit-err-http-version"),
            Self::MissingRequestOrigin => i18n.t("edit-err-missing-origin"),
            Self::MissingBlankLine => i18n.t("edit-err-missing-blank-line"),
            Self::EmptyTemplateName => i18n.t("edit-err-template-name"),
            Self::TemplateTooLarge => i18n.t("edit-err-template-limit"),
            Self::InvalidVariableLine => i18n.t("edit-err-var-format"),
            Self::InvalidOrRepeatedVariable(name) => {
                i18n.t_text("edit-err-var-duplicate", &[("name", name)])
            }
            Self::UnclosedVariable => i18n.t("edit-err-var-unclosed"),
            Self::UnknownVariable(name) => i18n.t_text("edit-err-var-unknown", &[("name", name)]),
            Self::ExpandedTemplateTooLarge => i18n.t("edit-err-template-expanded-limit"),
        }
    }
}

impl fmt::Display for DraftError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidMethod => f.write_str("Invalid HTTP method"),
            Self::InvalidUrl => f.write_str("Invalid request URL"),
            Self::InvalidStatusCode => f.write_str("HTTP status code must be between 100 and 599"),
            Self::HeaderMissingColon(line) => {
                write!(f, "Invalid header on line {line}: expected Name: Value")
            }
            Self::InvalidHeader(line) => write!(f, "Invalid header on line {line}"),
            Self::ReadOnlyReplace => f.write_str("Cannot replace a read-only body"),
            Self::ReadOnlyEdit => f.write_str("Cannot edit a read-only body"),
            Self::InvalidHexDigit(pos) => write!(f, "Invalid hex digit at byte {pos}"),
            Self::IncompleteHexByte => f.write_str("Incomplete hex byte"),
            Self::NotUtf8 => f.write_str("The body is not valid UTF-8"),
            Self::BodyTooLarge => f.write_str("Body exceeds the 4 MiB editor limit"),
            Self::MultipartRange => f.write_str("Expected a multipart upload with 1–256 parts"),
            Self::NonUtf8MimeHeaders => f.write_str("Cannot edit non-UTF-8 MIME headers"),
            Self::MultipartBoundaryChanged => f.write_str("Multipart boundary changed"),
            Self::BlankLineInMimeHeaders => f.write_str("Unexpected blank line in MIME headers"),
            Self::RawRequiresCompleteMessage => {
                f.write_str("A complete message is required for raw editing")
            }
            Self::InvalidStartLine => f.write_str("Invalid HTTP start line"),
            Self::HttpVersionLocked => f.write_str("The transport HTTP version cannot be changed"),
            Self::MissingRequestOrigin => f.write_str("Missing request origin"),
            Self::MissingBlankLine => {
                f.write_str("Separate the headers and body with a blank line")
            }
            Self::EmptyTemplateName => f.write_str("Enter a template name"),
            Self::TemplateTooLarge => f.write_str("Templates are limited to 128 KiB"),
            Self::InvalidVariableLine => f.write_str("Expected name=value"),
            Self::InvalidOrRepeatedVariable(name) => {
                write!(f, "Invalid or repeated variable {name}")
            }
            Self::UnclosedVariable => f.write_str("Unclosed variable"),
            Self::UnknownVariable(name) => write!(f, "Unknown variable {name}"),
            Self::ExpandedTemplateTooLarge => f.write_str("Expanded template exceeds 4 MiB"),
        }
    }
}

impl std::error::Error for DraftError {}
