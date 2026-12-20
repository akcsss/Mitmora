//! Body content views for Mitmora (layer L1).
//!
//! Turns raw (already content-decoded) bodies into structured, highlightable lines: JSON,
//! XML/HTML, URL-encoded forms, multipart forms, image metadata, JavaScript/CSS, schema-less
//! Protobuf, gRPC/gRPC-Web, MessagePack, hexadecimal dumps and raw UTF-8 text (FR-VIEW-004,
//! FR-PROTO-010).
//!
//! Evaluation of reusing `mitmproxy-contentviews` from `mitmproxy_rs`: that crate lives inside
//! the `mitmproxy_rs` git workspace (confined to `mitmora-capture` by ADR-0003), depends on
//! `anyhow` and the archived `serde_yaml`, and covers only hex/msgpack/protobuf/gRPC. Mitmora
//! therefore implements all built-in views directly in this pure L1 crate while porting
//! mitmproxy's detection priorities and wire decoding behaviour.
//!
//! See `docs/ARCHITECTURE.md` for the layering rules this crate follows.
#![forbid(unsafe_code)]
#![warn(missing_docs)]

mod form;
mod image;
mod json;
mod msgpack;
mod protobuf;
mod raw;
mod web;
mod xml;

use std::sync::Arc;

pub use form::{MultipartView, UrlEncodedView, multipart_header_ranges};
pub use image::ImageView;
pub use json::JsonView;
pub use msgpack::MsgPackView;
pub use protobuf::{GrpcView, ProtobufView};
pub use raw::{HexView, RawView};
pub use web::{CssView, JavaScriptView};
pub use xml::XmlHtmlView;

/// Error returned when a content view cannot decode or render the input.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    /// The bytes could not be parsed according to the chosen view.
    #[error("{0}")]
    Decode(String),
    /// No view with the given id is registered.
    #[error("unknown content view: {0}")]
    UnknownView(String),
}

/// Semantic syntax token kind; the UI maps each variant to theme colours.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TokenKind {
    /// Default body text or indentation.
    Plain,
    /// Object / map / header / field key.
    Key,
    /// String literal or field value.
    String,
    /// Numeric literal.
    Number,
    /// Boolean literal.
    Bool,
    /// Null / nil literal.
    Null,
    /// Braces, brackets, colons, commas, delimiters.
    Punctuation,
    /// XML/HTML tag name or CSS selector.
    Tag,
    /// XML/HTML attribute name.
    Attr,
    /// Comment or annotation.
    Comment,
    /// Language keyword.
    Keyword,
    /// Byte offset column in a hex dump.
    Offset,
    /// Hexadecimal bytes.
    Hex,
    /// Section heading (e.g. multipart part or gRPC frame header).
    Header,
    /// Inline diagnostic / error note.
    Error,
}

/// A highlighted segment of text inside a [`Line`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Span {
    /// Semantic token class.
    pub kind: TokenKind,
    /// UTF-8 text of the segment.
    pub text: String,
}

impl Span {
    /// Creates a new span.
    pub fn new(kind: TokenKind, text: impl Into<String>) -> Self {
        Self {
            kind,
            text: text.into(),
        }
    }
}

/// One rendered line composed of zero or more highlighted spans.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Line {
    /// Highlighted spans in display order.
    pub spans: Vec<Span>,
}

impl Line {
    /// Creates a line from spans.
    pub fn new(spans: Vec<Span>) -> Self {
        Self { spans }
    }

    /// Creates a line with a single plain-text span.
    pub fn plain(text: impl Into<String>) -> Self {
        let text = text.into();
        if text.is_empty() {
            Self { spans: Vec::new() }
        } else {
            Self {
                spans: vec![Span::new(TokenKind::Plain, text)],
            }
        }
    }

    /// Concatenates the text of every span on this line.
    pub fn text(&self) -> String {
        let mut out = String::new();
        for span in &self.spans {
            out.push_str(&span.text);
        }
        out
    }
}

/// Position of one formatted row in the decoded source.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SourceRow {
    /// Byte offset of the row's first token before reformatting.
    pub offset: usize,
    /// Index of the closing delimiter for a non-empty collapsible node.
    pub end: Option<usize>,
}

/// Structured output of a [`ContentView`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct View {
    /// Short human-readable description (e.g. `"JSON"`, `"Image (PNG)"`).
    pub description: String,
    /// Rendered lines.
    pub lines: Vec<Line>,
    /// Optional source mapping. Empty for renderers without a structured outline.
    pub source_rows: Vec<SourceRow>,
}

impl View {
    /// Creates a view.
    pub fn new(description: impl Into<String>, lines: Vec<Line>) -> Self {
        Self {
            description: description.into(),
            lines,
            source_rows: Vec::new(),
        }
    }

    /// Flattens all lines into plain newline-delimited text.
    pub fn to_plain_text(&self) -> String {
        self.lines
            .iter()
            .map(Line::text)
            .collect::<Vec<_>>()
            .join("\n")
    }
}

/// HTTP message metadata passed to [`ContentView`] implementations.
#[derive(Debug, Default, Clone, Copy)]
pub struct Metadata<'a> {
    /// Raw `Content-Type` header value, if present (may include parameters such as `boundary`).
    pub content_type: Option<&'a str>,
    /// Raw `grpc-encoding` header value, if present.
    pub grpc_encoding: Option<&'a str>,
}

impl<'a> Metadata<'a> {
    /// Creates metadata with only `Content-Type` set.
    pub fn with_content_type(content_type: &'a str) -> Self {
        Self {
            content_type: Some(content_type),
            grpc_encoding: None,
        }
    }

    /// The lowercased media type (`type/subtype`) without parameters.
    pub fn media_type(&self) -> Option<String> {
        let ct = self.content_type?;
        let media = ct.split(';').next()?.trim();
        if media.is_empty() {
            None
        } else {
            Some(media.to_ascii_lowercase())
        }
    }

    /// Looks up a parameter on `Content-Type` (case-insensitive, surrounding quotes stripped).
    pub fn param(&self, name: &str) -> Option<&'a str> {
        let ct = self.content_type?;
        for part in ct.split(';').skip(1) {
            let part = part.trim();
            if let Some((k, v)) = part.split_once('=')
                && k.trim().eq_ignore_ascii_case(name)
            {
                return Some(v.trim().trim_matches('"'));
            }
        }
        None
    }
}

/// A body formatter and syntax highlighter.
pub trait ContentView: Send + Sync {
    /// Stable identifier (e.g. `"json"`, `"hex"`).
    fn id(&self) -> &'static str;

    /// Display label (e.g. `"JSON"`, `"Hex Dump"`).
    fn name(&self) -> &'static str;

    /// Suitability score for automatic selection (`0.0` means do not auto-select).
    fn priority(&self, data: &[u8], meta: &Metadata<'_>) -> f32;

    /// Renders `data` into structured highlighted lines.
    fn render(&self, data: &[u8], meta: &Metadata<'_>) -> Result<View, Error>;
}

/// A registry of content views supporting automatic detection and manual selection.
pub struct Registry {
    views: Vec<Arc<dyn ContentView>>,
}

impl std::fmt::Debug for Registry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let ids: Vec<&str> = self.views.iter().map(|v| v.id()).collect();
        f.debug_struct("Registry").field("views", &ids).finish()
    }
}

impl Default for Registry {
    fn default() -> Self {
        Self::builtin()
    }
}

impl Registry {
    /// Creates a registry containing all built-in content views.
    pub fn builtin() -> Self {
        Self {
            views: vec![
                Arc::new(JsonView),
                Arc::new(XmlHtmlView),
                Arc::new(UrlEncodedView),
                Arc::new(MultipartView),
                Arc::new(ImageView),
                Arc::new(JavaScriptView),
                Arc::new(CssView),
                Arc::new(GrpcView),
                Arc::new(ProtobufView),
                Arc::new(MsgPackView),
                Arc::new(RawView),
                Arc::new(HexView),
            ],
        }
    }

    /// Registers an additional view (e.g. from a plugin).
    pub fn register(&mut self, view: Arc<dyn ContentView>) {
        self.views.push(view);
    }

    /// All registered views in registration order.
    pub fn views(&self) -> &[Arc<dyn ContentView>] {
        &self.views
    }

    /// Looks up a view by its stable id.
    pub fn get(&self, id: &str) -> Option<&Arc<dyn ContentView>> {
        self.views.iter().find(|v| v.id() == id)
    }

    /// Renders `data` with a specific view id.
    pub fn render_by_id(&self, id: &str, data: &[u8], meta: &Metadata<'_>) -> Result<View, Error> {
        let view = self
            .get(id)
            .ok_or_else(|| Error::UnknownView(id.to_owned()))?;
        let (shown, total) = bounded(data);
        view.render(shown, meta).map(|view| finish(view, total))
    }

    /// Automatically chooses the highest-priority view that successfully renders `data`,
    /// returning its id and rendered [`View`].
    pub fn render_auto(&self, data: &[u8], meta: &Metadata<'_>) -> (&'static str, View) {
        let (shown, total) = bounded(data);
        let (id, view) = self.render_auto_unbounded(shown, meta);
        (id, finish(view, total))
    }

    fn render_auto_unbounded(&self, data: &[u8], meta: &Metadata<'_>) -> (&'static str, View) {
        let mut ranked: Vec<(f32, usize)> = self
            .views
            .iter()
            .enumerate()
            .map(|(idx, view)| (view.priority(data, meta), idx))
            .filter(|(p, _)| *p > 0.0)
            .collect();
        ranked.sort_by(|a, b| b.0.total_cmp(&a.0).then_with(|| a.1.cmp(&b.1)));

        for (_, idx) in ranked {
            let view = &self.views[idx];
            if let Ok(rendered) = view.render(data, meta) {
                return (view.id(), rendered);
            }
        }
        if let Ok(rendered) = RawView.render(data, meta) {
            return (RawView.id(), rendered);
        }
        (
            HexView.id(),
            HexView
                .render(data, meta)
                .unwrap_or_else(|_| View::new("Empty", Vec::new())),
        )
    }
}

/// Largest body prefix a view renders. Views expand their input many times over (a 16 MiB
/// JSON body became 8 million lines and 1.9 GiB), so larger bodies show their beginning.
pub const MAX_RENDER_BYTES: usize = 2 << 20;
/// Most lines a rendered view keeps.
pub const MAX_RENDER_LINES: usize = 100_000;

/// The part of `data` to render, and the full length when that is only a prefix.
fn bounded(data: &[u8]) -> (&[u8], Option<usize>) {
    if data.len() > MAX_RENDER_BYTES {
        (&data[..MAX_RENDER_BYTES], Some(data.len()))
    } else {
        (data, None)
    }
}

/// Caps the lines of `view` and says when only part of the body is shown.
fn finish(mut view: View, total: Option<usize>) -> View {
    if view.lines.len() > MAX_RENDER_LINES {
        let dropped = view.lines.len() - MAX_RENDER_LINES;
        view.lines.truncate(MAX_RENDER_LINES);
        view.source_rows.truncate(MAX_RENDER_LINES);
        view.lines.push(Line::new(vec![Span::new(
            TokenKind::Comment,
            format!("… {dropped} more lines not shown"),
        )]));
    }
    if let Some(total) = total {
        view.description = format!(
            "{} (first {} KiB of {} KiB)",
            view.description,
            MAX_RENDER_BYTES / 1024,
            total.div_ceil(1024)
        );
        view.lines.push(Line::new(vec![Span::new(
            TokenKind::Comment,
            format!("… {} more bytes not shown", total - MAX_RENDER_BYTES),
        )]));
    }
    view
}
