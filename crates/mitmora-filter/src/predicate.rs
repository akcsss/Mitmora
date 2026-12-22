//! The `~` filters: their table, construction and evaluation against one flow.
//!
//! Each filter behaves like its mitmproxy `flowfilter.py` class (v12.2.3, MIT); differences
//! are listed in the crate documentation.

use mitmora_model::{Headers, HttpFlow, Replay};
use regex::bytes::Regex as BytesRegex;
use regex::{Regex, RegexBuilder};

use crate::error::ErrorKind;
use crate::subject::{Side, Subject};

/// Largest compiled regular expression; filters can come from untrusted sources (MCP clients,
/// shared plugins), and the default limit allows ten times this.
const REGEX_SIZE_LIMIT: usize = 1 << 20;

/// Content types `~a` treats as assets; matched case-sensitively anywhere in the value, as the
/// unanchored, flag-less mitmproxy patterns are (`image/.*` is just `image/`).
const ASSET_TYPES: &[&[u8]] = &[
    b"text/javascript",
    b"application/x-javascript",
    b"application/javascript",
    b"text/css",
    b"image/",
    b"font/",
    b"application/font",
];

/// What follows a filter's name.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ValueKind {
    /// Nothing.
    None,
    /// A regular expression.
    Regex,
    /// A number.
    Number,
}

/// A filter as listed in the help.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FilterInfo {
    /// The name after `~`.
    pub code: &'static str,
    /// What it takes.
    pub value: ValueKind,
    /// mitmproxy's description.
    pub help: &'static str,
}

const fn info(code: &'static str, value: ValueKind, help: &'static str) -> FilterInfo {
    FilterInfo { code, value, help }
}

/// Every filter, as in mitmproxy's help.
pub const FILTERS: &[FilterInfo] = &[
    info(
        "a",
        ValueKind::None,
        "Match asset in response: CSS, JavaScript, images, fonts.",
    ),
    info("all", ValueKind::None, "Match all flows"),
    info("b", ValueKind::Regex, "Body"),
    info("bq", ValueKind::Regex, "Request body"),
    info("bs", ValueKind::Regex, "Response body"),
    info("c", ValueKind::Number, "HTTP response code"),
    info("comment", ValueKind::Regex, "Flow comment"),
    info("d", ValueKind::Regex, "Domain"),
    info("dns", ValueKind::None, "Match DNS flows"),
    info("dst", ValueKind::Regex, "Match destination address"),
    info("e", ValueKind::None, "Match error"),
    info(
        "ext",
        ValueKind::Regex,
        "Match plugin filter predicate (name or name:arg)",
    ),
    info("h", ValueKind::Regex, "Header"),
    info("hq", ValueKind::Regex, "Request header"),
    info("hs", ValueKind::Regex, "Response header"),
    info("http", ValueKind::None, "Match HTTP flows"),
    info("m", ValueKind::Regex, "Method"),
    info("marked", ValueKind::None, "Match marked flows"),
    info(
        "marker",
        ValueKind::Regex,
        "Match marked flows with specified marker",
    ),
    info("meta", ValueKind::Regex, "Flow metadata"),
    info(
        "proc",
        ValueKind::Regex,
        "Match client process file name or PID (local capture)",
    ),
    info("q", ValueKind::None, "Match request with no response"),
    info("replay", ValueKind::None, "Match replayed flows"),
    info("replayq", ValueKind::None, "Match replayed client request"),
    info("replays", ValueKind::None, "Match replayed server response"),
    info("s", ValueKind::None, "Match response"),
    info("src", ValueKind::Regex, "Match source address"),
    info("t", ValueKind::Regex, "Content-type header"),
    info("tcp", ValueKind::None, "Match TCP flows"),
    info("tq", ValueKind::Regex, "Request Content-Type header"),
    info("ts", ValueKind::Regex, "Response Content-Type header"),
    info("u", ValueKind::Regex, "URL"),
    info("udp", ValueKind::None, "Match UDP flows"),
    info("websocket", ValueKind::None, "Match WebSocket flows"),
];

/// The filter called `code`.
pub(crate) fn lookup(code: &str) -> Option<&'static FilterInfo> {
    FILTERS.iter().find(|filter| filter.code == code)
}

/// Which messages of an HTTP flow a filter looks at.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Part {
    Both,
    Request,
    Response,
}

impl Part {
    fn includes(self, side: Side) -> bool {
        match self {
            Part::Both => true,
            Part::Request => side == Side::Request,
            Part::Response => side == Side::Response,
        }
    }
}

/// One `~` filter, ready to evaluate.
#[derive(Clone, Debug)]
pub(crate) enum Predicate {
    Asset,
    All,
    Error,
    Http,
    WebSocket,
    Tcp,
    Udp,
    Dns,
    /// Replayed flows, all of them or only one kind.
    Replay(Option<Replay>),
    Marked,
    Request,
    Response,
    Code(Option<u16>),
    Body(Part, BytesRegex),
    Header(Part, BytesRegex),
    ContentType(Part, BytesRegex),
    Method(BytesRegex),
    Domain(Regex),
    Url(Regex),
    Source(Regex),
    Destination(Regex),
    Process(Regex),
    Meta(Regex),
    Marker(Regex),
    Comment(Regex),
    Extension {
        name: String,
        arg: Option<String>,
    },
}

/// Regex flags, as mitmproxy sets them per filter.
#[derive(Clone, Copy)]
enum Flags {
    Plain,
    /// `re.MULTILINE`; lines end in `\r\n` for headers.
    Lines,
    /// `re.DOTALL`.
    DotAll,
}

impl Predicate {
    /// Builds the filter `code` (from [`lookup`]) with its value.
    pub(crate) fn build(code: &str, value: &str) -> Result<Self, ErrorKind> {
        use Flags::{DotAll, Lines, Plain};
        let predicate = match code {
            "a" => Self::Asset,
            "all" => Self::All,
            "e" => Self::Error,
            "http" => Self::Http,
            "websocket" => Self::WebSocket,
            "tcp" => Self::Tcp,
            "udp" => Self::Udp,
            "dns" => Self::Dns,
            "replay" => Self::Replay(None),
            "replayq" => Self::Replay(Some(Replay::Request)),
            "replays" => Self::Replay(Some(Replay::Response)),
            "marked" => Self::Marked,
            "q" => Self::Request,
            "s" => Self::Response,
            // Too large for a status code: valid for mitmproxy, matches nothing.
            "c" => Self::Code(value.parse().ok()),
            "b" => Self::Body(Part::Both, bytes(value, DotAll)?),
            "bq" => Self::Body(Part::Request, bytes(value, DotAll)?),
            "bs" => Self::Body(Part::Response, bytes(value, DotAll)?),
            "h" => Self::Header(Part::Both, bytes(value, Lines)?),
            "hq" => Self::Header(Part::Request, bytes(value, Lines)?),
            "hs" => Self::Header(Part::Response, bytes(value, Lines)?),
            "t" => Self::ContentType(Part::Both, bytes(value, Plain)?),
            "tq" => Self::ContentType(Part::Request, bytes(value, Plain)?),
            "ts" => Self::ContentType(Part::Response, bytes(value, Plain)?),
            "m" => Self::Method(bytes(value, Plain)?),
            "d" => Self::Domain(text(value, Plain)?),
            "u" => Self::Url(text(value, Plain)?),
            "src" => Self::Source(text(value, Plain)?),
            "dst" => Self::Destination(text(value, Plain)?),
            "proc" => Self::Process(text(value, Plain)?),
            "meta" => Self::Meta(text(value, Lines)?),
            "marker" => Self::Marker(text(value, Plain)?),
            "comment" => Self::Comment(text(value, Lines)?),
            "ext" => {
                let (name, arg) = match value.split_once(':') {
                    Some((name, arg)) => (name.trim(), Some(arg.to_owned())),
                    None => (value.trim(), None),
                };
                if name.is_empty() {
                    return Err(ErrorKind::MissingValue("ext"));
                }
                Self::Extension {
                    name: name.to_owned(),
                    arg,
                }
            }
            other => return Err(ErrorKind::UnknownFilter(other.to_owned())),
        };
        Ok(predicate)
    }

    /// Whether the flow passes.
    pub(crate) fn matches(&self, subject: &Subject<'_>) -> bool {
        match self {
            Self::All => true,
            Self::Error => subject.error(),
            Self::Marked => !subject.marked().is_empty(),
            Self::Marker(re) => re.is_match(subject.marked()),
            Self::Comment(re) => re.is_match(subject.comment()),
            // No flow carries metadata yet; mitmproxy searches the empty string then.
            Self::Meta(re) => re.is_match(""),
            Self::Source(re) => re.is_match(&subject.source()),
            Self::Destination(re) => subject.destination().is_some_and(|dst| re.is_match(&dst)),
            // The file name as the process column shows it, so `^chrome\.exe$` works and
            // directory names never match; the PID is formatted only if the name did not.
            Self::Process(re) => subject.process().is_some_and(|process| {
                process.file_name().is_some_and(|name| re.is_match(name))
                    || process.pid.is_some_and(|pid| re.is_match(&pid.to_string()))
            }),
            Self::Tcp => matches!(subject.flow_kind(), crate::FlowRef::Tcp(_)),
            Self::Udp => matches!(subject.flow_kind(), crate::FlowRef::Udp(_)),
            Self::Dns => matches!(subject.flow_kind(), crate::FlowRef::Dns(_)),
            Self::Body(part, re) => body_matches(subject, *part, re),
            Self::Extension { name, arg } => subject.eval_extension(name, arg.as_deref()),
            other => subject
                .http()
                .is_some_and(|flow| other.matches_http(subject, flow)),
        }
    }

    /// The filters that only apply to HTTP flows.
    fn matches_http(&self, subject: &Subject<'_>, flow: &HttpFlow) -> bool {
        let response = flow.response.as_ref();
        match self {
            Self::Http => true,
            Self::WebSocket => flow.websocket.is_some(),
            Self::Replay(None) => flow.is_replay.is_some(),
            Self::Replay(kind) => flow.is_replay == *kind,
            Self::Request => response.is_none(),
            Self::Response => response.is_some(),
            Self::Code(code) => response.is_some_and(|r| Some(r.status_code) == *code),
            Self::Asset => response.is_some_and(|r| {
                content_types(&r.headers).any(|value| {
                    ASSET_TYPES
                        .iter()
                        .any(|asset| memchr::memmem::find(value, asset).is_some())
                })
            }),
            Self::ContentType(part, re) => [Side::Request, Side::Response]
                .into_iter()
                .filter(|side| part.includes(*side))
                .filter_map(|side| subject.headers(side))
                .any(|headers| content_types(headers).any(|value| re.is_match(value))),
            Self::Header(part, re) => [Side::Request, Side::Response]
                .into_iter()
                .filter(|side| part.includes(*side))
                .filter_map(|side| subject.header_block(side))
                .any(|block| re.is_match(block)),
            Self::Method(re) => re.is_match(&flow.request.method),
            Self::Domain(re) => {
                re.is_match(&flow.request.host) || re.is_match(&flow.request.pretty_host())
            }
            Self::Url(re) => re.is_match(&flow.request.pretty_url()),
            _ => false,
        }
    }
}

fn body_matches(subject: &Subject<'_>, part: Part, re: &BytesRegex) -> bool {
    let in_contents = [Side::Request, Side::Response]
        .into_iter()
        .filter(|side| part.includes(*side))
        .filter_map(|side| subject.content(side))
        .any(|content| re.is_match(content));
    in_contents
        || subject
            .messages()
            .filter(|(from_client, _)| match part {
                Part::Both => true,
                Part::Request => *from_client,
                Part::Response => !*from_client,
            })
            .any(|(_, content)| re.is_match(content))
}

fn content_types(headers: &Headers) -> impl Iterator<Item = &[u8]> {
    headers
        .iter()
        .filter(|(name, _)| name.eq_ignore_ascii_case(b"content-type"))
        .map(|(_, value)| value)
}

fn bytes(pattern: &str, flags: Flags) -> Result<BytesRegex, ErrorKind> {
    let (lines, dot_all) = flag_bits(flags);
    regex::bytes::RegexBuilder::new(pattern)
        .case_insensitive(true)
        .multi_line(lines)
        .crlf(lines)
        .dot_matches_new_line(dot_all)
        .size_limit(REGEX_SIZE_LIMIT)
        .build()
        .map_err(|error| ErrorKind::InvalidRegex(regex_message(&error)))
}

fn text(pattern: &str, flags: Flags) -> Result<Regex, ErrorKind> {
    let (lines, dot_all) = flag_bits(flags);
    RegexBuilder::new(pattern)
        .case_insensitive(true)
        .multi_line(lines)
        .crlf(lines)
        .dot_matches_new_line(dot_all)
        .size_limit(REGEX_SIZE_LIMIT)
        .build()
        .map_err(|error| ErrorKind::InvalidRegex(regex_message(&error)))
}

fn flag_bits(flags: Flags) -> (bool, bool) {
    match flags {
        Flags::Plain => (false, false),
        Flags::Lines => (true, false),
        Flags::DotAll => (false, true),
    }
}

/// The regex crate's message without the pattern it repeats.
fn regex_message(error: &regex::Error) -> String {
    match error {
        regex::Error::Syntax(message) => message
            .lines()
            .last()
            .unwrap_or(message)
            .trim_start_matches("error: ")
            .to_owned(),
        other => other.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_filter_in_the_table_can_be_built() {
        for filter in FILTERS {
            let value = match filter.value {
                ValueKind::None => "",
                ValueKind::Regex => "x",
                ValueKind::Number => "200",
            };
            assert!(
                Predicate::build(filter.code, value).is_ok(),
                "{}",
                filter.code
            );
            assert_eq!(lookup(filter.code), Some(filter));
        }
        let sorted = FILTERS.windows(2).all(|pair| pair[0].code < pair[1].code);
        assert!(sorted, "sorted, so unique");
    }

    #[test]
    fn regex_errors_are_short() {
        let Err(ErrorKind::InvalidRegex(message)) = Predicate::build("u", "a(") else {
            panic!("expected a regex error");
        };
        assert_eq!(message, "unclosed group");
    }
}
