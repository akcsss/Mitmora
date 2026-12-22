//! mitmproxy flow filter expressions for Mitmora (layer L1, FR-VIEW-005).
//!
//! Parses expressions such as `~d mitmora.com & !~c 200` and matches flows. Syntax errors carry
//! their position. Used by the flow list, rules, plugin `match` declarations and MCP.
//!
//! Behaviour ported from mitmproxy `flowfilter.py` (v12.2.3, MIT); the compatibility tests
//! compare against results recorded from mitmproxy itself
//! (`tests/fixtures/mitmproxy/generate_filters.py`).
//!
//! # Syntax
//!
//! | Filter | Matches |
//! | --- | --- |
//! | `~q`, `~s` | HTTP requests without a response, flows with a response |
//! | `~e`, `~all`, `~marked` | failed flows, every flow, marked flows |
//! | `~http`, `~websocket`, `~tcp`, `~udp`, `~dns` | flows of that kind |
//! | `~a` | responses with an asset type: JavaScript, CSS, images, fonts |
//! | `~c CODE` | the response status |
//! | `~d rex`, `~u rex`, `~m rex` | the domain, the URL, the method |
//! | `~h rex`, `~hq rex`, `~hs rex` | header lines (`name: value`) of either side, the request, the response |
//! | `~b rex`, `~bq rex`, `~bs rex` | decoded bodies and WebSocket/TCP messages: both, from the client, from the server |
//! | `~t rex`, `~tq rex`, `~ts rex` | the `Content-Type` of either side, the request, the response |
//! | `~src rex`, `~dst rex` | the client address, the server address (`host:port`) |
//! | `~marker rex`, `~comment rex`, `~meta rex` | the marker, the comment, the metadata |
//! | `rex` | a bare value is `~u rex` |
//!
//! Combine with `!` (not), `&` (and), `|` (or) and parentheses. Filters written next to each
//! other must all match, and this binds weakest: `~q | ~s ~e` is `(~q | ~s) & ~e`.
//! Regular expressions are case-insensitive. Values with spaces or `()~` go in quotes.
//!
//! # Differences from mitmproxy
//!
//! Every expression mitmproxy accepts is accepted with the same meaning, except:
//!
//! - Regular expressions use the Rust `regex` syntax: no look-around or backreferences, but
//!   matching takes linear time, so no expression can stall the proxy (Python's `re` can
//!   backtrack exponentially, which matters for filters from MCP clients or plugins).
//! - In `~h`, `$` matches at the end of each header line. mitmproxy's never matches there,
//!   because lines end in `\r\n` and Python's `$` only stops before `\n`.
//! - Byte patterns (bodies, headers, methods) match Unicode characters, so `.` is one character
//!   of a UTF-8 body, not one byte; `(?-u:.)` matches a single byte.
//! - pyparsing turns `"\x42"` into `B` while leaving `"\x41"` alone (a formatting bug in its
//!   escape pattern); here both stay as written apart from losing the backslash.
//!
//! And some expressions mitmproxy rejects are accepted: a filter without a value may be
//! followed directly by `)`, `&`, `|` or another filter (`(~q)`, `~q&~s`, `(~s | ~e)`), and
//! parentheses may contain filters written next to each other.
#![forbid(unsafe_code)]
#![warn(missing_docs)]

mod error;
mod parse;
mod predicate;
mod subject;

use std::fmt;

use mitmora_model::{Flow, HttpFlow, TcpFlow};

pub use crate::error::{ErrorKind, ParseError};
pub use crate::parse::MAX_DEPTH;
pub use crate::predicate::{FILTERS, FilterInfo, ValueKind};
pub use crate::subject::{ContentDecoder, NoDecoding};

use crate::parse::Node;
use crate::subject::Subject;

/// A parsed filter expression.
#[derive(Clone, Debug)]
pub struct Filter {
    pattern: String,
    root: Node,
}

impl Filter {
    /// Parses `pattern`.
    pub fn parse(pattern: &str) -> Result<Self, ParseError> {
        Ok(Self {
            pattern: pattern.to_owned(),
            root: parse::parse(pattern)?,
        })
    }

    /// The expression as written.
    pub fn pattern(&self) -> &str {
        &self.pattern
    }

    /// Whether evaluating this filter inspects request/response bodies (`~b`, `~bq`, `~bs`).
    pub fn inspects_body(&self) -> bool {
        self.root
            .any(|predicate| matches!(predicate, predicate::Predicate::Body(_, _)))
    }

    /// Explicit references to a response cannot be evaluated by a request rewrite.
    pub fn references_response(&self) -> bool {
        use predicate::{Part, Predicate::*};
        self.root.any(|p| {
            matches!(
                p,
                Asset
                    | Response
                    | Code(_)
                    | Body(Part::Response, _)
                    | Header(Part::Response, _)
                    | ContentType(Part::Response, _)
            )
        })
    }

    /// Whether this expression references any plugin filter predicate (`~ext`).
    pub fn uses_extension_predicates(&self) -> bool {
        self.root
            .any(|predicate| matches!(predicate, predicate::Predicate::Extension { .. }))
    }

    /// Whether this expression needs fields unavailable at request header time.
    pub fn needs_late_fields(&self) -> bool {
        use predicate::{Part, Predicate::*};
        self.root.any(|predicate| {
            matches!(
                predicate,
                Body(..)
                    | Asset
                    | Error
                    | WebSocket
                    | Response
                    | Code(_)
                    | Header(Part::Response, _)
                    | ContentType(Part::Response, _)
                    | Marked
                    | Marker(_)
                    | Comment(_)
                    | Extension { .. }
                    | Replay(_)
            )
        })
    }

    /// Whether `flow` matches, searching bodies as transferred.
    pub fn matches<'a>(&self, flow: impl Into<FlowRef<'a>>) -> bool {
        self.matches_with(flow, &NoDecoding)
    }

    /// Whether `flow` matches, searching bodies after `decoder` undoes their content encoding.
    pub fn matches_with<'a>(
        &self,
        flow: impl Into<FlowRef<'a>>,
        decoder: &dyn ContentDecoder,
    ) -> bool {
        self.root.matches(&Subject::new(flow.into(), decoder))
    }
}

impl std::str::FromStr for Filter {
    type Err = ParseError;

    fn from_str(pattern: &str) -> Result<Self, ParseError> {
        Self::parse(pattern)
    }
}

impl fmt::Display for Filter {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.pattern)
    }
}

/// A flow a filter can look at.
#[derive(Clone, Copy, Debug)]
pub enum FlowRef<'a> {
    /// An HTTP flow.
    Http(&'a HttpFlow),
    /// A raw TCP flow.
    Tcp(&'a TcpFlow),
    /// A UDP flow.
    Udp(&'a TcpFlow),
    /// A DNS flow.
    Dns(&'a TcpFlow),
}

impl<'a> FlowRef<'a> {
    /// The flow inside `flow`, if filters know its kind.
    pub fn of(flow: &'a Flow) -> Option<Self> {
        match flow {
            Flow::Http(flow) => Some(Self::Http(flow)),
            Flow::Tcp(flow) => Some(Self::Tcp(flow)),
            Flow::Udp(flow) => Some(Self::Udp(flow)),
            Flow::Dns(flow) => Some(Self::Dns(flow)),
            _ => None,
        }
    }
}

impl<'a> From<&'a HttpFlow> for FlowRef<'a> {
    fn from(flow: &'a HttpFlow) -> Self {
        Self::Http(flow)
    }
}

impl<'a> From<&'a TcpFlow> for FlowRef<'a> {
    fn from(flow: &'a TcpFlow) -> Self {
        Self::Tcp(flow)
    }
}
