//! Full-text search over the same decoded fields for list filtering and detail navigation.

use std::ops::Range;

use mitmora_model::{Body, Flow, Headers};

use crate::{FlowService, Runtime, decode_dns};

/// Where a text match occurred. Message indices start at zero in the retained history.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SearchPart {
    /// HTTP URL, or the address of a non-HTTP connection.
    Address,
    /// HTTP method.
    Method,
    /// A user comment.
    Comment,
    /// Index of a request header, including its name.
    RequestHeader(usize),
    /// Decoded request content.
    RequestBody,
    /// Index of a response header, including its name.
    ResponseHeader(usize),
    /// Decoded response content.
    ResponseBody,
    /// A WebSocket message.
    WebSocket(usize),
    /// A TCP, UDP or DNS message.
    Message(usize),
}

/// Visits fields in navigation order. A visitor can stop before any further body I/O.
fn visit<B: AsRef<[u8]>>(
    flow: &Flow,
    decode: impl Fn(bool, &Headers, &Body) -> B,
    mut test: impl FnMut(SearchPart, &[u8]) -> bool,
) -> bool {
    use SearchPart as Part;
    let mut header_buf = String::new();
    let mut message = |response: bool,
                       headers: &Headers,
                       body: &Body,
                       test: &mut dyn FnMut(Part, &[u8]) -> bool| {
        let body_part = if response {
            Part::ResponseBody
        } else {
            Part::RequestBody
        };
        headers.iter().enumerate().any(|(index, (name, value))| {
            let header_part = if response {
                Part::ResponseHeader(index)
            } else {
                Part::RequestHeader(index)
            };
            header_buf.clear();
            header_buf.push_str(&String::from_utf8_lossy(name));
            header_buf.push_str(": ");
            header_buf.push_str(&String::from_utf8_lossy(value));
            test(header_part, header_buf.as_bytes())
        }) || test(body_part, decode(response, headers, body).as_ref())
    };
    match flow {
        Flow::Http(http) => {
            let request = &http.request;
            test(Part::Address, request.pretty_url().as_bytes())
                || test(Part::Method, request.method_str().as_bytes())
                || test(Part::Comment, http.comment.as_bytes())
                || message(false, &request.headers, &request.body, &mut test)
                || http
                    .response
                    .as_ref()
                    .is_some_and(|r| message(true, &r.headers, &r.body, &mut test))
                || http.websocket.as_ref().is_some_and(|ws| {
                    ws.messages
                        .iter()
                        .enumerate()
                        .any(|(i, m)| test(Part::WebSocket(i), &m.content))
                })
        }
        Flow::Tcp(tcp) | Flow::Udp(tcp) | Flow::Dns(tcp) => {
            // On the wire the labels of a name are not separated by dots.
            let dns = matches!(flow, Flow::Dns(_));
            tcp.server_conn
                .address
                .as_ref()
                .is_some_and(|(host, port)| {
                    header_buf.clear();
                    header_buf.push_str(host);
                    header_buf.push(':');
                    let _ = std::fmt::Write::write_fmt(&mut header_buf, format_args!("{port}"));
                    test(Part::Address, header_buf.as_bytes())
                })
                || tcp.messages.iter().enumerate().any(|(i, m)| {
                    match dns.then(|| decode_dns(&m.content)).flatten() {
                        Some(packet) => test(Part::Message(i), packet.text().as_bytes()),
                        None => test(Part::Message(i), &m.content),
                    }
                })
        }
        _ => false,
    }
}

/// Zero-copy ASCII case-insensitive substring search. `needle_lower` must already be ASCII-lowercased.
fn find_ascii_icase(haystack: &[u8], needle_lower: &[u8]) -> Option<usize> {
    let (&first, rest) = needle_lower.split_first()?;
    if haystack.len() < needle_lower.len() {
        return None;
    }
    let first_upper = first.to_ascii_uppercase();
    let limit = haystack.len() - needle_lower.len();
    let mut i = 0;
    while i <= limit {
        let b = haystack[i];
        if (b == first || b == first_upper)
            && haystack[i + 1..i + needle_lower.len()].eq_ignore_ascii_case(rest)
        {
            return Some(i);
        }
        i += 1;
    }
    None
}

/// Iterates non-overlapping ASCII case-insensitive match byte offsets without allocating.
fn ascii_icase_offsets<'a>(
    haystack: &'a [u8],
    needle_lower: &'a [u8],
) -> impl Iterator<Item = usize> + 'a {
    let mut pos = 0usize;
    std::iter::from_fn(move || {
        if needle_lower.is_empty() || pos > haystack.len() {
            return None;
        }
        let rel = find_ascii_icase(&haystack[pos..], needle_lower)?;
        let start = pos + rel;
        pos = start + needle_lower.len();
        Some(start)
    })
}

impl Runtime {
    /// Tests a single flow against a trimmed, ASCII-lowercase query. This lets live
    /// views recheck only changed flows while keeping list and detail searches aligned.
    pub fn matches_text(&self, flow: &Flow, needle: &str) -> bool {
        if needle.is_empty() {
            return true;
        }
        let needle_bytes = needle.as_bytes();
        let needs_lossy = needle.contains('\u{FFFD}');
        visit(
            flow,
            |_, headers, body| self.decode_body(headers, body),
            |_, bytes| {
                if !needs_lossy {
                    find_ascii_icase(bytes, needle_bytes).is_some()
                } else {
                    find_ascii_icase(String::from_utf8_lossy(bytes).as_bytes(), needle_bytes)
                        .is_some()
                }
            },
        )
    }
}

/// A match in the original decoded text, independent of pretty-printing or preview limits.
#[derive(Debug, Clone)]
pub struct SearchHit<'a> {
    /// Field or message that matched.
    pub part: SearchPart,
    /// Original case and line breaks.
    pub text: &'a str,
    /// UTF-8 byte range of the occurrence.
    pub range: Range<usize>,
    /// One-based line in the decoded field.
    pub line: usize,
}

/// Store one offset per block of matches. A one-character search in a large body
/// should not allocate an integer (or a snippet) for every matching byte.
const STRIDE: usize = 256;

#[derive(Debug)]
struct MatchingField {
    part: SearchPart,
    text: String,
    first: usize,
    offsets: Vec<usize>,
    end: usize,
}

/// Occurrences in a single selected flow, indexed in source order.
#[derive(Debug, Default)]
pub struct SearchMatches {
    needle: String,
    fields: Vec<MatchingField>,
    total: usize,
}

impl SearchMatches {
    /// Indexes decoded content already available to the detail renderer. No disk reads.
    pub fn collect(flow: &Flow, query: &str, request: &[u8], response: &[u8]) -> Self {
        let needle = query.trim().to_ascii_lowercase();
        if needle.is_empty() {
            return Self::default();
        }
        let needle_bytes = needle.as_bytes();
        let mut fields = Vec::new();
        let mut total = 0usize;
        visit(
            flow,
            |is_response, _, _| if is_response { response } else { request },
            |part, bytes| {
                let text = String::from_utf8_lossy(bytes);
                let first = total;
                let mut offsets = Vec::new();
                let mut end = 0;
                for start in ascii_icase_offsets(text.as_bytes(), needle_bytes) {
                    if (total - first).is_multiple_of(STRIDE) {
                        offsets.push(start);
                    }
                    end = start + needle.len();
                    total += 1;
                }
                if total > first {
                    fields.push(MatchingField {
                        part,
                        text: text.into_owned(),
                        first,
                        offsets,
                        end,
                    });
                }
                false
            },
        );
        Self {
            needle,
            fields,
            total,
        }
    }

    /// Number of non-overlapping matches.
    pub fn len(&self) -> usize {
        self.total
    }

    /// Whether no field matched.
    pub fn is_empty(&self) -> bool {
        self.total == 0
    }

    /// Locates an occurrence by its zero-based ordinal.
    pub fn get(&self, index: usize) -> Option<SearchHit<'_>> {
        if index >= self.total {
            return None;
        }
        let n = self.fields.partition_point(|field| field.first <= index);
        let field = &self.fields[n - 1];
        let local = index - field.first;
        let block = local / STRIDE;
        let mut start = field.offsets[block];
        if !local.is_multiple_of(STRIDE) {
            let end = field.offsets.get(block + 1).copied().unwrap_or(field.end);
            let window = &field.text.as_bytes()[start..end];
            start += ascii_icase_offsets(window, self.needle.as_bytes()).nth(local % STRIDE)?;
        }
        let line = field.text[..start].matches('\n').count() + 1;
        Some(SearchHit {
            part: field.part,
            text: &field.text,
            range: start..start + self.needle.len(),
            line,
        })
    }
}
