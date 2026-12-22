//! Parsing details, error reporting and the places where Mitmora deliberately differs from
//! mitmproxy (crate documentation, "Differences from mitmproxy").
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "tests fail by panicking"
)]

use std::borrow::Cow;
use std::cell::Cell;
use std::net::{Ipv4Addr, SocketAddr};

use bytes::Bytes;
use mitmora_filter::{ContentDecoder, ErrorKind, FILTERS, Filter, MAX_DEPTH, ParseError};
use mitmora_model::{
    Body, ClientConn, Headers, HttpFlow, Request, Response, ServerConn, TcpFlow, TcpMessage,
};

fn flow() -> HttpFlow {
    let peer = SocketAddr::from((Ipv4Addr::LOCALHOST, 50000));
    let request = Request {
        host: "mitmora.com".into(),
        port: 80,
        method: Bytes::from_static(b"GET"),
        scheme: Bytes::from_static(b"http"),
        authority: Bytes::new(),
        path: Bytes::from_static(b"/a b"),
        http_version: Bytes::from_static(b"HTTP/1.1"),
        headers: [("Host", "mitmora.com"), ("X-Token", "abc")]
            .into_iter()
            .collect(),
        body: Body::Empty,
        trailers: None,
        stream: false,
        timestamp_start: None,
        timestamp_end: None,
    };
    let server = ServerConn::new(Some(("mitmora.com".into(), 80)));
    let mut flow = HttpFlow::new(ClientConn::new(peer, peer, 0.0), server, request, 0.0);
    let headers: Headers = [("Content-Encoding", "x-upper")].into_iter().collect();
    flow.response = Some(Response::new(200, headers, "HELLO"));
    flow
}

fn error(expression: &str) -> ParseError {
    Filter::parse(expression).expect_err(expression)
}

fn matches(expression: &str) -> bool {
    Filter::parse(expression).unwrap().matches(&flow())
}

#[test]
fn juxtaposition_binds_weaker_than_or() {
    assert!(matches("~s | ~q ~c 200"), "(~s | ~q) & ~c 200");
    assert!(!matches("~s | ~q ~c 404"));
    assert!(matches("~q | ~s & ~c 200"), "~q | (~s & ~c 200)");
    assert!(matches("!~q & ~s"), "(!~q) & ~s");
}

#[test]
fn lone_operators_are_words_as_pyparsing_backtracks_to() {
    assert!(
        matches("| ~s"),
        "the empty-alternation regex `|` matches any URL"
    );
    assert!(!matches("~s &"), "no URL contains `&`");
    assert!(!matches("!"), "the regex `!`");
    assert!(matches("(~s |)"), "`|` before `)` is a word too");
}

#[test]
fn value_less_filters_may_touch_operators_and_parentheses() {
    for expression in [
        "(~s)",
        "~s&~c 200",
        "~q|~s",
        "(~q | ~s)",
        "~s~http",
        "!(~q)",
    ] {
        assert!(matches(expression), "{expression}");
    }
    assert_eq!(error("~s.x").kind, ErrorKind::Unexpected('.'));
    assert_eq!(error("~c200").kind, ErrorKind::MissingValue("c"));
}

#[test]
fn errors_say_what_and_where() {
    let cases = [
        ("", ErrorKind::Empty, 0),
        ("  ", ErrorKind::Empty, 2),
        ("~s & ~nope", ErrorKind::UnknownFilter("nope".into()), 5),
        ("~d", ErrorKind::MissingValue("d"), 2),
        ("~c abc", ErrorKind::InvalidStatusCode, 3),
        ("~s & (~q", ErrorKind::UnclosedParenthesis, 5),
        ("~u 'abc", ErrorKind::UnclosedQuote, 3),
        ("~s )", ErrorKind::Unexpected(')'), 3),
        ("()", ErrorKind::ExpectedFilter, 1),
    ];
    for (expression, kind, column) in cases {
        let error = error(expression);
        assert_eq!(
            (error.kind.clone(), error.column),
            (kind, column),
            "{expression:?}"
        );
    }
    let error = error("~d 中文(");
    assert_eq!(error.to_string(), "expected a filter (at character 7)");
}

#[test]
fn invalid_regular_expressions_point_at_the_value() {
    let error = error("~s & ~d   'a('");
    assert_eq!(error.column, 10);
    assert!(
        matches!(error.kind, ErrorKind::InvalidRegex(ref message) if message.contains("unclosed"))
    );
}

#[test]
fn nesting_is_limited() {
    let deep = format!("{}~s{}", "(".repeat(MAX_DEPTH), ")".repeat(MAX_DEPTH));
    assert!(Filter::parse(&deep).is_ok());
    let deeper = format!("({deep})");
    assert_eq!(error(&deeper).kind, ErrorKind::TooDeep);
    let negated = format!("{}~s", "!".repeat(MAX_DEPTH + 1));
    assert_eq!(error(&negated).kind, ErrorKind::TooDeep);
}

#[test]
fn quotes_unescape_like_pyparsing() {
    assert!(matches(r#"~u "a b""#));
    assert!(matches(r#"~u "\/a\ b$""#), r"`\/` is `/`, `\ ` is a space");
    assert!(matches(r#"~h 'x-token: \a\b\c'"#), r"`\a` is `a`");
    assert!(!matches(r#"~u "a\tb""#), r"`\t` is a tab");
    assert_eq!(error("~u 'a\nb'").kind, ErrorKind::UnclosedQuote);
}

#[test]
fn header_lines_end_before_their_crlf() {
    assert!(
        matches("~hq 'token: abc$'"),
        "mitmproxy never matches `$` here"
    );
    assert!(matches("~hq '^x-token'"));
}

#[test]
fn regexes_are_case_insensitive_and_unicode_aware() {
    assert!(matches("~d MITMORA") && matches("~m get"));
    let mut flow = flow();
    flow.request.body = Body::Bytes(Bytes::from("名字"));
    let one_character = Filter::parse("~bq '^.字$'").unwrap();
    assert!(one_character.matches(&flow));
    let one_byte = Filter::parse(r"~bq '^(?-u:.)'").unwrap();
    assert!(one_byte.matches(&flow));
}

/// Decodes `x-upper` bodies into `decoded:` and the lower-cased body, counting its calls.
#[derive(Default)]
struct CountingDecoder(Cell<usize>);

impl ContentDecoder for CountingDecoder {
    fn decode<'a>(&self, coding: &str, body: &'a [u8]) -> Option<Cow<'a, [u8]>> {
        self.0.set(self.0.get() + 1);
        (coding == "x-upper")
            .then(|| Cow::Owned([b"decoded:", &body.to_ascii_lowercase()[..]].concat()))
    }
}

#[test]
fn bodies_are_decoded_once_and_only_when_needed() {
    let flow = flow();
    let decoder = CountingDecoder::default();
    let filter = Filter::parse("~bs nope | ~bs decoded:h | ~b decoded").unwrap();
    assert!(filter.matches_with(&flow, &decoder));
    assert_eq!(decoder.0.get(), 1);

    let decoder = CountingDecoder::default();
    let filter = Filter::parse("~d other & ~bs decoded").unwrap();
    assert!(!filter.matches_with(&flow, &decoder));
    assert_eq!(decoder.0.get(), 0);
    let raw = Filter::parse("~bs decoded").unwrap();
    assert!(!raw.matches(&flow), "as transferred without a decoder");
}

#[test]
fn tcp_flows_match_the_filters_that_apply_to_them() {
    let peer = SocketAddr::from((Ipv4Addr::LOCALHOST, 4000));
    let server = ServerConn::new(Some(("mail.test".into(), 25)));
    let mut flow = TcpFlow::new(ClientConn::new(peer, peer, 0.0), server, 0.0);
    flow.messages.push(TcpMessage {
        from_client: true,
        content: Bytes::from_static(b"EHLO"),
        timestamp: 0.0,
    });
    let check = |expression: &str| Filter::parse(expression).unwrap().matches(&flow);
    assert!(check("~tcp & ~bq ehlo & ~dst mail & ~src :4000$"));
    assert!(!check("~http") && !check("~q") && !check("~u .") && !check("~bs ehlo"));
}

#[test]
fn process_filter_matches_the_captured_process_name_or_pid() {
    let mut flow = flow();
    let check =
        |flow: &HttpFlow, expression: &str| Filter::parse(expression).unwrap().matches(flow);
    assert!(!check(&flow, "~proc ."), "no process known");
    flow.client_conn.process = Some(mitmora_model::ProcessInfo {
        pid: Some(4242),
        name: Some(r"C:\Program Files\Google\Chrome\chrome.exe".into()),
    });
    assert!(check(&flow, "~proc chrome"));
    assert!(check(&flow, "~proc CHROME.EXE$"));
    assert!(
        check(&flow, r"~proc ^chrome\.exe$"),
        "anchored on the file name"
    );
    assert!(!check(&flow, "~proc google"), "directories never match");
    assert!(check(&flow, "~proc ^4242$"));
    assert!(!check(&flow, "~proc firefox"));
    assert!(check(&flow, "!~proc firefox & ~proc chrome"));
}

#[test]
fn replayed_flows_are_told_apart() {
    use mitmora_model::Replay;

    let mut flow = flow();
    for (is_replay, matching) in [
        (None, &[][..]),
        (Some(Replay::Request), &["~replay", "~replayq"]),
        (Some(Replay::Response), &["~replay", "~replays"]),
    ] {
        flow.is_replay = is_replay;
        for filter in ["~replay", "~replayq", "~replays"] {
            let matches = Filter::parse(filter).unwrap().matches(&flow);
            assert_eq!(matches, matching.contains(&filter), "{filter}");
        }
    }
}

#[test]
fn the_filter_table_is_complete() {
    let codes: Vec<&str> = FILTERS.iter().map(|filter| filter.code).collect();
    assert_eq!(codes.len(), 34);
    for code in ["q", "s", "b", "ext", "websocket", "replays", "marker"] {
        assert!(codes.contains(&code), "{code}");
    }
}

#[test]
fn extension_predicate_parses_name_and_optional_arg() {
    use mitmora_filter::{ContentDecoder, FlowRef};
    use std::borrow::Cow;

    struct CustomExt;
    impl ContentDecoder for CustomExt {
        fn decode<'a>(&self, _encoding: &str, _body: &'a [u8]) -> Option<Cow<'a, [u8]>> {
            None
        }

        fn eval_extension(&self, name: &str, arg: Option<&str>, flow: FlowRef<'_>) -> bool {
            let FlowRef::Http(http) = flow else {
                return false;
            };
            match (name, arg) {
                ("has_jwt", None) => http.request.headers.get_str("authorization").is_some(),
                ("header_eq", Some(spec)) => spec
                    .split_once('=')
                    .is_some_and(|(k, v)| http.request.headers.get_str(k) == Some(v)),
                _ => false,
            }
        }
    }

    let mut f = flow();
    f.request.headers.set("authorization", "Bearer abc");
    f.request.headers.set("x-env", "staging");

    let f1 = Filter::parse("~ext has_jwt").unwrap();
    assert!(f1.uses_extension_predicates());
    assert!(f1.needs_late_fields());
    assert!(!f1.matches(&f));
    assert!(f1.matches_with(&f, &CustomExt));

    let f2 = Filter::parse("~ext header_eq:x-env=staging & ~d mitmora.com").unwrap();
    assert!(f2.matches_with(&f, &CustomExt));

    let f3 = Filter::parse("~ext header_eq:x-env=prod").unwrap();
    assert!(!f3.matches_with(&f, &CustomExt));

    assert!(Filter::parse("~ext :onlyarg").is_err());
}
