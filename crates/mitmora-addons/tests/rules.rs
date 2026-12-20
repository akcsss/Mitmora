//! The rule addon, driven hook by hook on hand-made flows.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "tests fail by panicking"
)]

use std::path::PathBuf;

use bytes::Bytes;
use mitmora_addons::rules::{Error, Replacement, Rule, RuleKind};
use mitmora_addons::{RuleOptions, Rules};
use mitmora_filter::Filter;
use mitmora_model::{Body, ClientConn, Headers, HttpFlow, Request, Response, ServerConn};
use mitmora_proxy::Addon;

#[path = "rules/groups.rs"]
mod groups;
#[path = "rules/trace.rs"]
mod trace;

fn flow(url: &str) -> HttpFlow {
    let peer = "127.0.0.1:50000".parse().unwrap();
    let mut request = Request {
        host: String::new(),
        port: 0,
        method: Bytes::from_static(b"GET"),
        scheme: Bytes::new(),
        authority: Bytes::new(),
        path: Bytes::new(),
        http_version: Bytes::from_static(b"HTTP/1.1"),
        headers: [("Host", "placeholder")].into_iter().collect(),
        body: Body::Empty,
        trailers: None,
        stream: false,
        timestamp_start: None,
        timestamp_end: None,
    };
    request.set_url(url).unwrap();
    let server = ServerConn::new(Some((request.host.clone(), request.port)));
    HttpFlow::new(ClientConn::new(peer, peer, 0.0), server, request, 0.0)
}

fn rules(set: &[(&str, &[&str])]) -> Rules {
    let mut options = RuleOptions::default();
    for (name, values) in set {
        options.set(name, values).unwrap();
    }
    Rules::new(&options).unwrap()
}

/// Runs the request side of the flow through `rules`.
async fn request(rules: &Rules, flow: &mut HttpFlow) {
    rules.request_headers(flow).await;
    rules.request(flow).await;
}

/// Gives the flow `response` and runs the response side through `rules`.
async fn respond(rules: &Rules, flow: &mut HttpFlow, response: Response) {
    flow.response = Some(response);
    rules.response_headers(flow).await;
    flow.live = false;
    rules.response(flow).await;
}

/// A fresh directory for this test's files.
fn scratch(name: &str) -> PathBuf {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .join("rules")
        .join(name);
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn invalid_options_are_reported_with_their_value() {
    let mut options = RuleOptions::default();
    assert!(matches!(
        options.set("nope", &["x"]),
        Err(Error::UnknownOption(_))
    ));
    assert!(options.set("anticache", &["maybe"]).is_err());
    assert!(options.set("stickycookie", &["a", "b"]).is_err());
    for (name, value) in [
        ("map_remote", "/(/x"),
        ("map_remote", r"/a/\2"),
        ("map_local", "/x/no/such/dir/for/mitmora"),
        ("modify_headers", "/~bad/a/b"),
        ("modify_headers", "/a/@no-such-file-for-mitmora"),
        ("modify_body", "/[/x"),
        ("block_list", "/~q"),
        ("block_list", "/~q/abc"),
        ("block_list", "/~q/42"),
        ("stickycookie", "~nope"),
    ] {
        let mut options = RuleOptions::default();
        options.set(name, &[value]).unwrap();
        match Rules::new(&options) {
            Err(Error::InvalidOption {
                option, value: v, ..
            }) => {
                assert_eq!((option.as_str(), v.as_str()), (name, value));
            }
            other => panic!("{name} {value:?} gave {other:?}"),
        }
    }
    assert!(Rules::new(&RuleOptions::default()).unwrap().is_empty());
}

#[tokio::test]
async fn modify_headers_replaces_and_removes_headers_on_both_sides() {
    let dir = scratch("modify_headers");
    let value_file = dir.join("token.txt");
    std::fs::write(&value_file, "from-file").unwrap();
    let file_rule = format!("/~q/X-Token/@{}", value_file.display());
    let rules = rules(&[(
        "modify_headers",
        &[
            "/User-Agent/mitmora-test",
            "/~s/Server/",
            "|~u mitmora|X-Tab|a\\tb",
            &file_rule,
        ],
    )]);
    let mut flow = flow("http://mitmora.com/");
    flow.request.headers.append("user-agent", "curl");
    flow.request.headers.append("User-Agent", "again");
    request(&rules, &mut flow).await;

    let headers = &flow.request.headers;
    assert_eq!(headers.get_all("user-agent").count(), 1);
    assert_eq!(headers.get_str("user-agent"), Some("mitmora-test"));
    assert_eq!(headers.get("x-tab"), Some(&b"a\tb"[..]));
    assert_eq!(headers.get_str("x-token"), Some("from-file"));

    let response: Headers = [("Server", "nginx")].into_iter().collect();
    respond(&rules, &mut flow, Response::new(200, response, "")).await;
    let headers = &flow.response.as_ref().unwrap().headers;
    assert!(
        !headers.contains("server"),
        "an empty value removes the header"
    );
    assert_eq!(headers.get_str("user-agent"), Some("mitmora-test"));
}

#[tokio::test]
async fn modify_body_rewrites_decoded_bodies() {
    let rules = rules(&[("modify_body", &["/~q/secret/hidden", "/~s/a.b/[\\n]"])]);
    let mut flow = flow("http://mitmora.com/");
    flow.request.set_body("my secret, your secret");
    request(&rules, &mut flow).await;
    assert_eq!(flow.request.body.as_bytes(), b"my hidden, your hidden");
    assert_eq!(flow.request.headers.get_str("content-length"), Some("22"));

    let compressed = mitmora_proto::encoding::encode(b"xa\nbx", "gzip").unwrap();
    let headers: Headers = [("Content-Encoding", "gzip")].into_iter().collect();
    respond(&rules, &mut flow, Response::new(200, headers, compressed)).await;
    let response = flow.response.unwrap();
    let decoded =
        mitmora_proto::encoding::decode(response.body.as_bytes(), "gzip", 1 << 20).unwrap();
    assert_eq!(
        decoded, b"x[\n]x",
        "`.` matches newlines; `\\n` was unescaped"
    );
}

#[tokio::test]
async fn map_remote_rewrites_the_url_and_host() {
    let rules = rules(&[(
        "map_remote",
        &[r"|^https?://api\.mitmora\.com/v1/(\w+)|http://localhost:8000/\g<1>.json"],
    )]);
    let mut api = flow("https://api.mitmora.com/v1/users?page=2");
    request(&rules, &mut api).await;
    assert_eq!(api.request.url(), "http://localhost:8000/users.json?page=2");
    assert_eq!(api.request.headers.get_str("host"), Some("localhost:8000"));

    let mut other = flow("https://mitmora.org/v1/users");
    request(&rules, &mut other).await;
    assert_eq!(other.request.url(), "https://mitmora.org/v1/users");
}

#[tokio::test]
async fn map_local_serves_files_and_directories() {
    let dir = scratch("map_local");
    std::fs::create_dir_all(dir.join("site/docs")).unwrap();
    std::fs::write(dir.join("site/app.js"), "console.log(1)").unwrap();
    std::fs::write(dir.join("site/docs/index.html"), "<h1>docs</h1>").unwrap();
    std::fs::write(dir.join("user.json"), "{}").unwrap();
    let site = format!("|mitmora.com/static|{}", dir.join("site").display());
    let user = format!("|~u /api/user|.|{}", dir.join("user.json").display());
    let rules = rules(&[("map_local", &[site.as_str(), user.as_str()])]);

    let serve = async |url: &str| {
        let mut flow = flow(url);
        request(&rules, &mut flow).await;
        flow.response
    };
    let app = serve("http://mitmora.com/static/app.js?v=3").await.unwrap();
    assert_eq!(
        (app.status_code, app.body.as_bytes()),
        (200, &b"console.log(1)"[..])
    );
    assert_eq!(app.headers.get_str("content-type"), Some("text/javascript"));
    let docs = serve("http://mitmora.com/static/docs/").await.unwrap();
    assert_eq!(docs.body.as_bytes(), b"<h1>docs</h1>");
    let user = serve("http://mitmora.com/api/user/7").await.unwrap();
    assert_eq!(
        user.headers.get_str("content-type"),
        Some("application/json")
    );
    let missing = serve("http://mitmora.com/static/missing.css")
        .await
        .unwrap();
    assert_eq!(missing.status_code, 404);
    assert!(
        serve("http://mitmora.com/static/../user.json")
            .await
            .is_none(),
        "paths leaving the directory have no candidates and go to the server, as in mitmproxy"
    );
    assert!(serve("http://mitmora.com/other").await.is_none());
}

#[tokio::test]
async fn block_list_answers_or_kills() {
    let rules = rules(&[(
        "block_list",
        &[
            "/~d ads.mitmora/404",
            "/~d tracker.mitmora/444",
            "/~d ads.mitmora & ~u gif/410",
        ],
    )]);
    let mut ad = flow("http://ads.mitmora/banner.png");
    request(&rules, &mut ad).await;
    let response = ad.response.unwrap();
    assert_eq!(response.status_code, 404);
    assert!(
        response
            .headers
            .get_str("server")
            .unwrap()
            .starts_with("Mitmora ")
    );

    let mut gif = flow("http://ads.mitmora/pixel.gif");
    request(&rules, &mut gif).await;
    assert_eq!(
        gif.response.unwrap().status_code,
        410,
        "the last matching rule wins"
    );

    let mut tracker = flow("http://tracker.mitmora/");
    request(&rules, &mut tracker).await;
    assert!(tracker.is_killed() && tracker.response.is_none());

    let mut fine = flow("http://mitmora.com/");
    request(&rules, &mut fine).await;
    assert!(fine.response.is_none() && fine.error.is_none());
}

#[tokio::test]
async fn anticache_and_anticomp_adjust_request_headers() {
    let rules = rules(&[("anticache", &["true"]), ("anticomp", &["on"])]);
    let mut flow = flow("http://mitmora.com/");
    for (name, value) in [
        ("If-None-Match", "\"etag\""),
        ("If-Modified-Since", "yesterday"),
        ("Accept-Encoding", "gzip, br"),
    ] {
        flow.request.headers.append(name, value);
    }
    request(&rules, &mut flow).await;
    let headers = &flow.request.headers;
    assert!(!headers.contains("if-none-match") && !headers.contains("if-modified-since"));
    assert_eq!(headers.get_str("accept-encoding"), Some("identity"));
}

#[tokio::test]
async fn sticky_cookies_follow_matching_requests() {
    let rules = rules(&[("stickycookie", &["~d mitmora.com"])]);
    let mut login = flow("http://www.mitmora.com/login");
    let headers: Headers = [
        ("Set-Cookie", "session=abc; Path=/; HttpOnly"),
        ("Set-Cookie", "theme=dark; Domain=mitmora.com; Path=/app"),
        ("Set-Cookie", "evil=1; Domain=other.com"),
    ]
    .into_iter()
    .collect();
    request(&rules, &mut login).await;
    respond(&rules, &mut login, Response::new(200, headers, "")).await;

    let cookie = async |url: &str| {
        let mut flow = flow(url);
        flow.request.headers.append("Cookie", "client=1");
        request(&rules, &mut flow).await;
        flow.request.headers.get_str("cookie").map(str::to_owned)
    };
    assert_eq!(
        cookie("http://www.mitmora.com/app/x").await.as_deref(),
        Some("session=abc; theme=dark")
    );
    assert_eq!(
        cookie("http://www.mitmora.com/").await.as_deref(),
        Some("session=abc")
    );
    assert_eq!(
        cookie("http://api.mitmora.com/app").await.as_deref(),
        Some("theme=dark")
    );
    assert_eq!(
        cookie("http://www.mitmora.com:8080/").await.as_deref(),
        Some("client=1"),
        "another port"
    );
    assert_eq!(
        cookie("http://www.other.com/").await.as_deref(),
        Some("client=1"),
        "not selected by the filter"
    );

    let mut logout = flow("http://www.mitmora.com/logout");
    let expire: Headers = [("Set-Cookie", "session=; Max-Age=0")]
        .into_iter()
        .collect();
    request(&rules, &mut logout).await;
    respond(&rules, &mut logout, Response::new(200, expire, "")).await;
    assert_eq!(
        cookie("http://www.mitmora.com/").await.as_deref(),
        Some("client=1")
    );
}

#[tokio::test]
async fn rules_given_as_values_run_after_option_rules_without_escapes() {
    let mut options = RuleOptions::default();
    options.set("modify_headers", &["/X-Order/option"]).unwrap();
    let rule = |name: &str, filter: Option<&str>, kind| Rule {
        name: name.to_owned(),
        filter: filter.map(|filter| Filter::parse(filter).unwrap()),
        kind,
    };
    let mut rules = Rules::new(&options).unwrap();
    for added in [
        rule(
            "pack/order",
            None,
            RuleKind::ModifyHeaders {
                name: "X-Order".into(),
                value: Some(Replacement::Literal(Bytes::from_static(b"pack\\n"))),
            },
        ),
        rule("pack/all", None, RuleKind::Block { status: 418 }),
    ] {
        rules.add_rule(added).unwrap();
    }
    let mut flow = flow("http://mitmora.com/");
    request(&rules, &mut flow).await;
    let values: Vec<&[u8]> = flow.request.headers.get_all("x-order").collect();
    assert_eq!(values, [&b"option"[..], b"pack\\n"]);
    assert_eq!(
        flow.response.unwrap().status_code,
        418,
        "no filter blocks everything"
    );

    let invalid = rules.add_rule(rule("pack/bad", None, RuleKind::Block { status: 7 }));
    assert!(matches!(invalid, Err(Error::InvalidRule { name, .. }) if name == "pack/bad"));
}

#[tokio::test]
async fn sticky_cookies_respect_secure_and_lifetime() {
    let rules = rules(&[("stickycookie", &["~d mitmora.com"])]);
    let mut login = flow("https://www.mitmora.com/login");
    let headers: Headers = [
        ("Set-Cookie", "token=s; Secure"),
        ("Set-Cookie", "brief=b; Max-Age=1"),
        ("Set-Cookie", "plain=p"),
    ]
    .into_iter()
    .collect();
    request(&rules, &mut login).await;
    respond(&rules, &mut login, Response::new(200, headers, "")).await;

    let cookie = async |url: &str| {
        let mut flow = flow(url);
        request(&rules, &mut flow).await;
        flow.request.headers.get_str("cookie").map(str::to_owned)
    };
    assert_eq!(
        cookie("https://www.mitmora.com/").await.as_deref(),
        Some("token=s; brief=b; plain=p")
    );
    assert_eq!(
        cookie("http://www.mitmora.com:443/").await.as_deref(),
        Some("brief=b; plain=p"),
        "a Secure cookie never goes over plain HTTP"
    );
    tokio::time::sleep(std::time::Duration::from_millis(1100)).await;
    assert_eq!(
        cookie("https://www.mitmora.com/").await.as_deref(),
        Some("token=s; plain=p"),
        "an expired cookie is no longer sent"
    );
}
