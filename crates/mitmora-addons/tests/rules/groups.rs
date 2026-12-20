//! Group actions operate on the same HTTP messages as standard option lines.

use super::*;
use mitmora_addons::rules::{
    FieldKind, FieldRule, GroupAction, JsonCondition, MessageSide, NamedRule, NetworkAction,
    NetworkRule, RuleGroup,
};
use mitmora_model::{RuleOutcome, RuleSource, RuleStage};
use mitmora_proto::encoding;

fn field(side: MessageSide, field: FieldKind, name: &str, value: &str) -> FieldRule {
    FieldRule {
        side,
        field,
        name: name.into(),
        value: value.into(),
        filter: "~all".into(),
        condition: None,
    }
}

fn group(actions: Vec<GroupAction>) -> RuleGroup {
    RuleGroup {
        name: "demo".into(),
        enabled: true,
        exclusive: false,
        rules: actions
            .into_iter()
            .enumerate()
            .map(|(n, action)| NamedRule {
                name: format!("entry {n}"),
                enabled: true,
                action,
            })
            .collect(),
    }
}

fn compile(group: RuleGroup) -> Result<Rules, Error> {
    Rules::new(&RuleOptions {
        groups: vec![group],
        ..Default::default()
    })
}

#[tokio::test]
async fn json_targets_only_one_nested_token_and_compares_typed_values_on_gzip() {
    let mut edit = field(
        MessageSide::Request,
        FieldKind::Json,
        "/a~1b/0/~0key",
        "true",
    );
    edit.condition = Some(JsonCondition {
        side: MessageSide::Request,
        pointer: "/id".into(),
        value: "12".into(),
    });
    let rules = compile(group(vec![GroupAction::Field(edit)])).unwrap();
    let mut f = flow("https://api.test/orders");
    let raw = br#"{ "id": 12, "extra":false, "a/b":[{"~key":false}], "n":1.000, "extra":2 }"#;
    f.request.headers.set("Content-Encoding", "gzip");
    f.request.set_body(encoding::encode(raw, "gzip").unwrap());
    request(&rules, &mut f).await;
    let bytes = encoding::decode(f.request.body.as_bytes(), "gzip", 4096).unwrap();
    assert_eq!(
        bytes,
        br#"{ "id": 12, "extra":false, "a/b":[{"~key":true}], "n":1.000, "extra":2 }"#
    );
    let step = &f.rule_trace.steps()[0];
    assert!(matches!(step.key.source, RuleSource::Group { .. }));
    assert_eq!(step.stage, RuleStage::Request);
    assert_eq!(step.outcome, RuleOutcome::Applied);
    let text = encoding::encode(br#"{"id":"12"}"#, "gzip").unwrap();
    f.request.set_body(text.clone());
    request(&rules, &mut f).await;
    assert_eq!(f.request.body.as_bytes(), text);
    assert_eq!(
        f.rule_trace.steps().last().unwrap().outcome,
        RuleOutcome::FilterMismatch
    );
}

#[tokio::test]
async fn cookies_preserve_attributes_and_dynamic_headers_wait_for_the_selected_body() {
    let mut header = field(
        MessageSide::Response,
        FieldKind::Header,
        "X-Origin",
        "{{origin}};{{client_ip}};{{method}}",
    );
    header.condition = Some(JsonCondition {
        side: MessageSide::Response,
        pointer: "/ok".into(),
        value: "true".into(),
    });
    let mut impossible = header.clone();
    impossible.side = MessageSide::Request;
    assert!(compile(group(vec![GroupAction::Field(impossible)])).is_err());
    let rules = compile(group(vec![
        GroupAction::Field(field(MessageSide::Request, FieldKind::Cookie, "id", "2")),
        GroupAction::Field(field(MessageSide::Response, FieldKind::Cookie, "id", "3")),
        GroupAction::Field(header),
    ]))
    .unwrap();
    let mut f = flow("https://api.test:8443/orders");
    f.request
        .headers
        .append("Cookie", "other=1; id=old; theme=b");
    f.request.headers.append("Cookie", "more=2");
    request(&rules, &mut f).await;
    assert_eq!(
        f.request.headers.get_str("cookie"),
        Some("other=1; id=2; theme=b")
    );
    assert_eq!(f.request.headers.get_all("cookie").count(), 2);
    let mut headers = Headers::new();
    headers.append("Set-Cookie", "id=old; HttpOnly; Path=/");
    headers.append("Set-Cookie", "other=1; id=attribute");
    f.response = Some(Response::new(200, headers, r#"{"ok":true}"#));
    rules.response_headers(&mut f).await;
    assert!(!f.response.as_ref().unwrap().headers.contains("X-Origin"));
    rules.response(&mut f).await;
    let headers = &f.response.unwrap().headers;
    assert_eq!(
        headers.get_str("X-Origin"),
        Some("https://api.test:8443;127.0.0.1;GET")
    );
    assert_eq!(
        headers.get_all("set-cookie").collect::<Vec<_>>(),
        [
            b"id=3; HttpOnly; Path=/".as_slice(),
            b"other=1; id=attribute"
        ]
    );
}

#[tokio::test]
async fn exclusive_groups_select_one_and_tunnel_effects_only_run_on_connect() {
    let mut g = group(vec![
        GroupAction::Standard {
            option: "modify_headers".into(),
            value: "/X-Mode/test".into(),
        },
        GroupAction::Network(NetworkRule {
            filter: "~d api.test".into(),
            tunnel: true,
            action: NetworkAction::Delay,
            amount: 123,
        }),
    ]);
    g.set_exclusive(true);
    assert!(!g.rules[1].enabled);
    g.set_enabled(1, true);
    assert!(!g.rules[0].enabled);
    let rules = compile(g).unwrap();
    let mut f = flow("https://api.test/");
    request(&rules, &mut f).await;
    assert!(!f.request.headers.contains("X-Mode"));
    assert_eq!(f.network.delay_ms, 0);
    rules.http_connect(&mut f).await;
    assert_eq!(f.network.delay_ms, 123);
    assert!(rules.definitions().iter().any(|r| !r.enabled));
}

#[test]
fn malformed_values_and_late_filters_are_rejected_at_compile_time() {
    let mut request_only = field(MessageSide::Request, FieldKind::Header, "X", "y");
    request_only.filter = "~c 200".into();
    for invalid in [
        request_only,
        field(MessageSide::Request, FieldKind::Header, "X", "{{secret}}"),
        field(
            MessageSide::Response,
            FieldKind::Cookie,
            "S",
            "x; Domain=elsewhere",
        ),
        field(
            MessageSide::Response,
            FieldKind::Cookie,
            "S",
            "bad\x1bvalue",
        ),
        field(MessageSide::Response, FieldKind::Json, "/a~2", "1"),
        field(MessageSide::Response, FieldKind::Json, "/key", "not JSON"),
    ] {
        assert!(compile(group(vec![GroupAction::Field(invalid)])).is_err());
    }
    assert!(
        compile(group(vec![GroupAction::Network(NetworkRule {
            filter: "~bs message".into(),
            tunnel: false,
            action: NetworkAction::Timeout,
            amount: 1
        })]))
        .is_err()
    );
}
