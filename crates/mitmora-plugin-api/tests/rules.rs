//! Rule packs: `mitmora.rule` extensions in a resource plugin.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "tests fail by panicking"
)]

use mitmora_plugin_api::{Descriptor, Error, Origin, PluginKind, RuleAction};
use serde_json::{Value, json};

fn pack(rules: Value) -> Result<Descriptor, Error> {
    let descriptor = json!({
        "id": "com.mitmora.mocks",
        "name": "Mocks",
        "version": "1.0.0",
        "compatibility": { "apiVersion": "^1" },
        "extensions": { "mitmora.rule": rules },
    });
    Descriptor::parse(&descriptor.to_string(), Origin::External)
}

fn issues(rules: Value) -> Vec<String> {
    match pack(rules) {
        Err(Error::Invalid(issues)) => issues.iter().map(ToString::to_string).collect(),
        other => panic!("expected validation problems, got {other:?}"),
    }
}

#[test]
fn a_rule_pack_is_a_resource_plugin_with_typed_rules() {
    let descriptor = pack(json!([
        { "id": "user", "type": "mapLocal", "match": "~d api.mitmora.com",
          "url": "/user$", "file": "responses/user.json" },
        { "id": "staging", "type": "mapRemote", "url": "^https://api\\.", "replacement": "https://staging." },
        { "id": "debug", "type": "modifyHeaders", "name": "X-Debug", "value": "1" },
        { "id": "strip", "type": "modifyHeaders", "name": "Server" },
        { "id": "body", "type": "modifyBody", "pattern": "a.b", "file": "body.txt" },
        { "id": "ads", "type": "block", "match": "~d ads.mitmora.com", "status": 444 },
    ]))
    .unwrap();
    assert_eq!(descriptor.kind(), PluginKind::Resource);
    let rules = descriptor.rules();
    assert_eq!(rules.len(), 6);
    assert_eq!(rules[0].id.as_str(), "user");
    assert_eq!(rules[0].filter.as_deref(), Some("~d api.mitmora.com"));
    let RuleAction::MapLocal { url, file } = &rules[0].action else {
        panic!("{:?}", rules[0].action);
    };
    assert_eq!(
        (url.as_str(), file.as_str()),
        ("/user$", "responses/user.json")
    );
    assert!(rules[2].filter.is_none());
    assert!(matches!(
        &rules[3].action,
        RuleAction::ModifyHeaders {
            value: None,
            file: None,
            ..
        }
    ));
    assert_eq!(rules[5].action, RuleAction::Block { status: 444 });
}

#[test]
fn invalid_rules_are_listed_with_their_location() {
    let problems = issues(json!([
        { "id": "a", "type": "teleport" },
        { "id": "b", "type": "block", "status": 42 },
        { "id": "c", "type": "modifyHeaders", "name": " ", "value": "1", "file": "v.txt" },
        { "id": "d", "type": "mapLocal", "url": "x", "file": "../secret" },
        { "id": "e", "type": "block", "status": 404, "extra": true },
        { "type": "block", "status": 404 },
        { "id": "a", "type": "block", "status": 404, "match": 3 },
    ]));
    let path = "extensions.\"mitmora.rule\"";
    let expected = [
        format!("{path}[6].id: `a` is used twice"),
        format!(
            "{path}[0]: unknown variant `teleport`, expected one of `mapLocal`, `mapRemote`, `modifyHeaders`, `modifyBody`, `block`"
        ),
        format!("{path}[1].status: give a status code from 100 to 999"),
        format!("{path}[2].name: give a header name"),
        format!("{path}[2]: give either `value` or `file`, not both"),
    ];
    assert_eq!(problems[..5], expected);
    assert!(
        problems[5].starts_with(&format!("{path}[3]: ")),
        "{}",
        problems[5]
    );
    assert!(
        problems[6].starts_with(&format!("{path}[4]: unknown field `extra`")),
        "{}",
        problems[6]
    );
    assert_eq!(problems[7], format!("{path}[5]: missing field `id`"));
    assert!(
        problems[8].starts_with(&format!("{path}[6].match: invalid type")),
        "{}",
        problems[8]
    );
    assert_eq!(problems.len(), 9);
}
