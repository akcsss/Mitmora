//! Reading `plugin.json`: what is accepted, and how problems are reported.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "tests fail by panicking"
)]

use mitmora_plugin_api::{
    API_VERSION, Author, Descriptor, Error, FlowAccess, HookName, Origin, PluginKind, Version,
};
use serde_json::{Value, json};

/// A minimal valid descriptor with `changes` merged in (`null` removes a field).
fn descriptor(changes: Value) -> String {
    let mut base = json!({
        "id": "com.mitmora.rewrite",
        "name": "Rewrite",
        "version": "1.2.0",
        "compatibility": { "apiVersion": "^1" },
    });
    for (key, value) in changes.as_object().unwrap() {
        match value {
            Value::Null => base.as_object_mut().unwrap().remove(key),
            value => base
                .as_object_mut()
                .unwrap()
                .insert(key.clone(), value.clone()),
        };
    }
    base.to_string()
}

fn parse(changes: Value) -> Result<Descriptor, Error> {
    Descriptor::parse(&descriptor(changes), Origin::External)
}

/// The problems of an invalid descriptor, as `path: message` lines.
fn issues(changes: Value) -> Vec<String> {
    match parse(changes) {
        Err(Error::Invalid(issues)) => issues.iter().map(ToString::to_string).collect(),
        other => panic!("expected validation problems, got {other:?}"),
    }
}

#[test]
fn a_script_plugin_with_a_flow_hook_is_read_completely() {
    let plugin = parse(json!({
        "author": { "name": "Jane", "url": "https://mitmora.com" },
        "description": "Fakes API answers",
        "main": "dist/index.js",
        "permissions": { "flows": "write", "fetch": ["api.mitmora.com"] },
        "depends": [{ "id": "com.mitmora.base", "version": ">=2", "optional": true }],
        "extensions": {
            "mitmora.flowHook": [
                { "id": "fake", "hooks": ["requestHeaders", "response"], "match": "~d mitmora.com" }
            ]
        },
        "actions": [
            { "id": "toggle", "text": { "key": "toggle-fake", "default": "Fake answers" },
              "groups": ["MainMenu.Tools", "fakes"], "shortcut": "ctrl+alt+f" }
        ],
        "actionGroups": [{ "id": "fakes", "text": "Fakes", "popup": true,
                           "groups": ["FlowContextMenu"] }],
    }))
    .unwrap();

    assert_eq!(plugin.id().as_str(), "com.mitmora.rewrite");
    assert_eq!(plugin.version(), &Version::new(1, 2, 0));
    assert_eq!(plugin.kind(), PluginKind::Script);
    assert!(matches!(plugin.author(), Some(Author::Details { name, .. }) if name == "Jane"));
    assert_eq!(plugin.permissions().flows, FlowAccess::Write);
    assert!(plugin.depends()[0].optional);
    let hook = &plugin.flow_hooks()[0];
    assert_eq!(hook.hooks, [HookName::RequestHeaders, HookName::Response]);
    assert_eq!(hook.filter, "~d mitmora.com");
    let shortcut = plugin.actions()[0].shortcut.as_ref().unwrap();
    assert_eq!(shortcut.to_string(), "Ctrl+Alt+F");
    assert!(plugin.check_compatibility(&API_VERSION).is_ok());
}

#[test]
fn plugins_without_a_script_are_resource_plugins() {
    let plugin = parse(json!({
        "extensions": { "mitmora.locale": [{ "language": "ja", "file": "ja.ftl" }] }
    }))
    .unwrap();
    assert_eq!(plugin.kind(), PluginKind::Resource);
    assert!(plugin.flow_hooks().is_empty());
    assert_eq!(plugin.extensions().len(), 1);
}

#[test]
fn malformed_values_report_their_line_and_column() {
    let json = "{\n  \"id\": \"Com.Mitmora\",\n  \"name\": \"x\"\n}";
    let Err(Error::Syntax {
        line,
        column,
        message,
    }) = Descriptor::parse(json, Origin::External)
    else {
        panic!("expected a syntax error");
    };
    assert_eq!((line, column), (2, 21));
    assert!(
        message.starts_with("invalid plugin id `Com.Mitmora`"),
        "{message}"
    );

    let error = parse(json!({ "colour": "red" })).unwrap_err();
    assert!(
        error.to_string().contains("unknown field `colour`"),
        "{error}"
    );
    let error = parse(json!({ "main": "../evil.js" })).unwrap_err();
    assert!(
        error.to_string().contains("invalid path `../evil.js`"),
        "{error}"
    );
}

#[test]
fn every_problem_is_listed_with_its_location() {
    let problems = issues(json!({
        "id": "mitmora.fake",
        "name": " ",
        "depends": [{ "id": "mitmora.fake" }],
    }));
    assert_eq!(
        problems,
        [
            "id: the `mitmora` namespace is reserved for bundled plugins",
            "name: give a name of 1 to 100 characters",
            "depends[0].id: a plugin cannot depend on itself",
        ]
    );
    let error = parse(json!({ "name": "" })).unwrap_err();
    assert_eq!(
        error.to_string(),
        "plugin.json is invalid:\n  - name: give a name of 1 to 100 characters"
    );
}

#[test]
fn bundled_plugins_may_use_the_mitmora_namespace_but_no_script() {
    let json = descriptor(json!({ "id": "mitmora.rules" }));
    let plugin = Descriptor::parse(&json, Origin::Bundled).unwrap();
    assert_eq!(plugin.kind(), PluginKind::Bundled);
    let json = descriptor(json!({ "id": "mitmora.rules", "main": "index.js" }));
    assert!(Descriptor::parse(&json, Origin::Bundled).is_err());
}

#[test]
fn extensions_must_target_points_the_plugin_can_see() {
    let problems = issues(json!({
        "extensionPoints": [
            { "name": "com.other.schemaProvider" },
            { "name": "com.mitmora.rewrite.rewriter" },
            { "name": "com.mitmora.rewrite.rewriter" },
        ],
        "extensions": {
            "mitmora.unknownPoint": [{}],
            "mitmora.flowHook": [{ "id": "x", "hooks": ["request"], "match": "~all" }],
            "com.mitmora.rewrite.undeclared": [{}],
            "com.other.schemaProvider": [{}],
        },
    }));
    assert_eq!(
        problems,
        [
            "extensionPoints[0].name: name the point after the plugin, such as \
             `com.mitmora.rewrite.schemaProvider`",
            "extensionPoints[2].name: `com.mitmora.rewrite.rewriter` is declared twice",
            "extensions.\"com.mitmora.rewrite.undeclared\": declare \
             `com.mitmora.rewrite.undeclared` in `extensionPoints` first",
            "extensions.\"com.other.schemaProvider\": add `com.other`, which declares \
             `com.other.schemaProvider`, to `depends`",
            "extensions.\"mitmora.flowHook\": `mitmora.flowHook` extensions need code: add a \
             script (`main`)",
            "extensions.\"mitmora.unknownPoint\": `mitmora.unknownPoint` is not an extension \
             point of plugin API v1",
        ]
    );
}

#[test]
fn flow_hooks_need_stages_a_filter_and_unique_ids() {
    let problems = issues(json!({
        "main": "index.js",
        "permissions": { "flows": "write" },
        "extensions": { "mitmora.flowHook": [
            { "id": "a", "hooks": [], "match": "~all" },
            { "id": "a", "hooks": ["request", "request"], "match": " " },
            { "id": "b", "hooks": ["request"] },
        ]},
    }));
    let path = "extensions.\"mitmora.flowHook\"";
    assert_eq!(
        problems,
        [
            format!("{path}[1].id: `a` is used twice"),
            format!("{path}[0].hooks: name at least one stage"),
            format!("{path}[1].hooks: a stage is listed twice"),
            format!("{path}[1].match: give a filter; `~all` matches every flow"),
            format!("{path}[2]: missing field `match`"),
        ]
    );
}

#[test]
fn actions_need_unique_ids_known_groups_and_no_cycles() {
    let problems = issues(json!({
        "actions": [
            { "id": "copy", "text": "Copy", "groups": ["Nowhere"] },
            { "id": "copy", "text": "" },
        ],
        "actionGroups": [
            { "id": "a", "text": "A", "groups": ["b"] },
            { "id": "b", "text": "B", "groups": ["a"] },
        ],
    }));
    assert_eq!(problems.len(), 5, "{problems:#?}");
    assert_eq!(problems[0], "actions[1].id: `copy` is used twice");
    assert!(problems[1].starts_with("actions[0].groups[0]: unknown group `Nowhere`"));
    assert_eq!(problems[2], "actions[1].text: text must not be empty");
    assert_eq!(
        problems[3],
        "actionGroups[0].groups: the group ends up inside itself"
    );
    assert_eq!(
        problems[4],
        "actionGroups[1].groups: the group ends up inside itself"
    );
}

#[test]
fn only_scripts_ask_for_permissions_and_scripts_are_javascript() {
    let problems = issues(json!({ "permissions": { "clipboard": true } }));
    assert_eq!(
        problems,
        ["permissions: only plugins with a script (`main`) use permissions"]
    );
    let problems = issues(json!({ "main": "index.ts" }));
    assert_eq!(problems, ["main: the entry point must be a `.js` file"]);
}

#[test]
fn plugins_for_another_api_version_are_refused_with_the_reason() {
    let plugin = parse(json!({ "compatibility": { "apiVersion": ">=2" } })).unwrap();
    let error = plugin.check_compatibility(&API_VERSION).unwrap_err();
    assert_eq!(
        error.to_string(),
        format!(
            "com.mitmora.rewrite needs plugin API >=2, but this Mitmora provides {API_VERSION}"
        )
    );
    assert!(parse(json!({ "compatibility": null })).is_err());
}
