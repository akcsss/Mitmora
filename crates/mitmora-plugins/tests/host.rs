//! Loading bundled plugins and running their flow hooks.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "tests fail by panicking"
)]

use std::net::{Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use bytes::Bytes;
use mitmora_model::{Body, ClientConn, HttpFlow, Request, ServerConn};
use mitmora_plugin_api::{ExtensionPointName, HookName, PluginId};
use mitmora_plugins::{
    BuiltinPlugin, FlowHookHandler, LoadFailure, PluginHost, PluginHostBuilder, PluginStatus,
};
use mitmora_proxy::Addon;

/// A bundled plugin built from descriptor text, with recording handlers for its hooks.
struct TestPlugin {
    json: String,
    calls: Arc<Mutex<Vec<String>>>,
}

impl BuiltinPlugin for TestPlugin {
    fn descriptor(&self) -> &str {
        &self.json
    }

    fn flow_hook(&self, id: &str) -> Option<Arc<dyn FlowHookHandler>> {
        (id != "unimplemented").then(|| {
            Arc::new(Tagger {
                id: id.to_owned(),
                calls: Arc::clone(&self.calls),
            }) as Arc<dyn FlowHookHandler>
        })
    }
}

/// Adds an `x-hook` header naming itself and records the call.
struct Tagger {
    id: String,
    calls: Arc<Mutex<Vec<String>>>,
}

#[async_trait]
impl FlowHookHandler for Tagger {
    async fn http(&self, stage: HookName, flow: &mut HttpFlow) {
        self.calls
            .lock()
            .unwrap()
            .push(format!("{}:{stage:?}", self.id));
        flow.request.headers.append("x-hook", self.id.clone());
    }
}

/// A descriptor for API `^1` unless `extra` states its own compatibility.
fn descriptor(id: &str, extra: &str) -> String {
    let compatibility = match extra.contains("compatibility") {
        true => "",
        false => r#", "compatibility": {"apiVersion": "^1"}"#,
    };
    format!(r#"{{"id": "{id}", "name": "{id}", "version": "1.0.0" {compatibility} {extra}}}"#)
}

fn plugin(id: &str, extra: &str, calls: &Arc<Mutex<Vec<String>>>) -> Arc<dyn BuiltinPlugin> {
    Arc::new(TestPlugin {
        json: descriptor(id, extra),
        calls: Arc::clone(calls),
    })
}

fn hook(id: &str, stages: &str, filter: &str) -> String {
    format!(r#"{{"id": "{id}", "hooks": [{stages}], "match": "{filter}"}}"#)
}

fn flow(host: &str) -> HttpFlow {
    let peer = SocketAddr::from((Ipv4Addr::LOCALHOST, 1));
    let request = Request {
        host: host.into(),
        port: 80,
        method: Bytes::from_static(b"GET"),
        scheme: Bytes::from_static(b"http"),
        authority: Bytes::new(),
        path: Bytes::from_static(b"/"),
        http_version: Bytes::from_static(b"HTTP/1.1"),
        headers: [("Host", host.to_owned())].into_iter().collect(),
        body: Body::Empty,
        trailers: None,
        stream: false,
        timestamp_start: None,
        timestamp_end: None,
    };
    let server = ServerConn::new(Some((host.into(), 80)));
    HttpFlow::new(ClientConn::new(peer, peer, 0.0), server, request, 0.0)
}

fn id(text: &str) -> PluginId {
    text.parse().unwrap()
}

fn status(host: &PluginHost, plugin: &str) -> PluginStatus {
    host.plugin(&id(plugin)).unwrap().status().clone()
}

#[tokio::test]
async fn hooks_run_in_load_order_for_matching_flows_at_their_stages() {
    let calls = Arc::new(Mutex::new(Vec::new()));
    let hooks = |list: &[String]| {
        format!(
            r#", "extensions": {{"mitmora.flowHook": [{}]}}"#,
            list.join(",")
        )
    };
    let app = hooks(&[hook("app", r#""request""#, "~d mitmora")]);
    let lib = hooks(&[
        hook("lib", r#""request", "response""#, "~all"),
        hook("unimplemented", r#""request""#, "~all"),
    ]);
    let host = PluginHost::builder()
        .bundled(plugin(
            "mitmora.app",
            &format!(r#", "depends": [{{"id": "mitmora.lib"}}] {app}"#),
            &calls,
        ))
        .bundled(plugin("mitmora.lib", &lib, &calls))
        .build();
    let addon = host.flow_hooks();

    let mut matching = flow("mitmora.com");
    addon.request(&mut matching).await;
    let tags: Vec<&[u8]> = matching.request.headers.get_all("x-hook").collect();
    assert_eq!(
        tags,
        [&b"lib"[..], b"app"],
        "the dependency's hook runs first"
    );

    let mut other = flow("other.test");
    addon.request(&mut other).await;
    addon.request_headers(&mut other).await;
    assert_eq!(
        other.request.headers.get_all("x-hook").count(),
        1,
        "only lib's ~all hook"
    );
    assert_eq!(
        *calls.lock().unwrap(),
        ["lib:Request", "app:Request", "lib:Request"],
        "no hook asked for requestHeaders"
    );
    let warnings = host.plugin(&id("mitmora.lib")).unwrap().warnings();
    assert_eq!(
        warnings,
        ["flow hook `unimplemented` has no implementation"]
    );
}

#[test]
fn failures_are_explained_and_spread_to_dependents() {
    let calls = Arc::new(Mutex::new(Vec::new()));
    let bad_filter = format!(
        r#", "extensions": {{"mitmora.flowHook": [{}]}}"#,
        hook("broken", r#""request""#, "~d (")
    );
    let depends_on = |target: &str| format!(r#", "depends": [{{"id": "{target}"}}]"#);
    let host = PluginHost::builder()
        .bundled(plugin("mitmora.broken", &bad_filter, &calls))
        .bundled(plugin(
            "mitmora.uses-broken",
            &depends_on("mitmora.broken"),
            &calls,
        ))
        .bundled(plugin(
            "mitmora.future",
            r#", "compatibility": {"apiVersion": ">=2"}"#,
            &calls,
        ))
        .bundled(plugin("mitmora.off", "", &calls))
        .bundled(plugin(
            "mitmora.uses-off",
            &depends_on("mitmora.off"),
            &calls,
        ))
        .bundled(plugin("mitmora.off", "", &calls))
        .disable(id("mitmora.off"))
        .build();

    let PluginStatus::Failed(LoadFailure::InvalidFilter {
        extension: hook, ..
    }) = status(&host, "mitmora.broken")
    else {
        panic!("expected an invalid filter");
    };
    assert_eq!(hook, "broken");
    let failure = |plugin| match status(&host, plugin) {
        PluginStatus::Failed(failure) => failure.to_string(),
        other => format!("{other:?}"),
    };
    assert_eq!(
        failure("mitmora.uses-broken"),
        "requires `mitmora.broken`, which could not be loaded"
    );
    assert_eq!(
        failure("mitmora.future"),
        format!(
            "needs plugin API >=2, but this Mitmora provides {}",
            mitmora_plugin_api::API_VERSION
        )
    );
    assert_eq!(status(&host, "mitmora.off"), PluginStatus::Disabled);
    assert_eq!(
        failure("mitmora.uses-off"),
        "requires `mitmora.off`, which is disabled"
    );
    let duplicate = host.plugins()[5].status();
    assert_eq!(*duplicate, PluginStatus::Failed(LoadFailure::DuplicateId));
    assert_eq!(host.loaded().count(), 0);
    assert!(host.flow_hooks().is_empty());
}

fn provider_and_user(disable_provider: bool) -> PluginHost {
    let calls = Arc::new(Mutex::new(Vec::new()));
    let provider = r#", "extensionPoints": [{"name": "mitmora.graphql.schemaProvider"}]"#;
    let user = r#", "depends": [{"id": "mitmora.graphql", "optional": true}],
        "extensions": {"mitmora.graphql.schemaProvider": [{"id": "github", "url": "x"}],
                       "mitmora.locale": [{"language": "ja", "resource": "ja.ftl"}]}"#;
    let mut builder: PluginHostBuilder = PluginHost::builder()
        .bundled(plugin("mitmora.user", user, &calls))
        .bundled(plugin("mitmora.graphql", provider, &calls));
    if disable_provider {
        builder = builder.disable(id("mitmora.graphql"));
    }
    builder.build()
}

#[test]
fn extensions_of_a_plugin_point_are_active_while_its_plugin_is_loaded() {
    let point: ExtensionPointName = "mitmora.graphql.schemaProvider".parse().unwrap();
    let locale: ExtensionPointName = "mitmora.locale".parse().unwrap();

    let host = provider_and_user(false);
    let order: Vec<&str> = host
        .loaded()
        .map(|p| p.descriptor().id().as_str())
        .collect();
    assert_eq!(order, ["mitmora.graphql", "mitmora.user"]);
    let provided: Vec<_> = host
        .extensions(&point)
        .map(|(id, ext)| (id.as_str(), &ext["id"]))
        .collect();
    assert_eq!(provided, [("mitmora.user", &serde_json::json!("github"))]);

    let host = provider_and_user(true);
    assert_eq!(status(&host, "mitmora.user"), PluginStatus::Loaded);
    assert_eq!(host.extensions(&point).count(), 0);
    assert_eq!(
        host.extensions(&locale).count(),
        1,
        "core points stay active"
    );
    let warnings = host.plugin(&id("mitmora.user")).unwrap().warnings();
    assert_eq!(
        warnings,
        [
            "extensions to `mitmora.graphql.schemaProvider` are inactive: no loaded plugin provides it"
        ]
    );
}

#[test]
fn unreadable_descriptors_are_rejected_with_their_source() {
    let calls = Arc::new(Mutex::new(Vec::new()));
    let broken: Arc<dyn BuiltinPlugin> = Arc::new(TestPlugin {
        json: "{".into(),
        calls,
    });
    let host = PluginHost::builder().bundled(broken).build();
    assert!(host.plugins().is_empty());
    assert_eq!(host.rejected()[0].source, "bundled plugin 0");
}

#[test]
fn rules_of_loaded_plugins_are_listed_with_compiled_filters() {
    let calls = Arc::new(Mutex::new(Vec::new()));
    let rules = |list: &str| format!(r#", "extensions": {{"mitmora.rule": [{list}]}}"#);
    let host = PluginHost::builder()
        .bundled(plugin(
            "mitmora.pack",
            &rules(
                r#"{"id": "ads", "type": "block", "match": "~d ads", "status": 404},
                   {"id": "all", "type": "modifyHeaders", "name": "X-A", "value": "1"}"#,
            ),
            &calls,
        ))
        .bundled(plugin(
            "mitmora.bad-pack",
            &rules(r#"{"id": "bad", "type": "block", "match": "~d (", "status": 404}"#),
            &calls,
        ))
        .build();

    let loaded: Vec<(&str, &str, bool)> = host
        .rules()
        .iter()
        .map(|loaded| {
            (
                loaded.plugin.as_str(),
                loaded.rule.id.as_str(),
                loaded.filter.is_some(),
            )
        })
        .collect();
    assert_eq!(
        loaded,
        [
            ("mitmora.pack", "ads", true),
            ("mitmora.pack", "all", false)
        ]
    );
    assert!(
        host.rules()[0]
            .filter
            .as_ref()
            .unwrap()
            .matches(&flow("ads.test"))
    );
    assert!(matches!(
        status(&host, "mitmora.bad-pack"),
        PluginStatus::Failed(LoadFailure::InvalidFilter { .. })
    ));
}
