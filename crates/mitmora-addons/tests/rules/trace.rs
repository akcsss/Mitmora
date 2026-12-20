//! Trace assertions check the original inputs, not a second evaluation of the final URL.

use super::*;
use mitmora_model::{RuleOutcome as Outcome, RuleSource, RuleStage as Stage};

#[tokio::test]
async fn method_filters_and_consecutive_maps_record_the_input_each_rule_actually_saw() {
    let engine = rules(&[(
        "map_remote",
        &["|~m POST|/first|/second", "|/second|/third"],
    )]);
    let defs = engine.definitions();
    for (method, path, outcomes) in [
        (
            "GET",
            "/first",
            [Outcome::FilterMismatch, Outcome::PatternMismatch],
        ),
        ("POST", "/third", [Outcome::Applied, Outcome::Applied]),
    ] {
        let mut flow = flow("https://example.test/first");
        flow.request.method = method.into();
        request(&engine, &mut flow).await;
        assert_eq!(flow.request.path.as_ref(), path.as_bytes());
        let steps = flow.rule_trace.steps();
        assert_eq!(steps.len(), 2);
        for (i, step) in steps.iter().enumerate() {
            assert_eq!(step.stage, Stage::RequestHeaders);
            assert_eq!(step.key.source, RuleSource::Setting(i));
            assert_eq!(step.key, defs[i].key);
            assert_eq!(step.outcome, outcomes[i]);
        }
        flow.start_replay(100.0);
        assert!(flow.rule_trace.steps().is_empty());
    }
}

#[tokio::test]
async fn headers_match_before_replacements_and_streamed_bodies_are_skipped_on_both_sides() {
    let engine = rules(&[
        (
            "modify_headers",
            &["/~q/X-First/marker", "/~hq marker/X-Second/wrong"],
        ),
        ("modify_body", &["/original/rewritten"]),
    ]);
    let mut flow = flow("https://example.test/");
    flow.request.set_body("original");
    flow.request.stream = true;
    request(&engine, &mut flow).await;
    assert!(!flow.request.headers.contains("x-second"));
    assert_eq!(flow.request.body.as_bytes(), b"original");
    let before_response = flow.rule_trace.clone();
    let mut response = Response::new(200, Headers::new(), "original");
    response.stream = true;
    respond(&engine, &mut flow, response).await;
    assert_eq!(before_response.steps().len(), 3);
    assert_eq!(before_response.steps()[1].outcome, Outcome::FilterMismatch);
    let body_steps: Vec<_> = flow
        .rule_trace
        .steps()
        .iter()
        .filter(|step| step.key.option == "modify_body")
        .map(|step| (step.stage, step.outcome))
        .collect();
    assert_eq!(
        body_steps,
        [
            (Stage::Request, Outcome::Streamed),
            (Stage::Response, Outcome::Streamed)
        ]
    );
    assert_eq!(flow.response.unwrap().body.as_bytes(), b"original");
}

#[tokio::test]
async fn the_last_matching_rule_still_wins_beyond_the_trace_limit() {
    let mut blocks = vec!["/~all/403"; 512];
    blocks.push("/~all/418");
    let engine = rules(&[("block_list", &blocks)]);
    let mut flow = flow("https://example.test/");
    request(&engine, &mut flow).await;

    assert_eq!(flow.rule_trace.steps().len(), 512);
    assert_eq!(flow.rule_trace.omitted(), 1);
    assert_eq!(flow.response.unwrap().status_code, 418);
}

#[tokio::test]
async fn trace_distinguishes_provider_state_and_the_winning_block_rule() {
    let mut engine = rules(&[
        ("block_list", &["/~all/403", "/~all/418"]),
        ("map_remote", &["|/example|/unreachable"]),
    ]);
    engine
        .add_conditional_rule(
            Rule {
                name: "example.pack/block".into(),
                filter: None,
                kind: RuleKind::Block { status: 444 },
            },
            || false,
        )
        .unwrap();
    let mut flow = flow("https://example.test/example");
    request(&engine, &mut flow).await;
    assert_eq!(flow.response.unwrap().status_code, 418);
    let steps = flow.rule_trace.steps();
    assert_eq!(
        steps.iter().map(|step| step.outcome).collect::<Vec<_>>(),
        [
            Outcome::Superseded,
            Outcome::Applied,
            Outcome::Disabled,
            Outcome::Answered
        ]
    );
    assert_eq!(
        steps[2].key.source,
        RuleSource::Plugin("example.pack/block".into())
    );
    assert!(
        !engine
            .definitions()
            .iter()
            .find(|d| d.key == steps[2].key)
            .unwrap()
            .enabled
    );
}
