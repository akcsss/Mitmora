#![allow(clippy::unwrap_used, reason = "test assertions")]

use super::*;
use crate::NoopMcpController;
use mitmora_runtime::{NetworkAction, NetworkRule, RuntimeConfig};

fn sample() -> RuleGroup {
    RuleGroup {
        name: "Suite".into(),
        enabled: true,
        exclusive: true,
        rules: vec![
            NamedRule {
                name: "Wait".into(),
                enabled: true,
                action: GroupAction::Network(NetworkRule {
                    filter: "~u /api".into(),
                    tunnel: false,
                    action: NetworkAction::Delay,
                    amount: 250,
                }),
            },
            NamedRule {
                name: "File".into(),
                enabled: false,
                action: GroupAction::Standard {
                    option: "map_local".into(),
                    value: "/api/does-not-exist.json".into(),
                },
            },
        ],
    }
}

#[test]
fn transfer_preserves_selection_and_never_overwrites_or_enables_an_import() {
    let mut groups = vec![sample()];
    let mut export = Transfer::export(groups.clone());
    let text = export.serialize().unwrap();
    let mut import = Transfer::import(text.as_bytes()).unwrap();
    assert_eq!(import.count(), 2);
    import.items[0].checked[0] = false;
    import.append_to(&mut groups);
    import.append_to(&mut groups);
    assert_eq!(groups[0], sample());
    assert_eq!(groups[1].name, "Suite (2)");
    assert_eq!(groups[2].name, "Suite (3)");
    assert!(!groups[1].enabled);
    assert!(groups[1].exclusive);
    assert_eq!(groups[1].rules, [sample().rules[1].clone()]);
    export.items[0].checked[1] = false;
    let json = export.serialize().unwrap();
    assert!(!json.contains("does-not-exist"));
    let net = Transfer::import(json.as_bytes()).unwrap();
    assert_eq!(net.items[0].group.rules, [sample().rules[0].clone()]);
    assert!(Transfer::import(br#"{"version":2,"groups":[]}"#).is_err());
    assert!(Transfer::import(br#"{"version":1,"groups":[],"plugin":"x"}"#).is_err());
    assert!(Transfer::import(&vec![b' '; transfer::MAX_RULE_FILE + 1]).is_err());
}

#[test]
fn navigate_to_group_and_discard_late_import_or_preview_after_context_changes() {
    let rt = Arc::new(Runtime::build(RuntimeConfig::default()).unwrap());
    let mut first = sample();
    first.name = "First".into();
    rt.set_rule_groups(vec![first, sample()]).unwrap();
    let key = rt.rule_definitions()[1].key.clone();
    let mut vm = AppViewModel::new(rt.clone(), Arc::new(NoopMcpController));
    vm.open_rule(&key);
    let edit = vm.group_editor.as_mut().unwrap();
    let i18n = I18n::default();
    assert_eq!(edit.group, 1);
    assert_eq!(edit.active().unwrap().name, "Wait");
    let token = Arc::downgrade(&edit.token);
    edit.sample = Some(FlowId::new());
    edit.preview(&rt);
    edit.poll(&i18n);
    assert!(edit.result().unwrap().is_err());
    edit.groups[1].rules[0].name.push('!');
    assert!(edit.result().is_none());
    edit.move_to(1);
    assert_eq!(edit.active().unwrap().name, "Wait!");
    edit.remove();
    assert_eq!(edit.active().unwrap().name, "File");
    vm.open_rule_groups();
    assert!(vm.load_rule_file(token, b"{}").is_err());
    assert_eq!(vm.group_editor.as_ref().unwrap().groups[1], sample());
}

#[test]
fn invalid_changes_leave_live_groups_intact_and_can_be_corrected() {
    let rt = Arc::new(Runtime::build(RuntimeConfig::default()).unwrap());
    let i18n = I18n::default();
    let mut edit = RuleEditor::default();
    edit.add_group("Local");
    edit.add_rule("Override");
    edit.apply(&rt);
    assert!(!edit.poll(&i18n));
    assert!(edit.error.is_some());
    assert!(rt.rule_groups().is_empty());
    edit.groups[0].rules[0].action = sample().rules[0].action.clone();
    edit.apply(&rt);
    assert!(edit.poll(&i18n));
    assert_eq!(rt.rule_groups(), edit.groups);
}

#[tokio::test]
async fn preview_does_not_panic_on_current_thread_runtime() {
    let rt = Arc::new(Runtime::build(RuntimeConfig::default()).unwrap());
    let i18n = I18n::default();
    let mut edit = RuleEditor {
        groups: vec![sample()],
        group: 0,
        member: Some(0),
        sample: Some(FlowId::new()),
        ..Default::default()
    };
    edit.preview(&rt);
    for _ in 0..50 {
        edit.poll(&i18n);
        if edit.result().is_some() {
            break;
        }
        tokio::task::yield_now().await;
    }
    assert!(edit.result().is_some_and(Result::is_err));
}

#[test]
fn moving_the_latest_group_or_rule_to_the_top_preserves_other_priorities() {
    let mut edit = RuleEditor::default();
    for group in ["Alpha", "Beta", "Gamma"] {
        edit.add_group(group);
    }
    edit.move_to(0);
    assert_eq!(
        edit.groups
            .iter()
            .map(|g| g.name.as_str())
            .collect::<Vec<_>>(),
        ["Gamma", "Alpha", "Beta"]
    );
    edit.groups[0].set_exclusive(true);
    for rule in ["A", "B", "C"] {
        edit.add_rule(rule);
    }
    edit.move_to(0);
    let rules = &edit.groups[0].rules;
    assert_eq!(
        rules.iter().map(|r| r.name.as_str()).collect::<Vec<_>>(),
        ["C", "A", "B"]
    );
    assert!(rules[1].enabled);
    assert!(!rules[0].enabled && !rules[2].enabled);
}
