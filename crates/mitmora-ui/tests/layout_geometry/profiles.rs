//! Desktop dialogs can be used in the regular and narrow window layouts.

use super::*;
use egui::accesskit::Role;
use mitmora_runtime::{FieldKind, FieldRule, GroupAction, MessageSide, NamedRule, RuleGroup};
use mitmora_ui::FlowScope;

fn app() -> MitmoraApp {
    let runtime = build_runtime();
    let flow = sample_flow();
    let id = flow.id();
    runtime.store().upsert(flow);
    let mut app = MitmoraApp::new(runtime, Arc::new(NoopMcpController));
    app.vm.select_flow(Some(id));
    app
}

#[test]
fn library_and_replay_queue_fit_desktop_windows() {
    for size in SIZES {
        let mut library = app();
        library.vm.open_session_library();
        let title = library.vm.i18n.t("sessions-title");
        let items = render_items(library, size);
        find(&items, &title);
        assert_inside_window(&items, size);

        let mut queue = app();
        queue.vm.review_replay(FlowScope::All);
        queue.vm.replay_queue.scheduled = true;
        let title = queue.vm.i18n.t("queue-title");
        let items = render_items(queue, size);
        find(&items, &title);
        assert_inside_window(&items, size);
    }
}

#[test]
fn group_editor_can_preview_without_touching_the_selected_flow() {
    let mut app = app();
    let runtime = app.vm.runtime().clone();
    runtime
        .set_rule_groups(vec![RuleGroup {
            name: "Status".into(),
            exclusive: false,
            enabled: true,
            rules: vec![NamedRule {
                name: "Fixture".into(),
                enabled: true,
                action: GroupAction::Field(FieldRule {
                    filter: "~all".into(),
                    condition: None,
                    side: MessageSide::Response,
                    field: FieldKind::Json,
                    name: "/status".into(),
                    value: r#""changed""#.into(),
                }),
            }],
        }])
        .unwrap();
    app.vm.open_rule(&runtime.rule_definitions()[0].key);
    let preview = app.vm.i18n.t("groups-preview");
    let cancel = app.vm.i18n.t("plugin-cancel");
    let diff = app.vm.i18n.t("diff-resp-body");
    let mut harness = Harness::builder()
        .with_size(egui::vec2(960.0, 640.0))
        .build_state(|ctx, app: &mut MitmoraApp| app.render(ctx), app);
    harness.run_steps(4);
    let items = collect_items(&harness);
    assert_inside_window(&items, (960.0, 640.0));
    for key in [&preview, &cancel] {
        let rect = find(&items, key).rect;
        assert!(
            rect.top() >= 0.0 && rect.bottom() <= 640.0,
            "{key} at {rect:?}"
        );
    }
    harness
        .get_by_role_and_label(Role::Button, &preview)
        .click();
    harness.run_steps(5);
    find(&collect_items(&harness), &diff);
    let flow = harness.state().vm.selected_flow_data().unwrap();
    let Flow::Http(flow) = flow.as_ref() else {
        unreachable!()
    };
    assert_eq!(
        flow.response.as_ref().unwrap().body,
        Body::from(r#"{"status":"ok"}"#)
    );
    harness.get_by_role_and_label(Role::Button, &cancel).click();
    harness.run_steps(3);
    assert!(harness.query_by_label(&preview).is_none());
}

#[test]
fn settings_editor_discards_new_groups_on_cancel() {
    let mut app = app();
    app.vm.set_active_page(ActivePage::Settings);
    app.vm.set_settings_category(SettingsCategory::Rules);
    let title = app.vm.i18n.t("groups-title");
    let add = app.vm.i18n.t("groups-add");
    let add_rule = app.vm.i18n.t("groups-add-rule");
    let cancel = app.vm.i18n.t("plugin-cancel");
    let mut harness = Harness::builder()
        .with_size(egui::vec2(960.0, 640.0))
        .build_state(|ctx, app: &mut MitmoraApp| app.render(ctx), app);
    harness.run_steps(4);
    for text in [&title, &add, &add_rule, &cancel] {
        harness.get_by_role_and_label(Role::Button, text).click();
        harness.run_steps(4);
    }
    assert!(harness.state().vm.runtime().rule_groups().is_empty());
    assert!(harness.query_by_label(&add).is_none());
}
