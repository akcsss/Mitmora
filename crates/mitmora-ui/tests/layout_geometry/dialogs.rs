//! Every modal dialog keeps its content clear of the card border, and the card clear of the
//! window edges, in the default and the smallest window.

use super::*;
use mitmora_runtime::SystemProxySnapshot;
use mitmora_ui::model::PluginActionItem;
use mitmora_ui::{DesignTokens, FlowScope};

type Window = Harness<'static, MitmoraApp>;

/// The default and the smallest allowed main window.
const WINDOWS: [(f32, f32); 2] = [(1280.0, 800.0), (900.0, 580.0)];

struct Case {
    /// Area id of the dialog.
    id: &'static str,
    open: fn(&mut Window),
    /// Locale keys of texts at the start and the end of the dialog.
    first: &'static str,
    last: &'static str,
}

const CASES: [Case; 7] = [
    Case {
        id: "flow-review",
        open: |window| window.key_press_modifiers(egui::Modifiers::COMMAND, egui::Key::K),
        first: "flows-clear-warning",
        last: "flows-confirm-clear",
    },
    Case {
        id: "sessions",
        open: |window| window.state_mut().vm.open_session_library(),
        first: "sessions-title",
        last: "toast-close",
    },
    Case {
        id: "replay-queue",
        open: |window| {
            let vm = &mut window.state_mut().vm;
            vm.review_replay(FlowScope::All);
            vm.replay_queue.scheduled = true;
        },
        first: "queue-title",
        last: "queue-start",
    },
    Case {
        id: "rule-groups",
        open: |window| window.state_mut().vm.open_rule_groups(),
        first: "groups-title",
        last: "settings-apply",
    },
    Case {
        id: "record-settings",
        open: |window| {
            let menu = window.state().vm.i18n.t("har-menu");
            window
                .query_all_by_label_contains(&menu)
                .next()
                .unwrap()
                .click();
            window.run_steps(3);
            click(window, "record-settings");
        },
        first: "record-settings",
        last: "record-apply",
    },
    Case {
        id: "device-diagnostics",
        open: |window| {
            window.state_mut().vm.set_active_page(ActivePage::Capture);
            window.run_steps(3);
            click(window, "diagnostics-title");
        },
        first: "diagnostics-title",
        last: "toast-close",
    },
    Case {
        id: "mitmora_onboarding",
        open: |window| window.state_mut().vm.open_onboarding(),
        first: "onboarding-subtitle",
        last: "onboarding-finish",
    },
];

fn click(window: &mut Window, key: &str) {
    let label = window.state().vm.i18n.t(key);
    window.get_by_label(&label).click();
}

fn card(window: &Window, id: &str) -> egui::Rect {
    window
        .ctx
        .memory(|memory| memory.area_rect(egui::Id::new(id)))
        .unwrap_or_else(|| panic!("{id} is not open"))
}

fn assert_card_inside_window(id: &str, card: egui::Rect, size: (f32, f32)) {
    let window = egui::Rect::from_min_size(egui::Pos2::ZERO, size.into());
    assert!(
        window.shrink(16.0).contains_rect(card),
        "{id}: {card:?} is too close to the edges of a {size:?} window"
    );
}

#[test]
fn every_dialog_pads_its_content_and_fits_the_window() {
    let padding = DesignTokens::light().spacing_lg;
    for size in WINDOWS {
        for case in &CASES {
            let fx = crate::common::system_fixture(SystemProxySnapshot::default(), false);
            // Enough rows that lists must scroll instead of growing the card.
            for _ in 0..40 {
                fx.runtime.store().upsert(sample_flow());
            }
            let app = MitmoraApp::new(Arc::clone(&fx.runtime), Arc::new(NoopMcpController));
            let mut window = Harness::builder()
                .with_size(egui::Vec2::from(size))
                .build_state(|ctx, app: &mut MitmoraApp| app.render(ctx), app);
            window.run_steps(3);
            (case.open)(&mut window);
            window.run_steps(4);

            let card = card(&window, case.id);
            assert_card_inside_window(case.id, card, size);
            let content = card.shrink(padding);
            let items = collect_items(&window);
            for key in [case.first, case.last] {
                let text = window.state().vm.i18n.t(key);
                assert!(
                    find_all(&items, &text)
                        .iter()
                        .any(|item| content.contains_rect(item.rect)),
                    "{}: {text:?} is not inside the padded content {content:?}",
                    case.id
                );
            }
        }
    }
}

#[test]
fn the_plugin_action_palette_is_padded_and_runs_nothing_when_dismissed() {
    let mut app = MitmoraApp::new(build_runtime(), Arc::new(NoopMcpController));
    let label = "Inspect selection";
    app.vm.plugin_contributions.actions = vec![PluginActionItem {
        plugin: "io.github.tester.inspector".parse().unwrap(),
        id: "inspect".into(),
        label: label.into(),
        description: None,
        in_context_menu: true,
        in_detail_toolbar: false,
        in_main_toolbar: false,
        requires_selection: false,
    }];
    let size = WINDOWS[1];
    let mut window = Harness::builder()
        .with_size(egui::Vec2::from(size))
        .build_state(|ctx, app: &mut MitmoraApp| app.render(ctx), app);
    window.run_steps(2);
    let shortcut = egui::Modifiers::COMMAND | egui::Modifiers::SHIFT;
    window.key_press_modifiers(shortcut, egui::Key::P);
    window.run_steps(4);
    let card = card(&window, "plugin_action_palette");
    assert_card_inside_window("plugin_action_palette", card, size);
    let content = card.shrink(DesignTokens::light().spacing_lg);
    assert!(content.contains_rect(find(&collect_items(&window), label).rect));
    window.key_press(egui::Key::Escape);
    window.run_steps(3);
    assert!(window.query_by_label(label).is_none());
}

#[test]
fn the_title_bar_button_closes_the_dialog() {
    let mut app = MitmoraApp::new(build_runtime(), Arc::new(NoopMcpController));
    app.vm.open_session_library();
    let mut window = Harness::builder()
        .with_size(egui::Vec2::from(WINDOWS[0]))
        .build_state(|ctx, app: &mut MitmoraApp| app.render(ctx), app);
    window.run_steps(3);
    click(&mut window, "toast-close");
    window.run_steps(3);
    assert!(!window.state().vm.sessions.visible);
}
