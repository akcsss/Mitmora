//! The About page in every update-check state, and the official plugin repository row.

use egui_kittest::Harness;
use mitmora_runtime::{ApplicationUpdate, PROJECT_URL, PluginService, SystemService as _};
use mitmora_ui::{
    APP_VERSION, DesktopHost, HostCommand, Locale, SettingsCategory, UpdateOutcome, UpdateStaged,
    UpdateState,
};
use std::sync::Mutex;

use super::*;

const OFFICIAL: &str = "https://plugins.kittest.invalid/index.json";

fn about_app(state: UpdateState, locale: Locale) -> MitmoraApp {
    let mut app = MitmoraApp::new(build_runtime(), Arc::new(NoopMcpController));
    app.vm.i18n.set_locale(locale);
    app.vm.set_active_page(ActivePage::Settings);
    // Set the display fixture without starting the network worker.
    app.vm.settings_category = SettingsCategory::About;
    app.vm.about.state = state;
    app
}

fn available() -> UpdateState {
    UpdateState::Finished(ApplicationUpdate::Available {
        version: "9.9.0".into(),
        url: format!("{PROJECT_URL}/releases/tag/v9.9.0"),
        notes: Some("## Changes\n\n- **Faster searches** with `filters`.\n- [Release details](https://example.invalid).".into()),
    })
}

#[test]
fn about_page_shows_the_version_and_each_update_state_inside_the_window() {
    let cases = [
        (UpdateState::Idle, None, "update-check"),
        (
            UpdateState::Checking,
            Some("update-checking"),
            "update-check",
        ),
        (
            UpdateState::Finished(ApplicationUpdate::NoRelease),
            Some("update-no-release"),
            "update-check",
        ),
        (
            UpdateState::Failed("update-error-rate"),
            Some("update-error-rate"),
            "update-retry",
        ),
        (available(), None, "update-open-release"),
    ];
    let sizes = SIZES.into_iter().chain([(800.0, 600.0)]);
    for size in sizes {
        for locale in [Locale::ZhCn, Locale::En] {
            for (state, status, button) in cases.clone() {
                let app = about_app(state.clone(), locale);
                let t = |key: &str| app.vm.i18n.t(key);
                let version = app
                    .vm
                    .i18n
                    .t_text("about-version", &[("version", APP_VERSION)]);
                let title = t("about-updates");
                let status = status.map(t);
                let button = t(button);
                let items = render_items(app, size);

                assert_no_test_content(&items);
                assert_inside_window(&items, size);
                assert_stacked_column(&items, &[version, title.clone()]);
                let button = find(&items, &button).rect;
                let notes = items
                    .iter()
                    .find(|item| item.text.contains("Faster searches"));
                if matches!(
                    &state,
                    UpdateState::Finished(ApplicationUpdate::Available { .. })
                ) {
                    let heading = items
                        .iter()
                        .find(|item| item.text.trim() == "Changes")
                        .expect("release notes heading below the update status");
                    let notes = notes.expect("release notes below the update status");
                    assert!(heading.rect.top() >= button.bottom());
                    assert!(notes.rect.top() >= heading.rect.bottom());
                    assert!(notes.text.contains("Faster searches with"));
                    assert!(notes.text.contains("filters"));
                    assert!(
                        !items
                            .iter()
                            .any(|item| item.text.contains("example.invalid"))
                    );
                } else {
                    assert!(notes.is_none());
                }
                assert!(
                    button.top() >= find(&items, &title).rect.bottom(),
                    "{state:?}"
                );
                if let Some(status) = status {
                    let found = items.iter().find(|item| item.text.contains(&status));
                    let status = found.unwrap_or_else(|| panic!("{state:?}: no status")).rect;
                    assert!(status.right() <= button.left(), "{size:?} {state:?}");
                }
            }
        }
    }
}

#[test]
fn opening_the_release_page_hands_the_project_url_to_the_platform() {
    let app = about_app(available(), Locale::En);
    let label = app.vm.i18n.t("update-open-release");
    let mut harness = Harness::builder()
        .with_size(egui::vec2(1280.0, 800.0))
        .build_state(|ctx, app: &mut MitmoraApp| app.render(ctx), app);
    harness.run_steps(2);
    harness
        .get_by_role_and_label(egui::accesskit::Role::Button, &label)
        .click();
    harness.step();
    let opened: Vec<String> = harness
        .output()
        .platform_output
        .commands
        .iter()
        .filter_map(|command| match command {
            egui::OutputCommand::OpenUrl(open) => Some(open.url.clone()),
            _ => None,
        })
        .collect();
    assert_eq!(opened, [format!("{PROJECT_URL}/releases/tag/v9.9.0")]);
}

#[derive(Default)]
struct UpdateHost {
    request: Mutex<Option<(String, UpdateStaged)>>,
}

impl DesktopHost for UpdateHost {
    fn poll_commands(&self) -> Vec<HostCommand> {
        Vec::new()
    }

    fn supports_application_updates(&self) -> bool {
        true
    }

    fn stage_application_update(&self, version: String, done: UpdateStaged) {
        let replaced = self.request.lock().unwrap().replace((version, done));
        assert!(
            replaced.is_none(),
            "only one update can be staged at a time"
        );
    }
}

#[test]
fn update_button_quits_only_when_the_helper_requires_shutdown() {
    let host = Arc::new(UpdateHost::default());
    let mut app =
        MitmoraApp::new_with_host(build_runtime(), Arc::new(NoopMcpController), host.clone());
    app.vm.i18n.set_locale(Locale::En);
    app.vm.set_active_page(ActivePage::Settings);
    app.vm.settings_category = SettingsCategory::About;
    app.vm.about.state = available();
    let button = app.vm.i18n.t("update-install");
    let mut harness = Harness::builder()
        .with_size(egui::vec2(960.0, 640.0))
        .build_state(|ctx, app: &mut MitmoraApp| app.render(ctx), app);
    harness.run_steps(2);

    for result in [
        Err("update-error-integrity"),
        Ok(UpdateOutcome::Cancelled),
        Ok(UpdateOutcome::Saved),
        Ok(UpdateOutcome::InstallerOpened),
        Ok(UpdateOutcome::Quit),
    ] {
        harness
            .get_by_role_and_label(egui::accesskit::Role::Button, &button)
            .click();
        harness.step();
        let (version, done) = host
            .request
            .lock()
            .unwrap()
            .take()
            .expect("update was staged");
        assert_eq!(version, "9.9.0");
        assert!(!harness.state().is_quitting());
        done(result);
        harness.step();
        assert_eq!(
            harness.state().is_quitting(),
            result == Ok(UpdateOutcome::Quit)
        );
    }
}

fn runtime_with_official() -> Arc<Runtime> {
    Arc::new(
        Runtime::build(RuntimeConfig {
            official_plugin_repository: Some(OFFICIAL.into()),
            ..RuntimeConfig::default()
        })
        .unwrap(),
    )
}

#[test]
fn the_official_repository_leads_the_list_and_cannot_be_removed_or_added_twice() {
    let mut app = MitmoraApp::new(runtime_with_official(), Arc::new(NoopMcpController));
    app.vm.set_active_page(ActivePage::Plugins);
    // The sources live on the repository tab; skip reading the (unreachable) index.
    app.vm.plugin_page.catalog = Some(mitmora_runtime::PluginCatalog::default());
    app.vm.set_plugin_tab(mitmora_ui::PluginTab::Repository);
    assert!(!app.vm.plugin_page.is_busy());
    assert!(app.vm.plugin_page.repositories.is_empty());
    assert!(app.vm.plugin_page.has_repositories());
    app.vm.plugin_page.repository_input = OFFICIAL.to_uppercase();
    app.vm.add_plugin_repository();
    assert_eq!(
        app.vm.plugin_page.repository_error,
        Some("plugin-repo-duplicate")
    );
    assert!(app.vm.runtime().plugin_repositories().is_empty());

    let t = |key: &str| app.vm.i18n.t(key);
    let (badge, remove, empty) = (
        t("plugin-repo-official"),
        t("plugin-repo-remove"),
        t("plugin-repo-empty"),
    );
    let items = render_items(app, (1280.0, 800.0));
    let url = find(&items, OFFICIAL).rect;
    assert!(find(&items, &badge).rect.right() <= url.left());
    assert!(find_all(&items, &remove).is_empty());
    // The official source is always there; the hint is about the user's own sources.
    assert!(find(&items, &empty).rect.top() >= url.bottom());
}

#[test]
fn status_bar_announces_a_new_version_until_that_version_is_dismissed() {
    let mut app = MitmoraApp::new(build_runtime(), Arc::new(NoopMcpController));
    app.vm.i18n.set_locale(Locale::En);
    // Display fixture only: setting the state never starts the network worker.
    app.vm.about.state = available();
    let notice = app
        .vm
        .i18n
        .t_text("status-update-available", &[("version", "9.9.0")]);
    let dismiss = app.vm.i18n.t("status-update-dismiss");
    let size = egui::vec2(960.0, 640.0);
    let mut harness = Harness::builder()
        .with_size(size)
        .build_state(|ctx, app: &mut MitmoraApp| app.render(ctx), app);
    harness.run_steps(2);

    let label = harness.get_by_label_contains(&notice);
    let rect = label.rect();
    assert!(
        rect.bottom() <= size.y && rect.top() >= size.y - 26.0,
        "{rect:?}"
    );
    assert!(rect.right() <= size.x);
    harness
        .get_by_role_and_label(egui::accesskit::Role::Button, &dismiss)
        .click();
    harness.run_steps(2);
    assert!(harness.query_by_label_contains(&notice).is_none());

    let saved = harness.state().vm.runtime().ui_preferences();
    assert_eq!(saved["dismissedUpdate"], "9.9.0");
    assert_eq!(saved["checkUpdatesOnStart"], true);
}

#[test]
fn about_page_offers_the_start_up_check_switch_and_saves_it() {
    let app = about_app(UpdateState::Idle, Locale::En);
    let switch = app.vm.i18n.t("update-auto-check");
    let mut harness = Harness::builder()
        .with_size(egui::vec2(960.0, 640.0))
        .build_state(|ctx, app: &mut MitmoraApp| app.render(ctx), app);
    harness.run_steps(2);
    harness
        .get_by_role_and_label(egui::accesskit::Role::CheckBox, &switch)
        .click();
    harness.run_steps(2);
    assert!(!harness.state().vm.about.check_on_start);
    let saved = harness.state().vm.runtime().ui_preferences();
    assert_eq!(saved["checkUpdatesOnStart"], false);
}
