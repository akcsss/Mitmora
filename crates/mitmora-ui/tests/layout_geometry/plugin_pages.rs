//! Layout geometry of the Plugins page and Settings → Appearance with external example plugins loaded,
//! and of the declarative plugin UI renderer.

use std::cell::RefCell;
use std::path::PathBuf;
use std::rc::Rc;

use egui_kittest::kittest::Queryable;
use egui_phosphor::regular as icons;
use mitmora_runtime::{
    CatalogPlugin, PluginCatalog, PluginId, PluginService, RepositoryFailure, RepositoryPlugin,
    TextTone, Translations, UiNode,
};
use mitmora_ui::{I18n, Locale, PluginTab, ThemeChoice, render_ui_node};

use super::*;

/// The SDK example plugins shipped in the repository (`plugins/examples`).
const EXAMPLES: [&str; 3] = ["theme-sunset", "locale-ja", "api-rewrite"];
const SUNSET: &str = "com.mitmora.theme.sunset";
/// What its language file calls it in the default language.
const SUNSET_NAME: &str = "日落深色主题";
const REWRITER: &str = "com.mitmora.api-rewrite";
const REPOSITORY: &str = "https://plugins.mitmora.com/index.json";

fn runtime_with_examples() -> Arc<Runtime> {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../plugins/examples");
    Arc::new(
        Runtime::build(RuntimeConfig {
            dev_plugin_dirs: EXAMPLES.iter().map(|dir| root.join(dir)).collect(),
            ..RuntimeConfig::default()
        })
        .unwrap(),
    )
}

fn id(text: &str) -> PluginId {
    text.parse().unwrap()
}

fn plugins_app() -> MitmoraApp {
    let mut app = MitmoraApp::new(runtime_with_examples(), Arc::new(NoopMcpController));
    app.vm.set_active_page(ActivePage::Plugins);
    app.vm
        .runtime()
        .set_plugin_repositories(vec![REPOSITORY.to_owned()]);
    app.vm.refresh_plugins();
    app.vm.toggle_plugin_details(&id(REWRITER));
    app
}

fn listed(plugin_id: &str, version: &str, official: bool, repository: &str) -> CatalogPlugin {
    CatalogPlugin {
        repository: repository.into(),
        official,
        compatible: true,
        plugin: RepositoryPlugin {
            id: id(plugin_id),
            name: format!("Listed {plugin_id}"),
            version: version.parse().unwrap(),
            description: Some("Listed by a repository".into()),
            translations: Translations::default(),
            category: Some("tools".into()),
            tags: vec!["network".into()],
            author: Some("Mitmora".into()),
            homepage: None,
            permissions: None,
            api_version: "^1.0.0".parse().unwrap(),
            download_url: format!("https://plugins.mitmora.com/{plugin_id}.mitmora-plugin"),
            sha256: None,
        },
    }
}

/// The Repository tab with a catalog already read: the installed theme has an update, a
/// third-party plugin can be installed, the rewriter is current and one repository failed.
fn repository_app() -> MitmoraApp {
    let mut app = plugins_app();
    app.vm.plugin_page.tab = PluginTab::Repository;
    let mut incompatible = listed("io.github.tester.future", "3.0.0", false, REPOSITORY);
    incompatible.compatible = false;
    app.vm.plugin_page.catalog = Some(PluginCatalog {
        plugins: vec![
            listed(SUNSET, "1.2.0", true, OFFICIAL_INDEX),
            listed(REWRITER, "1.0.0", true, OFFICIAL_INDEX),
            listed("io.github.tester.dusk", "1.0.0", false, REPOSITORY),
            incompatible,
        ],
        failures: vec![RepositoryFailure {
            repository: "https://down.mitmora.com/index.json".into(),
            error: "HTTP 503".into(),
        }],
    });
    app
}

const OFFICIAL_INDEX: &str = "https://plugins.mitmora.com/official.json";

#[test]
fn plugins_page_has_tabs_and_file_install_in_one_row_above_the_installed_list() {
    for size in SIZES {
        let app = plugins_app();
        let t = |key: &str| app.vm.i18n.t(key);
        let installed_tab = format!("{} · {}", t("plugin-tab-installed"), app.vm.plugins.len());
        let repository_tab = t("plugin-tab-repository");
        let install = format!(
            "{} {} {}",
            icons::DOWNLOAD_SIMPLE,
            t("plugin-install-from-file"),
            icons::CARET_DOWN
        );
        let reload = format!("{} {}", icons::ARROWS_CLOCKWISE, t("plugin-reload-all"));
        let list_title = t("plugin-list-desc");
        let repo_card = t("plugin-repo-title");
        let sunset_toggle = format!("{} {SUNSET_NAME}", t("plugin-enable"));
        let sunset_tag = format!(
            "{SUNSET} · v{}",
            app.vm.plugin(&id(SUNSET)).unwrap().version
        );
        let resource_badge = t("plugin-kind-resource");
        let script_badge = t("plugin-kind-script");
        let items = render_items(app, size);

        assert_no_test_content(&items);
        assert_inside_window(&items, size);
        let row = [&installed_tab, &repository_tab, &install, &reload]
            .map(|text| find(&items, text).rect);
        for pair in row.windows(2) {
            assert!(pair[0].right() <= pair[1].left(), "{size:?}: {row:?}");
            assert!((pair[0].center().y - pair[1].center().y).abs() < 4.0);
        }
        let list = find(&items, &list_title).rect;
        assert!(list.top() >= row[0].bottom());
        assert!(list.left() >= ACTIVITY_BAR_WIDTH);
        assert!(
            find_all(&items, &repo_card).is_empty(),
            "sources live in the other tab"
        );

        // Plugin row: name above its tag line, switch right of the name, kind badges shown.
        let name = find(&items, SUNSET_NAME);
        let toggle = find(&items, &sunset_toggle);
        assert!(
            toggle.rect.left() >= name.rect.right(),
            "{toggle:?} vs {name:?}"
        );
        assert!(find(&items, &sunset_tag).rect.top() >= name.rect.bottom() - 0.5);
        assert!(!find_all(&items, &resource_badge).is_empty());
        assert!(!find_all(&items, &script_badge).is_empty());
    }
}

#[test]
fn expanded_plugin_shows_permissions_logs_and_uninstall_without_overlap() {
    for size in SIZES {
        let app = plugins_app();
        let t = |key: &str| app.vm.i18n.t(key);
        let rewriter = app.vm.plugin(&id(REWRITER)).unwrap().name.clone();
        let permissions = t("plugin-permissions");
        let write_flows = format!("{}  {}", icons::PENCIL_SIMPLE, t("plugin-perm-flows-write"));
        let logs = t("plugin-logs");
        let clear = format!("{} {}", icons::BROOM, t("plugin-logs-clear"));
        let uninstall = format!("{} {}", icons::TRASH, t("plugin-uninstall"));
        let items = render_items(app, size);

        assert_inside_window(&items, size);
        let labels = [rewriter, permissions, write_flows, logs.clone(), uninstall];
        assert_stacked_column(&items, &labels);
        let header = find(&items, &logs);
        let clear = find(&items, &clear);
        assert_disjoint(header, clear);
        assert!(clear.rect.left() >= header.rect.right());
    }
}

#[test]
fn repository_tab_offers_install_update_and_lists_sources() {
    for size in SIZES.into_iter().chain([(800.0, 600.0)]) {
        let app = repository_app();
        let t = |key: &str| app.vm.i18n.t(key);
        let button = |key: &str, icon: &str| format!("{icon} {}", t(key));
        let update = button("plugin-action-update", icons::ARROW_CIRCLE_UP);
        let install = button("plugin-action-install", icons::DOWNLOAD_SIMPLE);
        let installed = button("plugin-action-installed", icons::CHECK);
        let incompatible = button("plugin-action-incompatible", icons::PROHIBIT);
        let cards = [t("plugin-catalog-title"), t("plugin-repo-title")];
        let failed = t("plugin-catalog-failed");
        let remove = t("plugin-repo-remove");
        let items = render_items(app, size);

        assert_no_test_content(&items);
        assert_inside_window(&items, size);
        assert_stacked_column(&items, &cards);
        for action in [&update, &install, &installed, &incompatible] {
            assert_eq!(find_all(&items, action).len(), 1, "{action:?}");
        }
        let name = find(&items, SUNSET_NAME).rect;
        let update = find(&items, &update).rect;
        assert!(update.left() >= name.right(), "{size:?}");
        assert!(
            update.top() < name.bottom() + 24.0,
            "button beside its plugin"
        );
        assert!(
            items
                .iter()
                .any(|item| item.text.contains(&failed) && item.text.contains("HTTP 503"))
        );
        let url = find(&items, REPOSITORY);
        assert!(find(&items, &remove).rect.left() >= url.rect.right());
    }
}

#[test]
fn appearance_lists_plugin_theme_and_language_and_applies_them() {
    for size in SIZES {
        let mut app = MitmoraApp::new(runtime_with_examples(), Arc::new(NoopMcpController));
        app.vm.settings_category = SettingsCategory::Appearance;
        app.vm.set_active_page(ActivePage::Settings);
        let t = |key: &str| app.vm.i18n.t(key);
        let cards = [
            t("appearance-theme"),
            t("appearance-language"),
            t("appearance-keymap"),
        ];
        let use_label = t("appearance-use");
        let in_use = t("appearance-current");
        let items = render_items(app, size);

        assert_no_test_content(&items);
        assert_inside_window(&items, size);
        assert_stacked_column(&items, &cards);
        let theme = find(&items, "Sunset Dark");
        let language = find(&items, "日本語");
        assert!(language.rect.top() > theme.rect.bottom());
        assert_eq!(
            find_all(&items, &in_use).len(),
            3,
            "one theme, one language and one keymap in use"
        );
        for button in find_all(&items, &use_label) {
            assert!(button.rect.left() >= theme.rect.right());
        }
    }

    // Selecting the plugin theme and language takes effect on the next frame.
    let mut app = MitmoraApp::new(runtime_with_examples(), Arc::new(NoopMcpController));
    let key = format!("{SUNSET}/sunset");
    assert!(
        app.vm
            .theme_choices()
            .contains(&ThemeChoice::Plugin(key.clone()))
    );
    app.vm.set_theme_choice(ThemeChoice::Plugin(key));
    assert!(app.vm.i18n.set_language("ja"));
    let english = I18n::new(Locale::En);
    assert_eq!(app.vm.i18n.t("nav-flows"), "トラフィック");
    let untranslated = "toolbar-search-placeholder";
    assert_eq!(app.vm.i18n.t(untranslated), english.t(untranslated));
    let mut harness = Harness::builder()
        .with_size(egui::vec2(1280.0, 800.0))
        .build_state(|ctx, app: &mut MitmoraApp| app.render(ctx), app);
    harness.run_steps(2);
    let accent = harness.ctx.style().visuals.hyperlink_color;
    assert_eq!(accent, egui::Color32::from_rgb(0xF9, 0x73, 0x16));
}

fn declarative_tree() -> UiNode {
    UiNode::Column {
        children: vec![
            UiNode::Text {
                text: "JWT claims".into(),
                tone: TextTone::Strong,
            },
            UiNode::KeyValue {
                rows: vec![("subject".into(), "user-42".repeat(20))],
            },
            UiNode::Divider,
            UiNode::Table {
                columns: (0..12).map(|i| format!("column-{i}")).collect(),
                rows: vec![(0..12).map(|i| format!("cell-value-{i}")).collect()],
                weights: Vec::new(),
            },
            UiNode::Collapsible {
                title: "Extra".into(),
                open: true,
                children: vec![UiNode::Bar {
                    label: "TTFB".into(),
                    value: 60,
                    detail: Some("120 ms".into()),
                    tone: TextTone::Accent,
                }],
            },
            UiNode::Tabs {
                id: "demo-tabs".into(),
                tabs: vec![mitmora_runtime::TabItem {
                    id: "t1".into(),
                    label: "Summary".into(),
                    content: Box::new(UiNode::Text {
                        text: "Tab body".into(),
                        tone: TextTone::Muted,
                    }),
                }],
            },
            UiNode::Code {
                language: Some("json".into()),
                content: "{\"alg\": \"HS256\"}".into(),
            },
            UiNode::Row {
                children: vec![
                    UiNode::Badge {
                        label: "valid".into(),
                        tone: TextTone::Success,
                    },
                    UiNode::Button {
                        label: "Verify".into(),
                        action: "verifyJwt".into(),
                    },
                ],
            },
        ],
    }
}

#[test]
fn render_ui_node_keeps_declarative_tree_inside_its_width_and_reports_actions() {
    let width = 420.0;
    let actions = Rc::new(RefCell::new(Vec::<String>::new()));
    let sink = Rc::clone(&actions);
    let tokens = mitmora_ui::DesignTokens::dark();
    let tree = declarative_tree();
    let mut harness = Harness::builder()
        .with_size(egui::vec2(width, 600.0))
        .build_ui(move |ui| {
            render_ui_node(ui, &tree, &tokens, "Copy", |action| {
                sink.borrow_mut().push(action.to_owned());
            });
        });
    harness.run_steps(2);
    harness.get_by_label("Verify").click();
    harness.run_steps(2);
    assert_eq!(actions.borrow().as_slice(), ["verifyJwt".to_owned()]);

    let rect_of = |label: &str| {
        let node = harness.get_by_label(label);
        let b = node.accesskit_node().bounding_box().unwrap();
        egui::Rect::from_min_max(
            egui::pos2(b.x0 as f32, b.y0 as f32),
            egui::pos2(b.x1 as f32, b.y1 as f32),
        )
    };
    let title = rect_of("JWT claims");
    let key = rect_of("subject");
    let value = rect_of(&"user-42".repeat(20));
    let badge = rect_of("valid");
    let button = rect_of("Verify");
    assert!(key.top() >= title.bottom() - 0.5);
    assert!(value.left() >= key.right(), "value sits right of its key");
    assert!(
        value.right() <= width + 0.5,
        "long values wrap inside the width"
    );
    assert!(
        rect_of("column-11").right() <= width + 0.5,
        "wide tables never overflow"
    );
    assert!(
        button.left() >= badge.right(),
        "row children read left to right"
    );
    assert!((button.center().y - badge.center().y).abs() < 8.0);
}

#[test]
fn render_ui_node_survives_hostile_nesting() {
    let mut node = UiNode::Text {
        text: "deepest".into(),
        tone: TextTone::Error,
    };
    for _ in 0..200 {
        node = UiNode::Row {
            children: vec![UiNode::Column {
                children: vec![node],
            }],
        };
    }
    let tokens = mitmora_ui::DesignTokens::light();
    let mut harness = Harness::builder()
        .with_size(egui::vec2(320.0, 240.0))
        .build_ui(move |ui| render_ui_node(ui, &node, &tokens, "Copy", |_| {}));
    harness.run_steps(2);
    assert!(
        harness.query_by_label("deepest").is_none(),
        "nesting is cut off"
    );
}

#[test]
fn bundled_plugins_follow_locale_and_show_real_permissions_and_logs() {
    let mut app = MitmoraApp::new(runtime_with_examples(), Arc::new(NoopMcpController));
    app.vm.set_active_page(ActivePage::Plugins);
    app.vm.i18n.set_locale(Locale::ZhCn);
    app.vm.refresh_plugin_contributions();
    app.vm.refresh_plugins();
    let onboarding = id("mitmora.onboarding");
    app.vm.toggle_plugin_details(&onboarding);
    let zh_items = render_items(app, SIZES[0]);
    assert!(
        zh_items.iter().any(|item| item.text == "证书引导页"),
        "bundled plugin name should localize to zh-CN"
    );
    assert!(
        zh_items
            .iter()
            .any(|item| item.text.contains("读取并修改流量")),
        "bundled plugin should display real declared flow permissions"
    );
    assert!(
        zh_items
            .iter()
            .any(|item| item.text.contains("Loaded bundled plugin")),
        "bundled plugin should display its lifecycle log entry"
    );

    let mut en_app = MitmoraApp::new(runtime_with_examples(), Arc::new(NoopMcpController));
    en_app.vm.set_active_page(ActivePage::Plugins);
    en_app.vm.i18n.set_locale(Locale::En);
    en_app.vm.refresh_plugin_contributions();
    en_app.vm.refresh_plugins();
    en_app.vm.toggle_plugin_details(&onboarding);
    let en_items = render_items(en_app, SIZES[0]);
    assert!(
        en_items
            .iter()
            .any(|item| item.text == "Certificate Onboarding"),
        "bundled plugin name should switch back to English"
    );
    assert!(
        en_items
            .iter()
            .any(|item| item.text.contains("Read and modify flows")),
        "bundled plugin permission text should follow English locale"
    );
}
