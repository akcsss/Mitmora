//! Layout geometry of the Capture modes page (WireGuard and local process capture).

use std::net::{Ipv4Addr, SocketAddr};

use egui_kittest::Harness;
use egui_phosphor::regular as icons;
use mitmora_runtime::{CaptureProcess, ModeState, ModeStatus, SystemProxySnapshot};
use mitmora_ui::{ProcessTarget, WireGuardBind};

use super::*;
use crate::common::system_fixture;

fn capture_app() -> (MitmoraApp, crate::common::SystemFixture) {
    let fx = system_fixture(SystemProxySnapshot::default(), false);
    let mut app = MitmoraApp::new(Arc::clone(&fx.runtime), Arc::new(NoopMcpController));
    app.vm.set_active_page(ActivePage::Capture);
    (app, fx)
}

#[test]
fn capture_page_cards_stack_top_down_without_settings_nav() {
    for size in SIZES {
        let (app, _fx) = capture_app();
        let t = |key: &str| app.vm.i18n.t(key);
        let labels = [
            t("settings-capture-desc"),
            t("capture-wg-title"),
            t("capture-wg-bind"),
            t("capture-wg-port"),
            t("capture-local-title"),
            t("capture-local-target"),
        ];
        let nav = t("settings-group-proxy");
        let warning = t("capture-wg-all-warning");
        let items = render_items(app, size);

        assert_no_test_content(&items);
        assert_inside_window(&items, size);
        assert_stacked_column(&items, &labels);
        assert!(find_all(&items, &nav).is_empty(), "no settings navigation");
        for label in &labels {
            assert!(
                find(&items, label).rect.left() >= ACTIVITY_BAR_WIDTH,
                "{label:?}"
            );
        }
        // The fixture has a LAN address, so the default bind needs no VPN warning.
        assert!(find_all(&items, &warning).is_empty());
    }
}

#[test]
fn all_interfaces_bind_shows_vpn_warning_inside_window() {
    for size in SIZES {
        let (mut app, _fx) = capture_app();
        app.vm.capture.wg_bind = Some(WireGuardBind::AllInterfaces);
        let warning_text = app.vm.i18n.t("capture-wg-all-warning");
        let port = app.vm.i18n.t("capture-wg-port");
        let items = render_items(app, size);
        assert_inside_window(&items, size);
        let warning = items
            .iter()
            .find(|item| item.text.contains(&warning_text))
            .expect("warning shown");
        assert!(warning.rect.top() > find(&items, &port).rect.bottom());
    }
}

#[test]
fn running_wireguard_never_renders_client_config_as_text() {
    for size in SIZES {
        let (mut app, _fx) = capture_app();
        app.vm.modes.push(ModeStatus {
            spec: "wireguard@192.168.1.20:51820".into(),
            state: ModeState::Running,
            listen_addr: Some(SocketAddr::from(([192, 168, 1, 20], 51820))),
        });
        let stop = app.vm.i18n.t("capture-stop");
        let items = render_items(app, size);
        assert_inside_window(&items, size);
        assert!(!find_all(&items, &stop).is_empty());
        assert!(!find_all(&items, "192.168.1.20:51820").is_empty());
        for item in &items {
            assert!(!item.text.contains("PrivateKey"), "{:?}", item.text);
            assert!(!item.text.contains("[Interface]"), "{:?}", item.text);
        }
    }
}

/// Simulated process list: common long Windows image names with realistic PIDs, sorted the way
/// the runtime sorts them (name, then PID).
fn simulated_processes(count: usize) -> Vec<CaptureProcess> {
    const NAMES: [&str; 8] = [
        "Microsoft.Photos.BackgroundTaskHost.exe",
        "MicrosoftEdgeUpdateCore.exe",
        "msedgewebview2.exe",
        "SearchProtocolHost.exe",
        "chrome.exe",
        "svchost.exe",
        "Code.exe",
        "WindowsTerminal.exe",
    ];
    let mut processes: Vec<_> = (0..count)
        .map(|i| CaptureProcess {
            pid: 1000 + (i as u32) * 3779 % 60000,
            name: NAMES[i % NAMES.len()].to_owned(),
        })
        .collect();
    processes.sort_unstable_by(|a, b| (&a.name, a.pid).cmp(&(&b.name, b.pid)));
    processes
}

/// Settings → Capture with local capture available, rendered in a harness the test can drive.
/// The fixture is returned so its fakes and scratch directory outlive the harness.
fn picker_harness(
    size: (f32, f32),
) -> (Harness<'static, MitmoraApp>, crate::common::SystemFixture) {
    let (mut app, fx) = capture_app();
    app.vm.capture.local_available = true;
    let mut harness = Harness::builder()
        .with_size(egui::vec2(size.0, size.1))
        .build_state(|ctx, app: &mut MitmoraApp| app.render(ctx), app);
    harness.run_steps(3);
    (harness, fx)
}

/// Rect of the open foreground popup that holds the process rows.
fn picker_popup_rect(harness: &Harness<'static, MitmoraApp>, probe: egui::Rect) -> egui::Rect {
    harness.ctx.memory(|mem| {
        mem.layer_ids()
            .filter(|layer| layer.order == egui::Order::Foreground)
            .filter_map(|layer| mem.area_rect(layer.id))
            .find(|rect| rect.x_range().contains(probe.center().x))
            .expect("open process popup")
    })
}

/// Window sizes the picker must work in: standard, narrow, and short enough that the picker
/// sits near the bottom edge of the visible window.
const PICKER_SIZES: [(f32, f32); 3] = [(1280.0, 800.0), (960.0, 640.0), (960.0, 480.0)];

/// A primary click at `pos`, where only what is actually drawn there can receive it.
fn click_at(harness: &mut Harness<'static, MitmoraApp>, pos: egui::Pos2) {
    harness.event(egui::Event::PointerMoved(pos));
    for pressed in [true, false] {
        harness.event(egui::Event::PointerButton {
            pos,
            button: egui::PointerButton::Primary,
            pressed,
            modifiers: egui::Modifiers::default(),
        });
    }
}

/// Scrolls the content under the centre of `popup` by `delta_y` points, like a mouse wheel.
fn wheel_over(harness: &mut Harness<'static, MitmoraApp>, popup: egui::Rect, delta_y: f32) {
    harness.event(egui::Event::PointerMoved(popup.center()));
    harness.event(egui::Event::MouseWheel {
        unit: egui::MouseWheelUnit::Point,
        delta: egui::vec2(0.0, delta_y),
        modifiers: egui::Modifiers::default(),
    });
    harness.run_steps(20);
}

/// The rendered item whose text is exactly `text`, if it is laid out.
fn item(harness: &Harness<'static, MitmoraApp>, text: &str) -> Option<Item> {
    collect_items(harness)
        .into_iter()
        .find(|item| item.text == text)
}

/// Clicks the checkbox drawn left of an application name.
fn click_app_checkbox(harness: &mut Harness<'static, MitmoraApp>, name: &str) {
    let row = item(harness, name).unwrap_or_else(|| panic!("{name} row"));
    click_at(
        harness,
        egui::pos2(row.rect.left() - 16.0, row.rect.center().y),
    );
    harness.run_steps(3);
}

#[test]
fn process_picker_groups_apps_and_checks_an_app_or_a_single_pid() {
    let (mut harness, _fx) = picker_harness((1280.0, 800.0));
    let processes = simulated_processes(80);
    harness.state_mut().vm.capture.processes = processes.clone();
    harness.run_steps(3);
    let webview: Vec<u32> = processes
        .iter()
        .filter(|p| p.name == "msedgewebview2.exe")
        .map(|p| p.pid)
        .collect();
    assert!(webview.len() > 1);
    // One row per application, not per process.
    let items = collect_items(&harness);
    assert_eq!(find_all(&items, "msedgewebview2.exe").len(), 1);
    let pid_row = format!("PID {}", webview[1]);
    assert!(item(&harness, &pid_row).is_none(), "collapsed by default");

    // Clicking the name expands it; a single PID can be checked.
    let name = item(&harness, "msedgewebview2.exe").unwrap();
    click_at(&mut harness, name.rect.center());
    harness.run_steps(3);
    let pid = item(&harness, &pid_row).expect("expanded PID row");
    assert!(pid.rect.top() > name.rect.bottom());
    click_at(&mut harness, pid.rect.center());
    harness.run_steps(3);
    let vm = &harness.state().vm;
    assert_eq!(vm.capture.picker.selected, [ProcessTarget::Pid(webview[1])]);

    // Checking the application replaces the PID it covers.
    click_app_checkbox(&mut harness, "msedgewebview2.exe");
    let vm = &harness.state().vm;
    assert_eq!(
        vm.capture.picker.selected,
        [ProcessTarget::App("msedgewebview2.exe".into())]
    );
    assert_eq!(vm.local_spec().unwrap(), "local:msedgewebview2.exe");
    let chip = format!("{} msedgewebview2.exe  {}", icons::APP_WINDOW, icons::X);
    assert!(item(&harness, &chip).is_some(), "selection shown as a chip");

    // Searching narrows the list to matching applications.
    harness.state_mut().vm.capture.picker.query = "edgeupdate".into();
    harness.run_steps(3);
    assert!(item(&harness, "MicrosoftEdgeUpdateCore.exe").is_some());
    assert!(item(&harness, "msedgewebview2.exe").is_none());
}

#[test]
fn process_picker_scrolls_to_and_checks_the_last_application() {
    for size in PICKER_SIZES {
        let (mut harness, _fx) = picker_harness(size);
        let processes = simulated_processes(400);
        let mut names: Vec<&str> = processes.iter().map(|p| p.name.as_str()).collect();
        names.sort_by_key(|name| name.to_lowercase());
        names.dedup();
        let last = *names.last().unwrap();
        harness.state_mut().vm.capture.processes = processes.clone();
        harness.run_steps(3);
        // Expand every other application so the list is far taller than its viewport.
        for name in &names[..names.len() - 1] {
            harness.state_mut().vm.capture.picker.toggle_expanded(name);
        }
        harness.run_steps(3);

        // Like a user, keep turning the wheel over the list: the page scrolls until the list
        // is on screen, then the list itself scrolls to its end.
        let first = item(&harness, names[0])
            .expect("first application row")
            .rect;
        // Where the list is, or the bottom of the window if the list starts below it.
        let at = egui::pos2(first.center().x, first.center().y.min(size.1 - 60.0));
        let list = egui::Rect::from_center_size(at, egui::vec2(10.0, 10.0));
        let mut previous = None;
        for _ in 0..80 {
            let top = item(&harness, last).map(|row| row.rect.top());
            if top.is_some() && top == previous {
                break;
            }
            previous = top;
            wheel_over(&mut harness, list, -400.0);
        }
        let row = item(&harness, last).unwrap_or_else(|| panic!("{size:?}: {last} not laid out"));
        assert!(
            row.rect.top() >= 0.0 && row.rect.bottom() <= size.1 - 26.0,
            "{size:?}: {last} not reachable by scrolling: {:?}",
            row.rect
        );
        // The click only lands if the row is really drawn there (not clipped by the list).
        click_app_checkbox(&mut harness, last);
        assert!(
            harness.state().vm.capture.picker.app_selected(last),
            "{size:?}: row {:?}",
            row.rect
        );
    }
}

#[test]
fn wireguard_bind_reopened_after_addresses_grow_lists_every_address() {
    for size in PICKER_SIZES {
        let (mut harness, _fx) = picker_harness(size);
        let ips: Vec<Ipv4Addr> = (1..=4).map(|i| Ipv4Addr::new(10, 0, 0, i)).collect();
        harness.state_mut().vm.system.lan_addresses = ips[..1].to_vec();
        harness.state_mut().vm.capture.wg_bind = Some(WireGuardBind::Lan(ips[0]));
        harness.run_steps(2);
        let toggle = |harness: &mut Harness<'static, MitmoraApp>| {
            harness
                .root()
                .children_recursive()
                .find(|node| {
                    let ak = node.accesskit_node();
                    ak.role() == egui::accesskit::Role::ComboBox
                        && [ak.label(), ak.value()]
                            .iter()
                            .flatten()
                            .any(|t| t == "10.0.0.1")
                })
                .expect("bind drop-down")
                .click();
            harness.run_steps(3);
        };
        toggle(&mut harness);
        toggle(&mut harness);
        // A new network adapter appears; the reopened list must show all of it.
        harness.state_mut().vm.system.lan_addresses = ips.clone();
        harness.run_steps(2);
        toggle(&mut harness);

        let all = harness.state().vm.i18n.t("capture-wg-all");
        let items = collect_items(&harness);
        let last = find(&items, &all).rect;
        let popup = picker_popup_rect(&harness, last);
        let mut labels: Vec<String> = ips.iter().map(ToString::to_string).collect();
        labels.push(all);
        for label in &labels {
            let row = items
                .iter()
                .filter(|item| item.text == *label)
                .find(|item| popup.contains_rect(item.rect))
                .unwrap_or_else(|| panic!("{size:?}: {label} not visible in {popup:?}"));
            assert!(row.rect.bottom() <= size.1 + 0.5);
        }

        click_at(&mut harness, last.center());
        harness.run_steps(3);
        assert_eq!(
            harness.state().vm.capture.wg_bind,
            Some(WireGuardBind::AllInterfaces)
        );
    }
}
