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
fn wireguard_buttons_start_and_stop_without_changing_the_bind_picker() {
    use mitmora_ui::CaptureKind;
    use std::net::UdpSocket;

    for size in [(1322.0, 840.0), (760.0, 600.0)] {
        let (mut app, fx) = capture_app();
        let _guard = fx.tokio.enter();
        let addr = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
            .unwrap()
            .local_addr()
            .unwrap();
        app.vm.system.lan_addresses = vec![Ipv4Addr::LOCALHOST];
        app.vm.capture.wg_port = addr.port().to_string();
        let start = format!("{} {}", icons::PLAY, app.vm.i18n.t("capture-start"));
        let stop = app.vm.i18n.t("capture-stop");
        let show_qr = format!("{} {}", icons::QR_CODE, app.vm.i18n.t("capture-wg-show-qr"));
        let scan = app.vm.i18n.t("capture-wg-scan");
        let local = app.vm.i18n.t("capture-local-title");
        let mut harness = Harness::builder()
            .with_size(egui::vec2(size.0, size.1))
            .build_state(|ctx, app: &mut MitmoraApp| app.render(ctx), app);
        harness.run_steps(4);
        let stopped_local_top = find(&collect_items(&harness), &local).rect.top();
        for (label, running) in [(&start, true), (&stop, false)] {
            // The WireGuard button is above the local process button.
            let button = find_all(&collect_items(&harness), label)
                .into_iter()
                .map(|item| item.rect)
                .min_by(|a, b| a.top().total_cmp(&b.top()))
                .unwrap();
            click_at(&mut harness, button.center());
            harness.run_steps(3);
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
            while harness.state().vm.capture.busy().is_some() {
                assert!(std::time::Instant::now() < deadline);
                harness.run_steps(1);
            }
            let vm = &harness.state().vm;
            assert_eq!(
                vm.capture_running(CaptureKind::WireGuard),
                running,
                "{size:?}"
            );
            assert_eq!(vm.capture.client_qr().is_some(), running);
            assert_eq!(UdpSocket::bind(addr).is_err(), running);
            if running {
                assert!(item(&harness, &vm.i18n.t("capture-started")).is_none());
                check_running_card_and_qr_dialog(&mut harness, size, stopped_local_top);
            }
        }
        assert!(
            item(&harness, &show_qr).is_none(),
            "{size:?}: QR button after stop"
        );
        assert!(
            item(&harness, &scan).is_none(),
            "{size:?}: QR dialog after stop"
        );
    }

    /// Running: the card stays compact (the QR code is not drawn inline, so the process card
    /// does not move down), shows no duplicate "Running" badge, and the QR code opens in a
    /// dialog that Esc and the Close button both dismiss.
    fn check_running_card_and_qr_dialog(
        harness: &mut Harness<'static, MitmoraApp>,
        size: (f32, f32),
        stopped_local_top: f32,
    ) {
        let t = |key: &str| harness.state().vm.i18n.t(key);
        let (show_qr, scan, close, local, running_badge, copy, copy_config, secret) = (
            format!("{} {}", icons::QR_CODE, t("capture-wg-show-qr")),
            t("capture-wg-scan"),
            t("toast-close"),
            t("capture-local-title"),
            t("mode-running"),
            format!("{} {}", icons::COPY, t("copy-btn")),
            format!("{} {}", icons::COPY, t("capture-wg-copy")),
            format!("{} {}", icons::LOCK_SIMPLE, t("capture-wg-secret")),
        );
        let items = collect_items(harness);
        let local_top = find(&items, &local).rect.top();
        assert!(
            (local_top - stopped_local_top).abs() < 16.0,
            "{size:?}: process card moved from {stopped_local_top} to {local_top}"
        );
        let button = find(&items, &show_qr).rect;
        assert!(button.bottom() < local_top, "{size:?}");
        if size.0 - ACTIVITY_BAR_WIDTH - 56.0 >= 700.0 {
            // Side by side, the QR button lines up with the LAN card's copy button.
            let copy = find(&items, &copy).rect;
            assert!(
                (copy.center().y - button.center().y).abs() < 4.0,
                "{size:?}: {copy:?} vs {button:?}"
            );
        }
        assert!(
            find_all(&items, &running_badge)
                .iter()
                .all(|item| item.rect.bottom() > size.1 - 30.0),
            "{size:?}: duplicate running badge"
        );
        assert!(
            find_all(&items, &scan).is_empty(),
            "{size:?}: QR shown unasked"
        );

        for dismiss in [Dismiss::Escape, Dismiss::Close] {
            let button = find(&collect_items(harness), &show_qr).rect;
            click_at(harness, button.center());
            harness.run_steps(3);
            let items = collect_items(harness);
            assert_inside_window(&items, size);
            let cert = harness
                .state()
                .vm
                .i18n
                .t_text("capture-wg-cert", &[("url", "http://c.mitmora.com/")]);
            for label in [&scan, &cert, &copy_config, &secret, &close] {
                let rect = find(&items, label).rect;
                assert!(
                    rect.top() >= 0.0 && rect.bottom() <= size.1,
                    "{size:?}: {label}"
                );
            }
            match dismiss {
                Dismiss::Escape => {
                    harness.key_press(egui::Key::Escape);
                }
                Dismiss::Close => {
                    let rect = find(&items, &close).rect;
                    click_at(harness, rect.center());
                }
            }
            harness.run_steps(3);
            assert!(
                item(harness, &scan).is_none(),
                "{size:?}: {dismiss:?} kept the dialog"
            );
        }
    }
}

#[test]
fn the_dns_server_of_wireguard_clients_changes_while_it_runs() {
    use mitmora_runtime::OptionService;

    for size in [(1322.0, 840.0), (960.0, 480.0), (760.0, 600.0)] {
        let (mut app, fx) = capture_app();
        app.vm.modes.push(ModeStatus {
            spec: "wireguard@192.168.1.20:51820".into(),
            state: ModeState::Running,
            listen_addr: Some(SocketAddr::from(([192, 168, 1, 20], 51820))),
        });
        let t = |key: &str| app.vm.i18n.t(key);
        let row = |server: &str| format!("{} {server}", t("capture-wg-dns"));
        let default = row(&t("capture-wg-dns-default"));
        let chosen_row = row("192.0.2.105");
        let (title, custom, invalid, apply) = (
            t("dns-server-title"),
            t("dns-server-custom"),
            t("dns-server-invalid"),
            t("settings-apply"),
        );
        let mut harness = Harness::builder()
            .with_size(egui::vec2(size.0, size.1))
            .build_state(|ctx, app: &mut MitmoraApp| app.render(ctx), app);
        harness.run_steps(4);
        let chosen = || {
            let option = fx.runtime.get_option("dns_server").unwrap();
            option.value.display_text()
        };
        let click = |harness: &mut Harness<'static, MitmoraApp>, label: &str| {
            harness.get_by_label(label).click();
            harness.run_steps(3);
        };
        // On the line of the endpoint where the card has the room, so that both cards keep
        // their height, and right below it otherwise.
        let items = collect_items(&harness);
        let endpoint = find(&items, "192.168.1.20:51820").rect;
        let server = items.iter().find(|item| item.text.starts_with(&default));
        let server = server.expect("the DNS server").rect;
        let below = server.center().y - endpoint.center().y;
        let room = size.0 != 960.0;
        assert!(
            if room {
                below.abs() < 4.0
            } else {
                (20.0..40.0).contains(&below)
            },
            "{size:?}: {endpoint:?} {server:?}"
        );

        click(&mut harness, &default);
        // The label leads to the field, which chooses its option.
        click(&mut harness, &custom);
        harness.event(egui::Event::Text("dns.mitmora.com".into()));
        harness.run_steps(2);
        click(&mut harness, &apply);
        // Not an address: the text stays to be corrected, and nothing changes.
        let items = collect_items(&harness);
        assert_inside_window(&items, size);
        find(&items, &invalid);
        assert_eq!(chosen(), "");

        click(&mut harness, &custom);
        harness.key_press_modifiers(egui::Modifiers::COMMAND, egui::Key::A);
        harness.event(egui::Event::Text("192.0.2.105".into()));
        harness.run_steps(2);
        harness.key_press(egui::Key::Enter);
        harness.run_steps(3);
        assert_eq!(chosen(), "192.0.2.105", "{size:?}");
        assert!(item(&harness, &title).is_none(), "{size:?}");

        // Leaving the dialog changes nothing.
        click(&mut harness, &chosen_row);
        assert!(item(&harness, &title).is_some(), "{size:?}");
        harness.key_press(egui::Key::Escape);
        harness.run_steps(3);
        assert!(item(&harness, &title).is_none(), "{size:?}");
        assert_eq!(chosen(), "192.0.2.105", "{size:?}");
    }
}

#[derive(Debug, Clone, Copy)]
enum Dismiss {
    Escape,
    Close,
}

#[test]
fn lan_access_without_a_lan_address_never_offers_the_loopback_address() {
    for size in SIZES {
        let (mut app, _fx) = capture_app();
        app.vm.system.lan_addresses.clear();
        show_lan_proxy(&mut app, 8080);
        let missing = app.vm.i18n.t("capture-lan-no-address");
        let short = app.vm.i18n.t("capture-no-lan-address");
        let copy = format!("{} {}", icons::COPY, app.vm.i18n.t("copy-btn"));
        let items = render_items(app, size);
        assert_inside_window(&items, size);
        assert!(
            !find_all(&items, &missing).is_empty(),
            "{size:?}: {:?}",
            items.iter().map(|i| &i.text).collect::<Vec<_>>()
        );
        assert!(!find_all(&items, &short).is_empty(), "{size:?}");
        // The only copy button left is the certificate page hint below the cards.
        let short_rect = find(&items, &short).rect;
        assert!(
            find_all(&items, &copy)
                .iter()
                .all(|c| c.rect.top() > short_rect.bottom()),
            "{size:?}"
        );
        // The status bar may name the local listener; the capture page must not.
        for item in items.iter().filter(|i| i.rect.bottom() < size.1 - 30.0) {
            assert!(
                !item.text.contains("127.0.0.1"),
                "{size:?}: {:?}",
                item.text
            );
        }
    }
}

#[test]
fn process_list_keeps_its_height_while_the_page_scrolls() {
    for size in [(960.0, 480.0), (760.0, 520.0)] {
        let (mut harness, _fx) = picker_harness(size);
        harness.state_mut().vm.capture.processes = simulated_processes(400);
        harness.run_steps(3);
        let refresh = format!(
            "{} {}",
            icons::ARROWS_CLOCKWISE,
            harness.state().vm.i18n.t("capture-local-refresh")
        );
        // Wheel over the page gutter (outside every card), so only the page scrolls.
        let gutter = egui::pos2(ACTIVITY_BAR_WIDTH + 8.0, size.1 * 0.5);
        let probe = egui::Rect::from_center_size(gutter, egui::vec2(4.0, 4.0));
        let mut previous = item(&harness, &refresh).unwrap().rect.top();
        let mut moves = 0;
        for _ in 0..60 {
            wheel_over(&mut harness, probe, -60.0);
            let top = item(&harness, &refresh).unwrap().rect.top();
            if (top - previous).abs() < 0.5 {
                break;
            }
            moves += 1;
            previous = top;
        }
        assert!(moves > 0, "{size:?}: the page did not scroll");
        // At the end of the page only the list (at its minimum height) and the card padding
        // remain below the search row; a list that grew while scrolling would leave far more.
        let below = size.1 - item(&harness, &refresh).unwrap().rect.bottom();
        assert!(below < 260.0, "{size:?}: {below} px below the search row");
        // One more turn of the wheel changes nothing: the page has a stable end.
        wheel_over(&mut harness, probe, -200.0);
        let top = item(&harness, &refresh).unwrap().rect.top();
        assert!(
            (top - previous).abs() < 0.5,
            "{size:?}: {previous} -> {top}"
        );
    }
}

#[test]
fn capture_controls_are_visible_above_the_process_list() {
    for size in [
        (1322.0, 840.0),
        (960.0, 640.0),
        (960.0, 480.0),
        (900.0, 580.0),
        (760.0, 600.0),
    ] {
        let (mut app, _fx) = capture_app();
        app.vm.capture.local_available = true;
        app.vm.capture.processes = simulated_processes(40);
        let t = |key: &str| app.vm.i18n.t(key);
        let local = t("capture-local-title");
        let wg = t("capture-wg-title");
        let lan = t("capture-allow-lan");
        let start = format!("{} {}", icons::PLAY, t("capture-start"));
        let stopped = t("mode-stopped");
        let nav = t("settings-group-proxy");
        let warning = t("capture-wg-all-warning");
        let page_desc = t("settings-capture-desc");
        let hint = t("capture-local-select-hint");
        let cert_url = app.vm.system.onboarding_url.clone();
        let items = render_items(app, size);
        assert_no_test_content(&items);
        assert_inside_window(&items, size);
        let local_title = find(&items, &local).rect;
        let wg_title = find(&items, &wg).rect;
        let toggle = find(&items, &lan).rect;
        let starts: Vec<egui::Rect> = find_all(&items, &start).iter().map(|i| i.rect).collect();
        let beside = |title: egui::Rect| {
            *starts
                .iter()
                .find(|b| {
                    b.left() > title.right() && (b.center().y - title.center().y).abs() < 30.0
                })
                .unwrap_or_else(|| panic!("{size:?}: no start button beside {title:?}"))
        };
        let (local_start, wg_start) = (beside(local_title), beside(wg_title));
        // Every switch and button is on the first screen, inside the page column.
        for rect in [toggle, local_start, wg_start] {
            assert!(
                rect.left() >= ACTIVITY_BAR_WIDTH && rect.bottom() < size.1 - 30.0,
                "{size:?}: {rect:?}"
            );
        }
        // Network access first, then the local process card with its list.
        assert!(toggle.bottom() < local_title.top(), "{size:?}");
        assert!(wg_start.bottom() < local_title.top(), "{size:?}");
        if size.0 - ACTIVITY_BAR_WIDTH - 56.0 >= 700.0 {
            // Side by side: LAN on the left, WireGuard on the right, on the same level.
            assert!(wg_title.left() > toggle.right(), "{size:?}: {wg_title:?}");
            assert!((wg_title.top() - toggle.top()).abs() < 30.0, "{size:?}");
        } else {
            assert!(toggle.bottom() < wg_title.top(), "{size:?}");
        }
        let picker = find(&items, &hint).rect;
        assert!(picker.top() > local_start.bottom(), "{size:?}");
        // Phones captured over Wi-Fi proxy or WireGuard learn where the certificate page is.
        let cert = find(&items, &cert_url).rect;
        assert!(
            cert.top() > toggle.bottom().max(wg_start.bottom())
                && cert.bottom() < local_title.top(),
            "{size:?}: {cert:?}"
        );
        // A stopped mode shows its Start button, not an extra "Stopped" badge.
        assert!(
            find_all(&items, &stopped)
                .iter()
                .all(|item| item.rect.left() < ACTIVITY_BAR_WIDTH),
            "{size:?}: redundant stopped badge"
        );
        for gone in [&nav, &warning, &page_desc] {
            assert!(find_all(&items, gone).is_empty(), "{size:?}: {gone:?}");
        }
    }
}

#[test]
fn process_names_start_right_after_their_checkbox() {
    let (mut harness, _fx) = picker_harness((1280.0, 800.0));
    harness.state_mut().vm.capture.processes = simulated_processes(40);
    harness.run_steps(3);
    let items = collect_items(&harness);
    let rows: Vec<egui::Rect> = [
        "chrome.exe",
        "Code.exe",
        "msedgewebview2.exe",
        "svchost.exe",
    ]
    .iter()
    .map(|name| find(&items, name).rect)
    .collect();
    let count = harness
        .state()
        .vm
        .i18n
        .t_with("capture-local-process-count", &[("count", 5)]);
    let counts: Vec<egui::Rect> = find_all(&items, &count).iter().map(|i| i.rect).collect();
    let i18n = &harness.state().vm.i18n;
    let search = find(&items, &i18n.t("capture-local-select-hint")).rect;
    let refresh = format!(
        "{} {}",
        icons::ARROWS_CLOCKWISE,
        i18n.t("capture-local-refresh")
    );
    let refresh = find(&items, &refresh).rect;
    for row in &rows {
        // One shared left edge, just right of the caret and checkbox.
        assert!((row.left() - rows[0].left()).abs() < 0.5, "{row:?}");
        assert!(row.left() - search.left() < 72.0, "{row:?} vs {search:?}");
    }
    // The process count is right-aligned at the end of the row, after the name.
    for count in counts {
        assert!(count.left() >= rows[0].right() - 0.5, "{count:?}");
        assert!(
            (refresh.right() - count.right()).abs() < 40.0,
            "{count:?} vs {refresh:?}"
        );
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
        // Aim just below the search row (the list's first row), or at the bottom of the window
        // while the list is still below it, as the page scrolls. The column under Refresh is
        // clear of the search field, whose single-line editor would take the wheel for itself.
        let refresh = format!(
            "{} {}",
            icons::ARROWS_CLOCKWISE,
            harness.state().vm.i18n.t("capture-local-refresh")
        );
        let mut previous = None;
        for _ in 0..80 {
            let top = item(&harness, last).map(|row| row.rect.top());
            if top.is_some() && top == previous {
                break;
            }
            previous = top;
            let search = item(&harness, &refresh).expect("refresh button").rect;
            let at = egui::pos2(
                search.center().x,
                (search.bottom() + 30.0).min(size.1 - 60.0),
            );
            let list = egui::Rect::from_center_size(at, egui::vec2(10.0, 10.0));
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

#[test]
fn device_diagnostics_reveal_a_filtered_or_paused_request_without_losing_the_query() {
    use mitmora_runtime::OptionService;
    use std::io::{Read, Write};

    for paused in [false, true] {
        let (mut app, fx) = capture_app();
        app.vm.capture_paused = paused;
        app.vm.set_query("unrelated-search".into());
        fx.runtime
            .set_option("block_list", vec!["/~u blocked/403".into()], false)
            .unwrap();
        let mut client =
            std::net::TcpStream::connect(app.vm.running_proxy_addr().unwrap()).unwrap();
        client
            .set_read_timeout(Some(std::time::Duration::from_secs(5)))
            .unwrap();
        client.write_all(b"GET http://blocked.invalid/ HTTP/1.1\r\nHost: blocked.invalid\r\nConnection: close\r\n\r\n").unwrap();
        let mut reply = String::new();
        client.read_to_string(&mut reply).unwrap();
        assert!(reply.contains("403"));
        let report = fx.runtime.device_reports();
        let id = report[0].targets[0].flow.unwrap();
        let launch = app.vm.i18n.t("diagnostics-title");
        let open = app.vm.i18n.t("diagnostics-open");
        let state = app.vm.i18n.t(if paused {
            "diagnostics-paused"
        } else {
            "diagnostics-filtered"
        });
        let mut harness = Harness::builder()
            .with_size(egui::vec2(760.0, 600.0))
            .build_state(|ctx, app: &mut MitmoraApp| app.render(ctx), app);
        harness.run_steps(4);
        assert!(harness.state().vm.visible.is_empty());
        let button = find(&collect_items(&harness), &launch).rect;
        click_at(&mut harness, button.center());
        harness.run_steps(4);
        let items = collect_items(&harness);
        assert_inside_window(&items, (760.0, 600.0));
        find(&items, &state);
        click_at(&mut harness, find(&items, &open).rect.center());
        harness.run_steps(3);
        let vm = &harness.state().vm;
        assert_eq!(vm.active_page, ActivePage::Flows);
        assert_eq!(vm.selected_flow, Some(id));
        assert_eq!(vm.query_text, "unrelated-search");
        assert_eq!(vm.capture_paused, paused);
    }
}

#[test]
fn clicking_the_certificate_page_link_opens_it_in_the_browser() {
    let (app, _fx) = capture_app();
    let url = app.vm.system.onboarding_url.clone();
    let mut harness = Harness::builder()
        .with_size(egui::vec2(1280.0, 800.0))
        .build_state(|ctx, app: &mut MitmoraApp| app.render(ctx), app);
    harness.run_steps(3);
    let link = find(&collect_items(&harness), &url).rect;
    click_at(&mut harness, link.center());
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
    assert_eq!(opened, [url]);
}

#[test]
fn local_capture_warns_about_the_system_proxy_and_turns_it_off_in_one_click() {
    for size in [(1280.0, 800.0), (960.0, 480.0)] {
        let (mut app, _fx) = capture_app();
        app.vm.capture.local_available = true;
        app.vm.capture.processes = simulated_processes(40);
        app.vm.set_system_proxy_enabled(true);
        assert!(app.vm.system.proxy_active());
        // The "system proxy on" toast was for turning it on outside this page.
        app.vm.toasts = Default::default();
        let hint = format!(
            "{} {}",
            icons::INFO,
            app.vm.i18n.t("capture-local-proxy-on")
        );
        let off = app.vm.i18n.t("capture-local-proxy-off");
        let local = app.vm.i18n.t("capture-local-title");
        let select = app.vm.i18n.t("capture-local-select-hint");
        let mut harness = Harness::builder()
            .with_size(egui::vec2(size.0, size.1))
            .build_state(|ctx, app: &mut MitmoraApp| app.render(ctx), app);
        harness.run_steps(3);
        let items = collect_items(&harness);
        assert_inside_window(&items, size);
        let (title, warning, button) = (
            find(&items, &local).rect,
            find(&items, &hint).rect,
            find(&items, &off).rect,
        );
        // Inside the local process card, between its header and the process picker.
        assert!(warning.top() > title.bottom(), "{size:?}");
        assert!(
            warning.bottom() < find(&items, &select).rect.top(),
            "{size:?}"
        );
        assert!(button.bottom() < size.1 - 30.0, "{size:?}: {button:?}");

        click_at(&mut harness, button.center());
        harness.run_steps(3);
        assert!(!harness.state().vm.system.proxy_active(), "{size:?}");
        assert!(item(&harness, &hint).is_none(), "{size:?}: hint stayed");
    }
}
