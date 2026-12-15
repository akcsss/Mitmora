//! AppKit menu bar and Win32 notification area. Both use the window's event loop.

use mitmora_ui::HostCommand;
pub(crate) use tray_icon::TrayIcon as SystemTray;
use tray_icon::menu::{Menu, MenuEvent, MenuItem, PredefinedMenuItem};
use tray_icon::{Icon, TrayIconBuilder};

use super::{Entry, TrayMenu};

pub(super) fn start(model: TrayMenu) -> anyhow::Result<SystemTray> {
    let menu = Menu::new();
    let mut commands = Vec::new();
    for entry in model.entries {
        match entry {
            Entry::Action(label, command) => {
                let item = MenuItem::new(label, true, None);
                commands.push((item.id().clone(), command));
                menu.append(&item)?;
            }
            Entry::Separator => menu.append(&PredefinedMenuItem::separator())?,
        }
    }
    register_icon_events(model.dispatch.clone());
    let icon = mitmora_ui::app_icon();
    let tray = TrayIconBuilder::new()
        .with_tooltip("Mitmora")
        .with_menu(Box::new(menu))
        .with_menu_on_left_click(cfg!(target_os = "macos"))
        .with_icon(Icon::from_rgba(icon.rgba, icon.width, icon.height)?)
        .build()?;

    // tray-icon's global handlers are write-once. The dispatch callback holds only
    // a weak shell reference so these handlers never extend the runtime's lifetime.
    let dispatch = model.dispatch.clone();
    MenuEvent::set_event_handler(Some(move |event: MenuEvent| {
        if let Some((_, command)) = commands.iter().find(|(id, _)| *id == event.id) {
            dispatch(*command);
        }
    }));
    (model.dispatch)(HostCommand::TrayAvailable(true));
    Ok(tray)
}

fn register_icon_events(dispatch: super::Dispatch) {
    use tray_icon::{MouseButton, MouseButtonState, TrayIconEvent};

    TrayIconEvent::set_event_handler(Some(move |event: TrayIconEvent| {
        // AppKit handles the click by opening the menu. Consume its pointer events too:
        // without a handler tray-icon queues every mouse movement in its receiver.
        if cfg!(windows)
            && matches!(
                event,
                TrayIconEvent::Click {
                    button: MouseButton::Left,
                    button_state: MouseButtonState::Up,
                    ..
                } | TrayIconEvent::DoubleClick {
                    button: MouseButton::Left,
                    ..
                }
            )
        {
            dispatch(HostCommand::ShowWindow);
        }
    }));
}
