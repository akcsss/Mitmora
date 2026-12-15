//! StatusNotifierItem and DBusMenu on the existing Tokio runtime. Registration
//! must succeed before the UI may hide the window.

use ksni::{Icon, MenuItem, OfflineReason, Tray, TrayMethods, menu::StandardItem};
use mitmora_ui::HostCommand;
use tokio::sync::oneshot;

use super::{Entry, TrayMenu};

pub(crate) struct SystemTray {
    // Dropping the sender also cancels a pending registration.
    _lifetime: oneshot::Sender<()>,
}

pub(super) fn start(menu: TrayMenu) -> anyhow::Result<SystemTray> {
    let runtime = tokio::runtime::Handle::try_current()?;
    let (lifetime, mut stopped) = oneshot::channel();
    runtime.spawn(async move {
        let dispatch = menu.dispatch.clone();
        let result = tokio::select! {
            result = menu.spawn() => result,
            _ = &mut stopped => return,
        };
        match result {
            Ok(handle) => {
                dispatch(HostCommand::TrayAvailable(true));
                let _ = stopped.await;
                handle.shutdown().await;
            }
            Err(error) => tracing::info!(%error, "no Linux status notifier host"),
        }
    });
    Ok(SystemTray {
        _lifetime: lifetime,
    })
}

impl Tray for TrayMenu {
    fn id(&self) -> String {
        "mitmora".into()
    }

    fn title(&self) -> String {
        "Mitmora".into()
    }

    fn icon_pixmap(&self) -> Vec<Icon> {
        let icon = mitmora_ui::app_icon();
        let mut data = icon.rgba;
        // StatusNotifierItem uses network-order ARGB32.
        for pixel in data.as_chunks_mut::<4>().0 {
            pixel.rotate_right(1);
        }
        vec![Icon {
            width: icon.width as i32,
            height: icon.height as i32,
            data,
        }]
    }

    fn activate(&mut self, _x: i32, _y: i32) {
        (self.dispatch)(HostCommand::ShowWindow);
    }

    fn menu(&self) -> Vec<MenuItem<Self>> {
        self.entries
            .iter()
            .map(|&entry| match entry {
                Entry::Separator => MenuItem::Separator,
                Entry::Action(label, command) => StandardItem {
                    label: label.into(),
                    activate: Box::new(move |tray: &mut Self| (tray.dispatch)(command)),
                    ..Default::default()
                }
                .into(),
            })
            .collect()
    }

    fn watcher_offline(&self, _reason: OfflineReason) -> bool {
        (self.dispatch)(HostCommand::TrayAvailable(false));
        true
    }

    fn watcher_online(&self) {
        (self.dispatch)(HostCommand::TrayAvailable(true));
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, mpsc};

    use super::*;

    #[test]
    fn panel_events_dispatch_commands_in_order() {
        use HostCommand::{Quit, ShowWindow, ToggleSystemProxy, TrayAvailable};
        let (sender, receiver) = mpsc::channel();
        let mut tray = TrayMenu::new(true, Arc::new(move |cmd| sender.send(cmd).unwrap()));
        tray.activate(0, 0);
        for item in tray.menu() {
            if let MenuItem::Standard(action) = item {
                (action.activate)(&mut tray);
            }
        }
        assert!(tray.watcher_offline(OfflineReason::No));
        tray.watcher_online();
        assert_eq!(
            receiver.try_iter().collect::<Vec<_>>(),
            [
                ShowWindow,
                ShowWindow,
                ToggleSystemProxy,
                Quit,
                TrayAvailable(false),
                TrayAvailable(true),
            ]
        );
    }
}
