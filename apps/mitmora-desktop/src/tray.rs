//! The shell owns the tray for the lifetime of the native event loop. Platform adapters
//! translate the same menu to native items and send commands back to the UI thread.

use std::sync::Arc;

use mitmora_ui::HostCommand;

#[cfg(target_os = "linux")]
mod linux;
#[cfg(any(windows, target_os = "macos"))]
mod native;

#[cfg(target_os = "linux")]
use linux as backend;
#[cfg(any(windows, target_os = "macos"))]
use native as backend;

type Dispatch = Arc<dyn Fn(HostCommand) + Send + Sync>;

#[derive(Clone, Copy)]
enum Entry {
    Action(&'static str, HostCommand),
    Separator,
}

struct TrayMenu {
    entries: Vec<Entry>,
    dispatch: Dispatch,
}

impl TrayMenu {
    fn new(proxy_supported: bool, dispatch: Dispatch) -> Self {
        use HostCommand::{Quit, ShowWindow, ToggleSystemProxy};
        let mut entries = vec![Entry::Action("显示 Mitmora / Show", ShowWindow)];
        if proxy_supported {
            entries.push(Entry::Action(
                "切换系统代理 / Toggle System Proxy",
                ToggleSystemProxy,
            ));
        }
        entries.extend([Entry::Separator, Entry::Action("退出 / Quit", Quit)]);
        Self { entries, dispatch }
    }
}

pub(crate) fn start(proxy_supported: bool, dispatch: Dispatch) -> Option<backend::SystemTray> {
    let menu = TrayMenu::new(proxy_supported, dispatch);
    match backend::start(menu) {
        Ok(tray) => Some(tray),
        Err(error) => {
            tracing::warn!(%error, "system tray unavailable");
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn menu_only_offers_available_commands() {
        use HostCommand::{Quit, ShowWindow, ToggleSystemProxy};
        for (supported, expected) in [
            (true, vec![ShowWindow, ToggleSystemProxy, Quit]),
            (false, vec![ShowWindow, Quit]),
        ] {
            let menu = TrayMenu::new(supported, Arc::new(|_| {}));
            let commands: Vec<_> = menu
                .entries
                .iter()
                .filter_map(|entry| match entry {
                    Entry::Action(_, command) => Some(*command),
                    Entry::Separator => None,
                })
                .collect();
            assert_eq!(commands, expected);
        }
    }
}
