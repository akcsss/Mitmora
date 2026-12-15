//! Proxy settings for the current graphical session. Never modify shell profiles.
use std::process::Command;

use super::native::Fields;
use super::{NativeProxy, PlatformError, SystemProxy, SystemProxySnapshot, UnsupportedSystemProxy};

const GNOME_KEYS: [&str; 6] = [
    "http.use-authentication",
    "http.host",
    "http.port",
    "https.host",
    "https.port",
    "mode",
];
const KDE_KEYS: [&str; 3] = ["httpProxy", "httpsProxy", "ProxyType"];
const KIO: [&str; 4] = ["--file", "kioslaverc", "--group", "Proxy Settings"];
const MISSING: &str = "__mitmora_missing__";

#[derive(Clone, Copy)]
enum Desktop {
    Gnome,
    Kde(&'static str),
}

pub(super) fn desktop_proxy() -> Box<dyn SystemProxy> {
    let session = std::env::var("XDG_CURRENT_DESKTOP").unwrap_or_default();
    for desktop in session.split(':') {
        if desktop.eq_ignore_ascii_case("GNOME") {
            return Box::new(Desktop::Gnome);
        }
        if desktop.eq_ignore_ascii_case("KDE") {
            let version = match std::env::var("KDE_SESSION_VERSION").as_deref() {
                Ok("5") => "5",
                _ => "6",
            };
            return Box::new(Desktop::Kde(version));
        }
    }
    Box::new(UnsupportedSystemProxy)
}

fn run(command: &mut Command) -> Result<String, PlatformError> {
    let output = command.output()?;
    if !output.status.success() {
        return Err(PlatformError::SystemProxy(format!(
            "{}: {}",
            command.get_program().to_string_lossy(),
            String::from_utf8_lossy(&output.stderr).trim()
        )));
    }
    String::from_utf8(output.stdout)
        .map(|s| s.trim_end_matches('\n').to_owned())
        .map_err(|e| PlatformError::SystemProxy(e.to_string()))
}

fn gsettings(action: &str, key: &str) -> Command {
    let (schema, key) = match key.split_once('.') {
        Some((scheme, name)) => (format!("org.gnome.system.proxy.{scheme}"), name),
        None => ("org.gnome.system.proxy".into(), key),
    };
    let mut cmd = Command::new("gsettings");
    cmd.args([action, &schema, key]);
    cmd
}

impl Desktop {
    fn read(self) -> Result<NativeProxy, PlatformError> {
        let mut fields = Fields::new();
        match self {
            Self::Gnome => {
                for key in GNOME_KEYS {
                    fields.insert(key.into(), run(&mut gsettings("get", key))?);
                }
                Ok(NativeProxy::Gnome(fields))
            }
            Self::Kde(version) => {
                for key in KDE_KEYS {
                    let value = run(Command::new(format!("kreadconfig{version}"))
                        .args(KIO)
                        .args(["--key", key, "--default", MISSING]))?;
                    if value.contains('@') {
                        // KIO can embed credentials in a proxy URL. Never persist those on disk.
                        return Err(PlatformError::Unsupported);
                    }
                    if value != MISSING {
                        fields.insert(key.into(), value);
                    }
                }
                Ok(NativeProxy::Kde(fields))
            }
        }
    }
}

impl SystemProxy for Desktop {
    fn current(&self) -> Result<SystemProxySnapshot, PlatformError> {
        Ok(self.read()?.snapshot())
    }

    fn apply(&self, snapshot: &SystemProxySnapshot) -> Result<(), PlatformError> {
        self.replace(&self.current()?, snapshot)
    }

    fn replace(
        &self,
        expected: &SystemProxySnapshot,
        snapshot: &SystemProxySnapshot,
    ) -> Result<(), PlatformError> {
        let live = self.read()?;
        if expected.native.as_ref() != Some(&live) {
            return Err(PlatformError::SystemProxy(
                "desktop proxy changed before write".into(),
            ));
        }
        match (self, live, &snapshot.native) {
            (Self::Gnome, NativeProxy::Gnome(now), Some(NativeProxy::Gnome(target))) => {
                // Never re-enable authentication while the endpoint still points at Mitmora.
                let mut keys = GNOME_KEYS;
                if target
                    .get("http.use-authentication")
                    .is_some_and(|v| v == "true")
                {
                    keys.rotate_left(1);
                }
                for key in keys {
                    let value = target.get(key).ok_or(PlatformError::Unsupported)?;
                    if now.get(key) != Some(value) {
                        run(gsettings("set", key).arg(value))?;
                    }
                }
            }
            (Self::Kde(version), NativeProxy::Kde(now), Some(NativeProxy::Kde(target))) => {
                for key in KDE_KEYS {
                    if now.get(key) == target.get(key) {
                        continue;
                    }
                    let mut writer = Command::new(format!("kwriteconfig{version}"));
                    writer.args(KIO).args(["--key", key]);
                    if let Some(value) = target.get(key) {
                        writer.args(["--", value]);
                    } else {
                        writer.arg("--delete");
                    }
                    run(&mut writer)?;
                }
                run(Command::new("dbus-send").args([
                    "--session",
                    "--type=signal",
                    "/KIO/Scheduler",
                    "org.kde.KIO.Scheduler.reparseSlaveConfiguration",
                    "string:",
                ]))?;
            }
            _ => return Err(PlatformError::Unsupported),
        }
        // Some backends report a failed dconf commit only on stderr with status 0.
        if self.current()? != *snapshot {
            return Err(PlatformError::SystemProxy(
                "desktop did not retain the proxy settings".into(),
            ));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::process::Command;

    use super::*;
    use crate::{DEFAULT_PROXY_BYPASS, ManagedSystemProxy, RestoreOutcome};

    // Only run real desktop tools in a new process with a private configuration directory.
    #[test]
    fn isolated_desktop_round_trip() {
        let root = std::env::temp_dir().join(format!("mitmora-settings-{}", std::process::id()));
        std::fs::create_dir(&root).unwrap();
        for (desktop, tool, version) in [
            ("ubuntu:GNOME", "gsettings", ""),
            ("KDE", "kreadconfig6", "6"),
            ("KDE", "kreadconfig5", "5"),
        ] {
            if Command::new(tool).arg("--help").output().is_err() {
                continue;
            }
            if tool == "gsettings"
                && !Command::new("gsettings")
                    .args(["get", "org.gnome.system.proxy", "mode"])
                    .output()
                    .is_ok_and(|out| out.status.success())
            {
                continue;
            }
            let status = Command::new("dbus-run-session")
                .arg("--")
                .arg(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "system_proxy::linux::tests::desktop_child",
                    "--ignored",
                ])
                .env("HOME", &root)
                .env("XDG_CONFIG_HOME", &root)
                .env("XDG_CONFIG_DIRS", &root)
                .env("GSETTINGS_BACKEND", "keyfile")
                .env("XDG_CURRENT_DESKTOP", desktop)
                .env("KDE_SESSION_VERSION", version)
                .env("MITMORA_TEST_SETTINGS", &root)
                .status()
                .unwrap();
            assert!(status.success(), "{desktop} round trip");
        }
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    #[ignore = "launched only by isolated_desktop_round_trip"]
    fn desktop_child() {
        let Some(root) = std::env::var_os("MITMORA_TEST_SETTINGS") else {
            return;
        };
        assert_eq!(std::env::var_os("XDG_CONFIG_HOME").as_ref(), Some(&root));
        assert_eq!(std::env::var("GSETTINGS_BACKEND").unwrap(), "keyfile");
        let path = std::path::PathBuf::from(root).join("restore.json");
        let proxy = desktop_proxy();
        let gnome = matches!(proxy.current().unwrap().native, Some(NativeProxy::Gnome(_)));
        if gnome {
            run(gsettings("set", "mode").arg("'auto'")).unwrap();
            run(gsettings("set", "http.use-authentication").arg("true")).unwrap();
            run(gsettings("set", "https.port").arg("8888")).unwrap();
        }
        let before = proxy.current().unwrap();
        let manager = ManagedSystemProxy::new(proxy, path.clone());
        manager
            .enable("127.0.0.1:8080", DEFAULT_PROXY_BYPASS)
            .unwrap();
        let active = manager.current().unwrap();
        assert!(active.enabled);
        assert!(active.server.unwrap().ends_with("127.0.0.1:8080"));
        drop(manager);
        let next = ManagedSystemProxy::new(desktop_proxy(), path);
        assert!(next.recover_if_dirty().unwrap().restored());
        assert_eq!(next.current().unwrap(), before);
        if gnome {
            next.enable("127.0.0.1:8080", DEFAULT_PROXY_BYPASS).unwrap();
            run(gsettings("set", "http.port").arg("9090")).unwrap();
            assert_eq!(next.disable().unwrap(), RestoreOutcome::ChangedElsewhere);
            assert_eq!(run(&mut gsettings("get", "http.port")).unwrap(), "9090");
            assert_eq!(run(&mut gsettings("get", "https.port")).unwrap(), "8888");
        }
    }
}
