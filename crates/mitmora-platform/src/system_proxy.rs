//! OS system proxy configuration with crash-safe recovery record and upstream detection
//! (FR-SYS-001, FR-SYS-002, FR-MODE-004).

use std::fs;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::{PlatformError, replace_file};

#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "macos")]
mod macos;
mod native;
pub use native::NativeProxy;

/// Default bypass list applied when Mitmora enables the Windows system proxy: this computer
/// and the private networks, spelled out as Windows only knows wildcards.
pub const DEFAULT_PROXY_BYPASS: &str = "localhost;127.*;10.*;\
    172.16.*;172.17.*;172.18.*;172.19.*;172.20.*;172.21.*;172.22.*;172.23.*;\
    172.24.*;172.25.*;172.26.*;172.27.*;172.28.*;172.29.*;172.30.*;172.31.*;\
    192.168.*;<local>";

/// Snapshot of the operating system's HTTP/HTTPS proxy settings.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SystemProxySnapshot {
    /// Whether the OS system proxy is currently enabled.
    pub enabled: bool,
    /// Proxy server string (e.g. `127.0.0.1:8080` or `http=127.0.0.1:8080;https=127.0.0.1:8080`).
    pub server: Option<String>,
    /// Bypass list (e.g. `localhost;127.*;<local>`).
    pub bypass: Option<String>,
    /// Native settings needed to restore individual services and automatic proxy modes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub native: Option<NativeProxy>,
}

impl SystemProxySnapshot {
    /// These settings with a proxy on this computer switched off, or unchanged without one.
    fn without_local_proxy(&self) -> Self {
        if let Some(native) = &self.native {
            return native.without_local_proxy().snapshot();
        }
        let local = self.server.as_deref().is_some_and(is_local);
        Self {
            enabled: self.enabled && !local,
            ..self.clone()
        }
    }
}

/// Whether a proxy address, as Mitmora writes it, is on this computer.
fn is_local(proxy: &str) -> bool {
    let address = proxy.strip_prefix("http://").unwrap_or(proxy);
    address
        .parse::<SocketAddr>()
        .is_ok_and(|address| address.ip().is_loopback())
}

/// Low-level OS system proxy backend.
pub trait SystemProxy: Send + Sync {
    /// Reads the current system proxy snapshot.
    fn current(&self) -> Result<SystemProxySnapshot, PlatformError>;

    /// Applies `snapshot` to the operating system and notifies running apps.
    fn apply(&self, snapshot: &SystemProxySnapshot) -> Result<(), PlatformError>;

    /// Native backends check the expected state immediately before writing, after authorization.
    fn replace(
        &self,
        _expected: &SystemProxySnapshot,
        next: &SystemProxySnapshot,
    ) -> Result<(), PlatformError> {
        self.apply(next)
    }
}

impl SystemProxy for Box<dyn SystemProxy> {
    fn current(&self) -> Result<SystemProxySnapshot, PlatformError> {
        (**self).current()
    }

    fn apply(&self, snapshot: &SystemProxySnapshot) -> Result<(), PlatformError> {
        (**self).apply(snapshot)
    }

    fn replace(
        &self,
        expected: &SystemProxySnapshot,
        next: &SystemProxySnapshot,
    ) -> Result<(), PlatformError> {
        (**self).replace(expected, next)
    }
}

/// Extracts an upstream proxy URL (`http://host:port`) if `prior` was enabled and pointed to a
/// different proxy than `self_addr` (FR-MODE-004 automatic upstream chaining). Traffic can only
/// be passed on to HTTP proxies, not to SOCKS ones.
pub fn detect_existing_upstream(prior: &SystemProxySnapshot, self_addr: &str) -> Option<String> {
    let server = prior.server.as_deref().filter(|_| prior.enabled)?;
    // Windows has either one proxy for everything or a list: `http=host:port;https=host:port`.
    let proxy = if server.contains('=') {
        let of = |wanted: &str| {
            server.split(';').find_map(|entry| {
                let (protocol, proxy) = entry.split_once('=')?;
                protocol
                    .trim()
                    .eq_ignore_ascii_case(wanted)
                    .then_some(proxy)
            })
        };
        of("http").or_else(|| of("https"))?
    } else {
        server
    };
    let (scheme, address) = proxy
        .trim()
        .split_once("://")
        .unwrap_or(("http", proxy.trim()));
    let speaks_http = ["http", "https"]
        .iter()
        .any(|known| scheme.eq_ignore_ascii_case(known));
    (speaks_http && !address.is_empty() && !address.eq_ignore_ascii_case(self_addr.trim()))
        .then(|| format!("{scheme}://{address}"))
}

/// What Mitmora wrote to the OS and what it replaced, saved before the OS is touched.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct RestoreRecord {
    /// The settings before Mitmora took over.
    prior: SystemProxySnapshot,
    /// The settings Mitmora applied. Restoring only happens while the OS still shows them, so
    /// a later change by the user or another program is never overwritten.
    applied: Option<SystemProxySnapshot>,
}

impl RestoreRecord {
    /// Reads a record, accepting the older format that held only the prior snapshot.
    fn parse(json: &[u8]) -> Option<Self> {
        serde_json::from_slice(json).ok().or_else(|| {
            let prior = serde_json::from_slice(json).ok()?;
            Some(Self {
                prior,
                applied: None,
            })
        })
    }

    /// Stands in for a record that cannot be read, given the settings in place. Mitmora was
    /// not done with them, so a proxy on this computer is taken for Mitmora's, and switching it
    /// off is the best way back there is. Other settings are someone else's by now.
    fn guess(current: &SystemProxySnapshot) -> Self {
        Self {
            prior: current.without_local_proxy(),
            applied: None,
        }
    }
}

/// What [`ManagedSystemProxy::disable`] did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RestoreOutcome {
    /// Mitmora held no recovery record.
    NotOwned,
    /// The prior settings were restored.
    Restored,
    /// The OS settings had been changed by someone else since Mitmora applied its own; they
    /// were left alone and the record was dropped.
    ChangedElsewhere,
}

impl RestoreOutcome {
    /// Whether the prior settings were written back.
    pub fn restored(self) -> bool {
        self == Self::Restored
    }
}

/// Wraps any [`SystemProxy`] backend with an atomic on-disk recovery file so abnormal exits
/// always restore the user's original system proxy settings on next startup (FR-SYS-002).
///
/// The record is written before the OS is changed and kept until the prior settings are back,
/// so a failure half-way through applying never loses the way back.
#[derive(Debug)]
pub struct ManagedSystemProxy<P> {
    backend: P,
    restore_file: PathBuf,
}

impl<P: SystemProxy> ManagedSystemProxy<P> {
    /// Creates a managed proxy controller storing its recovery snapshot at `restore_file`.
    pub fn new(backend: P, restore_file: PathBuf) -> Self {
        Self {
            backend,
            restore_file,
        }
    }

    /// Path to the recovery file.
    pub fn restore_file(&self) -> &Path {
        &self.restore_file
    }

    /// Reads the live OS proxy state.
    pub fn current(&self) -> Result<SystemProxySnapshot, PlatformError> {
        self.backend.current()
    }

    /// Whether Mitmora currently holds an active recovery record (meaning Mitmora enabled the
    /// system proxy and hasn't restored it yet).
    pub fn is_owned_by_mitmora(&self) -> bool {
        self.restore_file.is_file()
    }

    fn read_record(&self) -> Result<Option<RestoreRecord>, PlatformError> {
        if !self.restore_file.is_file() {
            return Ok(None);
        }
        let record = match RestoreRecord::parse(&fs::read(&self.restore_file)?) {
            Some(record) => record,
            None => RestoreRecord::guess(&self.backend.current()?),
        };
        Ok(Some(record))
    }

    /// Saves the prior OS proxy snapshot to disk atomically (if not already saved), applies
    /// Mitmora's proxy `proxy_addr`, and returns any detected pre-existing upstream proxy URL.
    ///
    /// On failure the settings in place before the call are written back; the record is
    /// dropped only once that worked, so a later [`ManagedSystemProxy::recover_if_dirty`] can
    /// still restore the user's settings.
    pub fn enable(&self, proxy_addr: &str, bypass: &str) -> Result<Option<String>, PlatformError> {
        let current = self.backend.current()?;
        let existing = self.read_record()?;
        let prior = existing
            .as_ref()
            .map_or_else(|| current.clone(), |record| record.prior.clone());
        let upstream = detect_existing_upstream(&prior, proxy_addr);

        if let Some(record) = &existing
            && let Some(applied) = &record.applied
        {
            let externally_changed = if current.native.is_some() {
                *applied != current
            } else {
                !is_partial_or_complete_apply(&current, &record.prior, applied)
            };
            if externally_changed {
                return Err(PlatformError::SystemProxy(
                    "proxy settings changed; restore before enabling again".into(),
                ));
            }
        }
        let next = if let Some(native) = &current.native {
            native.target(proxy_addr)?
        } else {
            SystemProxySnapshot {
                enabled: true,
                server: Some(proxy_addr.to_owned()),
                bypass: Some(bypass.to_owned()),
                native: None,
            }
        };
        write_record(
            &self.restore_file,
            &RestoreRecord {
                prior: prior.clone(),
                applied: Some(next.clone()),
            },
        )?;
        if let Err(err) = self.backend.replace(&current, &next) {
            // Back to what the OS showed before this call: Mitmora's earlier settings if it
            // already owned the proxy, the user's otherwise.
            let rolled_back = if current.native.is_some() {
                self.restore_native(&current, &next).is_ok()
            } else {
                self.backend.apply(&current).is_ok()
            };
            match existing {
                Some(record) => {
                    let _ = write_record(&self.restore_file, &record);
                }
                None if rolled_back => {
                    let _ = fs::remove_file(&self.restore_file);
                }
                None => {}
            }
            return Err(err);
        }
        Ok(upstream)
    }

    fn restore_native(
        &self,
        prior: &SystemProxySnapshot,
        applied: &SystemProxySnapshot,
    ) -> Result<RestoreOutcome, PlatformError> {
        let current = self.backend.current()?;
        let native = current.native.as_ref().ok_or(PlatformError::Unsupported)?;
        let (restore, outcome) = native.restore(prior, applied)?;
        if restore != current {
            self.backend.replace(&current, &restore)?;
        }
        if let (NativeProxy::Macos(live), Some(NativeProxy::Macos(owned))) =
            (native, &applied.native)
            && owned.keys().any(|id| !live.contains_key(id))
        {
            return Err(PlatformError::SystemProxy(
                "network service unavailable; recovery pending".into(),
            ));
        }
        Ok(outcome)
    }

    /// Restores the saved prior system proxy snapshot and removes the recovery record, unless
    /// the OS settings were changed by someone else after Mitmora applied its own.
    pub fn disable(&self) -> Result<RestoreOutcome, PlatformError> {
        let Some(record) = self.read_record()? else {
            return Ok(RestoreOutcome::NotOwned);
        };
        if let Some(applied) = &record.applied {
            if applied.native.is_some() {
                let outcome = self.restore_native(&record.prior, applied)?;
                fs::remove_file(&self.restore_file)?;
                return Ok(outcome);
            }
            let current = self.backend.current()?;
            // A crash mid-way through writing ProxyEnable / ProxyServer / ProxyOverride leaves
            // each field matching either `prior` or `applied`; restore `prior` in that case
            // instead of treating a partial write as an external edit.
            if !is_partial_or_complete_apply(&current, &record.prior, applied) {
                let _ = fs::remove_file(&self.restore_file);
                return Ok(RestoreOutcome::ChangedElsewhere);
            }
        }
        self.backend.apply(&record.prior)?;
        let _ = fs::remove_file(&self.restore_file);
        Ok(RestoreOutcome::Restored)
    }

    /// Called on startup: if a recovery record was left behind by a crash or forced termination,
    /// restores the original system proxy immediately.
    pub fn recover_if_dirty(&self) -> Result<RestoreOutcome, PlatformError> {
        self.disable()
    }
}

/// Returns `true` when every top-level field of `current` matches either `prior` or `applied`,
/// which holds for an intact Mitmora configuration as well as a partial write interrupted
/// between registry values.
fn is_partial_or_complete_apply(
    current: &SystemProxySnapshot,
    prior: &SystemProxySnapshot,
    applied: &SystemProxySnapshot,
) -> bool {
    (current.enabled == applied.enabled || current.enabled == prior.enabled)
        && (current.server == applied.server || current.server == prior.server)
        && (current.bypass == applied.bypass || current.bypass == prior.bypass)
}

fn write_record(path: &Path, record: &RestoreRecord) -> Result<(), PlatformError> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let json =
        serde_json::to_vec_pretty(record).map_err(|e| PlatformError::SystemProxy(e.to_string()))?;
    Ok(replace_file(path, |file| file.write_all(&json))?)
}

/// Fallback implementation for unsupported operating systems.
#[derive(Debug, Default, Clone, Copy)]
pub struct UnsupportedSystemProxy;

impl SystemProxy for UnsupportedSystemProxy {
    fn current(&self) -> Result<SystemProxySnapshot, PlatformError> {
        Err(PlatformError::Unsupported)
    }

    fn apply(&self, _snapshot: &SystemProxySnapshot) -> Result<(), PlatformError> {
        Err(PlatformError::Unsupported)
    }
}

/// Returns the default OS [`SystemProxy`] backend for this platform.
pub fn default_system_proxy() -> Box<dyn SystemProxy> {
    #[cfg(windows)]
    {
        Box::new(WindowsSystemProxy)
    }
    #[cfg(target_os = "macos")]
    {
        Box::new(macos::MacProxy)
    }
    #[cfg(target_os = "linux")]
    {
        linux::desktop_proxy()
    }
    #[cfg(not(any(windows, target_os = "macos", target_os = "linux")))]
    {
        Box::new(UnsupportedSystemProxy)
    }
}

/// Windows HKCU `Internet Settings` + WinINet refresh backend.
#[cfg(windows)]
#[derive(Debug, Default, Clone, Copy)]
pub struct WindowsSystemProxy;

#[cfg(windows)]
impl WindowsSystemProxy {
    const SUBKEY: &'static str = r"Software\Microsoft\Windows\CurrentVersion\Internet Settings";
}

#[cfg(windows)]
impl SystemProxy for WindowsSystemProxy {
    fn current(&self) -> Result<SystemProxySnapshot, PlatformError> {
        use winreg::RegKey;
        use winreg::enums::HKEY_CURRENT_USER;

        let hkcu = RegKey::predef(HKEY_CURRENT_USER);
        let key = hkcu
            .open_subkey(Self::SUBKEY)
            .map_err(|e| PlatformError::SystemProxy(format!("open registry key: {e}")))?;
        let enable_val: u32 = key.get_value("ProxyEnable").unwrap_or(0);
        let server: Option<String> = key
            .get_value::<String, _>("ProxyServer")
            .ok()
            .filter(|s| !s.is_empty());
        let bypass: Option<String> = key
            .get_value::<String, _>("ProxyOverride")
            .ok()
            .filter(|s| !s.is_empty());
        Ok(SystemProxySnapshot {
            enabled: enable_val != 0,
            server,
            bypass,
            native: None,
        })
    }

    fn apply(&self, snapshot: &SystemProxySnapshot) -> Result<(), PlatformError> {
        use winreg::RegKey;
        use winreg::enums::HKEY_CURRENT_USER;

        let hkcu = RegKey::predef(HKEY_CURRENT_USER);
        let (key, _) = hkcu
            .create_subkey(Self::SUBKEY)
            .map_err(|e| PlatformError::SystemProxy(format!("open registry key for write: {e}")))?;

        let enable_u32: u32 = if snapshot.enabled { 1 } else { 0 };
        key.set_value("ProxyEnable", &enable_u32)
            .map_err(|e| PlatformError::SystemProxy(format!("write ProxyEnable: {e}")))?;

        match &snapshot.server {
            Some(server) if !server.is_empty() => {
                key.set_value("ProxyServer", server)
                    .map_err(|e| PlatformError::SystemProxy(format!("write ProxyServer: {e}")))?;
            }
            _ => {
                let _ = key.delete_value("ProxyServer");
            }
        }
        match &snapshot.bypass {
            Some(bypass) if !bypass.is_empty() => {
                key.set_value("ProxyOverride", bypass)
                    .map_err(|e| PlatformError::SystemProxy(format!("write ProxyOverride: {e}")))?;
            }
            _ => {
                let _ = key.delete_value("ProxyOverride");
            }
        }

        notify_wininet_proxy_changed();
        Ok(())
    }
}

#[cfg(windows)]
#[expect(
    unsafe_code,
    reason = "WinINet InternetSetOptionW broadcast after HKCU proxy registry update"
)]
fn notify_wininet_proxy_changed() {
    use windows_sys::Win32::Networking::WinInet::{
        INTERNET_OPTION_REFRESH, INTERNET_OPTION_SETTINGS_CHANGED, InternetSetOptionW,
    };
    // SAFETY: Passing NULL handle + NULL buffer with length 0 is the documented WinINet call
    // to broadcast that Internet Settings changed and refresh cached proxy configuration.
    unsafe {
        InternetSetOptionW(
            std::ptr::null_mut(),
            INTERNET_OPTION_SETTINGS_CHANGED,
            std::ptr::null(),
            0,
        );
        InternetSetOptionW(
            std::ptr::null_mut(),
            INTERNET_OPTION_REFRESH,
            std::ptr::null(),
            0,
        );
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::sync::{Arc, Mutex};
    use std::time::{SystemTime, UNIX_EPOCH};

    use super::*;

    #[derive(Clone, Default)]
    struct FakeProxy(Arc<Mutex<SystemProxySnapshot>>);

    impl SystemProxy for FakeProxy {
        fn current(&self) -> Result<SystemProxySnapshot, PlatformError> {
            Ok(self.0.lock().unwrap().clone())
        }

        fn apply(&self, snapshot: &SystemProxySnapshot) -> Result<(), PlatformError> {
            *self.0.lock().unwrap() = snapshot.clone();
            Ok(())
        }
    }

    #[test]
    fn enable_detects_upstream_and_crash_recovery_restores_prior_proxy() {
        let fake = FakeProxy(Arc::new(Mutex::new(SystemProxySnapshot {
            enabled: true,
            server: Some("127.0.0.1:7890".into()),
            bypass: Some("localhost".into()),
            native: None,
        })));
        let restore = std::env::temp_dir().join(format!(
            "mitmora-proxy-restore-{}.json",
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));

        let mgr = ManagedSystemProxy::new(fake.clone(), restore.clone());
        let detected = mgr.enable("127.0.0.1:8080", DEFAULT_PROXY_BYPASS).unwrap();
        assert_eq!(detected.as_deref(), Some("http://127.0.0.1:7890"));
        assert!(mgr.is_owned_by_mitmora());
        assert_eq!(
            fake.current().unwrap().server.as_deref(),
            Some("127.0.0.1:8080")
        );

        // Simulate a crash (drop mgr without calling disable), then recover on next startup.
        drop(mgr);
        let next_run = ManagedSystemProxy::new(fake.clone(), restore.clone());
        assert!(next_run.recover_if_dirty().unwrap().restored());
        assert!(!next_run.is_owned_by_mitmora());
        let restored = fake.current().unwrap();
        assert!(restored.enabled);
        assert_eq!(restored.server.as_deref(), Some("127.0.0.1:7890"));
        assert_eq!(restored.bypass.as_deref(), Some("localhost"));
        let _ = fs::remove_file(&restore);
    }

    #[test]
    fn detect_upstream_handles_per_protocol_windows_syntax_and_ignores_self() {
        let multi = SystemProxySnapshot {
            enabled: true,
            server: Some("http=127.0.0.1:7890;https=127.0.0.1:7890".into()),
            bypass: None,
            native: None,
        };
        assert_eq!(
            detect_existing_upstream(&multi, "127.0.0.1:8080").as_deref(),
            Some("http://127.0.0.1:7890")
        );
        let self_only = SystemProxySnapshot {
            enabled: true,
            server: Some("127.0.0.1:8080".into()),
            bypass: None,
            native: None,
        };
        assert_eq!(detect_existing_upstream(&self_only, "127.0.0.1:8080"), None);
    }

    #[test]
    fn only_http_proxies_are_taken_as_upstream() {
        let upstream = |server: &str| {
            let snapshot = SystemProxySnapshot {
                enabled: true,
                server: Some(server.into()),
                ..SystemProxySnapshot::default()
            };
            detect_existing_upstream(&snapshot, "127.0.0.1:8080")
        };
        for socks in ["socks=127.0.0.1:1080", "socks5://127.0.0.1:1080", ""] {
            assert_eq!(upstream(socks), None, "{socks}");
        }
        for list in [
            "socks=[::1]:1080;https=p.test:1",
            "HTTP=p.test:1;https=q.test:2",
        ] {
            assert_eq!(upstream(list).as_deref(), Some("http://p.test:1"));
        }
        assert_eq!(
            upstream("https://p.test:443").as_deref(),
            Some("https://p.test:443")
        );
    }

    #[test]
    fn private_networks_bypass_the_proxy() {
        let bypassed: Vec<&str> = DEFAULT_PROXY_BYPASS.split(';').collect();
        for second in 16..32 {
            assert!(bypassed.contains(&&*format!("172.{second}.*")));
        }
        assert!(bypassed.contains(&"192.168.*") && bypassed.contains(&"<local>"));
        assert!(!DEFAULT_PROXY_BYPASS.contains(' '));
    }

    #[test]
    fn a_damaged_record_blocks_neither_enabling_nor_disabling() {
        let ours = SystemProxySnapshot {
            enabled: true,
            server: Some("127.0.0.1:8080".into()),
            ..SystemProxySnapshot::default()
        };
        let restore = temp_record("damaged");
        let fake = FakeProxy(Arc::new(Mutex::new(ours.clone())));
        let mgr = ManagedSystemProxy::new(fake.clone(), restore.clone());
        for damaged in [&b"{\"prior\":"[..], b"\0\0\xff"] {
            fake.apply(&ours).unwrap();
            fs::write(&restore, damaged).unwrap();
            assert_eq!(mgr.enable("127.0.0.1:9090", "").unwrap(), None);
            assert_eq!(
                fake.current().unwrap().server.as_deref(),
                Some("127.0.0.1:9090")
            );
            assert!(mgr.disable().unwrap().restored());
            assert!(!fake.current().unwrap().enabled, "nothing points at us");

            fake.apply(&ours).unwrap();
            fs::write(&restore, damaged).unwrap();
            mgr.recover_if_dirty().unwrap();
            assert!(!fake.current().unwrap().enabled);
            assert!(!mgr.is_owned_by_mitmora());

            // Another program has taken over since.
            fake.apply(&user_settings()).unwrap();
            fs::write(&restore, damaged).unwrap();
            mgr.recover_if_dirty().unwrap();
            assert_eq!(fake.current().unwrap(), user_settings());
            assert!(!mgr.is_owned_by_mitmora());
        }
    }

    #[test]
    fn a_damaged_record_switches_off_native_proxies_on_this_computer() {
        let elsewhere = ("HTTPSProxy".to_owned(), "proxy.test".to_owned());
        let services = NativeProxy::Macos(BTreeMap::from([(
            "wifi".into(),
            native::Fields::from([
                ("HTTPEnable".into(), "1".into()),
                ("HTTPProxy".into(), "127.0.0.1".into()),
                ("HTTPPort".into(), "8080".into()),
                ("HTTPSEnable".into(), "1".into()),
                elsewhere,
                ("HTTPSPort".into(), "3128".into()),
            ]),
        )]));
        let NativeProxy::Macos(off) = services.without_local_proxy() else {
            unreachable!()
        };
        assert_eq!(off["wifi"]["HTTPEnable"], "0");
        assert_eq!(off["wifi"]["HTTPSEnable"], "1");

        let kde = |kind: &str, proxy: &str| {
            NativeProxy::Kde(native::Fields::from([
                ("ProxyType".into(), kind.into()),
                ("httpProxy".into(), proxy.into()),
            ]))
        };
        let ours = "http://[::1]:8080";
        assert_eq!(kde("1", ours).without_local_proxy(), kde("0", ours));
        let other = kde("1", "http://proxy.test:8080");
        assert_eq!(other.without_local_proxy(), other);
    }

    /// A backend whose `apply` fails after writing part of the settings, like a registry
    /// write that stops after `ProxyEnable`.
    #[derive(Clone, Default)]
    struct PartialFailProxy {
        state: Arc<Mutex<SystemProxySnapshot>>,
        fail_next: Arc<Mutex<bool>>,
    }

    impl SystemProxy for PartialFailProxy {
        fn current(&self) -> Result<SystemProxySnapshot, PlatformError> {
            Ok(self.state.lock().unwrap().clone())
        }

        fn apply(&self, snapshot: &SystemProxySnapshot) -> Result<(), PlatformError> {
            let mut fail = self.fail_next.lock().unwrap();
            let mut state = self.state.lock().unwrap();
            state.enabled = snapshot.enabled;
            if *fail {
                *fail = false;
                return Err(PlatformError::SystemProxy(
                    "write ProxyServer: denied".into(),
                ));
            }
            *state = snapshot.clone();
            Ok(())
        }
    }

    fn temp_record(tag: &str) -> PathBuf {
        std::env::temp_dir().join(format!(
            "mitmora-proxy-{tag}-{}-{}.json",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ))
    }

    #[test]
    fn macos_recovery_restores_each_service_without_overwriting_external_changes() {
        let prior = NativeProxy::Macos(BTreeMap::from([
            (
                "wifi".into(),
                BTreeMap::from([("ProxyAutoConfigEnable".into(), "1".into())]),
            ),
            (
                "ethernet".into(),
                BTreeMap::from([
                    ("HTTPSEnable".into(), "1".into()),
                    ("HTTPSProxy".into(), "old.example".into()),
                    ("HTTPSPort".into(), "3128".into()),
                ]),
            ),
        ]))
        .snapshot();
        let fake = FakeProxy(Arc::new(Mutex::new(prior.clone())));
        let path = temp_record("macos");
        let mgr = ManagedSystemProxy::new(fake.clone(), path.clone());
        assert_eq!(
            mgr.enable("127.0.0.1:8080", DEFAULT_PROXY_BYPASS)
                .unwrap()
                .as_deref(),
            Some("http://old.example:3128")
        );
        let Some(NativeProxy::Macos(mut services)) = fake.current().unwrap().native else {
            panic!()
        };
        assert_eq!(services["wifi"]["ProxyAutoConfigEnable"], "0");
        assert_eq!(services["ethernet"]["HTTPSPort"], "8080");
        let external = BTreeMap::from([("HTTPEnable".into(), "0".into())]);
        services.insert("ethernet".into(), external.clone());
        fake.apply(&NativeProxy::Macos(services).snapshot())
            .unwrap();
        drop(mgr);
        let next = ManagedSystemProxy::new(fake.clone(), path);
        assert_eq!(
            next.recover_if_dirty().unwrap(),
            RestoreOutcome::ChangedElsewhere
        );
        let Some(NativeProxy::Macos(restored)) = fake.current().unwrap().native else {
            panic!()
        };
        assert_eq!(
            restored["wifi"],
            BTreeMap::from([("ProxyAutoConfigEnable".into(), "1".into())])
        );
        assert_eq!(restored["ethernet"], external);
    }

    #[test]
    fn unavailable_service_does_not_block_other_services_from_recovering() {
        let prior = NativeProxy::Macos(
            [
                ("wifi".into(), native::Fields::new()),
                ("ethernet".into(), native::Fields::new()),
            ]
            .into(),
        )
        .snapshot();
        let fake = FakeProxy(Arc::new(Mutex::new(prior.clone())));
        let mgr = ManagedSystemProxy::new(fake.clone(), temp_record("missing"));
        mgr.enable("127.0.0.1:8080", DEFAULT_PROXY_BYPASS).unwrap();
        let Some(NativeProxy::Macos(mut active)) = fake.current().unwrap().native else {
            panic!()
        };
        let ethernet = active.remove("ethernet").unwrap();
        fake.apply(&NativeProxy::Macos(active).snapshot()).unwrap();
        assert!(mgr.disable().is_err());
        assert!(mgr.is_owned_by_mitmora());
        let Some(NativeProxy::Macos(mut partial)) = fake.current().unwrap().native else {
            panic!()
        };
        assert!(partial["wifi"].is_empty());
        partial.insert("ethernet".into(), ethernet);
        fake.apply(&NativeProxy::Macos(partial).snapshot()).unwrap();
        assert!(mgr.recover_if_dirty().unwrap().restored());
        assert_eq!(fake.current().unwrap(), prior);
    }

    #[test]
    fn kde_recovers_interrupted_write_and_preserves_absent_keys() {
        let prior =
            NativeProxy::Kde(native::Fields::from([("ProxyType".into(), "2".into())])).snapshot();
        let fake = FakeProxy(Arc::new(Mutex::new(prior.clone())));
        let mgr = ManagedSystemProxy::new(fake.clone(), temp_record("kde"));
        mgr.enable("[::1]:8080", DEFAULT_PROXY_BYPASS).unwrap();
        let Some(NativeProxy::Kde(mut fields)) = fake.current().unwrap().native else {
            panic!()
        };
        assert_eq!(fields["httpsProxy"], "http://[::1]:8080");
        fields.remove("httpsProxy");
        fields.insert("ProxyType".into(), "2".into());
        fake.apply(&NativeProxy::Kde(fields).snapshot()).unwrap();
        assert!(mgr.recover_if_dirty().unwrap().restored());
        assert_eq!(fake.current().unwrap(), prior);
    }

    fn user_settings() -> SystemProxySnapshot {
        SystemProxySnapshot {
            enabled: false,
            server: Some("10.0.0.1:3128".into()),
            bypass: Some("<local>".into()),
            native: None,
        }
    }

    #[test]
    fn failed_enable_rolls_back_partial_write_and_drops_the_record() {
        let fake = PartialFailProxy::default();
        *fake.state.lock().unwrap() = user_settings();
        *fake.fail_next.lock().unwrap() = true;
        let restore = temp_record("partial");
        let mgr = ManagedSystemProxy::new(fake.clone(), restore.clone());

        assert!(mgr.enable("127.0.0.1:8080", DEFAULT_PROXY_BYPASS).is_err());
        assert_eq!(fake.current().unwrap(), user_settings());
        assert!(!mgr.is_owned_by_mitmora());
        let _ = fs::remove_file(&restore);
    }

    #[test]
    fn failed_reenable_keeps_the_original_record() {
        let fake = PartialFailProxy::default();
        *fake.state.lock().unwrap() = user_settings();
        let restore = temp_record("reenable");
        let mgr = ManagedSystemProxy::new(fake.clone(), restore.clone());
        mgr.enable("127.0.0.1:8080", DEFAULT_PROXY_BYPASS).unwrap();

        *fake.fail_next.lock().unwrap() = true;
        assert!(mgr.enable("127.0.0.1:9090", DEFAULT_PROXY_BYPASS).is_err());
        assert!(mgr.is_owned_by_mitmora(), "the way back must not be lost");
        assert_eq!(
            fake.current().unwrap().server.as_deref(),
            Some("127.0.0.1:8080")
        );
        assert!(mgr.disable().unwrap().restored());
        assert_eq!(fake.current().unwrap(), user_settings());
        let _ = fs::remove_file(&restore);
    }

    #[test]
    fn settings_changed_by_another_program_are_not_overwritten_on_restore() {
        let fake = FakeProxy(Arc::new(Mutex::new(user_settings())));
        let restore = temp_record("handover");
        let mgr = ManagedSystemProxy::new(fake.clone(), restore.clone());
        mgr.enable("127.0.0.1:8080", DEFAULT_PROXY_BYPASS).unwrap();

        let other = SystemProxySnapshot {
            enabled: true,
            server: Some("127.0.0.1:7890".into()),
            bypass: None,
            native: None,
        };
        fake.apply(&other).unwrap();
        assert_eq!(
            mgr.recover_if_dirty().unwrap(),
            RestoreOutcome::ChangedElsewhere
        );
        assert_eq!(fake.current().unwrap(), other);
        assert!(!mgr.is_owned_by_mitmora());
        let _ = fs::remove_file(&restore);
    }

    #[test]
    fn legacy_record_with_only_the_prior_snapshot_still_restores() {
        let fake = FakeProxy(Arc::new(Mutex::new(SystemProxySnapshot {
            enabled: true,
            server: Some("127.0.0.1:8080".into()),
            bypass: None,
            native: None,
        })));
        let restore = temp_record("legacy");
        fs::write(&restore, serde_json::to_string(&user_settings()).unwrap()).unwrap();
        let mgr = ManagedSystemProxy::new(fake.clone(), restore.clone());
        assert!(mgr.recover_if_dirty().unwrap().restored());
        assert_eq!(fake.current().unwrap(), user_settings());
        let _ = fs::remove_file(&restore);
    }
}
