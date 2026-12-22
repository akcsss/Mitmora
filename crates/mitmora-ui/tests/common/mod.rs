//! In-memory fakes for OS integration so UI tests never touch the real system proxy,
//! certificate store or user data directories.

#![allow(
    dead_code,
    reason = "each test binary uses a different subset of the helpers"
)]

use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use mitmora_runtime::{
    CertTrust, CertTrustStatus, NetInfo, PlatformError, Runtime, RuntimeConfig, SystemProxy,
    SystemProxySnapshot,
};

/// Whether to listen on all interfaces. The Windows firewall asks the user about every newly built
/// program that does, so there it takes `MITMORA_TEST_LAN` (set in CI).
pub(crate) fn may_open_lan() -> bool {
    !cfg!(windows) || std::env::var_os("MITMORA_TEST_LAN").is_some()
}

/// Fake OS proxy settings shared with the test for inspection.
#[derive(Clone, Default)]
pub(crate) struct FakeProxy(pub Arc<Mutex<SystemProxySnapshot>>);

impl SystemProxy for FakeProxy {
    fn current(&self) -> Result<SystemProxySnapshot, PlatformError> {
        Ok(self.0.lock().unwrap().clone())
    }

    fn apply(&self, snapshot: &SystemProxySnapshot) -> Result<(), PlatformError> {
        *self.0.lock().unwrap() = snapshot.clone();
        Ok(())
    }
}

/// In-memory trust store with a configurable installation scope.
#[derive(Default)]
pub(crate) struct FakeTrust {
    pub(crate) trusted: Mutex<bool>,
    pub(crate) system_wide: bool,
}

impl CertTrust for FakeTrust {
    fn is_system_wide(&self) -> bool {
        self.system_wide
    }

    fn is_trusted(&self, _cert_der: &[u8]) -> Result<CertTrustStatus, PlatformError> {
        Ok(if *self.trusted.lock().unwrap() {
            CertTrustStatus::Trusted
        } else {
            CertTrustStatus::NotTrusted
        })
    }

    fn install(&self, _cert_der: &[u8]) -> Result<(), PlatformError> {
        *self.trusted.lock().unwrap() = true;
        Ok(())
    }

    fn uninstall(&self, _cert_der: &[u8]) -> Result<bool, PlatformError> {
        Ok(std::mem::replace(&mut *self.trusted.lock().unwrap(), false))
    }
}

/// Fixed LAN address list.
pub(crate) struct FakeNet(pub Vec<Ipv4Addr>);

impl NetInfo for FakeNet {
    fn lan_ipv4_addresses(&self) -> Vec<Ipv4Addr> {
        self.0.clone()
    }
}

/// Unique scratch directory under the OS temp dir, removed on drop.
pub(crate) struct ScratchDir(PathBuf);

impl ScratchDir {
    pub(crate) fn new() -> Self {
        static COUNTER: AtomicUsize = AtomicUsize::new(0);
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "mitmora-ui-test-{}-{n}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }

    pub(crate) fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for ScratchDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// A runtime wired to fake system integration plus handles to inspect it.
pub(crate) struct SystemFixture {
    pub runtime: Arc<Runtime>,
    pub proxy: FakeProxy,
    pub scratch: ScratchDir,
    /// Runs the regular proxy listener the system proxy points at.
    pub tokio: tokio::runtime::Runtime,
}

/// The OS proxy that was active before Mitmora (e.g. a VPN client).
pub(crate) fn prior_upstream() -> SystemProxySnapshot {
    SystemProxySnapshot {
        enabled: true,
        server: Some("10.0.0.5:7890".into()),
        bypass: Some("<local>".into()),
        native: None,
    }
}

/// Builds a runtime with fake proxy/trust/LAN providers. `first_run` makes onboarding pending.
pub(crate) fn system_fixture(prior: SystemProxySnapshot, first_run: bool) -> SystemFixture {
    let scratch = ScratchDir::new();
    let proxy = FakeProxy(Arc::new(Mutex::new(prior)));
    let runtime = Runtime::build(RuntimeConfig {
        system_proxy: Some((
            Box::new(proxy.clone()),
            scratch.path().join("proxy-restore.json"),
        )),
        cert_trust: Box::new(FakeTrust::default()),
        net_info: Arc::new(FakeNet(vec![Ipv4Addr::new(192, 168, 1, 20)])),
        onboarding_marker: first_run.then(|| scratch.path().join("onboarding-done")),
        data_dir: Some(scratch.path().to_path_buf()),
        ..RuntimeConfig::default()
    })
    .unwrap();
    let tokio = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(1)
        .enable_all()
        .build()
        .unwrap();
    tokio
        .block_on(mitmora_runtime::ModeService::start_mode(
            &runtime,
            "regular@127.0.0.1:0",
        ))
        .unwrap();
    SystemFixture {
        runtime: Arc::new(runtime),
        proxy,
        scratch,
        tokio,
    }
}
