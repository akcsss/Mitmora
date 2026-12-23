//! Operating system integration for Mitmora (layer L2).
//!
//! System proxy settings (with crash-safe recovery record), certificate trust store, LAN address
//! discovery, elevation, single-instance handling, the per-user data directory and system font
//! discovery, exposed as traits with OS and `Unsupported` implementations, and writing files
//! atomically. Depends on no other Mitmora crate.
//!
//! Unsafe code is permitted here only inside small, documented modules with `// SAFETY:`
//! comments (see `docs/ARCHITECTURE.md` §6).
//!
//! See `docs/ARCHITECTURE.md` for the layering rules this crate follows.
#![warn(missing_docs)]

pub mod cert_trust;
pub mod data_dir;
pub mod dialog;
pub mod elevation;
pub mod error;
pub mod files;
pub mod fonts;
pub mod net_info;
pub mod process_owner;
#[cfg(windows)]
mod secret;
pub mod single_instance;
pub mod system_proxy;
#[cfg(windows)]
mod update;
#[cfg(windows)]
mod window;

pub use cert_trust::{CertTrust, CertTrustStatus, UnsupportedCertTrust, default_cert_trust};
pub use data_dir::{DataPaths, default_root, mitmproxy_dir};
pub use dialog::show_fatal_error;
pub use elevation::{Elevation, UnsupportedElevation, default_elevation};
pub use error::PlatformError;
pub use files::{create_secret_file, replace_file, replace_file_unsynced};
pub use fonts::{FontDiscovery, FontFile, SystemFonts, WritingSystem};
pub use net_info::{NetInfo, SystemNetInfo, hosts_file};
pub use process_owner::{ConnectionProcess, tcp_client_process};
pub use single_instance::{SingleInstanceGuard, SingleInstanceOutcome};
pub use system_proxy::{
    DEFAULT_PROXY_BYPASS, ManagedSystemProxy, RestoreOutcome, SystemProxy, SystemProxySnapshot,
    UnsupportedSystemProxy, default_system_proxy, detect_existing_upstream,
};
#[cfg(windows)]
pub use update::{
    WindowsInstallation, install_windows_msi, wait_for_update_process, windows_installation,
};
#[cfg(windows)]
pub use window::show_native_window;
