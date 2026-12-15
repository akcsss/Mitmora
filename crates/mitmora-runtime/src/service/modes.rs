//! Proxy mode lifecycle service (`ModeService`, FR-MODE-002).

use std::net::SocketAddr;

use async_trait::async_trait;
use serde::{Deserialize, Serialize};

use crate::service::ServiceError;

/// Current run state of a proxy mode instance.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum ModeState {
    /// Configured but not currently listening.
    Stopped,
    /// Listening and accepting connections.
    Running,
    /// Failed to start; carries the human-readable reason.
    Failed {
        /// Why it failed (e.g. port already in use).
        reason: String,
    },
}

/// Status of one proxy mode instance (FR-MODE-002).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModeStatus {
    /// Mode specification string (e.g. `"regular"`, `"socks5@1080"`).
    pub spec: String,
    /// Current state.
    pub state: ModeState,
    /// Actual bound socket address when running.
    pub listen_addr: Option<SocketAddr>,
}

/// Queries and controls proxy mode servers.
#[async_trait]
pub trait ModeService: Send + Sync {
    /// Lists all configured/running mode instances and their current status.
    fn modes(&self) -> Vec<ModeStatus>;

    /// Starts (or ensures running) a proxy mode described by `spec`.
    async fn start_mode(&self, spec: &str) -> Result<ModeStatus, ServiceError>;

    /// Stops the running mode matching `spec`.
    async fn stop_mode(&self, spec: &str) -> Result<(), ServiceError>;

    /// Returns the private WireGuard client configuration for a running mode.
    fn wireguard_client_config(&self, spec: &str) -> Option<String>;

    /// Whether process capture is available on this build and platform.
    fn local_capture_available(&self) -> bool;

    /// Lists available Windows processes by image name and PID.
    fn capture_processes(&self) -> Vec<crate::CaptureProcess>;
}
