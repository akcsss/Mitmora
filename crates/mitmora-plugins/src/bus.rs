//! Typed publish/subscribe message bus for plugins, UI and runtime events (ADR-0010).

use std::sync::Arc;

use mitmora_model::{Flow, FlowId};
use mitmora_plugin_api::PluginId;
use tokio::sync::broadcast;

/// Default capacity of the message bus broadcast channel.
const BUS_CAPACITY: usize = 4096;

/// A topic event published on the [`MessageBus`].
#[derive(Debug, Clone)]
#[non_exhaustive]
pub enum BusEvent {
    /// A new flow was recorded.
    FlowAdded(Arc<Flow>),
    /// An existing flow snapshot was updated.
    FlowUpdated(Arc<Flow>),
    /// A flow was removed or evicted.
    FlowRemoved(FlowId),
    /// All flows were cleared.
    FlowsCleared,
    /// One or more runtime options changed.
    OptionChanged {
        /// Option name.
        name: String,
    },
    /// A proxy mode started, stopped or failed.
    ModeChanged {
        /// Mode specification string.
        spec: String,
    },
    /// A plugin was enabled, disabled, installed or removed.
    PluginChanged {
        /// Plugin identifier.
        id: PluginId,
    },
    /// The host was replaced and consumers must refresh their contributions.
    PluginsReloaded,
    /// A client TLS handshake failed (e.g. certificate pinning or untrusted CA, FR-TLS-006).
    TlsHandshakeFailed {
        /// Target destination host.
        host: String,
        /// Target destination port.
        port: u16,
        /// Client SNI, if present.
        sni: Option<String>,
        /// Error message.
        error: String,
        /// Unix timestamp in seconds.
        timestamp: f64,
    },
    /// A plugin asked to show a notification (`mitmora.notify`).
    PluginNotification {
        /// The plugin.
        plugin: PluginId,
        /// Short title.
        title: String,
        /// Message text.
        body: String,
    },
    /// A plugin asked to put text on the clipboard (`mitmora.clipboard.write`).
    ClipboardWrite {
        /// The plugin.
        plugin: PluginId,
        /// The text.
        text: String,
    },
    /// An application log entry (WARN and above for the UI log panel).
    Log {
        /// Severity label (`WARN`, `ERROR`, `INFO`).
        level: String,
        /// Tracing target.
        target: String,
        /// Formatted log message.
        message: String,
    },
}

/// Broadcast message bus connecting proxy/runtime producers with UI, MCP and plugin listeners.
#[derive(Debug, Clone)]
pub struct MessageBus {
    sender: broadcast::Sender<BusEvent>,
}

impl Default for MessageBus {
    fn default() -> Self {
        Self::new()
    }
}

impl MessageBus {
    /// Creates a new message bus with the default buffer capacity.
    pub fn new() -> Self {
        let (sender, _) = broadcast::channel(BUS_CAPACITY);
        Self { sender }
    }

    /// Publishes an event to all current subscribers.
    pub fn publish(&self, event: BusEvent) {
        let _ = self.sender.send(event);
    }

    /// Subscribes to all future events published on this bus.
    pub fn subscribe(&self) -> broadcast::Receiver<BusEvent> {
        self.sender.subscribe()
    }
}

/// Hands every event from `rx` to `handle`, in order, until the bus closes.
///
/// A consumer that falls behind loses the oldest events (`Lagged`); that is counted in `lost`
/// and logged, and delivery goes on with the next event instead of ending.
pub async fn pump_events<F, Fut>(
    mut rx: broadcast::Receiver<BusEvent>,
    lost: &std::sync::atomic::AtomicU64,
    mut handle: F,
) where
    F: FnMut(BusEvent) -> Fut,
    Fut: std::future::Future<Output = ()>,
{
    loop {
        match rx.recv().await {
            Ok(event) => handle(event).await,
            Err(broadcast::error::RecvError::Lagged(skipped)) => {
                lost.fetch_add(skipped, std::sync::atomic::Ordering::Relaxed);
                tracing::warn!(skipped, "plugin listeners fell behind; events were dropped");
            }
            Err(broadcast::error::RecvError::Closed) => break,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn pump_survives_lag_and_ends_when_the_bus_closes() {
        let (sender, rx) = broadcast::channel(2);
        for i in 0..5 {
            let _ = sender.send(BusEvent::OptionChanged {
                name: format!("o{i}"),
            });
        }
        drop(sender);
        let lost = std::sync::atomic::AtomicU64::new(0);
        let mut seen = Vec::new();
        pump_events(rx, &lost, |event| {
            if let BusEvent::OptionChanged { name } = event {
                seen.push(name);
            }
            async {}
        })
        .await;
        assert_eq!(seen, ["o3", "o4"], "delivery resumes after the lag");
        assert_eq!(lost.load(std::sync::atomic::Ordering::Relaxed), 3);
    }

    #[test]
    fn subscribers_receive_published_events() {
        let bus = MessageBus::new();
        let mut rx1 = bus.subscribe();
        let mut rx2 = bus.subscribe();

        bus.publish(BusEvent::OptionChanged {
            name: "ignore_hosts".into(),
        });
        bus.publish(BusEvent::TlsHandshakeFailed {
            host: "pinned.mitmora.com".into(),
            port: 443,
            sni: Some("pinned.mitmora.com".into()),
            error: "certificate unknown".into(),
            timestamp: 1.0,
        });

        assert!(matches!(
            rx1.try_recv(),
            Ok(BusEvent::OptionChanged { name }) if name == "ignore_hosts"
        ));
        assert!(matches!(
            rx2.try_recv(),
            Ok(BusEvent::OptionChanged { name }) if name == "ignore_hosts"
        ));
        assert!(matches!(
            rx1.try_recv(),
            Ok(BusEvent::TlsHandshakeFailed { host, port: 443, .. }) if host == "pinned.mitmora.com"
        ));
    }
}
