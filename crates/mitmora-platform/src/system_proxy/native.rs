//! Only settings that Mitmora changes belong here. PAC URLs, bypass lists and credentials
//! remain in the desktop's own store.
use std::collections::BTreeMap;
use std::net::SocketAddr;

use super::{Deserialize, PlatformError, RestoreOutcome, Serialize, SystemProxySnapshot, is_local};

pub(super) type Fields = BTreeMap<String, String>;

/// Platform-specific recovery data, keyed by the native setting names.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum NativeProxy {
    /// GSettings values in GVariant text format.
    Gnome(Fields),
    /// KIO proxy settings, omitting absent keys.
    Kde(Fields),
    /// SystemConfiguration proxy properties by network service UUID.
    Macos(BTreeMap<String, Fields>),
}

fn endpoint(host: &str, port: &str) -> Option<String> {
    if host.is_empty() || port.parse::<u16>().ok()? == 0 {
        return None;
    }
    Some(if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    })
}

/// The proxy a macOS network service has for `scheme`, in use or not.
fn service_proxy(fields: &Fields, scheme: &str) -> Option<String> {
    endpoint(
        fields.get(&format!("{scheme}Proxy"))?,
        fields.get(&format!("{scheme}Port"))?,
    )
}

impl NativeProxy {
    /// Whether a proxy is in use, and which one is set, for HTTP if that has one.
    fn proxy(&self) -> (bool, Option<String>) {
        match self {
            Self::Gnome(fields) => {
                let manual = fields.get("mode").is_some_and(|v| v == "'manual'");
                let server = ["http", "https"].iter().find_map(|scheme| {
                    endpoint(
                        fields.get(&format!("{scheme}.host"))?.trim_matches('\''),
                        fields.get(&format!("{scheme}.port"))?,
                    )
                });
                (manual, server)
            }
            Self::Kde(fields) => {
                let manual = fields.get("ProxyType").is_some_and(|v| v == "1");
                let server = ["httpProxy", "httpsProxy"].iter().find_map(|key| {
                    let value = fields.get(*key)?.trim();
                    (!value.is_empty()).then(|| value.replace(' ', ":"))
                });
                (manual, server)
            }
            Self::Macos(services) => {
                let server = services.values().find_map(|fields| {
                    ["HTTP", "HTTPS"].iter().find_map(|scheme| {
                        if fields.get(&format!("{scheme}Enable"))?.as_str() != "1" {
                            return None;
                        }
                        service_proxy(fields, scheme)
                    })
                });
                (server.is_some(), server)
            }
        }
    }

    pub(super) fn snapshot(self) -> SystemProxySnapshot {
        let (enabled, server) = self.proxy();
        SystemProxySnapshot {
            enabled,
            server,
            bypass: None,
            native: Some(self),
        }
    }

    pub(super) fn target(&self, address: &str) -> Result<SystemProxySnapshot, PlatformError> {
        let addr = address
            .parse::<SocketAddr>()
            .map_err(|e| PlatformError::SystemProxy(e.to_string()))?;
        let host = addr.ip().to_string();
        let port = addr.port().to_string();
        let mut next = self.clone();
        match &mut next {
            Self::Gnome(fields) => {
                fields.insert("mode".into(), "'manual'".into());
                fields.insert("http.use-authentication".into(), "false".into());
                for scheme in ["http", "https"] {
                    fields.insert(format!("{scheme}.host"), format!("'{host}'"));
                    fields.insert(format!("{scheme}.port"), port.clone());
                }
            }
            Self::Kde(fields) => {
                fields.insert("ProxyType".into(), "1".into());
                for key in ["httpProxy", "httpsProxy"] {
                    fields.insert(key.into(), format!("http://{addr}"));
                }
            }
            Self::Macos(services) => {
                for fields in services.values_mut() {
                    for scheme in ["HTTP", "HTTPS"] {
                        fields.insert(format!("{scheme}Enable"), "1".into());
                        fields.insert(format!("{scheme}Proxy"), host.clone());
                        fields.insert(format!("{scheme}Port"), port.clone());
                    }
                    for key in ["ProxyAutoConfigEnable", "ProxyAutoDiscoveryEnable"] {
                        if fields.contains_key(key) {
                            fields.insert(key.into(), "0".into());
                        }
                    }
                }
            }
        }
        Ok(next.snapshot())
    }

    /// These settings with a proxy on this computer switched off, or unchanged without one.
    pub(super) fn without_local_proxy(&self) -> Self {
        let local = |proxy: Option<String>| proxy.is_some_and(|proxy| is_local(&proxy));
        let mut next = self.clone();
        match &mut next {
            // Every network service has its own proxies.
            Self::Macos(services) => {
                for fields in services.values_mut() {
                    for scheme in ["HTTP", "HTTPS"] {
                        if local(service_proxy(fields, scheme)) {
                            fields.insert(format!("{scheme}Enable"), "0".into());
                        }
                    }
                }
            }
            Self::Gnome(fields) if local(self.proxy().1) => {
                fields.insert("mode".into(), "'none'".into());
            }
            Self::Kde(fields) if local(self.proxy().1) => {
                fields.insert("ProxyType".into(), "0".into());
            }
            Self::Gnome(_) | Self::Kde(_) => {}
        }
        next
    }

    pub(super) fn restore(
        &self,
        prior: &SystemProxySnapshot,
        applied: &SystemProxySnapshot,
    ) -> Result<(SystemProxySnapshot, RestoreOutcome), PlatformError> {
        let mut result = self.clone();
        let mut outcome = RestoreOutcome::Restored;
        match (&mut result, &prior.native, &applied.native) {
            (Self::Gnome(now), Some(Self::Gnome(old)), Some(Self::Gnome(ours)))
            | (Self::Kde(now), Some(Self::Kde(old)), Some(Self::Kde(ours))) => {
                // A crash between desktop commands can leave a prefix of our changes.
                if now
                    .keys()
                    .chain(old.keys())
                    .chain(ours.keys())
                    .all(|key| now.get(key) == old.get(key) || now.get(key) == ours.get(key))
                {
                    now.clone_from(old);
                } else {
                    outcome = RestoreOutcome::ChangedElsewhere;
                    // Leave the edited endpoint and mode alone, but never strand the other
                    // protocol on a listener that is about to stop.
                    let groups: &[&[&str]] = match self {
                        Self::Gnome(_) => &[
                            &["http.host", "http.port", "http.use-authentication"],
                            &["https.host", "https.port"],
                        ],
                        Self::Kde(_) => &[&["httpProxy"], &["httpsProxy"]],
                        Self::Macos(_) => unreachable!(),
                    };
                    for group in groups {
                        restore_group(now, old, ours, group);
                    }
                }
            }
            (Self::Macos(now), Some(Self::Macos(old)), Some(Self::Macos(ours))) => {
                for (id, pending) in ours {
                    let Some(original) = old.get(id) else {
                        return Err(PlatformError::Unsupported);
                    };
                    let Some(live) = now.get_mut(id) else {
                        // Restore available services first. The manager retains the record
                        // until the missing service is available again.
                        continue;
                    };
                    if live == pending {
                        live.clone_from(original);
                    } else if live != original {
                        outcome = RestoreOutcome::ChangedElsewhere;
                        restore_group(
                            live,
                            original,
                            pending,
                            &["HTTPEnable", "HTTPProxy", "HTTPPort"],
                        );
                        restore_group(
                            live,
                            original,
                            pending,
                            &["HTTPSEnable", "HTTPSProxy", "HTTPSPort"],
                        );
                    }
                }
            }
            _ => return Err(PlatformError::Unsupported),
        }
        Ok((result.snapshot(), outcome))
    }
}

fn restore_group(live: &mut Fields, old: &Fields, ours: &Fields, keys: &[&str]) {
    if keys.iter().all(|key| live.get(*key) == ours.get(*key)) {
        for key in keys {
            if let Some(value) = old.get(*key) {
                live.insert((*key).into(), value.clone());
            } else {
                live.remove(*key);
            }
        }
    }
}
