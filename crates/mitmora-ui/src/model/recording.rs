//! Recording settings and client-source labels. Aliases never alter the observed IP.

use std::collections::BTreeMap;
use std::net::IpAddr;

use mitmora_runtime::RecordingOptions;

use super::AppViewModel;

#[derive(Default)]
/// Source filters use IPs even when several addresses share a display name.
pub struct Sources {
    /// Active IP filter, if any.
    pub selected: Option<IpAddr>,
    pub(crate) aliases: BTreeMap<IpAddr, String>,
    pub(crate) editing: Option<(IpAddr, String)>,
}

impl Sources {
    /// Display name for an address, falling back to its literal representation.
    pub fn label(&self, ip: IpAddr) -> String {
        self.aliases
            .get(&ip)
            .cloned()
            .unwrap_or_else(|| ip.to_string())
    }

    /// Saves a name locally. An empty name removes it.
    pub fn rename(&mut self, ip: IpAddr, alias: &str) {
        let alias = alias.trim();
        if alias.is_empty() {
            self.aliases.remove(&ip);
        } else {
            self.aliases.insert(ip, alias.chars().take(64).collect());
        }
    }

    pub(crate) fn filename(&self, ip: IpAddr) -> String {
        let label = self.label(ip);
        let safe: String = label
            .chars()
            .map(|ch| {
                if ch.is_alphanumeric() || matches!(ch, '-' | '_' | '.') {
                    ch
                } else {
                    '_'
                }
            })
            .collect();
        format!("-{safe}")
    }
}

pub(crate) struct RecordingEditor {
    pub options: RecordingOptions,
    pub error: Option<String>,
}

impl AppViewModel {
    /// Applies a source filter independently of the search text and host selection.
    pub fn filter_source(&mut self, ip: Option<IpAddr>) {
        self.sources.selected = ip;
        self.revealed_flow = None;
        self.rebuild_visible();
    }

    pub(crate) fn open_recording_settings(&mut self) {
        self.recording_editor = Some(RecordingEditor {
            options: self.runtime().recording_options(),
            error: None,
        });
    }

    /// Applies updated recording options, translating domain error codes for the editor modal.
    pub(crate) fn apply_recording_settings(
        &mut self,
        options: RecordingOptions,
    ) -> Result<(), String> {
        self.runtime()
            .configure_recording(options)
            .map_err(|err| match err.code {
                "recording_late_fields" => self.i18n.t("record-early-only"),
                "recording_limit" => self.i18n.t("record-held-limit"),
                _ => err.message,
            })
    }
}
