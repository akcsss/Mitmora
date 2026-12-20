//! Select per-request effects at the header stage. Transport code owns timers and I/O.

use mitmora_filter::Filter;
use mitmora_model::{HttpFlow, RuleOutcome, RuleStage};
use serde::{Deserialize, Serialize};

use super::Guarded;

/// One independently composable effect.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NetworkAction {
    /// Pause before forwarding.
    Delay,
    /// Wait and close without an HTTP response.
    Timeout,
    /// Close immediately or after N response bytes.
    Disconnect,
    /// Limit downloaded payload bytes per second.
    Download,
}

/// The portable network rule.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NetworkRule {
    /// Header-stage flow filter, including method and URL.
    pub filter: String,
    /// Apply to the CONNECT handshake instead of decrypted requests.
    pub tunnel: bool,
    /// Requested effect.
    pub action: NetworkAction,
    /// Milliseconds, byte offset, or KiB/s depending on the action.
    pub amount: u64,
}

#[derive(Debug)]
pub(super) struct CompiledNetwork {
    filter: Filter,
    settings: NetworkRule,
}

impl CompiledNetwork {
    pub(super) fn new(settings: &NetworkRule) -> Result<Self, String> {
        let filter = super::spec::parse_filter(settings.filter.trim())?;
        if filter.needs_late_fields() {
            return Err("Network conditions can only match request headers and the URL".into());
        }
        let amount = settings.amount;
        match settings.action {
            NetworkAction::Delay | NetworkAction::Timeout if !(1..=3_600_000).contains(&amount) => {
                return Err("Use a delay or timeout of 1–3600000 ms".into());
            }
            NetworkAction::Download if settings.tunnel || !(1..=1_048_576).contains(&amount) => {
                return Err("Use a download limit of 1–1048576 KiB/s on HTTP requests".into());
            }
            NetworkAction::Disconnect if settings.tunnel && amount > 0 => {
                return Err("CONNECT can be disconnected only before the handshake".into());
            }
            _ => {}
        }
        Ok(Self {
            filter,
            settings: settings.clone(),
        })
    }

    fn select(&self, flow: &mut HttpFlow) -> RuleOutcome {
        let amount = self.settings.amount;
        let effects = &mut flow.network;
        // The first match wins for each effect. A timeout precludes forwarding altogether.
        match self.settings.action {
            NetworkAction::Timeout if effects.timeout_ms.is_none() => {
                effects.timeout_ms = Some(amount)
            }
            NetworkAction::Delay if effects.delay_ms == 0 => effects.delay_ms = amount,
            NetworkAction::Disconnect if effects.disconnect_after.is_none() => {
                effects.disconnect_after = Some(amount)
            }
            NetworkAction::Download if effects.bytes_per_second == 0 => {
                effects.bytes_per_second = amount * 1024
            }
            _ => return RuleOutcome::Superseded,
        }
        RuleOutcome::Applied
    }
}

pub(super) fn apply(rules: &[Guarded<CompiledNetwork>], flow: &mut HttpFlow, tunnel: bool) {
    for guarded in rules {
        let rule = &guarded.rule;
        if rule.settings.tunnel != tunnel {
            continue;
        }
        let stage = RuleStage::RequestHeaders;
        let outcome = match guarded.meta.check(stage, Some(&rule.filter), flow) {
            Ok(()) => rule.select(flow),
            Err(reason) => reason,
        };
        guarded.meta.record(flow, stage, outcome);
    }
}
