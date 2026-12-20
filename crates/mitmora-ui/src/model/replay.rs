//! Desktop client replay. The selection is frozen when the review opens, not at send time.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use mitmora_runtime::{FlowBatch, ReplayEvent, ReplayQueue, ReplaySchedule, ReplayStep};
use time::{OffsetDateTime, UtcOffset, format_description::well_known::Rfc3339};
use tokio::sync::mpsc::error::TryRecvError;

use super::{AppViewModel, FlowScope};

/// One reviewed selection and its results. Closing the panel does not stop the queue.
pub struct QueuePanel {
    /// Whether the modal is visible.
    pub visible: bool,
    /// Request labels, in capture table order.
    pub labels: Vec<String>,
    /// Number of passes.
    pub repeats: u32,
    /// Wait between attempts.
    pub interval_ms: u64,
    /// Run at the entered time instead of now.
    pub scheduled: bool,
    /// Local calendar time, with optional milliseconds.
    pub datetime: String,
    /// Explicit UTC offset at the intended instant.
    pub offset: String,
    /// Completed outcomes, in order.
    pub results: Vec<ReplayStep>,
    /// Whether the next row is currently sending.
    pub sending: bool,
    /// User-initiated cancellation.
    pub cancelled: bool,
    /// Last scheduling error.
    pub error: Option<String>,
    batch: Option<FlowBatch>,
    queue: Option<ReplayQueue>,
}

impl Default for QueuePanel {
    fn default() -> Self {
        let offset = UtcOffset::current_local_offset().unwrap_or(UtcOffset::UTC);
        let when = OffsetDateTime::now_utc().to_offset(offset) + Duration::from_secs(60);
        Self {
            visible: false,
            labels: Vec::new(),
            repeats: 1,
            interval_ms: 1000,
            scheduled: false,
            datetime: format!(
                "{} {:02}:{:02}:{:02}.000",
                when.date(),
                when.hour(),
                when.minute(),
                when.second()
            ),
            offset: format!(
                "{}{:02}:{:02}",
                if offset.is_negative() { "-" } else { "+" },
                offset.whole_hours().unsigned_abs(),
                offset.minutes_past_hour().unsigned_abs()
            ),
            results: Vec::new(),
            sending: false,
            cancelled: false,
            error: None,
            batch: None,
            queue: None,
        }
    }
}

impl QueuePanel {
    /// Includes all passes over the original selection.
    pub fn total(&self) -> usize {
        self.labels.len().saturating_mul(self.repeats as usize)
    }

    /// A scheduled wait counts as running.
    pub fn running(&self) -> bool {
        self.queue.is_some()
    }

    /// Whether the reviewed selection can be started.
    pub fn reviewing(&self) -> bool {
        self.batch.is_some()
    }

    /// Cancel both the timer and the in-flight exchange.
    pub fn cancel(&mut self) {
        if let Some(queue) = &self.queue {
            self.cancelled = true;
            queue.cancel();
        }
    }

    fn start_time(&self) -> Option<SystemTime> {
        let timestamp = format!(
            "{}{}",
            self.datetime.trim().replace(' ', "T"),
            self.offset.trim()
        );
        let parsed = OffsetDateTime::parse(&timestamp, &Rfc3339).ok()?;
        let nanos = u64::try_from(parsed.unix_timestamp_nanos()).ok()?;
        UNIX_EPOCH.checked_add(Duration::from_nanos(nanos))
    }

    /// Drain progress on the UI thread, including replies received while the panel was hidden.
    pub(crate) fn poll(&mut self) {
        let Some(queue) = &mut self.queue else { return };
        loop {
            match queue.poll_event() {
                Ok(ReplayEvent::Started) => self.sending = true,
                Ok(ReplayEvent::Finished(step)) => {
                    self.sending = false;
                    self.results.push(step);
                }
                Err(TryRecvError::Empty) => break,
                Err(TryRecvError::Disconnected) => {
                    self.sending = false;
                    self.queue = None;
                    break;
                }
            }
        }
    }
}

impl AppViewModel {
    /// Open the active queue or review the current selection.
    pub fn review_replay(&mut self, scope: FlowScope) {
        if self.replay_queue.running() {
            self.replay_queue.visible = true;
            return;
        }
        let batch = self.snapshot(scope);
        self.replay_queue = QueuePanel {
            visible: true,
            labels: batch.replay_labels(),
            batch: Some(batch),
            ..QueuePanel::default()
        };
    }

    /// Commit once, only after validating the entire schedule.
    pub fn start_reviewed_replay(&mut self) {
        let runtime = self.runtime().clone();
        let panel = &mut self.replay_queue;
        if !(1..=10_000).contains(&panel.total()) || panel.interval_ms > 86_400_000 {
            panel.error = Some(self.i18n.t("queue-limit"));
            return;
        }
        let start = if panel.scheduled {
            let Some(start) = panel.start_time().filter(|t| t > &SystemTime::now()) else {
                panel.error = Some(self.i18n.t("queue-invalid-time"));
                return;
            };
            Some(start)
        } else {
            None
        };
        let schedule = ReplaySchedule {
            repeats: panel.repeats,
            interval: Duration::from_millis(panel.interval_ms),
            start,
        };
        let Some(batch) = panel.batch.as_ref() else {
            return;
        };
        panel.error = None;
        match runtime.start_replay_queue(batch, schedule) {
            Ok(queue) => {
                panel.batch = None;
                panel.queue = Some(queue);
            }
            Err(err) => panel.error = Some(err.message),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn milliseconds_and_explicit_quarter_hour_offsets_resolve_to_one_instant() {
        let mut panel = QueuePanel {
            datetime: "2031-01-02 02:00:00.321".into(),
            offset: "+05:45".into(),
            ..Default::default()
        };
        let start = panel.start_time();
        assert!(start.is_some());
        panel.datetime = "2031-01-01 20:15:00.321".into();
        panel.offset = "+00:00".into();
        assert_eq!(start, panel.start_time());
        panel.offset = "-03:30".into();
        assert_ne!(start, panel.start_time());
        panel.datetime = "2031-02-29 00:00:00".into();
        assert!(panel.start_time().is_none());
    }
}
