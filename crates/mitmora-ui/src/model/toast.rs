//! Transient notifications shown over the window, whatever page is open: results of actions
//! such as "copied", "chained the upstream proxy" or why an action failed.

use std::time::{Duration, Instant};

/// How long an informational toast stays up.
const INFO_DURATION: Duration = Duration::from_secs(3);
/// How long an error stays up unless it is closed first; long enough to be read.
const ERROR_DURATION: Duration = Duration::from_secs(10);
/// Most toasts shown at once; older ones make room.
const MAX_TOASTS: usize = 4;

/// What a toast reports.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ToastLevel {
    /// Something succeeded as asked.
    Info,
    /// Neutral informational notice (e.g. user cancelled an OS prompt).
    Notice,
    /// An action failed.
    Error,
}

/// One notification.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Toast {
    /// Stable id for the close button.
    pub id: u64,
    /// Info or error.
    pub level: ToastLevel,
    /// Text shown to the user (already translated).
    pub message: String,
    /// When it disappears on its own.
    pub expires: Instant,
}

/// The toasts currently shown, oldest first.
#[derive(Debug, Default)]
pub struct Toasts {
    items: Vec<Toast>,
    next_id: u64,
}

impl Toasts {
    /// Shows `message`; the same message already shown is moved to the end and restarted.
    pub fn push(&mut self, level: ToastLevel, message: impl Into<String>) {
        let message = message.into();
        self.items.retain(|toast| toast.message != message);
        let duration = match level {
            ToastLevel::Info | ToastLevel::Notice => INFO_DURATION,
            ToastLevel::Error => ERROR_DURATION,
        };
        self.next_id += 1;
        self.items.push(Toast {
            id: self.next_id,
            level,
            message,
            expires: Instant::now() + duration,
        });
        if self.items.len() > MAX_TOASTS {
            self.items.remove(0);
        }
    }

    /// Closes the toast with `id`.
    pub fn close(&mut self, id: u64) {
        self.items.retain(|toast| toast.id != id);
    }

    /// Removes all currently displayed toasts (e.g. when switching UI language).
    pub fn clear(&mut self) {
        self.items.clear();
    }

    /// Drops toasts that expired by `now`; returns how long until the next one does.
    pub fn expire(&mut self, now: Instant) -> Option<Duration> {
        self.items.retain(|toast| toast.expires > now);
        self.items
            .iter()
            .map(|toast| toast.expires.saturating_duration_since(now))
            .min()
    }

    /// The toasts to show, oldest first.
    pub fn items(&self) -> &[Toast] {
        &self.items
    }

    /// The newest message, if any.
    pub fn latest(&self) -> Option<&str> {
        self.items.last().map(|toast| toast.message.as_str())
    }
}

impl crate::model::AppViewModel {
    /// Shows an informational toast.
    pub fn notify(&mut self, message: impl Into<String>) {
        self.toasts.push(ToastLevel::Info, message);
    }

    /// Shows an error toast.
    pub fn notify_error(&mut self, message: impl Into<String>) {
        self.toasts.push(ToastLevel::Error, message);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn toasts_expire_dedupe_and_keep_the_newest() {
        let mut toasts = Toasts::default();
        toasts.push(ToastLevel::Info, "copied");
        toasts.push(ToastLevel::Error, "failed");
        toasts.push(ToastLevel::Info, "copied");
        let messages: Vec<_> = toasts.items().iter().map(|t| t.message.as_str()).collect();
        assert_eq!(messages, ["failed", "copied"]);
        assert_eq!(toasts.latest(), Some("copied"));

        // The info toast goes first; the error stays long enough to be read.
        let later = Instant::now() + INFO_DURATION + Duration::from_millis(1);
        assert!(toasts.expire(later).is_some());
        assert_eq!(toasts.items().len(), 1);
        assert_eq!(toasts.items()[0].level, ToastLevel::Error);
        let id = toasts.items()[0].id;
        toasts.close(id);
        assert_eq!(toasts.expire(later), None);

        for n in 0..6 {
            toasts.push(ToastLevel::Info, format!("message {n}"));
        }
        assert_eq!(toasts.items().len(), MAX_TOASTS);
        assert_eq!(toasts.items()[0].message, "message 2");
    }
}
