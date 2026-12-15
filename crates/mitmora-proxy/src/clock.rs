//! Wall-clock timestamps in the mitmproxy representation (seconds since the Unix epoch).

use std::time::{SystemTime, UNIX_EPOCH};

/// The current time as fractional seconds since the Unix epoch.
pub(crate) fn now() -> f64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.as_secs_f64())
        .unwrap_or_default()
}
