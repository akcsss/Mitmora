//! Wall-clock times shown to the user, in the operating system's local time zone.
//!
//! Flows keep Unix timestamps (UTC); only display converts them. The offset is looked up for
//! each timestamp, so times on either side of a daylight-saving change are both right. Where
//! the platform cannot report it safely (multi-threaded Unix processes), UTC is shown.

use time::{OffsetDateTime, UtcOffset};

/// Local calendar date and time of a Unix timestamp.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct LocalTime {
    pub(crate) year: i32,
    pub(crate) month: u8,
    pub(crate) day: u8,
    pub(crate) hour: u8,
    pub(crate) minute: u8,
    pub(crate) second: u8,
}

/// `timestamp` (Unix seconds) converted with `offset`.
fn at_offset(timestamp: f64, offset: UtcOffset) -> LocalTime {
    let utc = OffsetDateTime::from_unix_timestamp(timestamp.max(0.0) as i64)
        .unwrap_or(OffsetDateTime::UNIX_EPOCH);
    let local = utc.to_offset(offset);
    LocalTime {
        year: local.year(),
        month: u8::from(local.month()),
        day: local.day(),
        hour: local.hour(),
        minute: local.minute(),
        second: local.second(),
    }
}

/// `timestamp` (Unix seconds) in the system's local time zone.
pub(crate) fn local_time(timestamp: f64) -> LocalTime {
    let utc = OffsetDateTime::from_unix_timestamp(timestamp.max(0.0) as i64)
        .unwrap_or(OffsetDateTime::UNIX_EPOCH);
    let offset = UtcOffset::local_offset_at(utc).unwrap_or(UtcOffset::UTC);
    at_offset(timestamp, offset)
}

/// Formats a Unix timestamp as local `HH:MM:SS`.
pub fn format_clock(timestamp: f64) -> String {
    let time = local_time(timestamp);
    format!("{:02}:{:02}:{:02}", time.hour, time.minute, time.second)
}

/// Formats a Unix timestamp as local `YYYYMMDD-HHMMSS`, for file names.
pub(crate) fn file_stamp(timestamp: f64) -> String {
    let t = local_time(timestamp);
    format!(
        "{:04}{:02}{:02}-{:02}{:02}{:02}",
        t.year, t.month, t.day, t.hour, t.minute, t.second
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn offsets_shift_the_clock_and_the_date() {
        let beijing = UtcOffset::from_hms(8, 0, 0).unwrap();
        // 2024-12-10 18:24:05 UTC is 2024-12-11 02:24:05 in UTC+8.
        let time = at_offset(1_733_855_045.5, beijing);
        assert_eq!(
            (
                time.year,
                time.month,
                time.day,
                time.hour,
                time.minute,
                time.second
            ),
            (2024, 12, 11, 2, 24, 5)
        );
        let utc = at_offset(1_733_855_045.5, UtcOffset::UTC);
        assert_eq!((utc.day, utc.hour), (10, 18));
    }

    #[test]
    fn display_uses_the_system_offset_for_that_moment() {
        let timestamp = 1_733_855_045.0;
        let moment = OffsetDateTime::from_unix_timestamp(timestamp as i64).unwrap();
        let offset = UtcOffset::local_offset_at(moment);
        // Windows always reports the zone, so the UTC fallback must not hide a lookup error.
        #[cfg(windows)]
        assert!(offset.is_ok(), "{offset:?}");
        let offset = offset.unwrap_or(UtcOffset::UTC);
        let expected = at_offset(timestamp, offset);
        assert_eq!(local_time(timestamp), expected);
        assert_eq!(
            format_clock(timestamp),
            format!(
                "{:02}:{:02}:{:02}",
                expected.hour, expected.minute, expected.second
            )
        );
        assert!(file_stamp(timestamp).starts_with(&format!("{:04}", expected.year)));
    }

    #[test]
    fn negative_or_huge_timestamps_do_not_panic() {
        assert_eq!(at_offset(-5.0, UtcOffset::UTC).year, 1970);
        let _ = format_clock(f64::MAX);
    }
}
