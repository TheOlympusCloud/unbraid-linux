//! A monotonic clock in milliseconds, as Android's SystemClock.elapsedRealtime gave it.
//! [`elapsed_realtime`] counts suspend (as the health checks and timed pauses expect), [`uptime_millis`] doesn't.

/// Milliseconds since boot, suspend included (CLOCK_BOOTTIME).
pub fn elapsed_realtime() -> i64 {
    millis(libc::CLOCK_BOOTTIME).unwrap_or_else(uptime_millis)
}

/// Milliseconds since boot without suspend (CLOCK_MONOTONIC).
pub fn uptime_millis() -> i64 {
    millis(libc::CLOCK_MONOTONIC).unwrap_or(0)
}

fn millis(clock: libc::clockid_t) -> Option<i64> {
    // SAFETY: timespec is plain data; all-zero is a valid value for clock_gettime to overwrite.
    let mut t: libc::timespec = unsafe { std::mem::zeroed() };
    // SAFETY: t is a valid, writable timespec.
    (unsafe { libc::clock_gettime(clock, &mut t) } == 0).then(|| t.tv_sec as i64 * 1000 + t.tv_nsec as i64 / 1_000_000)
}

#[cfg(test)]
pub(crate) mod tests {
    use chrono::{FixedOffset, LocalResult, NaiveDate, NaiveDateTime, Offset, TimeZone};

    /// New York in 2025 and 2026, for days of 23 and 25 hours.
    #[derive(Clone, Copy, Debug)]
    pub(crate) struct NewYork;

    impl NewYork {
        fn at(hours: i32) -> FixedOffset {
            FixedOffset::west_opt(hours * 3600).unwrap()
        }
    }

    impl TimeZone for NewYork {
        type Offset = FixedOffset;

        fn from_offset(_: &FixedOffset) -> NewYork {
            NewYork
        }

        fn offset_from_local_date(&self, d: &NaiveDate) -> LocalResult<FixedOffset> {
            self.offset_from_local_datetime(&d.and_hms_opt(12, 0, 0).unwrap())
        }

        fn offset_from_local_datetime(&self, t: &NaiveDateTime) -> LocalResult<FixedOffset> {
            let fits = |o: &FixedOffset| self.offset_from_utc_datetime(&(*t - o.fix())) == *o;
            match [4, 5].map(NewYork::at).iter().filter(|o| fits(o)).collect::<Vec<_>>()[..] {
                [a] => LocalResult::Single(*a),
                [a, b] => LocalResult::Ambiguous(*a, *b),
                _ => LocalResult::None,
            }
        }

        fn offset_from_utc_date(&self, d: &NaiveDate) -> FixedOffset {
            self.offset_from_utc_datetime(&d.and_hms_opt(0, 0, 0).unwrap())
        }

        fn offset_from_utc_datetime(&self, t: &NaiveDateTime) -> FixedOffset {
            let utc = |y, m, d, h| NaiveDate::from_ymd_opt(y, m, d).unwrap().and_hms_opt(h, 0, 0).unwrap();
            let summer = [(utc(2025, 3, 9, 7), utc(2025, 11, 2, 6)), (utc(2026, 3, 8, 7), utc(2026, 11, 1, 6))];
            NewYork::at(if summer.iter().any(|(from, to)| from <= t && t < to) { 4 } else { 5 })
        }
    }
}
