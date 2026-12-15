//! The time of a sync: whole seconds since the Unix epoch, written and read as RFC 3339 in UTC.
//!
//! The date arithmetic is written by hand (the proleptic Gregorian calendar), so the model needs
//! no date crate.

use core::fmt;

use thiserror::Error;

/// The last second `YYYY-MM-DDTHH:MM:SSZ` can hold: `9999-12-31T23:59:59Z`.
const MAX_SECS: u64 = 253_402_300_799;
const SECS_PER_DAY: u64 = 86_400;

/// The time is outside `1970-01-01T00:00:00Z` to `9999-12-31T23:59:59Z`, or not of the form
/// `YYYY-MM-DDTHH:MM:SSZ`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
#[error("not a time of the form YYYY-MM-DDTHH:MM:SSZ")]
pub struct SyncTimeError;

/// A point in time, in whole seconds since the Unix epoch. PUBLIC.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SyncTime(u64);

impl SyncTime {
    /// `1970-01-01T00:00:00Z`.
    pub const EPOCH: Self = Self(0);

    /// The time `secs` seconds after the epoch.
    ///
    /// # Errors
    ///
    /// [`SyncTimeError`] after `9999-12-31T23:59:59Z`.
    pub const fn from_unix_secs(secs: u64) -> Result<Self, SyncTimeError> {
        if secs > MAX_SECS {
            return Err(SyncTimeError);
        }
        Ok(Self(secs))
    }

    /// Seconds since the epoch.
    #[must_use]
    pub const fn unix_secs(self) -> u64 {
        self.0
    }

    /// `YYYY-MM-DDTHH:MM:SSZ`, matching `$defs/timestamp` of the CLI schema.
    #[must_use]
    pub fn to_rfc3339(self) -> String {
        let (year, month, day) = civil_from_days(self.0 / SECS_PER_DAY);
        let in_day = self.0 % SECS_PER_DAY;
        format!(
            "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z",
            in_day / 3600,
            in_day % 3600 / 60,
            in_day % 60
        )
    }

    /// Read exactly the form [`SyncTime::to_rfc3339`] writes.
    ///
    /// # Errors
    ///
    /// [`SyncTimeError`] for any other text, a date that does not exist, or a time before the
    /// epoch.
    pub fn parse(text: &str) -> Result<Self, SyncTimeError> {
        let bytes = text.as_bytes();
        if bytes.len() != 20 {
            return Err(SyncTimeError);
        }
        for (index, separator) in [
            (4, b'-'),
            (7, b'-'),
            (10, b'T'),
            (13, b':'),
            (16, b':'),
            (19, b'Z'),
        ] {
            if bytes[index] != separator {
                return Err(SyncTimeError);
            }
        }
        let number = |from: usize, to: usize| -> Result<u64, SyncTimeError> {
            let digits = &bytes[from..to];
            if digits.iter().all(u8::is_ascii_digit) {
                Ok(digits
                    .iter()
                    .fold(0, |acc, digit| acc * 10 + u64::from(digit - b'0')))
            } else {
                Err(SyncTimeError)
            }
        };
        let (year, month, day) = (number(0, 4)?, number(5, 7)?, number(8, 10)?);
        let (hour, minute, second) = (number(11, 13)?, number(14, 16)?, number(17, 19)?);
        if year < 1970 || hour > 23 || minute > 59 || second > 59 {
            return Err(SyncTimeError);
        }
        if !(1..=12).contains(&month) || day < 1 || day > days_in_month(year, month) {
            return Err(SyncTimeError);
        }
        let days = days_from_civil(year, month, day);
        Self::from_unix_secs(days * SECS_PER_DAY + hour * 3600 + minute * 60 + second)
    }
}

impl fmt::Debug for SyncTime {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SyncTime({})", self.to_rfc3339())
    }
}

const fn is_leap(year: u64) -> bool {
    year.is_multiple_of(4) && (!year.is_multiple_of(100) || year.is_multiple_of(400))
}

const fn days_in_month(year: u64, month: u64) -> u64 {
    match month {
        2 if is_leap(year) => 29,
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    }
}

/// Days since 1970-01-01 of a valid date on or after it. The year starts on 1 March so the leap
/// day is the last of the year.
const fn days_from_civil(year: u64, month: u64, day: u64) -> u64 {
    let year = if month <= 2 { year - 1 } else { year };
    let era = year / 400;
    let year_of_era = year - era * 400;
    let shifted = if month > 2 { month - 3 } else { month + 9 };
    let day_of_year = (153 * shifted + 2) / 5 + day - 1;
    let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    // 719_468 days separate 0000-03-01 from 1970-01-01.
    era * 146_097 + day_of_era - 719_468
}

/// The date `days` days after 1970-01-01.
const fn civil_from_days(days: u64) -> (u64, u64, u64) {
    let days = days + 719_468;
    let era = days / 146_097;
    let day_of_era = days - era * 146_097;
    let year_of_era =
        (day_of_era - day_of_era / 1460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let shifted = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * shifted + 2) / 5 + 1;
    let month = if shifted < 10 {
        shifted + 3
    } else {
        shifted - 9
    };
    let year = year_of_era + era * 400 + if month <= 2 { 1 } else { 0 };
    (year, month, day)
}
