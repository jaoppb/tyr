//! The duration syntax of `cli-surface.md` section 4, shared by `tyr-agent` and the CLI.

use std::time::Duration;

use thiserror::Error;

/// Why a duration was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum DurationSyntaxError {
    /// Not one or more ASCII digits followed by `s`, `m` or `h`.
    #[error("expected an integer followed by s, m or h, for example 15m")]
    Syntax,
    /// The value in seconds does not fit 64 bits.
    #[error("the value is too large")]
    TooLarge,
}

/// Parse one or more ASCII digits followed by exactly one of `s`, `m` or `h`. No sign, space,
/// fraction or other unit is accepted. `0s` parses; a minimum is the caller's rule.
///
/// # Errors
///
/// [`DurationSyntaxError`] when the text does not follow the syntax or overflows.
pub fn parse_duration(text: &str) -> Result<Duration, DurationSyntaxError> {
    let split = text.len().saturating_sub(1);
    let (digits, unit) = text
        .split_at_checked(split)
        .ok_or(DurationSyntaxError::Syntax)?;
    let unit_secs: u64 = match unit {
        "s" => 1,
        "m" => 60,
        "h" => 3600,
        _ => return Err(DurationSyntaxError::Syntax),
    };
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return Err(DurationSyntaxError::Syntax);
    }
    let count: u64 = digits.parse().map_err(|_| DurationSyntaxError::TooLarge)?;
    let secs = count
        .checked_mul(unit_secs)
        .ok_or(DurationSyntaxError::TooLarge)?;
    Ok(Duration::from_secs(secs))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_durations_with_a_unit() {
        assert_eq!(parse_duration("30s"), Ok(Duration::from_secs(30)));
        assert_eq!(parse_duration("15m"), Ok(Duration::from_mins(15)));
        assert_eq!(parse_duration("2h"), Ok(Duration::from_hours(2)));
        assert_eq!(parse_duration("0s"), Ok(Duration::ZERO));
        assert_eq!(parse_duration("007s"), Ok(Duration::from_secs(7)));
    }

    #[test]
    fn rejects_malformed_values() {
        for bad in [
            "0", "15", "m", "", "-5m", "+5m", "1.5h", "5d", "5 m", " 5m", "5m ", "5mm", "5ms", "٣s",
        ] {
            assert_eq!(
                parse_duration(bad),
                Err(DurationSyntaxError::Syntax),
                "{bad:?}"
            );
        }
    }

    #[test]
    fn rejects_values_that_overflow() {
        for bad in ["99999999999999999999h", "18446744073709551615m"] {
            assert_eq!(
                parse_duration(bad),
                Err(DurationSyntaxError::TooLarge),
                "{bad}"
            );
        }
    }
}
