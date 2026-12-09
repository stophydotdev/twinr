//! `Retry-After`: delay seconds or an HTTP date in any of the three formats RFC 9110 names.

use std::time::{Duration, SystemTime};

/// The wait the header asks for. A date already past is a wait of zero. `None` when it does not
/// parse, which includes a date that does not exist.
pub(crate) fn parse(value: &str, now: SystemTime) -> Option<Duration> {
    let value = value.trim();
    if value.bytes().all(|byte| byte.is_ascii_digit()) {
        return value.parse().ok().map(Duration::from_secs);
    }
    let date = httpdate::parse_http_date(value).ok()?;
    Some(date.duration_since(now).unwrap_or_default())
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, SystemTime, UNIX_EPOCH};

    use super::parse;

    const RFC_EXAMPLE_UNIX: u64 = 784_111_777;

    fn seconds_before_example(seconds: u64) -> SystemTime {
        UNIX_EPOCH + Duration::from_secs(RFC_EXAMPLE_UNIX - seconds)
    }

    #[test]
    fn delay_seconds_ignore_the_clock_and_surrounding_space() {
        let now = UNIX_EPOCH;
        assert_eq!(parse("120", now), Some(Duration::from_secs(120)));
        assert_eq!(parse("  7 ", now), Some(Duration::from_secs(7)));
        assert_eq!(parse("0", now), Some(Duration::ZERO));
    }

    #[test]
    fn a_date_is_the_wait_from_now_in_all_three_formats() {
        for date in [
            "Sun, 06 Nov 1994 08:49:37 GMT",
            "Sunday, 06-Nov-94 08:49:37 GMT",
            "Sun Nov  6 08:49:37 1994",
        ] {
            assert_eq!(
                parse(date, seconds_before_example(90)),
                Some(Duration::from_secs(90)),
                "{date}"
            );
        }
    }

    #[test]
    fn a_date_in_the_past_is_a_wait_of_zero() {
        let now = UNIX_EPOCH + Duration::from_secs(RFC_EXAMPLE_UNIX + 5);
        assert_eq!(
            parse("Sun, 06 Nov 1994 08:49:37 GMT", now),
            Some(Duration::ZERO)
        );
    }

    #[test]
    fn anything_else_does_not_parse() {
        let now = UNIX_EPOCH;
        for value in [
            "",
            "soon",
            "-5",
            "1.5",
            "99999999999999999999999",
            "Sun, 06 Nov 1994 08:49:37 PST",
            "Sun, 06 Nov 1994 08:49 GMT",
            "Sun, 32 Nov 1994 08:49:37 GMT",
            "Sun, 30 Feb 1994 08:49:37 GMT",
            "Mon, 06 Nov 1994 08:49:37 GMT",
            "Sun, 06 Nov 99999 08:49:37 GMT",
            "Sun, 06 Nov 1994 08:49:37 GMT extra",
        ] {
            assert_eq!(parse(value, now), None, "{value}");
        }
    }
}
