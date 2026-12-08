//! `Retry-After`: delay seconds or an IMF-fixdate such as `Sun, 06 Nov 1994 08:49:37 GMT`.
//!
//! The two obsolete HTTP date formats are not read: no server sends them in `Retry-After`.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

const MONTHS: [&str; 12] = [
    "jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec",
];
const SECONDS_PER_DAY: i64 = 86_400;
const DAYS_FROM_YEAR_0_TO_EPOCH: i64 = 719_468;
const DAYS_PER_400_YEARS: i64 = 146_097;
const YEAR_DIGITS: usize = 4;

/// The wait the header asks for. A date already past is a wait of zero. `None` when it does not parse.
pub(crate) fn parse(value: &str, now: SystemTime) -> Option<Duration> {
    let value = value.trim();
    if value.bytes().all(|byte| byte.is_ascii_digit()) {
        return value.parse().ok().map(Duration::from_secs);
    }
    let date = u64::try_from(unix_seconds(value)?)
        .ok()
        .and_then(|seconds| UNIX_EPOCH.checked_add(Duration::from_secs(seconds)));
    Some(
        date.and_then(|date| date.duration_since(now).ok())
            .unwrap_or_default(),
    )
}

fn unix_seconds(date: &str) -> Option<i64> {
    let mut words = date.split_ascii_whitespace();
    let (_weekday, day, month, year, time, zone) = (
        words.next()?,
        words.next()?,
        words.next()?,
        words.next()?,
        words.next()?,
        words.next()?,
    );
    if words.next().is_some() || !zone.eq_ignore_ascii_case("GMT") || year.len() != YEAR_DIGITS {
        return None;
    }
    let month_index = MONTHS
        .iter()
        .position(|name| name.eq_ignore_ascii_case(month))?;
    let mut clock = time.split(':');
    let (hour, minute, second) = (
        number(clock.next()?)?,
        number(clock.next()?)?,
        number(clock.next()?)?,
    );
    let day_of_month = number(day)?;
    if !(1..=31).contains(&day_of_month) || hour >= 24 || minute >= 60 || second > 60 {
        return None;
    }
    let days = days_since_epoch(
        number(year)?,
        i64::try_from(month_index).ok()? + 1,
        day_of_month,
    );
    Some(days * SECONDS_PER_DAY + hour * 3600 + minute * 60 + second)
}

fn number(text: &str) -> Option<i64> {
    if text.is_empty() || !text.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    text.parse().ok()
}

fn days_since_epoch(year: i64, month: i64, day: i64) -> i64 {
    let year = if month <= 2 { year - 1 } else { year };
    let era = year.div_euclid(400);
    let year_of_era = year - era * 400;
    let day_of_year = (153 * ((month + 9) % 12) + 2) / 5 + day - 1;
    let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    era * DAYS_PER_400_YEARS + day_of_era - DAYS_FROM_YEAR_0_TO_EPOCH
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
    fn http_date_is_the_wait_from_now() {
        let date = "Sun, 06 Nov 1994 08:49:37 GMT";
        assert_eq!(
            parse(date, seconds_before_example(90)),
            Some(Duration::from_secs(90))
        );
        assert_eq!(
            parse("sun, 06 nov 1994 08:49:37 gmt", seconds_before_example(1)),
            Some(Duration::from_secs(1))
        );
    }

    #[test]
    fn http_date_in_the_past_is_a_wait_of_zero() {
        let now = UNIX_EPOCH + Duration::from_secs(RFC_EXAMPLE_UNIX + 5);
        assert_eq!(
            parse("Sun, 06 Nov 1994 08:49:37 GMT", now),
            Some(Duration::ZERO)
        );
    }

    #[test]
    fn leap_years_and_year_boundaries_count_days_exactly() {
        let wait = |date| parse(date, UNIX_EPOCH).map(|wait| wait.as_secs());
        assert_eq!(wait("Thu, 29 Feb 2024 00:00:00 GMT"), Some(1_709_164_800));
        assert_eq!(wait("Fri, 01 Mar 2024 00:00:00 GMT"), Some(1_709_251_200));
        assert_eq!(wait("Sat, 31 Dec 2022 23:59:59 GMT"), Some(1_672_531_199));
        assert_eq!(wait("Sun, 01 Jan 2023 00:00:00 GMT"), Some(1_672_531_200));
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
            "Sun, 06 Foo 1994 08:49:37 GMT",
            "Sun, 06 Nov 1994 25:49:37 GMT",
            "Sun, 06 Nov 99999999999999999 08:49:37 GMT",
            "Sun, 06 Nov 1994 08:49:37 GMT extra",
        ] {
            assert_eq!(parse(value, now), None, "{value}");
        }
    }
}
