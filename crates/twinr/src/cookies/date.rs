use std::ops::RangeInclusive;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const MONTHS: [&str; 12] = [
    "jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec",
];

/// Reads a cookie's `Expires` as RFC 6265 5.1.1 does: a time, a day, a month and a year in any
/// order and among anything else. A date before 1970 is 1970.
pub(super) fn parse(text: &str) -> Option<SystemTime> {
    let (mut clock, mut day, mut month, mut year) = (None, None, None, None);
    for token in text.split(is_delimiter) {
        if clock.is_none() && time(token).is_some() {
            clock = time(token);
        } else if day.is_none() && number(token, 1..=2).is_some() {
            day = number(token, 1..=2);
        } else if month.is_none() && named(token).is_some() {
            month = named(token);
        } else if year.is_none() {
            year = number(token, 2..=4);
        }
    }
    let year = match year? {
        short @ 0..=69 => short + 2000,
        short @ 70..=99 => short + 1900,
        full => full,
    };
    let (day, month) = (day?, month?);
    if year < 1601 || !(1..=length(month, year)).contains(&day) {
        return None;
    }
    let before = (1970..year).map(|year| if is_leap(year) { 366 } else { 365 });
    let months = (1..month).map(|month| length(month, year));
    let days = before.chain(months).sum::<u64>() + day - 1;
    let at = UNIX_EPOCH + Duration::from_secs(days * 86_400 + clock?);
    Some(if year < 1970 { UNIX_EPOCH } else { at })
}

const fn is_delimiter(letter: char) -> bool {
    matches!(letter, '\t' | ' '..='/' | ';'..='@' | '['..='`' | '{'..='~')
}

fn time(token: &str) -> Option<u64> {
    let mut parts = token.splitn(3, ':');
    let (hours, minutes) = (parts.next()?, parts.next()?);
    let whole = |part: &str| part.bytes().all(|byte| byte.is_ascii_digit());
    if !whole(hours) || !whole(minutes) {
        return None;
    }
    let (hours, minutes) = (number(hours, 1..=2)?, number(minutes, 1..=2)?);
    let seconds = number(parts.next()?, 1..=2)?;
    let real = hours < 24 && minutes < 60 && seconds < 60;
    real.then_some(hours * 3600 + minutes * 60 + seconds)
}

fn number(token: &str, digits: RangeInclusive<usize>) -> Option<u64> {
    let end = token.find(|letter: char| !letter.is_ascii_digit());
    let number = &token[..end.unwrap_or(token.len())];
    let fits = digits.contains(&number.len());
    fits.then(|| number.parse().ok()).flatten()
}

fn named(token: &str) -> Option<u64> {
    let token = token.get(..3)?;
    let month = MONTHS.iter().zip(1..);
    let mut month = month.filter(|(name, _)| name.eq_ignore_ascii_case(token));
    month.next().map(|(_, number)| number)
}

const fn length(month: u64, year: u64) -> u64 {
    match month {
        2 if is_leap(year) => 29,
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    }
}

const fn is_leap(year: u64) -> bool {
    year.is_multiple_of(4) && !year.is_multiple_of(100) || year.is_multiple_of(400)
}

#[cfg(test)]
mod tests;
