use std::time::{Duration, SystemTime, UNIX_EPOCH};

use super::Reply;
use crate::Vendor::{Cloudflare, DataDome};
use crate::Verdict;

const EXAMPLE_DATE: &str = "Sun, 06 Nov 1994 08:49:37 GMT";
const EXAMPLE_UNIX: u64 = 784_111_777;

fn throttled(seconds: Option<u64>) -> Verdict {
    Verdict::Throttled {
        retry_after: seconds.map(Duration::from_secs),
    }
}

fn ninety_seconds_before_example() -> SystemTime {
    UNIX_EPOCH + Duration::from_secs(EXAMPLE_UNIX - 90)
}

#[test]
fn a_429_is_throttled_with_or_without_retry_after() {
    assert_eq!(Reply::status(429).verdict(), throttled(None));
    let reply = Reply::status(429).header("retry-after", "30");
    assert_eq!(reply.verdict(), throttled(Some(30)));
}

#[test]
fn retry_after_seconds_and_http_date_both_give_a_wait() {
    let seconds = Reply::status(429).header("Retry-After", "120");
    assert_eq!(seconds.verdict(), throttled(Some(120)));
    let date = Reply::status(429).header("RETRY-AFTER", EXAMPLE_DATE);
    assert_eq!(
        date.verdict_at(ninety_seconds_before_example()),
        throttled(Some(90))
    );
}

#[test]
fn retry_after_accepts_all_three_http_date_formats() {
    for date in [
        EXAMPLE_DATE,
        "Sunday, 06-Nov-94 08:49:37 GMT",
        "Sun Nov  6 08:49:37 1994",
    ] {
        let reply = Reply::status(429).header("retry-after", date);
        assert_eq!(
            reply.verdict_at(ninety_seconds_before_example()),
            throttled(Some(90)),
            "{date}"
        );
    }
}

#[test]
fn an_invalid_http_date_is_not_a_wait() {
    for date in [
        "Sun, 30 Feb 1994 08:49:37 GMT",
        "Mon, 06 Nov 1994 08:49:37 GMT",
        "Sun, 06 Nov 1994 24:00:00 GMT",
        "Sun, 06 Nov 1994 08:49:37 PST",
    ] {
        let reply = Reply::status(429).header("retry-after", date);
        assert_eq!(reply.verdict(), throttled(None), "{date}");
    }
}

#[test]
fn a_retry_after_date_already_past_is_a_wait_of_zero() {
    let reply = Reply::status(503).header("retry-after", EXAMPLE_DATE);
    assert_eq!(reply.verdict_at(SystemTime::now()), throttled(Some(0)));
}

#[test]
fn a_429_with_an_unparsable_retry_after_is_throttled_without_a_wait() {
    let reply = Reply::status(429).header("retry-after", "tomorrow");
    assert_eq!(reply.verdict(), throttled(None));
}

#[test]
fn a_503_is_throttled_only_when_retry_after_parses() {
    let seconds = Reply::status(503).header("retry-after", "5");
    assert_eq!(seconds.verdict(), throttled(Some(5)));
    let date = Reply::status(503).header("retry-after", EXAMPLE_DATE);
    assert_eq!(
        date.verdict_at(ninety_seconds_before_example()),
        throttled(Some(90))
    );
    assert_eq!(Reply::status(503).verdict(), Verdict::Ok);
    let garbage = Reply::status(503).header("retry-after", "later");
    assert_eq!(garbage.verdict(), Verdict::Ok);
}

#[test]
fn retry_after_on_other_statuses_is_ignored() {
    let reply = Reply::status(200).header("retry-after", "5");
    assert_eq!(reply.verdict(), Verdict::Ok);
    let redirect = Reply::status(302).header("retry-after", "5");
    assert_eq!(redirect.verdict(), Verdict::Ok);
}

#[test]
fn a_wall_wins_over_throttling() {
    let datadome = Reply::html(429, "<script src='https://ct.captcha-delivery.com/c.js'>")
        .header("retry-after", "30");
    assert_eq!(
        datadome.verdict(),
        Verdict::Walled {
            vendor: DataDome,
            signal: "captcha-delivery"
        }
    );
    let cloudflare = Reply::status(503)
        .header("cf-mitigated", "challenge")
        .header("retry-after", "30");
    assert_eq!(
        cloudflare.verdict(),
        Verdict::Walled {
            vendor: Cloudflare,
            signal: "cf-mitigated"
        }
    );
}
