use std::time::{Duration, SystemTime, UNIX_EPOCH};

use super::{at, get, page, throttled, walled};
use crate::verdict::Vendor::{Cloudflare, DataDome};
use crate::verdict::{Verdict, retry_after};

const EXAMPLE_DATE: &str = "Sun, 06 Nov 1994 08:49:37 GMT";

#[test]
fn retry_after_is_delay_seconds_or_an_http_date() {
    let before = UNIX_EPOCH + Duration::from_secs(784_111_777 - 90);
    let after = UNIX_EPOCH + Duration::from_secs(784_111_777 + 5);
    let part_of_a_second = UNIX_EPOCH + Duration::from_millis(784_111_777_000 - 1_500);
    for (value, now, wait) in [
        ("120", UNIX_EPOCH, 120),
        ("  7 ", UNIX_EPOCH, 7),
        ("0", UNIX_EPOCH, 0),
        (EXAMPLE_DATE, before, 90),
        ("Sunday, 06-Nov-94 08:49:37 GMT", before, 90),
        ("Sun Nov  6 08:49:37 1994", before, 90),
        (EXAMPLE_DATE, after, 0),
        (EXAMPLE_DATE, part_of_a_second, 2),
    ] {
        let parsed = retry_after(value, now);
        assert_eq!(parsed, Some(Duration::from_secs(wait)), "{value}");
    }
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
        "Sun, 06 Nov 1994 24:00:00 GMT",
        "Sun, 06 Nov 99999 08:49:37 GMT",
        "Sun, 06 Nov 1994 08:49:37 GMT extra",
    ] {
        assert_eq!(retry_after(value, UNIX_EPOCH), None, "{value}");
    }
}

#[test]
fn a_429_is_throttled_and_a_503_only_when_retry_after_parses_unless_walled() {
    let before = UNIX_EPOCH + Duration::from_secs(784_111_777 - 90);
    let date = format!("retry-after: {EXAMPLE_DATE}");
    let datadome = "<script src='https://ct.captcha-delivery.com/c.js'>";
    let challenge = "cf-mitigated: challenge\nretry-after: 30";
    for (verdict, expected) in [
        (get(429, "", ""), throttled(None)),
        (get(429, "retry-after: 30", ""), throttled(Some(30))),
        (get(429, "retry-after: tomorrow", ""), throttled(None)),
        (
            get(429, "x-datadome: on\nretry-after: 60", ""),
            throttled(Some(60)),
        ),
        (get(503, "retry-after: 5", ""), throttled(Some(5))),
        (at(before, 503, &date, b""), throttled(Some(90))),
        (at(SystemTime::now(), 503, &date, b""), throttled(Some(0))),
        (get(503, "", ""), Verdict::Ok),
        (get(503, "retry-after: later", ""), Verdict::Ok),
        (get(200, "retry-after: 5", ""), Verdict::Ok),
        (get(302, "retry-after: 5", ""), Verdict::Ok),
        (
            page(429, "retry-after: 30", datadome),
            walled(DataDome, "captcha-delivery"),
        ),
        (get(503, challenge, ""), walled(Cloudflare, "cf-mitigated")),
    ] {
        assert_eq!(verdict, expected);
    }
}
