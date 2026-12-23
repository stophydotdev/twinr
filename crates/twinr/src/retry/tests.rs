use std::io;
use std::sync::Arc;
use std::time::Duration;

use crate::h2::Field;
use bytes::Bytes;
use tokio::time::Instant;
use url::Url;

use super::{Progress, Retries};
use crate::Error;
use crate::navigation::Hop;
use crate::response::Response;
use crate::verdict::{Vendor, Verdict};

type Case = (&'static str, fn() -> Error, Option<u64>);

fn hop(method: &str) -> Hop {
    Hop {
        method: method.to_owned(),
        url: Url::parse("https://example.com/").unwrap(),
        headers: Vec::new(),
        body: Bytes::new(),
    }
}

fn page(status: u16, retry_after: Option<&str>, verdict: Verdict) -> Response {
    let headers = retry_after.map(|value| Field::new("retry-after", value.to_owned()));
    Response {
        url: Url::parse("https://example.com/").unwrap(),
        status,
        headers: headers.into_iter().collect(),
        body: Bytes::new(),
        verdict,
        attempts: Vec::new(),
    }
}

async fn after_page(retries: &mut Retries, hop: &Hop, answer: Response) -> Option<Response> {
    match retries.settled(hop, &Progress::start(), answer) {
        Ok(page) => Some(page),
        Err(wait) => {
            retries.again(wait).await;
            None
        }
    }
}

async fn again(retries: &mut Retries, method: &str, answer: Response) -> bool {
    let last = after_page(retries, &hop(method), answer).await;
    last.is_none()
}

fn within_jitter(waited: Duration, seconds: u64) -> bool {
    let low = Duration::from_millis(seconds * 1000 - 100);
    let high = Duration::from_millis(seconds * 1000 + 100);
    (low..=high).contains(&waited)
}

#[tokio::test(start_paused = true)]
async fn gateway_failures_wait_one_then_two_seconds_and_never_past_the_deadline() {
    let deadline = Instant::now() + Duration::from_secs(4);
    let mut retries = Retries::new(5, Some(deadline));
    let mut waits = Vec::new();
    for status in [502, 504] {
        let started = Instant::now();
        assert!(again(&mut retries, "GET", page(status, None, Verdict::Ok)).await);
        waits.push(started.elapsed());
    }
    assert!(
        within_jitter(waits[0], 1) && within_jitter(waits[1], 2),
        "{waits:?}"
    );
    let before_last = Instant::now();
    let answer = page(522, None, Verdict::Ok);
    let last = after_page(&mut retries, &hop("GET"), answer).await;
    assert_eq!(before_last.elapsed(), Duration::ZERO);
    assert!(Instant::now() < deadline);
    let attempts = last.map_or_default(|answered| answered.attempts);
    let statuses: Vec<_> = attempts
        .iter()
        .map(|one| one.result.as_ref().ok())
        .collect();
    assert_eq!(statuses, [Some(&502), Some(&504), Some(&522)]);
}

#[tokio::test(start_paused = true)]
async fn a_longer_retry_after_is_waited_out_unless_it_outlasts_the_deadline() {
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut retries = Retries::new(2, Some(deadline));
    let started = Instant::now();
    assert!(again(&mut retries, "GET", page(502, Some("3"), Verdict::Ok)).await);
    assert_eq!(started.elapsed(), Duration::from_secs(3));
    assert!(!again(&mut retries, "GET", page(504, Some("10"), Verdict::Ok)).await);
    assert_eq!(started.elapsed(), Duration::from_secs(3));
}

#[tokio::test(start_paused = true)]
async fn blocks_throttles_and_other_answers_are_never_repeated() {
    let wall = Verdict::Walled {
        vendor: Vendor::Cloudflare,
        signal: "cf-mitigated",
    };
    let throttled = Verdict::Throttled {
        retry_after: Some(Duration::from_secs(1)),
    };
    let started = Instant::now();
    for (status, verdict) in [
        (403, Verdict::Ok),
        (403, wall),
        (429, throttled),
        (503, wall),
        (503, throttled),
        (502, wall),
        (500, Verdict::Ok),
        (200, Verdict::Ok),
    ] {
        let mut retries = Retries::new(2, None);
        let answer = page(status, None, verdict);
        let last = after_page(&mut retries, &hop("GET"), answer).await;
        let attempts = last.map(|answered| answered.attempts.len());
        assert_eq!(attempts, Some(1), "{status} {verdict:?}");
    }
    assert_eq!(started.elapsed(), Duration::ZERO);
}

#[tokio::test(start_paused = true)]
async fn a_request_that_may_have_been_processed_is_repeated_only_when_idempotent() {
    let cases: [Case; 7] = [
        ("POST", || Error::H2(crate::h2::Error::Refused), Some(0)),
        (
            "POST",
            || Error::Io(io::Error::from(io::ErrorKind::ConnectionRefused)),
            Some(1),
        ),
        (
            "POST",
            || Error::ConnectTimeout {
                origin: String::new(),
            },
            Some(1),
        ),
        ("POST", || Error::H2(crate::h2::Error::Closed), None),
        (
            "PUT",
            || {
                let reset = io::Error::from(io::ErrorKind::ConnectionReset);
                Error::H2(crate::h2::Error::Io(Arc::new(reset)))
            },
            None,
        ),
        ("GET", || Error::H2(crate::h2::Error::Closed), Some(0)),
        ("GET", || Error::Timeout, None),
    ];
    for (method, error, waits) in cases {
        let mut retries = Retries::new(1, None);
        let started = Instant::now();
        let sent_again = retries
            .after_error(&hop(method), &Progress::start(), error())
            .await;
        let waited = sent_again.is_ok().then(|| started.elapsed());
        let expected = match waits {
            Some(0) => waited == Some(Duration::ZERO),
            Some(seconds) => waited.is_some_and(|wait| within_jitter(wait, seconds)),
            None => waited.is_none() && retries.attempts.is_empty(),
        };
        assert!(expected, "{method} {:?}: waited {waited:?}", error());
    }
    let gateway = page(502, None, Verdict::Ok);
    assert!(!again(&mut Retries::new(1, None), "POST", gateway).await);
}

#[tokio::test(start_paused = true)]
async fn a_budget_of_zero_never_repeats() {
    let mut retries = Retries::new(0, None);
    let refused = Error::H2(crate::h2::Error::Refused);
    let get = hop("GET");
    let sent_again = retries.after_error(&get, &Progress::start(), refused).await;
    assert!(sent_again.is_err());
    let gateway = page(502, None, Verdict::Ok);
    let last = after_page(&mut retries, &hop("GET"), gateway).await;
    assert_eq!(last.map(|answered| answered.attempts.len()), Some(1));
}

mod telemetry;
