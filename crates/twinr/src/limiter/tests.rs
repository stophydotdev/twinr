use std::time::Duration;

use tokio::time::{Instant, sleep};
use url::Url;

use super::gate::{Admit, Gate, Ticket};
use super::{Limiter, Outcome, Slot};
use crate::tests::server::{Reply, Server};
use crate::verdict::{Vendor, Verdict};
use crate::{Error, PrivateAddresses, Session};

fn page() -> Url {
    Url::parse("https://www.example.co.uk/").unwrap()
}

#[tokio::test(start_paused = true)]
async fn only_the_site_moves_the_limit() {
    let wall = Verdict::Walled {
        vendor: Vendor::Cloudflare,
        signal: "test",
    };
    let throttled = Verdict::Throttled {
        retry_after: Some(Duration::from_secs(3)),
    };
    let back_off = Outcome::BackOff { pause: None };
    let deadline = Instant::now() + Duration::from_secs(1);
    let pause = Outcome::BackOff {
        pause: Some(Duration::from_secs(3)),
    };
    let cases = [
        (
            true,
            Some(200),
            Some(Verdict::Ok),
            Outcome::Sample(Duration::ZERO),
        ),
        (true, Some(302), None, Outcome::Sample(Duration::ZERO)),
        (true, Some(429), Some(throttled), pause),
        (true, Some(503), Some(Verdict::Ok), back_off),
        (true, Some(522), Some(Verdict::Ok), back_off),
        (true, Some(503), Some(wall), Outcome::Neutral),
        (true, Some(403), Some(wall), Outcome::Neutral),
        (true, None, None, back_off),
        (true, Some(429), None, back_off),
        (false, None, None, Outcome::Neutral),
    ];
    for (sent, status, verdict, expected) in cases {
        let outcome = outcome_of(sent, status, verdict, deadline).await;
        assert_eq!(outcome, expected, "{status:?} {verdict:?}");
    }
}

async fn outcome_of(
    sent: bool,
    status: Option<u16>,
    verdict: Option<Verdict>,
    deadline: Instant,
) -> Outcome {
    let mut slot = Slot::take(None, &page(), Some(deadline)).await.unwrap();
    slot.sent = sent.then(Instant::now);
    if let Some(status) = status {
        slot.answered(status, &[]);
    }
    if let Some(verdict) = verdict {
        slot.finished(verdict);
    }
    slot.outcome(if status.is_some() {
        Instant::now()
    } else {
        deadline
    })
}

#[tokio::test(start_paused = true)]
async fn a_waiter_fails_at_its_deadline_and_a_dropped_one_gives_its_place_back() {
    let bound = (Limiter::with_max(1), "api".to_owned());
    let held = Slot::take(Some(&bound), &page(), None).await.unwrap();
    let started = Instant::now();
    let deadline = Some(started + Duration::from_secs(2));
    let waited = Slot::take(Some(&bound), &page(), deadline).await;
    let overloaded = matches!(
        &waited,
        Err(Error::Overloaded { site, lane }) if site == "example.co.uk" && lane == "api"
    );
    assert!(overloaded, "{waited:?}");
    assert_eq!(started.elapsed(), Duration::from_secs(2));

    let url = page();
    let other = bound.clone();
    let abandoned = tokio::spawn(async move { Slot::take(Some(&other), &url, None).await });
    sleep(Duration::from_millis(10)).await;
    abandoned.abort();
    drop(held);
    let next = Slot::take(Some(&bound), &page(), None).await.unwrap();
    let seen = bound.0.snapshot("shop.example.co.uk", "api").unwrap();
    assert_eq!((seen.limit, seen.in_flight), (1, 1));
    drop(next);
    assert_eq!(
        bound.0.snapshot("example.co.uk", "api").unwrap().in_flight,
        0
    );
}

#[tokio::test(start_paused = true)]
async fn forgets_a_site_idle_for_ten_minutes() {
    let bound = (Limiter::new(), String::new());
    drop(Slot::take(Some(&bound), &page(), None).await.unwrap());
    sleep(Duration::from_mins(9)).await;
    let other = Url::parse("https://other.example.org/").unwrap();
    drop(Slot::take(Some(&bound), &other, None).await.unwrap());
    assert!(bound.0.snapshot("example.co.uk", "").is_some());
    sleep(Duration::from_mins(2)).await;
    drop(Slot::take(Some(&bound), &other, None).await.unwrap());
    assert_eq!(bound.0.snapshot("example.co.uk", ""), None);
    assert!(bound.0.snapshot("example.org", "").is_some());
}

#[tokio::test]
async fn a_session_backs_off_and_waits_out_retry_after() {
    let server = Server::start(|_| Reply::status(429).with("retry-after", "60")).await;
    let limiter = Limiter::new();
    let session = Session::builder()
        .persona(crate::tests::chromium())
        .roots(server.roots.clone())
        .private_addresses(PrivateAddresses::Allow)
        .limiter(&limiter, "crawl")
        .timeout(Duration::from_secs(5))
        .build()
        .unwrap();
    let first = session.get(&server.url("/")).send().await.unwrap();
    let retry_after = Some(Duration::from_secs(60));
    assert_eq!(first.verdict(), Verdict::Throttled { retry_after });
    let seen = limiter.snapshot("localhost", "crawl").unwrap();
    assert_eq!((seen.limit, seen.in_flight), (16, 0));
    assert!(seen.paused_until.is_some() && seen.last_backoff.is_some());
    let second = session.get(&server.url("/again")).send().await;
    assert!(
        matches!(second, Err(Error::Overloaded { .. })),
        "{second:?}"
    );
    assert_eq!(server.seen().len(), 1);
}

#[tokio::test(start_paused = true)]
async fn a_throttle_whose_body_fails_still_pauses_the_site_for_its_retry_after() {
    let server = Server::start(|_| Reply {
        body: vec![b'x'; 4096],
        ..Reply::status(429).with("retry-after", "60")
    })
    .await;
    let limiter = Limiter::new();
    let session = Session::builder()
        .persona(crate::tests::chromium())
        .roots(server.roots.clone())
        .private_addresses(PrivateAddresses::Allow)
        .limiter(&limiter, "crawl")
        .max_body_size(1024)
        .build()
        .unwrap();
    let failed = session.get(&server.url("/")).send().await;
    assert!(
        matches!(failed, Err(Error::BodyTooLarge { limit: 1024 })),
        "{failed:?}"
    );
    let seen = limiter.snapshot("localhost", "crawl").unwrap();
    assert_eq!((seen.limit, seen.in_flight), (16, 0));
    let paused = seen.paused_until.unwrap() - Instant::now();
    assert!(paused > Duration::from_secs(59), "{paused:?}");
}

#[tokio::test(start_paused = true)]
async fn a_waiter_behind_a_probe_that_gets_no_answers_is_let_in_when_the_probe_ends() {
    let bound = (Limiter::new(), String::new());
    let mut stalled = Vec::new();
    for _ in 0..3 {
        stalled.push(Slot::take(Some(&bound), &page(), None).await.unwrap());
    }
    let started = Instant::now();
    let url = page();
    let other = bound.clone();
    let fourth = tokio::spawn(async move { Slot::take(Some(&other), &url, None).await });
    let admitted = tokio::time::timeout(Duration::from_secs(60), fourth).await;
    let _fourth = admitted.unwrap().unwrap().unwrap();
    assert_eq!(started.elapsed(), Duration::from_secs(15));
    assert_eq!(bound.0.snapshot("example.co.uk", "").unwrap().in_flight, 4);
}

fn admitted(gate: &mut Gate, now: Instant) -> Option<Ticket> {
    match gate.admit(now) {
        Admit::Go(ticket) => Some(ticket),
        Admit::Paused(_) | Admit::Full(_) => None,
    }
}

#[test]
fn a_probe_without_samples_ends_after_fifteen_seconds() {
    let start = Instant::now();
    let mut gate = Gate::new(20, 100, start);
    for (at, admits) in [(0, 3), (14, 3), (15, 20)] {
        let now = start + Duration::from_secs(at);
        let tickets: Vec<Ticket> = (0..admits)
            .map_while(|_| admitted(&mut gate, now))
            .collect();
        assert_eq!(tickets.len(), admits, "at {at} s");
        assert!(admitted(&mut gate, now).is_none(), "at {at} s");
        for ticket in tickets {
            gate.release(ticket, Outcome::BackOff { pause: None }, now);
        }
        gate.limit = 20;
    }
    assert_eq!(gate.baseline, None);
}

#[test]
fn a_probe_cut_short_keeps_the_samples_it_has() {
    let start = Instant::now();
    let mut gate = Gate::new(20, 100, start);
    for _ in 0..2 {
        let ticket = admitted(&mut gate, start).unwrap();
        gate.release(ticket, Outcome::Sample(Duration::from_millis(100)), start);
    }
    assert!(admitted(&mut gate, start + Duration::from_secs(15)).is_some());
    assert_eq!(gate.baseline, Some(Duration::from_millis(100)));
}

#[test]
fn a_sample_that_lands_after_the_probe_expired_is_not_one_of_its_samples() {
    let start = Instant::now();
    let mut gate = Gate::new(20, 100, start);
    let early = admitted(&mut gate, start).unwrap();
    let late = admitted(&mut gate, start).unwrap();
    gate.release(early, Outcome::Sample(Duration::from_millis(100)), start);
    let after_expiry = start + Duration::from_secs(30);
    gate.release(late, Outcome::Sample(Duration::from_secs(30)), after_expiry);
    assert_eq!(
        gate.baseline,
        Some(Duration::from_millis(100)),
        "the expired probe ended at the release, with only the sample it had"
    );
}
