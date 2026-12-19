use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::sync::Semaphore;
use tokio::time::{Instant, sleep, sleep_until};
use url::Url;

use super::{LimitSnapshot, Limiter, Slot};
use crate::verdict::Verdict;

const SERVICE: Duration = Duration::from_millis(100);
const MS: Duration = Duration::from_millis(1);

struct Site {
    workers: Semaphore,
    throttle_above: usize,
    retry_after: Option<Duration>,
    in_flight: AtomicUsize,
    peak: AtomicUsize,
    arrivals: Mutex<Vec<Instant>>,
    throttled: Mutex<Vec<Instant>>,
}

#[derive(Clone, Copy)]
enum Proxy {
    Direct,
    Slow(Duration),
    Refused,
    Hung,
}

impl Site {
    fn new(capacity: usize, throttle_above: usize, retry_after: Option<Duration>) -> Arc<Self> {
        Arc::new(Self {
            workers: Semaphore::new(capacity),
            throttle_above,
            retry_after,
            in_flight: AtomicUsize::new(0),
            peak: AtomicUsize::new(0),
            arrivals: Mutex::default(),
            throttled: Mutex::default(),
        })
    }

    async fn serve(&self) -> (u16, Verdict) {
        let now = Instant::now();
        self.arrivals.lock().unwrap().push(now);
        let in_flight = self.in_flight.fetch_add(1, SeqCst) + 1;
        self.peak.fetch_max(in_flight, SeqCst);
        let answer = if in_flight > self.throttle_above {
            self.throttled.lock().unwrap().push(now);
            sleep(MS).await;
            let retry_after = self.retry_after;
            (429, Verdict::Throttled { retry_after })
        } else {
            let _worker = self.workers.acquire().await.unwrap();
            sleep(SERVICE).await;
            (200, Verdict::Ok)
        };
        self.in_flight.fetch_sub(1, SeqCst);
        answer
    }
}

fn snapshot(limiter: &Limiter) -> LimitSnapshot {
    limiter.snapshot("www.example.com", "crawl").unwrap()
}

async fn crawl(limiter: Limiter, site: Arc<Site>, proxy: Proxy, until: Instant) {
    let bound = (limiter, "crawl".to_owned());
    let url = Url::parse("https://www.example.com/").unwrap();
    while Instant::now() < until {
        let deadline = Instant::now() + Duration::from_secs(30);
        let Ok(mut slot) = Slot::take(Some(&bound), &url, Some(deadline)).await else {
            sleep(Duration::from_secs(1)).await;
            continue;
        };
        match proxy {
            Proxy::Direct => {}
            Proxy::Slow(dial) => sleep(dial).await,
            Proxy::Refused => {
                sleep(50 * MS).await;
                continue;
            }
            Proxy::Hung => {
                sleep_until(deadline).await;
                continue;
            }
        }
        slot.sent = Some(Instant::now());
        let (status, verdict) = site.serve().await;
        slot.answered(status, &[]);
        slot.finished(verdict);
    }
}

fn spawn(limiter: &Limiter, site: &Arc<Site>, crowd: &[(usize, Proxy)], lasting: Duration) {
    let until = Instant::now() + lasting;
    for &(workers, proxy) in crowd {
        for _ in 0..workers {
            let run = crawl(limiter.clone(), Arc::clone(site), proxy, until);
            drop(tokio::spawn(run));
        }
    }
}

#[tokio::test(start_paused = true)]
async fn converges_within_ten_percent_of_the_site_capacity() {
    let (limiter, site) = (Limiter::new(), Site::new(48, usize::MAX, None));
    spawn(
        &limiter,
        &site,
        &[(200, Proxy::Direct)],
        Duration::from_secs(60),
    );
    sleep(Duration::from_secs(10)).await;
    let settled = snapshot(&limiter);
    sleep(Duration::from_secs(20)).await;
    let later = snapshot(&limiter);
    assert_eq!(later.baseline, Some(SERVICE));
    assert!(settled.limit.abs_diff(48) * 10 <= 48, "{settled:?}");
    assert_eq!(later.limit, settled.limit, "{later:?}");
    assert_eq!(later.last_backoff, None);
}

#[tokio::test(start_paused = true)]
async fn halves_once_within_one_round_trip_of_a_429() {
    let (limiter, site) = (Limiter::new(), Site::new(48, 40, None));
    spawn(
        &limiter,
        &site,
        &[(200, Proxy::Direct)],
        Duration::from_secs(20),
    );
    sleep(MS).await;
    let mut before = snapshot(&limiter).limit;
    while site.throttled.lock().unwrap().is_empty() {
        before = snapshot(&limiter).limit;
        sleep(MS).await;
    }
    let first = site.throttled.lock().unwrap()[0];
    sleep_until(first + SERVICE / 2).await;
    let after = snapshot(&limiter);
    assert!(before >= 40, "{before}");
    assert_eq!(after.limit, 41 / 2, "{after:?}");
    assert!(after.last_backoff.unwrap() <= first + SERVICE / 2);
}

#[tokio::test(start_paused = true)]
async fn sends_nothing_until_retry_after_passes() {
    let pause = Duration::from_secs(5);
    let (limiter, site) = (Limiter::new(), Site::new(48, 40, Some(pause)));
    spawn(
        &limiter,
        &site,
        &[(200, Proxy::Direct)],
        Duration::from_secs(30),
    );
    sleep(Duration::from_secs(30)).await;
    let throttled = site.throttled.lock().unwrap().clone();
    let arrivals = site.arrivals.lock().unwrap().clone();
    assert_ne!(throttled, []);
    for at in throttled {
        let during = |sent: &&Instant| **sent > at + MS && **sent <= at + pause;
        assert_eq!(
            arrivals.iter().find(during),
            None,
            "a request went out in the pause"
        );
        assert!(arrivals.iter().any(|sent| *sent > at + pause) || at + pause > Instant::now());
    }
}

#[tokio::test(start_paused = true)]
async fn proxy_failures_and_slow_proxies_leave_the_limit_and_baseline_alone() {
    let (limiter, site) = (Limiter::new(), Site::new(48, usize::MAX, None));
    let slow = Proxy::Slow(Duration::from_secs(2));
    spawn(
        &limiter,
        &site,
        &[(100, Proxy::Direct), (100, slow)],
        Duration::from_secs(10),
    );
    sleep(Duration::from_secs(12)).await;
    let learned = snapshot(&limiter);
    assert_eq!(learned.baseline, Some(SERVICE));
    let failing = [(100, Proxy::Refused), (100, Proxy::Hung)];
    spawn(&limiter, &site, &failing, Duration::from_secs(40));
    sleep(Duration::from_secs(41)).await;
    let after = snapshot(&limiter);
    assert_eq!(
        (after.limit, after.baseline),
        (learned.limit, learned.baseline)
    );
    assert_eq!(after.last_backoff, None);
}

#[tokio::test(start_paused = true)]
async fn never_lets_more_than_the_maximum_into_flight() {
    let (limiter, site) = (Limiter::with_max(8), Site::new(100, usize::MAX, None));
    spawn(
        &limiter,
        &site,
        &[(50, Proxy::Direct)],
        Duration::from_secs(10),
    );
    sleep(Duration::from_secs(10)).await;
    assert_eq!(snapshot(&limiter).limit, 8);
    assert_eq!(site.peak.load(SeqCst), 8);
}
