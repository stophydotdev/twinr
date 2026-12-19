use std::io;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};
use std::time::Duration;

use tokio::task::JoinSet;

use super::{MAX_HOSTS, Resolver, TTL};

/// A resolver whose lookups take `delay`, count themselves, and answer `answer(n)` for the `n`th.
pub(crate) fn counting(
    delay: Duration,
    answer: fn(usize) -> io::Result<Vec<IpAddr>>,
) -> (Resolver, Arc<AtomicUsize>) {
    let lookups = Arc::new(AtomicUsize::new(0));
    let counted = Arc::clone(&lookups);
    let resolver = Resolver::with_lookup(move |_, _| {
        let n = counted.fetch_add(1, SeqCst);
        Box::pin(async move {
            tokio::time::sleep(delay).await;
            answer(n)
        })
    });
    (resolver, lookups)
}

fn ip(last: u8) -> IpAddr {
    IpAddr::V4(Ipv4Addr::new(192, 0, 2, last))
}

#[expect(
    clippy::unnecessary_wraps,
    reason = "a lookup answer, which other answers fail"
)]
fn nth(n: usize) -> io::Result<Vec<IpAddr>> {
    Ok(vec![ip(u8::try_from(n).unwrap_or(u8::MAX))])
}

async fn answer(resolver: Resolver) -> Vec<std::net::SocketAddr> {
    resolver.addresses("a.test", 443).await.unwrap()
}

#[tokio::test(start_paused = true)]
async fn requests_for_a_host_share_one_lookup_while_it_runs() {
    let (resolver, lookups) = counting(Duration::from_millis(30), nth);
    let mut waiting = JoinSet::new();
    for _ in 0..64 {
        waiting.spawn(answer(resolver.clone()));
    }
    while let Some(answer) = waiting.join_next().await {
        assert_eq!(answer.unwrap(), [(ip(0), 443).into()]);
    }
    assert_eq!(lookups.load(SeqCst), 1);
}

#[tokio::test(start_paused = true)]
async fn an_answer_is_kept_for_the_ttl_and_the_next_lookup_sees_dns_change() {
    let (resolver, lookups) = counting(Duration::ZERO, nth);
    assert_eq!(
        resolver.addresses("a.test", 80).await.unwrap(),
        [(ip(0), 80).into()]
    );
    tokio::time::advance(TTL.saturating_sub(Duration::from_secs(1))).await;
    assert_eq!(
        resolver.addresses("a.test", 443).await.unwrap(),
        [(ip(0), 443).into()]
    );
    assert_eq!(lookups.load(SeqCst), 1);
    tokio::time::advance(Duration::from_secs(1)).await;
    assert_eq!(
        resolver.addresses("a.test", 443).await.unwrap(),
        [(ip(1), 443).into()]
    );
    assert_eq!(lookups.load(SeqCst), 2);
}

#[tokio::test(start_paused = true)]
async fn a_failed_lookup_is_never_kept() {
    let (resolver, lookups) = counting(Duration::ZERO, |n| match n {
        0 => Err(io::Error::new(io::ErrorKind::NotFound, "no such host")),
        _ => nth(n),
    });
    assert!(resolver.addresses("a.test", 443).await.is_err());
    assert_eq!(
        resolver.addresses("a.test", 443).await.unwrap(),
        [(ip(1), 443).into()]
    );
    assert_eq!(lookups.load(SeqCst), 2);
}

#[tokio::test(start_paused = true)]
async fn a_pin_answers_without_dns_until_it_is_dropped() {
    let (resolver, lookups) = counting(Duration::ZERO, nth);
    resolver.resolve("Lab.Test", [ip(9), ip(10)]);
    let pinned = resolver.addresses("lab.test", 8443).await.unwrap();
    assert_eq!(pinned, [(ip(9), 8443).into(), (ip(10), 8443).into()]);
    tokio::time::advance(TTL * 10).await;
    assert_eq!(resolver.addresses("lab.test", 1).await.unwrap().len(), 2);
    assert_eq!(lookups.load(SeqCst), 0);
    resolver.resolve("lab.test", []);
    assert_eq!(
        resolver.addresses("lab.test", 1).await.unwrap(),
        [(ip(0), 1).into()]
    );
    assert_eq!(lookups.load(SeqCst), 1);
}

#[tokio::test(start_paused = true)]
async fn the_cache_holds_a_bounded_number_of_hosts_and_keeps_pins() {
    let (resolver, lookups) = counting(Duration::ZERO, nth);
    resolver.resolve("pinned.test", [ip(200)]);
    for host in 0..=MAX_HOSTS {
        resolver
            .addresses(&format!("{host}.test"), 443)
            .await
            .unwrap();
        tokio::time::advance(Duration::from_millis(1)).await;
    }
    assert_eq!(resolver.lock().len(), MAX_HOSTS);
    assert_eq!(
        resolver.addresses("pinned.test", 1).await.unwrap(),
        [(ip(200), 1).into()]
    );
    let newest = format!("{MAX_HOSTS}.test");
    resolver.addresses(&newest, 443).await.unwrap();
    assert_eq!(lookups.load(SeqCst), MAX_HOSTS + 1);
    resolver.addresses("0.test", 443).await.unwrap();
    assert_eq!(lookups.load(SeqCst), MAX_HOSTS + 2);
}

#[tokio::test]
async fn a_cancelled_lookup_leaves_nothing_behind_unless_another_request_waits_on_it() {
    let (resolver, lookups) = counting(Duration::from_secs(60), nth);
    let wait = Duration::from_millis(10);
    let alone = tokio::time::timeout(wait, resolver.addresses("a.test", 443));
    assert!(alone.await.is_err());
    assert!(resolver.lock().is_empty());
    let waiting = tokio::spawn(b_test(resolver.clone()));
    tokio::time::sleep(wait).await;
    let shared = tokio::time::timeout(wait, resolver.addresses("b.test", 443));
    assert!(shared.await.is_err());
    assert!(resolver.lock().contains_key("b.test"));
    waiting.abort();
    assert!(waiting.await.is_err());
    assert!(resolver.lock().is_empty());
    assert_eq!(lookups.load(SeqCst), 2);
}

async fn b_test(resolver: Resolver) -> io::Result<Vec<std::net::SocketAddr>> {
    resolver.addresses("b.test", 443).await
}

/// Whether two requests wait on `host`'s lookup: the cache's reference and one each.
fn both_waiting(resolver: &Resolver, host: &str) -> bool {
    let hosts = resolver.lock();
    matches!(hosts.get(host), Some(super::Entry::Cached(flight)) if Arc::strong_count(flight) == 3)
}

async fn cancel_both_at_once(resolver: &Resolver, host: &str) {
    let waiters = [0, 1].map(|_| tokio::spawn(waiting(resolver.clone(), host.to_owned())));
    while !both_waiting(resolver, host) {
        tokio::task::yield_now().await;
    }
    waiters.iter().for_each(tokio::task::JoinHandle::abort);
    for waiter in waiters {
        assert!(waiter.await.is_err());
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn waiters_cancelled_at_once_leave_nothing_behind() {
    let (resolver, _) = counting(Duration::from_secs(60), nth);
    for round in 0..300 {
        let host = format!("{round}.test");
        cancel_both_at_once(&resolver, &host).await;
        assert!(!resolver.lock().contains_key(&host), "round {round}");
    }
}

async fn waiting(resolver: Resolver, host: String) -> io::Result<Vec<std::net::SocketAddr>> {
    resolver.addresses(&host, 443).await
}
