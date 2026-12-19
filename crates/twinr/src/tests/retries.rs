use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};
use std::time::Duration;

use tokio::time::Instant;

use super::chromium_session;
use super::server::{Quirk, Reply, Server, Then};
use crate::{Error, Limiter, Response};

async fn first_then_ok(first: fn() -> Reply) -> Server {
    let answered = AtomicUsize::new(0);
    Server::start(move |_| match answered.fetch_add(1, SeqCst) {
        0 => first(),
        _ => Reply::ok("second try"),
    })
    .await
}

async fn get_after(first: fn() -> Reply) -> (Response, usize) {
    let server = first_then_ok(first).await;
    let page = server.session().get(&server.url("/")).send().await.unwrap();
    (page, server.seen().len())
}

fn tried(page: &Response) -> Vec<String> {
    let results = page.attempts.iter().map(|attempt| match &attempt.result {
        Ok(status) => status.to_string(),
        Err(error) => error.to_string(),
    });
    results.collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn each_gateway_failure_is_tried_again_and_succeeds() {
    let gateways: [fn() -> Reply; 6] = [
        || Reply::status(502),
        || Reply::status(503),
        || Reply::status(504),
        || Reply::status(521),
        || Reply::status(522),
        || Reply::status(524),
    ];
    let gets: Vec<_> = gateways.map(|first| tokio::spawn(get_after(first))).into();
    for (get, status) in gets.into_iter().zip([502, 503, 504, 521, 522, 524]) {
        let (page, seen) = get.await.unwrap();
        assert_eq!((page.text(), seen), ("second try".into(), 2));
        assert_eq!(tried(&page), [status.to_string(), "200".to_owned()]);
    }
}

#[tokio::test]
async fn a_refused_stream_is_sent_again_whatever_the_method() {
    for (method, body) in [("GET", ""), ("POST", "form")] {
        let refusing = first_then_ok(|| Reply::ok("").then(Then::Refuse)).await;
        let sent = refusing.session().request(method, &refusing.url("/"));
        let page = sent.body(body).send().await.unwrap();
        assert_eq!(page.text(), "second try", "{method}");
        let results = tried(&page);
        assert!(
            results[0].contains("not processed") && results[1] == "200",
            "{method}: {results:?}"
        );
        assert_eq!(refusing.connections(), 1, "{method}");
    }
}

#[tokio::test]
async fn a_get_on_a_dead_connection_or_a_slow_dial_is_tried_again() {
    let dying = Server::start_with(Quirk::AbortSecond, |_| Reply::ok("ok")).await;
    let reused = dying.session();
    reused.get(&dying.url("/")).send().await.unwrap();
    let page = reused.get(&dying.url("/")).send().await.unwrap();
    assert_eq!((page.attempts.len(), dying.connections()), (2, 2));

    let silent = Server::start_with(Quirk::SilentFirst, |_| Reply::ok("dialed")).await;
    let impatient = chromium_session(silent.roots.clone())
        .connect_timeout(Duration::from_millis(200))
        .build()
        .unwrap();
    let dialed = impatient.get(&silent.url("/")).send().await.unwrap();
    assert_eq!(dialed.text(), "dialed");
    assert!(
        tried(&dialed)[0].contains("timed out"),
        "{:?}",
        tried(&dialed)
    );
}

#[tokio::test]
async fn a_post_that_may_have_been_processed_is_not_sent_again() {
    let dying = Server::start_with(Quirk::AbortSecond, |_| Reply::ok("ok")).await;
    let session = dying.session();
    session.get(&dying.url("/")).send().await.unwrap();
    let posted = session.request("POST", &dying.url("/")).body("order");
    let failed = posted.send().await;
    assert!(matches!(failed, Err(Error::H2(_))), "{failed:?}");
    assert_eq!(dying.connections(), 1);

    let gateway = first_then_ok(|| Reply::status(502)).await;
    let form = gateway.session().request("POST", &gateway.url("/"));
    assert_eq!(form.send().await.unwrap().status, 502);
    assert_eq!(gateway.seen().len(), 1);
}

#[tokio::test]
async fn blocks_throttles_and_waits_past_the_timeout_return_on_the_first_try() {
    let answers: [(fn() -> Reply, u16); 5] = [
        (|| Reply::status(403), 403),
        (|| Reply::status(429), 429),
        (|| Reply::status(503).with("cf-mitigated", "challenge"), 503),
        (|| Reply::status(503).with("retry-after", "1"), 503),
        (
            || Reply::status(502).with("retry-after", "18446744073709551615"),
            502,
        ),
    ];
    for (answer, status) in answers {
        let (page, seen) = get_after(answer).await;
        assert_eq!((page.status, page.attempts.len(), seen), (status, 1, 1));
    }
}

#[tokio::test]
async fn tries_stay_inside_the_timeout_and_each_reports_to_the_limiter() {
    let server = Server::start(|_| Reply::status(502)).await;
    let limiter = Limiter::new();
    let session = chromium_session(server.roots.clone())
        .limiter(&limiter, "crawl")
        .timeout(Duration::from_millis(1500))
        .build()
        .unwrap();
    let started = Instant::now();
    let page = session.get(&server.url("/")).send().await.unwrap();
    assert!(started.elapsed() < Duration::from_millis(1500));
    assert_eq!(tried(&page), ["502", "502"]);
    let seen = limiter.snapshot("localhost", "crawl").unwrap();
    assert_eq!((seen.limit, seen.in_flight), (8, 0));

    let once = chromium_session(server.roots.clone()).retries(0).build();
    let only = once.unwrap().get(&server.url("/")).send().await.unwrap();
    assert_eq!(tried(&only), ["502"]);
}
