use std::sync::Arc;
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use tokio::sync::Notify;
use tokio::time::timeout;

use crate::tests::gzip;
use crate::tests::server::{Quirk, Reply, Seen, Server, Then};
use crate::{BodyBudget, Error};

fn compressed(_: &Seen) -> Reply {
    Reply::ok(gzip(&[42; 256])).with("content-encoding", "gzip")
}

#[tokio::test]
async fn decoded_bytes_stay_charged_until_the_last_slice_drops() {
    for quirk in [Quirk::None, Quirk::Http1] {
        let server = Server::start_with(quirk, compressed).await;
        let budget = BodyBudget::new(1024);
        let session = server.chrome().body_budget(&budget).build().unwrap();
        let url = server.url("/");
        let page = session.get(&url).max_body_size(1024).send().await.unwrap();
        let copy = page.clone();
        assert_eq!(page.body.len(), 256);
        assert_eq!(budget.available(), 768);
        drop(page);
        drop(session);
        assert_eq!(budget.available(), 768);
        let slice = copy.body.slice(1..2);
        drop(copy);
        assert_eq!(budget.available(), 768);
        assert_eq!(slice.as_ref(), &[42]);
        drop(slice);
        assert_eq!(budget.available(), budget.limit());
    }
}

fn stalling(path: &str, signal: &Notify) -> Reply {
    if path == "/stall" {
        signal.notify_one();
        return Reply::ok("partial").then(Then::Stall);
    }
    Reply::ok("")
}

#[tokio::test]
async fn another_session_is_refused_on_first_poll_until_cancellation() {
    let arrived = Arc::new(Notify::new());
    let signal = Arc::clone(&arrived);
    let server = Server::start(move |seen| stalling(&seen.path, &signal)).await;
    let budget = BodyBudget::new(100);
    let first = server.chrome().body_budget(&budget).build().unwrap();
    let second = server
        .chrome()
        .body_budget(&budget)
        .max_body_size(21)
        .build()
        .unwrap();
    let request = first.get(&server.url("/stall")).max_body_size(80);
    let task = tokio::spawn(request.send());
    timeout(Duration::from_secs(5), arrived.notified())
        .await
        .unwrap();
    let url = server.url("/");
    let mut refused = Box::pin(second.get(&url).send());
    let result = refused
        .as_mut()
        .poll(&mut Context::from_waker(Waker::noop()));
    assert!(matches!(
        result,
        Poll::Ready(Err(Error::BodyBudgetExceeded {
            limit: 100,
            requested: 21,
            available: 20,
        }))
    ));
    assert_eq!(server.seen().len(), 1);
    assert_eq!(budget.available(), 20);
    task.abort();
    assert!(task.await.unwrap_err().is_cancelled());
    assert_eq!(budget.available(), 100);
    let empty = second.get(&url).send().await.unwrap();
    assert!(empty.body.is_empty());
    assert_eq!(budget.available(), 100);
}

#[tokio::test]
async fn wire_and_decode_failures_return_the_whole_reservation() {
    for (quirk, path) in [
        (Quirk::None, "/wire"),
        (Quirk::None, "/decoded"),
        (Quirk::Http1, "/wire"),
        (Quirk::Http1, "/decoded"),
    ] {
        let server = Server::start_with(quirk, |seen| match seen.path.as_str() {
            "/wire" => Reply::ok(vec![0; 257]),
            _ => Reply::ok(gzip(&[0; 257])).with("content-encoding", "gzip"),
        })
        .await;
        let budget = BodyBudget::new(256);
        let session = server
            .chrome()
            .max_body_size(256)
            .body_budget(&budget)
            .build()
            .unwrap();
        let result = session.get(&server.url(path)).send().await;
        assert!(matches!(result, Err(Error::BodyTooLarge { limit: 256 })));
        assert_eq!(budget.available(), 256);
    }
}

#[test]
fn a_timed_out_decode_returns_capacity_before_a_worker_is_free() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .max_blocking_threads(1)
        .build()
        .unwrap();
    runtime.block_on(async {
        let server = Server::start(compressed).await;
        let budget = BodyBudget::new(1024);
        let session = server
            .chrome()
            .body_budget(&budget)
            .max_body_size(1024)
            .build()
            .unwrap();
        let url = server.url("/");
        assert_eq!(session.get(&url).send().await.unwrap().body.len(), 256);
        let (release, wait) = tokio::sync::oneshot::channel::<()>();
        let worker = tokio::task::spawn_blocking(move || wait.blocking_recv());
        let result = session
            .get(&url)
            .timeout(Duration::from_millis(250))
            .send()
            .await;
        assert!(matches!(result, Err(Error::Timeout)), "{result:?}");
        assert_eq!(server.seen().len(), 2);
        assert_eq!(budget.available(), budget.limit());
        release.send(()).unwrap();
        worker.await.unwrap().unwrap();
        assert_eq!(session.get(&url).send().await.unwrap().body.len(), 256);
    });
}

#[test]
fn exact_fit_and_refusal_do_not_wrap_at_usize_max() {
    let budget = BodyBudget::new(usize::MAX);
    let shared = budget.clone();
    let held = shared.reserve(usize::MAX).unwrap();
    assert_eq!(budget.available(), 0);
    assert!(budget.reserve(1).is_err());
    drop(budget.reserve(0).unwrap());
    drop(held);
    assert_eq!(budget.available(), usize::MAX);
}

async fn read(session: crate::Session, url: String) -> Result<usize, Error> {
    session.get(&url).send().await.map(|page| page.body.len())
}

#[tokio::test]
async fn a_caller_retrying_a_full_budget_in_a_loop_does_not_starve_the_admitted_request() {
    let server = Server::start(|_| Reply::ok(vec![b'p'; 8192])).await;
    let budget = BodyBudget::new(1 << 20);
    let session = server.chrome().body_budget(&budget).max_body_size(1 << 20);
    let session = session.build().unwrap();
    let url = server.url("/");
    let admitted = tokio::spawn(read(session.clone(), url.clone()));
    tokio::task::yield_now().await;
    let mut refused = 0;
    while !admitted.is_finished() && refused < 100_000 {
        match session.get(&url).send().await {
            Err(Error::BodyBudgetExceeded { .. }) => refused += 1,
            Ok(_) => break,
            Err(other) => panic!("{other:?}"),
        }
    }
    assert!(admitted.is_finished(), "starved behind {refused} refusals");
    let read = timeout(Duration::from_secs(10), admitted).await;
    assert_eq!(read.unwrap().unwrap().unwrap(), 8192);
}
