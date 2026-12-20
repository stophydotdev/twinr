use std::sync::Arc;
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

async fn until(done: impl Fn() -> bool) {
    while !done() {
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

#[tokio::test]
async fn a_stalled_read_holds_only_what_arrived_so_another_is_admitted() {
    let arrived = Arc::new(Notify::new());
    let signal = Arc::clone(&arrived);
    let server = Server::start(move |seen| stalling(&seen.path, &signal)).await;
    let budget = BodyBudget::new(100);
    let first = server.chrome().body_budget(&budget).build().unwrap();
    let second = server.chrome().body_budget(&budget).build().unwrap();
    let request = first.get(&server.url("/stall")).max_body_size(80);
    let task = tokio::spawn(request.send());
    timeout(Duration::from_secs(5), arrived.notified())
        .await
        .unwrap();
    let charged = || budget.available() == 100 - "partial".len();
    timeout(Duration::from_secs(5), until(charged))
        .await
        .unwrap();
    let read = second
        .get(&server.url("/"))
        .max_body_size(1 << 20)
        .send()
        .await;
    assert!(read.unwrap().body.is_empty());
    task.abort();
    assert!(task.await.unwrap_err().is_cancelled());
    let released = || budget.available() == 100;
    timeout(Duration::from_secs(5), until(released))
        .await
        .unwrap();
}

fn sized(seen: &Seen) -> Reply {
    match seen.path.as_str() {
        "/small" => Reply::ok(vec![b's'; 60]),
        "/chunked" => Reply::ok(vec![b'c'; 300]).with("transfer-encoding", "chunked"),
        _ => Reply::ok(vec![b'b'; 300]),
    }
}

async fn charged_then_refused(quirk: Quirk, refused_paths: &[&str]) {
    let server = Server::start_with(quirk, sized).await;
    let budget = BodyBudget::new(256);
    let session = server.chrome().body_budget(&budget).max_body_size(1 << 30);
    let session = session.build().unwrap();
    let small = session.get(&server.url("/small")).send().await.unwrap();
    assert_eq!(budget.available(), 196);
    for path in refused_paths {
        let refused = session.get(&server.url(path)).send().await;
        let full = matches!(
            refused,
            Err(Error::BodyBudgetExceeded {
                limit: 256,
                available: 196,
                ..
            })
        );
        assert!(full, "{path}: {refused:?}");
        assert_eq!(budget.available(), 196);
    }
    drop(small);
    assert_eq!(budget.available(), 256);
}

#[tokio::test]
async fn a_body_is_charged_its_length_and_one_that_does_not_fit_gives_back_what_it_held() {
    charged_then_refused(Quirk::None, &["/big"]).await;
    charged_then_refused(Quirk::Http1, &["/big", "/chunked"]).await;
}

#[tokio::test]
async fn a_decoded_body_is_charged_its_decoded_length() {
    let server =
        Server::start(|_| Reply::ok(gzip(&[0; 300])).with("content-encoding", "gzip")).await;
    let budget = BodyBudget::new(256);
    let session = server.chrome().body_budget(&budget).max_body_size(1024);
    let refused = session.build().unwrap().get(&server.url("/")).send().await;
    assert!(
        matches!(
            refused,
            Err(Error::BodyBudgetExceeded { requested: 300, .. })
        ),
        "{refused:?}"
    );
    assert_eq!(budget.available(), 256);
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
    let mut held = shared.nothing();
    held.grow_to(usize::MAX).unwrap();
    assert_eq!(budget.available(), 0);
    assert!(budget.nothing().grow_to(1).is_err());
    budget.nothing().grow_to(0).unwrap();
    drop(held);
    assert_eq!(budget.available(), usize::MAX);
}

fn bodiless(seen: &Seen) -> Reply {
    let status = if seen.path == "/not-modified" {
        304
    } else {
        200
    };
    Reply::status(status).with("content-length", "300")
}

async fn charged_nothing(quirk: Quirk) {
    let server = Server::start_with(quirk, bodiless).await;
    let budget = BodyBudget::new(256);
    let session = server.chrome().body_budget(&budget).build().unwrap();
    let head = session.request("HEAD", &server.url("/")).send().await;
    let not_modified = session.get(&server.url("/not-modified")).send().await;
    for answer in [head, not_modified] {
        let empty = answer.as_ref().is_ok_and(|page| page.body.is_empty());
        assert!(empty, "{answer:?}");
    }
    assert_eq!(budget.available(), 256);
}

#[tokio::test]
async fn a_head_or_304_announcing_a_length_is_charged_nothing() {
    charged_nothing(Quirk::None).await;
    charged_nothing(Quirk::Http1).await;
}

#[tokio::test]
async fn a_decoder_stops_as_soon_as_its_output_outgrows_the_budget() {
    let bomb = gzip(&vec![0; 10 << 20]);
    let server =
        Server::start(move |_| Reply::ok(bomb.clone()).with("content-encoding", "gzip")).await;
    let budget = BodyBudget::new(1 << 20);
    let session = server.chrome().body_budget(&budget).max_body_size(64 << 20);
    let refused = session.build().unwrap().get(&server.url("/")).send().await;
    let early = matches!(refused, Err(Error::BodyBudgetExceeded { requested, .. }) if requested <= (1 << 20) + (64 << 10));
    assert!(early, "{refused:?}");
    assert_eq!(budget.available(), 1 << 20);
}

mod released;
