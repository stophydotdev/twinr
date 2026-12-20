//! What a request holds of a [`BodyBudget`] while its body is still coming, and that it gives
//! it back the moment it stops: at a cancel from `on_head`, at a body idle timeout, and when
//! the caller drops a request whose body is still decoding.

use std::ops::ControlFlow;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};
use std::time::Duration;

use tokio::time::{Instant, sleep, timeout};

use crate::tests::gzip;
use crate::tests::server::{Quirk, Reply, Server, Then};
use crate::{BodyBudget, Error, Field};

const MIB: usize = 1 << 20;

/// A plain HTTP/1.1 server whose one answer announces 20 MiB, sends 100 bytes, then waits.
async fn announcing_twenty_mebibytes() -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        let (mut client, _) = listener.accept().await.unwrap();
        let mut head = [0; 4096];
        tokio::io::AsyncReadExt::read(&mut client, &mut head)
            .await
            .unwrap();
        let answer = format!(
            "HTTP/1.1 200 OK\r\ncontent-length: {}\r\n\r\n{}",
            20 * MIB,
            "a".repeat(100)
        );
        let written = tokio::io::AsyncWriteExt::write_all(&mut client, answer.as_bytes()).await;
        written.unwrap();
        std::future::pending::<()>().await;
    });
    format!("http://127.0.0.1:{port}/")
}

async fn until(done: impl Fn() -> bool) {
    let waited = timeout(Duration::from_secs(5), async {
        while !done() {
            sleep(Duration::from_millis(2)).await;
        }
    });
    waited.await.unwrap();
}

#[tokio::test]
async fn an_http1_body_holds_what_arrived_not_what_its_length_announces() {
    let server = Server::start(|_| Reply::ok("")).await;
    let budget = BodyBudget::new(64 * MIB);
    let session = server.chrome().body_budget(&budget).max_body_size(32 * MIB);
    let session = session.build().unwrap();
    let request = session.get(&announcing_twenty_mebibytes().await);
    let reading = tokio::spawn(request.send());
    until(|| budget.available() < budget.limit()).await;
    sleep(Duration::from_millis(50)).await;
    assert_eq!(budget.available(), budget.limit() - 100);
    reading.abort();
}

/// On one thread, the connection's driver cannot run between `send` returning and the
/// assertions after it, so what the budget shows then is what the request gave back itself.
#[tokio::test]
async fn a_cancel_from_on_head_gives_back_what_arrived_before_send_returns() {
    let server = Server::start(|_| Reply::ok(vec![0; 1000]).then(Then::Stall)).await;
    let budget = BodyBudget::new(MIB);
    let session = server.chrome().body_budget(&budget).build().unwrap();
    let (watched, held_at_head) = (budget.clone(), Arc::new(AtomicUsize::new(0)));
    let held = Arc::clone(&held_at_head);
    let after_the_data_is_charged = move |_: u16, _: &[Field]| {
        held.store(watched.limit() - watched.available(), Relaxed);
        ControlFlow::Break(())
    };
    let request = session
        .get(&server.url("/"))
        .on_head(after_the_data_is_charged);
    let cancelled = request.send().await;
    assert!(
        matches!(cancelled, Err(Error::Cancelled { status: 200 })),
        "{cancelled:?}"
    );
    assert_eq!(
        held_at_head.load(Relaxed),
        1000,
        "the DATA came with the head"
    );
    assert_eq!(budget.available(), budget.limit());
}

#[tokio::test]
async fn an_http2_body_idle_timeout_gives_back_what_arrived_before_send_returns() {
    let server = Server::start(|_| Reply::ok("partial").then(Then::Stall)).await;
    let budget = BodyBudget::new(MIB);
    let session = server.chrome().body_budget(&budget).build().unwrap();
    let request = session.get(&server.url("/"));
    let stalled = request
        .body_idle_timeout(Duration::from_millis(200))
        .send()
        .await;
    assert!(
        matches!(stalled, Err(Error::BodyIdleTimeout(_))),
        "{stalled:?}"
    );
    assert_eq!(budget.available(), budget.limit());
}

#[tokio::test]
async fn a_decode_nobody_waits_for_stops_charging_and_gives_back_what_it_held() {
    let zeros = gzip(&vec![0; 32 * MIB]);
    let encoded = zeros.len();
    let reply = move |_: &_| Reply::ok(zeros.clone()).with("content-encoding", "gzip");
    let server = Server::start_with(Quirk::None, reply).await;
    let budget = BodyBudget::new(64 * MIB);
    let session = server.chrome().body_budget(&budget).max_body_size(48 * MIB);
    let session = session.build().unwrap();
    let decoding = tokio::spawn(session.get(&server.url("/")).send());
    until(|| budget.limit() - budget.available() > encoded + 4 * MIB).await;
    decoding.abort();
    let held_at_abort = budget.limit() - budget.available();
    let mut most_held = held_at_abort;
    let started = Instant::now();
    while budget.available() < budget.limit() && started.elapsed() < Duration::from_secs(10) {
        most_held = most_held.max(budget.limit() - budget.available());
        sleep(Duration::from_millis(1)).await;
    }
    assert_eq!(
        budget.available(),
        budget.limit(),
        "the reservation came back"
    );
    assert!(
        most_held <= held_at_abort + 2 * 64 * 1024,
        "the decoder kept charging after the abort: {held_at_abort} then {most_held}"
    );
}
