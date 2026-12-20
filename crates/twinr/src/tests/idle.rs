use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::time::Instant;

use super::server::{Quirk, Reply, Server, Then};
use crate::Error;

const IDLE: Duration = Duration::from_millis(200);
/// How late past its due time a timeout may fire on a loaded test machine.
const SLACK: Duration = Duration::from_millis(150);

/// A plain HTTP/1.1 server whose one answer announces 10 bytes and sends one every `gap`,
/// stopping after `sent`.
async fn trickling(gap: Duration, sent: usize) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        let (mut client, _) = listener.accept().await.unwrap();
        let mut head = [0; 4096];
        let read = client.read(&mut head).await.unwrap();
        assert!(read > 0);
        let answer = b"HTTP/1.1 200 OK\r\ncontent-length: 10\r\n\r\n";
        client.write_all(answer).await.unwrap();
        for _ in 0..sent {
            tokio::time::sleep(gap).await;
            client.write_all(b"t").await.unwrap();
        }
        std::future::pending::<()>().await;
    });
    format!("http://127.0.0.1:{port}/")
}

#[tokio::test]
async fn a_body_that_stops_arriving_fails_at_its_idle_timeout_on_both_protocols() {
    let server = Server::start_with(Quirk::None, |_| Reply::ok("partial").then(Then::Stall)).await;
    let session = server.chrome().body_idle_timeout(IDLE).build().unwrap();
    let trickled = (trickling(IDLE / 4, 3).await, IDLE * 3 / 4);
    for (url, first_byte) in [(server.url("/"), Duration::ZERO), trickled] {
        let started = Instant::now();
        let stalled = session
            .get(&url)
            .timeout(Duration::from_secs(5))
            .send()
            .await;
        assert!(
            matches!(stalled, Err(Error::BodyIdleTimeout(idle)) if idle == IDLE),
            "{url}: {stalled:?}"
        );
        let (elapsed, due) = (started.elapsed(), first_byte + IDLE);
        assert!(
            elapsed >= due && elapsed < due + SLACK,
            "{url}: {elapsed:?}, due {due:?}"
        );
    }
}

#[tokio::test]
async fn a_slow_body_that_keeps_arriving_is_read_and_a_request_may_wait_longer() {
    let server = Server::start(|_| Reply::ok("fine")).await;
    let session = server.chrome().body_idle_timeout(IDLE).build().unwrap();
    let slow = session
        .get(&trickling(IDLE / 2, 10).await)
        .send()
        .await
        .unwrap();
    assert_eq!(slow.text(), "tttttttttt");
    let patient = session.get(&trickling(IDLE * 2, 10).await);
    let waited = patient.body_idle_timeout(IDLE * 4).send().await.unwrap();
    assert_eq!(waited.body.len(), 10);
}
