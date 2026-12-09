//! Deadlines and size limits, end to end: peers that stall and bodies that grow without end.

use std::future::Future;
use std::io::Write;
use std::time::{Duration, Instant};

use flate2::Compression;
use flate2::write::GzEncoder;
use tokio::net::TcpListener;

use super::chromium_session;
use super::server::{Options, Reply, Server, Then};
use crate::Error;

const MIB: usize = 1024 * 1024;

/// `future`'s output, or a failure when it runs past every deadline twinr should keep.
async fn bounded<T>(future: impl Future<Output = T>) -> T {
    tokio::time::timeout(Duration::from_secs(5), future)
        .await
        .expect("ran past every deadline")
}

/// A port that accepts TCP and never says a word.
async fn silent() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        let mut held = Vec::new();
        loop {
            held.push(listener.accept().await.unwrap().0);
        }
    });
    port
}

#[tokio::test]
async fn a_silent_server_fails_the_dial_at_the_connect_timeout() {
    let server = Server::start(|_| Reply::ok("never")).await;
    let port = silent().await;
    let session = chromium_session(server.roots.clone())
        .connect_timeout(Duration::from_millis(200))
        .build()
        .unwrap();
    let started = Instant::now();
    let url = format!("https://localhost:{port}/");
    let failed = bounded(session.get(&url).send()).await;
    let origin = format!("localhost:{port}");
    assert!(
        matches!(&failed, Err(Error::ConnectTimeout { origin: dialed }) if *dialed == origin),
        "{failed:?}"
    );
    assert!(started.elapsed() < Duration::from_secs(2));
}

#[tokio::test]
async fn a_waiter_outlives_a_stalled_dial_and_dials_again() {
    let options = Options {
        silent_first: true,
        ..Options::default()
    };
    let server = Server::start_with(options, |_| Reply::ok("second")).await;
    let session = chromium_session(server.roots.clone())
        .connect_timeout(Duration::from_secs(60))
        .timeout(Duration::from_millis(300))
        .build()
        .unwrap();
    let first = tokio::spawn(session.get(&server.url("/")).send());
    tokio::time::sleep(Duration::from_millis(150)).await;
    let second = tokio::spawn(session.get(&server.url("/")).send());
    let first = bounded(first).await.unwrap();
    assert!(matches!(first, Err(Error::Timeout)), "{first:?}");
    assert_eq!(bounded(second).await.unwrap().unwrap().text(), "second");
    assert_eq!(server.connections(), 2);
}

#[tokio::test]
async fn a_body_that_never_comes_times_out() {
    let server = Server::start(|_| Reply::ok("never").then(Then::Stall)).await;
    let session = chromium_session(server.roots.clone())
        .timeout(Duration::from_millis(300))
        .build()
        .unwrap();
    let failed = bounded(session.get(&server.url("/")).send()).await;
    assert!(matches!(failed, Err(Error::Timeout)), "{failed:?}");
}

fn gzip(raw: &[u8]) -> Vec<u8> {
    let mut encoder = GzEncoder::new(Vec::new(), Compression::fast());
    encoder.write_all(raw).unwrap();
    encoder.finish().unwrap()
}

#[tokio::test]
async fn bodies_stop_at_the_limit_as_they_arrive_and_as_they_decode() {
    let server = Server::start(|seen| match seen.path.as_str() {
        "/raw" => Reply::ok(vec![b'a'; 2 * MIB]),
        "/bomb" => Reply::ok(gzip(&vec![0; 8 * MIB])).with("content-encoding", "gzip"),
        _ => Reply::ok(gzip(&vec![b'z'; MIB / 2])).with("content-encoding", "gzip"),
    })
    .await;
    let session = chromium_session(server.roots.clone())
        .max_body_size(MIB)
        .build()
        .unwrap();
    for path in ["/raw", "/bomb"] {
        let refused = session.get(&server.url(path)).send().await;
        assert!(
            matches!(refused, Err(Error::BodyTooLarge { limit: MIB })),
            "{path}: {refused:?}"
        );
    }
    let fits = session.get(&server.url("/fits")).send().await.unwrap();
    assert_eq!(fits.body.len(), MIB / 2);
}
