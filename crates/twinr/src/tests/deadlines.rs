use std::ops::ControlFlow;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::time::Instant;

use super::connections::bounded;
use super::gzip;
use super::server::{Quirk, Reply, Server, Then};
use crate::{Error, Field, RequestBuilder};

const SLACK: Duration = Duration::from_millis(50);

async fn stalling(quirk: Quirk) -> Server {
    Server::start_with(quirk, |seen| match seen.path.as_str() {
        "/head" => Reply::ok("").then(Then::StallHead),
        "/body" => Reply::ok(vec![b'a'; 1000]).then(Then::Stall),
        "/binary" => Reply::ok(vec![0; 1000])
            .with("content-type", "application/octet-stream")
            .then(Then::Stall),
        "/big" => Reply::ok(vec![b'b'; 64 * 1024]),
        "/liar" => Reply::ok(vec![b'a'; 100])
            .with("content-length", "50000000")
            .then(Then::Stall),
        "/bomb" => Reply::ok(gzip(&vec![0; 64 * 1024])).with("content-encoding", "gzip"),
        _ => Reply::ok("fine"),
    })
    .await
}

/// Sends `request` and returns its error and how long it took to fail.
async fn failed(request: RequestBuilder) -> (Error, Duration) {
    let started = Instant::now();
    let error = bounded(request.send()).await.unwrap_err();
    (error, started.elapsed())
}

fn near(elapsed: Duration, set: Duration) -> bool {
    elapsed >= set && elapsed <= set + SLACK
}

async fn resets(server: &Server, count: usize) -> Vec<h2::Reason> {
    for _ in 0..200 {
        if server.resets().len() >= count {
            break;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    server.resets()
}

#[tokio::test]
async fn a_header_timeout_resets_its_stream_alone_and_is_not_retried() {
    let server = stalling(Quirk::None).await;
    let session = server.session();
    assert_eq!(
        session.get(&server.url("/")).send().await.unwrap().text(),
        "fine"
    );
    let set = Duration::from_millis(300);
    let head = session.get(&server.url("/head")).header_timeout(set);
    let (error, elapsed) = failed(head).await;
    assert!(matches!(error, Error::HeaderTimeout), "{error:?}");
    assert!(
        near(elapsed, set),
        "fired after {elapsed:?}, set to {set:?}"
    );
    assert_eq!(resets(&server, 1).await, [h2::Reason::CANCEL]);
    let page = session.get(&server.url("/")).send().await.unwrap();
    assert_eq!((page.text().as_ref(), server.connections()), ("fine", 1));
    let tries = server
        .seen()
        .iter()
        .filter(|seen| seen.path == "/head")
        .count();
    assert_eq!(tries, 1);

    let total = Duration::from_millis(200);
    let first = session
        .get(&server.url("/head"))
        .header_timeout(Duration::from_secs(1));
    let (total_error, total_elapsed) = failed(first.timeout(total)).await;
    assert!(matches!(total_error, Error::Timeout), "{total_error:?}");
    assert!(
        near(total_elapsed, total),
        "fired after {total_elapsed:?}, set to {total:?}"
    );
    let unset = session
        .get(&server.url("/head"))
        .timeout(Duration::from_millis(500));
    let (unset_error, waited) = failed(unset).await;
    assert!(matches!(unset_error, Error::Timeout), "{unset_error:?}");
    assert!(waited >= Duration::from_millis(500), "{waited:?}");
    assert_eq!(resets(&server, 3).await.len(), 3);
    assert_eq!(server.connections(), 1);
}

#[tokio::test]
async fn a_total_timeout_cuts_a_body_that_stalls_midway() {
    let server = stalling(Quirk::None).await;
    let session = server.session();
    let warm = session.get(&server.url("/")).send().await.unwrap();
    assert_eq!(warm.text(), "fine");
    let total = Duration::from_millis(300);
    let body = session.get(&server.url("/body")).timeout(total);
    let (error, elapsed) = failed(body.header_timeout(Duration::from_millis(100))).await;
    assert!(matches!(error, Error::Timeout), "{error:?}");
    assert!(
        near(elapsed, total),
        "fired after {elapsed:?}, set to {total:?}"
    );
    assert_eq!(resets(&server, 1).await, [h2::Reason::CANCEL]);
    assert_eq!(
        session.get(&server.url("/")).send().await.unwrap().text(),
        "fine"
    );
    assert_eq!(server.connections(), 1);
}

#[tokio::test]
async fn a_body_cap_holds_for_its_request_only() {
    let server = stalling(Quirk::None).await;
    let session = server.chrome().max_body_size(1024 * 1024).build().unwrap();
    for (path, limit) in [("/big", 4096), ("/bomb", 16 * 1024)] {
        let capped = session.get(&server.url(path)).max_body_size(limit);
        let (error, _) = failed(capped).await;
        assert!(
            matches!(error, Error::BodyTooLarge { limit: at } if at == limit),
            "{error:?}"
        );
        let page = session.get(&server.url(path)).send().await.unwrap();
        assert_eq!(page.body.len(), 64 * 1024);
    }
    let small = server.chrome().max_body_size(1024).build().unwrap();
    let raised = small.get(&server.url("/big")).max_body_size(64 * 1024);
    assert_eq!(raised.send().await.unwrap().body.len(), 64 * 1024);
    let (error, _) = failed(small.get(&server.url("/big"))).await;
    assert!(
        matches!(error, Error::BodyTooLarge { limit: 1024 }),
        "{error:?}"
    );
    assert_eq!(server.connections(), 2);
}

#[tokio::test]
async fn an_http1_header_timeout_closes_its_connection() {
    let server = stalling(Quirk::Http1).await;
    let session = server.chrome().build().unwrap();
    let set = Duration::from_millis(200);
    let (error, elapsed) = failed(session.get(&server.url("/head")).header_timeout(set)).await;
    assert!(matches!(error, Error::HeaderTimeout), "{error:?}");
    assert!(
        near(elapsed, set),
        "fired after {elapsed:?}, set to {set:?}"
    );
    assert_eq!(
        session.get(&server.url("/")).send().await.unwrap().text(),
        "fine"
    );
    assert_eq!(server.connections(), 2);
}

/// A plain HTTP/1.1 server whose one answer announces 50 MB and sends 100 bytes, then waits.
async fn lying_http1() -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        let (mut client, _) = listener.accept().await.unwrap();
        let mut head = [0; 4096];
        tokio::io::AsyncReadExt::read(&mut client, &mut head)
            .await
            .unwrap();
        let answer = format!(
            "HTTP/1.1 200 OK\r\ncontent-length: 50000000\r\n\r\n{}",
            "a".repeat(100)
        );
        tokio::io::AsyncWriteExt::write_all(&mut client, answer.as_bytes())
            .await
            .unwrap();
        std::future::pending::<()>().await;
    });
    format!("http://127.0.0.1:{port}/")
}

#[tokio::test]
async fn an_announced_length_over_the_cap_fails_at_the_head_on_both_protocols() {
    let server = stalling(Quirk::None).await;
    let session = server.session();
    let limit = 1024 * 1024;
    for url in [server.url("/liar"), lying_http1().await] {
        let capped = session
            .get(&url)
            .max_body_size(limit)
            .timeout(Duration::from_secs(2));
        let (error, elapsed) = failed(capped).await;
        assert!(
            matches!(error, Error::BodyTooLarge { limit: at } if at == limit),
            "{url}: {error:?}"
        );
        assert!(elapsed < Duration::from_millis(500), "{url}: {elapsed:?}");
    }
    assert_eq!(resets(&server, 1).await, [h2::Reason::CANCEL]);
    assert_eq!(server.connections(), 1);
}

/// A count of heads and the callback that adds one.
fn heads() -> (
    Arc<AtomicUsize>,
    impl Fn(u16, &[Field]) -> ControlFlow<()> + Send + Sync + 'static,
) {
    let heads = Arc::new(AtomicUsize::new(0));
    let heard = Arc::clone(&heads);
    let hear = move |_: u16, _: &[Field]| {
        heard.fetch_add(1, Ordering::Relaxed);
        ControlFlow::Continue(())
    };
    (heads, hear)
}

#[tokio::test]
async fn on_head_hears_each_head_before_its_body_and_never_without_one() {
    let server = stalling(Quirk::None).await;
    let session = server.session();
    let counted = |path: &str| {
        let (heads, heard) = heads();
        let request = session
            .get(&server.url(path))
            .timeout(Duration::from_millis(300));
        (request.on_head(heard), heads)
    };
    let (stalled_body, heads) = counted("/body");
    assert!(matches!(failed(stalled_body).await.0, Error::Timeout));
    assert_eq!(
        heads.load(Ordering::Relaxed),
        1,
        "the head came before the stalled body"
    );
    let (stalled_head, unheard) = counted("/head");
    assert!(matches!(failed(stalled_head).await.0, Error::Timeout));
    assert_eq!(unheard.load(Ordering::Relaxed), 0, "no head, no call");
    let (answered, heard) = counted("/fine");
    bounded(answered.send()).await.unwrap();
    assert_eq!(heard.load(Ordering::Relaxed), 1);
}

/// The status and `content-type` an `on_head` callback saw.
type Seen = Arc<Mutex<Option<(u16, Option<bytes::Bytes>)>>>;

/// A callback that records the status and `content-type` it saw in `seen` and stops there.
fn refusing(seen: &Seen) -> impl Fn(u16, &[Field]) -> ControlFlow<()> + Send + Sync + 'static {
    let saw = Arc::clone(seen);
    move |status: u16, headers: &[Field]| {
        let kind = headers.iter().find(|field| field.name == "content-type");
        *saw.lock().unwrap() = Some((status, kind.map(|field| field.value.clone())));
        ControlFlow::Break(())
    }
}

/// Stops a stalled binary download at its head over `quirk`'s protocol, and returns the server
/// and the session that sent it.
async fn stopped_at_head(quirk: Quirk) -> (Server, crate::Session) {
    let server = stalling(quirk).await;
    let session = server.session();
    let seen = Seen::default();
    let request = session.get(&server.url("/binary"));
    let request = request
        .timeout(Duration::from_secs(5))
        .on_head(refusing(&seen));
    let (error, elapsed) = failed(request).await;
    assert!(
        matches!(error, Error::Cancelled { status: 200 }),
        "{error:?}"
    );
    assert!(elapsed < Duration::from_secs(1), "the body was awaited");
    let seen = seen.lock().unwrap().clone();
    assert_eq!(seen, Some((200, Some("application/octet-stream".into()))));
    assert_eq!(server.seen().len(), 1, "a cancelled request is not retried");
    let next = bounded(session.get(&server.url("/")).send()).await.unwrap();
    assert_eq!(
        next.text(),
        "fine",
        "the session still works after a cancel"
    );
    (server, session)
}

#[tokio::test]
async fn on_head_stops_an_h2_request_with_cancel_and_keeps_its_connection() {
    let (server, _session) = stopped_at_head(Quirk::None).await;
    assert_eq!(resets(&server, 1).await, [h2::Reason::CANCEL]);
    assert_eq!(server.connections(), 1);
}

#[tokio::test]
async fn on_head_stops_an_h1_request_by_closing_its_connection() {
    let (server, _session) = stopped_at_head(Quirk::Http1).await;
    assert_eq!(server.connections(), 2, "the next request dialed again");
}
