use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::sleep;

use super::ResponseStream;
use crate::tests::server::{Proxy, Quirk, Reply, Seen, Server, Then};
use crate::tests::socks::socks_to;
use crate::tests::{PAGE, encoded, gzip};
use crate::{BodyBudget, Error, Limiter, RedirectPolicy, Session};

const MIB: usize = 1 << 20;
const SOON: Duration = Duration::from_millis(200);

async fn rest(stream: &mut ResponseStream) -> Result<Vec<u8>, Error> {
    let mut read = Vec::new();
    while let Some(chunk) = stream.chunk().await? {
        assert!(!chunk.is_empty());
        read.extend_from_slice(&chunk);
    }
    Ok(read)
}

async fn read(session: &Session, url: &str) -> Vec<u8> {
    rest(&mut session.get(url).stream().await.unwrap())
        .await
        .unwrap()
}

fn routes(seen: &Seen) -> Reply {
    match seen.path.as_str() {
        _ if seen.method == "HEAD" => Reply::ok("").with("content-encoding", "gzip"),
        "/away" => Reply::status(302).with("location", "/gzip"),
        "/gzip" => Reply::ok(gzip(PAGE)).with("content-encoding", "gzip"),
        "/zstd" => Reply::ok(encoded("zstd")).with("content-encoding", "zstd"),
        "/br" => Reply::ok(encoded("br")).with("content-encoding", "br"),
        "/down" => Reply::status(503),
        "/broken" => Reply::ok("not gzip").with("content-encoding", "gzip"),
        "/live" => Reply::ok("first").then(Then::Stall),
        "/bomb" => Reply::ok(gzip(&vec![0; 8 * MIB])).with("content-encoding", "gzip"),
        _ => Reply::ok(vec![7; 3 * MIB]),
    }
}

#[tokio::test]
async fn a_stream_follows_redirects_decodes_and_leaves_its_connection_usable() {
    for quirk in [Quirk::None, Quirk::Http1] {
        let server = Server::start_with(quirk, routes).await;
        let session = server.chrome().max_body_size(MIB).build().unwrap();
        assert_eq!(read(&session, &server.url("/br")).await, PAGE);
        assert_eq!(read(&session, &server.url("/big")).await.len(), 3 * MIB);
        let head = session.request("HEAD", &server.url("/gzip")).stream().await;
        assert_eq!(rest(&mut head.unwrap()).await.unwrap(), b"");
        assert_eq!(server.connections(), 1);
        let mut away = session.get(&server.url("/away")).stream().await.unwrap();
        assert_eq!((away.status, away.url.path()), (200, "/gzip"));
        assert_eq!(away.header("content-encoding"), Some("gzip"));
        assert_eq!(away.attempts.len(), 2);
        assert_eq!(away.attempts[1].encoded_body_len, None);
        assert_eq!(rest(&mut away).await.unwrap(), PAGE);
        assert_eq!(away.chunk().await.unwrap(), None);
        let manual = session.get(&server.url("/away"));
        let manual = manual.redirect_policy(RedirectPolicy::Manual).stream();
        assert_eq!(manual.await.unwrap().status, 302);
    }
}

#[tokio::test]
async fn dropping_a_stream_cancels_it_and_its_http2_connection_carries_on() {
    let server = Server::start(routes).await;
    let session = server.session();
    let mut live = session.get(&server.url("/live")).stream().await.unwrap();
    assert_eq!(live.chunk().await.unwrap().unwrap(), "first");
    drop(live);
    let page = session.get(&server.url("/gzip")).send().await.unwrap();
    assert_eq!(page.body, PAGE);
    assert_eq!(server.connections(), 1);
    while server.resets().is_empty() {
        sleep(Duration::from_millis(5)).await;
    }
    assert_eq!(server.resets(), [h2::Reason::CANCEL]);
}

/// Streams whole and cancelled bodies through `proxy`; how many connections it took.
async fn streamed_through(proxy: &str, server: &Server) -> usize {
    let before = server.connections();
    let session = server.chrome().proxy(proxy).build().unwrap();
    for path in ["/gzip", "/zstd", "/br"] {
        assert_eq!(
            read(&session, &server.url(path)).await,
            PAGE,
            "{proxy} {path}"
        );
    }
    assert_eq!(server.connections(), before + 1, "{proxy}");
    let mut live = session.get(&server.url("/live")).stream().await.unwrap();
    assert_eq!(live.chunk().await.unwrap().unwrap(), "first");
    drop(live);
    let page = session.get(&server.url("/gzip")).send().await.unwrap();
    assert_eq!(page.body, PAGE);
    server.connections() - before
}

#[tokio::test]
async fn a_stream_through_a_proxy_ends_or_is_cancelled_as_a_direct_one() {
    for (quirk, dialed) in [(Quirk::None, 1), (Quirk::Http1, 2)] {
        let server = Server::start_with(quirk, routes).await;
        let http = Proxy::start(server.port, None).await.url();
        assert_eq!(streamed_through(&http, &server).await, dialed);
        let (socks, _) = socks_to(server.port, None).await;
        let socks = format!("socks5h://127.0.0.1:{socks}");
        assert_eq!(streamed_through(&socks, &server).await, dialed);
    }
}

#[tokio::test]
async fn a_stream_outlives_its_session() {
    for quirk in [Quirk::None, Quirk::Http1] {
        let server = Server::start_with(quirk, routes).await;
        let session = server.chrome().build().unwrap();
        let mut stream = session.get(&server.url("/big")).stream().await.unwrap();
        drop(session);
        assert_eq!(rest(&mut stream).await.unwrap().len(), 3 * MIB);
    }
}

/// How much of the budget is held once it stops changing.
async fn settled(budget: &BodyBudget) -> usize {
    let mut held = 0;
    loop {
        sleep(SOON).await;
        let now = budget.limit() - budget.available();
        if now > 0 && now == held {
            return held;
        }
        held = now;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_http2_server_behind_a_proxy_stops_at_the_window_until_the_caller_reads() {
    let server = Server::start(|_| Reply::ok(vec![7; 32 * MIB])).await;
    let proxy = Proxy::start(server.port, None).await;
    let budget = BodyBudget::new(64 * MIB);
    let session = server.chrome().proxy(proxy.url()).body_budget(&budget);
    let session = session.build().unwrap();
    let mut stream = session.get(&server.url("/")).stream().await.unwrap();
    let held = settled(&budget).await;
    assert!(held <= 8 * MIB, "{held} bytes arrived unread");
    let first = stream.chunk().await.unwrap().unwrap();
    let left = rest(&mut stream).await.unwrap().len();
    assert_eq!(first.len() + left, 32 * MIB);
    assert_eq!(budget.limit() - budget.available(), first.len());
    drop(first);
    assert_eq!(budget.available(), budget.limit());
}

async fn write_counted(mut client: TcpStream, count: &AtomicUsize) {
    let piece = vec![7; MIB / 16];
    for _ in 0..64 * 16 {
        client.write_all(&piece).await.unwrap();
        count.fetch_add(MIB / 16, SeqCst);
    }
}

#[tokio::test]
async fn an_http1_server_behind_a_proxy_stops_at_the_sockets_until_the_caller_reads() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let written = Arc::new(AtomicUsize::new(0));
    let count = Arc::clone(&written);
    tokio::spawn(async move {
        let (mut client, _) = listener.accept().await.unwrap();
        let mut head = [0; 4096];
        assert!(client.read(&mut head).await.unwrap() > 0);
        let answer = format!("HTTP/1.1 200 OK\r\ncontent-length: {}\r\n\r\n", 64 * MIB);
        client.write_all(answer.as_bytes()).await.unwrap();
        write_counted(client, &count).await;
    });
    let server = Server::start(routes).await;
    let proxy = Proxy::start(port, None).await;
    let session = server.chrome().proxy(proxy.url()).build().unwrap();
    let url = format!("http://127.0.0.1:{port}/");
    let mut stream = session.get(&url).stream().await.unwrap();
    let mut sent = usize::MAX;
    while sent != written.load(SeqCst) {
        sent = written.load(SeqCst);
        sleep(SOON).await;
    }
    assert!(sent < 48 * MIB, "{sent} bytes were taken unread");
    assert_eq!(rest(&mut stream).await.unwrap().len(), 64 * MIB);
}

#[tokio::test]
async fn the_timeout_ends_at_the_head_and_the_idle_one_counts_only_while_waiting() {
    for quirk in [Quirk::None, Quirk::Http1] {
        let server = Server::start_with(quirk, routes).await;
        let session = server.chrome().body_idle_timeout(SOON).build().unwrap();
        let whole = Duration::from_secs(3);
        let request = session.get(&server.url("/live")).timeout(whole);
        let mut live = request.stream().await.unwrap();
        sleep(whole).await;
        assert_eq!(live.chunk().await.unwrap().unwrap(), "first");
        let quiet = live.chunk().await;
        assert!(matches!(quiet, Err(Error::BodyIdleTimeout(idle)) if idle == SOON));
        assert_eq!(live.chunk().await.unwrap(), None);
    }
    let silent = Server::start(|_| Reply::ok("").then(Then::StallHead)).await;
    let request = silent.session().get(&silent.url("/")).timeout(SOON);
    let headless = request.stream().await;
    assert!(matches!(headless, Err(Error::Timeout)), "{headless:?}");
}

const LARGE: [(Quirk, &str); 4] = [
    (Quirk::None, "/big"),
    (Quirk::None, "/bomb"),
    (Quirk::Http1, "/big"),
    (Quirk::Http1, "/bomb"),
];

#[tokio::test]
async fn only_the_requests_own_size_limit_ends_a_stream() {
    for (quirk, path) in LARGE {
        let server = Server::start_with(quirk, routes).await;
        let session = server.chrome().max_body_size(10).build().unwrap();
        let limited = session.get(&server.url(path)).max_body_size(MIB);
        let refused = rest(&mut limited.stream().await.unwrap()).await;
        assert!(
            matches!(refused, Err(Error::BodyTooLarge { limit: MIB })),
            "{path}: {refused:?}"
        );
        assert!(read(&session, &server.url(path)).await.len() >= 3 * MIB);
        let mut broken = session.get(&server.url("/broken")).stream().await.unwrap();
        let failed = broken.chunk().await;
        assert!(matches!(failed, Err(Error::Decode { coding: "gzip", .. })));
        assert_eq!(broken.chunk().await.unwrap(), None);
    }
}

/// Keeps chunks until one is refused.
async fn hoard(stream: &mut ResponseStream) -> Error {
    let mut kept = Vec::new();
    loop {
        match stream.chunk().await {
            Ok(chunk) => kept.push(chunk.expect("the body was read whole within the budget")),
            Err(error) => return error,
        }
    }
}

#[tokio::test]
async fn a_full_budget_ends_a_stream_and_gives_everything_back() {
    for (quirk, path) in LARGE {
        let server = Server::start_with(quirk, routes).await;
        let budget = BodyBudget::new(MIB);
        let session = server.chrome().body_budget(&budget).build().unwrap();
        let mut stream = session.get(&server.url(path)).stream().await.unwrap();
        let refused = hoard(&mut stream).await;
        assert!(
            matches!(refused, Error::BodyBudgetExceeded { limit: MIB, .. }),
            "{path}: {refused:?}"
        );
        assert_eq!(budget.available(), MIB, "{path}");
    }
}

#[tokio::test]
async fn a_stream_is_retried_only_before_its_head_and_holds_its_place_until_it_ends() {
    let refused = AtomicUsize::new(0);
    let server = Server::start(move |seen| match seen.path.as_str() {
        "/refused" if refused.fetch_add(1, SeqCst) == 0 => Reply::ok("").then(Then::Refuse),
        _ => routes(seen),
    })
    .await;
    let limiter = Limiter::with_max(1);
    let session = server.chrome().limiter(&limiter, "lane").build().unwrap();
    let mut again = session.get(&server.url("/refused")).stream().await.unwrap();
    assert_eq!(again.attempts.len(), 2);
    let next = || session.get(&server.url("/gzip")).timeout(SOON).send();
    let full = next().await;
    assert!(matches!(full, Err(Error::Overloaded { .. })), "{full:?}");
    rest(&mut again).await.unwrap();
    assert_eq!(next().await.unwrap().body, PAGE);
    let down = session.get(&server.url("/down")).stream().await.unwrap();
    assert_eq!((down.status, down.attempts.len()), (503, 1));
}
