use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
use tokio::net::{TcpListener, TcpStream};

use super::{get, paths, served};
use crate::tests::server::{Proxy, Quirk, Reply, Seen, Server};
use crate::tests::socks::socks_to;
use crate::tests::{PAGE, gzip};
use crate::{BodyBudget, Cached, Error, Session};

const LARGE: usize = 1 << 20;
const MOVED: &[u8] = b"moved";

fn routes(seen: &Seen) -> Reply {
    let known = seen.header("if-none-match") == "\"v1\"";
    match seen.path.as_str() {
        "/checked" if known => Reply::status(304).with("x-renewed", "1"),
        "/checked" => noise().with("etag", "\"v1\""),
        "/fresh" => noise().with("cache-control", "max-age=60"),
        "/gzip" => Reply::ok(gzip(PAGE))
            .with("content-encoding", "gzip")
            .with("cache-control", "max-age=60"),
        "/moved" => {
            let moved = Reply::ok(MOVED).with("location", "/gzip");
            Reply {
                status: 301,
                ..moved
            }
        }
        "/failing" if known => Reply::status(500),
        "/failing" => Reply::ok("kept").with("etag", "\"v1\""),
        "/gone" if known => Reply::status(304).with("cache-control", "no-store"),
        "/gone" => Reply::ok("once").with("etag", "\"v1\""),
        _ => Reply::ok("plain"),
    }
}

/// A body no coding of the connection could make small.
fn noise() -> Reply {
    Reply::ok(vec![b'x'; LARGE])
}

async fn count(mut from: OwnedReadHalf, mut to: OwnedWriteHalf, bytes: Arc<AtomicUsize>) {
    let mut buffer = vec![0; 1 << 16];
    while let Ok(read @ 1..) = from.read(&mut buffer).await {
        bytes.fetch_add(read, SeqCst);
        if to.write_all(&buffer[..read]).await.is_err() {
            return;
        }
    }
}

/// A relay to `127.0.0.1:port` and how many bytes came back through it.
async fn metered(port: u16) -> (u16, Arc<AtomicUsize>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let relay = listener.local_addr().unwrap().port();
    let received = Arc::new(AtomicUsize::new(0));
    let counted = Arc::clone(&received);
    tokio::spawn(async move {
        while let Ok((client, _)) = listener.accept().await {
            let server = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
            let ((from_client, to_client), (from_server, to_server)) =
                (client.into_split(), server.into_split());
            tokio::spawn(count(from_client, to_server, Arc::default()));
            tokio::spawn(count(from_server, to_client, Arc::clone(&counted)));
        }
    });
    (relay, received)
}

/// Loads both large pages twice through `proxy`, whose traffic `received` counts.
async fn saves_the_body(server: &Server, proxy: &str, received: &AtomicUsize) {
    let session = server.chrome().proxy(proxy).cache(8 * LARGE);
    let session = session.build().unwrap();
    for (path, cached) in [("/fresh", Cached::Fresh), ("/checked", Cached::Revalidated)] {
        let url = server.url(path);
        let first = get(&session, &url).await;
        assert_eq!((first.body.len(), first.cached), (LARGE, None));
        assert!(received.swap(0, SeqCst) > LARGE);
        let again = get(&session, &url).await;
        assert_eq!((again.status, again.cached), (200, Some(cached)));
        assert_eq!(again.body, first.body);
        assert_eq!(again.attempts[0].encoded_body_len, Some(0));
        let cost = received.swap(0, SeqCst);
        let most = if cached == Cached::Fresh { 0 } else { 1024 };
        assert!(cost <= most, "{proxy} {path} took {cost} bytes");
    }
}

#[tokio::test]
async fn neither_a_hit_nor_a_304_transfers_the_body_through_a_proxy() {
    for quirk in [Quirk::None, Quirk::Http1] {
        let server = Server::start_with(quirk, routes).await;
        let (relay, received) = metered(server.port).await;
        let http = Proxy::start(relay, None).await.url();
        saves_the_body(&server, &http, &received).await;
        let (socks, _) = socks_to(relay, None).await;
        saves_the_body(&server, &format!("socks5h://127.0.0.1:{socks}"), &received).await;
        assert_eq!(server.connections(), 2);
    }
}

fn cached_session(server: &Server) -> Session {
    server.chrome().cache(8 * LARGE).build().unwrap()
}

#[tokio::test]
async fn a_304_renews_headers_a_failure_keeps_the_entry_and_no_store_drops_it() {
    let server = Server::start(routes).await;
    let session = cached_session(&server);
    get(&session, &server.url("/checked")).await;
    let renewed = get(&session, &server.url("/checked")).await;
    assert_eq!(renewed.header("x-renewed"), Some("1"));
    assert_eq!(renewed.header("etag"), Some("\"v1\""));
    for _ in 0..2 {
        get(&session, &server.url("/failing")).await;
        get(&session, &server.url("/gone")).await;
    }
    get(&session, &server.url("/failing")).await;
    let gone = get(&session, &server.url("/gone")).await;
    assert_eq!(served(&gone), (&b"once"[..], None));
    let asked = |path: &str| {
        let seen = server.seen().into_iter().filter(|seen| seen.path == path);
        let asked = seen.map(|seen| seen.header("if-none-match") != "-");
        asked.collect::<Vec<_>>()
    };
    assert_eq!(asked("/failing"), [false, true, true]);
    assert_eq!(asked("/gone"), [false, true, false]);
}

#[tokio::test]
async fn redirects_heads_and_streams_are_served_from_the_cache_too() {
    let server = Server::start(routes).await;
    let session = cached_session(&server);
    for cached in [None, Some(Cached::Fresh)] {
        let page = get(&session, &server.url("/moved")).await;
        assert_eq!(served(&page), (PAGE, cached));
        assert_eq!((page.url.path(), page.attempts.len()), ("/gzip", 2));
    }
    let moved = session.get(&server.url("/moved")).follow_redirects(false);
    let moved = moved.send().await.unwrap();
    assert_eq!((served(&moved), moved.status), ((MOVED, None), 301));
    let head = session.request("HEAD", &server.url("/gzip")).send();
    let head = head.await.unwrap();
    assert_eq!(served(&head), (&b""[..], Some(Cached::Fresh)));
    let mut stream = session.get(&server.url("/gzip")).stream().await.unwrap();
    assert_eq!(stream.cached, Some(Cached::Fresh));
    assert_eq!(stream.chunk().await.unwrap().unwrap(), PAGE);
    assert_eq!(stream.chunk().await.unwrap(), None);
    assert_eq!(paths(&server), ["/moved", "/gzip", "/moved"]);
    let streamed = session.get(&server.url("/fresh")).stream().await.unwrap();
    drop(streamed);
    let whole = get(&session, &server.url("/fresh")).await;
    assert_eq!((whole.body.len(), whole.cached), (LARGE, None));
}

#[tokio::test]
async fn a_cached_body_still_counts_against_the_budget_and_the_size_limit() {
    let server = Server::start(routes).await;
    let budget = BodyBudget::new(2 * LARGE);
    let session = server.chrome().cache(8 * LARGE).body_budget(&budget);
    let session = session.build().unwrap();
    let url = server.url("/fresh");
    drop(get(&session, &url).await);
    assert_eq!(budget.available(), 2 * LARGE);
    let held = get(&session, &url).await;
    assert_eq!(held.cached, Some(Cached::Fresh));
    assert_eq!(budget.available(), LARGE);
    let small = session.get(&url).max_body_size(10).send().await;
    assert!(matches!(small, Err(Error::BodyTooLarge { limit: 10 })));
    let second = get(&session, &url).await;
    let third = session.get(&url).send().await;
    assert!(matches!(third, Err(Error::BodyBudgetExceeded { .. })));
    drop((held, second));
    assert_eq!(budget.available(), 2 * LARGE);
}

#[tokio::test]
async fn requests_for_one_page_at_once_all_finish_and_a_session_without_a_cache_keeps_nothing() {
    let server = Server::start(routes).await;
    let session = cached_session(&server);
    let url = server.url("/fresh");
    let (one, two, three) = tokio::join!(
        get(&session, &url),
        get(&session, &url),
        get(&session, &url)
    );
    assert!(
        [one, two, three]
            .iter()
            .all(|page| page.body.len() == LARGE)
    );
    assert_eq!(get(&session, &url).await.cached, Some(Cached::Fresh));
    let before = server.seen().len();
    let bare = server.session();
    for _ in 0..2 {
        assert_eq!(get(&bare, &url).await.cached, None);
    }
    assert_eq!(server.seen().len(), before + 2);
}
