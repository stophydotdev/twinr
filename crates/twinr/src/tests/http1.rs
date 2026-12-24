use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};
use std::time::Duration;

use tokio::task::JoinSet;

use super::server::{Proxy, Quirk, Reply, Seen, Server, Then};
use super::{PAGE, gzip};
use crate::{Cookie, Error, Http1Error, Priority, Resend, Verdict};

#[tokio::test]
async fn an_http1_origin_reuses_its_connections_and_opens_at_most_six() {
    let server = Server::start_with(Quirk::Http1, |seen| match seen.path.as_str() {
        "/slow" => Reply::ok("").then(Then::Stall),
        _ => Reply::ok("fast"),
    })
    .await;
    let session = server.chrome().build().unwrap();
    for _ in 0..3 {
        let page = session.get(&server.url("/")).send().await.unwrap();
        assert_eq!((page.status, page.text().as_ref()), (200, "fast"));
    }
    assert_eq!(server.connections(), 1);
    let mut slow = JoinSet::new();
    for _ in 0..10 {
        slow.spawn(session.get(&server.url("/slow")).send());
    }
    let stalled = || {
        server
            .seen()
            .iter()
            .filter(|seen| seen.path == "/slow")
            .count()
    };
    tokio::time::timeout(Duration::from_secs(5), until(|| stalled() == 6))
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!((stalled(), server.connections()), (6, 6));
    assert!(
        slow.try_join_next().is_none(),
        "the four past the limit wait"
    );
}

#[tokio::test]
async fn plain_http_follows_redirects_keeps_cookies_and_decodes_chunked_gzip() {
    let server = Server::start_with(Quirk::Plain, |seen| match seen.path.as_str() {
        "/" => Reply::status(302)
            .with("location", "/next")
            .with("set-cookie", "a=1"),
        _ => Reply::ok(gzip(PAGE))
            .with("content-encoding", "gzip")
            .with("transfer-encoding", "chunked"),
    })
    .await;
    let page = server
        .chrome()
        .build()
        .unwrap()
        .get(&server.url("/"))
        .send()
        .await
        .unwrap();
    assert_eq!((page.status, &page.body[..]), (200, PAGE));
    assert_eq!(page.url.as_str(), server.url("/next"));
    assert_eq!(page.verdict(), Verdict::Ok);
    let seen = server.seen();
    assert_eq!(seen[1].cookies(), "a=1");
    assert_eq!(server.connections(), 1);
}

#[tokio::test]
async fn a_lost_request_is_retried_for_get_but_not_for_post() {
    let count = Arc::new(AtomicUsize::new(0));
    let counted = Arc::clone(&count);
    let server = Server::start_with(Quirk::Http1, move |_| match counted.fetch_add(1, SeqCst) {
        1 | 3 => Reply::ok("").then(Then::Refuse),
        _ => Reply::ok("ok"),
    })
    .await;
    let session = server.chrome().build().unwrap();
    session.get(&server.url("/")).send().await.unwrap();
    let page = session.get(&server.url("/")).send().await.unwrap();
    assert_eq!(page.status, 200);
    let first = page.attempts[0].result.as_ref().map_err(|error| &**error);
    assert!(
        matches!(first, Err(Error::H1(Http1Error::Lost(_)))),
        "{first:?}"
    );
    let posted = session.request("POST", &server.url("/")).send().await;
    assert!(
        matches!(posted, Err(Error::H1(Http1Error::Lost(_)))),
        "{posted:?}"
    );
    assert_eq!(count.load(SeqCst), 4);
}

#[tokio::test]
async fn body_limits_and_verdicts_hold_over_http1() {
    let server = Server::start_with(Quirk::Plain, |seen| match seen.path.as_str() {
        "/wall" => Reply::status(403).with("cf-mitigated", "challenge"),
        _ => Reply::ok(vec![b'a'; 4096]),
    })
    .await;
    let session = server.chrome().max_body_size(1000).build().unwrap();
    let large = session.get(&server.url("/")).send().await;
    assert!(
        matches!(large, Err(Error::BodyTooLarge { limit: 1000 })),
        "{large:?}"
    );
    let wall = session.get(&server.url("/wall")).send().await.unwrap();
    assert!(
        matches!(wall.verdict(), Verdict::Walled { .. }),
        "{:?}",
        wall.verdict()
    );
}

async fn until(done: impl Fn() -> bool) {
    while !done() {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

fn cookie(name: &str, secure: bool) -> Cookie {
    Cookie {
        name: name.to_owned(),
        value: "1".to_owned(),
        domain: "h1.test".to_owned(),
        path: "/".to_owned(),
        expires: -1.0,
        http_only: false,
        secure,
        same_site: None,
        priority: Priority::Medium,
        partition_key: None,
    }
}

/// Sends two navigations to `h1.test` over HTTP/1.1, by TLS when `trustworthy` and by plain
/// `http` otherwise, to a server whose every answer asks for a client hint and sets a `Secure`
/// cookie; returns what the second sent.
async fn second_of_two(quirk: Quirk, trustworthy: bool) -> Seen {
    let reply = |_: &Seen| {
        let reply = Reply::ok("").with("accept-ch", "sec-ch-ua-arch");
        reply.with("set-cookie", "s=2; Secure")
    };
    let server = Server::start_with(quirk, reply).await;
    let proxy = Proxy::start(server.port, None).await;
    let session = server.chrome().proxy(proxy.url());
    let session = session.build().unwrap();
    session
        .import_cookies([cookie("p", false), cookie("s", true)])
        .unwrap();
    let scheme = ["http", "https"][usize::from(trustworthy)];
    let url = format!("{scheme}://h1.test:{}/", server.port);
    session.get(&url).send().await.unwrap();
    session.get(&url).send().await.unwrap();
    server.seen().remove(1)
}

#[tokio::test]
async fn hints_and_secure_cookies_go_only_to_a_trustworthy_origin() {
    let secure = second_of_two(Quirk::Http1, true).await;
    let plain = second_of_two(Quirk::Plain, false).await;
    assert_eq!(
        (secure.cookies(), plain.cookies()),
        ("p=1; s=2".to_owned(), "p=1".to_owned())
    );
    for (name, sent) in [
        ("sec-ch-ua-arch", ("\"x86\"", "-")),
        ("sec-fetch-site", ("none", "-")),
        (
            "accept-encoding",
            ("gzip, deflate, br, zstd", "gzip, deflate"),
        ),
    ] {
        assert_eq!((secure.header(name), plain.header(name)), sent, "{name}");
    }
}

#[tokio::test]
async fn a_pooled_connection_lost_before_the_response_is_sent_again_once_for_free() {
    let count = Arc::new(AtomicUsize::new(0));
    let counted = Arc::clone(&count);
    let server = Server::start_with(Quirk::Http1, move |_| match counted.fetch_add(1, SeqCst) {
        1 | 3 | 4 => Reply::ok("").then(Then::Refuse),
        _ => Reply::ok("ok"),
    })
    .await;
    let session = server.chrome().retries(0).build().unwrap();
    session.get(&server.url("/")).send().await.unwrap();
    let page = session.get(&server.url("/")).send().await.unwrap();
    let tries: Vec<_> = page
        .attempts
        .iter()
        .map(|tried| (tried.connection_reused, tried.resent.clone()))
        .collect();
    assert_eq!(
        tries,
        [
            (Some(true), Some(Resend::StaleConnection)),
            (Some(false), None)
        ]
    );
    let fresh_lost = session.get(&server.url("/")).send().await;
    assert!(
        matches!(fresh_lost, Err(Error::H1(Http1Error::Lost(_)))),
        "{fresh_lost:?}"
    );
    assert_eq!((count.load(SeqCst), server.connections()), (5, 3));
}

#[tokio::test]
async fn a_redirect_body_is_read_so_its_connection_carries_the_next_hop() {
    let server = Server::start_with(Quirk::Http1, |seen| match seen.path.as_str() {
        "/" => Reply {
            body: vec![b'r'; 2048],
            ..Reply::status(301).with("location", "/next")
        },
        _ => Reply::ok("next"),
    })
    .await;
    let page = server.session().get(&server.url("/")).send().await.unwrap();
    assert_eq!(page.text().as_ref(), "next");
    let reused: Vec<_> = page
        .attempts
        .iter()
        .map(|tried| tried.connection_reused)
        .collect();
    assert_eq!(
        (reused, server.connections()),
        (vec![Some(false), Some(true)], 1)
    );
}

#[tokio::test]
async fn a_chunked_redirect_body_of_exactly_16_kib_is_drained_and_a_longer_one_is_not() {
    let chunked = |length| Reply {
        body: vec![b'r'; length],
        ..Reply::status(301)
            .with("location", "/next")
            .with("transfer-encoding", "chunked")
    };
    let server = Server::start_with(Quirk::Http1, move |seen| match seen.path.as_str() {
        "/exact" => chunked(16 * 1024),
        "/over" => chunked(16 * 1024 + 1),
        _ => Reply::ok("next"),
    })
    .await;
    let session = server.session();
    for (path, connections) in [("/exact", 1), ("/over", 2)] {
        let page = session.get(&server.url(path)).send().await.unwrap();
        assert_eq!(page.text().as_ref(), "next");
        assert_eq!(server.connections(), connections, "{path}");
    }
}
