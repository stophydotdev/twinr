use std::time::Duration;

use super::{get, paths, served};
use crate::tests::server::{Reply, Seen, Server, Then};
use crate::{CacheMode, Cached, Error, RequestBuilder, Response, Session, Url};

fn reply(seen: &Seen) -> Reply {
    match seen.path.split('?').next().unwrap() {
        "/old" => Reply::ok("old").with("etag", "\"v1\""),
        "/varied" => Reply::ok("varied")
            .with("cache-control", "max-age=60")
            .with("vary", "x-kind"),
        "/slow" => Reply::ok("slow")
            .with("cache-control", "max-age=60")
            .then(Then::Stall),
        "/moved" => Reply::status(301).with("location", "/missing"),
        _ => Reply::ok("page").with("cache-control", "max-age=60"),
    }
}

fn session(server: &Server) -> Session {
    server.chrome().cache(1 << 20).build().unwrap()
}

async fn by(request: RequestBuilder, mode: CacheMode) -> Result<Response, Error> {
    request.cache_mode(mode).send().await
}

#[tokio::test]
async fn force_cache_takes_a_stale_response_and_asks_only_for_what_is_missing() {
    let server = Server::start(reply).await;
    let session = session(&server);
    let old = server.url("/old");
    let forced = |url: &str| by(session.get(url), CacheMode::ForceCache);
    let first = forced(&old).await.unwrap();
    assert_eq!(served(&first), (&b"old"[..], None));
    let again = forced(&old).await.unwrap();
    assert_eq!(served(&again), (&b"old"[..], Some(Cached::Fresh)));
    assert_eq!(paths(&server), ["/old"]);
    let varied = server.url("/varied");
    get(&session, &varied).await;
    let other = session.get(&varied).header("x-kind", "b");
    let other = by(other, CacheMode::ForceCache).await.unwrap();
    assert_eq!(other.cached, None);
}

#[tokio::test]
async fn only_if_cached_never_reaches_the_server() {
    let server = Server::start(reply).await;
    let session = session(&server);
    for path in ["/old", "/moved"] {
        get(&session, &server.url(path)).await;
    }
    session.invalidate_cached(&server.url("/missing").parse().unwrap());
    let before = server.seen().len();
    let only = |request| by(request, CacheMode::OnlyIfCached);
    let old = only(session.get(&server.url("/old"))).await.unwrap();
    assert_eq!(served(&old), (&b"old"[..], Some(Cached::Fresh)));
    let bare = server.session();
    for request in [
        session.get(&server.url("/new")),
        session.get(&server.url("/moved")),
        session
            .get(&server.url("/old"))
            .header("range", "bytes=0-1"),
        session.request("HEAD", &server.url("/new")),
        session.post(&server.url("/old")),
        bare.get(&server.url("/old")),
    ] {
        let missing = only(request).await;
        assert!(matches!(missing, Err(Error::NotCached)), "{missing:?}");
    }
    let tab = session.tab();
    tab.set_page(Some(Url::parse("https://other.example/").unwrap()));
    let crossed = only(tab.fetch("GET", &server.url("/old"))).await;
    assert!(matches!(crossed, Err(Error::Cors { .. })), "{crossed:?}");
    assert_eq!(server.seen().len(), before);
}

#[tokio::test]
async fn entries_are_listed_invalidated_by_url_and_cleared() {
    let server = Server::start(reply).await;
    let session = session(&server);
    assert_eq!(server.session().cache_entries(), []);
    get(&session, &server.url("/old?q=1#part")).await;
    get(&session, &server.url("/page")).await;
    let tab = session.tab();
    tab.set_page(Some(Url::parse("https://www.example.org/").unwrap()));
    tab.load(crate::Load::Image, &server.url("/page"))
        .send()
        .await
        .unwrap();
    let entries = session.cache_entries();
    assert!(!format!("{entries:?}").contains("q=1"));
    let shown = entries.iter().map(|entry| {
        let path = entry.url.replace(&server.url(""), "");
        (path, entry.top_level_site.as_str(), entry.fresh)
    });
    let shown: Vec<_> = shown.collect();
    let own = entries[0].top_level_site.as_str();
    let expected = [
        ("/old?q=1".to_owned(), own, false),
        ("/page".to_owned(), own, true),
        ("/page".to_owned(), "https://example.org", true),
    ];
    assert_eq!(shown, expected);
    assert_eq!(session.fork().cache_entries(), []);
    session.invalidate_cached(&server.url("/page#top").parse().unwrap());
    let left = session.cache_entries();
    assert_eq!(left, entries[..1]);
    session.clear_cache();
    assert_eq!(session.cache_entries(), []);
}

#[tokio::test]
async fn a_response_on_its_way_when_the_cache_is_cleared_is_not_kept() {
    let server = Server::start(reply).await;
    let session = session(&server);
    let url = server.url("/page");
    let mut coming = session.get(&url).stream().await.unwrap();
    session.clear_cache();
    while coming.chunk().await.unwrap().is_some() {}
    assert_eq!(session.cache_entries(), []);
    let slow = session.get(&server.url("/slow")).stream();
    drop(
        tokio::time::timeout(Duration::from_secs(5), slow)
            .await
            .unwrap(),
    );
    assert_eq!(session.cache_entries(), []);
}
