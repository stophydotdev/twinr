use crate::tests::server::{Reply, Seen, Server};
use crate::{CacheMode, Cached, CorsError, Error, Response, Session, Tab, Url};

const PAGE: &str = "https://www.example.com/";
const FRESH: Option<Cached> = Some(Cached::Fresh);

/// Everything is fresh for a minute, `/named` only for the page at `www.example.com` to read.
fn site(seen: &Seen) -> Reply {
    if seen.method == "OPTIONS" {
        return Reply::status(204)
            .with("access-control-allow-origin", "*")
            .with("access-control-allow-headers", "x-token")
            .with("access-control-max-age", "60");
    }
    let allowed = match seen.path.as_str() {
        "/named" => PAGE.trim_end_matches('/'),
        _ => "*",
    };
    Reply::ok("body")
        .with("cache-control", "max-age=60")
        .with("access-control-allow-origin", allowed)
        .with("x-secret", "1")
}

fn on(session: &Session, page: &str) -> Tab {
    let tab = session.tab();
    tab.set_page(Some(Url::parse(page).unwrap()));
    tab
}

fn cached(response: &Response) -> (Option<Cached>, bool) {
    (response.cached, response.header("x-secret").is_some())
}

#[tokio::test]
async fn cors_governs_what_the_cache_answers() {
    let server = Server::start(site).await;
    let session = server.chrome().cache(1 << 20).build().unwrap();
    let (tab, url) = (on(&session, PAGE), server.url("/named"));
    for expected in [None, FRESH] {
        let read = tab.fetch("GET", &url).send().await.unwrap();
        assert_eq!(cached(&read), (expected, false));
    }
    let whole = tab.fetch("GET", &url).ignore_cors().send().await.unwrap();
    assert_eq!(cached(&whole), (FRESH, true));
    let sibling = on(&session, "https://shop.example.com/");
    let refused = sibling.fetch("GET", &url).send().await;
    let named = CorsError::AllowOrigin("https://www.example.com".to_owned());
    assert!(
        matches!(&refused, Err(Error::Cors { reason, .. }) if *reason == named),
        "{refused:?}"
    );
    assert_eq!(server.seen().len(), 1, "the cache answered the rest");
}

#[tokio::test]
async fn a_cached_answer_still_needs_leave_and_a_reload_asks_for_it_again() {
    let server = Server::start(site).await;
    let session = server.chrome().cache(1 << 20).build().unwrap();
    let (tab, url) = (on(&session, PAGE), server.url("/open"));
    let mut from = Vec::new();
    for mode in [CacheMode::Default, CacheMode::Default, CacheMode::Reload] {
        let get = tab.fetch("GET", &url).header("x-token", "1");
        from.push(get.cache_mode(mode).send().await.unwrap().cached);
    }
    assert_eq!(from, [None, FRESH, None]);
    let seen = server.seen();
    let sent = seen.iter();
    let sent = sent.map(|one| (one.method.as_str(), one.header("cache-control")));
    let asked = [("OPTIONS", "-"), ("GET", "-")];
    let again = [("OPTIONS", "no-cache"), ("GET", "no-cache")];
    assert_eq!(sent.collect::<Vec<_>>(), [asked, again].concat());
}

#[tokio::test]
async fn a_frame_and_a_page_keep_the_same_url_apart() {
    let server = Server::start(site).await;
    let session = server.chrome().cache(1 << 20).build().unwrap();
    let url = server.url("/framed");
    assert_eq!(session.tab().open(&url).await.unwrap().cached, None);
    let tops = [&url, PAGE, "https://example.org/"];
    for (top, expected) in tops.into_iter().flat_map(|top| [(top, None), (top, FRESH)]) {
        let frame = on(&session, top).frame().unwrap();
        assert_eq!(frame.open(&url).await.unwrap().cached, expected, "{top}");
    }
    assert_eq!(session.tab().open(&url).await.unwrap().cached, FRESH);
}

#[tokio::test]
async fn a_page_reads_a_stream_only_as_far_as_cors_lets_it() {
    let server = Server::start(site).await;
    let session = server.chrome().build().unwrap();
    let tab = on(&session, PAGE);
    let mut read = tab
        .fetch("GET", &server.url("/named"))
        .stream()
        .await
        .unwrap();
    assert_eq!((read.status, read.header("x-secret")), (200, None));
    assert_eq!(read.chunk().await.unwrap().unwrap(), "body");
    let other = on(&session, "https://example.org/");
    let named = || other.fetch("GET", &server.url("/named"));
    let refused = named().stream().await;
    assert!(matches!(refused, Err(Error::Cors { .. })), "{refused:?}");
    let mut opaque = named().no_cors().stream().await.unwrap();
    assert_eq!((opaque.status, opaque.headers.len()), (0, 0));
    assert_eq!(opaque.chunk().await.unwrap(), None);
}
