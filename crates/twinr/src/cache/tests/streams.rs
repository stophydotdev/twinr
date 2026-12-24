use super::{get, paths, served};
use crate::tests::server::{Quirk, Reply, Seen, Server, Then};
use crate::tests::{PAGE, gzip};
use crate::{BodyBudget, Cached, ResponseStream, Session};

const MIB: usize = 1 << 20;

fn routes(seen: &Seen) -> Reply {
    let known = seen.header("if-none-match") == "\"v1\"";
    let fresh = |reply: Reply| reply.with("cache-control", "max-age=60");
    match seen.path.as_str() {
        "/gzip" => fresh(Reply::ok(gzip(PAGE))).with("content-encoding", "gzip"),
        "/large" => fresh(Reply::ok(vec![7; MIB])),
        "/checked" if known => Reply::status(304),
        "/checked" => Reply::ok(vec![7; MIB]).with("etag", "\"v1\""),
        "/no-store" => Reply::ok("secret").with("cache-control", "no-store"),
        "/stalls" => fresh(Reply::ok("half")).then(Then::Stall),
        _ => fresh(Reply::ok("")),
    }
}

async fn open(session: &Session, url: &str) -> ResponseStream {
    session.get(url).stream().await.unwrap()
}

async fn read(session: &Session, url: &str) -> (Vec<u8>, Option<Cached>) {
    let mut stream = open(session, url).await;
    let mut body = Vec::new();
    while let Some(chunk) = stream.chunk().await.unwrap() {
        body.extend_from_slice(&chunk);
    }
    (body, stream.cached)
}

async fn is_kept(session: &Session, url: &str, body: &[u8], cached: Cached) {
    assert_eq!(read(session, url).await, (body.to_vec(), None), "{url}");
    let again = get(session, url).await;
    assert_eq!(served(&again), (body, Some(cached)), "{url}");
    let streamed = read(session, url).await;
    assert_eq!(streamed, (body.to_vec(), Some(cached)), "{url}");
}

#[tokio::test]
async fn a_stream_read_to_its_end_is_kept_as_a_whole_response_is() {
    let large = vec![7; MIB];
    for quirk in [Quirk::None, Quirk::Http1] {
        let server = Server::start_with(quirk, routes).await;
        let session = server.chrome().cache(8 * MIB).build().unwrap();
        let url = |path| server.url(path);
        is_kept(&session, &url("/gzip"), PAGE, Cached::Fresh).await;
        is_kept(&session, &url("/large"), &large, Cached::Fresh).await;
        is_kept(&session, &url("/checked"), &large, Cached::Revalidated).await;
        is_kept(&session, &url("/empty"), b"", Cached::Fresh).await;
        let asked = [
            "/gzip", "/large", "/checked", "/checked", "/checked", "/empty",
        ];
        assert_eq!(paths(&server), asked);
    }
}

async fn leave_early(session: &Session, url: &str) {
    let mut stream = open(session, url).await;
    assert!(stream.chunk().await.unwrap().is_some());
}

#[tokio::test]
async fn a_stream_left_early_or_told_not_to_be_is_not_kept() {
    for quirk in [Quirk::None, Quirk::Http1] {
        let server = Server::start_with(quirk, routes).await;
        let session = server.chrome().cache(8 * MIB).build().unwrap();
        leave_early(&session, &server.url("/large")).await;
        leave_early(&session, &server.url("/stalls")).await;
        read(&session, &server.url("/no-store")).await;
        let large = get(&session, &server.url("/large")).await;
        assert_eq!((large.body.len(), large.cached), (MIB, None));
        assert_eq!(open(&session, &server.url("/stalls")).await.cached, None);
        let secret = get(&session, &server.url("/no-store")).await;
        assert_eq!(served(&secret), (&b"secret"[..], None));
    }
}

#[tokio::test]
async fn a_stream_the_cache_or_a_whole_response_has_no_room_for_is_read_but_not_kept() {
    let server = Server::start(routes).await;
    let url = server.url("/large");
    let small_cache = server.chrome().cache(MIB / 2);
    let small_body = server.chrome().cache(8 * MIB).max_body_size(MIB / 2);
    for builder in [small_cache, small_body] {
        let session = builder.build().unwrap();
        assert_eq!(read(&session, &url).await, (vec![7; MIB], None));
        assert_eq!(read(&session, &url).await, (vec![7; MIB], None));
    }
}

#[tokio::test]
async fn keeping_a_stream_never_takes_the_budget_from_reading_one() {
    let server = Server::start(routes).await;
    let url = server.url("/large");
    for (limit, cached) in [(MIB, None), (4 * MIB, Some(Cached::Fresh))] {
        let budget = BodyBudget::new(limit);
        let session = server.chrome().cache(8 * MIB).body_budget(&budget);
        let session = session.build().unwrap();
        read(&session, &url).await;
        assert_eq!(budget.available(), limit);
        assert_eq!(read(&session, &url).await, (vec![7; MIB], cached));
        assert_eq!(budget.available(), limit);
    }
}
