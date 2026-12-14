use bytes::Bytes;

use super::super::addresses::PUBLIC_LITERAL;
use super::super::server::{Proxy, Quirk, Reply, Server};
use super::{bounded, gather, public_only};
use crate::{Browser, Error, Os, PrivateAddresses, Protocol, Session};

const MIB: usize = 1024 * 1024;

fn newest_chrome(server: &Server) -> Session {
    let builder = Session::builder().browser(Browser::Chrome).os(Os::Linux);
    let builder = builder
        .roots(server.roots.clone())
        .private_addresses(PrivateAddresses::Allow);
    builder.build().unwrap()
}

/// Reads `url` three times in turn, as one session does, and checks each came over HTTP/1.1.
async fn reads_in_turn(quirk: Quirk) {
    let server = Server::start_with(quirk, |_| Reply::ok("old server")).await;
    let session = newest_chrome(&server);
    for _ in 0..3 {
        let page = bounded(session.get(&server.url("/")).send()).await.unwrap();
        assert_eq!(page.text(), "old server");
        assert_eq!(page.attempts[0].protocol, Some(Protocol::Http1));
    }
    assert_eq!(server.connections(), 1, "kept alive");
}

async fn body_of(session: Session, url: String) -> Result<Bytes, Error> {
    session.get(&url).send().await.map(|page| page.body)
}

#[tokio::test]
async fn the_newest_chrome_reads_http1_only_and_plain_http_servers() {
    reads_in_turn(Quirk::Http1).await;
    reads_in_turn(Quirk::Plain).await;
}

#[tokio::test]
async fn a_server_that_sends_goaway_after_each_stream_never_fails_a_request() {
    let server = Server::start_with(Quirk::GoAway, |_| Reply::ok("drained")).await;
    let session = server.session();
    for _ in 0..10 {
        let page = bounded(session.get(&server.url("/")).send()).await;
        assert_eq!(page.unwrap().text(), "drained");
    }
    let at_once = (0..20).map(|_| body_of(session.clone(), server.url("/")));
    for body in bounded(gather(at_once)).await {
        assert_eq!(body.unwrap().as_ref(), b"drained");
    }
}

async fn large_bodies_over(quirk: Quirk) {
    let body: Vec<u8> = (0..16 * MIB)
        .map(|at| u8::try_from(at % 251).unwrap())
        .collect();
    let expected = body.clone();
    let server = Server::start_with(quirk, move |_| Reply::ok(body.clone())).await;
    let session = server.chrome().max_body_size(32 * MIB).build().unwrap();
    let at_once = (0..4).map(|_| body_of(session.clone(), server.url("/")));
    for arrived in bounded(gather(at_once)).await {
        assert!(arrived.unwrap() == expected.as_slice());
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn large_bodies_arrive_whole_through_flow_control_on_both_protocols() {
    large_bodies_over(Quirk::None).await;
    large_bodies_over(Quirk::Http1).await;
}

#[tokio::test]
async fn a_cross_origin_redirect_lands_on_the_other_origin_and_reports_each_hop() {
    let target =
        Server::start(|seen| Reply::ok(format!("landed {}", seen.header("referer")))).await;
    let next = target.url("/landing");
    let first = Server::start(move |seen| match seen.path.as_str() {
        "/loop" => Reply::status(302).with("location", "/loop"),
        _ => Reply::status(301).with("location", next.clone()),
    })
    .await;
    let session = first.session();
    let page = bounded(session.get(&first.url("/start")).send())
        .await
        .unwrap();
    assert_eq!(page.url.as_str(), target.url("/landing"));
    assert_eq!(page.attempts.len(), 2);
    assert_eq!(page.attempts[0].result.as_ref().ok(), Some(&301));
    assert_eq!(
        page.text(),
        "landed -",
        "a typed navigation has no referrer to carry"
    );
    let limited = first.chrome().max_redirects(20).build().unwrap();
    let looped = bounded(limited.get(&first.url("/loop")).send()).await;
    assert!(
        matches!(looped, Err(Error::TooManyRedirects(20))),
        "{looped:?}"
    );
}

#[tokio::test]
async fn a_name_that_does_not_resolve_fails_before_anything_is_dialed() {
    let session = Session::builder()
        .browser(Browser::Chrome)
        .os(Os::Linux)
        .build()
        .unwrap();
    let missing = bounded(session.get("https://no-such-host.invalid/").send()).await;
    assert!(matches!(missing, Err(Error::Io(_))), "{missing:?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn hundreds_of_sessions_through_one_exit_read_every_page() {
    let server = Server::start(|_| Reply::ok(vec![b'x'; 8 * 1024])).await;
    let proxy = Proxy::start(server.port, None).await;
    let url = format!("https://{PUBLIC_LITERAL}:{}/", server.port);
    let sessions: Vec<Session> = (0..256)
        .map(|at| format!("http://acct-session-{at}:pw@127.0.0.1:{}", proxy.port))
        .map(|login| public_only(&server).proxy(login).build().unwrap())
        .collect();
    let at_once = sessions
        .iter()
        .flat_map(|session| [session; 4])
        .map(|session| body_of(session.clone(), url.clone()));
    let bodies = bounded(gather(at_once)).await;
    assert_eq!(bodies.len(), 1024);
    assert!(
        bodies
            .iter()
            .all(|body| body.as_ref().is_ok_and(|body| body.len() == 8 * 1024))
    );
    assert_eq!(proxy.connects().len(), 256, "one tunnel per session");
}
