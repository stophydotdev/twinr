use twinr_h2::Field;

use super::{Log, reply};
use crate::tests::server::{Reply, Server};
use crate::{Decision, Error, Fulfillment, Load, NetworkRequest, RequestKind, Url};

pub(super) fn answer(status: u16, headers: &[(&'static str, &str)]) -> Decision {
    let field = |(name, value): &(&'static str, &str)| Field::new(*name, (*value).to_owned());
    Decision::Fulfill(Fulfillment {
        status,
        headers: headers.iter().map(field).collect(),
        body: "made up".into(),
    })
}

async fn decided(request: NetworkRequest) -> Decision {
    tokio::task::yield_now().await;
    match (request.kind, request.url.path()) {
        (RequestKind::Load(Load::Image), _) | (_, "/blocked") => Decision::Block,
        (_, "/away") => answer(302, &[("Location", "/given")]),
        (_, "/given") => answer(
            201,
            &[
                ("Set-Cookie", "given=1"),
                ("Content-Encoding", "gzip"),
                ("X-Own", "1"),
            ],
        ),
        (_, "/shared") => answer(200, &[("access-control-allow-origin", "*"), ("x-own", "1")]),
        _ => Decision::Continue,
    }
}

#[tokio::test]
async fn a_request_is_blocked_answered_or_let_through() {
    let server = Server::start(reply).await;
    let log = Log::default();
    let session = log.on(&server.chrome().cache(1 << 20).build().unwrap());
    let session = session.intercept(decided);
    let given = session.get(&server.url("/away")).send().await.unwrap();
    assert_eq!((given.status, given.text()), (201, "made up".into()));
    assert_eq!(given.url.path(), "/given");
    assert_eq!(given.header("content-encoding"), None);
    assert_eq!(given.attempts[1].protocol, None);
    assert_eq!(session.export_cookies()[0].name, "given");
    let expected = [
        "0 Page GET /away",
        "0 302 None",
        "0 Page GET /given",
        "0 201 None",
        "0 finished",
    ];
    assert_eq!(log.lines(), expected);
    let blocked = session.get(&server.url("/blocked")).stream().await;
    assert!(matches!(blocked, Err(Error::Blocked)));
    assert_eq!(log.lines().len(), 2);
    let tab = session.tab();
    tab.open(&server.url("/page")).await.unwrap();
    let image = tab.load(Load::Image, "/logo.png").send().await;
    assert!(matches!(image, Err(Error::Blocked)));
    let paths: Vec<String> = server.seen().iter().map(|seen| seen.path.clone()).collect();
    assert_eq!(paths, ["/page"]);
    assert_eq!(session.cache_entries(), []);
}

#[tokio::test]
async fn a_made_up_answer_is_held_to_cors_and_needs_no_preflight() {
    let server = Server::start(reply).await;
    let session = server.session().intercept(decided);
    let tab = session.tab();
    tab.set_page(Some(Url::parse("https://h1.test/").unwrap()));
    let fetch = |path| tab.fetch("PUT", &server.url(path)).send();
    let shared = fetch("/shared").await.unwrap();
    assert_eq!(
        (shared.text().as_ref(), shared.header("x-own")),
        ("made up", None)
    );
    let refused = fetch("/given").await;
    assert!(matches!(refused, Err(Error::Cors { .. })), "{refused:?}");
    assert_eq!(session.export_cookies(), []);
    assert_eq!(server.connections(), 0);
}

#[tokio::test]
async fn a_restarted_navigation_is_decided_again_from_its_first_hop() {
    let server = Server::start(|_| {
        Reply::ok("real")
            .with("accept-ch", "sec-ch-ua-arch")
            .with("critical-ch", "sec-ch-ua-arch")
    })
    .await;
    let session = server.chrome().build().unwrap();
    let session = session.intercept(async |request| match request.url.path() {
        "/start" => answer(302, &[("location", "/real")]),
        _ => Decision::Continue,
    });
    let page = session.get(&server.url("/start")).send().await.unwrap();
    assert_eq!(page.text(), "real");
    let paths: Vec<String> = server.seen().iter().map(|seen| seen.path.clone()).collect();
    assert_eq!(paths, ["/real", "/real"]);
}
