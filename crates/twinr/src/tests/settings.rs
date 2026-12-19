use super::chromium_session;
use super::navigation::route;
use super::server::Server;
use crate::{Error, Limiter};

#[tokio::test]
async fn a_request_locale_replaces_the_sessions_for_that_request_only() {
    let server = Server::start(route).await;
    let session = chromium_session(server.roots.clone())
        .locale("de-DE")
        .build()
        .unwrap();
    let french = session.get(&server.url("/echo")).locale("fr-FR").send();
    assert_eq!(french.await.unwrap().text(), "fr-FR,fr;q=0.9 -");
    let german = session.get(&server.url("/echo")).send().await.unwrap();
    assert_eq!(german.text(), "de-DE,de;q=0.9 -");
    let invalid = session.get(&server.url("/echo")).locale("1").send().await;
    assert!(
        matches!(invalid, Err(Error::InvalidLocale(_))),
        "{invalid:?}"
    );
}

#[tokio::test]
async fn a_request_lane_holds_it_in_that_lane_of_the_sessions_limiter() {
    let server = Server::start(route).await;
    let limiter = Limiter::new();
    let session = chromium_session(server.roots.clone())
        .limiter(&limiter, "exit-1")
        .build()
        .unwrap();
    session.get(&server.url("/echo")).send().await.unwrap();
    let laned = session.get(&server.url("/echo")).lane("exit-2").send();
    laned.await.unwrap();
    assert!(limiter.snapshot("localhost", "exit-1").is_some());
    assert!(limiter.snapshot("localhost", "exit-2").is_some());
    let unlimited = chromium_session(server.roots.clone()).build().unwrap();
    let refused = unlimited
        .get(&server.url("/echo"))
        .lane("exit-2")
        .send()
        .await;
    assert!(matches!(refused, Err(Error::Conflict(_))), "{refused:?}");
}
