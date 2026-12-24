use super::server::{Proxy, Quirk, Reply, Server};
use crate::{Browser, Os, PrivateAddresses, Session};

/// A server that ends each connection after one response, so every request dials.
async fn hanging_up() -> Server {
    Server::start_with(Quirk::GoAway, |_| Reply::ok("ok")).await
}

async fn visit(session: &Session, server: &Server) {
    session.get(&server.url("/")).send().await.unwrap();
}

#[tokio::test]
async fn a_session_and_its_forks_resume_and_another_session_does_not() {
    let server = hanging_up().await;
    let (one, other) = (server.session(), server.session());
    for session in [&one, &one, &one.fork(), &other, &other] {
        visit(session, &server).await;
    }
    assert_eq!(server.resumed(), [false, true, true, false, true]);
}

#[tokio::test]
async fn a_ticket_earned_through_one_proxy_is_not_shown_through_another() {
    let server = hanging_up().await;
    let proxy = Proxy::start(server.port, None).await;
    let via = |user: &str| format!("http://{user}:secret@127.0.0.1:{}", proxy.port);
    let session = server.session();
    let url = server.url("/");
    for user in ["alice", "alice", "bob", "alice", "bob"] {
        session.get(&url).proxy(via(user)).send().await.unwrap();
    }
    visit(&session, &server).await;
    let resumed = [false, true, false, true, true, false];
    assert_eq!(server.resumed(), resumed);
}

#[tokio::test]
async fn personas_without_a_captured_resumption_never_resume() {
    let server = hanging_up().await;
    for (browser, os) in [(Browser::Firefox, Os::Linux), (Browser::Safari, Os::MacOs)] {
        let session = Session::builder()
            .browser(browser)
            .os(os)
            .roots(server.roots.clone())
            .private_addresses(PrivateAddresses::Allow)
            .build()
            .unwrap();
        visit(&session, &server).await;
        visit(&session, &server).await;
    }
    assert_eq!(server.resumed(), [false; 4]);
}
