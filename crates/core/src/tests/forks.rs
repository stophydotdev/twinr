use super::navigation::route;
use super::server::Server;

#[tokio::test]
async fn forks_send_only_their_own_cookies_over_shared_connections() {
    let server = Server::start(route).await;
    let echo = server.url("/echo");
    let parent = server.session();
    let (first, second) = (parent.fork(), parent.fork());
    first.get(&server.url("/set")).send().await.unwrap();
    second.get(&server.url("/login")).send().await.unwrap();
    let mut echoed = Vec::new();
    for session in [&first, &second, &parent] {
        let page = session.get(&echo).send().await.unwrap();
        echoed.push(page.text().into_owned());
    }
    assert_eq!(
        echoed,
        [
            "en-US,en;q=0.9 strict=1; lax=1",
            "en-US,en;q=0.9 session=abc",
            "en-US,en;q=0.9 -",
        ]
    );
    assert_eq!(server.connections(), 1);
}
