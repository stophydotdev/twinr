use super::failure;
use super::peer::Peer;
use crate::tests::server::{Reply, Server};
use crate::{Error, Session, Tab, Url, WebSocketError};

const COOKIES: &str = "Set-Cookie: lax=1; SameSite=Lax\r\n\
    Set-Cookie: none=1; SameSite=None; Secure\r\n\
    Set-Cookie: own=1; SameSite=None; Secure; Partitioned\r\n";

async fn chrome() -> Session {
    let server = Server::start(|_| Reply::ok("")).await;
    server.chrome().build().unwrap()
}

fn on(session: &Session, page: &str) -> Tab {
    let tab = session.tab();
    tab.set_page(Some(Url::parse(page).unwrap()));
    tab
}

/// The cookies a socket from `tab` sends, to a server that sets [`COOKIES`].
async fn sent(tab: &Tab) -> String {
    let peer = Peer::start(COOKIES, "").await;
    tab.websocket(&peer.url()).connect().await.unwrap();
    let head = peer.head();
    let cookie = head.split("\r\nCookie: ").nth(1);
    let cookie = cookie.and_then(|rest| rest.split("\r\n").next());
    cookie.unwrap_or("-").to_owned()
}

#[tokio::test]
async fn a_frames_socket_has_the_cookies_of_a_page_inside_another() {
    let session = chrome().await;
    let local = "http://localhost/page";
    let frame = on(&session, "http://example.com/").frame().unwrap();
    frame.set_page(Some(Url::parse(local).unwrap()));
    assert_eq!(sent(&frame).await, "-");
    assert_eq!(session.export_cookies().len(), 2, "no lax one");
    let own = on(&session, local);
    assert_eq!(sent(&own).await, "none=1");
    assert_eq!(sent(&own).await, "none=1; lax=1; own=1");
    assert_eq!(sent(&frame).await, "none=1; own=1");
    let bare = session.websocket("ws://localhost/", local);
    assert_eq!(
        format!("{bare:?}"),
        format!("{:?}", own.websocket("ws://localhost/"))
    );
}

#[tokio::test]
async fn a_tabs_socket_resolves_against_its_page_and_needs_one() {
    let session = chrome().await;
    let peer = Peer::start("", "").await;
    let page = format!("http://localhost:{}/chat/room", peer.port);
    let tab = on(&session, &page);
    tab.websocket("live").connect().await.unwrap();
    let head = peer.head();
    assert!(head.starts_with("GET /chat/live HTTP/1.1\r\n"), "{head}");
    let origin = format!("\r\nOrigin: http://localhost:{}\r\n", peer.port);
    assert!(head.contains(&origin), "{head}");
    let none = session.tab().websocket("ws://localhost/").connect().await;
    assert!(matches!(none, Err(Error::NoPage)));
}

#[tokio::test]
async fn a_plain_frame_in_an_https_page_opens_no_plain_socket() {
    let session = chrome().await;
    let frame = on(&session, "https://example.com/").frame().unwrap();
    frame.set_page(Some(Url::parse("http://localhost/").unwrap()));
    let mixed = frame.websocket("ws://example.com/").connect().await;
    assert!(matches!(failure(mixed), WebSocketError::MixedContent));
}
