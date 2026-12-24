use std::time::Duration;

use super::peer::{DEFLATE, Peer, accept, frame};
use super::{PAGE, failure, session};
use crate::tests::addresses::PUBLIC_LITERAL;
use crate::tests::chromium_session;
use crate::tests::server::{Proxy, Quirk, Reply, Server};
use crate::{Browser, Error, Os, Roots, Session, SessionBuilder, WebSocketError};

fn chrome() -> SessionBuilder {
    Session::builder().browser(Browser::Chrome).os(Os::Linux)
}

#[tokio::test]
async fn an_answer_chrome_refuses_opens_nothing() {
    let good = "Upgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n";
    let extension = |value: &str| format!("{good}Sec-WebSocket-Extensions: {value}\r\n");
    let bits = |bits: &str| extension(&format!("permessage-deflate; client_max_window_bits{bits}"));
    let reset = "server_no_context_takeover";
    for (fields, opens) in [
        (good.replace("Upgrade: websocket\r\n", ""), false),
        (good.replace("websocket", "h2c"), false),
        (good.replace("Connection: Upgrade\r\n", ""), false),
        (good.replace("{accept}", "dGhlIHNhbXBsZSBub25jZQ=="), false),
        (
            good.replace("Sec-WebSocket-Accept: {accept}\r\n", ""),
            false,
        ),
        (format!("{good}Sec-WebSocket-Accept: {{accept}}\r\n"), false),
        (format!("{good}Sec-WebSocket-Protocol: nope\r\n"), false),
        (extension("x-foo"), false),
        (extension("PERMESSAGE-DEFLATE"), false),
        (extension("permessage-deflate, permessage-deflate"), false),
        (extension(&format!("permessage-deflate; {reset}=1")), false),
        (
            extension(&format!("permessage-deflate; {reset}; {reset}")),
            false,
        ),
        (bits(""), false),
        (bits("=16"), false),
        (bits("=09"), false),
        (bits("=\"12\""), true),
        (
            extension("permessage-deflate; server_max_window_bits=8"),
            true,
        ),
    ] {
        let answer = format!("HTTP/1.1 101 Switching Protocols\r\n{fields}\r\n");
        let peer = Peer::answering(move |key| answer.replace("{accept}", &accept(key))).await;
        let opened = session().websocket(&peer.url(), PAGE).connect().await;
        let refused = matches!(opened, Err(Error::WebSocket(WebSocketError::Handshake(_))));
        assert_eq!((opened.is_ok(), refused), (opens, !opens), "{fields}");
    }
}

#[tokio::test]
async fn subprotocols_are_asked_for_and_one_must_be_chosen() {
    let peer = Peer::start("Sec-WebSocket-Protocol: v2\r\n", "").await;
    let asked = session().websocket(&peer.url(), PAGE);
    let socket = asked.protocols(["v1", "v2"]).connect().await.unwrap();
    assert_eq!(socket.protocol(), Some("v2"));
    let sent = "Sec-WebSocket-Protocol: v1, v2\r\n\r\n";
    assert!(peer.head().ends_with(sent));
    let silent = Peer::start("", "").await;
    let unanswered = session().websocket(&silent.url(), PAGE).protocols(["v1"]);
    let unchosen = failure(unanswered.connect().await);
    assert!(matches!(unchosen, WebSocketError::Handshake(_)));
    for protocols in [vec!["a b"], vec![""], vec!["a", "a"]] {
        let invalid = session().websocket("ws://localhost/", PAGE);
        let refused = failure(invalid.protocols(protocols).connect().await);
        assert!(matches!(refused, WebSocketError::InvalidProtocol(_)));
    }
}

#[tokio::test]
async fn cookies_go_and_come_and_a_refusal_keeps_its_status() {
    let answer = "HTTP/1.1 302 Found\r\nLocation: /elsewhere\r\nSet-Cookie: seen=1\r\n\r\n";
    let session = session();
    let refusing = Peer::answering(|_| answer.to_owned()).await;
    let refused = session.websocket(&refusing.url(), PAGE).connect().await;
    assert!(matches!(failure(refused), WebSocketError::Refused(302)));
    let peer = Peer::start("Set-Cookie: open=1\r\n", "").await;
    let opened = session.websocket(&peer.url(), PAGE).connect().await;
    opened.unwrap();
    assert!(peer.head().contains("\r\nCookie: seen=1\r\n"));
    assert_eq!(session.export_cookies().len(), 2);
    let set = "Set-Cookie: plain=1\r\nSet-Cookie: lax=1; SameSite=Lax\r\n";
    let other = Peer::start(set, "").await;
    let cross_site = session.websocket(&other.url(), "http://example.com/page");
    cross_site.connect().await.unwrap();
    assert_eq!(session.export_cookies().len(), 2);
    assert!(!other.head().contains("Cookie"), "{}", other.head());
    let origin = "\r\nOrigin: http://example.com\r\n";
    assert!(other.head().contains(origin));
}

#[tokio::test]
async fn a_private_address_is_refused_directly_and_through_a_proxy() {
    let peer = Peer::start("", "").await;
    let proxy = Proxy::start(peer.port, None).await;
    let direct = chrome().build().unwrap();
    let proxied = chrome().proxy(proxy.url()).build().unwrap();
    for host in ["localhost", "127.0.0.1", "169.254.169.254", "[::1]"] {
        let url = format!("ws://{host}:{}/", peer.port);
        let refused = [
            direct.websocket(&url, PAGE).connect().await,
            proxied.websocket(&url, PAGE).connect().await,
        ];
        let private = |opened: &_| matches!(opened, Err(Error::PrivateAddress { .. }));
        assert!(refused.iter().all(private), "{host}: {refused:?}");
    }
    assert_eq!(proxy.connects(), [""; 0]);
}

#[tokio::test]
async fn through_a_proxy_a_public_host_is_tunnelled_and_compresses() {
    let hello = [0xca, 0x48, 0xcd, 0xc9, 0xc9, 0x07, 0x00];
    let peer = Peer::start(DEFLATE, frame(0xc1, &hello)).await;
    let proxy = Proxy::start(peer.port, Some("dTpw")).await;
    let session = chrome().proxy(proxy.url().replace("//", "//u:p@"));
    let session = session.build().unwrap();
    let url = format!("ws://{PUBLIC_LITERAL}:8080/live#fragment");
    let socket = session.websocket(&url, "http://example.com/").connect();
    let mut socket = socket.await.unwrap();
    assert_eq!(socket.receive().await.unwrap(), Some("hello".into()));
    let connect = format!("CONNECT {PUBLIC_LITERAL}:8080 HTTP/1.1");
    assert_eq!(proxy.connects(), [connect]);
    let asked = format!("GET /live HTTP/1.1\r\nHost: {PUBLIC_LITERAL}:8080\r\n");
    assert!(peer.head().starts_with(&asked));
}

#[tokio::test]
async fn over_tls_http1_alone_is_offered_and_a_relative_url_follows_its_page() {
    let server = Server::start_with(Quirk::Http1, |_| Reply::status(403)).await;
    let session = server.chrome().build().unwrap();
    let relative = session.websocket("/live", &server.url("/page")).connect();
    let refused = failure(relative.await);
    assert!(matches!(refused, WebSocketError::Refused(403)));
    assert_eq!(server.seen()[0].path, "/live");
    let h2_alone = Server::start(|_| Reply::ok("")).await;
    let other = h2_alone.chrome().build().unwrap();
    let page = h2_alone.url("/");
    let answered = failure(other.websocket("/live", &page).connect().await);
    assert!(matches!(answered, WebSocketError::Refused(200)));
    assert_eq!(h2_alone.seen()[0].header("upgrade"), "websocket");
}

#[tokio::test]
async fn what_a_page_could_not_open_is_refused_before_dialing() {
    let session = session();
    let open = |url, page| session.websocket(url, page).connect();
    let mixed = open("ws://example.com/", "https://example.com/").await;
    assert!(matches!(failure(mixed), WebSocketError::MixedContent));
    for (url, page) in [
        ("ftp://example.com/", PAGE),
        ("wss://example.com/", "example.com"),
    ] {
        let invalid = open(url, page).await;
        assert!(matches!(invalid, Err(Error::InvalidUrl(_))), "{invalid:?}");
    }
    let firefox = Session::builder().browser(Browser::Firefox).os(Os::Linux);
    let firefox = firefox.build().unwrap();
    let uncaptured = firefox.websocket("wss://example.com/", "https://example.com/");
    let uncaptured = uncaptured.connect().await;
    assert!(
        matches!(uncaptured, Err(Error::Http1 { .. })),
        "{uncaptured:?}"
    );
}

#[tokio::test]
async fn a_server_that_never_answers_the_handshake_times_out() {
    let peer = Peer::answering(|_| String::new()).await;
    let session = chromium_session(Roots::Chrome).timeout(Duration::from_millis(200));
    let session = session.build().unwrap();
    let silent = session.websocket(&peer.url(), PAGE).connect().await;
    assert!(matches!(silent, Err(Error::Timeout)), "{silent:?}");
}
