use std::time::Duration;

use bytes::Bytes;

use super::PAGE;
use super::peer::{Peer, frame};
use crate::tests::connections::bounded;
use crate::tests::server::{Quirk, Reply, Server, TlsProxy};

#[tokio::test]
async fn one_opens_through_an_https_proxy_of_either_kind() {
    for quirk in [Quirk::None, Quirk::Http1] {
        let peer = Peer::start("", frame(0x81, b"hello")).await;
        let proxy = TlsProxy::start(peer.port, quirk, None).await;
        let roots = Server::start(|_| Reply::ok("")).await.roots;
        let session = crate::tests::chromium_session(roots).proxy(proxy.url());
        let session = session.build().unwrap();
        let socket = session.websocket(&peer.url(), PAGE).connect();
        let mut socket = bounded(socket).await.unwrap();
        assert_eq!(
            bounded(socket.receive()).await.unwrap(),
            Some("hello".into())
        );
        socket.send(vec![7; 100_000]).await.unwrap();
        assert_eq!(proxy.heads().len(), 1);
        drop(socket);
        let sent = tokio::time::timeout(Duration::from_secs(5), peer.frames());
        let sent = sent.await.unwrap();
        assert_eq!(sent.first().unwrap().payload, vec![7; 100_000]);
    }
}

/// The page's HTTP/2 connection is itself in a tunnel, and the WebSocket is a stream of it.
#[tokio::test]
async fn one_on_the_pages_http2_connection_shares_its_tunnel() {
    let server = Server::start_with(Quirk::Tunnels, |_| Reply::ok("page")).await;
    let proxy = TlsProxy::start(server.port, Quirk::None, None).await;
    let session = server.chrome().proxy(proxy.url()).build().unwrap();
    let page = server.url("/");
    bounded(session.get(&page).send()).await.unwrap();
    let url = page.replace("https", "wss");
    let socket = session.websocket(&url, &page).connect();
    let answering = async {
        let (_, mut respond) = server.connect().await;
        let mut send = respond
            .send_response(http::Response::new(()), false)
            .unwrap();
        send.send_data(Bytes::from(frame(0x81, b"hello")), false)
            .unwrap();
        send
    };
    let (socket, _send) = bounded(async { tokio::join!(socket, answering) }).await;
    assert_eq!(
        bounded(socket.unwrap().receive()).await.unwrap(),
        Some("hello".into())
    );
    assert_eq!((proxy.heads().len(), server.connections()), (1, 1));
}
