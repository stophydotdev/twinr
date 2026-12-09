//! Connection reuse, reconnecting, HTTP/1.1 refusal and the `CONNECT` proxy, end to end.

use std::sync::{Arc, Mutex};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

use super::chromium_session;
use super::server::{H2, HTTP11, Options, Reply, Server};
use crate::Error;

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn fifty_concurrent_gets_share_one_connection() {
    let server = Server::start(|seen| Reply::ok(seen.path)).await;
    let session = chromium_session(server.roots.clone()).build().unwrap();
    let gets: Vec<_> = (0..50)
        .map(|index| {
            let request = session.get(&server.url(&format!("/{index}")));
            tokio::spawn(request.send())
        })
        .collect();
    for (index, get) in gets.into_iter().enumerate() {
        let page = get.await.unwrap().unwrap();
        assert_eq!(page.text(), format!("/{index}"));
    }
    assert_eq!(server.connections(), 1);
}

#[tokio::test]
async fn a_closed_connection_is_replaced() {
    let options = Options {
        alpn: H2,
        requests_per_connection: Some(1),
    };
    let server = Server::start_with(options, |_| Reply::ok("ok")).await;
    let session = chromium_session(server.roots.clone()).build().unwrap();
    for _ in 0..3 {
        let page = session.get(&server.url("/")).send().await.unwrap();
        assert_eq!(page.status, 200);
    }
    assert_eq!(server.connections(), 3);
}

#[tokio::test]
async fn a_server_that_picks_http1_is_a_typed_error() {
    let options = Options {
        alpn: HTTP11,
        requests_per_connection: None,
    };
    let server = Server::start_with(options, |_| Reply::ok("never")).await;
    let session = chromium_session(server.roots.clone()).build().unwrap();
    let refused = session.get(&server.url("/")).send().await;
    let expected = format!("localhost:{}", server.port);
    assert!(
        matches!(&refused, Err(Error::Http1 { origin }) if *origin == expected),
        "{refused:?}"
    );
}

/// A `CONNECT` proxy that records each request head and tunnels when the credentials match.
async fn proxy(credentials: &'static str) -> (u16, Arc<Mutex<Vec<String>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let heads = Arc::new(Mutex::new(Vec::new()));
    let seen = Arc::clone(&heads);
    tokio::spawn(async move {
        loop {
            let (client, _) = listener.accept().await.unwrap();
            tokio::spawn(tunnel(client, credentials, Arc::clone(&seen)));
        }
    });
    (port, heads)
}

async fn tunnel(mut client: TcpStream, credentials: &str, heads: Arc<Mutex<Vec<String>>>) {
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        head.push(client.read_u8().await.unwrap());
    }
    let head = String::from_utf8(head).unwrap();
    heads.lock().unwrap().push(head.clone());
    if !head.contains(&format!("Proxy-Authorization: Basic {credentials}\r\n")) {
        let refusal = b"HTTP/1.1 407 Proxy Authentication Required\r\n\r\n";
        client.write_all(refusal).await.unwrap();
        return;
    }
    let target = head.split(' ').nth(1).unwrap().to_owned();
    let mut upstream = TcpStream::connect(target).await.unwrap();
    client
        .write_all(b"HTTP/1.1 200 Connection established\r\n\r\n")
        .await
        .unwrap();
    tokio::io::copy_bidirectional(&mut client, &mut upstream)
        .await
        .ok();
}

#[tokio::test]
async fn connections_tunnel_through_an_authenticating_proxy() {
    let server = Server::start(|_| Reply::ok("through")).await;
    let (port, heads) = proxy("dXNlcjpwQHNz").await;
    let session = chromium_session(server.roots.clone())
        .proxy(format!("http://user:p%40ss@127.0.0.1:{port}"))
        .build()
        .unwrap();
    let page = session.get(&server.url("/")).send().await.unwrap();
    assert_eq!(page.text(), "through");
    let authority = format!("localhost:{}", server.port);
    let agent = session.persona().navigation_header("user-agent").unwrap();
    assert_eq!(
        heads.lock().unwrap().first().unwrap(),
        &format!(
            "CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\nProxy-Connection: keep-alive\r\n\
             User-Agent: {agent}\r\nProxy-Authorization: Basic dXNlcjpwQHNz\r\n\r\n"
        )
    );

    let wrong = chromium_session(server.roots.clone())
        .proxy(format!("http://user:nope@127.0.0.1:{port}"))
        .build()
        .unwrap();
    let refused = wrong.get(&server.url("/")).send().await;
    assert!(
        matches!(&refused, Err(Error::ProxyRefused(status)) if status.contains(" 407 ")),
        "{refused:?}"
    );
}
