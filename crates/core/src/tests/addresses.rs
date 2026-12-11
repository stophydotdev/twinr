use std::sync::{Arc, Mutex};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

use super::chromium;
use super::server::{Reply, Server};
use crate::{Error, Session};

pub(super) const PUBLIC_LITERAL: &str = "1.1.1.1";

fn blocking(server: &Server) -> crate::SessionBuilder {
    Session::builder()
        .persona(chromium())
        .roots(server.roots.clone())
}

pub(super) fn refused(
    result: &Result<crate::Response, Error>,
    expected_host: &str,
    expected_via: Option<&str>,
) {
    let via = expected_via.map(str::to_owned);
    assert!(
        matches!(result, Err(Error::PrivateAddress { host, via: sent }) if host == expected_host && *sent == via),
        "{result:?}"
    );
}

async fn proxy_to(port: u16) -> (u16, Arc<Mutex<Vec<String>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_port = listener.local_addr().unwrap().port();
    let heads = Arc::new(Mutex::new(Vec::new()));
    let seen = Arc::clone(&heads);
    tokio::spawn(async move {
        loop {
            let (client, _) = listener.accept().await.unwrap();
            tokio::spawn(tunnel(client, port, Arc::clone(&seen)));
        }
    });
    (proxy_port, heads)
}

async fn tunnel(mut client: TcpStream, port: u16, seen: Arc<Mutex<Vec<String>>>) {
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        head.push(client.read_u8().await.unwrap());
    }
    let head = String::from_utf8(head).unwrap();
    let request_line = head.lines().next().unwrap().to_owned();
    seen.lock().unwrap().push(request_line);
    let mut upstream = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let established = b"HTTP/1.1 200 Connection established\r\n\r\n";
    client.write_all(established).await.unwrap();
    tokio::io::copy_bidirectional(&mut client, &mut upstream)
        .await
        .ok();
}

#[tokio::test]
async fn private_literals_and_hosts_that_resolve_to_loopback_are_refused_before_dialing() {
    let server = Server::start(|_| Reply::ok("private")).await;
    let session = blocking(&server).build().unwrap();
    let port = server.port;
    for (url, host) in [
        (format!("https://127.0.0.1:{port}/"), "127.0.0.1"),
        (format!("https://[::1]:{port}/"), "::1"),
        (
            format!("https://[::ffff:127.0.0.1]:{port}/"),
            "::ffff:127.0.0.1",
        ),
        (format!("https://localhost:{port}/"), "localhost"),
        (
            "https://169.254.169.254/latest/meta-data/".to_owned(),
            "169.254.169.254",
        ),
        ("https://10.0.0.1/".to_owned(), "10.0.0.1"),
    ] {
        refused(&session.get(&url).send().await, host, None);
    }
    assert_eq!(server.connections(), 0);
}

#[tokio::test]
async fn a_public_page_that_redirects_to_a_private_one_is_refused_with_its_url() {
    let server =
        Server::start(|_| Reply::status(302).with("location", "https://localhost/admin")).await;
    let (proxy_port, connects) = proxy_to(server.port).await;
    let session = blocking(&server)
        .proxy(format!("http://127.0.0.1:{proxy_port}"))
        .build()
        .unwrap();
    let public = format!(
        "https://{PUBLIC_LITERAL}:{}/?token=secret#part",
        server.port
    );
    let origin = format!("https://{PUBLIC_LITERAL}:{}", server.port);
    let result = session.get(&public).send().await;
    refused(&result, "localhost", Some(&origin));
    let shown = result.map(|_| ()).unwrap_err();
    let printed = format!("{shown} {shown:?}");
    assert!(
        !printed.contains("secret") && !printed.contains("part"),
        "{printed}"
    );
    let authority = format!("{PUBLIC_LITERAL}:{}", server.port);
    let only_the_public_hop = [format!("CONNECT {authority} HTTP/1.1")];
    assert_eq!(*connects.lock().unwrap(), only_the_public_hop);
    assert_eq!(server.seen().len(), 1);
}

#[tokio::test]
async fn through_a_proxy_private_hosts_are_refused_before_connect() {
    let server = Server::start(|_| Reply::ok("private")).await;
    let (proxy_port, connects) = proxy_to(server.port).await;
    let proxied = || blocking(&server).proxy(format!("http://127.0.0.1:{proxy_port}"));
    let session = proxied().build().unwrap();
    refused(
        &session.get(&server.url("/")).send().await,
        "localhost",
        None,
    );
    let literal = format!("https://[::ffff:10.0.0.1]:{}/", server.port);
    refused(&session.get(&literal).send().await, "::ffff:10.0.0.1", None);
    assert!(connects.lock().unwrap().is_empty());

    let allowed = proxied()
        .private_addresses(crate::PrivateAddresses::Allow)
        .build()
        .unwrap();
    let page = allowed.get(&server.url("/")).send().await.unwrap();
    assert_eq!(page.text(), "private");
}

mod protocols;
