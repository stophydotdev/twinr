use super::{PUBLIC_LITERAL, proxy_to, refused};
use crate::PrivateAddresses;
use crate::tests::server::{Quirk, Reply, Server};

fn blocking_chrome(server: &Server) -> crate::SessionBuilder {
    server.chrome().private_addresses(PrivateAddresses::Block)
}

#[tokio::test]
async fn plain_http_to_a_private_literal_is_refused_before_dialing() {
    let server = Server::start_with(Quirk::Plain, |_| Reply::ok("private")).await;
    let session = blocking_chrome(&server).build().unwrap();
    for (url, host) in [
        (format!("http://127.0.0.1:{}/", server.port), "127.0.0.1"),
        (
            "http://169.254.169.254/latest/".to_owned(),
            "169.254.169.254",
        ),
        ("http://[::1]/".to_owned(), "::1"),
    ] {
        refused(&session.get(&url).send().await, host, None);
    }
    assert_eq!(server.connections(), 0);
}

#[tokio::test]
async fn plain_http_to_a_host_resolving_to_loopback_is_refused_and_allow_reaches_it() {
    let server = Server::start_with(Quirk::Plain, |_| Reply::ok("private")).await;
    let session = blocking_chrome(&server).build().unwrap();
    refused(
        &session.get(&server.url("/")).send().await,
        "localhost",
        None,
    );
    assert_eq!(server.connections(), 0);

    let allowed = server.chrome().build().unwrap();
    let page = allowed.get(&server.url("/")).send().await.unwrap();
    assert_eq!(page.text(), "private");
}

#[tokio::test]
async fn https_at_a_private_address_is_refused_though_the_server_would_choose_http1() {
    let server = Server::start_with(Quirk::Http1, |_| Reply::ok("private")).await;
    let session = blocking_chrome(&server).build().unwrap();
    refused(
        &session.get(&server.url("/")).send().await,
        "localhost",
        None,
    );
    let literal = format!("https://127.0.0.1:{}/", server.port);
    refused(&session.get(&literal).send().await, "127.0.0.1", None);
    assert_eq!(server.connections(), 0);

    let allowed = server.chrome().build().unwrap();
    let page = allowed.get(&server.url("/")).send().await.unwrap();
    assert_eq!(page.text(), "private");
}

/// Sends `scheme://1.1.1.1/` through a proxy that tunnels to `server`, whose every answer
/// redirects to `localhost`, and checks the redirect is refused with the public origin as `via`
/// and that only the public hop was tunnelled.
async fn public_page_redirecting_to_private(server: &Server, scheme: &str) {
    let (proxy_port, connects) = proxy_to(server.port).await;
    let session = blocking_chrome(server).proxy(format!("http://127.0.0.1:{proxy_port}"));
    let session = session.build().unwrap();
    let authority = format!("{PUBLIC_LITERAL}:{}", server.port);
    let result = session
        .get(&format!("{scheme}://{authority}/?token=secret"))
        .send()
        .await;
    refused(
        &result,
        "localhost",
        Some(&format!("{scheme}://{authority}")),
    );
    let only_the_public_hop = [format!("CONNECT {authority} HTTP/1.1")];
    assert_eq!(*connects.lock().unwrap(), only_the_public_hop);
    assert_eq!(server.seen().len(), 1);
}

#[tokio::test]
async fn a_public_plain_http_page_redirecting_to_private_https_is_refused_with_its_origin() {
    let location = "https://localhost/admin";
    let server = Server::start_with(Quirk::Plain, move |_| {
        Reply::status(302).with("location", location)
    })
    .await;
    public_page_redirecting_to_private(&server, "http").await;
}

#[tokio::test]
async fn a_public_https_page_redirecting_to_private_plain_http_is_refused_with_its_origin() {
    let location = "http://localhost/admin";
    let server = Server::start(move |_| Reply::status(302).with("location", location)).await;
    public_page_redirecting_to_private(&server, "https").await;
}
