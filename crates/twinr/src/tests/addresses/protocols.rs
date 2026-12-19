use super::{PUBLIC_LITERAL, refused};
use crate::PrivateAddresses;
use crate::tests::server::{Proxy, Quirk, Reply, Server};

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
async fn http1_at_a_private_address_is_refused_before_dialing_and_allow_reaches_it() {
    for (quirk, scheme) in [(Quirk::Plain, "http"), (Quirk::Http1, "https")] {
        let server = Server::start_with(quirk, |_| Reply::ok("private")).await;
        let session = blocking_chrome(&server).build().unwrap();
        refused(
            &session.get(&server.url("/")).send().await,
            "localhost",
            None,
        );
        let literal = format!("{scheme}://127.0.0.1:{}/", server.port);
        refused(&session.get(&literal).send().await, "127.0.0.1", None);
        assert_eq!(server.connections(), 0, "{scheme}");

        let allowed = server.chrome().build().unwrap();
        let page = allowed.get(&server.url("/")).send().await.unwrap();
        assert_eq!(page.text(), "private", "{scheme}");
    }
}

#[tokio::test]
async fn a_public_page_redirecting_to_private_is_refused_with_only_its_origin() {
    for (quirk, scheme, location) in [
        (Quirk::None, "https", "https://localhost/admin"),
        (Quirk::Plain, "http", "https://localhost/admin"),
        (Quirk::None, "https", "http://localhost/admin"),
    ] {
        let redirect = move |_: &_| Reply::status(302).with("location", location);
        let server = Server::start_with(quirk, redirect).await;
        let proxy = Proxy::start(server.port, None).await;
        let session = blocking_chrome(&server).proxy(proxy.url());
        let session = session.build().unwrap();
        let authority = format!("{PUBLIC_LITERAL}:{}", server.port);
        let result = session
            .get(&format!("{scheme}://{authority}/?token=secret#part"))
            .send()
            .await;
        refused(
            &result,
            "localhost",
            Some(&format!("{scheme}://{authority}")),
        );
        let shown = result.map(|_| ()).unwrap_err();
        let printed = format!("{shown} {shown:?}");
        assert!(
            !printed.contains("secret") && !printed.contains("part"),
            "{printed}"
        );
        let only_the_public_hop = [format!("CONNECT {authority} HTTP/1.1")];
        assert_eq!(proxy.connects(), only_the_public_hop, "{scheme}");
        assert_eq!(server.seen().len(), 1, "{scheme}");
    }
}
