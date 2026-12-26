use super::chromium;
use super::server::{Proxy, Reply, Server};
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

#[tokio::test]
async fn a_direct_policy_only_narrows_public_connections() {
    let build = || {
        Session::builder()
            .persona(chromium())
            .direct_policy(|host| host != "blocked.invalid", |_| true)
    };
    let session = build().build().unwrap();
    for host in ["blocked.invalid", "127.0.0.1"] {
        refused(
            &session.get(&format!("https://{host}/")).send().await,
            host,
            None,
        );
    }
    let strict = build().direct_policy(|_| true, |_| false).build().unwrap();
    refused(
        &strict.get("https://1.1.1.1/").send().await,
        PUBLIC_LITERAL,
        None,
    );
    assert!(matches!(
        build().proxy("http://localhost:9000").build(),
        Err(Error::Conflict(_))
    ));
    assert!(matches!(
        build()
            .private_addresses(crate::PrivateAddresses::Allow)
            .build(),
        Err(Error::Conflict(_))
    ));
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
    let proxy = Proxy::start(server.port, None).await;
    let session = blocking(&server).proxy(proxy.url()).build().unwrap();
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
    assert_eq!(proxy.connects(), only_the_public_hop);
    assert_eq!(server.seen().len(), 1);
}

#[tokio::test]
async fn through_an_http_proxy_connect_names_the_address_that_passed_the_check() {
    let server = Server::start(|_| Reply::ok("public")).await;
    let proxy = Proxy::start(server.port, None).await;
    let session = blocking(&server)
        .proxy(proxy.url())
        .resolve("public.test", [PUBLIC_LITERAL.parse().unwrap()])
        .build()
        .unwrap();
    drop(
        session
            .get(&format!("https://public.test:{}/", server.port))
            .send()
            .await,
    );
    let named_by_address = [format!("CONNECT {PUBLIC_LITERAL}:{} HTTP/1.1", server.port)];
    assert_eq!(proxy.connects(), named_by_address);
}

#[tokio::test]
async fn through_a_proxy_private_hosts_are_refused_before_connect() {
    let server = Server::start(|_| Reply::ok("private")).await;
    let proxy = Proxy::start(server.port, None).await;
    let proxied = || blocking(&server).proxy(proxy.url());
    let session = proxied().build().unwrap();
    refused(
        &session.get(&server.url("/")).send().await,
        "localhost",
        None,
    );
    let literal = format!("https://[::ffff:10.0.0.1]:{}/", server.port);
    refused(&session.get(&literal).send().await, "::ffff:10.0.0.1", None);
    assert_eq!(proxy.heads(), Vec::<String>::new());

    let allowed = proxied()
        .private_addresses(crate::PrivateAddresses::Allow)
        .build()
        .unwrap();
    let page = allowed.get(&server.url("/")).send().await.unwrap();
    assert_eq!(page.text(), "private");
}

#[tokio::test]
async fn allow_pinned_reaches_only_pinned_names_at_private_addresses() {
    let server = Server::start(|seen| match seen.path.as_str() {
        "/hop" => Reply::status(302).with("location", "https://localhost/admin"),
        _ => Reply::ok("pinned"),
    })
    .await;
    let port = server.port;
    let session = blocking(&server)
        .private_addresses(crate::PrivateAddresses::AllowPinned)
        .resolve("h1.test", [std::net::Ipv4Addr::LOCALHOST.into()])
        .build()
        .unwrap();
    let page = session
        .get(&format!("https://h1.test:{port}/"))
        .send()
        .await
        .unwrap();
    assert_eq!(page.text(), "pinned");

    let origin = format!("https://h1.test:{port}");
    refused(
        &session.get(&format!("{origin}/hop")).send().await,
        "localhost",
        Some(&origin),
    );
    for (url, host) in [
        (format!("https://localhost:{port}/"), "localhost"),
        (format!("https://127.0.0.1:{port}/"), "127.0.0.1"),
        ("https://169.254.169.254/".to_owned(), "169.254.169.254"),
    ] {
        refused(&session.get(&url).send().await, host, None);
    }
    assert_eq!(server.seen().len(), 2);
    assert!(matches!(
        Session::builder()
            .persona(chromium())
            .direct_policy(|_| true, |_| true)
            .private_addresses(crate::PrivateAddresses::AllowPinned)
            .build(),
        Err(Error::Conflict(_))
    ));
}

#[tokio::test]
async fn connect_to_dials_the_pinned_port_and_names_the_urls() {
    let server = Server::start(|seen| Reply::ok(seen.path.clone())).await;
    let address = std::net::SocketAddr::from(([127, 0, 0, 1], server.port));
    let session = blocking(&server)
        .private_addresses(crate::PrivateAddresses::AllowPinned)
        .connect_to("h1.test", address)
        .build()
        .unwrap();
    let page = session.get("https://h1.test/lab").send().await.unwrap();
    assert_eq!(page.text(), "/lab");
    assert_eq!(page.url.as_str(), "https://h1.test/lab");
    refused(
        &session.get("https://localhost/").send().await,
        "localhost",
        None,
    );
    assert_eq!(server.seen().len(), 1);
}

mod evasions;
mod protocols;
