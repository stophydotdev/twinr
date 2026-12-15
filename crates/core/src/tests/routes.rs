use data_encoding::BASE64;

use super::addresses::refused;
use super::server::{Proxy, Reply, Server};
use super::socks::socks_to;
use super::{chromium, chromium_session};
use crate::{Error, Session};

fn authorizations(proxy: &Proxy) -> Vec<String> {
    let heads = proxy.heads();
    let lines = heads.iter().flat_map(|head| head.lines());
    let basic = lines.filter_map(|line| line.strip_prefix("Proxy-Authorization: Basic "));
    basic.map(str::to_owned).collect()
}

#[tokio::test]
async fn a_connection_carries_only_requests_through_its_own_proxy_and_credentials() {
    let server = Server::start(|_| Reply::ok("ok")).await;
    let proxy = Proxy::start(server.port, None).await;
    let via = |user: &str| format!("http://{user}:secret@127.0.0.1:{}", proxy.port);
    let (session, url) = (server.session(), server.url("/"));
    for user in [
        None,
        Some("alice"),
        Some("alice"),
        Some("bob"),
        None,
        Some("bob"),
    ] {
        let request = match user {
            Some(user) => session.get(&url).proxy(via(user)),
            None => session.get(&url),
        };
        request.send().await.unwrap();
    }
    assert_eq!(server.connections(), 3);
    let basic = |user: &str| BASE64.encode(format!("{user}:secret").as_bytes());
    assert_eq!(authorizations(&proxy), [basic("alice"), basic("bob")]);
    let shown = format!("{:?}", session.get(&url).proxy(via("alice")));
    assert!(
        !shown.contains("secret") && !shown.contains(&basic("alice")),
        "{shown}"
    );

    let proxied = chromium_session(server.roots.clone()).proxy(via("carol"));
    let proxied = proxied.build().unwrap();
    proxied.get(&url).no_proxy().send().await.unwrap();
    assert_eq!((server.connections(), proxy.heads().len()), (4, 2));
    let invalid = session.get(&url).proxy("ftp://127.0.0.1:21").send().await;
    assert!(
        matches!(invalid, Err(Error::InvalidProxy(_))),
        "{invalid:?}"
    );
    assert_eq!(server.connections(), 4);
}

#[tokio::test]
async fn a_request_proxy_passes_the_sessions_private_address_checks() {
    let server = Server::start(|_| Reply::ok("ok")).await;
    let proxy = Proxy::start(server.port, None).await;
    let (socks, asked) = socks_to(server.port, None).await;
    let blocking = || {
        Session::builder()
            .persona(chromium())
            .roots(server.roots.clone())
    };
    let session = blocking().build().unwrap();
    let url = server.url("/");
    for through in [proxy.url(), format!("socks5h://127.0.0.1:{socks}")] {
        let sent = session.get(&url).proxy(through).send().await;
        refused(&sent, "localhost", None);
    }
    assert!(proxy.heads().is_empty() && asked.lock().unwrap().is_empty());
    let narrowed = blocking()
        .direct_policy(|_| true, |_| true)
        .build()
        .unwrap();
    let conflict = narrowed.get(&url).proxy(proxy.url()).send().await;
    assert!(matches!(conflict, Err(Error::Conflict(_))), "{conflict:?}");
}
