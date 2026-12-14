use std::time::Duration;

use tokio::time::Instant;

use super::super::addresses::PUBLIC_LITERAL;
use super::super::server::{Proxy, Quirk, Reply, Server};
use super::super::socks::socks_to;
use super::{basic, bounded, head_value, public_only, refusing_proxy, silent_proxy};
use crate::{Error, PrivateAddresses};

/// A rotating exit's login, with the try's session id in the user name.
fn rotating(proxy: &Proxy, session: &str) -> String {
    format!("http://acct-session-{session}:pw@127.0.0.1:{}", proxy.port)
}

/// Reads `url` twice on `session`, as one try that follows up on its first page does.
async fn twice(session: &crate::Session, url: &str) {
    for _ in 0..2 {
        let page = bounded(session.get(url).send()).await.unwrap();
        assert_eq!(page.text(), "through the exit");
    }
}

#[tokio::test]
async fn each_try_is_a_fresh_session_whose_connect_carries_its_own_session_login() {
    let server = Server::start(|_| Reply::ok("through the exit")).await;
    let proxy = Proxy::start(server.port, None).await;
    let url = format!("https://{PUBLIC_LITERAL}:{}/", server.port);
    for session in ["a1b2", "c3d4"] {
        let tried = public_only(&server).proxy(rotating(&proxy, session));
        twice(&tried.build().unwrap(), &url).await;
    }
    let heads = proxy.heads();
    let logins: Vec<&str> = heads
        .iter()
        .filter_map(|head| head_value(head, "proxy-authorization"))
        .collect();
    let expected = ["a1b2", "c3d4"].map(|id| basic(&format!("acct-session-{id}"), "pw"));
    assert_eq!(
        logins, expected,
        "one CONNECT per session, each with its own login"
    );
    let authority = format!("CONNECT {PUBLIC_LITERAL}:{} HTTP/1.1", server.port);
    assert!(proxy.connects().iter().all(|line| *line == authority));
}

#[tokio::test]
async fn a_refused_login_or_destination_comes_back_as_the_proxy_status_without_a_retry() {
    let server = Server::start(|_| Reply::ok("never")).await;
    let url = format!("https://{PUBLIC_LITERAL}:{}/", server.port);
    for status in [407, 403, 502] {
        let port = refusing_proxy(status).await;
        let session = public_only(&server).proxy(format!("http://u:p@127.0.0.1:{port}"));
        let started = Instant::now();
        let refused = bounded(session.build().unwrap().get(&url).send()).await;
        assert!(
            matches!(refused, Err(Error::ProxyRefused(at)) if at == status),
            "{status}: {refused:?}"
        );
        assert!(
            started.elapsed() < Duration::from_secs(1),
            "{status} waited for a retry"
        );
    }
}

#[tokio::test]
async fn a_proxy_that_never_answers_connect_fails_at_the_request_deadline() {
    let server = Server::start(|_| Reply::ok("never")).await;
    let port = silent_proxy().await;
    let session = public_only(&server).proxy(format!("http://127.0.0.1:{port}"));
    let session = session
        .connect_timeout(Duration::from_secs(5))
        .build()
        .unwrap();
    let url = format!("https://{PUBLIC_LITERAL}:{}/", server.port);
    let deadline = Duration::from_millis(300);
    let started = Instant::now();
    let stalled = bounded(session.get(&url).timeout(deadline).send()).await;
    let took = started.elapsed();
    assert!(
        matches!(stalled, Err(Error::Timeout | Error::ConnectTimeout { .. })),
        "{stalled:?}"
    );
    assert!(took < deadline + Duration::from_millis(100), "{took:?}");
}

#[tokio::test]
async fn a_plain_http_page_goes_through_the_exit_in_a_connect_tunnel() {
    let server = Server::start_with(Quirk::Plain, |_| Reply::ok("plain page")).await;
    let proxy = Proxy::start(server.port, Some("dTpwdw==")).await;
    let session = public_only(&server).proxy(format!("http://u:pw@127.0.0.1:{}", proxy.port));
    let url = format!("http://{PUBLIC_LITERAL}:{}/", server.port);
    let page = bounded(session.build().unwrap().get(&url).send())
        .await
        .unwrap();
    assert_eq!(page.text(), "plain page");
    let connect = format!("CONNECT {PUBLIC_LITERAL}:{} HTTP/1.1", server.port);
    assert_eq!(proxy.connects(), [connect]);
}

#[tokio::test]
async fn socks5_exits_take_a_fresh_login_per_session_and_refuse_a_wrong_one() {
    let server = Server::start(|_| Reply::ok("through socks")).await;
    let (port, asked) = socks_to(server.port, Some(("acct", "pw"))).await;
    let url = format!("https://{PUBLIC_LITERAL}:{}/", server.port);
    for proxy in [
        format!("socks5h://acct:pw@127.0.0.1:{port}"),
        format!("socks5://acct:pw@127.0.0.1:{port}"),
    ] {
        let session = public_only(&server).proxy(proxy).build().unwrap();
        let page = bounded(session.get(&url).send()).await.unwrap();
        assert_eq!(page.text(), "through socks");
    }
    let destinations: Vec<String> = asked
        .lock()
        .unwrap()
        .iter()
        .map(|asked| asked.destination.clone())
        .collect();
    let expected = format!("{PUBLIC_LITERAL}:{}", server.port);
    assert_eq!(destinations, [expected.clone(), expected]);
    let wrong = public_only(&server).proxy(format!("socks5h://acct:nope@127.0.0.1:{port}"));
    let refused = bounded(wrong.build().unwrap().get(&url).send()).await;
    assert!(
        matches!(refused, Err(Error::ProxyRefused(_) | Error::ProxyFailed(_))),
        "{refused:?}"
    );
}

#[tokio::test]
async fn a_proxied_host_that_resolves_to_a_private_address_is_refused_before_connect() {
    let server = Server::start(|_| Reply::ok("private")).await;
    let proxy = Proxy::start(server.port, None).await;
    let session = public_only(&server).proxy(proxy.url()).build().unwrap();
    let refused = bounded(session.get(&server.url("/")).send()).await;
    assert!(
        matches!(refused, Err(Error::PrivateAddress { .. })),
        "{refused:?}"
    );
    assert_eq!(proxy.connects().len(), 0);
    let allowed = public_only(&server)
        .proxy(proxy.url())
        .private_addresses(PrivateAddresses::Allow);
    let page = bounded(allowed.build().unwrap().get(&server.url("/")).send()).await;
    assert_eq!(page.unwrap().text(), "private");
}
