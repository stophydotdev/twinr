use h2::Reason;
use twinr_tls::Error as TlsError;

use super::connections::bounded;
use super::server::{Quirk, Reply, Server, TlsProxy};
use crate::{Error, PrivateAddresses, Session};

const MIB: usize = 1024 * 1024;
const LOGIN: &str = "Basic dXNlcjpwQHNz";

async fn answering() -> Server {
    Server::start(|seen| match seen.path.as_str() {
        "/large" => Reply::ok(vec![b'a'; 3 * MIB]),
        "/upload" => Reply::ok(seen.body.len().to_string()),
        _ => Reply::ok("through"),
    })
    .await
}

fn through(server: &Server, proxy: &TlsProxy) -> Session {
    let session = server.chrome().proxy(proxy.url());
    session.build().unwrap()
}

async fn page(session: &Session, url: &str) -> Result<String, Error> {
    let page = bounded(session.get(url).send()).await?;
    Ok(page.text().to_string())
}

/// `h1.test` and `1.1.1.1` are names of the server's certificate the proxy leads to it.
fn sites(server: &Server) -> [String; 3] {
    ["localhost", "h1.test", "1.1.1.1"].map(|host| format!("https://{host}:{}/", server.port))
}

#[tokio::test]
async fn one_http2_connection_carries_the_tunnels_to_every_site() {
    let server = answering().await;
    let proxy = TlsProxy::start(server.port, Quirk::None, Some(LOGIN)).await;
    let login = proxy.url().replace("https://", "https://user:p%40ss@");
    let session = server.chrome().proxy(login).build().unwrap();
    let [one, two, three] = sites(&server);
    let (one, two, three) = tokio::join!(
        page(&session, &one),
        page(&session, &two),
        page(&session, &three)
    );
    assert_eq!(
        [one, two, three].map(Result::unwrap),
        ["through"; 3].map(str::to_owned)
    );
    assert_eq!((proxy.handshakes(), proxy.open()), (vec![false], 1));
    let agent = session.persona().navigation_header("user-agent").unwrap();
    let mut heads = proxy.heads();
    heads.sort();
    let hosts = ["1.1.1.1", "h1.test", "localhost"];
    let sent = hosts.map(|host| {
        let port = server.port;
        format!("{host}:{port}\nuser-agent: {agent}\nproxy-authorization: {LOGIN}\n")
    });
    assert_eq!(heads, sent);
}

#[tokio::test]
async fn an_http1_proxy_gets_a_connection_for_each_tunnel_and_resumes_the_later_ones() {
    let server = answering().await;
    let proxy = TlsProxy::start(server.port, Quirk::Http1, None).await;
    let session = through(&server, &proxy);
    for site in sites(&server) {
        assert_eq!(page(&session, &site).await.unwrap(), "through");
    }
    assert_eq!(proxy.handshakes(), [false, true, true]);
    let agent = session.persona().navigation_header("user-agent").unwrap();
    let site = format!("localhost:{}", server.port);
    let head = format!(
        "CONNECT {site} HTTP/1.1\r\nHost: {site}\r\nProxy-Connection: keep-alive\r\n\
         User-Agent: {agent}\r\n\r\n"
    );
    assert_eq!(proxy.heads()[0], head);
}

#[tokio::test]
async fn large_bodies_pass_both_ways_through_either_kind() {
    let server = answering().await;
    for quirk in [Quirk::None, Quirk::Http1] {
        let proxy = TlsProxy::start(server.port, quirk, None).await;
        let session = through(&server, &proxy);
        let large = bounded(session.get(&server.url("/large")).send()).await;
        assert_eq!(large.unwrap().body.len(), 3 * MIB);
        let upload = session
            .post(&server.url("/upload"))
            .header("content-type", "application/octet-stream")
            .body(vec![b'b'; 3 * MIB]);
        let upload = bounded(upload.send()).await.unwrap();
        assert_eq!(upload.text(), (3 * MIB).to_string());
    }
}

#[tokio::test]
async fn plain_and_http1_sites_go_through_too() {
    let pairs = [Quirk::None, Quirk::Http1]
        .map(|proxy| [Quirk::Plain, Quirk::Http1].map(|site| (proxy, site)));
    for (quirk, site) in pairs.concat() {
        let server = Server::start_with(site, |_| Reply::ok("through")).await;
        let proxy = TlsProxy::start(server.port, quirk, None).await;
        let session = through(&server, &proxy);
        let text = page(&session, &server.url("/")).await.unwrap();
        assert_eq!((text.as_str(), proxy.heads().len()), ("through", 1));
    }
}

#[tokio::test]
async fn a_proxy_with_the_wrong_certificate_is_told_nothing() {
    let server = answering().await;
    let proxy = TlsProxy::start(server.port, Quirk::None, None).await;
    let unnamed = proxy.url().replace("localhost", "127.0.0.1");
    let session = server.chrome().proxy(unnamed).build().unwrap();
    let refused = page(&session, &server.url("/")).await;
    assert!(
        matches!(&refused, Err(Error::ProxyTls(TlsError::Certificate(_)))),
        "{refused:?}"
    );
    assert_eq!((proxy.heads().len(), server.connections()), (0, 0));
}

#[tokio::test]
async fn a_refused_login_is_told_apart_and_its_connection_is_not_shared() {
    let server = answering().await;
    for quirk in [Quirk::None, Quirk::Http1] {
        let proxy = TlsProxy::start(server.port, quirk, Some(LOGIN)).await;
        let session = through(&server, &proxy);
        let refused = page(&session, &server.url("/")).await;
        assert!(
            matches!(&refused, Err(Error::ProxyRefused(407))),
            "{refused:?}"
        );
        let login = proxy.url().replace("https://", "https://user:p%40ss@");
        let page = session.get(&server.url("/")).proxy(login);
        assert_eq!(bounded(page.send()).await.unwrap().text(), "through");
        assert_eq!(proxy.handshakes(), [false, false]);
    }
}

#[tokio::test]
async fn each_login_and_each_session_has_a_proxy_connection_of_its_own() {
    let server = answering().await;
    let proxy = TlsProxy::start(server.port, Quirk::None, None).await;
    let [url, other, _] = sites(&server);
    let session = through(&server, &proxy);
    let logins = ["one:a@", "two:a@", "one:b@"];
    for (opened, login) in logins.into_iter().enumerate() {
        let with_login = proxy.url().replace("https://", &format!("https://{login}"));
        let first = bounded(session.get(&url).proxy(&with_login).send()).await;
        let second = bounded(session.get(&other).proxy(&with_login).send()).await;
        assert!(first.is_ok() && second.is_ok(), "{login}");
        assert_eq!(proxy.open(), opened + 1, "{login}");
    }
    assert_eq!(page(&session, &url).await.unwrap(), "through");
    let stranger = through(&server, &proxy);
    assert_eq!(page(&stranger, &url).await.unwrap(), "through");
    assert_eq!((proxy.open(), proxy.handshakes()), (5, vec![false; 5]));
}

async fn refuses_private_targets(quirk: Quirk) {
    let server = answering().await;
    let proxy = TlsProxy::start(server.port, quirk, None).await;
    let session = server.chrome().proxy(proxy.url());
    let session = session.private_addresses(PrivateAddresses::Block);
    let session = session.build().unwrap();
    for host in ["localhost", "10.0.0.1", "[::ffff:a9fe:a9fe]"] {
        let refused = page(&session, &format!("https://{host}:{}/", server.port)).await;
        let private = matches!(&refused, Err(Error::PrivateAddress { .. }));
        assert!(private, "{refused:?}");
    }
    let public = page(&session, &format!("https://1.1.1.1:{}/", server.port)).await;
    assert_eq!(public.unwrap(), "through");
    let heads = proxy.heads();
    assert_eq!(heads.len(), 1);
    assert!(heads[0].contains("1.1.1.1"), "{heads:?}");
}

#[tokio::test]
async fn a_private_target_is_refused_before_the_proxy_hears_of_it() {
    refuses_private_targets(Quirk::None).await;
    refuses_private_targets(Quirk::Http1).await;
}

#[tokio::test]
async fn a_pinned_host_reaches_the_proxy_by_its_address() {
    let server = answering().await;
    let proxy = TlsProxy::start(server.port, Quirk::None, None).await;
    let session = server
        .chrome()
        .private_addresses(PrivateAddresses::AllowPinned)
        .resolve("h1.test", [[10, 0, 0, 5].into()])
        .proxy(proxy.url());
    let session = session.build().unwrap();
    let site = format!("https://h1.test:{}/", server.port);
    assert_eq!(page(&session, &site).await.unwrap(), "through");
    let heads = proxy.heads();
    assert!(heads[0].starts_with("10.0.0.5:"), "{heads:?}");
    assert!(!heads[0].contains("h1.test"), "{heads:?}");
}

#[tokio::test]
async fn a_proxy_that_says_go_away_is_dialed_again() {
    let server = answering().await;
    let proxy = TlsProxy::start(server.port, Quirk::GoAway, None).await;
    let session = through(&server, &proxy);
    for site in sites(&server) {
        assert_eq!(page(&session, &site).await.unwrap(), "through");
    }
    assert_eq!(proxy.handshakes(), [false, true, true]);
}

#[tokio::test]
async fn an_ended_tunnel_is_cancelled_and_leaves_the_connection_open() {
    let server = answering().await;
    let proxy = TlsProxy::start(server.port, Quirk::None, None).await;
    let session = server.chrome().proxy(proxy.url()).max_connections(1);
    let session = session.build().unwrap();
    let [first, second, _] = sites(&server);
    for site in [first, second] {
        assert_eq!(page(&session, &site).await.unwrap(), "through");
    }
    assert_eq!(bounded(proxy.reset()).await, Reason::CANCEL);
    assert_eq!((proxy.handshakes().len(), proxy.open()), (1, 1));
}

#[tokio::test]
async fn a_site_at_the_address_of_the_proxy_gets_its_own_connection() {
    let server = answering().await;
    let proxy = TlsProxy::start(server.port, Quirk::None, None).await;
    let session = through(&server, &proxy);
    let itself = format!("{}/", proxy.url());
    assert_eq!(page(&session, &itself).await.unwrap(), "through");
    assert_eq!(page(&session, &server.url("/")).await.unwrap(), "through");
    assert_eq!(proxy.handshakes(), [false]);
    assert_eq!((proxy.heads().len(), server.connections()), (2, 2));
    assert_eq!(server.resumed(), [false, false]);
}
