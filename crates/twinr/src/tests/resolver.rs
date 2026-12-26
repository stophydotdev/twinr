use std::io;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::atomic::Ordering::SeqCst;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use super::addresses::{PUBLIC_LITERAL, refused};
use super::chromium;
use super::server::{Proxy, Reply, Server};
use super::socks::socks_to;
use crate::resolver::tests::counting;
use crate::{Error, PrivateAddresses, Resolver, Session, SessionBuilder};

const LOOPBACK: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);

fn builder(server: &Server) -> SessionBuilder {
    Session::builder()
        .persona(chromium())
        .roots(server.roots.clone())
}

#[tokio::test]
async fn sessions_sharing_a_resolver_look_a_host_up_once_within_the_ttl() {
    let server = Server::start(|_| Reply::ok("cached")).await;
    let (resolver, lookups) = counting(Duration::from_millis(5), |_| Ok(vec![LOOPBACK]));
    let sessions: Vec<Session> = (0..4)
        .map(|_| {
            let shared = builder(&server).resolver(&resolver);
            shared
                .private_addresses(PrivateAddresses::Allow)
                .build()
                .unwrap()
        })
        .collect();
    let requests = sessions.iter().flat_map(|session| [session; 3]);
    for session in requests {
        let page = session.get(&server.url("/")).send().await.unwrap();
        assert_eq!(page.text(), "cached");
    }
    assert_eq!((lookups.load(SeqCst), server.connections()), (1, 4));
}

#[tokio::test]
async fn a_pinned_loopback_host_is_dialed_only_when_private_addresses_are_allowed() {
    let server = Server::start(|_| Reply::ok("pinned")).await;
    let (resolver, lookups) = counting(Duration::ZERO, |_| Ok(vec![LOOPBACK]));
    let pinned = || {
        builder(&server)
            .resolver(&resolver)
            .resolve("localhost", [LOOPBACK])
    };
    let blocked = pinned().build().unwrap();
    refused(
        &blocked.get(&server.url("/")).send().await,
        "localhost",
        None,
    );
    assert_eq!(server.connections(), 0);
    let allowed = pinned().private_addresses(PrivateAddresses::Allow).build();
    let page = allowed.unwrap().get(&server.url("/")).send().await.unwrap();
    assert_eq!(page.text(), "pinned");
    resolver.resolve("localhost", [LOOPBACK]);
    let shared_pin = builder(&server).resolver(&resolver).build().unwrap();
    refused(
        &shared_pin.get(&server.url("/")).send().await,
        "localhost",
        None,
    );
    assert_eq!(lookups.load(SeqCst), 0);
}

#[tokio::test]
async fn a_cached_private_answer_is_refused_on_every_redirect_and_every_session() {
    let server = Server::start(|seen| match seen.path.as_str() {
        "/" => Reply::status(302).with("location", "https://internal.test/admin"),
        _ => Reply::ok("leaked"),
    })
    .await;
    let proxy = Proxy::start(server.port, None).await;
    let (resolver, lookups) = counting(Duration::ZERO, |_| {
        Ok(vec![IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5))])
    });
    let public: IpAddr = PUBLIC_LITERAL.parse().unwrap();
    let url = format!("https://h1.test:{}/", server.port);
    let origin = format!("https://h1.test:{}", server.port);
    for _ in 0..2 {
        let session = builder(&server)
            .resolver(&resolver)
            .resolve("h1.test", [public]);
        let session = session.proxy(proxy.url()).build().unwrap();
        refused(
            &session.get(&url).send().await,
            "internal.test",
            Some(&origin),
        );
    }
    assert_eq!(lookups.load(SeqCst), 1);
    assert_eq!(server.seen().len(), 2);
    let checked = format!("CONNECT {PUBLIC_LITERAL}:{} HTTP/1.1", server.port);
    assert_eq!(
        proxy.connects(),
        [checked.clone(), checked],
        "the checked pin"
    );
}

#[tokio::test]
async fn socks5_resolves_through_the_cache_and_proxies_that_resolve_names_never_ask_it() {
    let server = Server::start(|_| Reply::ok("tunneled")).await;
    let (resolver, lookups) = counting(Duration::ZERO, |_| Ok(vec![LOOPBACK]));
    let (socks, _) = socks_to(server.port, None).await;
    let http = Proxy::start(server.port, None).await;
    let through = |proxy: String| {
        let session = builder(&server).resolver(&resolver).proxy(proxy);
        session
            .private_addresses(PrivateAddresses::Allow)
            .build()
            .unwrap()
    };
    let proxies = [
        format!("socks5://127.0.0.1:{socks}"),
        format!("socks5://127.0.0.1:{socks}"),
        format!("socks5h://127.0.0.1:{socks}"),
        http.url(),
    ];
    for proxy in proxies {
        let page = through(proxy).get(&server.url("/")).send().await.unwrap();
        assert_eq!(page.text(), "tunneled");
    }
    assert_eq!(lookups.load(SeqCst), 1);
}

/// The DNS error a request to `https://{host}/` failed with, with one retry, when every lookup
/// answers `answer`, and how many lookups it made.
async fn looked_up(
    host: &str,
    answer: fn(usize) -> io::Result<Vec<IpAddr>>,
) -> (Option<(&'static str, String)>, usize) {
    let (resolver, lookups) = counting(Duration::ZERO, answer);
    let session = Session::builder().persona(chromium()).resolver(&resolver);
    let session = session.retries(1).build().unwrap();
    let failed = match session.get(&format!("https://{host}/")).send().await {
        Err(Error::NoSuchHost { host }) => Some(("NoSuchHost", host)),
        Err(Error::ResolverUnavailable { host, .. }) => Some(("ResolverUnavailable", host)),
        _ => None,
    };
    (failed, lookups.load(SeqCst))
}

#[tokio::test]
async fn a_name_without_an_address_fails_at_once_and_an_unanswered_lookup_is_tried_again() {
    let missing = looked_up("missing.test", |_| {
        let glibc = "failed to lookup address information: Name or service not known";
        Err(io::Error::other(glibc))
    });
    let failed = |host: &str| Some(("NoSuchHost", host.to_owned()));
    assert_eq!(missing.await, (failed("missing.test"), 1));
    let unknown = looked_up("unknown.test", |_| {
        Err(io::Error::new(io::ErrorKind::NotFound, "NXDOMAIN"))
    });
    assert_eq!(unknown.await, (failed("unknown.test"), 1));
    let empty = looked_up("empty.test", |_| Ok(Vec::new()));
    assert_eq!(empty.await, (failed("empty.test"), 1));
    let down = looked_up("down.test", |_| {
        let glibc = "failed to lookup address information: Temporary failure in name resolution";
        Err(io::Error::other(glibc))
    });
    let unavailable = Some(("ResolverUnavailable", "down.test".to_owned()));
    assert_eq!(down.await, (unavailable, 2));
}

fn named(host: &str) -> Vec<IpAddr> {
    let public = PUBLIC_LITERAL.parse().unwrap();
    match host {
        "public.test" => vec![public],
        "mixed.test" => vec![public, LOOPBACK],
        _ => vec![LOOPBACK],
    }
}

#[tokio::test]
async fn a_lookup_of_the_callers_is_checked_directly_and_through_every_proxy() {
    let server = Server::start(|_| Reply::ok("leaked")).await;
    let (socks, _) = socks_to(server.port, None).await;
    let http = Proxy::start(server.port, None).await;
    let asked = Arc::new(Mutex::new(Vec::new()));
    let log = Arc::clone(&asked);
    let resolver = Resolver::with_lookup(move |host| {
        log.lock().unwrap().push(host.clone());
        std::future::ready(Ok(named(&host)))
    });
    let through = |proxy: Option<&str>| {
        let session = builder(&server).resolver(&resolver);
        let session = match proxy {
            Some(proxy) => session.proxy(proxy),
            None => session,
        };
        session.build().unwrap()
    };
    let http_by_name = http.url().replace("127.0.0.1", "proxy.test");
    let remote = format!("socks5h://proxy.test:{socks}");
    let local = format!("socks5://proxy.test:{socks}");
    let proxies = [None, Some(&*http_by_name), Some(&*remote), Some(&*local)];
    for proxy in proxies {
        let page = through(proxy).get("https://Private.test/").send().await;
        refused(&page, "private.test", None);
    }
    assert_eq!((server.connections(), http.heads().len()), (0, 0));
    let tunneled = through(Some(&http_by_name));
    refused(
        &tunneled.get("https://mixed.test/").send().await,
        "mixed.test",
        None,
    );
    drop(tunneled.get("https://public.test/").send().await);
    let checked = format!("CONNECT {PUBLIC_LITERAL}:443 HTTP/1.1");
    assert_eq!(http.connects(), [checked]);
    let mut asked = asked.lock().unwrap().clone();
    asked.sort();
    assert_eq!(
        asked,
        ["mixed.test", "private.test", "proxy.test", "public.test"]
    );
}
