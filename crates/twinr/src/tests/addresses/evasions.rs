//! Ways an untrusted URL or its DNS could reach a private address, and what a proxy is told.

use std::net::{IpAddr, Ipv4Addr};
use std::sync::atomic::Ordering::SeqCst;
use std::time::Duration;

use super::{PUBLIC_LITERAL, blocking, refused};
use crate::PrivateAddresses;
use crate::resolver::TTL;
use crate::resolver::tests::counting;
use crate::tests::server::{Proxy, Reply, Server};
use crate::tests::socks::{destinations, socks_to};

const PINNED: IpAddr = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5));

#[tokio::test]
async fn a_name_that_turns_private_is_refused_at_its_next_lookup() {
    let server = Server::start(|_| Reply::ok("public")).await;
    let proxy = Proxy::start(server.port, None).await;
    let (resolver, lookups) = counting(Duration::ZERO, |n| {
        let public = PUBLIC_LITERAL.parse().unwrap();
        Ok(vec![*[public, PINNED].get(n).unwrap()])
    });
    let fresh = || {
        let session = blocking(&server).resolver(&resolver).proxy(proxy.url());
        session.build().unwrap()
    };
    let url = format!("https://h1.test:{}/", server.port);
    for _ in 0..2 {
        assert_eq!(fresh().get(&url).send().await.unwrap().text(), "public");
    }
    assert_eq!(lookups.load(SeqCst), 1);
    tokio::time::pause();
    tokio::time::advance(TTL).await;
    tokio::time::resume();
    refused(&fresh().get(&url).send().await, "h1.test", None);
    assert_eq!(lookups.load(SeqCst), 2);
    let checked = format!("CONNECT {PUBLIC_LITERAL}:{} HTTP/1.1", server.port);
    assert_eq!(proxy.connects(), [checked.clone(), checked]);
}

#[tokio::test]
async fn private_addresses_are_refused_however_they_are_written() {
    let server = Server::start(|_| Reply::ok("leaked")).await;
    let proxy = Proxy::start(server.port, None).await;
    let direct = blocking(&server).build().unwrap();
    let proxied = blocking(&server).proxy(proxy.url()).build().unwrap();
    for (written, host) in [
        ("2130706433", "127.0.0.1"),
        ("0x7f000001", "127.0.0.1"),
        ("0177.0.0.1", "127.0.0.1"),
        ("127.1", "127.0.0.1"),
        ("127.0.0.1.", "127.0.0.1"),
        ("%31%32%37.0.0.1", "127.0.0.1"),
        ("１２７。０。０。１", "127.0.0.1"),
        ("0", "0.0.0.0"),
        ("0xa9fea9fe", "169.254.169.254"),
        ("[::ffff:a9fe:a9fe]", "::ffff:169.254.169.254"),
        ("[64:ff9b::a9fe:a9fe]", "64:ff9b::a9fe:a9fe"),
        ("[2002:a9fe:a9fe::1]", "2002:a9fe:a9fe::1"),
        ("[fe80::1]", "fe80::1"),
        ("[fd00:ec2::254]", "fd00:ec2::254"),
        ("168.63.129.16", "168.63.129.16"),
        ("100.100.100.200", "100.100.100.200"),
    ] {
        let secure = format!("https://{written}:{}/", server.port);
        let plain = secure.replace("https", "http");
        refused(&direct.get(&secure).send().await, host, None);
        refused(&direct.get(&plain).send().await, host, None);
        refused(&proxied.get(&secure).send().await, host, None);
    }
    assert_eq!((server.connections(), proxy.heads().len()), (0, 0));
}

#[tokio::test]
async fn a_proxy_gets_a_pinned_hosts_address_and_never_its_name() {
    let server = Server::start(|_| Reply::ok("pinned")).await;
    let http = Proxy::start(server.port, None).await;
    let (socks, asked) = socks_to(server.port, None).await;
    let port = server.port;
    let proxies = [
        http.url(),
        format!("socks5h://127.0.0.1:{socks}"),
        format!("socks5://127.0.0.1:{socks}"),
    ];
    for proxy in proxies {
        let session = blocking(&server)
            .private_addresses(PrivateAddresses::AllowPinned)
            .resolve("h1.test", [PINNED])
            .proxy(proxy);
        let page = session.build().unwrap();
        let page = page.get(&format!("https://h1.test:{port}/")).send().await;
        assert_eq!(page.unwrap().text(), "pinned");
    }
    let address = format!("{PINNED}:{port}");
    assert_eq!(http.connects(), [format!("CONNECT {address} HTTP/1.1")]);
    assert_eq!(destinations(&asked), [address.clone(), address]);
}
