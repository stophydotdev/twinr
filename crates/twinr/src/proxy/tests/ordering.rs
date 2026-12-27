use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::io::AsyncReadExt;
use tokio::net::TcpListener;

use super::target;
use crate::Error;
use crate::address::PrivateAddresses;
use crate::proxy::Proxy;
use crate::resolver::{Names, Pinned, Resolver};

/// The proxy's address at once, and a private one for any other host after 300 ms.
async fn answer(host: String) -> io::Result<Vec<IpAddr>> {
    if host == "proxy.test" {
        return Ok(vec![IpAddr::V4(Ipv4Addr::LOCALHOST)]);
    }
    tokio::time::sleep(Duration::from_millis(300)).await;
    Ok(vec![IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))])
}

/// Everything the next two connections to `listener` send before they close.
async fn hear_two(listener: TcpListener) -> Vec<u8> {
    let mut heard = Vec::new();
    for _ in 0..2 {
        let (mut client, _) = listener.accept().await.unwrap();
        client.read_to_end(&mut heard).await.unwrap();
    }
    heard
}

#[tokio::test]
async fn the_proxy_is_dialed_while_a_forbidden_target_is_checked_and_hears_no_byte_about_it() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let looked_up = Arc::new(Mutex::new(Vec::new()));
    let log = Arc::clone(&looked_up);
    let resolver = Resolver::with_lookup(move |host| {
        log.lock().unwrap().push(host.clone());
        answer(host)
    });
    let names = Names {
        resolver,
        pins: HashMap::new(),
        private: PrivateAddresses::Block,
        name_to_proxy: true,
    };
    let heard = tokio::spawn(hear_two(listener));
    for (scheme, inside) in [
        ("http", "inside-http.test"),
        ("socks5h", "inside-socks.test"),
    ] {
        let proxy = Proxy::parse(&format!("{scheme}://proxy.test:{port}")).unwrap();
        let tunnel = proxy.connect(&target(inside), None, &names).await;
        assert!(
            matches!(&tunnel, Err(Error::PrivateAddress { host, .. }) if host == inside),
            "{tunnel:?}"
        );
    }
    let heard = tokio::time::timeout(Duration::from_secs(5), heard).await;
    assert_eq!(
        heard.unwrap().unwrap(),
        b"",
        "a byte about the target reached the proxy"
    );
    let mut looked_up = looked_up.lock().unwrap().clone();
    looked_up.sort();
    assert_eq!(
        looked_up,
        ["inside-http.test", "inside-socks.test", "proxy.test"]
    );
}

#[tokio::test]
async fn a_checked_host_goes_to_the_proxy_by_name_only_when_asked_and_not_pinned() {
    let public = IpAddr::V4(Ipv4Addr::new(93, 184, 215, 14));
    let mut names = Names {
        resolver: Resolver::with_lookup(move |_| async move { Ok(vec![public]) }),
        pins: HashMap::new(),
        private: PrivateAddresses::Block,
        name_to_proxy: true,
    };
    let site = target("shop.test");
    assert_eq!(names.check_tunnel(&site).await.unwrap(), None);
    let pin = Pinned {
        addresses: Arc::new([public]),
        port: None,
    };
    names.pins.insert(site.host.clone(), pin);
    let address = Some((public, 443).into());
    assert_eq!(names.check_tunnel(&site).await.unwrap(), address);
    names.pins.clear();
    names.name_to_proxy = false;
    assert_eq!(names.check_tunnel(&site).await.unwrap(), address);
}
