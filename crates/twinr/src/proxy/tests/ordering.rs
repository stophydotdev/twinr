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
use crate::resolver::{Names, Resolver};

/// The proxy's address at once, and a private one for any other host after 300 ms.
async fn answer(host: String) -> io::Result<Vec<IpAddr>> {
    if host == "proxy.test" {
        return Ok(vec![IpAddr::V4(Ipv4Addr::LOCALHOST)]);
    }
    tokio::time::sleep(Duration::from_millis(300)).await;
    Ok(vec![IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))])
}

#[tokio::test]
async fn the_proxy_is_dialed_by_the_resolver_while_the_target_is_checked_and_hears_nothing() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let looked_up = Arc::new(Mutex::new(Vec::new()));
    let log = Arc::clone(&looked_up);
    let resolver = Resolver::with_lookup(move |host, _| {
        log.lock().unwrap().push(host.clone());
        Box::pin(answer(host))
    });
    let names = Names {
        resolver,
        pins: HashMap::new(),
        private: PrivateAddresses::Block,
    };
    let heard = tokio::spawn(async move {
        let (mut client, _) = listener.accept().await.unwrap();
        let mut heard = Vec::new();
        client.read_to_end(&mut heard).await.unwrap();
        heard
    });
    for scheme in ["http", "socks5h"] {
        let proxy = Proxy::parse(&format!("{scheme}://proxy.test:{port}")).unwrap();
        let tunnel = proxy.connect(&target("inside.test"), None, &names).await;
        assert!(
            matches!(&tunnel, Err(Error::PrivateAddress { host, .. }) if host == "inside.test"),
            "{tunnel:?}"
        );
    }
    assert_eq!(heard.await.unwrap(), b"");
    let mut looked_up = looked_up.lock().unwrap().clone();
    looked_up.sort();
    assert_eq!(looked_up, ["inside.test", "proxy.test"]);
}
