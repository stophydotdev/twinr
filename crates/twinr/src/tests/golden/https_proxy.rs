use std::fs;

use twinr_capture::Capture;

use super::{Capturing, http2, tls};
use crate::tests::profiles::{captured, directory, profile};
use crate::{Browser, PrivateAddresses, Session};

/// What Chrome 159 opens to an `https://` proxy that picks HTTP/2, for a page elsewhere: `CONNECT`
/// in the first flight, after the ClientHello it sends a site. The capture has no hello of its
/// own, since a policy had turned ECH off in the browser recorded; the one it sent the proxy was
/// the one it sent a site.
#[tokio::test(flavor = "multi_thread")]
async fn a_tunnel_through_an_https_proxy_opens_byte_for_byte_as_chromes_does() {
    let path = directory(Browser::Chrome).join("159.https-proxy.capture.json");
    let golden = fs::read_to_string(path).unwrap();
    let golden = Capture::from_json(&golden).unwrap();
    let site = captured(Browser::Chrome, 159);
    let capturing = Capturing::start();
    let session = Session::builder()
        .persona(profile(Browser::Chrome, 159))
        .roots(capturing.roots.clone())
        .private_addresses(PrivateAddresses::Allow)
        .proxy(&capturing.url)
        .retries(0)
        .build()
        .unwrap();
    let capture = tokio::task::spawn_blocking({
        let server = std::sync::Arc::clone(&capturing.server);
        move || server.capture_next()
    });
    session.get(&capturing.url).send().await.unwrap_err();
    let ours = capture.await.unwrap().unwrap();
    assert_eq!(ours.error, None);
    let (hello, site_hello) = (ours.tls.as_ref().unwrap(), site.tls.as_ref().unwrap());
    tls::compare(hello, site_hello, &session.persona().tls);
    http2::compare(&ours, &golden, capturing.port);
}
