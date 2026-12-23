use crate::{Browser, Error, Os, Response, Session, SessionBuilder};

/// Tries a test makes before giving up on a badssl.com host: it resets some handshakes, and some
/// connections from CI runners time out before TCP is up.
const BADSSL_TRIES: usize = 8;

fn chrome() -> SessionBuilder {
    Session::builder().browser(Browser::Chrome).os(Os::Windows)
}

#[tokio::test]
#[ignore = "needs the network; CI runs it on macOS and Windows, where the OS keeps no roots at BoringSSL's paths"]
async fn live_the_default_roots_verify_public_sites_on_every_os() {
    let session = chrome().build().unwrap();
    for url in ["https://example.com/", "https://www.cloudflare.com/"] {
        let page = session.get(url).send().await;
        let page = page.unwrap_or_else(|error| panic!("{url}: {error:?}"));
        assert_eq!(page.status, 200, "{url}");
    }
}

#[tokio::test]
#[ignore = "needs the network; run with --run-ignored only to check bad certificates are refused"]
async fn live_the_default_roots_refuse_bad_certificates() {
    let session = chrome().retries(0).build().unwrap();
    for host in ["expired", "wrong.host", "self-signed", "untrusted-root"] {
        let result = past_resets(&session, &format!("https://{host}.badssl.com/")).await;
        let refused = matches!(result, Err(Error::Tls(crate::tls::Error::Certificate(_))));
        assert!(refused, "{host}: {result:?}");
    }
}

/// The first outcome of a GET to `url` that is neither a reset handshake nor a connection that
/// never came up, or the last of [`BADSSL_TRIES`].
async fn past_resets(session: &Session, url: &str) -> Result<Response, Error> {
    let mut result = session.get(url).send().await;
    for _ in 1..BADSSL_TRIES {
        let unreached = matches!(
            result,
            Err(Error::Tls(crate::tls::Error::Handshake(_))
                | Error::Io(_)
                | Error::ConnectTimeout { .. })
        );
        if !unreached {
            break;
        }
        result = session.get(url).send().await;
    }
    result
}
