use crate::{Error, Session};

#[tokio::test]
#[ignore = "needs the network; CI runs it on macOS and Windows, where the OS keeps no roots at BoringSSL's paths"]
async fn live_the_default_roots_verify_public_sites_on_every_os() {
    let session = Session::builder().build().unwrap();
    for url in ["https://example.com/", "https://www.cloudflare.com/"] {
        let page = session.get(url).send().await;
        let page = page.unwrap_or_else(|error| panic!("{url}: {error:?}"));
        assert_eq!(page.status, 200, "{url}");
    }
}

#[tokio::test]
#[ignore = "needs the network; run with --run-ignored only to check bad certificates are refused"]
async fn live_the_default_roots_refuse_bad_certificates() {
    let session = Session::builder().retries(0).build().unwrap();
    for host in ["expired", "wrong.host", "self-signed", "untrusted-root"] {
        let result = session
            .get(&format!("https://{host}.badssl.com/"))
            .send()
            .await;
        let refused = matches!(result, Err(Error::Tls(twinr_tls::Error::Certificate(_))));
        assert!(refused, "{host}: {result:?}");
    }
}
