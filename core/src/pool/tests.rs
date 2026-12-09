use std::time::Duration;

use url::Url;

use super::{Checkout, Origin, Pool};
use crate::Error;
use crate::session::pseudo_headers;
use crate::tests::chromium;

fn origin(text: &str) -> Result<Origin, Error> {
    Origin::of(&Url::parse(text).unwrap())
}

#[test]
fn urls_give_the_verified_host_the_pool_key_and_the_pseudo_headers() {
    let named = origin("https://Example.COM/path?q").unwrap();
    assert_eq!((named.host.as_str(), named.port), ("example.com", 443));
    let v6 = origin("https://[::1]:8443/").unwrap();
    assert_eq!(
        (v6.host.as_str(), v6.authority()),
        ("::1", "[::1]:8443".to_owned())
    );
    let plain = origin("http://example.com/");
    assert!(
        matches!(plain, Err(Error::UnsupportedScheme(_))),
        "{plain:?}"
    );
    let url = Url::parse("https://Example.com:443/a%20b?q=1#frag").unwrap();
    let expected = ("example.com".to_owned(), "/a%20b?q=1".to_owned());
    assert_eq!(pseudo_headers(&url), expected);
    let literal = Url::parse("https://[::1]:8443").unwrap();
    assert_eq!(
        pseudo_headers(&literal),
        ("[::1]:8443".to_owned(), "/".to_owned())
    );
}

#[tokio::test]
async fn an_idle_timeout_past_the_end_of_time_never_expires() {
    let pool = Pool::new(8, Duration::MAX);
    let example = origin("https://example.com/").unwrap();
    let Checkout::Dial(dialing) = pool.checkout(&example) else {
        panic!("the first request dials");
    };
    let (client, _driver) = twinr_h2::connect(tokio::io::duplex(64).0, &chromium().h2);
    dialing.open(client);
    assert_eq!(pool.0.lock().next_idle(Duration::MAX), None);
    assert!(matches!(pool.checkout(&example), Checkout::Reuse(_)));
}
