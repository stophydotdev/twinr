use std::time::Duration;

use url::Url;

use super::http1::PER_ORIGIN;
use super::{Checkout, Lease, Origin, Pool, Route};
use crate::Error;
use crate::http1::Conn;
use crate::session::pseudo_headers;
use crate::tests::chromium;

fn origin(text: &str) -> Result<Origin, Error> {
    Origin::of(&Url::parse(text).unwrap())
}

fn direct(text: &str) -> Route {
    let origin = origin(text).unwrap();
    Route {
        origin,
        proxy: None,
        private: false,
    }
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
    let plain = origin("http://example.com/").unwrap();
    assert_eq!((plain.tls, plain.port), (false, 80));
    let ftp = origin("ftp://example.com/");
    assert!(matches!(ftp, Err(Error::UnsupportedScheme(_))), "{ftp:?}");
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
    let example = direct("https://example.com/");
    let Checkout::Dial(dialing) = pool.checkout(&example) else {
        panic!("the first request dials");
    };
    let (client, _driver) = twinr_h2::connect(tokio::io::duplex(64).0, &chromium().h2);
    dialing.open(client);
    assert_eq!(pool.0.lock().next_idle(Duration::MAX), None);
    assert!(matches!(pool.checkout(&example), Checkout::Reuse(_)));
}

fn dialed(checkout: Checkout<'_>) -> Lease {
    let Checkout::DialHttp1(lease) = checkout else {
        panic!("an HTTP/1.1 origin dials up to six");
    };
    lease
}

#[tokio::test]
async fn an_http1_origin_holds_six_connections_and_frees_a_place_for_a_waiter() {
    let pool = Pool::new(8, Duration::from_secs(60));
    let plain = direct("http://example.com/");
    assert_ne!(plain.origin, origin("https://example.com:80/").unwrap());
    let Checkout::Dial(dialing) = pool.checkout(&plain) else {
        panic!("the first request dials");
    };
    let mut leases = vec![dialing.http1()];
    for _ in 1..PER_ORIGIN {
        leases.push(dialed(pool.checkout(&plain)));
    }
    let Checkout::Wait(mut freed) = pool.checkout(&plain) else {
        panic!("the seventh request waits");
    };
    let (ours, _server) = tokio::io::duplex(64);
    leases.pop().unwrap().put(Conn::new(ours));
    freed.changed().await.unwrap();
    let reused = pool.checkout(&plain);
    assert!(matches!(reused, Checkout::Http1(..)));
    assert!(matches!(pool.checkout(&plain), Checkout::Wait(_)));
    drop(reused);
    assert!(matches!(pool.checkout(&plain), Checkout::DialHttp1(_)));
}

#[test]
fn any_connection_cap_builds_a_pool() {
    for max in [0, 1, usize::MAX] {
        drop(Pool::new(max, Duration::from_secs(1)));
    }
}

fn open(pool: &Pool, text: &str) -> impl Sized {
    let Checkout::Dial(dialing) = pool.checkout(&direct(text)) else {
        panic!("{text} dials");
    };
    let (client, driver) = twinr_h2::connect(tokio::io::duplex(64).0, &chromium().h2);
    dialing.open(client);
    std::thread::sleep(Duration::from_millis(2));
    driver
}

#[tokio::test]
async fn past_max_the_least_recently_used_route_closes_one_at_a_time() {
    let pool = Pool::new(2, Duration::MAX);
    let routes = ["https://a.test/", "https://b.test/", "https://c.test/"];
    let _drivers: Vec<_> = routes.map(|text| open(&pool, text)).into();
    let pooled = |text: &str| pool.0.lock().entries.contains_key(&direct(text));
    assert_eq!(routes.map(pooled), [false, true, true]);
    assert!(matches!(
        pool.checkout(&direct(routes[1])),
        Checkout::Reuse(_)
    ));
    std::thread::sleep(Duration::from_millis(2));
    let _driver = open(&pool, "https://d.test/");
    assert_eq!(routes.map(pooled), [false, true, false]);
    assert!(pooled("https://d.test/"));
}
