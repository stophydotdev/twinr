use std::time::Duration;

use url::Url;

use super::{Checkout, Origin, Pool};
use crate::Error;
use crate::tests::chromium;

fn origin(text: &str) -> Result<Origin, Error> {
    Origin::of(&Url::parse(text).unwrap())
}

#[test]
fn origins_carry_the_verified_host_and_port() {
    let named = origin("https://Example.COM/path?q").unwrap();
    assert_eq!((named.host.as_str(), named.port), ("example.com", 443));
    let v6 = origin("https://[::1]:8443/").unwrap();
    assert_eq!(
        (v6.host.as_str(), v6.authority()),
        ("::1", "[::1]:8443".to_owned())
    );
    assert!(matches!(
        origin("http://example.com/"),
        Err(Error::UnsupportedScheme(_))
    ));
}

#[tokio::test]
async fn one_request_dials_while_the_rest_wait_and_a_waiter_takes_over() {
    let pool = Pool::new(8, Duration::from_secs(60));
    let example = origin("https://example.com/").unwrap();
    let Checkout::Dial(abandoned) = pool.checkout(&example) else {
        panic!("the first request dials");
    };
    let Checkout::Wait(mut waiting) = pool.checkout(&example) else {
        panic!("the second request waits");
    };
    drop(abandoned);
    assert!(waiting.changed().await.is_err(), "the waiter wakes");
    let Checkout::Dial(dialing) = pool.checkout(&example) else {
        panic!("a waiter dials next");
    };
    let Checkout::Wait(mut queued) = pool.checkout(&example) else {
        panic!("the third request waits");
    };
    let (client, _driver) = twinr_h2::connect(tokio::io::duplex(64).0, &chromium().h2);
    dialing.open(client);
    assert!(queued.changed().await.is_err(), "the waiter wakes");
    assert!(matches!(pool.checkout(&example), Checkout::Reuse(_)));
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
