//! The rules a cookie must pass to be set or imported, and the ones that decide where it goes.

use std::time::{Duration, SystemTime};

use twinr_h2::Field;

use super::{TYPED, jar_from, sent, url};
use crate::Error;
use crate::cookies::{Context, Cookie, Jar, SameSite};

fn cookie(name: &str, domain: &str) -> Cookie {
    Cookie {
        name: name.to_owned(),
        value: "1".to_owned(),
        domain: domain.to_owned(),
        path: "/".to_owned(),
        expires: -1.0,
        http_only: false,
        secure: true,
        same_site: None,
    }
}

#[test]
fn domain_cookies_on_a_public_suffix_are_dropped() {
    let jar = jar_from(
        "https://www.example.co.uk/",
        &[
            "a=1; Domain=co.uk",
            "b=2; Domain=example.co.uk",
            "c=3; Domain=.CO.UK",
        ],
    );
    assert_eq!(
        sent(&jar, "https://www.example.co.uk/").as_deref(),
        Some("b=2")
    );
    assert_eq!(sent(&jar, "https://other.co.uk/"), None);
    let pages = jar_from("https://alice.github.io/", &["d=4; Domain=github.io"]);
    assert_eq!(sent(&pages, "https://alice.github.io/"), None);
    let local = jar_from("https://localhost/", &["e=5; Domain=localhost"]);
    assert_eq!(sent(&local, "https://localhost/").as_deref(), Some("e=5"));
    assert_eq!(sent(&local, "https://a.localhost/"), None);
}

#[test]
fn cookie_prefixes_are_enforced_on_set() {
    let jar = jar_from(
        "https://example.com/x/y",
        &[
            "__Host-ok=1; Secure; Path=/",
            "__Host-domain=1; Secure; Path=/; Domain=example.com",
            "__Host-path=1; Secure; Path=/x",
            "__Host-nopath=1; Secure",
            "__Host-insecure=1; Path=/",
            "__host-lower=1; Path=/",
            "__Secure-ok=1; Secure; Path=/",
            "__Secure-insecure=1; Path=/",
            "lax=1; SameSite=None; Path=/",
            "none=1; SameSite=None; Secure; Path=/",
        ],
    );
    assert_eq!(
        sent(&jar, "https://example.com/x/y").as_deref(),
        Some("__Host-ok=1; __Secure-ok=1; none=1")
    );
}

#[test]
fn same_site_rules_follow_the_navigation() {
    let jar = jar_from(
        "https://example.com/",
        &[
            "strict=1; SameSite=Strict",
            "lax=1; SameSite=Lax",
            "none=1; SameSite=None; Secure",
            "plain=1",
        ],
    );
    let page = url("https://example.com/");
    let context = |same_site, safe| Context { same_site, safe };
    let now = SystemTime::now();
    let at = |navigation, when| jar.header_at(&page, navigation, when);
    assert_eq!(
        at(TYPED, now).as_deref(),
        Some("strict=1; lax=1; none=1; plain=1")
    );
    assert_eq!(
        at(context(true, false), now).as_deref(),
        Some("strict=1; lax=1; none=1; plain=1")
    );
    assert_eq!(
        at(context(false, true), now).as_deref(),
        Some("lax=1; none=1; plain=1")
    );
    assert_eq!(
        at(context(false, false), now).as_deref(),
        Some("none=1; plain=1")
    );
    let later = now + Duration::from_secs(121);
    assert_eq!(at(context(false, false), later).as_deref(), Some("none=1"));
}

#[test]
fn imports_are_checked_and_all_or_nothing() {
    let jar = Jar::default();
    let bad = [
        Cookie {
            path: "x".to_owned(),
            ..cookie("path", "example.com")
        },
        cookie("suffix", ".co.uk"),
        cookie("__Host-scoped", ".example.com"),
        Cookie {
            secure: false,
            same_site: Some(SameSite::None),
            ..cookie("none", "example.com")
        },
        Cookie {
            secure: false,
            ..cookie("__Secure-plain", "example.com")
        },
        cookie("space", "exa mple.com"),
    ];
    for refused in bad {
        let name = refused.name.clone();
        let imported = jar.import([cookie("good", "example.com"), refused]);
        assert!(matches!(imported, Err(Error::Cookie(_))), "{name}");
    }
    assert_eq!(sent(&jar, "https://example.com/"), None);
}

#[test]
fn an_expired_import_leaves_the_live_cookie_alone() {
    let jar = Jar::default();
    jar.import([cookie("a", "example.com")]).unwrap();
    let stale = Cookie {
        value: "old".to_owned(),
        expires: 1.0,
        ..cookie("a", "example.com")
    };
    jar.import([stale]).unwrap();
    assert_eq!(sent(&jar, "https://example.com/").as_deref(), Some("a=1"));
}

#[test]
fn a_set_cookie_in_the_past_deletes_and_lifetimes_cap_at_400_days() {
    let jar = jar_from(
        "https://example.com/",
        &["gone=1", "kept=1; Max-Age=999999999", "gone=1; Max-Age=0"],
    );
    assert_eq!(
        sent(&jar, "https://example.com/").as_deref(),
        Some("kept=1")
    );
    let kept = jar.export().into_iter().next().unwrap();
    let cap = SystemTime::now() + Duration::from_hours(400 * 24);
    let cap = cap
        .duration_since(SystemTime::UNIX_EPOCH)
        .unwrap()
        .as_secs_f64();
    assert!(kept.expires <= cap + 1.0, "{}", kept.expires);
}

#[test]
fn a_crowded_site_loses_its_expired_cookies_first_then_its_oldest_thirty() {
    let jar = Jar::default();
    let page = url("https://example.com/");
    let now = SystemTime::now();
    let line = |index: usize| {
        let lifetime = if index == 5 { "; Max-Age=1" } else { "" };
        format!("c{index}=1{lifetime}")
    };
    for index in 0..180 {
        jar.remember_at(&page, &[Field::new("set-cookie", line(index))], now);
    }
    let later = now + Duration::from_secs(2);
    jar.remember_at(&page, &[Field::new("set-cookie", line(180))], later);
    assert_eq!(jar.store().cookies.len(), 180, "the expired one went first");
    jar.remember_at(&page, &[Field::new("set-cookie", line(181))], later);
    let kept: Vec<String> = jar.export().into_iter().map(|cookie| cookie.name).collect();
    assert_eq!(kept.len(), 150);
    assert_eq!(kept.first().map(String::as_str), Some("c32"));
}
