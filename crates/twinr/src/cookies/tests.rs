use std::time::{Duration, SystemTime, UNIX_EPOCH};

use twinr_h2::Field;
use url::Url;

use super::{Context, Cookie, Jar, Priority, SameSite};
use crate::Error;

const TYPED: Context = Context::SameSite;

const EXPORTED: &str = r#"[
  {"name": "cf_clearance", "value": "abc", "domain": ".example.com", "path": "/", "expires": 4102444800.5,
   "httpOnly": true, "secure": true, "sameSite": "None", "size": 15},
  {"name": "host", "value": "1", "domain": "example.com", "path": "/", "expires": -1,
   "httpOnly": false, "secure": true, "sameSite": "Lax"}
]"#;

fn url(text: &str) -> Url {
    Url::parse(text).unwrap()
}

fn jar_from(from: &str, lines: &[&str]) -> Jar {
    let jar = Jar::default();
    for line in lines {
        let header = [Field::new("set-cookie", (*line).to_owned())];
        jar.remember((&url(from), &header), (None, false), SystemTime::now());
    }
    jar
}

fn sent(jar: &Jar, to: &str) -> String {
    let header = jar.header(&url(to), (TYPED, None), SystemTime::now());
    header.unwrap_or_else(|| "-".to_owned())
}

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
        priority: Priority::Medium,
        partition_key: None,
    }
}

#[test]
fn browser_exports_load_with_their_scope_and_round_trip() {
    let jar = Jar::default();
    let cookies: Vec<Cookie> = serde_json::from_str(EXPORTED).unwrap();
    jar.import(cookies.clone()).unwrap();
    let both = sent(&jar, "https://example.com/");
    assert_eq!(both, "cf_clearance=abc; host=1");
    let sub = sent(&jar, "https://www.example.com/");
    assert_eq!(sub, "cf_clearance=abc");
    assert_eq!(sent(&jar, "https://example.org/"), "-");
    assert_eq!(jar.export(), cookies);
    let again = Jar::default();
    let json = serde_json::to_string(&jar.export()).unwrap();
    again
        .import(serde_json::from_str::<Vec<Cookie>>(&json).unwrap())
        .unwrap();
    assert_eq!(again.export(), cookies);
}

#[test]
fn set_cookie_is_sent_longer_paths_first_then_oldest_first() {
    let page = url("https://example.com/shop/cart");
    let lines = [
        Field::new("set-cookie", "a=1; Path=/"),
        Field::new("content-type", "text/html"),
        Field::new("set-cookie", "b=2; Path=/shop"),
        Field::new("set-cookie", "c=3; Path=/; Max-Age=0"),
        Field::new("set-cookie", "d=4; Domain=other.com"),
    ];
    let jar = Jar::default();
    jar.remember((&page, &lines), (None, false), SystemTime::now());
    assert_eq!(sent(&jar, "https://example.com/shop/cart"), "b=2; a=1");
    assert_eq!(sent(&jar, "https://example.com/"), "a=1");
    let domains = [
        "h1=1",
        "d1=1; Domain=example.com; Path=/",
        "h2=1; Path=/",
        "d2=1; Domain=example.com; Path=/a",
    ];
    let mixed = jar_from("https://www.example.com/a/b", &domains);
    let order = sent(&mixed, "https://www.example.com/a/b");
    assert_eq!(order, "h1=1; d2=1; d1=1; h2=1");
    let names = ["x=host", "x=domain; Domain=example.com", "y=1", "x=again"];
    let side = jar_from("https://example.com/", &names);
    let host = sent(&side, "https://example.com/");
    assert_eq!(host, "x=again; x=domain; y=1");
    assert_eq!(sent(&side, "https://www.example.com/"), "x=domain");
    assert_eq!(side.export().len(), 3);
}

#[test]
fn domains_on_a_public_suffix_and_broken_prefixes_are_refused() {
    let lines = [
        "a=1; Domain=co.uk",
        "b=2; Domain=example.co.uk",
        "c=3; Domain=.CO.UK",
    ];
    let jar = jar_from("https://www.example.co.uk/", &lines);
    assert_eq!(sent(&jar, "https://www.example.co.uk/"), "b=2");
    assert_eq!(sent(&jar, "https://other.co.uk/"), "-");
    let pages = jar_from("https://alice.github.io/", &["d=4; Domain=github.io"]);
    assert_eq!(sent(&pages, "https://alice.github.io/"), "-");
    let local = jar_from("https://localhost/", &["e=5; Domain=localhost"]);
    assert_eq!(sent(&local, "https://localhost/"), "e=5");
    assert_eq!(sent(&local, "https://a.localhost/"), "-");
    let prefixed = jar_from(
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
    let kept = sent(&prefixed, "https://example.com/x/y");
    assert_eq!(kept, "__Host-ok=1; __Secure-ok=1; none=1");
}

#[test]
fn same_site_rules_follow_the_navigation() {
    let lines = [
        "strict=1; SameSite=Strict",
        "lax=1; SameSite=Lax",
        "none=1; SameSite=None; Secure",
        "plain=1",
    ];
    let jar = jar_from("https://example.com/", &lines);
    let now = SystemTime::now();
    let at = |same_site, safe, when| {
        let header = jar.header(
            &url("https://example.com/"),
            (
                if same_site {
                    Context::SameSite
                } else {
                    Context::CrossSiteNavigation { safe }
                },
                None,
            ),
            when,
        );
        header.unwrap_or_default()
    };
    assert_eq!(at(true, true, now), "strict=1; lax=1; none=1; plain=1");
    assert_eq!(at(true, false, now), "strict=1; lax=1; none=1; plain=1");
    assert_eq!(at(false, true, now), "lax=1; none=1; plain=1");
    assert_eq!(at(false, false, now), "none=1; plain=1");
    assert_eq!(at(false, false, now + Duration::from_secs(121)), "none=1");
}

#[test]
fn imports_are_checked_all_or_nothing_and_expired_ones_skipped() {
    let jar = Jar::default();
    let bad = [
        Cookie {
            path: "x".to_owned(),
            ..cookie("path", "example.com")
        },
        cookie("suffix", ".co.uk"),
        cookie("ip", ".127.0.0.1"),
        cookie("space", "exa mple.com"),
        cookie("coded dot", "%2eexample.com"),
        cookie("two dots", "..example.com"),
        cookie("__Host-scoped", ".example.com"),
        Cookie {
            expires: f64::NAN,
            ..cookie("nan", "example.com")
        },
        Cookie {
            secure: false,
            same_site: Some(SameSite::None),
            ..cookie("none", "example.com")
        },
        Cookie {
            secure: false,
            ..cookie("__Secure-plain", "example.com")
        },
    ];
    for refused in bad {
        let name = refused.name.clone();
        let imported = jar.import([cookie("good", "example.com"), refused]);
        assert!(matches!(imported, Err(Error::Cookie(_))), "{name}");
    }
    assert_eq!(sent(&jar, "https://example.com/"), "-");
    jar.import([cookie("a", "example.com")]).unwrap();
    let stale = Cookie {
        value: "old".to_owned(),
        expires: 1.0,
        ..cookie("a", "example.com")
    };
    jar.import([
        stale.clone(),
        Cookie {
            name: "old".to_owned(),
            ..stale
        },
    ])
    .unwrap();
    assert_eq!(sent(&jar, "https://example.com/"), "a=1");
}

#[test]
fn expired_cookies_delete_lifetimes_cap_and_crowds_lose_their_oldest() {
    let lines = ["gone=1", "kept=1; Max-Age=999999999", "gone=1; Max-Age=0"];
    let jar = jar_from("https://example.com/", &lines);
    assert_eq!(sent(&jar, "https://example.com/"), "kept=1");
    let kept = jar.export().into_iter().next().unwrap();
    let cap = SystemTime::now() + Duration::from_hours(400 * 24);
    let cap = cap.duration_since(UNIX_EPOCH).unwrap().as_secs_f64();
    assert!(kept.expires <= cap + 1.0, "{}", kept.expires);

    let crowd = Jar::default();
    let page = url("https://example.com/");
    let now = SystemTime::now();
    let set = |index: usize, when| {
        let lifetime = if index == 5 { "; Max-Age=1" } else { "" };
        let line = Field::new("set-cookie", format!("c{index}=1{lifetime}"));
        crowd.remember((&page, &[line]), (None, false), when);
    };
    (0..180).for_each(|index| set(index, now));
    set(180, now + Duration::from_secs(2));
    assert_eq!(crowd.lock().len(), 180, "the expired one went first");
    set(181, now + Duration::from_secs(2));
    let names: Vec<String> = crowd
        .export()
        .into_iter()
        .map(|cookie| cookie.name)
        .collect();
    assert_eq!(
        (names.len(), names.first().map(String::as_str)),
        (150, Some("c32"))
    );
}

#[test]
fn crowds_lose_the_cookies_set_or_sent_least_recently() {
    let crowd = Jar::default();
    let page = url("https://example.com/");
    let now = SystemTime::now();
    let set = |index: usize, when| {
        let path = if index < 30 { "/sent" } else { "/unsent" };
        let line = Field::new("set-cookie", format!("c{index}=1; Path={path}"));
        crowd.remember((&page, &[line]), (None, false), when);
    };
    (0..180).for_each(|index| set(index, now));
    let later = now + Duration::from_secs(1);
    let accessed = crowd.header(&url("https://example.com/sent"), (TYPED, None), later);
    assert_eq!(accessed.map(|header| header.split("; ").count()), Some(30));
    set(180, now + Duration::from_secs(2));
    let names: Vec<String> = crowd
        .export()
        .into_iter()
        .map(|cookie| cookie.name)
        .collect();
    let survivors = (0..30).chain(61..=180).map(|index| format!("c{index}"));
    assert_eq!(names, survivors.collect::<Vec<_>>());
}

#[test]
fn plain_http_leaves_a_secure_cookie_of_the_same_name_alone() {
    let jar = jar_from(
        "https://www.example.com/",
        &["sid=secure; Secure; Domain=example.com; Path=/"],
    );
    let plain = |line: &str| {
        let header = [Field::new("set-cookie", line.to_owned())];
        jar.remember(
            (&url("http://shop.example.com/a/b"), &header),
            (None, false),
            SystemTime::now(),
        );
    };
    plain("sid=forged; Path=/");
    plain("sid=gone; Path=/a; Max-Age=0");
    plain("other=1; Path=/");
    assert_eq!(
        sent(&jar, "https://shop.example.com/a/"),
        "sid=secure; other=1"
    );
}
