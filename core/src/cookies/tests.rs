use twinr_h2::Field;
use url::Url;

use super::{Context, Cookie, Jar, SameSite};

mod rules;

/// A navigation the user started: no initiator, a safe method.
pub(super) const TYPED: Context = Context {
    same_site: true,
    safe: true,
};

pub(super) fn url(text: &str) -> Url {
    Url::parse(text).unwrap()
}

/// `jar` after every `set-cookie` in `lines` arrived from `from`, in order.
pub(super) fn jar_from(from: &str, lines: &[&str]) -> Jar {
    let jar = Jar::default();
    for line in lines {
        jar.remember(&url(from), &[Field::new("set-cookie", (*line).to_owned())]);
    }
    jar
}

pub(super) fn sent(jar: &Jar, to: &str) -> Option<String> {
    jar.header(&url(to), TYPED)
}

/// Two cookies as Playwright's `context.cookies()` writes them, with a field twinr ignores.
const EXPORTED: &str = r#"[
  {"name": "cf_clearance", "value": "abc", "domain": ".example.com", "path": "/", "expires": 4102444800.5,
   "httpOnly": true, "secure": true, "sameSite": "None", "size": 15},
  {"name": "host", "value": "1", "domain": "example.com", "path": "/", "expires": -1,
   "httpOnly": false, "secure": true, "sameSite": "Lax"}
]"#;

#[test]
fn browser_exports_load_with_domain_and_host_only_scope() {
    let jar = Jar::default();
    let cookies: Vec<Cookie> = serde_json::from_str(EXPORTED).unwrap();
    jar.import(cookies).unwrap();
    assert_eq!(
        sent(&jar, "https://example.com/").as_deref(),
        Some("cf_clearance=abc; host=1")
    );
    assert_eq!(
        sent(&jar, "https://www.example.com/").as_deref(),
        Some("cf_clearance=abc")
    );
    assert_eq!(sent(&jar, "https://example.org/"), None);
}

#[test]
fn export_round_trips_through_json() {
    let jar = Jar::default();
    jar.import(serde_json::from_str::<Vec<Cookie>>(EXPORTED).unwrap())
        .unwrap();
    let exported = jar.export();
    let clearance = exported
        .iter()
        .find(|cookie| cookie.name == "cf_clearance")
        .unwrap();
    assert_eq!(clearance.domain, ".example.com");
    assert!((clearance.expires - 4_102_444_800.5).abs() < 1e-3);
    assert!(clearance.http_only && clearance.secure);
    assert_eq!(clearance.same_site, Some(SameSite::None));
    let host = exported
        .iter()
        .find(|cookie| cookie.name == "host")
        .unwrap();
    assert_eq!((host.domain.as_str(), host.expires), ("example.com", -1.0));

    let again = Jar::default();
    let json = serde_json::to_string(&exported).unwrap();
    again
        .import(serde_json::from_str::<Vec<Cookie>>(&json).unwrap())
        .unwrap();
    let mut first = jar.export();
    let mut second = again.export();
    first.sort_by(|a, b| a.name.cmp(&b.name));
    second.sort_by(|a, b| a.name.cmp(&b.name));
    assert_eq!(first, second);
}

#[test]
fn set_cookie_is_kept_and_longer_paths_go_first() {
    let jar = Jar::default();
    let page = url("https://example.com/shop/cart");
    jar.remember(
        &page,
        &[
            Field::new("set-cookie", "a=1; Path=/"),
            Field::new("content-type", "text/html"),
            Field::new("set-cookie", "b=2; Path=/shop"),
            Field::new("set-cookie", "c=3; Path=/; Max-Age=0"),
            Field::new("set-cookie", "d=4; Domain=other.com"),
        ],
    );
    assert_eq!(jar.header(&page, TYPED).as_deref(), Some("b=2; a=1"));
    assert_eq!(sent(&jar, "https://example.com/").as_deref(), Some("a=1"));
}

#[test]
fn cookies_go_out_longer_paths_first_then_oldest_first_across_domains() {
    let jar = jar_from(
        "https://www.example.com/a/b",
        &[
            "h1=1",
            "d1=1; Domain=example.com; Path=/",
            "h2=1; Path=/",
            "d2=1; Domain=example.com; Path=/a",
        ],
    );
    assert_eq!(
        sent(&jar, "https://www.example.com/a/b").as_deref(),
        Some("h1=1; d2=1; d1=1; h2=1")
    );
}

#[test]
fn host_only_and_domain_cookies_of_one_name_live_side_by_side() {
    let jar = jar_from(
        "https://example.com/",
        &["x=host", "x=domain; Domain=example.com", "y=1", "x=again"],
    );
    assert_eq!(
        sent(&jar, "https://example.com/").as_deref(),
        Some("x=again; x=domain; y=1")
    );
    assert_eq!(
        sent(&jar, "https://www.example.com/").as_deref(),
        Some("x=domain")
    );
    assert_eq!(jar.export().len(), 3);
}

#[test]
fn expired_imports_are_skipped_and_bad_domains_refused() {
    let jar = Jar::default();
    let expired = Cookie {
        name: "old".to_owned(),
        value: "1".to_owned(),
        domain: "example.com".to_owned(),
        path: "/".to_owned(),
        expires: 1.0,
        http_only: false,
        secure: false,
        same_site: None,
    };
    jar.import([expired.clone()]).unwrap();
    assert_eq!(sent(&jar, "https://example.com/"), None);
    let nowhere = Cookie {
        domain: "exa mple.com".to_owned(),
        ..expired
    };
    assert!(jar.import([nowhere]).is_err());
}
