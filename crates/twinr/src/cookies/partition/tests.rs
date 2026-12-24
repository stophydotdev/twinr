use std::time::SystemTime;

use twinr_h2::Field;
use url::Url;

use super::super::{Context, Jar};
use super::{Cookie, CookiePartitionKey};
use crate::Error;
use crate::site::{Ancestors, Document};

const TRACKER: &str = "https://t.example.org/";

fn url(text: &str) -> Url {
    Url::parse(text).unwrap()
}

fn on(page: &str) -> Ancestors {
    Document::top(url(page)).within
}

fn set(jar: &Jar, line: &str, within: Option<&Ancestors>) {
    let line = [Field::new("set-cookie", line.to_owned())];
    let from = (within, within.is_some());
    jar.remember((&url(TRACKER), &line), from, SystemTime::now());
}

fn sent(jar: &Jar, within: Option<&Ancestors>) -> String {
    let context = within.map_or(Context::SameSite, |_| Context::CrossSitePage);
    let header = jar.header(&url(TRACKER), (context, within), SystemTime::now());
    header.unwrap_or_else(|| "-".to_owned())
}

#[test]
fn a_partitioned_cookie_goes_only_where_it_was_set() {
    let (jar, a, b) = (
        Jar::default(),
        on("https://example.com/"),
        on("https://example.net/"),
    );
    let line = |value: &str| format!("id={value}; Path=/; Secure; SameSite=None");
    set(&jar, &line("shared"), Some(&a));
    set(&jar, &(line("a") + "; Partitioned"), Some(&a));
    set(&jar, &(line("b") + "; partitioned"), Some(&b));
    set(&jar, &(line("own") + "; Partitioned"), None);
    assert_eq!(sent(&jar, Some(&a)), "id=shared; id=a");
    assert_eq!(
        sent(&jar, Some(&on("https://www.example.com:8443/x"))),
        "id=shared; id=a"
    );
    assert_eq!(sent(&jar, Some(&b)), "id=shared; id=b");
    assert_eq!(sent(&jar, Some(&on("http://example.com/"))), "id=shared");
    assert_eq!(sent(&jar, None), "id=shared; id=own");
    set(&jar, &(line("") + "; Partitioned; Max-Age=0"), Some(&a));
    assert_eq!(sent(&jar, Some(&a)), "id=shared");
    assert_eq!(sent(&jar, Some(&b)), "id=shared; id=b");
}

#[test]
fn a_site_framed_in_another_is_apart_from_its_own_pages() {
    let jar = Jar::default();
    let own = on(TRACKER);
    let through = Document::framed(url("https://example.com/"), &own).within;
    let line = "id=framed; Secure; SameSite=None; Partitioned";
    set(&jar, line, Some(&through));
    assert_eq!(sent(&jar, Some(&through)), "id=framed");
    assert_eq!(sent(&jar, Some(&own)), "-");
    assert_eq!(sent(&jar, None), "-");
}

#[test]
fn a_partitioned_cookie_must_be_secure_and_is_refused_under_an_opaque_page() {
    let jar = Jar::default();
    set(&jar, "id=1; Partitioned", None);
    assert_eq!(sent(&jar, None), "-");
    let line = "id=1; Secure; SameSite=None; Partitioned";
    set(&jar, line, Some(&on("data:,x")));
    assert_eq!(jar.export(), []);
}

fn imported(partition: &str) -> Result<Vec<Cookie>, Error> {
    let cookie = format!(
        r#"[{{"name": "cf_clearance", "value": "1", "domain": ".example.com", "secure": true, {partition}}}]"#
    );
    let jar = Jar::default();
    jar.import(serde_json::from_str::<Vec<Cookie>>(&cookie).unwrap())?;
    Ok(jar.export())
}

#[test]
fn devtools_and_playwright_partitions_import() {
    let key = |site: &str, crosses| {
        Some(CookiePartitionKey {
            top_level_site: site.to_owned(),
            has_cross_site_ancestor: crosses,
        })
    };
    let (own, other) = ("https://example.com", "https://example.net");
    for (partition, expected) in [
        (
            r#""partitionKey": {"topLevelSite": "https://example.net", "hasCrossSiteAncestor": false}"#,
            key(other, false),
        ),
        (r#""partitionKey": "https://example.com""#, key(own, false)),
        (
            r#""partitionKey": "https://www.example.net/x""#,
            key(other, true),
        ),
        (
            r#""partitionKey": "https://example.com", "_crHasCrossSiteAncestor": true"#,
            key(own, true),
        ),
        (r#""partitionKey": null"#, None),
    ] {
        let kept = imported(partition).unwrap();
        assert_eq!(kept[0].partition_key, expected, "{partition}");
        let text = serde_json::to_string(&kept).unwrap();
        assert_eq!(serde_json::from_str::<Vec<Cookie>>(&text).unwrap(), kept);
    }
    for unknown in [
        r#""partitionKey": "nowhere""#,
        r#""partitionKeyOpaque": true"#,
    ] {
        let refused = imported(unknown);
        assert!(matches!(refused, Err(Error::Cookie(_))), "{refused:?}");
    }
}
