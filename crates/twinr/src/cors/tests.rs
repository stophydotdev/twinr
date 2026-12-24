use bytes::Bytes;
use tokio::time::{Duration, Instant};
use twinr_h2::Field;
use url::Url;

use super::{Ask, CorsError, Leaves, check, is_safelisted};
use crate::cors::Leave;
use crate::navigation::Hop;

const ORIGIN: &str = "https://a.test";

fn fields(lines: &[(&str, &str)]) -> Vec<Field> {
    let fields = lines.iter();
    fields
        .map(|(name, value)| Field::new((*name).to_owned(), (*value).to_owned()))
        .collect()
}

fn ask(method: &str, headers: &[(&str, &str)]) -> Option<Ask> {
    Ask::of(&Hop {
        method: method.to_owned(),
        url: url("/"),
        headers: fields(headers),
        body: Bytes::new(),
        upload: None,
    })
}

fn url(path: &str) -> Url {
    Url::parse("https://b.test").unwrap().join(path).unwrap()
}

fn leave(lines: &[(&str, &str)], includes: bool) -> Result<Leave, CorsError> {
    let mut headers = fields(lines);
    headers.extend(fields(&[
        ("access-control-allow-origin", ORIGIN),
        ("access-control-allow-credentials", "true"),
    ]));
    Leave::read((204, &headers), (ORIGIN, includes), Instant::now())
}

#[test]
fn only_what_cors_lists_as_safe_goes_without_asking() {
    let long = "a".repeat(129);
    for (name, value, safe) in [
        ("accept", "application/json", true),
        ("accept", "a/b; q=\"1\"", false),
        ("accept", &long, false),
        ("content-type", "Text/Plain;charset=UTF-8", true),
        ("content-type", "application/json", false),
        ("content-language", "de, en;q=0.5", true),
        ("content-language", "de_DE", false),
        ("range", "bytes=0-499", true),
        ("range", "bytes=500-", true),
        ("range", "bytes=-500", false),
        ("range", "bytes=9-1", false),
        ("range", "bytes=0-99999999999999999999", false),
        ("range", "bytes=+1-2", false),
        ("x-a", "1", false),
    ] {
        let judged = is_safelisted(name, value.as_bytes());
        assert_eq!(judged, safe, "{name}: {value}");
    }
}

#[test]
fn a_preflight_asks_for_the_method_and_the_unsafe_headers_sorted() {
    assert_eq!(ask("POST", &[("accept", "a/b"), ("referer", "x")]), None);
    assert_eq!(ask("GET", &[("user-agent", "x"), ("sec-ch-ua", "x")]), None);
    let asked = ask("PUT", &[("x-b", "1"), ("authorization", "1"), ("x-b", "2")]);
    let asked = asked.unwrap();
    assert_eq!(asked.headers, ["authorization", "x-b"]);
    let languages = "de".repeat(64);
    let safe = vec![("content-language", languages.as_str()); 9];
    let long = ask("GET", &safe).unwrap();
    assert_eq!(long.headers, ["content-language"], "1024 bytes are safe");
}

#[test]
fn an_answer_is_read_only_by_the_origin_it_names() {
    let allowed = |origin: &str| fields(&[("access-control-allow-origin", origin)]);
    assert_eq!(check(&allowed("*"), ORIGIN, false), Ok(()));
    assert_eq!(check(&allowed(ORIGIN), ORIGIN, false), Ok(()));
    assert_eq!(check(&allowed("null"), "null", false), Ok(()));
    assert_eq!(check(&[], ORIGIN, false), Err(CorsError::NoAllowOrigin));
    let wildcard = check(&allowed("*"), ORIGIN, true);
    assert_eq!(wildcard, Err(CorsError::WildcardWithCredentials));
    let silent = check(&allowed(ORIGIN), ORIGIN, true);
    assert_eq!(silent, Err(CorsError::AllowCredentials));
    let twice = [allowed(ORIGIN), allowed(ORIGIN)].concat();
    let both = format!("{ORIGIN}, {ORIGIN}");
    let twice = check(&twice, ORIGIN, false);
    assert_eq!(twice, Err(CorsError::AllowOrigin(both)));
}

#[test]
fn leave_covers_the_methods_and_headers_it_lists() {
    let (methods, headers) = (
        "access-control-allow-methods",
        "access-control-allow-headers",
    );
    let put = ask("PUT", &[("x-a", "1")]).unwrap();
    let listed = leave(&[(methods, "GET, PUT"), (headers, "X-A")], true).unwrap();
    assert_eq!(listed.covers(&put, true), Ok(()));
    let lower = leave(&[(methods, "put"), (headers, "x-a")], false).unwrap();
    let refused = Err(CorsError::Method("PUT".to_owned()));
    let other = ask("GET", &[("x-b", "1")]).unwrap();
    let unlisted = Err(CorsError::Header("x-b".to_owned()));
    assert_eq!(listed.covers(&other, true), unlisted);
    assert_eq!(
        lower.covers(&put, false),
        refused,
        "methods keep their case"
    );
    let any = [(methods, "*"), (headers, "*")];
    assert_eq!(leave(&any, false).unwrap().covers(&put, false), Ok(()));
    assert_eq!(leave(&any, true).unwrap().covers(&put, true), refused);
    let token = ask("GET", &[("authorization", "1")]).unwrap();
    let unnamed = leave(&any, false).unwrap();
    assert_eq!(unnamed.covers(&token, false), Ok(()));
    let (leaves, now) = (Leaves::default(), Instant::now());
    let key = ("https://a.test", ORIGIN, &url("/"));
    leaves.keep(key, unnamed, now);
    assert!(
        !leaves.cover(key, (&token, false), now),
        "Chrome asks again"
    );
    let garbled = leave(&[(methods, "GET, P T")], false).unwrap_err();
    assert_eq!(garbled, CorsError::InvalidList(methods));
    let padded = leave(&[(methods, "GET, \u{a0}PUT")], false).unwrap_err();
    assert_eq!(padded, CorsError::InvalidList(methods));
}

#[tokio::test(start_paused = true)]
async fn an_answer_that_holds_for_no_time_takes_earlier_leave_back() {
    let (leaves, now, put) = (Leaves::default(), Instant::now(), ask("PUT", &[]).unwrap());
    let key = ("https://a.test", ORIGIN, &url("/"));
    for (age, holds) in [("60", true), ("0", false)] {
        let lines = [
            ("access-control-allow-methods", "PUT"),
            ("access-control-max-age", age),
        ];
        leaves.keep(key, leave(&lines, false).unwrap(), now);
        assert_eq!(leaves.cover(key, (&put, false), now), holds, "{age}");
    }
}

#[tokio::test(start_paused = true)]
async fn leave_is_kept_as_long_as_chrome_keeps_it_and_no_longer() {
    let put = ask("PUT", &[]).unwrap();
    let key = ("https://a.test", ORIGIN, &url("/"));
    for (age, seconds) in [
        (None, 5),
        (Some("60"), 60),
        (Some("99999999999"), 7200),
        (Some("soon"), 5),
        (Some("-1"), 0),
    ] {
        let mut lines = vec![("access-control-allow-methods", "PUT")];
        lines.extend(age.map(|age| ("access-control-max-age", age)));
        let (leaves, now) = (Leaves::default(), Instant::now());
        leaves.keep(key, leave(&lines, false).unwrap(), now);
        let last = now + Duration::from_secs(seconds);
        let before = last.checked_sub(Duration::from_millis(1)).unwrap().max(now);
        assert_eq!(
            leaves.cover(key, (&put, false), before),
            seconds > 0,
            "{age:?}"
        );
        assert!(!leaves.cover(key, (&put, false), last), "{age:?}");
        assert!(!leaves.cover(key, (&put, false), now), "it is forgotten");
    }
}

#[tokio::test]
async fn hostile_servers_cannot_grow_what_is_kept() {
    let (leaves, now) = (Leaves::default(), Instant::now());
    let given = leave(&[("access-control-allow-methods", "PUT")], false).unwrap();
    for asked in 0..200 * 40 {
        let (site, path) = (asked / 40, asked % 40);
        let site = format!("https://{site}.test");
        let key = (&*site, ORIGIN, &url(&path.to_string()));
        leaves.keep(key, given.clone(), now);
    }
    let kept = leaves.0.lock().unwrap();
    assert_eq!(kept.len(), super::preflight::MAX_SITES);
    assert!(kept.iter().all(|(_, entries)| entries.len() <= 32));
    drop(kept);
    let put = ask("PUT", &[]).unwrap();
    let long = url(&"a".repeat(1100));
    let far = ("https://a.test", ORIGIN, &long);
    leaves.keep(far, given, now);
    assert!(!leaves.cover(far, (&put, false), now));
    let names = vec!["x-a"; 2000].join(",");
    let lines = [
        ("access-control-allow-methods", "PUT"),
        ("access-control-allow-headers", &names),
    ];
    let key = ("https://a.test", ORIGIN, &url("/"));
    leaves.keep(key, leave(&lines, false).unwrap(), now);
    assert!(!leaves.cover(key, (&put, false), now));
}
