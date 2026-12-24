use std::collections::BTreeMap;

use twinr_h2::Field;

use super::{fields, get};
use crate::cache::Placed;
use crate::tests::server::{Quirk, Reply, Seen, Server};
use crate::{CacheMode, Cached, RequestBuilder, Session};

/// What Chromium 159 sent `localhost` over each protocol for the requests below: every header's
/// name, and the value of those the cache adds.
const CAPTURED: &str = include_str!("chromium-159.capture.json");
const ADDED: [&str; 4] = [
    "pragma",
    "cache-control",
    "if-none-match",
    "if-modified-since",
];

fn stale(seen: &Seen) -> Reply {
    if seen.header("if-none-match") == "\"v1\"" {
        return Reply::status(304).with("etag", "\"v1\"");
    }
    let page = Reply::ok("page").with("cache-control", "no-cache");
    let page = page.with("etag", "\"v1\"").with("set-cookie", "a=1");
    page.with("last-modified", "Mon, 01 Jan 2024 00:00:00 GMT")
}

fn sent(seen: &Seen) -> Vec<String> {
    let headers = seen.headers.iter();
    let headers = headers.filter(|(name, _)| !name.starts_with(':'));
    let shown = headers.map(|(name, value)| {
        if ADDED.contains(&name.as_str()) {
            format!("{name}: {value}")
        } else {
            name.clone()
        }
    });
    shown.collect()
}

type Captured = BTreeMap<String, BTreeMap<String, Vec<String>>>;

#[tokio::test]
async fn validators_and_reload_headers_go_where_chromium_sends_them() {
    let captured: Captured = serde_json::from_str(CAPTURED).unwrap();
    for (protocol, quirk) in [("h2", Quirk::None), ("h1", Quirk::Http1)] {
        sends_as_captured(quirk, &captured[protocol]).await;
    }
}

async fn sends_as_captured(quirk: Quirk, captured: &BTreeMap<String, Vec<String>>) {
    let server = Server::start_with(quirk, stale).await;
    let session = server.chrome().cache(1 << 20).build().unwrap();
    let tab = session.tab();
    let url = server.url("/");
    tab.open(&url).await.unwrap();
    let navigation = |mode| {
        let request = session.get(&url).header("referer", url.clone());
        request.header("sec-fetch-user", "").cache_mode(mode)
    };
    let fetch = |mode| tab.fetch("GET", &url).cache_mode(mode);
    let cases: [(&str, RequestBuilder); 6] = [
        ("fetch", fetch(CacheMode::Default)),
        ("fetch no-cache", fetch(CacheMode::Revalidate)),
        ("fetch reload", fetch(CacheMode::Reload)),
        ("fetch no-store", fetch(CacheMode::NoStore)),
        ("navigation", navigation(CacheMode::Default)),
        ("navigation reload", navigation(CacheMode::Revalidate)),
    ];
    for (name, request) in cases {
        request.send().await.unwrap();
        let mut ours = sent(server.seen().last().unwrap());
        ours.retain(|header| header != "sec-fetch-user");
        let theirs: Vec<String> = captured[name].iter().map(|line| lowered(line)).collect();
        assert_eq!(ours, theirs, "{name} {captured:?}");
    }
}

/// `line` with its header's name in lowercase.
fn lowered(line: &str) -> String {
    match line.split_once(": ") {
        Some((name, value)) => format!("{}: {value}", name.to_ascii_lowercase()),
        None => line.to_ascii_lowercase(),
    }
}

#[test]
fn headers_are_cased_for_http1_and_never_sent_twice() {
    let placed = || Placed::new(CacheMode::Reload, fields("if-none-match: \"v1\""));
    let names = |headers: Vec<Field>| -> Vec<String> {
        let names = headers.iter();
        let names = names.map(|field| String::from_utf8_lossy(&field.name).into_owned());
        names.collect()
    };
    let http1 = fields("Host: a\nConnection: keep-alive\nAccept: */*\nCookie: a=1");
    let expected = [
        "Host",
        "Connection",
        "Pragma",
        "Cache-Control",
        "Accept",
        "Cookie",
        "If-None-Match",
    ];
    assert_eq!(names(placed().among(http1, true)), expected);
    let set = fields("accept: */*\ncache-control: no-store\npriority: u=0\nte: trailers");
    let http2 = [
        "accept",
        "cache-control",
        "pragma",
        "if-none-match",
        "priority",
        "te",
    ];
    assert_eq!(names(placed().among(set, false)), http2);
}

async fn asked(session: &Session, url: &str, mode: CacheMode) -> Option<Cached> {
    let request = session.get(url).cache_mode(mode);
    request.send().await.unwrap().cached
}

#[tokio::test]
async fn a_mode_or_the_callers_own_headers_say_how_the_cache_is_used() {
    let server = Server::start(|seen| match seen.header("if-none-match") {
        "\"v1\"" => Reply::status(304),
        _ => Reply::ok("page")
            .with("etag", "\"v1\"")
            .with("cache-control", "max-age=60, immutable"),
    })
    .await;
    let session = server.chrome().cache(1 << 20).build().unwrap();
    let url = server.url("/");
    let (fresh, checked) = (Some(Cached::Fresh), Some(Cached::Revalidated));
    assert_eq!(asked(&session, &url, CacheMode::NoStore).await, None);
    assert_eq!(asked(&session, &url, CacheMode::Reload).await, None);
    assert_eq!(asked(&session, &url, CacheMode::Default).await, fresh);
    assert_eq!(asked(&session, &url, CacheMode::Revalidate).await, checked);
    assert_eq!(asked(&session, &url, CacheMode::NoStore).await, None);
    for (name, value, cached) in [
        ("cache-control", "max-age=0", checked),
        ("cache-control", "no-cache", None),
        ("pragma", "no-cache", None),
        ("range", "bytes=0-1", None),
        ("cache-control", "no-store", None),
    ] {
        let request = session.get(&url).header(name, value);
        assert_eq!(
            request.send().await.unwrap().cached,
            cached,
            "{name}: {value}"
        );
    }
    let own = session.get(&url).header("if-none-match", "\"v1\"");
    let own = own.send().await.unwrap();
    assert_eq!((own.status, own.cached), (304, None));
    assert_eq!(get(&session, &url).await.cached, fresh);
}
