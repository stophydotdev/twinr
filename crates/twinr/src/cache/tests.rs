use std::time::{Duration, SystemTime};

use bytes::Bytes;
use twinr_h2::Field;
use url::Url;

use super::key::address;
use super::{Cache, Entry, Key, Selected, headers};
use crate::tests::server::Server;
use crate::{Cached, Response, Session};

/// 2024-06-15 12:00:00 GMT, when every response here was asked for and came.
const NOON: u64 = 1_718_452_800;

fn at(seconds: u64) -> SystemTime {
    SystemTime::UNIX_EPOCH + Duration::from_secs(NOON + seconds)
}

fn fields(lines: &str) -> Vec<Field> {
    let lines = lines.lines().filter_map(|line| line.split_once(": "));
    let fields = lines.map(|(name, value)| Field::new(name.to_owned(), value.to_owned()));
    fields.collect()
}

fn entry(status: u16, headers: &str, body: &'static [u8]) -> Entry {
    Entry {
        status,
        headers: fields(headers),
        body: Bytes::from_static(body),
        selected: Selected::none(),
        asked: at(0),
        answered: at(0),
        bodyless: false,
    }
}

fn key(path: &str) -> Key {
    let url = Url::parse(&format!("https://user:pass@example.com{path}#part")).unwrap();
    let sites = (String::new(), String::new());
    Key {
        url: address(&url),
        sites,
        apart: None,
        anonymous: false,
    }
}

/// The path of every request `server` saw.
fn paths(server: &Server) -> Vec<String> {
    server.seen().into_iter().map(|seen| seen.path).collect()
}

/// A response's body and how the cache served it.
fn served(response: &Response) -> (&[u8], Option<Cached>) {
    (&response.body, response.cached)
}

async fn get(session: &Session, url: &str) -> Response {
    session.get(url).send().await.unwrap()
}

#[test]
fn freshness_follows_max_age_then_expires_then_a_tenth_of_the_age() {
    let noon = "date: Sat, 15 Jun 2024 12:00:00 GMT";
    let day_old = "last-modified: Fri, 14 Jun 2024 12:00:00 GMT";
    let hour = "expires: Sat, 15 Jun 2024 13:00:00 GMT";
    for (status, headers, lasts) in [
        (200, "cache-control: public, MAX-AGE=60".to_owned(), 60),
        (200, format!("{hour}\ncache-control: max-age=60"), 60),
        (200, format!("{noon}\n{hour}"), 3600),
        (200, hour.to_owned(), 3600),
        (200, format!("expires: 0\n{day_old}"), 0),
        (200, format!("expires: -1\n{day_old}"), 0),
        (200, day_old.to_owned(), 8640),
        (203, day_old.to_owned(), 8640),
        (404, day_old.to_owned(), 0),
        (404, "cache-control: max-age=5".to_owned(), 5),
        (200, format!("{day_old}\ncache-control: must-revalidate"), 0),
        (
            200,
            "last-modified: Sat, 15 Jun 2030 12:00:00 GMT".to_owned(),
            0,
        ),
        (200, "cache-control: no-cache, max-age=60".to_owned(), 0),
        (
            200,
            "cache-control: max-age=60\npragma: no-cache".to_owned(),
            0,
        ),
        (
            200,
            "cache-control: max-age=60, immutable\npragma: no-cache".to_owned(),
            60,
        ),
        (200, "cache-control: max-age=60\nage: 50".to_owned(), 10),
        (
            200,
            "cache-control: max-age=60\nage: 99999999999999".to_owned(),
            0,
        ),
        (200, "cache-control: max-age=60\nage: -5".to_owned(), 60),
        (
            200,
            "cache-control: max-age=60\ndate: Sat, 15 Jun 2024 11:59:20 GMT".to_owned(),
            20,
        ),
        (200, "cache-control: max-age=-1".to_owned(), 0),
        (200, String::new(), 0),
        (302, String::new(), 0),
        (302, "cache-control: max-age=9".to_owned(), 9),
    ] {
        let entry = entry(status, &headers, b"");
        assert!(!entry.is_fresh(at(lasts)), "{status} {headers:?}");
        let before = lasts == 0 || entry.is_fresh(at(lasts - 1));
        assert!(before, "{status} {headers:?}");
    }
    for forever in [300, 301, 308, 410] {
        assert!(entry(forever, "", b"").is_fresh(at(1 << 32)), "{forever}");
    }
}

#[test]
fn only_what_can_be_used_again_is_kept() {
    let fresh = "cache-control: max-age=60";
    for (status, headers, useful) in [
        (200, fresh, true),
        (200, "etag: \"v1\"", true),
        (200, "cache-control: no-cache\netag: \"v1\"", true),
        (200, "cache-control: no-cache", false),
        (
            200,
            "cache-control: max-age=60, No-Store\netag: \"v1\"",
            false,
        ),
        (404, "etag: \"v1\"", false),
        (206, fresh, false),
        (304, fresh, false),
        (401, fresh, false),
        (407, fresh, false),
        (416, fresh, false),
        (503, fresh, false),
        (301, "", true),
    ] {
        let kept = entry(status, headers, b"").is_useful();
        assert_eq!(kept, useful, "{status} {headers:?}");
    }
}

#[test]
fn a_304_renews_headers_but_never_the_bodys_own() {
    let came = "etag: \"v1\"\ncontent-type: text/html\nset-cookie: a=1\nx-old: 1\ndate: then\n\
        connection: close\nstrict-transport-security: max-age=1";
    let kept = headers::kept(&fields(came));
    let old = fields("etag: \"v1\"\ncontent-type: text/html\nx-old: 1\ndate: then");
    assert_eq!(kept, old);
    let renewal = "etag: \"v2\"\ncontent-type: text/plain\ncontent-length: 0\ndate: now\n\
        x-content-type-options: nosniff\nx-new: 1\nset-cookie: b=2";
    let updated = headers::updated(&kept, fields(renewal));
    let expected = "etag: \"v1\"\ncontent-type: text/html\nx-old: 1\ndate: now\nx-new: 1\n\
        set-cookie: b=2";
    assert_eq!(updated, fields(expected));
}

#[test]
fn a_slow_older_response_never_replaces_a_newer_one() {
    let cache = Cache::new(1 << 20);
    let asked = |seconds, body| Entry {
        asked: at(seconds),
        ..entry(200, "", body)
    };
    let (slow, quick) = (cache.loading(&key("/")), cache.loading(&key("/")));
    cache.insert(key("/"), asked(1, b"new"), &quick);
    cache.insert(key("/"), asked(0, b"old"), &slow);
    cache.remove(&key("/"), at(0));
    assert_eq!(cache.get(&key("/")).unwrap().body, "new");
    cache.insert(key("/"), asked(2, b"newest"), &quick);
    assert_eq!(cache.get(&key("/")).unwrap().body, "newest");
}

#[test]
fn the_least_recently_used_go_first_and_nothing_outgrows_the_limit() {
    let body = &[0; 1000];
    let bytes = key("/a").bytes() + entry(200, "", body).bytes();
    let cache = Cache::new(2 * bytes + 1);
    let keep = |path, content| {
        let key = key(path);
        let loading = cache.loading(&key);
        cache.insert(key, entry(200, "", content), &loading);
    };
    let kept = || ["/a", "/b", "/c"].map(|path| cache.lock().kept.contains_key(&key(path)));
    keep("/a", body);
    keep("/b", body);
    assert!(cache.get(&key("/a")).is_some());
    keep("/c", body);
    assert_eq!(kept(), [true, false, true]);
    keep("/c", body);
    assert_eq!(cache.lock().bytes, 2 * bytes);
    keep("/c", &[0; 4000]);
    assert_eq!(kept(), [true, false, false]);
    cache.remove(&key("/a"), at(0));
    let state = cache.lock();
    assert_eq!((state.bytes, state.used.len()), (0, 0));
}

#[test]
fn a_response_still_loading_when_its_url_is_invalidated_is_not_kept() {
    let cache = Cache::new(1 << 20);
    let url = Url::parse("https://example.com/a").unwrap();
    assert_eq!(key("/a").url, address(&url));
    let [stale, other] = ["/a", "/b"].map(|path| cache.loading(&key(path)));
    cache.invalidate(&url);
    cache.insert(key("/a"), entry(200, "", b"old"), &stale);
    cache.insert(key("/b"), entry(200, "", b"kept"), &other);
    assert!(cache.get(&key("/a")).is_none());
    assert!(cache.get(&key("/b")).is_some());
    drop((stale, other));
    drop(cache.loading(&key("/c")));
    drop(cache.loading(&key("/c")));
    assert_eq!(cache.lock().loading.len(), 1);
}

mod isolation;
mod manage;
mod modes;
mod pages;
mod served;
mod streams;
