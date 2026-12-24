use std::time::{Duration, SystemTime};

use twinr_h2::Field;
use url::Url;

use super::super::Jar;
use crate::site::Document;

const PAGE: &str = "https://www.example.com/shop/cart";
const GONE: &str = "Expires=Thu, 01 Jan 1970 00:00:00";

fn top(url: &str) -> Document {
    Document::top(Url::parse(url).unwrap())
}

fn framed(url: &str, above: &str) -> Document {
    Document::framed(Url::parse(url).unwrap(), &top(above).within)
}

fn answered(jar: &Jar, page: &Document, lines: &[&str]) {
    let line = |line: &&str| Field::new("set-cookie", (*line).to_owned());
    let headers: Vec<Field> = lines.iter().map(line).collect();
    let within = (Some(&page.within), false);
    jar.remember((&page.url, &headers), within, SystemTime::now());
}

fn read(jar: &Jar, page: &Document) -> String {
    jar.shown_to(page, SystemTime::now())
}

fn write(jar: &Jar, page: &Document, line: &str) {
    jar.write_from(page, line, SystemTime::now());
}

/// What `page` reads of a new jar once it wrote each of `lines`.
fn written(page: &Document, lines: &[&str]) -> String {
    let jar = Jar::default();
    for line in lines {
        write(&jar, page, line);
    }
    read(&jar, page)
}

#[test]
fn a_page_reads_its_own_cookies_but_no_http_only_one() {
    let jar = Jar::default();
    let lines = [
        "host=1; Path=/",
        "site=2; Domain=example.com; Path=/",
        "deep=3; Path=/shop",
        "strict=4; Path=/; SameSite=Strict",
        "elsewhere=5; Path=/account",
        "login=6; Path=/; HttpOnly",
        "secure=7; Path=/; Secure",
    ];
    answered(&jar, &top(PAGE), &lines);
    let all = "deep=3; host=1; site=2; strict=4; secure=7";
    assert_eq!(read(&jar, &top(PAGE)), all);
    assert_eq!(read(&jar, &top("https://example.com/")), "site=2");
    let plain = read(&jar, &top("http://www.example.com/"));
    assert_eq!(plain, "host=1; site=2; strict=4");
    assert_eq!(read(&jar, &top("https://example.org/")), "");
    assert_eq!(read(&jar, &top("about:blank")), "");
}

#[test]
fn a_write_replaces_and_an_expired_one_deletes_only_its_namesake() {
    let page = top(PAGE);
    let set = ["a=1; Path=/", "b=2; Path=/"];
    for (line, left) in [
        ("a=9; Path=/; Max-Age=60", "a=9; b=2"),
        ("a=; Path=/; Max-Age=0", "b=2"),
        ("a=; Path=/; Max-Age=-1", "b=2"),
        (&format!("a=; Path=/; {GONE} GMT"), "b=2"),
        (&format!("a=; {GONE} UTC; path=/"), "b=2"),
        ("a=; Max-Age=0", "a=1; b=2"),
        ("a=; Path=/; Domain=example.com; Max-Age=0", "a=1; b=2"),
        ("c=; Path=/; Max-Age=0", "a=1; b=2"),
    ] {
        assert_eq!(written(&page, &[set[0], set[1], line]), left, "{line}");
    }
    let jar = Jar::default();
    write(&jar, &page, "short=1; Max-Age=60");
    let later = SystemTime::now() + Duration::from_secs(61);
    assert_eq!(jar.shown_to(&page, later), "");
}

#[test]
fn a_script_neither_sets_replaces_nor_deletes_an_http_only_cookie() {
    let page = top(PAGE);
    assert_eq!(written(&page, &["login=1; HttpOnly"]), "");
    let jar = Jar::default();
    answered(
        &jar,
        &page,
        &["login=secret; Path=/; HttpOnly", "seen=1; Path=/"],
    );
    for line in [
        "login=mine; Path=/",
        "login=; Path=/; Max-Age=0",
        "seen=2; Path=/; HttpOnly",
        "seen=; Path=/; HttpOnly; Max-Age=0",
    ] {
        write(&jar, &page, line);
    }
    let kept: Vec<String> = jar.export().into_iter().map(|c| c.value).collect();
    assert_eq!(kept, ["secret", "1"]);
    let expired = Jar::default();
    answered(&expired, &page, &["login=1; Path=/; HttpOnly; Max-Age=1"]);
    let later = SystemTime::now() + Duration::from_secs(2);
    expired.write_from(&page, "login=2; Path=/", later);
    assert_eq!(expired.shown_to(&page, later), "login=2");
}

#[test]
fn a_cookie_without_a_name_is_its_value_alone() {
    let page = top(PAGE);
    assert_eq!(written(&page, &["a=1", "bare"]), "a=1; bare");
    assert_eq!(written(&page, &["bare", "=other"]), "other");
    assert_eq!(
        written(&page, &["bare", "=; Max-Age=0", "x; Max-Age=0"]),
        ""
    );
}

#[test]
fn a_write_the_page_may_not_make_is_ignored() {
    for line in [
        "a=1; Domain=example.org",
        "a=1; Domain=other.example.com",
        "a=1; Domain=com",
        "a=1; SameSite=None",
        "__Host-a=1; Secure",
        "__Http-a=1; Secure; Path=/",
        "__Host-Http-a=1; Secure; Path=/",
        "__Secure-a",
        "=__Host-a=1; Secure; Path=/",
        "=",
        "a=1\r\nset-cookie: b=2",
        "a=1\n",
        "a\0=1",
        "",
    ] {
        assert_eq!(written(&top(PAGE), &[line]), "", "{line:?}");
    }
    let plain = top("http://www.example.com/shop/cart");
    assert_eq!(written(&plain, &["a=1; Secure"]), "");
    let jar = Jar::default();
    answered(&jar, &top(PAGE), &["a=1; Path=/; Secure"]);
    write(&jar, &plain, "a=2; Path=/");
    write(&jar, &plain, "a=; Path=/; Max-Age=0");
    assert_eq!(read(&jar, &top(PAGE)), "a=1");
}

#[test]
fn a_frame_in_another_sites_page_has_only_none_cookies_and_its_own_partition() {
    let url = "https://widget.example.net/";
    let (own, a, b) = (
        top(url),
        framed(url, "https://a.example.com/"),
        framed(url, "https://b.example.org/"),
    );
    let jar = Jar::default();
    write(&jar, &own, "lax=1");
    write(&jar, &own, "none=1; SameSite=None; Secure");
    assert_eq!(read(&jar, &a), "none=1");
    for line in ["mine=1", "mine=1; SameSite=Lax", "lax=; Max-Age=0"] {
        write(&jar, &a, line);
    }
    assert_eq!(read(&jar, &own), "lax=1; none=1");
    write(&jar, &a, "id=a; SameSite=None; Secure; Partitioned");
    assert_eq!(read(&jar, &a), "none=1; id=a");
    let gone = "id=; SameSite=None; Secure; Partitioned; Max-Age=0";
    write(&jar, &b, gone);
    assert_eq!(read(&jar, &b), "none=1");
    write(&jar, &a, gone);
    assert_eq!(read(&jar, &a), "none=1");
    let same_site = framed(url, "https://www.example.net/");
    assert_eq!(read(&jar, &same_site), "lax=1; none=1");
}
