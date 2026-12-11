use std::time::Duration;

use url::Url;

use super::{MAX_ROBOTS_BYTES, Rules};

/// The example file of RFC 9309 section 5.1.
const RFC_EXAMPLE: &str = "\
User-Agent: *
Disallow: *.gif$
Disallow: /example/
Allow: /publications/

User-Agent: foobot
Disallow:/
Allow:/example/page.html
Allow:/example/allowed.gif

User-Agent: barbot
User-Agent: bazbot
Disallow: /example/page.html

User-Agent: quxbot

EOF
";

fn allowed(rules: &Rules, path: &str) -> bool {
    rules.allows(&Url::parse(&format!("https://shop.com{path}")).unwrap())
}

#[test]
fn the_rfc_example_gives_each_bot_its_own_group_and_everyone_else_the_star_group() {
    for (token, path, allows) in [
        (Some("FooBot"), "/example/page.html", true),
        (Some("foobot"), "/example/allowed.gif", true),
        (Some("foobot"), "/elsewhere", false),
        (Some("barbot"), "/example/page.html", false),
        (Some("bazbot"), "/example/page.html", false),
        (Some("bazbot"), "/example/other.gif", true),
        (Some("quxbot"), "/example/page.html", true),
        (None, "/images/a.gif", false),
        (None, "/images/a.gif?x", true),
        (None, "/example/x", false),
        (None, "/publications/x", true),
        (Some("unknownbot"), "/example/x", false),
        (None, "/robots.txt", true),
    ] {
        let rules = Rules::parse(RFC_EXAMPLE.as_bytes(), token);
        assert_eq!(allowed(&rules, path), allows, "{token:?} {path}");
    }
}

#[test]
fn the_longest_match_decides_and_allow_wins_a_tie() {
    let rules = Rules::parse(
        b"user-agent: *\nallow: /page\ndisallow: /*.php\ndisallow: /page\nallow: /folder/$\ndisallow: /folder/",
        None,
    );
    for (path, allows) in [
        ("/page", true),
        ("/page.php", false),
        ("/pages", true),
        ("/folder/", true),
        ("/folder/x", false),
        ("/x/y.php?q=1", false),
        ("/other", true),
    ] {
        assert_eq!(allowed(&rules, path), allows, "{path}");
    }
}

#[test]
fn patterns_match_escapes_and_non_ascii_alike() {
    let rules = Rules::parse(
        "user-agent: *\ndisallow: /über\ndisallow: /a%3c\ndisallow: /%7Euser".as_bytes(),
        None,
    );
    for (path, allows) in [
        ("/%C3%BCber", false),
        ("/über/menu", false),
        ("/a%3Cb", false),
        ("/~user/x", false),
        ("/uber", true),
    ] {
        assert_eq!(allowed(&rules, path), allows, "{path}");
    }
}

#[test]
fn crawl_delay_and_sitemap_lines_do_not_split_a_group() {
    let body = b"User-agent: a\nCrawl-delay: 2.5\nSitemap: https://shop.com/s.xml\nUser-agent: b\nDisallow: /private\n\nUser-agent: *\nCrawl-delay: 9\n";
    let rules = Rules::parse(body, Some("b"));
    assert!(!allowed(&rules, "/private/x"));
    assert_eq!(rules.crawl_delay, Some(Duration::from_millis(2500)));
    assert_eq!(rules.sitemaps, ["https://shop.com/s.xml"]);
    let star = Rules::parse(body, None);
    assert!(allowed(&star, "/private/x"));
    assert_eq!(star.crawl_delay, Some(Duration::from_secs(9)));
}

#[test]
fn an_empty_disallow_ends_a_group_and_bare_cr_ends_a_line() {
    let body = b"User-agent: *\nDisallow:\nUser-agent: b\nDisallow: /private\n";
    assert!(allowed(&Rules::parse(body, None), "/private"));
    assert!(!allowed(&Rules::parse(body, Some("b")), "/private"));
    let old_mac = Rules::parse(b"User-agent: *\rDisallow: /private\r", None);
    assert!(!allowed(&old_mac, "/private"));
}

#[test]
fn rules_past_the_size_limit_and_before_any_group_are_ignored() {
    let mut body = b"disallow: /early\nuser-agent: *\n".to_vec();
    body.resize(MAX_ROBOTS_BYTES, b'\n');
    body.extend_from_slice(b"disallow: /late\n");
    let rules = Rules::parse(&body, None);
    assert!(allowed(&rules, "/early"));
    assert!(allowed(&rules, "/late"));
}

#[test]
fn an_unreachable_file_disallows_all_and_a_missing_one_allows_all() {
    for (status, allows) in [
        (404, true),
        (403, true),
        (410, true),
        (429, false),
        (500, false),
        (503, false),
    ] {
        let rules = Rules::answered(status, b"user-agent: *\ndisallow: /x", None);
        assert_eq!(allowed(&rules, "/page"), allows, "{status}");
        assert!(allowed(&rules, "/robots.txt"));
    }
    assert!(!allowed(
        &Rules::answered(200, b"user-agent: *\ndisallow: /x", None),
        "/x"
    ));
}
