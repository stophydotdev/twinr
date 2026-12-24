use std::path::Path;
use std::time::Duration;

use tokio::time::Instant;

use super::{drain, html, links, paths};
use crate::Verdict;
use crate::crawl::{Robots, Scope};
use crate::tests::gzip;
use crate::tests::server::{Quirk, Reply, Seen, Server, Then};

const SAME: &str = "<p>one two three four five six seven eight nine ten eleven twelve thirteen fourteen fifteen sixteen seventeen eighteen nineteen twenty</p>";

#[tokio::test]
async fn a_crawl_keeps_to_its_scope_robots_txt_depth_and_nofollow() {
    let server = Server::start_with(Quirk::Plain, |seen| match seen.path.as_str() {
        "/robots.txt" => Reply::ok("User-agent: *\nCrawl-delay: 0.1\nDisallow: /private\n"),
        "/" => html(
            r#"<a href="/a">a</a><a href="/a#top">again</a><a href="/private/x">no</a>
            <a href="http://elsewhere.test/">away</a><a rel="nofollow" href="/sponsored">ad</a>
            <a href="/deep/1">deep</a>"#,
        ),
        "/a" => links(&["/hidden"]).with("x-robots-tag", "noarchive, nofollow"),
        "/deep/1" => links(&["/deep/2"]),
        "/deep/2" => links(&["/deep/3"]),
        _ => html("<p>page</p>"),
    })
    .await;
    let session = server.chrome().build().unwrap();
    let started = Instant::now();
    let mut crawl = session
        .crawl(&server.url("/"))
        .max_depth(2)
        .build()
        .unwrap();
    let pages = drain(&mut crawl).await;
    assert_eq!(paths(&pages), ["/", "/a", "/deep/1", "/deep/2"]);
    assert!(
        started.elapsed() >= Duration::from_millis(300),
        "Crawl-delay spaces the four pages"
    );
    let stats = crawl.stats();
    assert_eq!((stats.pages, stats.errors), (4, 0));
    let skipped = stats.skipped;
    assert_eq!(
        (skipped.robots, skipped.off_scope, skipped.depth),
        (1, 1, 1)
    );
    let seen: Vec<String> = server.seen().into_iter().map(|seen| seen.path).collect();
    assert_eq!(seen.iter().filter(|path| *path == "/robots.txt").count(), 1);
    for never in ["/private/x", "/sponsored", "/hidden", "/deep/3"] {
        assert!(!seen.iter().any(|path| path == never), "{never}");
    }
}

#[tokio::test]
async fn a_redirect_is_checked_against_scope_and_robots_txt_before_it_is_followed() {
    let server = Server::start_with(Quirk::Plain, |seen| match seen.path.as_str() {
        "/robots.txt" => Reply::ok("User-agent: *\nDisallow: /private\n"),
        "/" => links(&["/moved", "/away", "/renamed"]),
        "/moved" => Reply::status(302).with("location", "/private/y"),
        "/away" => Reply::status(301).with("location", "http://elsewhere.test/"),
        "/renamed" => Reply::status(308).with("location", "/new"),
        _ => html("<p>page</p>"),
    })
    .await;
    let session = server.chrome().build().unwrap();
    let mut crawl = session.crawl(&server.url("/")).build().unwrap();
    let pages = drain(&mut crawl).await;
    assert_eq!(paths(&pages), ["/", "/new"]);
    let skipped = crawl.stats().skipped;
    assert_eq!((skipped.robots, skipped.off_scope), (1, 1));
    let seen: Vec<String> = server.seen().into_iter().map(|seen| seen.path).collect();
    assert!(!seen.iter().any(|path| path == "/private/y"), "{seen:?}");
}

#[tokio::test]
async fn walled_and_throttled_pages_are_yielded_once_and_duplicates_skipped() {
    let server = Server::start_with(Quirk::Plain, |seen| match seen.path.as_str() {
        "/" => links(&["/walled", "/throttled", "/same/1", "/same/2"]),
        "/walled" => links(&["/behind"]).with("cf-mitigated", "challenge"),
        "/throttled" => Reply::status(429).with("retry-after", "0"),
        "/same/1" | "/same/2" => html(SAME),
        _ => Reply::status(404),
    })
    .await;
    let session = server.chrome().retries(2).build().unwrap();
    let mut crawl = session.crawl(&server.url("/")).build().unwrap();
    let pages = drain(&mut crawl).await;
    let verdicts: Vec<Verdict> = pages
        .iter()
        .map(|page| page.as_ref().unwrap().response.verdict())
        .collect();
    assert!(
        matches!(verdicts.as_slice(), [Verdict::Ok, _, _, _]),
        "{verdicts:?}"
    );
    assert!(
        verdicts
            .iter()
            .any(|verdict| matches!(verdict, Verdict::Walled { .. }))
    );
    assert!(
        verdicts
            .iter()
            .any(|verdict| matches!(verdict, Verdict::Throttled { .. }))
    );
    let stats = crawl.stats();
    assert_eq!((stats.pages, stats.walled, stats.throttled), (4, 1, 1));
    assert_eq!(stats.skipped.duplicate, 1);
    let seen = server.seen();
    let count = |path: &str| seen.iter().filter(|seen| seen.path == path).count();
    assert_eq!(
        (count("/walled"), count("/throttled"), count("/behind")),
        (1, 1, 0)
    );
}

fn sitemaps(seen: &Seen) -> Reply {
    let origin = format!("http://{}", seen.header("host"));
    match seen.path.as_str() {
        "/robots.txt" => Reply::ok(format!("Sitemap: {origin}/index.xml\nUser-agent: *\nDisallow:\n")),
        "/index.xml" => Reply::ok(format!(
            "<sitemapindex><sitemap><loc>{origin}/pages.xml.gz</loc></sitemap></sitemapindex>"
        )),
        "/pages.xml.gz" => Reply::ok(gzip(
            format!("<urlset><url><loc>{origin}/listed/1</loc></url><url><loc>{origin}/listed/2</loc></url></urlset>").as_bytes(),
        )),
        "/" => html("<p>home</p>"),
        "/listed/1" | "/listed/2" => html(format!("<p>{}</p>", seen.path)),
        _ => Reply::status(404),
    }
}

#[tokio::test]
async fn sitemaps_from_robots_txt_and_their_indexes_feed_the_crawl() {
    let server = Server::start_with(Quirk::Plain, sitemaps).await;
    let session = server.chrome().build().unwrap();
    let mut crawl = session
        .crawl(&server.url("/"))
        .sitemaps(true)
        .build()
        .unwrap();
    assert_eq!(
        paths(&drain(&mut crawl).await),
        ["/", "/listed/1", "/listed/2"]
    );
    assert!(server.seen().iter().any(|seen| seen.path == "/sitemap.xml"));
}

#[tokio::test]
async fn sitemaps_wait_while_the_queue_already_fills_the_page_budget() {
    let server = Server::start_with(Quirk::Plain, sitemaps).await;
    let session = server.chrome().build().unwrap();
    let crawl = session.crawl(&server.url("/")).sitemaps(true);
    let mut crawl = crawl.max_pages(1).build().unwrap();
    assert_eq!(paths(&drain(&mut crawl).await), ["/"]);
    let read = |seen: &Seen| {
        Path::new(&seen.path)
            .extension()
            .is_some_and(|ext| ext == "xml")
    };
    assert!(!server.seen().iter().any(read));
}

#[tokio::test]
async fn a_slow_origin_does_not_hold_back_a_fast_one() {
    let fast = Server::start_with(Quirk::Plain, |seen| match seen.path.as_str() {
        "/" => links(&["/1", "/2", "/3", "/4", "/5", "/6", "/7", "/8"]),
        path => html(format!("<p>{path}</p>")),
    })
    .await;
    let slow = Server::start_with(Quirk::Plain, |_| Reply::ok("").then(Then::Stall)).await;
    let session = fast
        .chrome()
        .timeout(Duration::from_secs(2))
        .retries(0)
        .build()
        .unwrap();
    let slow_seed = format!("http://127.0.0.1:{}/", slow.port);
    let crawl = session
        .crawl(&slow_seed)
        .seed(&fast.url("/"))
        .scope(Scope::Host);
    let mut crawl = crawl.robots(Robots::Ignore).concurrency(2).build().unwrap();
    let pages = drain(&mut crawl).await;
    let hosts: Vec<Option<&str>> = pages
        .iter()
        .map(|page| {
            page.as_ref()
                .ok()
                .and_then(|page| page.response.url.host_str())
        })
        .collect();
    assert_eq!(hosts.len(), 10);
    assert!(
        hosts.iter().take(9).all(|host| *host == Some("localhost")),
        "{hosts:?}"
    );
    assert!(matches!(pages.last(), Some(Err(crate::Error::Timeout))));
}

/// Every sitemap is an index of two more, so the tree never ends.
fn endless_sitemaps(seen: &Seen) -> Reply {
    let origin = format!("http://{}", seen.header("host"));
    let index = seen
        .path
        .trim_start_matches("/sitemap")
        .trim_end_matches(".xml");
    let index = if index.is_empty() {
        Ok(0)
    } else {
        index.parse::<u64>()
    };
    let Ok(index) = index else {
        return html("<p>home</p>");
    };
    let child = |offset: u64| {
        format!(
            "<sitemap><loc>{origin}/sitemap{}.xml</loc></sitemap>",
            2 * index + offset
        )
    };
    Reply::ok(format!(
        "<sitemapindex>{}{}</sitemapindex>",
        child(1),
        child(2)
    ))
}

#[tokio::test]
async fn an_endless_tree_of_sitemap_indexes_is_read_a_thousand_files_deep_at_most() {
    let server = Server::start_with(Quirk::Plain, endless_sitemaps).await;
    let session = server.chrome().build().unwrap();
    let mut crawl = session
        .crawl(&server.url("/"))
        .sitemaps(true)
        .build()
        .unwrap();
    assert_eq!(paths(&drain(&mut crawl).await), ["/"]);
    let read = server
        .seen()
        .iter()
        .filter(|seen| {
            Path::new(&seen.path)
                .extension()
                .is_some_and(|ext| ext == "xml")
        })
        .count();
    assert_eq!(read, 1_000);
}

#[tokio::test]
async fn a_crawl_out_of_pages_asks_for_nothing_more_and_reads_html_in_any_case() {
    let other = Server::start_with(Quirk::Plain, |_| html("<p>other</p>")).await;
    let away = other.url("/");
    let server = Server::start_with(Quirk::Plain, move |seen| match seen.path.as_str() {
        "/robots.txt" => Reply::status(404),
        "/" => Reply::ok(format!(r#"<a href="/a">a</a><a href="{away}">away</a>"#))
            .with("content-type", "Text/HTML"),
        _ => html("<p>page</p>"),
    })
    .await;
    let session = server.chrome().build().unwrap();
    for (pages, robots) in [(1, 0), (2, 1)] {
        let mut crawl = session
            .crawl(&server.url("/"))
            .max_pages(pages)
            .build()
            .unwrap();
        assert_eq!(drain(&mut crawl).await.len(), pages);
        assert!(other.seen().len() <= robots, "{:?}", other.seen().len());
    }
}
