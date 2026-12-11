use bytes::Bytes;

use super::{MAX_LOCS, Sitemap, parse};
use crate::tests::gzip;

fn read(xml: &str) -> Option<Sitemap> {
    parse(Bytes::from(xml.to_owned()))
}

fn urls(locs: &[&str]) -> Sitemap {
    Sitemap::Urls(locs.iter().map(|loc| (*loc).to_owned()).collect())
}

const URLSET: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<!-- generated -->
<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9" xmlns:image="http://www.google.com/schemas/sitemap-image/1.1">
  <url><loc> https://shop.com/a?x=1&amp;y=2 </loc><lastmod>2026-01-01</lastmod></url>
  <url>
    <loc><![CDATA[https://shop.com/b]]></loc>
    <image:image><image:loc>https://cdn.shop.com/b.png</image:loc></image:image>
  </url>
  <url/>
</urlset>
"#;

#[test]
fn a_urlset_lists_each_url_loc_and_nothing_nested_deeper() {
    assert_eq!(
        read(URLSET),
        Some(urls(&["https://shop.com/a?x=1&y=2", "https://shop.com/b"]))
    );
}

#[test]
fn an_index_lists_its_sitemaps_and_gzip_is_read_by_its_magic() {
    let index = r#"<sitemapindex xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
        <sitemap><loc>https://shop.com/a.xml.gz</loc></sitemap>
        <sitemap><loc>https://shop.com/b.xml</loc><lastmod>x</lastmod></sitemap>
    </sitemapindex>"#;
    let locs = ["https://shop.com/a.xml.gz", "https://shop.com/b.xml"];
    let expected = Some(Sitemap::Index(locs.map(str::to_owned).to_vec()));
    assert_eq!(read(index), expected);
    assert_eq!(parse(Bytes::from(gzip(index.as_bytes()))), expected);
    assert_eq!(
        parse(Bytes::from(gzip(URLSET.as_bytes()))).map(|_| ()),
        Some(())
    );
}

#[test]
fn malformed_or_foreign_xml_lists_nothing() {
    for malformed in [
        "<urlset><url><loc>https://shop.com/a</loc></url>",
        "<urlset><url><loc>https://shop.com/a</url></loc></urlset>",
        "<html><a href=x><loc>https://shop.com/a</loc></a></html>",
        "<feed><url><loc>https://shop.com/a</loc></url></feed>",
        "<urlset></urlset><urlset></urlset>",
        "<urlset><url><loc>https://shop.com/a</loc></url></urlset> trailing",
        "not xml at all <loc>https://shop.com/a</loc>",
        "<urlset><url><loc>https://shop.com/a",
    ] {
        assert_eq!(read(malformed), None, "{malformed}");
    }
    assert_eq!(
        read("<urlset><x><loc>https://shop.com/a</loc></x></urlset>"),
        Some(urls(&[]))
    );
    assert_eq!(parse(Bytes::from_static(b"\x1F\x8Bnot gzip")), None);
}

#[test]
fn a_sitemap_lists_at_most_fifty_thousand_urls() {
    let entry = "<url><loc>https://shop.com/p</loc></url>";
    let xml = format!("<urlset>{}</urlset>", entry.repeat(MAX_LOCS + 5));
    let Some(Sitemap::Urls(locs)) = read(&xml) else {
        panic!("not a urlset");
    };
    assert_eq!(locs.len(), MAX_LOCS);
}
