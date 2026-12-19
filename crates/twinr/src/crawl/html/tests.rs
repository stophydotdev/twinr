use url::Url;

use super::{Document, says_nofollow, unescape};

fn read(content_type: Option<&str>, body: &[u8]) -> Document {
    let url = Url::parse("https://shop.com/dir/page").unwrap();
    Document::read(&url, content_type, body)
}

fn links(document: &Document) -> Vec<&str> {
    document.links.iter().map(Url::as_str).collect()
}

#[test]
fn links_resolve_against_the_first_base_and_skip_nofollow() {
    let page = br#"<!doctype html><html><head>
        <a href="early">resolved against the base below</a>
        <base href="https://cdn.shop.com/root/"><base href="/ignored/">
        <link rel="Canonical" href="/canonical?a=1&amp;b=2">
        <script>var html = '<a href="/in-script">';</script>
        </head><body>
        <a href='x?q=1&amp;r=2#frag'>x</a>
        <a rel="external NoFollow" href="/sponsored">ad</a>
        <a href="mailto:a@shop.com">mail</a>
        <!-- <a href="/commented"> -->
        <a name="anchor">no href</a>
        <A HREF=/caps>caps</A>
    </body></html>"#;
    let document = read(Some("text/html"), page);
    assert_eq!(
        links(&document),
        [
            "https://cdn.shop.com/root/early",
            "https://cdn.shop.com/root/x?q=1&r=2#frag",
            "mailto:a@shop.com",
            "https://cdn.shop.com/caps",
        ]
    );
    let canonical = document.canonical.as_ref().map(Url::as_str);
    assert_eq!(canonical, Some("https://cdn.shop.com/canonical?a=1&b=2"));
    assert!(!document.nofollow);
}

#[test]
fn meta_robots_nofollow_drops_every_link() {
    for content in ["noindex, nofollow", "NONE", "nofollow"] {
        let page = format!(r#"<meta name="ROBOTS" content="{content}"><a href="/a">a</a>"#);
        let document = read(None, page.as_bytes());
        assert!(document.nofollow && document.links.is_empty(), "{content}");
    }
    assert!(
        !read(
            None,
            br#"<meta name="robots" content="noindex"><a href="/a">a</a>"#
        )
        .nofollow
    );
    assert!(says_nofollow("noarchive, nofollow") && !says_nofollow("googlebot: nofollow"));
}

#[test]
fn the_charset_comes_from_the_bom_then_the_header_then_meta_charset() {
    let latin1 = b"<meta charset=\"iso-8859-1\"><p>\xFCber</p>";
    assert_eq!(read(None, latin1).text, "\u{fc}ber");
    let declared = b"<meta http-equiv=\"Content-Type\" content=\"text/html; charset=windows-1251\"><p>\xEF\xF0\xE8</p>";
    assert_eq!(read(None, declared).text, "\u{43f}\u{440}\u{438}");
    let header = Some("text/html; charset=\"UTF-8\"");
    assert_eq!(
        read(header, "<meta charset=iso-8859-1><p>über</p>".as_bytes()).text,
        "über"
    );
    let bom = b"\xEF\xBB\xBF<meta charset=iso-8859-1><p>\xC3\xBCber</p>";
    assert_eq!(
        read(Some("text/html; charset=iso-8859-1"), bom).text,
        "über"
    );
    assert_eq!(
        read(None, "<meta charset=utf-16><p>über</p>".as_bytes()).text,
        "über"
    );
    assert_eq!(read(None, "<p>über</p>".as_bytes()).text, "über");
}

#[test]
fn visible_text_skips_scripts_styles_titles_and_comments() {
    let page = b"<title>Shop</title><style>p{}</style><h1>Hello&nbsp;there</h1>\n<p>one   two<br>three &amp; four</p><!-- hidden --><noscript>enable js</noscript><script>x</script>";
    assert_eq!(read(None, page).text, "Hello there one two three & four");
}

#[test]
fn unescape_decodes_named_and_numeric_references_and_leaves_the_rest() {
    assert_eq!(
        unescape("a&amp;b &lt;&#x41;&#66;&gt; &copy; & &;"),
        "a&b <AB> &copy; & &;"
    );
}
