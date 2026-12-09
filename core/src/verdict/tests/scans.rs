use super::pages::{HOLLOW, SHOWN};
use crate::verdict::html::{Visible, attributes, declares};
use crate::verdict::text::{BigramIndex, contains_phrase_ci, find_ci, has_reference_number};

#[test]
fn searches_ignore_ascii_case_and_survive_false_starts() {
    assert_eq!(
        find_ci(b"<TITLE>Just A Moment</TITLE>", b"just a moment"),
        Some(7)
    );
    assert_eq!(find_ci(b"cf-chl-bypass", b"CF-CHL"), Some(0));
    assert_eq!(find_ci(b"just a mo", b"just a moment"), None);
    assert_eq!(find_ci(b"", b""), Some(0));
    assert_eq!(find_ci(b"abc", b""), Some(0));
    assert_eq!(find_ci(b"", b"abc"), None);
    assert_eq!(find_ci(b"xxabc", b"abc"), Some(2));
    assert_eq!(find_ci(b"ababab", b"abab"), Some(0));
    assert_eq!(find_ci(b"aab", b"ab"), Some(1));
    assert_eq!(find_ci(b"abab", b"abc"), None);
    assert_eq!(find_ci(b"xxab", b"abc"), None);
}

#[test]
fn a_phrase_may_span_tags_and_white_space_but_nothing_else() {
    let phrase = ["incapsula", "incident", "id"];
    for text in [
        "Incapsula incident ID: 1",
        "x Incapsula <b>incident\n ID</b>",
        "Incapsula Incapsula incident id",
    ] {
        assert!(contains_phrase_ci(text.as_bytes(), &phrase), "{text}");
    }
    for text in [
        "Incapsula, incident ID",
        "Incapsulaincident ID",
        "Incapsula <incident ID",
        "incident ID",
    ] {
        assert!(!contains_phrase_ci(text.as_bytes(), &phrase), "{text}");
    }
}

#[test]
fn only_a_four_field_akamai_reference_counts() {
    for text in [
        "<P>Reference #18.2d351ab8.1557333295.a4e16ab</P>",
        "REFERENCE #0.a1b2c3d.1700000000.1a2b3c4",
        "reference reference #18.2d351ab8.1557333295.a4e16ab",
    ] {
        assert!(has_reference_number(text.as_bytes()), "{text}");
    }
    for text in [
        "Reference #4821",
        "Reference #18.2d351ab8.1557333295",
        "Reference #18.2d351ab8.15573.a4e16ab",
        "see reference 18.2d351ab8.1557333295.a4e16ab",
    ] {
        assert!(!has_reference_number(text.as_bytes()), "{text}");
    }
}

#[test]
fn the_bigram_prefilter_rejects_only_markers_that_cannot_be_there() {
    let index = BigramIndex::new(b"<p>x</p><TITLE>Just a Moment...</title>\xC3\xA9");
    for marker in [&b"<title>just a moment"[..], b"</p>", b"\xC3\xA9"] {
        assert!(index.may_contain(marker));
    }
    let plain = BigramIndex::new(b"<html><body>hello</body></html>");
    assert!(!plain.may_contain(b"captcha-delivery.com"));
    let empty = BigramIndex::new(b"");
    assert!(empty.may_contain(b"x") && empty.may_contain(b""));
}

#[test]
fn attributes_and_styles_are_read_like_a_browser() {
    let found: Vec<_> = attributes(br#" id=a class = "b c" hidden data-x='1>2' /"#).collect();
    let expected: [(&[u8], &[u8]); 5] = [
        (b"id", b"a"),
        (b"class", b"b c"),
        (b"hidden", b""),
        (b"data-x", b"1>2"),
        (b"/", b""),
    ];
    assert_eq!(found, expected);
    let style = b"color: red; Display : NONE !important";
    assert!(declares(style, b"display", b"none"));
    assert!(!declares(b"display: block", b"display", b"none"));
    assert!(!declares(b"x-display: none", b"display", b"none"));
}

#[test]
fn text_forms_and_media_are_counted_outside_hidden_markup() {
    let page = Visible::of(b"<form><p>a b</p><div hidden>cd</div><img src=x></form>1 < 2");
    assert_eq!((page.text, page.media, page.form), (5, true, true));
}

#[test]
fn the_early_hollow_check_agrees_with_a_full_scan() {
    let edges = [
        "<div hidden>text</div>",
        "<script>x</script><img>",
        "&nbsp; x",
    ];
    for body in HOLLOW.iter().chain(&SHOWN).chain(&edges) {
        let full = Visible::of(body.as_bytes()).shows_nothing();
        assert_eq!(Visible::nothing_in(body.as_bytes()), full, "{body}");
    }
}
