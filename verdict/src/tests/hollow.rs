use super::Reply;
use crate::Verdict;

fn hollow(body: &str) -> bool {
    Reply::html(200, body).verdict() == Verdict::Hollow
}

#[test]
fn an_empty_html_200_is_hollow() {
    assert!(hollow(""));
    assert!(hollow(" \r\n\t "));
}

#[test]
fn a_client_rendered_shell_is_hollow() {
    assert!(hollow(
        r#"<!doctype html><html><head><meta charset="utf-8"><title>App</title><link rel="stylesheet" href="/a.css"><script defer src="/app.js"></script></head><body><div id="root"></div><noscript>You need to enable JavaScript to run this app.</noscript></body></html>"#
    ));
}

#[test]
fn a_javascript_only_interstitial_is_hollow() {
    assert!(hollow(
        r#"<html><head><script>document.cookie="rid=abc; path=/";window.location.reload();</script></head><body></body></html>"#
    ));
}

#[test]
fn text_inside_scripts_comments_and_quoted_attributes_is_not_content() {
    assert!(hollow(r#"<script>document.write("<b>hi</b>")</script>"#));
    assert!(hollow("<!-- <p>not shown</p> --><div></div>"));
    assert!(hollow(r#"<div data-x="a>b"></div>"#));
    assert!(hollow(
        "<STYLE>p > a { color: red }</STYLE><SCRIPT>1</SCRIPT>"
    ));
    assert!(hollow("<div><script>never closed <p>text"));
}

#[test]
fn visible_text_makes_a_page_real() {
    assert!(!hollow(
        "<html><head><title>Hi</title></head><body><p>Short page.</p></body></html>"
    ));
    assert!(!hollow("<script>1</script>after the script"));
    assert!(!hollow("1 < 2"));
}

#[test]
fn an_embedded_frame_or_media_element_makes_a_page_real() {
    assert!(!hollow(r#"<body><iframe src="/player"></iframe></body>"#));
    assert!(!hollow("<body><VIDEO src=a.mp4></VIDEO></body>"));
}

#[test]
fn only_a_200_html_page_can_be_hollow() {
    let shell = r#"<div id="root"></div>"#;
    assert_eq!(Reply::html(404, shell).verdict(), Verdict::Ok);
    assert_eq!(Reply::html(204, "").verdict(), Verdict::Ok);
    let json = Reply::status(200).header("content-type", "application/json");
    assert_eq!(json.verdict(), Verdict::Ok);
    assert_eq!(Reply::status(200).verdict(), Verdict::Ok);
}

#[test]
fn a_missing_content_type_is_judged_by_the_first_byte() {
    let shell = Reply::status(200).body(r#"<div id="root"></div>"#);
    assert_eq!(shell.verdict(), Verdict::Hollow);
    let text = Reply::status(200).body("ok");
    assert_eq!(text.verdict(), Verdict::Ok);
}

#[test]
fn a_page_past_the_size_limit_is_never_hollow() {
    let padded = format!("<div id=\"root\"></div>{}", " ".repeat(70_000));
    assert!(!hollow(&padded));
}

#[test]
fn an_image_or_svg_makes_a_page_real() {
    assert!(!hollow(r#"<body><img src="/photo.jpg"></body>"#));
    assert!(!hollow(
        r#"<body><svg viewBox="0 0 10 10"><circle r="4"/></svg></body>"#
    ));
    assert!(!hollow(
        r#"<picture><source srcset="a.webp"><img src="a.jpg"></picture>"#
    ));
}

#[test]
fn hidden_markup_is_not_content() {
    assert!(hollow("<div hidden>Loading</div>"));
    assert!(hollow(
        r#"<div style="display: none">Loading <b>soon</b></div>"#
    ));
    assert!(hollow(
        r#"<div style="color:red;VISIBILITY:hidden">Loading</div>"#
    ));
    assert!(hollow("<div hidden><div>nested</div><p>more</p></div>"));
    assert!(!hollow("<div hidden><div>nested</div></div><p>shown</p>"));
    assert!(!hollow(
        r#"<div class="hidden" title="a hidden thing">shown</div>"#
    ));
}

#[test]
fn a_non_breaking_space_is_not_content() {
    assert!(hollow("<div id=\"root\">&nbsp;&#160; &#xA0;\u{a0}</div>"));
    assert!(!hollow("<div>&nbsp;a</div>"));
}

#[test]
fn a_byte_order_mark_is_not_content() {
    let shell = [b"\xEF\xBB\xBF".as_slice(), br#"<div id="root"></div>"#].concat();
    assert_eq!(Reply::html(200, shell).verdict(), Verdict::Hollow);
}

#[test]
fn only_the_matching_close_tag_ends_a_script_or_style() {
    assert!(hollow(
        r#"<script>var a = "</scripture><p>not shown</p>";</script>"#
    ));
    assert!(hollow("<style>a{}</styles><p>not shown</p></style>"));
    assert!(!hollow("<script>1</script ><p>shown</p>"));
}

#[test]
fn a_saved_application_shell_is_hollow_and_its_rendered_page_is_not() {
    let shell = "<!doctype html>\n<title>Chrome Platform Status</title>\n<script type=\"module\" defer src=\"/static/dist/components.js?v=521edc1\"></script>\n<chromedash-app appTitle=\"Chrome Platform Status\"></chromedash-app>\n";
    assert!(hollow(shell));
    let rendered = "<!doctype html>\n<title>X25519Kyber768 key encapsulation for TLS - Chrome Platform Status</title>\n<header><button>Sign in</button></header>\n<main><h1>X25519Kyber768 key encapsulation for TLS</h1>\n<p>Chrome 124 enabled by default on all desktop platforms.</p></main>";
    assert!(!hollow(rendered));
}
