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
