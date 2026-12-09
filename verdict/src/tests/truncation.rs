use super::Reply;
use crate::Vendor::DataDome;
use crate::{MAX_BODY_BYTES, Verdict};

const MARKER: &str = "<script src=\"https://ct.captcha-delivery.com/c.js\"></script>";

fn datadome() -> Verdict {
    Verdict::Walled {
        vendor: DataDome,
        signal: "captcha-delivery",
    }
}

fn with_tail(head: &str, tail: &[u8]) -> Vec<u8> {
    [head.as_bytes(), tail].concat()
}

#[test]
fn a_body_cut_inside_a_multibyte_character_still_matches_earlier_markers() {
    for tail in [&[0xC3][..], &[0xE2, 0x82], &[0xF0, 0x9F, 0x98]] {
        let body = with_tail(&format!("<p>na\u{ef}ve</p>{MARKER}<p>"), tail);
        assert_eq!(Reply::html(403, body).verdict(), datadome());
    }
}

#[test]
fn invalid_utf8_before_a_marker_does_not_hide_it() {
    let body = with_tail("", &[0xFF, 0xFE, 0x80]);
    let body = [body, MARKER.as_bytes().to_vec()].concat();
    assert_eq!(Reply::html(403, body).verdict(), datadome());
}

#[test]
fn a_marker_cut_in_half_does_not_match() {
    let half = &MARKER.as_bytes()[..MARKER.len() - 20];
    assert_eq!(Reply::html(403, half).verdict(), Verdict::Ok);
}

#[test]
fn a_cut_character_is_text_for_hollow_detection() {
    let shell = r#"<div id="root"></div>"#;
    assert_eq!(Reply::html(200, shell).verdict(), Verdict::Hollow);
    for tail in [&[0xC3][..], &[0xE2, 0x82], &[0xF0, 0x9F, 0x98]] {
        let cut = with_tail(shell, tail);
        assert_eq!(Reply::html(200, cut).verdict(), Verdict::Ok);
    }
}

#[test]
fn markers_past_the_body_limit_are_not_read() {
    let inside = format!("{}{MARKER}", "x".repeat(MAX_BODY_BYTES - MARKER.len()));
    assert_eq!(Reply::html(403, inside).verdict(), datadome());
    let beyond = format!("{}{MARKER}", "x".repeat(MAX_BODY_BYTES));
    assert_eq!(Reply::html(403, beyond).verdict(), Verdict::Ok);
}

#[test]
fn a_marker_straddling_the_body_limit_is_not_read() {
    let body = format!("{}{MARKER}", "x".repeat(MAX_BODY_BYTES - MARKER.len() / 2));
    assert_eq!(Reply::html(403, body).verdict(), Verdict::Ok);
}
