use super::{Reply, padding};
use crate::Vendor::{DataDome, Imperva};
use crate::Verdict;

const EARLY_BYTES: usize = 16 * 1024;
const FRAME: &str =
    r#"<iframe src="https://geo.captcha-delivery.com/captcha/?initialCid=AHrl"></iframe>"#;
const INTERRUPTION: &str = "<h1>Pardon Our Interruption</h1><p>Something about your browser made us think you were a bot.</p>";

fn article_about_vendors() -> String {
    format!(
        "<html><head><title>How bot walls work</title></head><body><article><p>Cloudflare shows a page titled Just a moment while it checks a visitor. DataDome serves captcha-delivery.com iframes and HUMAN renders px-captcha widgets.</p>{}</article></body></html>",
        padding(80_000)
    )
}

fn padded(head: &str, total: usize) -> String {
    format!("{head}{}", "x".repeat(total - head.len()))
}

#[test]
fn a_strong_marker_at_the_start_is_a_wall_whatever_the_page_size() {
    for total in [EARLY_BYTES - 1, EARLY_BYTES, EARLY_BYTES + 1, 200_000] {
        assert_eq!(
            Reply::html(200, padded(FRAME, total)).verdict(),
            Verdict::Walled {
                vendor: DataDome,
                signal: "captcha-delivery"
            },
            "{total} bytes"
        );
    }
}

#[test]
fn a_strong_marker_is_read_from_the_first_16_kib_of_a_large_page_only() {
    let inside = format!("{}{FRAME}", "x".repeat(EARLY_BYTES - FRAME.len()));
    assert!(matches!(
        Reply::html(200, padded(&inside, EARLY_BYTES + 100)).verdict(),
        Verdict::Walled { .. }
    ));
    let straddling = format!("{}{FRAME}", "x".repeat(EARLY_BYTES - FRAME.len() / 2));
    assert_eq!(
        Reply::html(200, padded(&straddling, EARLY_BYTES + 100)).verdict(),
        Verdict::Ok
    );
    let beyond = format!("{}{FRAME}", "x".repeat(EARLY_BYTES));
    assert_eq!(Reply::html(200, beyond).verdict(), Verdict::Ok);
}

#[test]
fn a_loose_marker_is_read_only_in_a_small_html_200() {
    let small = padded(INTERRUPTION, EARLY_BYTES);
    assert_eq!(
        Reply::html(200, small).verdict(),
        Verdict::Walled {
            vendor: Imperva,
            signal: "pardon-our-interruption"
        }
    );
    let large = padded(INTERRUPTION, EARLY_BYTES + 1);
    assert_eq!(Reply::html(200, large).verdict(), Verdict::Ok);
}

#[test]
fn a_200_that_is_not_html_is_never_searched() {
    let json = Reply::status(200)
        .header("content-type", "application/json")
        .body(format!(r#"{{"note":"{FRAME}"}}"#));
    assert_eq!(json.verdict(), Verdict::Ok);
}

#[test]
fn a_large_200_page_that_mentions_vendors_is_ok() {
    assert_eq!(
        Reply::html(200, article_about_vendors()).verdict(),
        Verdict::Ok
    );
}

#[test]
fn a_failed_response_is_searched_to_the_body_limit() {
    let page = format!("<html><body>{}{FRAME}</body></html>", padding(80_000));
    assert!(matches!(
        Reply::html(403, page).verdict(),
        Verdict::Walled { .. }
    ));
    let json = Reply::status(403)
        .header("content-type", "application/json")
        .body(r#"{"url":"https://geo.captcha-delivery.com/captcha/?initialCid=AHrl"}"#);
    assert!(matches!(json.verdict(), Verdict::Walled { .. }));
}
