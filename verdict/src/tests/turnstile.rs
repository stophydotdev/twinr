use super::{Reply, padding};
use crate::Vendor::Cloudflare;
use crate::Verdict;

const GATE: &str = include_str!("../../fixtures/careerjet-turnstile.html");
const SCRIPT: &str =
    r#"<script src="https://challenges.cloudflare.com/turnstile/v0/api.js" async defer></script>"#;
const WIDGET: &str = r#"<div class="cf-turnstile" data-sitekey="0x4AAAA"></div>"#;

fn gate() -> Verdict {
    Verdict::Walled {
        vendor: Cloudflare,
        signal: "turnstile-gate",
    }
}

#[test]
fn a_turnstile_gate_is_a_wall_as_a_200_and_as_a_403() {
    assert_eq!(Reply::html(200, GATE).verdict(), gate());
    let denied = Reply::html(403, GATE).header("server", "cloudflare");
    assert_eq!(denied.verdict(), gate());
}

#[test]
fn a_form_with_a_turnstile_widget_is_ok() {
    let body = format!(
        r#"<html><head><title>Sign in</title>{SCRIPT}</head><body><h1>Sign in</h1><form method="post"><input name="email">{WIDGET}<button>Go</button></form></body></html>"#
    );
    assert_eq!(Reply::html(200, body).verdict(), Verdict::Ok);
}

#[test]
fn a_content_page_with_a_turnstile_widget_and_no_form_is_ok() {
    let body = format!(
        "<html><head><title>Guide</title>{SCRIPT}</head><body><h1>Guide</h1>{}{WIDGET}</body></html>",
        padding(2_000)
    );
    assert_eq!(Reply::html(200, body).verdict(), Verdict::Ok);
}

#[test]
fn a_bare_page_needs_both_the_widget_script_and_the_widget() {
    let script_only = format!("<html><body><h1>Verify</h1>{SCRIPT}</body></html>");
    assert_eq!(Reply::html(200, script_only).verdict(), Verdict::Ok);
    let widget_only = format!("<html><body><h1>Verify</h1>{WIDGET}</body></html>");
    assert_eq!(Reply::html(200, widget_only).verdict(), Verdict::Ok);
}
