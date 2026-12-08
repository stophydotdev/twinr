use super::{AKAMAI_SENSOR_COOKIE, Reply, padding};
use crate::Verdict;

fn article_about_vendors() -> String {
    format!(
        "<html><head><title>How bot walls work</title></head><body><article><p>Cloudflare shows a page titled Just a moment while it checks a visitor. DataDome serves captcha-delivery.com iframes and HUMAN renders px-captcha widgets.</p>{}</article></body></html>",
        padding(80_000)
    )
}

#[test]
fn cloudflare_page_with_the_beacon_and_a_bot_management_cookie_is_ok() {
    let body = r#"<html><head><title>Pricing</title></head><body><h1>Pricing</h1><p>Cloudflare protects this site. Please wait just a moment while prices load.</p><script src="/cdn-cgi/challenge-platform/scripts/jsd/main.js"></script></body></html>"#;
    let reply = Reply::html(200, body)
        .header("server", "cloudflare")
        .cookie("__cf_bm");
    assert_eq!(reply.verdict(), Verdict::Ok);
}

#[test]
fn cloudflare_origin_outage_with_the_beacon_is_ok() {
    let body = r#"<html><head><title>Maintenance</title></head><body><p>We will be back in just a moment.</p><script src="/cdn-cgi/challenge-platform/scripts/jsd/main.js"></script></body></html>"#;
    let reply = Reply::html(503, body).header("server", "cloudflare");
    assert_eq!(reply.verdict(), Verdict::Ok);
}

#[test]
fn akamai_bot_manager_cookies_alone_are_not_a_block() {
    let body = "<html><head><title>Shoes</title></head><body><p>Our shoes.</p></body></html>";
    let reply = Reply::html(200, body)
        .header("server", "AkamaiGHost")
        .cookie(AKAMAI_SENSOR_COOKIE)
        .cookie("bm_sz");
    assert_eq!(reply.verdict(), Verdict::Ok);
}

#[test]
fn akamai_not_found_is_not_a_denial() {
    let reply =
        Reply::html(404, "<html><body>Not found</body></html>").header("server", "AkamaiGHost");
    assert_eq!(reply.verdict(), Verdict::Ok);
}

#[test]
fn datadome_cookie_and_header_on_a_normal_page_are_ok() {
    let body = "<html><head><title>Home</title></head><body><p>Welcome.</p></body></html>";
    let reply = Reply::html(200, body)
        .header("x-datadome", "protected")
        .cookie("datadome");
    assert_eq!(reply.verdict(), Verdict::Ok);
}

#[test]
fn human_sensor_and_cookies_on_a_normal_page_are_ok() {
    let body = "<html><head><title>Home</title></head><body><p>Welcome.</p><script>window._pxAppId='PXabc123';</script></body></html>";
    let reply = Reply::html(200, body)
        .cookie("_px3")
        .cookie("_pxhd")
        .cookie("pxcts");
    assert_eq!(reply.verdict(), Verdict::Ok);
}

#[test]
fn imperva_sensor_on_a_normal_page_is_ok() {
    let body = format!(
        r#"<html><head><title>Home</title></head><body>{}<script src="/_Incapsula_Resource?SWJIYLWA=719d34d31c8e3a6e6fffd425f7e032f3"></script></body></html>"#,
        padding(6_000)
    );
    let reply = Reply::html(200, body)
        .cookie("visid_incap_2345678")
        .cookie("incap_ses_1234_2345678");
    assert_eq!(reply.verdict(), Verdict::Ok);
}

#[test]
fn aws_waf_integration_script_on_a_normal_page_is_ok() {
    let body = r#"<html><head><title>Home</title><script src="https://1234.edge.sdk.awswaf.com/1234/jsapi.js"></script></head><body><p>Welcome.</p><script>AwsWafIntegration.saveReferrer();</script></body></html>"#;
    assert_eq!(Reply::html(200, body).verdict(), Verdict::Ok);
}

#[test]
fn a_large_200_page_that_mentions_vendors_is_ok() {
    let reply = Reply::html(200, article_about_vendors());
    assert_eq!(reply.verdict(), Verdict::Ok);
}

#[test]
fn a_large_failed_page_is_still_searched() {
    let reply = Reply::html(403, article_about_vendors());
    assert!(matches!(reply.verdict(), Verdict::Walled { .. }));
}

#[test]
fn a_denial_from_an_unrecognised_origin_is_ok() {
    let reply = Reply::html(403, "<html><body><h1>Forbidden</h1></body></html>");
    assert_eq!(reply.verdict(), Verdict::Ok);
}

#[test]
fn a_kasada_script_name_must_match_whole() {
    let reply = Reply::html(429, r#"<html><script src="/tips.js"></script></html>"#);
    assert_eq!(reply.verdict(), Verdict::Throttled { retry_after: None });
}

#[test]
fn a_200_is_searched_only_when_it_is_a_small_html_page() {
    let marker = "<script src=\"https://ct.captcha-delivery.com/c.js\"></script>";
    let small = format!("{marker}{}", "x".repeat(16 * 1024 - marker.len()));
    assert!(matches!(
        Reply::html(200, small).verdict(),
        Verdict::Walled { .. }
    ));
    let large = format!("{marker}{}", "x".repeat(16 * 1024 - marker.len() + 1));
    assert_eq!(Reply::html(200, large).verdict(), Verdict::Ok);
    let json = Reply::status(200)
        .header("content-type", "application/json")
        .body(r#"{"note":"see captcha-delivery.com"}"#);
    assert_eq!(json.verdict(), Verdict::Ok);
}

#[test]
fn a_failed_json_response_is_still_searched() {
    let reply = Reply::status(403)
        .header("content-type", "application/json")
        .body(r#"{"url":"https://geo.captcha-delivery.com/captcha/?initialCid=AHrl"}"#);
    assert!(matches!(reply.verdict(), Verdict::Walled { .. }));
}
