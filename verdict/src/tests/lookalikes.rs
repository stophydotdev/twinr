use super::{AKAMAI_SENSOR_COOKIE, Reply};
use crate::Vendor::Kasada;
use crate::Verdict;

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
fn a_denial_from_an_unrecognised_origin_is_ok() {
    let reply = Reply::html(403, "<html><body><h1>Forbidden</h1></body></html>");
    assert_eq!(reply.verdict(), Verdict::Ok);
}

#[test]
fn a_small_homepage_with_imperva_resource_script_and_cookies_is_ok() {
    let body = r#"<html><head><title>Acme</title><script src="/_Incapsula_Resource?SWJIYLWA=719d34d31c8e3a6e6fffd425f7e032f3"></script></head><body><h1>Acme Hardware</h1><p>Open Monday to Friday, nine to five. Call us on 555 0100 for orders and deliveries.</p></body></html>"#;
    let reply = Reply::html(200, body)
        .cookie("visid_incap_2345678")
        .cookie("incap_ses_1234_2345678");
    assert_eq!(reply.verdict(), Verdict::Ok);
}

#[test]
fn a_202_calling_the_aws_waf_integration_is_ok() {
    let body = r#"<html><head><title>Queued</title><script src="https://1234.edge.sdk.awswaf.com/1234/jsapi.js"></script></head><body><p>Your upload was accepted.</p><script>window.awsWafCookieDomainList = ['example.com'];AwsWafIntegration.saveReferrer();</script></body></html>"#;
    assert_eq!(Reply::html(202, body).verdict(), Verdict::Ok);
}

#[test]
fn a_short_article_quoting_vendor_hosts_and_ids_is_ok() {
    let body = "<html><head><title>Bot walls</title></head><body><article><p>DataDome serves captcha-delivery.com iframes and HUMAN renders a px-captcha widget.</p></article></body></html>";
    assert_eq!(Reply::html(200, body).verdict(), Verdict::Ok);
}

#[test]
fn a_podcast_titled_pardon_our_interruption_is_ok() {
    let body = "<html><head><title>Pardon Our Interruption</title></head><body><h1>Pardon Our Interruption</h1><p>Episode 12: a show about the people who stop talking mid-sentence.</p></body></html>";
    assert_eq!(Reply::html(200, body).verdict(), Verdict::Ok);
}

#[test]
fn kasada_script_names_must_match_whole() {
    for name in ["/ips.js.map", "/ips.json", "/tips.js", "/ips.jsx"] {
        let body = format!(r#"<html><script src="{name}"></script></html>"#);
        let reply = Reply::html(429, body);
        assert_eq!(reply.verdict(), Verdict::Throttled { retry_after: None });
    }
    let script = r#"<html><script src="/149e/2d20/ips.js"></script></html>"#;
    assert!(matches!(
        Reply::html(429, script).verdict(),
        Verdict::Walled { vendor: Kasada, .. }
    ));
}
