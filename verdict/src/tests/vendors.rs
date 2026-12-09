use super::{AKAMAI_SENSOR_COOKIE, Reply};
use crate::Vendor::{Akamai, AwsWaf, Cloudflare, DataDome, Human, Imperva, Kasada, Other};
use crate::{Vendor, Verdict};

fn walled(vendor: Vendor, signal: &'static str) -> Verdict {
    Verdict::Walled { vendor, signal }
}

const CLOUDFLARE_CHALLENGE: &str = r#"<!DOCTYPE html><html lang="en-US"><head><title>Just a moment...</title><meta http-equiv="refresh" content="390"></head><body><noscript>Enable JavaScript and cookies to continue</noscript><script>(function(){window._cf_chl_opt={cvId:'3',cZone:'example.com',cType:'managed',cRay:'8a1b2c3d4e5f6a7b'};var a=document.createElement('script');a.src='/cdn-cgi/challenge-platform/h/g/orchestrate/chl_page/v1?ray=8a1b2c3d4e5f6a7b';document.head.appendChild(a);})();</script></body></html>"#;

#[test]
fn cloudflare_mitigated_header_alone_is_a_wall() {
    let reply = Reply::status(403).header("CF-Mitigated", "challenge");
    assert_eq!(reply.verdict(), walled(Cloudflare, "cf-mitigated"));
}

#[test]
fn cloudflare_challenge_page_is_a_wall() {
    for status in [403, 503] {
        let reply = Reply::html(status, CLOUDFLARE_CHALLENGE)
            .header("server", "cloudflare")
            .header("cf-ray", "8a1b2c3d4e5f6a7b-FRA");
        assert_eq!(reply.verdict(), walled(Cloudflare, "challenge-page"));
    }
}

#[test]
fn cloudflare_challenge_platform_script_without_other_markers_is_a_wall() {
    let body = r#"<html><body><script src="/cdn-cgi/challenge-platform/h/b/orchestrate/chl_page/v1"></script></body></html>"#;
    let reply = Reply::html(403, body).header("Server", "cloudflare");
    assert_eq!(reply.verdict(), walled(Cloudflare, "challenge-platform"));
}

#[test]
fn cloudflare_firewall_denial_is_a_wall() {
    let body = r#"<html><head><title>Access denied</title></head><body><h1>Error <span class="cf-error-code">1020</span></h1><p>Access denied</p></body></html>"#;
    let reply = Reply::html(403, body).header("server", "cloudflare");
    assert_eq!(reply.verdict(), walled(Cloudflare, "error-page"));
}

#[test]
fn aws_waf_action_header_is_a_wall() {
    let reply = Reply::status(405).header("x-amzn-waf-action", "captcha");
    assert_eq!(reply.verdict(), walled(AwsWaf, "x-amzn-waf-action"));
}

#[test]
fn aws_waf_challenge_interstitial_is_a_wall() {
    let body = r#"<html><head></head><body><script>window.gokuProps = {"key":"AQIDAH","iv":"A6we","context":"8Cz"};</script><script src="https://1234.token.awswaf.com/1234/challenge.js"></script></body></html>"#;
    assert_eq!(
        Reply::html(202, body).verdict(),
        walled(AwsWaf, "challenge-script")
    );
}

#[test]
fn datadome_block_page_is_a_wall() {
    let body = r#"<html><head><title>example.com</title></head><body style="margin:0"><p id="cmsg">Please enable JS and disable any ad blocker</p><script data-cfasync="false">var dd={'rt':'c','cid':'AHrlqAAAAAMA','hsh':'A55FBF','t':'fe','s':43195,'host':'geo.captcha-delivery.com'}</script><script data-cfasync="false" src="https://ct.captcha-delivery.com/c.js"></script></body></html>"#;
    assert_eq!(
        Reply::html(403, body).verdict(),
        walled(DataDome, "captcha-delivery")
    );
}

#[test]
fn datadome_header_or_cookie_on_a_denial_is_a_wall() {
    let header = Reply::status(403).header("X-DataDome", "protected");
    assert_eq!(header.verdict(), walled(DataDome, "x-datadome"));
    let cookie = Reply::html(403, "<html></html>").cookie("datadome");
    assert_eq!(cookie.verdict(), walled(DataDome, "cookie-denied"));
}

#[test]
fn akamai_denial_from_akamaighost_is_a_wall() {
    let body = r#"<HTML><HEAD><TITLE>Access Denied</TITLE></HEAD><BODY><H1>Access Denied</H1> You don't have permission to access "http&#58;&#47;&#47;www&#46;example&#46;com&#47;" on this server.<P>Reference&#32;&#35;18&#46;2d351ab8&#46;1557333295&#46;a4e16ab</BODY></HTML>"#;
    let reply = Reply::html(403, body)
        .header("Server", "AkamaiGHost")
        .cookie(AKAMAI_SENSOR_COOKIE)
        .cookie("bm_sz");
    assert_eq!(reply.verdict(), walled(Akamai, "akamaighost-denied"));
}

#[test]
fn akamai_reference_page_and_behavioral_challenge_are_walls() {
    let reference = "<HTML><BODY>Reference&#32;&#35;18&#46;2d351ab8&#46;1557333295</BODY></HTML>";
    assert_eq!(
        Reply::html(403, reference).verdict(),
        walled(Akamai, "edgesuite-reference")
    );
    let challenge =
        r#"<html><body><div id="sec-if-cpt-container" style="display:none"></div></body></html>"#;
    assert_eq!(
        Reply::html(429, challenge).verdict(),
        walled(Akamai, "sec-if-cpt-container")
    );
}

#[test]
fn human_captcha_page_is_a_wall() {
    let body = r#"<html lang="en"><head><title>Access to this page has been denied</title></head><body><div class="px-captcha-container"><div id="px-captcha"></div></div><script>window._pxAppId='PXabc123';window._pxJsClientSrc='/abc123/init.js';</script></body></html>"#;
    let reply = Reply::html(403, body).cookie("_pxhd").cookie("_px3");
    assert_eq!(reply.verdict(), walled(Human, "px-captcha"));
}

#[test]
fn human_cookie_with_a_block_page_is_a_wall() {
    let body = "<html><head><title>Access to this page has been denied</title></head><body><p>Press &amp; Hold to confirm you are a human</p></body></html>";
    let reply = Reply::html(403, body).cookie("_pxvid");
    assert_eq!(reply.verdict(), walled(Human, "px-cookie-block-page"));
}

#[test]
fn kasada_challenge_page_and_headers_are_walls() {
    let body = r#"<html><head><script>window.KPSDK={};KPSDK.now=Date.now.bind(Date);</script><script src="/149e9513-01fa-4fb0-aad4-566afd725d1b/2d206a39-8ed7-437e-a3be-862e0f06eea3/ips.js?timestamp=1700000000000" async></script></head></html>"#;
    assert_eq!(Reply::html(429, body).verdict(), walled(Kasada, "ips-js"));
    let header = Reply::status(429).header("x-kpsdk-ct", "0abc");
    assert_eq!(header.verdict(), walled(Kasada, "x-kpsdk"));
}

#[test]
fn imperva_javascript_challenge_is_a_wall() {
    let body = r#"<html><head><script type="text/javascript" src="/_Incapsula_Resource?SWJIYLWA=719d34d31c8e3a6e6fffd425f7e032f3"></script></head><body></body></html>"#;
    let reply = Reply::html(200, body)
        .cookie("visid_incap_2345678")
        .cookie("incap_ses_1234_2345678");
    assert_eq!(reply.verdict(), walled(Imperva, "incap-resource"));
}

#[test]
fn imperva_incident_and_interruption_pages_are_walls() {
    let incident = r#"<html><body><iframe id="main-iframe" src="/_Incapsula_Resource?CWUDNSAI=23&incident_id=1-2">Request unsuccessful. Incapsula incident ID: 1-2</iframe></body></html>"#;
    assert_eq!(
        Reply::html(403, incident).verdict(),
        walled(Imperva, "incident-id")
    );
    let interruption = "<html><body><h1>Pardon Our Interruption</h1><p>As you were browsing something about your browser made us think you were a bot.</p></body></html>";
    assert_eq!(
        Reply::html(200, interruption).verdict(),
        walled(Imperva, "pardon-our-interruption")
    );
}

#[test]
fn other_vendors_are_walls_named_other() {
    let vercel = Reply::status(429).header("x-vercel-mitigated", "challenge");
    assert_eq!(vercel.verdict(), walled(Other, "x-vercel-mitigated"));
    let anubis = r#"<html><head><title>Making sure you're not a bot!</title></head><body><script id="anubis_challenge" type="application/json">{}</script></body></html>"#;
    assert_eq!(Reply::html(200, anubis).verdict(), walled(Other, "anubis"));
    let sucuri = "<html><body><h1>Access Denied - Sucuri Website Firewall</h1></body></html>";
    assert_eq!(
        Reply::html(403, sucuri).verdict(),
        walled(Other, "sucuri-firewall")
    );
}
