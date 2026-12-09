use super::{CLOUDFLARE_CHALLENGE, Reply};
use crate::Vendor::{Akamai, AwsWaf, Cloudflare, Human, Imperva, Kasada};
use crate::{Vendor, Verdict};

fn walled(vendor: Vendor, signal: &'static str) -> Verdict {
    Verdict::Walled { vendor, signal }
}

#[test]
fn a_cloudflare_managed_challenge_needs_no_server_header_or_cf_mitigated() {
    for status in [403, 200] {
        let reply = Reply::html(status, CLOUDFLARE_CHALLENGE);
        assert_eq!(reply.verdict(), walled(Cloudflare, "challenge-platform"));
    }
}

#[test]
fn a_cloudflare_1020_denial_without_a_server_header_is_a_wall() {
    let body =
        r#"<html><body><h1>Error <span class="cf-error-code">1020</span></h1></body></html>"#;
    assert_eq!(
        Reply::html(403, body).verdict(),
        walled(Cloudflare, "error-page")
    );
}

#[test]
fn a_plain_akamai_reference_number_on_a_403_is_a_wall() {
    let body = "<HTML><BODY><H1>Access Denied</H1><P>Reference #18.2d351ab8.1557333295.a4e16ab</BODY></HTML>";
    assert_eq!(
        Reply::html(403, body).verdict(),
        walled(Akamai, "reference-number")
    );
    let other = "<html><body>Error reference #4821 was logged.</body></html>";
    assert_eq!(Reply::html(403, other).verdict(), Verdict::Ok);
}

#[test]
fn a_human_denial_page_without_a_px_cookie_is_a_wall() {
    let body = "<html><head><title>Access to this page has been denied</title></head><body><p>Press &amp; Hold to confirm you are a human</p></body></html>";
    assert_eq!(
        Reply::html(403, body).verdict(),
        walled(Human, "px-block-page")
    );
    let title_only = "<html><head><title>Access to this page has been denied</title></head></html>";
    assert_eq!(Reply::html(403, title_only).verdict(), Verdict::Ok);
}

#[test]
fn a_kasada_challenge_body_or_header_is_a_wall_on_a_403_and_a_200() {
    let body = r#"<html><head><script>window.KPSDK={};KPSDK.now=Date.now.bind(Date);</script><script src="/149e9513/2d206a39/ips.js?timestamp=1" async></script></head></html>"#;
    for status in [403, 200] {
        assert_eq!(
            Reply::html(status, body).verdict(),
            walled(Kasada, "ips-js")
        );
        let header = Reply::html(status, "<p>hello</p>").header("x-kasada-challenge", "1");
        assert_eq!(header.verdict(), walled(Kasada, "x-kasada-challenge"));
    }
}

#[test]
fn an_imperva_interstitial_with_only_the_resource_script_is_a_wall() {
    let body = r#"<html><head><META NAME="robots" CONTENT="noindex,nofollow"><script src="/_Incapsula_Resource?SWJIYLWA=719d34d31c8e3a6e6fffd425f7e032f3"></script></head><body></body></html>"#;
    assert_eq!(
        Reply::html(200, body).verdict(),
        walled(Imperva, "incap-resource")
    );
}

#[test]
fn an_imperva_incident_id_split_by_markup_is_a_wall() {
    let body = "<html><body>Request unsuccessful. Incapsula <strong>incident ID</strong>: 1-2</body></html>";
    assert_eq!(
        Reply::html(403, body).verdict(),
        walled(Imperva, "incident-id")
    );
}

#[test]
fn an_aws_waf_202_loading_the_vendor_challenge_script_is_a_wall() {
    let body = r#"<html><head><title></title></head><body><script src="https://1234.token.awswaf.com/1234/5678/challenge.js" defer></script></body></html>"#;
    assert_eq!(
        Reply::html(202, body).verdict(),
        walled(AwsWaf, "challenge-js")
    );
}

#[test]
fn a_byte_order_mark_does_not_hide_an_html_wall_from_the_content_sniff() {
    let page = "<html><body><h1>Pardon Our Interruption</h1><p>Something about your browser made us think you were a bot.</p></body></html>";
    let reply = Reply::status(200).body([b"\xEF\xBB\xBF".as_slice(), page.as_bytes()].concat());
    assert_eq!(reply.verdict(), walled(Imperva, "pardon-our-interruption"));
}
