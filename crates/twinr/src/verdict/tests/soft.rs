//! Walls that answer with a status a real page could have, each rule shown with the pages
//! nearest to it that must stay [`Verdict::Ok`]. The walls are cut down from real ones in
//! `crates/twinr/fixtures/pages`.

use super::super::Vendor::{Akamai, AwsWaf, Other};
use super::{html, walled};
use crate::verdict::Verdict;

const AKAMAI_200: &str = "<HTML><HEAD><TITLE>Access Denied</TITLE></HEAD><BODY><H1>Access Denied</H1>You don't have permission to access \"http&#58;&#47;&#47;www&#46;example&#46;com&#47;\" on this server.<P>Reference&#32;&#35;18&#46;96645b17&#46;1797291341&#46;5c0e5b7</BODY></HTML>";
const AKAMAI_INCIDENT: &str = "<HTML><HEAD><TITLE>Example</TITLE></HEAD><BODY><p>We're sorry, we can't process your request right now. It appears you don't have permission to view this webpage.</p><span>Incident Number: 18.ccce2e17.1797292039.6fa5e8</span></BODY></HTML>";
const AKAMAI_OUTAGE: &str = "<HTML><HEAD><TITLE>Error</TITLE></HEAD><BODY>An error occurred while processing your request.<p>Reference&#32;&#35;97&#46;3c1e2e17&#46;1797292039&#46;6fa5e8</BODY></HTML>";
const AWS_SELF_HOSTED: &str = r#"<html><head><title></title><script>window.awsWafCookieDomainList = ['example.com'];</script><script src="https://www.example.com/__challenge_h78IRKX3/d8c14d4960ca/a18a4859af9c/challenge.js"></script></head><body><noscript>JavaScript is disabled</noscript><script>AwsWafIntegration.saveReferrer();AwsWafIntegration.checkForceRefresh();</script></body></html>"#;
const DUCKDUCKGO: &str = r#"<html><head><title>DuckDuckGo</title></head><body><form id="challenge-form" action="//duckduckgo.com/anomaly.js?sv=html&cc=sre&st=1797291991" method="POST"></form><div>Unfortunately, bots use DuckDuckGo too. Please complete the following challenge to confirm this search was made by a human.</div></body></html>"#;
const REDDIT: &str = r#"<!DOCTYPE html><html><head><title>Reddit</title><script>document.addEventListener("DOMContentLoaded",function(){document.forms[0].requestSubmit()});</script></head><body><main><svg viewBox="0 0 216 216"></svg></main><form hidden method="GET" action="/r/rust/"><input type="hidden" name="solution" /><input type="hidden" name="js_challenge" value="1"/><input type="hidden" name="jsc_token" value="2824be10"/></form></body></html>"#;
const NEWS: &str = "<html><head><title>Court rules on records</title></head><body><article><h1>Access denied: city must open its records</h1><p>The court found the clerk had denied access to 18 files filed between 2019 and 2021.</p></article></body></html>";
const LOGIN: &str = r#"<html><head><title>Sign in</title></head><body><h1>Sign in</h1><p>Verify you are human before you sign in.</p><form method="post" action="/login"><input name="email"><input name="password" type="password"><button>Sign in</button></form></body></html>"#;

#[test]
fn each_soft_wall_names_its_vendor_and_rule() {
    for (verdict, expected) in [
        (html(200, AKAMAI_200), walled(Akamai, "edge-denied")),
        (html(200, AKAMAI_INCIDENT), walled(Akamai, "edge-denied")),
        (html(444, AKAMAI_INCIDENT), walled(Akamai, "edge-denied")),
        (
            html(202, AWS_SELF_HOSTED),
            walled(AwsWaf, "cookie-domain-list"),
        ),
        (html(202, DUCKDUCKGO), walled(Other, "duckduckgo-anomaly")),
        (html(200, REDDIT), walled(Other, "reddit-js-challenge")),
    ] {
        assert_eq!(verdict, expected);
    }
}

#[test]
fn pages_near_a_soft_wall_are_not_walls() {
    for (verdict, expected) in [
        (html(503, AKAMAI_OUTAGE), Verdict::Ok),
        (html(200, AKAMAI_OUTAGE), Verdict::Ok),
        (html(200, NEWS), Verdict::Ok),
        (html(200, LOGIN), Verdict::Ok),
        (html(200, AWS_SELF_HOSTED), Verdict::Hollow),
        (html(200, DUCKDUCKGO), Verdict::Ok),
        (
            html(
                200,
                REDDIT.replace("<main>", &format!("<main>{}", "<p>post</p>".repeat(200))),
            ),
            Verdict::Ok,
        ),
    ] {
        assert_eq!(verdict, expected);
    }
}

#[test]
fn a_short_page_with_text_of_its_own_is_not_hollow_whatever_its_noscript_says() {
    let page = |extra: &str| {
        format!(
            "<html><head>{extra}</head><body><h1>Opening hours</h1><p>Mon to Fri, 9 to 5.</p></body></html>"
        )
    };
    for hidden in [
        "<title>JavaScript is not available</title>",
        "<noscript>JavaScript is not available</noscript>",
        "<script>// JavaScript is not available</script>",
        "<!-- JavaScript is not available -->",
    ] {
        assert_eq!(html(200, page(hidden)), Verdict::Ok, "{hidden}");
    }
    let shell =
        "<body><svg></svg><noscript><h1>JavaScript is not available.</h1></noscript></body>";
    assert_eq!(html(200, shell), Verdict::Hollow);
    let form = shell.replace(
        "</body>",
        "<form action=/search><input name=q></form></body>",
    );
    assert_eq!(
        html(200, &form),
        Verdict::Ok,
        "a page with a form shows something to use"
    );
}
