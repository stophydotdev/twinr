use std::time::Duration;

use super::Reply;
use crate::Vendor::DataDome;
use crate::Verdict;

const DENIAL: &str = "<html><body><h1>Forbidden</h1></body></html>";

#[test]
fn an_origin_403_that_sets_the_datadome_cookie_is_ok() {
    let reply = Reply::html(403, DENIAL).cookie("datadome");
    assert_eq!(reply.verdict(), Verdict::Ok);
}

#[test]
fn an_x_datadome_header_on_a_denial_without_a_challenge_is_ok() {
    let reply = Reply::html(403, DENIAL).header("X-DataDome", "protected");
    assert_eq!(reply.verdict(), Verdict::Ok);
}

#[test]
fn a_429_with_x_datadome_keeps_its_retry_after() {
    let reply = Reply::html(429, "slow down")
        .header("X-DataDome", "protected")
        .header("Retry-After", "60");
    assert_eq!(
        reply.verdict(),
        Verdict::Throttled {
            retry_after: Some(Duration::from_secs(60))
        }
    );
}

#[test]
fn a_json_denial_carrying_a_captcha_url_is_a_wall() {
    let reply = Reply::status(403)
        .header("content-type", "application/json")
        .header("x-datadome", "protected")
        .body(r#"{"url":"https://geo.captcha-delivery.com/captcha/?initialCid=AHrl&t=fe"}"#);
    assert_eq!(
        reply.verdict(),
        Verdict::Walled {
            vendor: DataDome,
            signal: "captcha-delivery"
        }
    );
}

#[test]
fn a_challenge_id_header_needs_an_interstitial_page_to_be_a_wall() {
    let page =
        r#"<html><body><iframe src="https://dd.example.com/interstitial/"></iframe></body></html>"#;
    let walled = Reply::html(403, page).header("x-datadome-cid", "AHrl");
    assert_eq!(
        walled.verdict(),
        Verdict::Walled {
            vendor: DataDome,
            signal: "x-datadome-cid"
        }
    );
    let denial = Reply::html(403, DENIAL).header("x-datadome-cid", "AHrl");
    assert_eq!(denial.verdict(), Verdict::Ok);
}
