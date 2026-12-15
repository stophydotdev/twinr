use std::time::UNIX_EPOCH;

use super::pages::{
    AKAMAI_EDGESUITE, AKAMAI_REFERENCE, AWS_GOKU, CF_CHALLENGE, FRAME, HUMAN_BLOCK, KASADA,
};
use super::response;
use crate::verdict::page::Page;
use crate::verdict::{Verdict, classify, walls};

#[test]
fn of_overlapping_rules_the_one_listed_first_names_the_wall() {
    let cloudflare = "cf-mitigated: challenge\nserver: cloudflare";
    let akamai = "server: AkamaiGHost";
    for (status, headers, body, fired) in [
        (
            403,
            cloudflare,
            CF_CHALLENGE,
            &[
                "cf-mitigated",
                "challenge-page",
                "challenge-platform",
                "challenge-title",
            ][..],
        ),
        (
            202,
            "x-amzn-waf-action: challenge",
            AWS_GOKU,
            &["x-amzn-waf-action", "challenge-script", "challenge-js"],
        ),
        (
            403,
            "x-datadome-cid: A",
            FRAME,
            &["captcha-delivery", "x-datadome-cid"],
        ),
        (
            403,
            akamai,
            AKAMAI_EDGESUITE,
            &["akamaighost-denied", "edgesuite-reference"],
        ),
        (
            403,
            akamai,
            AKAMAI_REFERENCE,
            &["akamaighost-denied", "reference-number", "edge-denied"],
        ),
        (
            403,
            "set-cookie: _pxvid=1",
            HUMAN_BLOCK,
            &["px-cookie-block-page", "px-block-page"],
        ),
        (
            429,
            "x-kpsdk-ct: 0abc",
            KASADA,
            &["x-kpsdk", "ips-js", "kpsdk"],
        ),
    ] {
        let response = response(
            status,
            &format!("content-type: text/html\n{headers}"),
            body.as_bytes(),
        );
        let (fields, bytes) = (&response.headers, &response.body);
        let page = Page::new(status, fields, bytes);
        let passing = walls().filter(|wall| page.passes(wall));
        let signals: Vec<&str> = passing.map(|wall| wall.rule.signal).collect();
        assert_eq!(signals, fired);
        let verdict = classify(status, fields, bytes, UNIX_EPOCH);
        let first = fired.first().copied();
        assert!(
            matches!(verdict, Verdict::Walled { signal, .. } if Some(signal) == first),
            "{verdict:?}"
        );
    }
}
