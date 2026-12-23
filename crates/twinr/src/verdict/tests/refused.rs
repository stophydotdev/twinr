use std::time::{Duration, UNIX_EPOCH};

use crate::h2::Field;

use super::pages::{CF_1020, FORBIDDEN, HUMAN_TITLE};
use super::{at, get, html, page, walled};
use crate::verdict::Vendor::Cloudflare;
use crate::verdict::{Verdict, retry_after, verdict};

#[test]
fn a_refusing_status_with_no_wall_sign_is_refused() {
    for verdict in [
        html(403, FORBIDDEN),
        page(403, "set-cookie: datadome=1", FORBIDDEN),
        page(403, "x-datadome: protected", FORBIDDEN),
        page(403, "x-datadome-cid: AHrl", FORBIDDEN),
        html(
            403,
            "<html><body>Error reference #4821 was logged.</body></html>",
        ),
        html(403, HUMAN_TITLE),
        get(403, "", ""),
        get(418, "", "I'm a teapot"),
        get(999, "", ""),
    ] {
        assert_eq!(verdict, Verdict::Refused);
    }
    for status in [200, 401, 402, 404, 451, 500, 502, 503] {
        assert_eq!(html(status, FORBIDDEN), Verdict::Ok, "{status}");
    }
    assert_eq!(html(403, CF_1020), walled(Cloudflare, "error-page"));
}

#[test]
fn the_public_verdict_reads_headers_named_in_any_case() {
    let fields = |name: &'static str| vec![Field::new(name, "challenge")];
    for name in ["cf-mitigated", "CF-Mitigated", "CF-MITIGATED"] {
        assert_eq!(
            verdict(403, &fields(name), b""),
            walled(Cloudflare, "cf-mitigated"),
        );
    }
    let throttle = [Field::new("Retry-After", "30")];
    assert_eq!(
        verdict(503, &throttle, b""),
        Verdict::Throttled {
            retry_after: Some(Duration::from_secs(30))
        }
    );
    assert_eq!(at(UNIX_EPOCH, 403, "", b""), verdict(403, &[], b""));
}

#[test]
fn a_retry_after_date_part_of_a_second_away_rounds_up() {
    let date = UNIX_EPOCH + Duration::from_secs(784_111_777);
    let now = date - Duration::from_millis(1_500);
    let wait = retry_after("Sun, 06 Nov 1994 08:49:37 GMT", now);
    assert_eq!(wait, Some(Duration::from_secs(2)));
}
