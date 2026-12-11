mod pages;
mod precedence;
mod scans;
mod sourced;
mod throttle;

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use twinr_h2::Field;
use url::Url;

use super::Vendor::{self, Akamai, AwsWaf, Cloudflare, DataDome, Human, Imperva, Kasada, Other};
use super::page::MAX_BODY_BYTES;
use super::{Verdict, classify};
use crate::response::Response;
use pages::{
    AKAMAI_CHALLENGE, AKAMAI_DENIED, AKAMAI_EDGESUITE, AKAMAI_REFERENCE, ANUBIS, ARTICLE,
    AWS_CHALLENGE, AWS_GOKU, AWS_INTEGRATION, CF_1020, CF_CHALLENGE, CF_MAINTENANCE, CF_PRICING,
    DD_BLOCK, DD_INTERSTITIAL, DD_JSON, FORBIDDEN, FRAME, HOLLOW, HOME, HUMAN_BLOCK, HUMAN_CAPTCHA,
    HUMAN_HOME, HUMAN_TITLE, IMPERVA_HOMEPAGE, IMPERVA_INCIDENT, IMPERVA_INCIDENT_SPLIT,
    IMPERVA_RESOURCE, INTERRUPTION, KASADA, PODCAST, SCRIPT, SHOES, SHOWN, SUCURI, TURNSTILE_GATE,
    TURNSTILE_SCRIPT, TURNSTILE_WIDGET,
};

const CLOUDFLARE: &str = "server: cloudflare";
const AKAMAI: &str = "server: AkamaiGHost\nset-cookie: _abck=1\nset-cookie: bm_sz=1";
const INCAPSULA: &str = "set-cookie: visid_incap_2=1\nset-cookie: incap_ses_1=1";
const JSON: &str = "content-type: application/json";
const EARLY_BYTES: usize = 16 * 1024;

fn response(status: u16, headers: &str, body: &[u8]) -> Response {
    let fields = headers.lines().filter_map(|line| line.split_once(": "));
    Response {
        url: Url::parse("https://example.com/").unwrap(),
        status,
        headers: fields
            .map(|(name, value)| Field::new(name.to_owned(), value.to_owned()))
            .collect(),
        body: body.to_vec().into(),
        verdict: Verdict::Ok,
        attempts: Vec::new(),
    }
}

fn at(now: SystemTime, status: u16, headers: &str, body: &[u8]) -> Verdict {
    classify(&response(status, headers, body), now)
}

fn get(status: u16, headers: &str, body: impl AsRef<[u8]>) -> Verdict {
    at(UNIX_EPOCH, status, headers, body.as_ref())
}

fn page(status: u16, headers: &str, body: impl AsRef<[u8]>) -> Verdict {
    get(status, &format!("content-type: text/html\n{headers}"), body)
}

fn html(status: u16, body: impl AsRef<[u8]>) -> Verdict {
    page(status, "", body)
}

fn walled(vendor: Vendor, signal: &'static str) -> Verdict {
    Verdict::Walled { vendor, signal }
}

fn throttled(seconds: Option<u64>) -> Verdict {
    Verdict::Throttled {
        retry_after: seconds.map(Duration::from_secs),
    }
}

fn padded(head: &str, total: usize) -> String {
    format!("{head}{}", "x".repeat(total - head.len()))
}

fn prose(bytes: usize) -> String {
    "<p>lorem ipsum dolor sit amet</p>\n".repeat(bytes / 34 + 1)
}

#[test]
fn each_wall_names_its_vendor_and_rule() {
    for (verdict, vendor, signal) in [
        (
            get(403, "cf-mitigated: challenge", ""),
            Cloudflare,
            "cf-mitigated",
        ),
        (
            page(403, CLOUDFLARE, CF_CHALLENGE),
            Cloudflare,
            "challenge-page",
        ),
        (
            page(503, CLOUDFLARE, CF_CHALLENGE),
            Cloudflare,
            "challenge-page",
        ),
        (html(403, CF_CHALLENGE), Cloudflare, "challenge-platform"),
        (html(200, CF_CHALLENGE), Cloudflare, "challenge-platform"),
        (html(403, CF_1020), Cloudflare, "error-page"),
        (html(200, TURNSTILE_GATE), Cloudflare, "turnstile-gate"),
        (
            page(403, CLOUDFLARE, TURNSTILE_GATE),
            Cloudflare,
            "turnstile-gate",
        ),
        (
            get(405, "x-amzn-waf-action: captcha", ""),
            AwsWaf,
            "x-amzn-waf-action",
        ),
        (html(202, AWS_GOKU), AwsWaf, "challenge-script"),
        (html(202, AWS_CHALLENGE), AwsWaf, "challenge-js"),
        (html(403, DD_BLOCK), DataDome, "captcha-delivery"),
        (get(403, JSON, DD_JSON), DataDome, "captcha-delivery"),
        (
            page(403, "x-datadome-cid: A", DD_INTERSTITIAL),
            DataDome,
            "x-datadome-cid",
        ),
        (
            page(403, AKAMAI, AKAMAI_DENIED),
            Akamai,
            "akamaighost-denied",
        ),
        (html(403, AKAMAI_EDGESUITE), Akamai, "edgesuite-reference"),
        (html(403, AKAMAI_REFERENCE), Akamai, "reference-number"),
        (html(429, AKAMAI_CHALLENGE), Akamai, "sec-if-cpt-container"),
    ] {
        assert_eq!(verdict, walled(vendor, signal), "{signal}");
    }
}

#[test]
fn each_other_wall_names_its_vendor_and_rule() {
    let bom = [b"\xEF\xBB\xBF".as_slice(), INTERRUPTION.as_bytes()].concat();
    let kasada = "x-kasada-challenge: 1";
    for (verdict, vendor, signal) in [
        (
            page(403, "set-cookie: _px3=1", HUMAN_CAPTCHA),
            Human,
            "px-captcha",
        ),
        (
            page(403, "set-cookie: _pxvid=1", HUMAN_BLOCK),
            Human,
            "px-cookie-block-page",
        ),
        (html(403, HUMAN_BLOCK), Human, "px-block-page"),
        (html(429, KASADA), Kasada, "ips-js"),
        (html(403, KASADA), Kasada, "ips-js"),
        (html(200, KASADA), Kasada, "ips-js"),
        (
            html(429, r#"<script src="/149e/ips.js">"#),
            Kasada,
            "ips-js",
        ),
        (
            page(403, kasada, "<p>hello</p>"),
            Kasada,
            "x-kasada-challenge",
        ),
        (
            page(200, kasada, "<p>hello</p>"),
            Kasada,
            "x-kasada-challenge",
        ),
        (get(429, "x-kpsdk-ct: 0abc", ""), Kasada, "x-kpsdk"),
        (
            page(200, INCAPSULA, IMPERVA_RESOURCE),
            Imperva,
            "incap-resource",
        ),
        (html(403, IMPERVA_INCIDENT), Imperva, "incident-id"),
        (html(403, IMPERVA_INCIDENT_SPLIT), Imperva, "incident-id"),
        (html(200, INTERRUPTION), Imperva, "pardon-our-interruption"),
        (get(200, "", bom), Imperva, "pardon-our-interruption"),
        (
            get(429, "x-vercel-mitigated: challenge", ""),
            Other,
            "x-vercel-mitigated",
        ),
        (html(200, ANUBIS), Other, "anubis"),
        (html(403, SUCURI), Other, "sucuri-firewall"),
    ] {
        assert_eq!(verdict, walled(vendor, signal), "{signal}");
    }
}

#[test]
fn vendor_cookies_headers_and_mentions_on_ordinary_pages_are_ok() {
    let turnstile = format!("{TURNSTILE_SCRIPT}{TURNSTILE_WIDGET}");
    let pages = [
        page(
            200,
            &format!("{CLOUDFLARE}\nset-cookie: __cf_bm=1"),
            CF_PRICING,
        ),
        page(503, CLOUDFLARE, CF_MAINTENANCE),
        page(200, AKAMAI, SHOES),
        page(
            404,
            "server: AkamaiGHost",
            "<html><body>Not found</body></html>",
        ),
        page(200, "x-datadome: protected\nset-cookie: datadome=1", HOME),
        page(403, "set-cookie: datadome=1", FORBIDDEN),
        page(403, "x-datadome: protected", FORBIDDEN),
        page(403, "x-datadome-cid: AHrl", FORBIDDEN),
        page(200, "set-cookie: _px3=1\nset-cookie: pxcts=1", HUMAN_HOME),
        page(200, INCAPSULA, IMPERVA_HOMEPAGE),
        html(403, FORBIDDEN),
        html(
            403,
            "<html><body>Error reference #4821 was logged.</body></html>",
        ),
        html(403, HUMAN_TITLE),
        html(202, AWS_INTEGRATION),
        html(200, ARTICLE),
        html(200, format!("{ARTICLE}{}", prose(80_000))),
        html(200, PODCAST),
        html(
            200,
            format!("<form><input>{turnstile}<button>Go</button></form>"),
        ),
        html(200, format!("<h1>Guide</h1>{}{turnstile}", prose(2_000))),
        html(200, format!("<h1>Verify</h1>{TURNSTILE_SCRIPT}")),
        html(200, format!("<h1>Verify</h1>{TURNSTILE_WIDGET}")),
    ];
    for (index, verdict) in pages.into_iter().enumerate() {
        assert_eq!(verdict, Verdict::Ok, "page {index}");
    }
    for name in ["/ips.js.map", "/ips.json", "/tips.js", "/ips.jsx"] {
        let script = format!(r#"<html><script src="{name}"></script></html>"#);
        assert_eq!(html(429, script), throttled(None), "{name}");
    }
}

#[test]
fn any_page_markers_are_read_from_the_first_16_kib_of_any_html_page() {
    let wall = walled(DataDome, "captcha-delivery");
    for total in [EARLY_BYTES - 1, EARLY_BYTES, EARLY_BYTES + 1, 200_000] {
        assert_eq!(html(200, padded(FRAME, total)), wall, "{total} bytes");
    }
    let inside = format!("{}{FRAME}", "x".repeat(EARLY_BYTES - FRAME.len()));
    let straddling = format!("{}{FRAME}", "x".repeat(EARLY_BYTES - FRAME.len() / 2));
    let beyond = format!("{}{FRAME}", "x".repeat(EARLY_BYTES));
    let interruption = walled(Imperva, "pardon-our-interruption");
    let failed = format!("<html><body>{}{FRAME}</body></html>", prose(80_000));
    for (verdict, expected) in [
        (html(200, padded(&inside, EARLY_BYTES + 100)), wall),
        (
            html(200, padded(&straddling, EARLY_BYTES + 100)),
            Verdict::Ok,
        ),
        (html(200, beyond), Verdict::Ok),
        (
            get(200, JSON, format!(r#"{{"note":"{FRAME}"}}"#)),
            Verdict::Ok,
        ),
        (html(403, failed), wall),
        (html(200, padded(INTERRUPTION, EARLY_BYTES)), interruption),
        (
            html(200, padded(INTERRUPTION, EARLY_BYTES + 1)),
            Verdict::Ok,
        ),
    ] {
        assert_eq!(verdict, expected);
    }
}

#[test]
fn the_body_is_read_up_to_its_limit_whatever_its_bytes() {
    let wall = walled(DataDome, "captcha-delivery");
    for tail in [&[0xC3][..], &[0xE2, 0x82], &[0xF0, 0x9F, 0x98]] {
        let cut = [format!("<p>na\u{ef}ve</p>{SCRIPT}<p>").as_bytes(), tail].concat();
        assert_eq!(html(403, cut), wall);
        let shell = [br#"<div id="root"></div>"#.as_slice(), tail].concat();
        assert_eq!(html(200, shell), Verdict::Ok, "a cut character is text");
    }
    let half = SCRIPT.as_bytes().get(..SCRIPT.len() - 20).unwrap();
    let inside = format!("{}{SCRIPT}", "x".repeat(MAX_BODY_BYTES - SCRIPT.len()));
    let straddling = format!("{}{SCRIPT}", "x".repeat(MAX_BODY_BYTES - SCRIPT.len() / 2));
    let beyond = format!("{}{SCRIPT}", "x".repeat(MAX_BODY_BYTES));
    for (verdict, expected) in [
        (
            html(403, [b"\xFF\xFE\x80", SCRIPT.as_bytes()].concat()),
            wall,
        ),
        (html(403, half), Verdict::Ok),
        (html(403, inside), wall),
        (html(403, straddling), Verdict::Ok),
        (html(403, beyond), Verdict::Ok),
    ] {
        assert_eq!(verdict, expected);
    }
}

#[test]
fn a_200_html_page_that_shows_nothing_is_hollow() {
    for page in HOLLOW {
        assert_eq!(html(200, page), Verdict::Hollow, "{page}");
    }
    for page in SHOWN {
        assert_eq!(html(200, page), Verdict::Ok, "{page}");
    }
    let shell = r#"<div id="root"></div>"#;
    let marked = [b"\xEF\xBB\xBF".as_slice(), shell.as_bytes()].concat();
    let large = format!("{shell}{}", " ".repeat(70_000));
    for (verdict, expected) in [
        (html(200, marked), Verdict::Hollow),
        (get(200, "", shell), Verdict::Hollow),
        (html(200, large), Verdict::Ok),
        (get(200, "", "ok"), Verdict::Ok),
        (html(404, shell), Verdict::Ok),
        (html(204, ""), Verdict::Ok),
        (get(200, JSON, ""), Verdict::Ok),
        (get(200, "", ""), Verdict::Ok),
    ] {
        assert_eq!(verdict, expected);
    }
}
