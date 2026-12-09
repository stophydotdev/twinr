//! The wall rules. The first rule that fires names the verdict, so specific rules come first.
//!
//! A `Strong` marker is a vendor URL or element id that ordinary content does not hold, so it may
//! be read from a large page; a `Body` marker may also appear in prose and is read only from a
//! small one. A cookie or header set alone is never a wall when the vendor sets it on ordinary
//! pages too: `__cf_bm`, `bm_sz`, `_px3`, `datadome`, `x-datadome` and Akamai's sensor cookie.

use crate::rule::Rule;
use crate::rule::Test::{
    Body, BodyAtMost, Cookie, Header, HeaderPrefix, NoForm, Phrase, Reference, Status, Strong,
    TextAtMost,
};
use crate::types::Vendor::{Akamai, AwsWaf, Cloudflare, DataDome, Human, Imperva, Kasada, Other};

const TURNSTILE_GATE_TEXT_BYTES: usize = 500;
const IMPERVA_SENSOR_BYTES: usize = 4096;
const IMPERVA_SENSOR_TEXT_BYTES: usize = 20;

pub(crate) const WALLS: &[Rule] = &[
    Rule::new(
        Cloudflare,
        "cf-mitigated",
        &[Header("cf-mitigated", "challenge")],
    ),
    Rule::new(
        AwsWaf,
        "x-amzn-waf-action",
        &[Header("x-amzn-waf-action", "")],
    ),
    Rule::new(
        Other,
        "x-vercel-mitigated",
        &[Header("x-vercel-mitigated", "challenge")],
    ),
    Rule::new(
        Kasada,
        "x-kasada-challenge",
        &[Header("x-kasada-challenge", "")],
    ),
    Rule::new(
        Cloudflare,
        "challenge-page",
        &[
            Header("server", "cloudflare"),
            Status(&[403, 503]),
            Body(&["<title>just a moment", "cf_chl", "cf-chl"]),
        ],
    ),
    Rule::new(
        Cloudflare,
        "challenge-platform",
        &[
            Strong(&["/cdn-cgi/challenge-platform/h/"]),
            Strong(&["orchestrate"]),
        ],
    ),
    Rule::new(
        Cloudflare,
        "error-page",
        &[
            Status(&[403]),
            Body(&["class=\"cf-error-code\"", "class='cf-error-code'"]),
        ],
    ),
    Rule::new(
        Cloudflare,
        "turnstile-gate",
        &[
            Body(&["challenges.cloudflare.com/turnstile/v0/api.js"]),
            Body(&["cf-turnstile"]),
            NoForm,
            TextAtMost(TURNSTILE_GATE_TEXT_BYTES),
        ],
    ),
    Rule::new(
        AwsWaf,
        "challenge-script",
        &[Status(&[202, 403, 405]), Body(&["gokuprops"])],
    ),
    Rule::new(
        AwsWaf,
        "challenge-js",
        &[
            Status(&[202, 403, 405]),
            Body(&[".awswaf.com/"]),
            Body(&["/challenge.js"]),
        ],
    ),
    Rule::new(
        DataDome,
        "captcha-delivery",
        &[Strong(&[".captcha-delivery.com/", "initialcid="])],
    ),
    Rule::new(
        DataDome,
        "x-datadome-cid",
        &[
            Header("x-datadome-cid", ""),
            Status(&[401, 403, 429]),
            Body(&["/interstitial/", "/captcha/"]),
        ],
    ),
    Rule::new(
        Akamai,
        "akamaighost-denied",
        &[Header("server", "akamaighost"), Status(&[403])],
    ),
    Rule::new(
        Akamai,
        "edgesuite-reference",
        &[
            Status(&[403]),
            Body(&["reference&#32;&#35;", "errors.edgesuite.net"]),
        ],
    ),
    Rule::new(Akamai, "reference-number", &[Status(&[403]), Reference]),
    Rule::new(
        Akamai,
        "sec-if-cpt-container",
        &[Strong(&[
            "id=\"sec-if-cpt-container\"",
            "id='sec-if-cpt-container'",
        ])],
    ),
    Rule::new(
        Human,
        "px-captcha",
        &[Strong(&[
            "id=\"px-captcha\"",
            "id='px-captcha'",
            "captcha.px-cdn.net/",
        ])],
    ),
    Rule::new(
        Human,
        "px-cookie-block-page",
        &[
            Cookie(&["_px"]),
            Status(&[403, 429]),
            Body(&[
                "access to this page has been denied",
                "press &amp; hold",
                "press & hold",
            ]),
        ],
    ),
    Rule::new(
        Human,
        "px-block-page",
        &[
            Status(&[403, 429]),
            Body(&["<title>access to this page has been denied"]),
            Body(&["press &amp; hold", "press & hold"]),
        ],
    ),
    Rule::new(
        Kasada,
        "x-kpsdk",
        &[Status(&[429]), HeaderPrefix("x-kpsdk-")],
    ),
    Rule::new(
        Kasada,
        "ips-js",
        &[Strong(&[
            "/ips.js?",
            "/ips.js\"",
            "/ips.js'",
            "kpsdk={}",
            "kpsdk.now=",
        ])],
    ),
    Rule::new(Kasada, "kpsdk", &[Status(&[429]), Body(&["kpsdk"])]),
    Rule::new(
        Imperva,
        "incap-resource",
        &[
            BodyAtMost(IMPERVA_SENSOR_BYTES),
            Body(&["_incapsula_resource"]),
            TextAtMost(IMPERVA_SENSOR_TEXT_BYTES),
        ],
    ),
    Rule::new(
        Imperva,
        "incident-id",
        &[Phrase(&["incapsula", "incident", "id"])],
    ),
    Rule::new(
        Imperva,
        "pardon-our-interruption",
        &[
            Body(&["pardon our interruption"]),
            Body(&["made us think you were a bot"]),
        ],
    ),
    Rule::new(
        Other,
        "anubis",
        &[Strong(&[
            "id=\"anubis_challenge\"",
            "/.within.website/x/cmd/anubis/",
        ])],
    ),
    Rule::new(
        Other,
        "sucuri-firewall",
        &[Status(&[403]), Body(&["sucuri website firewall"])],
    ),
];
