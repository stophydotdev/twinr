//! The wall rules. The first rule that fires names the verdict, so specific rules come first.
//!
//! A `Strong` marker is a vendor URL or element id that ordinary content does not hold, so it may
//! be read from a large page; a `Body` marker may also appear in prose and is read only from a
//! small one. A cookie or header set alone is never a wall when the vendor sets it on ordinary
//! pages too: `__cf_bm`, `bm_sz`, `_px3`, `datadome`, `x-datadome` and Akamai's sensor cookie.

use super::Vendor::{Akamai, AwsWaf, Cloudflare, DataDome, Human, Imperva, Kasada, Other};
use super::page::Rule;
use super::page::Test::{
    Body, BodyAtMost, Cookie, Header, HeaderPrefix, NoForm, Phrase, Reference, Status, Strong,
    TextAtMost,
};

const TURNSTILE_GATE_TEXT_BYTES: usize = 500;
const IMPERVA_SENSOR_BYTES: usize = 4096;
const IMPERVA_SENSOR_TEXT_BYTES: usize = 20;

pub(super) const WALLS: &[Rule] = &[
    (
        Cloudflare,
        "cf-mitigated",
        &[Header("cf-mitigated", "challenge")],
    ),
    (
        AwsWaf,
        "x-amzn-waf-action",
        &[Header("x-amzn-waf-action", "")],
    ),
    (
        Other,
        "x-vercel-mitigated",
        &[Header("x-vercel-mitigated", "challenge")],
    ),
    (
        Kasada,
        "x-kasada-challenge",
        &[Header("x-kasada-challenge", "")],
    ),
    (
        Cloudflare,
        "challenge-page",
        &[
            Header("server", "cloudflare"),
            Status(&[403, 503]),
            Body(&["<title>just a moment", "cf_chl", "cf-chl"]),
        ],
    ),
    (
        Cloudflare,
        "challenge-platform",
        &[
            Strong(&["/cdn-cgi/challenge-platform/h/"]),
            Strong(&["orchestrate"]),
        ],
    ),
    (
        Cloudflare,
        "error-page",
        &[
            Status(&[403]),
            Body(&["class=\"cf-error-code\"", "class='cf-error-code'"]),
        ],
    ),
    (
        Cloudflare,
        "turnstile-gate",
        &[
            Body(&["challenges.cloudflare.com/turnstile/v0/api.js"]),
            Body(&["cf-turnstile"]),
            NoForm,
            TextAtMost(TURNSTILE_GATE_TEXT_BYTES),
        ],
    ),
    (
        AwsWaf,
        "challenge-script",
        &[Status(&[202, 403, 405]), Body(&["gokuprops"])],
    ),
    (
        AwsWaf,
        "challenge-js",
        &[
            Status(&[202, 403, 405]),
            Body(&[".awswaf.com/"]),
            Body(&["/challenge.js"]),
        ],
    ),
    (
        DataDome,
        "captcha-delivery",
        &[Strong(&[".captcha-delivery.com/", "initialcid="])],
    ),
    (
        DataDome,
        "x-datadome-cid",
        &[
            Header("x-datadome-cid", ""),
            Status(&[401, 403, 429]),
            Body(&["/interstitial/", "/captcha/"]),
        ],
    ),
    (
        Akamai,
        "akamaighost-denied",
        &[Header("server", "akamaighost"), Status(&[403])],
    ),
    (
        Akamai,
        "edgesuite-reference",
        &[
            Status(&[403]),
            Body(&["reference&#32;&#35;", "errors.edgesuite.net"]),
        ],
    ),
    (Akamai, "reference-number", &[Status(&[403]), Reference]),
    (
        Akamai,
        "sec-if-cpt-container",
        &[Strong(&[
            "id=\"sec-if-cpt-container\"",
            "id='sec-if-cpt-container'",
        ])],
    ),
    (
        Human,
        "px-captcha",
        &[Strong(&[
            "id=\"px-captcha\"",
            "id='px-captcha'",
            "captcha.px-cdn.net/",
        ])],
    ),
    (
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
    (
        Human,
        "px-block-page",
        &[
            Status(&[403, 429]),
            Body(&["<title>access to this page has been denied"]),
            Body(&["press &amp; hold", "press & hold"]),
        ],
    ),
    (
        Kasada,
        "x-kpsdk",
        &[Status(&[429]), HeaderPrefix("x-kpsdk-")],
    ),
    (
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
    (Kasada, "kpsdk", &[Status(&[429]), Body(&["kpsdk"])]),
    (
        Imperva,
        "incap-resource",
        &[
            BodyAtMost(IMPERVA_SENSOR_BYTES),
            Body(&["_incapsula_resource"]),
            TextAtMost(IMPERVA_SENSOR_TEXT_BYTES),
        ],
    ),
    (
        Imperva,
        "incident-id",
        &[Phrase(&["incapsula", "incident", "id"])],
    ),
    (
        Imperva,
        "pardon-our-interruption",
        &[
            Body(&["pardon our interruption"]),
            Body(&["made us think you were a bot"]),
        ],
    ),
    (
        Other,
        "anubis",
        &[Strong(&[
            "id=\"anubis_challenge\"",
            "/.within.website/x/cmd/anubis/",
        ])],
    ),
    (
        Other,
        "sucuri-firewall",
        &[Status(&[403]), Body(&["sucuri website firewall"])],
    ),
];
