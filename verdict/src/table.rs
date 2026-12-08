//! The wall rules. The first rule that fires names the verdict, so specific rules come first.
//!
//! A new marker is one more string in a `Body` list. A cookie or header set alone is never a wall
//! when the vendor sets it on ordinary pages too: `__cf_bm`, `bm_sz`, `_px3`, `datadome`, and Akamai's sensor cookie.

use crate::rule::Rule;
use crate::rule::Test::{Body, BodyAtMost, Cookie, Header, HeaderPrefix, Status};
use crate::types::Vendor::{Akamai, AwsWaf, Cloudflare, DataDome, Human, Imperva, Kasada, Other};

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
            Header("server", "cloudflare"),
            Status(&[403, 503]),
            Body(&["/cdn-cgi/challenge-platform"]),
            Body(&["orchestrate"]),
        ],
    ),
    Rule::new(
        Cloudflare,
        "error-page",
        &[
            Header("server", "cloudflare"),
            Status(&[403]),
            Body(&["cf-error-code"]),
        ],
    ),
    Rule::new(
        AwsWaf,
        "challenge-script",
        &[
            Status(&[202, 403, 405]),
            Body(&["awswafcookiedomainlist", "gokuprops", "awswafintegration"]),
        ],
    ),
    Rule::new(
        DataDome,
        "x-datadome",
        &[HeaderPrefix("x-datadome"), Status(&[401, 403, 429])],
    ),
    Rule::new(
        DataDome,
        "cookie-denied",
        &[Cookie(&["datadome"]), Status(&[403])],
    ),
    Rule::new(
        DataDome,
        "captcha-delivery",
        &[Body(&["captcha-delivery.com"])],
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
    Rule::new(
        Akamai,
        "sec-if-cpt-container",
        &[Body(&["sec-if-cpt-container"])],
    ),
    Rule::new(
        Human,
        "px-captcha",
        &[Body(&["px-captcha", "captcha.px-cdn.net"])],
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
        Kasada,
        "x-kpsdk",
        &[Status(&[429]), HeaderPrefix("x-kpsdk-")],
    ),
    Rule::new(
        Kasada,
        "ips-js",
        &[Status(&[429]), Body(&["/ips.js", "kpsdk"])],
    ),
    Rule::new(
        Imperva,
        "incap-resource",
        &[
            Cookie(&["incap_ses", "visid_incap"]),
            BodyAtMost(4096),
            Body(&["_incapsula_resource"]),
        ],
    ),
    Rule::new(Imperva, "incident-id", &[Body(&["incapsula incident id"])]),
    Rule::new(
        Imperva,
        "pardon-our-interruption",
        &[Body(&["pardon our interruption"])],
    ),
    Rule::new(
        Other,
        "anubis",
        &[Body(&[
            "anubis_challenge",
            "/.within.website/x/cmd/anubis/",
        ])],
    ),
    Rule::new(
        Other,
        "sucuri-firewall",
        &[Status(&[403]), Body(&["sucuri website firewall"])],
    ),
];
