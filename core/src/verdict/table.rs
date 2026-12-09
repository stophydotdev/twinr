use super::Vendor::{Akamai, AwsWaf, Cloudflare, DataDome, Human, Imperva, Kasada, Other};
use super::page::Rule;
use super::page::Test::{
    AnyPageMarker, BlockPageMarker, BlockPagePhrase, BlockPageReference, BodyAtMost, Cookie,
    HeaderContains, HeaderNamePrefix, HeaderPresent, NoForm, Status, TextAtMost,
};

const TURNSTILE_GATE_TEXT_BYTES: usize = 500;
const IMPERVA_SENSOR_BYTES: usize = 4096;
const IMPERVA_SENSOR_TEXT_BYTES: usize = 20;

pub(super) const WALLS: &[Rule] = &[
    Rule {
        vendor: Cloudflare,
        signal: "cf-mitigated",
        requires: &[HeaderContains("cf-mitigated", "challenge")],
    },
    Rule {
        vendor: AwsWaf,
        signal: "x-amzn-waf-action",
        requires: &[HeaderPresent("x-amzn-waf-action")],
    },
    Rule {
        vendor: Other,
        signal: "x-vercel-mitigated",
        requires: &[HeaderContains("x-vercel-mitigated", "challenge")],
    },
    Rule {
        vendor: Kasada,
        signal: "x-kasada-challenge",
        requires: &[HeaderPresent("x-kasada-challenge")],
    },
    Rule {
        vendor: Cloudflare,
        signal: "challenge-page",
        requires: &[
            HeaderContains("server", "cloudflare"),
            Status(&[403, 503]),
            BlockPageMarker(&["<title>just a moment", "cf_chl", "cf-chl"]),
        ],
    },
    Rule {
        vendor: Cloudflare,
        signal: "challenge-platform",
        requires: &[
            AnyPageMarker(&["/cdn-cgi/challenge-platform/h/"]),
            AnyPageMarker(&["orchestrate"]),
        ],
    },
    Rule {
        vendor: Cloudflare,
        signal: "error-page",
        requires: &[
            Status(&[403]),
            BlockPageMarker(&["class=\"cf-error-code\"", "class='cf-error-code'"]),
        ],
    },
    Rule {
        vendor: Cloudflare,
        signal: "turnstile-gate",
        requires: &[
            BlockPageMarker(&["challenges.cloudflare.com/turnstile/v0/api.js"]),
            BlockPageMarker(&["cf-turnstile"]),
            NoForm,
            TextAtMost(TURNSTILE_GATE_TEXT_BYTES),
        ],
    },
    Rule {
        vendor: AwsWaf,
        signal: "challenge-script",
        requires: &[Status(&[202, 403, 405]), BlockPageMarker(&["gokuprops"])],
    },
    Rule {
        vendor: AwsWaf,
        signal: "challenge-js",
        requires: &[
            Status(&[202, 403, 405]),
            BlockPageMarker(&[".awswaf.com/"]),
            BlockPageMarker(&["/challenge.js"]),
        ],
    },
    Rule {
        vendor: DataDome,
        signal: "captcha-delivery",
        requires: &[AnyPageMarker(&[".captcha-delivery.com/", "initialcid="])],
    },
    Rule {
        vendor: DataDome,
        signal: "x-datadome-cid",
        requires: &[
            HeaderPresent("x-datadome-cid"),
            Status(&[401, 403, 429]),
            BlockPageMarker(&["/interstitial/", "/captcha/"]),
        ],
    },
    Rule {
        vendor: Akamai,
        signal: "akamaighost-denied",
        requires: &[HeaderContains("server", "akamaighost"), Status(&[403])],
    },
    Rule {
        vendor: Akamai,
        signal: "edgesuite-reference",
        requires: &[
            Status(&[403]),
            BlockPageMarker(&["reference&#32;&#35;", "errors.edgesuite.net"]),
        ],
    },
    Rule {
        vendor: Akamai,
        signal: "reference-number",
        requires: &[Status(&[403]), BlockPageReference],
    },
    Rule {
        vendor: Akamai,
        signal: "sec-if-cpt-container",
        requires: &[AnyPageMarker(&[
            "id=\"sec-if-cpt-container\"",
            "id='sec-if-cpt-container'",
        ])],
    },
    Rule {
        vendor: Human,
        signal: "px-captcha",
        requires: &[AnyPageMarker(&[
            "id=\"px-captcha\"",
            "id='px-captcha'",
            "captcha.px-cdn.net/",
        ])],
    },
    Rule {
        vendor: Human,
        signal: "px-cookie-block-page",
        requires: &[
            Cookie(&["_px"]),
            Status(&[403, 429]),
            BlockPageMarker(&[
                "access to this page has been denied",
                "press &amp; hold",
                "press & hold",
            ]),
        ],
    },
    Rule {
        vendor: Human,
        signal: "px-block-page",
        requires: &[
            Status(&[403, 429]),
            BlockPageMarker(&["<title>access to this page has been denied"]),
            BlockPageMarker(&["press &amp; hold", "press & hold"]),
        ],
    },
    Rule {
        vendor: Kasada,
        signal: "x-kpsdk",
        requires: &[Status(&[429]), HeaderNamePrefix("x-kpsdk-")],
    },
    Rule {
        vendor: Kasada,
        signal: "ips-js",
        requires: &[AnyPageMarker(&[
            "/ips.js?",
            "/ips.js\"",
            "/ips.js'",
            "kpsdk={}",
            "kpsdk.now=",
        ])],
    },
    Rule {
        vendor: Kasada,
        signal: "kpsdk",
        requires: &[Status(&[429]), BlockPageMarker(&["kpsdk"])],
    },
    Rule {
        vendor: Imperva,
        signal: "incap-resource",
        requires: &[
            BodyAtMost(IMPERVA_SENSOR_BYTES),
            BlockPageMarker(&["_incapsula_resource"]),
            TextAtMost(IMPERVA_SENSOR_TEXT_BYTES),
        ],
    },
    Rule {
        vendor: Imperva,
        signal: "incident-id",
        requires: &[BlockPagePhrase(&["incapsula", "incident", "id"])],
    },
    Rule {
        vendor: Imperva,
        signal: "pardon-our-interruption",
        requires: &[
            BlockPageMarker(&["pardon our interruption"]),
            BlockPageMarker(&["made us think you were a bot"]),
        ],
    },
    Rule {
        vendor: Other,
        signal: "anubis",
        requires: &[AnyPageMarker(&[
            "id=\"anubis_challenge\"",
            "/.within.website/x/cmd/anubis/",
        ])],
    },
    Rule {
        vendor: Other,
        signal: "sucuri-firewall",
        requires: &[
            Status(&[403]),
            BlockPageMarker(&["sucuri website firewall"]),
        ],
    },
];
