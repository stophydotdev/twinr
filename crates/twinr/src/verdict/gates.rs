use super::Vendor::{Alibaba, Amazon, Fastly, Google, Hostinger, Other, SafeLine, SiteGround};
use super::page::Test::{
    AnyPageMarker, BlockPageMarker, BlockPagePhrase, NoForm, Status, TextAtMost,
};
use super::page::{Rule, rule};
use super::table::GATE_TEXT_BYTES;

pub(super) const GATES: &[Rule] = &[
    rule!(Fastly, "fs-challenge" => BlockPageMarker(&["/_fs-ch-"]), TextAtMost(GATE_TEXT_BYTES)),
    rule!(SiteGround, "sgcaptcha" =>
        BlockPageMarker(&["/.well-known/sgcaptcha/", "captcha.mysitearea.com"]),
        TextAtMost(GATE_TEXT_BYTES),
    ),
    rule!(Hostinger, "hcdn-jschallenge" =>
        BlockPageMarker(&["/hcdn-cgi/jschallenge"]),
        TextAtMost(GATE_TEXT_BYTES),
    ),
    rule!(SafeLine, "safeline-challenge" =>
        BlockPageMarker(&["/.safeline/challenge/"]),
        TextAtMost(GATE_TEXT_BYTES),
    ),
    rule!(Amazon, "validate-captcha" =>
        BlockPageMarker(&[
            "/errors/validatecaptcha",
            "/errors_page/validatecaptcha",
            "csm-captcha-instrumentation",
        ]),
    ),
    rule!(Google, "enablejs" =>
        AnyPageMarker(&["/httpservice/retry/enablejs"]),
        TextAtMost(GATE_TEXT_BYTES),
    ),
    rule!(Alibaba, "x5secdata" => BlockPageMarker(&["x5secdata"]), TextAtMost(GATE_TEXT_BYTES)),
    rule!(Other, "recaptcha-gate" =>
        BlockPageMarker(&["class=\"g-recaptcha\"", "class='g-recaptcha'"]),
        NoForm,
        TextAtMost(GATE_TEXT_BYTES),
    ),
    rule!(Other, "hcaptcha-gate" =>
        BlockPageMarker(&["class=\"h-captcha\"", "class='h-captcha'"]),
        NoForm,
        TextAtMost(GATE_TEXT_BYTES),
    ),
    rule!(Other, "challenge-title" =>
        BlockPageMarker(&[
            "<title>just a moment",
            "<title>client challenge</title>",
            "<title>checking your browser",
            "<title>verify you are human",
            "<title>are you a robot",
            "<title>human verification",
            "<title>sina visitor system",
        ]),
        TextAtMost(GATE_TEXT_BYTES),
    ),
    rule!(Other, "challenge-phrase" =>
        BlockPageMarker(&[
            "kein roboter",
            "pas un robot",
            "no soy un robot",
            "não sou um robô",
            "non sono un robot",
            "nie jestem robotem",
            "я не робот",
        ]),
        TextAtMost(GATE_TEXT_BYTES),
    ),
    rule!(Other, "blocked-notice" =>
        BlockPageMarker(&["you have been blocked", "you've been blocked", "you’ve been blocked"]),
        TextAtMost(GATE_TEXT_BYTES),
    ),
    rule!(Other, "rate-limit-notice" =>
        BlockPageMarker(&["<title>too many requests", "<title>rate limit", "you are being rate limited"]),
        TextAtMost(GATE_TEXT_BYTES),
    ),
    rule!(Other, "network-security" =>
        Status(&[403]),
        BlockPagePhrase(&["blocked", "by", "network", "security"]),
    ),
    rule!(Other, "automated-traffic" =>
        Status(&[403, 429]),
        BlockPageMarker(&["unidentified, automated traffic"]),
    ),
    rule!(Other, "duckduckgo-anomaly" =>
        Status(&[202]),
        BlockPageMarker(&["duckduckgo.com/anomaly.js"]),
    ),
    rule!(Other, "reddit-prove-humanity" =>
        AnyPageMarker(&["<title>reddit - prove your humanity</title>"]),
        AnyPageMarker(&["google.com/recaptcha/api.js"]),
    ),
    rule!(Other, "reddit-js-challenge" =>
        BlockPageMarker(&["name=\"jsc_token\""]),
        TextAtMost(GATE_TEXT_BYTES),
    ),
];
