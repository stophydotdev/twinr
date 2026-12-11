use super::Vendor::{Alibaba, Amazon, Fastly, Google, Hostinger, Other, SafeLine, SiteGround};
use super::page::Rule;
use super::page::Test::{
    AnyPageMarker, BlockPageMarker, BlockPagePhrase, NoForm, Status, TextAtMost,
};
use super::table::GATE_TEXT_BYTES;

pub(super) const GATES: &[Rule] = &[
    Rule {
        vendor: Fastly,
        signal: "fs-challenge",
        requires: &[BlockPageMarker(&["/_fs-ch-"]), TextAtMost(GATE_TEXT_BYTES)],
    },
    Rule {
        vendor: SiteGround,
        signal: "sgcaptcha",
        requires: &[
            BlockPageMarker(&["/.well-known/sgcaptcha/", "captcha.mysitearea.com"]),
            TextAtMost(GATE_TEXT_BYTES),
        ],
    },
    Rule {
        vendor: Hostinger,
        signal: "hcdn-jschallenge",
        requires: &[
            BlockPageMarker(&["/hcdn-cgi/jschallenge"]),
            TextAtMost(GATE_TEXT_BYTES),
        ],
    },
    Rule {
        vendor: SafeLine,
        signal: "safeline-challenge",
        requires: &[
            BlockPageMarker(&["/.safeline/challenge/"]),
            TextAtMost(GATE_TEXT_BYTES),
        ],
    },
    Rule {
        vendor: Amazon,
        signal: "validate-captcha",
        requires: &[BlockPageMarker(&[
            "/errors/validatecaptcha",
            "csm-captcha-instrumentation",
        ])],
    },
    Rule {
        vendor: Google,
        signal: "enablejs",
        requires: &[
            AnyPageMarker(&["/httpservice/retry/enablejs"]),
            TextAtMost(GATE_TEXT_BYTES),
        ],
    },
    Rule {
        vendor: Alibaba,
        signal: "x5secdata",
        requires: &[BlockPageMarker(&["x5secdata"]), TextAtMost(GATE_TEXT_BYTES)],
    },
    Rule {
        vendor: Other,
        signal: "recaptcha-gate",
        requires: &[
            BlockPageMarker(&["class=\"g-recaptcha\"", "class='g-recaptcha'"]),
            NoForm,
            TextAtMost(GATE_TEXT_BYTES),
        ],
    },
    Rule {
        vendor: Other,
        signal: "hcaptcha-gate",
        requires: &[
            BlockPageMarker(&["class=\"h-captcha\"", "class='h-captcha'"]),
            NoForm,
            TextAtMost(GATE_TEXT_BYTES),
        ],
    },
    Rule {
        vendor: Other,
        signal: "challenge-title",
        requires: &[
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
        ],
    },
    Rule {
        vendor: Other,
        signal: "network-security",
        requires: &[
            Status(&[403]),
            BlockPagePhrase(&["blocked", "by", "network", "security"]),
        ],
    },
    Rule {
        vendor: Other,
        signal: "automated-traffic",
        requires: &[
            Status(&[403, 429]),
            BlockPageMarker(&["unidentified, automated traffic"]),
        ],
    },
];
