use super::{html, page, prose, walled};
use crate::verdict::Vendor::{
    self, Alibaba, Amazon, Fastly, Google, Hostinger, Other, SafeLine, SiteGround,
};
use crate::verdict::Verdict;

const FASTLY: &str = r#"<!DOCTYPE html><html lang="en"><head><title>Client Challenge</title><style>#loading-error{font-size:16px}</style></head><body><noscript>JavaScript is disabled in your browser.</noscript><div id="loading-error" hidden>A required part of this site couldn't load.</div><script src="/_fs-ch-1T1wmsGaOgGaSxcX/script.js?reload=true"></script></body></html>"#;
const SITEGROUND: &str = r#"<html><head><link rel="icon" href="data:,"><meta http-equiv="refresh" content="0;/.well-known/sgcaptcha/?r=%2F&y=ipr:203.0.113.7:1733900000.123"></meta></head></html>"#;
const HOSTINGER: &str = r#"<html><head><script src="/hcdn-cgi/jschallenge/v1/challenge.js"></script></head><body><noscript>Please enable JavaScript.</noscript></body></html>"#;
const SAFELINE: &str = r#"<!DOCTYPE html><html><head><meta charset="utf-8"><title></title><script src="/.safeline/challenge/v1/challenge.js?id=a1b2"></script></head><body><div id="slg-box"></div></body></html>"#;
const AMAZON: &str = r#"<html class="a-no-js"><head><title dir="ltr">Amazon.com</title></head><body><div class="a-container"><h4>Enter the characters you see below</h4><p>Sorry, we just need to make sure you're not a robot.</p><form method="get" action="/errors/validateCaptcha" name=""><input type="hidden" name="amzn" value="abc"><img src="https://images-na.ssl-images-amazon.com/captcha/xyz/Captcha_abc.jpg"><input id="captchacharacters" name="field-keywords" type="text"><button type="submit">Continue shopping</button></form></div></body></html>"#;
const GOOGLE: &str = r#"<!DOCTYPE html><html lang="en"><head><title>Google Search</title><style>table,div,span,p{display:none}</style><noscript><style>table,div,span,p{display:block}</style><meta content="0;url=/httpservice/retry/enablejs?sei=Xy1aZ" http-equiv="refresh"></noscript></head><body><div style="display:block">If you're having trouble accessing Google Search, please <a href="/search?q=shoes&amp;sei=Xy1aZ&amp;emsg=SG_REL">click here</a>, or send <a href="https://support.google.com/websearch">feedback</a>.</div></body></html>"#;
const ALIBABA: &str = r#"<!doctype html><html><head><meta charset="utf-8"><script>window._config_={"action":"captcha","pp":{"x5secdata":"xd1a2b3c"},"url":"https://www.aliexpress.com/item/1.html"};</script><script src="//g.alicdn.com/sd/punish/waf_ssr.js"></script></head><body><div id="nocaptcha"></div></body></html>"#;
const RECAPTCHA: &str = r#"<html><head><title>Security</title><script src="https://www.google.com/recaptcha/api.js" async defer></script></head><body><p>Please complete the check below.</p><div class="g-recaptcha" data-sitekey="6Lc" data-callback="done"></div></body></html>"#;
const HCAPTCHA: &str = r#"<html><head><script src="https://js.hcaptcha.com/1/api.js" async defer></script></head><body><div class='h-captcha' data-sitekey="10000000-ffff-ffff-ffff-000000000001"></div></body></html>"#;
const LOGIN: &str = r#"<html><head><title>Sign in</title></head><body><h1>Sign in</h1><form method="post" action="/login"><input name="email"><input name="password" type="password"><div class="g-recaptcha" data-sitekey="6Lc"></div><div class="h-captcha" data-sitekey="1"></div><button>Sign in</button></form></body></html>"#;
const ROBOT: &str = "<html><head><title>Are you a robot?</title></head><body><p>Please click the box below to let us know you're not a robot.</p></body></html>";
const WEIBO: &str = r#"<html><head><meta charset="utf-8"><title>Sina Visitor System</title></head><body><script src="//passport.sinaimg.cn/js/visitor/mini_original.js"></script></body></html>"#;
const BLOCKED: &str = "<html><head><title>Attention Required!</title></head><body><h1>Sorry, you have been blocked</h1><p>You are unable to access example.com</p></body></html>";
const RATE_LIMITED: &str = "<html><head><title>Too Many Requests</title></head><body><h1>Too Many Requests</h1><p>Please try again in a few minutes.</p></body></html>";
const ROBOTER: &str = "<html><head><title>Sicherheitsprüfung</title></head><body><p>Bitte bestätigen Sie, dass Sie kein Roboter sind.</p></body></html>";
const REDDIT: &str = "<html><body><h1>whoa there, pardner!</h1><p>Your request has been blocked by network security.</p><p>To continue, log in to your Reddit account or use your developer token.</p></body></html>";
const AUTOMATED: &str = "<html><body><p>This website doesn't allow unidentified, automated traffic. If you think you were blocked by mistake, contact the site owner.</p></body></html>";

fn wall(vendor: Vendor, signal: &'static str) -> Verdict {
    walled(vendor, signal)
}

fn article(quote: &str) -> String {
    format!(
        "<html><head><title>Bot walls, explained</title></head><body><article><pre><code>{quote}</code></pre>{}</article></body></html>",
        prose(2_000)
    )
}

#[test]
fn challenge_gates_of_smaller_vendors_name_their_vendor_and_rule() {
    for (verdict, expected) in [
        (html(200, FASTLY), wall(Fastly, "fs-challenge")),
        (html(403, FASTLY), wall(Fastly, "fs-challenge")),
        (html(202, SITEGROUND), wall(SiteGround, "sgcaptcha")),
        (html(200, HOSTINGER), wall(Hostinger, "hcdn-jschallenge")),
        (html(468, SAFELINE), wall(SafeLine, "safeline-challenge")),
        (html(200, AMAZON), wall(Amazon, "validate-captcha")),
        (html(503, AMAZON), wall(Amazon, "validate-captcha")),
        (html(200, GOOGLE), wall(Google, "enablejs")),
        (html(200, ALIBABA), wall(Alibaba, "x5secdata")),
        (html(200, RECAPTCHA), wall(Other, "recaptcha-gate")),
        (html(200, HCAPTCHA), wall(Other, "hcaptcha-gate")),
        (html(200, ROBOT), wall(Other, "challenge-title")),
        (html(200, WEIBO), wall(Other, "challenge-title")),
        (html(403, REDDIT), wall(Other, "network-security")),
        (html(403, AUTOMATED), wall(Other, "automated-traffic")),
        (html(200, BLOCKED), wall(Other, "blocked-notice")),
        (html(200, RATE_LIMITED), wall(Other, "rate-limit-notice")),
        (html(200, ROBOTER), wall(Other, "challenge-phrase")),
    ] {
        assert_eq!(verdict, expected);
    }
}

#[test]
fn pages_that_quote_or_embed_a_gate_marker_are_ok() {
    let full_serp = GOOGLE.replace(
        "If you're having trouble",
        &format!("{}If you're having trouble", prose(2_000)),
    );
    let big = |quote: &str| format!("<html><body>{quote}{}</body></html>", prose(20_000));
    for quote in [
        r#"&lt;script src="/_fs-ch-1T1wmsGaOgGaSxcX/script.js"&gt;"#,
        "/.well-known/sgcaptcha/?r=%2F",
        "/hcdn-cgi/jschallenge/v1/challenge.js",
        "/.safeline/challenge/v1/challenge.js",
        r#"{"x5secdata":"xd1a2b3c"}"#,
        r#"<div class="g-recaptcha" data-sitekey="6Lc"></div>"#,
        r"<div class='h-captcha'></div>",
        "&lt;title&gt;Just a moment...&lt;/title&gt;",
        "Your request has been blocked by network security.",
        "This website doesn't allow unidentified, automated traffic.",
        "Sorry, you have been blocked",
        "&lt;title&gt;Too Many Requests&lt;/title&gt;",
        "Ich bin kein Roboter",
    ] {
        assert_eq!(html(200, article(quote)), Verdict::Ok, "{quote}");
    }
    for (verdict, name) in [
        (
            html(200, full_serp),
            "a results page that loads without script",
        ),
        (
            html(200, big(r#"<form action="/errors/validateCaptcha">"#)),
            "large page",
        ),
        (html(200, LOGIN), "a sign-in form with a captcha"),
        (
            html(
                200,
                format!(
                    "<title>Are you a robot? Take our quiz</title>{}",
                    prose(2_000)
                ),
            ),
            "title",
        ),
        (html(200, REDDIT), "a 200 that quotes a block"),
        (page(200, "", AUTOMATED), "a 200 that quotes a refusal"),
    ] {
        assert_eq!(verdict, Verdict::Ok, "{name}");
    }
}
