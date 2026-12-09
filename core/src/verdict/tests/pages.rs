//! Pages as vendors and ordinary sites serve them.

pub(super) const CF_CHALLENGE: &str = r#"<!DOCTYPE html><html lang="en-US"><head><title>Just a moment...</title><meta http-equiv="refresh" content="390"></head><body><noscript>Enable JavaScript and cookies to continue</noscript><script>(function(){window._cf_chl_opt={cvId:'3',cZone:'example.com',cType:'managed',cRay:'8a1b2c3d4e5f6a7b'};var a=document.createElement('script');a.src='/cdn-cgi/challenge-platform/h/g/orchestrate/chl_page/v1?ray=8a1b2c3d4e5f6a7b';document.head.appendChild(a);})();</script></body></html>"#;
pub(super) const CF_1020: &str = r#"<html><head><title>Access denied</title></head><body><h1>Error <span class="cf-error-code">1020</span></h1><p>Access denied</p></body></html>"#;
pub(super) const AWS_GOKU: &str = r#"<html><head></head><body><script>window.gokuProps = {"key":"AQIDAH","iv":"A6we","context":"8Cz"};</script><script src="https://1234.token.awswaf.com/1234/challenge.js"></script></body></html>"#;
pub(super) const AWS_CHALLENGE: &str = r#"<html><head><title></title></head><body><script src="https://1234.token.awswaf.com/1234/5678/challenge.js" defer></script></body></html>"#;
pub(super) const ANUBIS: &str = r#"<html><head><title>Making sure you're not a bot!</title></head><body><script id="anubis_challenge" type="application/json">{}</script></body></html>"#;
pub(super) const SUCURI: &str =
    "<html><body><h1>Access Denied - Sucuri Website Firewall</h1></body></html>";
pub(super) const DD_BLOCK: &str = r#"<html><head><title>example.com</title></head><body style="margin:0"><p id="cmsg">Please enable JS and disable any ad blocker</p><script data-cfasync="false">var dd={'rt':'c','cid':'AHrlqAAAAAMA','hsh':'A55FBF','t':'fe','s':43195,'host':'geo.captcha-delivery.com'}</script><script data-cfasync="false" src="https://ct.captcha-delivery.com/c.js"></script></body></html>"#;
pub(super) const DD_JSON: &str =
    r#"{"url":"https://geo.captcha-delivery.com/captcha/?initialCid=AHrl&t=fe"}"#;
pub(super) const DD_INTERSTITIAL: &str =
    r#"<html><body><iframe src="https://dd.example.com/interstitial/"></iframe></body></html>"#;
pub(super) const AKAMAI_DENIED: &str = r#"<HTML><HEAD><TITLE>Access Denied</TITLE></HEAD><BODY><H1>Access Denied</H1> You don't have permission to access "http&#58;&#47;&#47;www&#46;example&#46;com&#47;" on this server.<P>Reference&#32;&#35;18&#46;2d351ab8&#46;1557333295&#46;a4e16ab</BODY></HTML>"#;
pub(super) const AKAMAI_EDGESUITE: &str =
    "<HTML><BODY>Reference&#32;&#35;18&#46;2d351ab8&#46;1557333295</BODY></HTML>";
pub(super) const AKAMAI_REFERENCE: &str =
    "<HTML><BODY><H1>Access Denied</H1><P>Reference #18.2d351ab8.1557333295.a4e16ab</BODY></HTML>";
pub(super) const AKAMAI_CHALLENGE: &str =
    r#"<html><body><div id="sec-if-cpt-container" style="display:none"></div></body></html>"#;
pub(super) const HUMAN_CAPTCHA: &str = r#"<html lang="en"><head><title>Access to this page has been denied</title></head><body><div class="px-captcha-container"><div id="px-captcha"></div></div><script>window._pxAppId='PXabc123';window._pxJsClientSrc='/abc123/init.js';</script></body></html>"#;
pub(super) const HUMAN_BLOCK: &str = "<html><head><title>Access to this page has been denied</title></head><body><p>Press &amp; Hold to confirm you are a human</p></body></html>";
pub(super) const HUMAN_TITLE: &str =
    "<html><head><title>Access to this page has been denied</title></head></html>";
pub(super) const KASADA: &str = r#"<html><head><script>window.KPSDK={};KPSDK.now=Date.now.bind(Date);</script><script src="/149e9513-01fa-4fb0-aad4-566afd725d1b/2d206a39-8ed7-437e-a3be-862e0f06eea3/ips.js?timestamp=1700000000000" async></script></head></html>"#;
pub(super) const IMPERVA_RESOURCE: &str = r#"<html><head><META NAME="robots" CONTENT="noindex,nofollow"><script src="/_Incapsula_Resource?SWJIYLWA=719d34d31c8e3a6e6fffd425f7e032f3"></script></head><body></body></html>"#;
pub(super) const IMPERVA_INCIDENT: &str = r#"<html><body><iframe id="main-iframe" src="/_Incapsula_Resource?CWUDNSAI=23&incident_id=1-2">Request unsuccessful. Incapsula incident ID: 1-2</iframe></body></html>"#;
pub(super) const IMPERVA_INCIDENT_SPLIT: &str =
    "<html><body>Request unsuccessful. Incapsula <strong>incident ID</strong>: 1-2</body></html>";
pub(super) const INTERRUPTION: &str = "<h1>Pardon Our Interruption</h1><p>Something about your browser made us think you were a bot.</p>";
pub(super) const CF_PRICING: &str = r#"<html><head><title>Pricing</title></head><body><h1>Pricing</h1><p>Cloudflare protects this site. Please wait just a moment while prices load.</p><script src="/cdn-cgi/challenge-platform/scripts/jsd/main.js"></script></body></html>"#;
pub(super) const CF_MAINTENANCE: &str = r#"<html><head><title>Maintenance</title></head><body><p>We will be back in just a moment.</p><script src="/cdn-cgi/challenge-platform/scripts/jsd/main.js"></script></body></html>"#;
pub(super) const SHOES: &str =
    "<html><head><title>Shoes</title></head><body><p>Our shoes.</p></body></html>";
pub(super) const HOME: &str =
    "<html><head><title>Home</title></head><body><p>Welcome.</p></body></html>";
pub(super) const HUMAN_HOME: &str = "<html><head><title>Home</title></head><body><p>Welcome.</p><script>window._pxAppId='PXabc123';</script></body></html>";
pub(super) const IMPERVA_HOMEPAGE: &str = r#"<html><head><title>Acme</title><script src="/_Incapsula_Resource?SWJIYLWA=719d34d31c8e3a6e6fffd425f7e032f3"></script></head><body><h1>Acme Hardware</h1><p>Open Monday to Friday, nine to five. Call us on 555 0100 for orders and deliveries.</p></body></html>"#;
pub(super) const FORBIDDEN: &str = "<html><body><h1>Forbidden</h1></body></html>";
pub(super) const AWS_INTEGRATION: &str = r#"<html><head><title>Queued</title><script src="https://1234.edge.sdk.awswaf.com/1234/jsapi.js"></script></head><body><p>Your upload was accepted.</p><script>window.awsWafCookieDomainList = ['example.com'];AwsWafIntegration.saveReferrer();</script></body></html>"#;
pub(super) const ARTICLE: &str = "<html><head><title>How bot walls work</title></head><body><article><p>Cloudflare shows a page titled Just a moment while it checks a visitor. DataDome serves captcha-delivery.com iframes and HUMAN renders px-captcha widgets.</p></article></body></html>";
pub(super) const PODCAST: &str = "<html><head><title>Pardon Our Interruption</title></head><body><h1>Pardon Our Interruption</h1><p>Episode 12: a show about the people who stop talking mid-sentence.</p></body></html>";
pub(super) const TURNSTILE_GATE: &str = include_str!("../../../fixtures/careerjet-turnstile.html");
pub(super) const TURNSTILE_SCRIPT: &str =
    r#"<script src="https://challenges.cloudflare.com/turnstile/v0/api.js" async defer></script>"#;
pub(super) const TURNSTILE_WIDGET: &str =
    r#"<div class="cf-turnstile" data-sitekey="0x4AAAA"></div>"#;
pub(super) const FRAME: &str =
    r#"<iframe src="https://geo.captcha-delivery.com/captcha/?initialCid=AHrl"></iframe>"#;
pub(super) const SCRIPT: &str = "<script src=\"https://ct.captcha-delivery.com/c.js\"></script>";

pub(super) const HOLLOW: [&str; 18] = [
    "",
    " \r\n\t ",
    r#"<!doctype html><html><head><meta charset="utf-8"><title>App</title><link rel="stylesheet" href="/a.css"><script defer src="/app.js"></script></head><body><div id="root"></div><noscript>You need to enable JavaScript to run this app.</noscript></body></html>"#,
    r#"<html><head><script>document.cookie="rid=abc; path=/";window.location.reload();</script></head><body></body></html>"#,
    r#"<script>document.write("<b>hi</b>")</script>"#,
    "<!-- <p>not shown</p> --><div></div>",
    r#"<div data-x="a>b"></div>"#,
    "<STYLE>p > a { color: red }</STYLE><SCRIPT>1</SCRIPT>",
    "<div><script>never closed <p>text",
    "<div hidden>Loading</div>",
    r#"<div style="display: none">Loading <b>soon</b></div>"#,
    r#"<div style="color:red;VISIBILITY:hidden">Loading</div>"#,
    "<div hidden><div>nested</div><p>more</p></div>",
    "<p hidden>never closed <b>x",
    "<div id=\"root\">&nbsp;&#160; &#xA0;\u{a0}</div>",
    r#"<script>var a = "</scripture><p>not shown</p>";</script>"#,
    "<style>a{}</styles><p>not shown</p></style>",
    "<!doctype html>\n<title>Chrome Platform Status</title>\n<script type=\"module\" defer src=\"/static/dist/components.js?v=521edc1\"></script>\n<chromedash-app appTitle=\"Chrome Platform Status\"></chromedash-app>\n",
];

pub(super) const SHOWN: [&str; 13] = [
    "<html><head><title>Hi</title></head><body><p>Short page.</p></body></html>",
    "<script>1</script>after the script",
    "1 < 2",
    r#"<body><iframe src="/player"></iframe></body>"#,
    "<body><VIDEO src=a.mp4></VIDEO></body>",
    r#"<body><img src="/photo.jpg"></body>"#,
    r#"<body><svg viewBox="0 0 10 10"><circle r="4"/></svg></body>"#,
    r#"<picture><source srcset="a.webp"><img src="a.jpg"></picture>"#,
    "<div hidden><div>nested</div></div><p>shown</p>",
    r#"<div class="hidden" title="a hidden thing">shown</div>"#,
    "<div>&nbsp;a</div>",
    "<script>1</script ><p>shown</p>",
    "<!doctype html>\n<title>X25519Kyber768 key encapsulation for TLS - Chrome Platform Status</title>\n<header><button>Sign in</button></header>\n<main><h1>X25519Kyber768 key encapsulation for TLS</h1>\n<p>Chrome 124 enabled by default on all desktop platforms.</p></main>",
];
