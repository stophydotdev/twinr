use std::time::Duration;

use encoding_rs::{Encoding, REPLACEMENT};
use napi::bindgen_prelude::Buffer;
use napi_derive::napi;

/// The response a navigation ended on. Each field converts only when JavaScript reads it.
#[napi(js_name = "NativeResponse")]
pub struct Response {
    inner: twinr::Response,
    charset: &'static str,
}

/// The bot-management product behind a wall.
#[napi(string_enum = "lowercase")]
pub enum Vendor {
    /// Cloudflare challenge and firewall pages.
    Cloudflare,
    /// Akamai Bot Manager and edge denials.
    Akamai,
    /// `DataDome` captcha and block pages.
    DataDome,
    /// HUMAN Security, formerly `PerimeterX`.
    Human,
    /// Kasada challenge pages.
    Kasada,
    /// Imperva, formerly Incapsula.
    Imperva,
    /// AWS WAF challenge and captcha actions.
    #[napi(value = "aws-waf")]
    AwsWaf,
    /// Fastly's bot challenge.
    Fastly,
    /// Vercel's firewall challenge.
    Vercel,
    /// The Sucuri website firewall.
    Sucuri,
    /// The Anubis proof-of-work challenge.
    Anubis,
    /// `SiteGround`'s captcha.
    SiteGround,
    /// Hostinger's JavaScript challenge.
    Hostinger,
    /// The `SafeLine` web application firewall.
    SafeLine,
    /// Amazon's own captcha page.
    Amazon,
    /// Google's page asking for JavaScript.
    Google,
    /// Alibaba's slider captcha, as on `AliExpress`.
    Alibaba,
    /// A recognised wall from a product with no variant of its own.
    Other,
}

/// What a response says about being blocked; `ok` means no wall signal fired, not that the
/// request succeeded.
#[napi(discriminant = "kind", discriminant_case = "lowercase")]
pub enum Verdict {
    /// No wall, throttle or empty shell was found.
    Ok,
    /// A 200 HTML page with no visible content: an empty shell or a JavaScript-only interstitial.
    Hollow,
    /// A bot wall answered instead of the page.
    Walled {
        /// The product behind the wall.
        vendor: Vendor,
        /// The name of the rule that fired, stable enough to log and group by.
        signal: String,
    },
    /// A 403, 418 or 999 with no sign of a known wall: the server refused, for a reason it did not
    /// show.
    Refused,
    /// A 429, or a 503 whose `Retry-After` parses; a bare 503 is an outage.
    Throttled {
        /// Seconds the server asked to wait, when its `Retry-After` parses.
        retry_after: Option<f64>,
    },
}

impl Response {
    pub(crate) fn new(mut inner: twinr::Response) -> Self {
        inner.attempts = Vec::new();
        let charset = inner.charset();
        Self { inner, charset }
    }
}

#[napi]
impl Response {
    /// The status code.
    #[napi(getter)]
    #[must_use]
    pub const fn status(&self) -> u16 {
        self.inner.status
    }

    /// The WHATWG name of the encoding the body's text is in, such as `UTF-8` or `Shift_JIS`:
    /// its byte order mark, its `content-type` charset or its `<meta charset>`, else UTF-8.
    #[napi(getter)]
    #[must_use]
    pub const fn charset(&self) -> &'static str {
        self.charset
    }

    /// `body` decoded as text in [`charset`](Self::charset), as Chrome decodes it, for an
    /// encoding JavaScript's `TextDecoder` refuses. `replacement`, which labels such as
    /// `ISO-2022-KR` and `HZ-GB-2312` map to, turns a non-empty body into one U+FFFD.
    #[napi]
    #[must_use]
    pub fn decode(&self, body: &[u8]) -> String {
        let encoding = Encoding::for_label(self.charset.as_bytes()).unwrap_or(REPLACEMENT);
        let (text, _, _) = encoding.decode(body);
        text.into_owned()
    }

    /// The URL that answered: the request's, or the last redirect's.
    #[napi(getter)]
    #[must_use]
    pub fn url(&self) -> String {
        self.inner.url.to_string()
    }

    /// Whether the response, whose body `take_body` gave as `body`, is a wall, a throttle or an
    /// empty shell.
    #[napi]
    #[must_use]
    pub fn verdict(&self, body: &[u8]) -> Verdict {
        match twinr::verdict(self.inner.status, &self.inner.headers, body) {
            twinr::Verdict::Ok => Verdict::Ok,
            twinr::Verdict::Hollow => Verdict::Hollow,
            twinr::Verdict::Walled { vendor, signal } => Verdict::Walled {
                vendor: vendor.into(),
                signal: signal.to_owned(),
            },
            twinr::Verdict::Refused => Verdict::Refused,
            twinr::Verdict::Throttled { retry_after } => Verdict::Throttled {
                retry_after: retry_after.as_ref().map(Duration::as_secs_f64),
            },
        }
    }

    /// Header fields in the order received, as `[name, value]` pairs; invalid UTF-8 is replaced.
    #[napi]
    #[must_use]
    pub fn headers(&self) -> Vec<(String, String)> {
        let text = |bytes: &[u8]| String::from_utf8_lossy(bytes).into_owned();
        let fields = self.inner.headers.iter();
        fields
            .map(|field| (text(&field.name), text(&field.value)))
            .collect()
    }

    /// Moves the decoded body into a `Buffer`, without a copy when twinr holds the only
    /// reference to it. A second call returns an empty `Buffer`.
    #[napi]
    pub fn take_body(&mut self) -> Buffer {
        Buffer::from(Vec::from(std::mem::take(&mut self.inner.body)))
    }
}

impl From<twinr::Vendor> for Vendor {
    fn from(vendor: twinr::Vendor) -> Self {
        match vendor {
            twinr::Vendor::Cloudflare => Self::Cloudflare,
            twinr::Vendor::Akamai => Self::Akamai,
            twinr::Vendor::DataDome => Self::DataDome,
            twinr::Vendor::Human => Self::Human,
            twinr::Vendor::Kasada => Self::Kasada,
            twinr::Vendor::Imperva => Self::Imperva,
            twinr::Vendor::AwsWaf => Self::AwsWaf,
            twinr::Vendor::Fastly => Self::Fastly,
            twinr::Vendor::Vercel => Self::Vercel,
            twinr::Vendor::Sucuri => Self::Sucuri,
            twinr::Vendor::Anubis => Self::Anubis,
            twinr::Vendor::SiteGround => Self::SiteGround,
            twinr::Vendor::Hostinger => Self::Hostinger,
            twinr::Vendor::SafeLine => Self::SafeLine,
            twinr::Vendor::Amazon => Self::Amazon,
            twinr::Vendor::Google => Self::Google,
            twinr::Vendor::Alibaba => Self::Alibaba,
            twinr::Vendor::Other | _ => Self::Other,
        }
    }
}
