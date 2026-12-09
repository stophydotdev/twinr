//! The verdict a response earns.

use std::time::Duration;

/// The bot-management product that produced a wall.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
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
    AwsWaf,
    /// A recognised wall from a product with no variant of its own.
    Other,
}

/// What a response says about being blocked.
///
/// A verdict reports; it never instructs. The caller decides whether to retry, change exit or hand
/// off to a real browser. [`Verdict::Ok`] means no wall signal fired, not that the request
/// succeeded: the status code is still the caller's to read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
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
        signal: &'static str,
    },
    /// The server asked the client to slow down.
    Throttled {
        /// How long the server asked to wait, when it said so in a parseable `Retry-After`.
        retry_after: Option<Duration>,
    },
}
