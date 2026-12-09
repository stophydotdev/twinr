//! Block verdicts: whether a response is ok, hollow, walled or throttled.
//!
//! Walls are plain data in `table.rs`. Walls are checked first, then throttling, then hollow pages.

mod html;
mod page;
mod table;
mod text;

#[cfg(test)]
mod tests;

use std::time::{Duration, SystemTime};

use crate::response::Response;
use page::Page;

const MAX_HOLLOW_BYTES: usize = 64 * 1024;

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

/// What a response says about being blocked. It reports and never instructs: [`Verdict::Ok`]
/// means no wall signal fired, not that the request succeeded.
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
        /// How long the server asked to wait, when its `Retry-After` parses.
        retry_after: Option<Duration>,
    },
}

/// Classifies `response`; `now` turns a `Retry-After` date into a wait. A 429 is throttled with or
/// without `Retry-After`, a 503 only when it parses, since a bare 503 is an outage.
pub(crate) fn classify(response: &Response, now: SystemTime) -> Verdict {
    let page = Page::new(response);
    let wall = table::WALLS.iter().find(|(_, _, tests)| page.passes(tests));
    if let Some(&(vendor, signal, _)) = wall {
        return Verdict::Walled { vendor, signal };
    }
    let asked = response
        .header("retry-after")
        .and_then(|value| retry_after(value, now));
    let small = response.body.len() <= MAX_HOLLOW_BYTES;
    match (response.status, asked) {
        (429, retry_after) | (503, retry_after @ Some(_)) => Verdict::Throttled { retry_after },
        (200, _) if small && page.looks_like_html() && page.visible().shows_nothing() => {
            Verdict::Hollow
        }
        _ => Verdict::Ok,
    }
}

/// Delay seconds, or an HTTP date in any of RFC 9110's three formats; a date already past is a
/// wait of zero.
fn retry_after(value: &str, now: SystemTime) -> Option<Duration> {
    let value = value.trim();
    if value.bytes().all(|byte| byte.is_ascii_digit()) {
        return value.parse().ok().map(Duration::from_secs);
    }
    let date = httpdate::parse_http_date(value).ok()?;
    Some(date.duration_since(now).unwrap_or_default())
}
