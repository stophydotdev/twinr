mod gates;
pub(crate) mod html;
mod markers;
mod page;
mod table;
pub(crate) mod text;

#[cfg(test)]
mod properties;
#[cfg(test)]
mod tests;

use std::time::{Duration, SystemTime};

use page::Page;
use twinr_h2::Field;

const MAX_HOLLOW_BYTES: usize = 64 * 1024;
const REFUSING_STATUSES: [u16; 3] = [403, 418, 999];

/// The bot-management product that produced a wall. New products are added as walls are found.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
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

/// What a response says about being blocked. [`Verdict::Ok`] means no wall signal fired, not that the request succeeded.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verdict {
    /// No wall, throttle or empty shell was found.
    Ok,
    /// A 200 HTML page with no visible content: an empty shell, a JavaScript-only interstitial,
    /// or a page that only says JavaScript is not available.
    Hollow,
    /// A bot wall answered instead of the page.
    Walled {
        /// The product behind the wall.
        vendor: Vendor,
        /// The name of the rule that fired, stable enough to log and group by.
        signal: &'static str,
    },
    /// A 403, 418 or 999 with no sign of a known wall: the server refused, for a reason it did not
    /// show.
    Refused,
    /// A 429, or a 503 whose `Retry-After` parses; a bare 503 is an outage.
    Throttled {
        /// How long the server asked to wait, when its `Retry-After` parses.
        retry_after: Option<Duration>,
    },
}

/// Judges any response, including one fetched by another client: a [`Session`](crate::Session)
/// sets [`Response::verdict`](crate::Response::verdict) with this same judgement. `body` is the
/// body with its content codings undone; only its first 256 KiB are read.
#[must_use]
pub fn verdict(status: u16, headers: &[Field], body: &[u8]) -> Verdict {
    classify(status, headers, body, SystemTime::now())
}

pub(crate) fn classify(status: u16, headers: &[Field], body: &[u8], now: SystemTime) -> Verdict {
    let page = Page::new(status, headers, body);
    let wall = walls().find(|wall| page.passes(wall));
    if let Some(wall) = wall {
        return Verdict::Walled {
            vendor: wall.rule.vendor,
            signal: wall.rule.signal,
        };
    }
    let asked = page
        .values("retry-after")
        .find_map(|value| std::str::from_utf8(value).ok())
        .and_then(|value| retry_after(value, now));
    let small = body.len() <= MAX_HOLLOW_BYTES;
    match (status, asked) {
        (429, retry_after) | (503, retry_after @ Some(_)) => Verdict::Throttled { retry_after },
        _ if REFUSING_STATUSES.contains(&status) => Verdict::Refused,
        (200, _) if small && page.looks_like_html() && hollow(&page) => Verdict::Hollow,
        _ => Verdict::Ok,
    }
}

fn hollow(page: &Page<'_>) -> bool {
    page.shows_nothing() || page.only_asks_for_javascript()
}

/// Builds the automaton the first verdicts search with, so the first response does not wait for
/// it. The first search starts building the faster one on its own thread.
pub(crate) fn warm() {
    std::sync::LazyLock::force(&markers::WALLS);
}

/// Every wall rule, vendor-specific ones first: of two that fire, the first names the wall.
fn walls() -> impl Iterator<Item = &'static markers::Wall> {
    markers::WALLS.rules.iter()
}

pub(crate) fn retry_after(value: &str, now: SystemTime) -> Option<Duration> {
    let value = value.trim();
    if value.bytes().all(|byte| byte.is_ascii_digit()) {
        return value.parse().ok().map(Duration::from_secs);
    }
    let date = httpdate::parse_http_date(value).ok()?;
    let wait = date.duration_since(now).unwrap_or_default();
    Some(Duration::from_secs(
        wait.as_secs() + u64::from(wait.subsec_nanos() > 0),
    ))
}
