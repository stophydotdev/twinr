//! The session's cookie jar, and cookies in the shape browsers export them.

mod rules;

use std::cmp::Reverse;
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use twinr_h2::Field;
use url::Url;

use crate::error::Error;
use crate::site::registrable;

/// Chrome garbage-collects a registrable domain past 180 cookies down to 150, and the whole store
/// past 3300 down to 3000.
const PER_SITE: (usize, usize) = (180, 150);
const PER_JAR: (usize, usize) = (3300, 3000);

/// A cookie as browsers export it, with the field names of the Chrome `DevTools` protocol's
/// `Network.Cookie` and Playwright's `cookies()`. Fields such as `size` are ignored.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Cookie {
    /// The name.
    pub name: String,
    /// The value.
    pub value: String,
    /// `.example.com` for a cookie its subdomains get too, `example.com` for that host only.
    pub domain: String,
    /// The path it applies under.
    #[serde(default = "root_path")]
    pub path: String,
    /// When it expires, in seconds since the Unix epoch, or `-1` when the session ends.
    #[serde(default = "session_end")]
    pub expires: f64,
    /// Hidden from page JavaScript.
    #[serde(default)]
    pub http_only: bool,
    /// Sent over HTTPS only.
    #[serde(default)]
    pub secure: bool,
    /// The `SameSite` attribute, if it had one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub same_site: Option<SameSite>,
}

/// A cookie's `SameSite` attribute.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum SameSite {
    /// Sent only when the request's initiator is same-site.
    Strict,
    /// Also sent on a cross-site navigation with a safe method, such as `GET`.
    Lax,
    /// Sent on every request; it must be `Secure`.
    None,
}

fn root_path() -> String {
    "/".to_owned()
}

const fn session_end() -> f64 {
    -1.0
}

/// What a navigation is, as `SameSite` sees it.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Context {
    /// The initiator is same-site with the URL, or the user started the navigation.
    pub(crate) same_site: bool,
    /// The method is `GET`, `HEAD`, `OPTIONS` or `TRACE`.
    pub(crate) safe: bool,
}

/// Every cookie a session holds, oldest first, each with when it was first set.
///
/// It follows RFC 6265bis as Chrome does: a cookie's identity is its name, domain, host-only flag
/// and path; `Domain` may not name a public suffix; the `__Secure-` and `__Host-` prefixes,
/// matched case-insensitively, and `SameSite=None` require `Secure`; a lifetime is capped at 400
/// days. A registrable domain or the jar past its limit drops its expired cookies, then its
/// oldest, as Chrome's `CookieMonster` does, though by creation where Chrome goes by last access.
#[derive(Debug, Default)]
pub(crate) struct Jar(Mutex<Vec<(Cookie, SystemTime)>>);

impl Jar {
    fn lock(&self) -> MutexGuard<'_, Vec<(Cookie, SystemTime)>> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The `cookie` header for a navigation to `url`: longer paths first, then older cookies, as
    /// Chrome's `CookieSorter` orders them across every domain.
    pub(crate) fn header(&self, url: &Url, context: Context, now: SystemTime) -> Option<String> {
        let cookies = self.lock();
        let sent = cookies
            .iter()
            .filter(|kept| rules::goes_to(kept, url, context, now));
        let mut sent: Vec<&Cookie> = sent.map(|(cookie, _)| cookie).collect();
        sent.sort_by_key(|cookie| Reverse(cookie.path.len()));
        let pairs: Vec<String> = sent
            .iter()
            .map(|c| format!("{}={}", c.name, c.value))
            .collect();
        (!pairs.is_empty()).then(|| pairs.join("; "))
    }

    /// Keeps every `set-cookie` in `headers`, a response from `url`, that the rules allow. One
    /// that has already expired deletes its namesake.
    pub(crate) fn remember(&self, url: &Url, headers: &[Field], now: SystemTime) {
        let lines = headers.iter().filter(|field| field.name == "set-cookie");
        let lines = lines.filter_map(|field| std::str::from_utf8(&field.value).ok());
        let mut cookies = self.lock();
        for cookie in lines.filter_map(|line| rules::parse(line, url, now)) {
            set(&mut cookies, cookie, now);
        }
    }

    /// Imports `cookies` all or none, each checked by the rules a `set-cookie` must pass; one that
    /// has already expired is skipped.
    pub(crate) fn import(&self, cookies: impl IntoIterator<Item = Cookie>) -> Result<(), Error> {
        let checked = cookies.into_iter().map(rules::imported);
        let checked = checked.collect::<Result<Vec<Cookie>, _>>()?;
        let now = SystemTime::now();
        let mut kept = self.lock();
        for cookie in checked.into_iter().filter(|cookie| alive(cookie, now)) {
            set(&mut kept, cookie, now);
        }
        Ok(())
    }

    /// Every unexpired cookie, oldest first.
    pub(crate) fn export(&self) -> Vec<Cookie> {
        let now = SystemTime::now();
        let cookies = self.lock();
        let alive = cookies.iter().filter(|(cookie, _)| alive(cookie, now));
        alive.map(|(cookie, _)| cookie.clone()).collect()
    }
}

/// Puts `cookie` in place of its namesake, keeping the namesake's place and creation time as RFC
/// 6265 asks, or deletes the namesake when `cookie` has expired; then collects garbage.
fn set(cookies: &mut Vec<(Cookie, SystemTime)>, cookie: Cookie, now: SystemTime) {
    let key = (&cookie.name, &cookie.domain, &cookie.path);
    let namesake = cookies
        .iter()
        .position(|(kept, _)| (&kept.name, &kept.domain, &kept.path) == key);
    let home = site(&cookie).to_owned();
    match (namesake, alive(&cookie, now)) {
        (Some(index), true) => {
            if let Some((kept, _)) = cookies.get_mut(index) {
                *kept = cookie;
            }
        }
        (Some(index), false) => {
            cookies.remove(index);
        }
        (None, true) => cookies.push((cookie, now)),
        (None, false) => {}
    }
    collect(cookies, now, PER_SITE, |kept| site(kept) == home);
    collect(cookies, now, PER_JAR, |_| true);
}

/// When more than `high` cookies match `counted`, drops the expired among them, then the oldest
/// until `low` are left.
fn collect(
    cookies: &mut Vec<(Cookie, SystemTime)>,
    now: SystemTime,
    (high, low): (usize, usize),
    counted: impl Fn(&Cookie) -> bool,
) {
    let count = |all: &[(Cookie, SystemTime)]| all.iter().filter(|(kept, _)| counted(kept)).count();
    if count(cookies) <= high {
        return;
    }
    cookies.retain(|(cookie, _)| !counted(cookie) || alive(cookie, now));
    let left = count(cookies);
    let mut surplus = if left > high { left - low } else { 0 };
    cookies.retain(|(cookie, _)| {
        let dropped = surplus > 0 && counted(cookie);
        surplus -= usize::from(dropped);
        !dropped
    });
}

fn alive(cookie: &Cookie, now: SystemTime) -> bool {
    let since_epoch = now.duration_since(UNIX_EPOCH).unwrap_or_default();
    cookie.expires < 0.0 || since_epoch.as_secs_f64() < cookie.expires
}

/// The registrable domain the cookie counts against.
fn site(cookie: &Cookie) -> &str {
    let domain = cookie.domain.trim_start_matches('.');
    registrable(domain).unwrap_or(domain)
}

#[cfg(test)]
mod tests;
