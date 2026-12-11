mod rules;

use std::cmp::Reverse;
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use twinr_h2::Field;
use url::Url;

use crate::error::Error;
use crate::site::{is_trustworthy, registrable};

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

#[derive(Clone, Copy, Debug)]
pub(crate) struct Context {
    pub(crate) same_site: bool,
    pub(crate) safe: bool,
}

/// It follows RFC 6265bis as Chrome does: a cookie's identity is its name, domain, host-only flag
/// and path; `Domain` may not name a public suffix; the `__Secure-` and `__Host-` prefixes,
/// matched case-insensitively, and `SameSite=None` require `Secure`; a lifetime is capped at 400
/// days. A registrable domain or the jar past its limit drops its expired cookies, then those
/// set or sent least recently, as Chrome's `CookieMonster` does.
///
/// The jar keeps cookies in creation order, which the `cookie` header follows.
#[derive(Debug, Default)]
pub(crate) struct Jar(Mutex<Vec<Stored>>);

#[derive(Debug)]
struct Stored {
    cookie: Cookie,
    created: SystemTime,
    accessed: SystemTime,
}

impl Jar {
    fn lock(&self) -> MutexGuard<'_, Vec<Stored>> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The `cookie` header for a navigation to `url`: longer paths first, then older cookies, as
    /// Chrome's `CookieSorter` orders them across every domain. Each cookie sent counts as
    /// accessed at `now`.
    pub(crate) fn header(&self, url: &Url, context: Context, now: SystemTime) -> Option<String> {
        let mut cookies = self.lock();
        let sent = cookies
            .iter_mut()
            .filter(|stored| rules::goes_to(stored, url, context, now));
        let mut sent: Vec<&Cookie> = sent
            .map(|stored| {
                stored.accessed = now;
                &stored.cookie
            })
            .collect();
        sent.sort_by_key(|cookie| Reverse(cookie.path.len()));
        let pairs: Vec<String> = sent
            .iter()
            .map(|c| format!("{}={}", c.name, c.value))
            .collect();
        (!pairs.is_empty()).then(|| pairs.join("; "))
    }

    pub(crate) fn remember(&self, url: &Url, headers: &[Field], now: SystemTime) {
        let lines = headers.iter().filter(|field| field.name == "set-cookie");
        let lines = lines.filter_map(|field| std::str::from_utf8(&field.value).ok());
        let mut cookies = self.lock();
        for cookie in lines.filter_map(|line| rules::parse(line, url, now)) {
            let kept = is_trustworthy(url) || !rules::overlays_secure(&cookies, &cookie);
            kept.then(|| set(&mut cookies, cookie, now));
        }
    }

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

    pub(crate) fn export(&self) -> Vec<Cookie> {
        let now = SystemTime::now();
        let cookies = self.lock();
        let alive = cookies.iter().filter(|stored| alive(&stored.cookie, now));
        alive.map(|stored| stored.cookie.clone()).collect()
    }
}

/// Puts `cookie` in place of its namesake, keeping the namesake's place and creation time as RFC
/// 6265 asks, or deletes the namesake when `cookie` has expired; then collects garbage.
fn set(cookies: &mut Vec<Stored>, cookie: Cookie, now: SystemTime) {
    let key = (&cookie.name, &cookie.domain, &cookie.path);
    let namesake = cookies.iter().position(|stored| {
        let kept = &stored.cookie;
        (&kept.name, &kept.domain, &kept.path) == key
    });
    let home = site(&cookie).to_owned();
    match (namesake, alive(&cookie, now)) {
        (Some(index), true) => {
            if let Some(stored) = cookies.get_mut(index) {
                stored.cookie = cookie;
                stored.accessed = now;
            }
        }
        (Some(index), false) => {
            cookies.remove(index);
        }
        (None, true) => cookies.push(Stored {
            cookie,
            created: now,
            accessed: now,
        }),
        (None, false) => {}
    }
    collect(cookies, now, PER_SITE, |kept| site(kept) == home);
    collect(cookies, now, PER_JAR, |_| true);
}

fn collect(
    cookies: &mut Vec<Stored>,
    now: SystemTime,
    (high, low): (usize, usize),
    counted: impl Fn(&Cookie) -> bool,
) {
    let count = |all: &[Stored]| all.iter().filter(|stored| counted(&stored.cookie)).count();
    if count(cookies) <= high {
        return;
    }
    cookies.retain(|stored| !counted(&stored.cookie) || alive(&stored.cookie, now));
    let left = count(cookies);
    if left <= high {
        return;
    }
    let mut least_recent: Vec<(SystemTime, usize)> = cookies
        .iter()
        .enumerate()
        .filter(|(_, stored)| counted(&stored.cookie))
        .map(|(index, stored)| (stored.accessed, index))
        .collect();
    let (_, &mut first_kept, _) = least_recent.select_nth_unstable(left - low);
    let mut index = 0;
    cookies.retain(|stored| {
        let dropped = counted(&stored.cookie) && (stored.accessed, index) < first_kept;
        index += 1;
        !dropped
    });
}

fn alive(cookie: &Cookie, now: SystemTime) -> bool {
    let since_epoch = now.duration_since(UNIX_EPOCH).unwrap_or_default();
    cookie.expires < 0.0 || since_epoch.as_secs_f64() < cookie.expires
}

fn site(cookie: &Cookie) -> &str {
    let domain = cookie.domain.trim_start_matches('.');
    registrable(domain).unwrap_or(domain)
}

#[cfg(test)]
mod tests;
