//! The session's cookie jar, and cookies in the shape browsers export them.

mod rules;
mod stored;

use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::SystemTime;

use serde::{Deserialize, Serialize};
use twinr_h2::Field;
use url::Url;

use self::stored::Stored;
use crate::error::Error;

const SESSION_END: f64 = -1.0;

/// A cookie as browsers export it, with the field names of the Chrome `DevTools` protocol's `Network.Cookie` and
/// Playwright's `cookies()`, so the clearance a real browser earned loads as it is. Fields twinr
/// has no use for, such as `size` or `priority`, are ignored.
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
    /// When it expires, in seconds since the Unix epoch, or `-1` for a cookie that ends with the
    /// session.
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
    /// `Strict`: sent only when the request's initiator is same-site.
    Strict,
    /// `Lax`: also sent on a cross-site navigation with a safe method, such as `GET`.
    Lax,
    /// `None`: sent on every request. It must be `Secure`.
    None,
}

fn root_path() -> String {
    "/".to_owned()
}

const fn session_end() -> f64 {
    SESSION_END
}

/// What a request is, as `SameSite` sees it. Every twinr request is a top-level navigation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Context {
    /// The initiator is same-site with the URL, or there is none because the user navigated.
    pub(crate) same_site: bool,
    /// The method is `GET`, `HEAD`, `OPTIONS` or `TRACE`.
    pub(crate) safe: bool,
}

/// Every cookie a session holds, shared by all its requests.
///
/// It follows RFC 6265bis as Chrome does: a cookie's identity is its name, domain, host-only flag
/// and path; `Domain` may not name a public suffix; the `__Secure-` and `__Host-` prefixes,
/// matched case-insensitively, and `SameSite=None` require `Secure`; a lifetime is capped at 400
/// days. Past 180 cookies a registrable domain drops expired ones, then its oldest down to 150;
/// past 3300 the jar does the same down to 3000, as Chrome's `CookieMonster` garbage-collects,
/// though by creation where Chrome goes by last access.
#[derive(Debug, Default)]
pub(crate) struct Jar(Mutex<Store>);

#[derive(Debug, Default)]
struct Store {
    cookies: Vec<Stored>,
    created: u64,
}

impl Jar {
    fn store(&self) -> MutexGuard<'_, Store> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The `cookie` header for a navigation to `url`.
    pub(crate) fn header(&self, url: &Url, context: Context) -> Option<String> {
        self.header_at(url, context, SystemTime::now())
    }

    /// The `cookie` header at `now`: longer paths first, then the cookies created first, as
    /// Chrome's `CookieSorter` orders them across every domain.
    fn header_at(&self, url: &Url, context: Context, now: SystemTime) -> Option<String> {
        let store = self.store();
        let mut matching: Vec<&Stored> = store
            .cookies
            .iter()
            .filter(|cookie| cookie.goes_to(url, context, now))
            .collect();
        matching.sort_by_key(|cookie| cookie.order());
        let pairs: Vec<String> = matching.iter().map(|cookie| cookie.pair()).collect();
        (!pairs.is_empty()).then(|| pairs.join("; "))
    }

    /// Keeps every `set-cookie` in `headers`, a response from `url`. A cookie the rules refuse is
    /// dropped, as browsers drop it; one that has already expired deletes its namesake.
    pub(crate) fn remember(&self, url: &Url, headers: &[Field]) {
        self.remember_at(url, headers, SystemTime::now());
    }

    fn remember_at(&self, url: &Url, headers: &[Field], now: SystemTime) {
        let lines = headers
            .iter()
            .filter(|field| field.name == "set-cookie")
            .filter_map(|field| std::str::from_utf8(&field.value).ok());
        let mut store = self.store();
        for cookie in lines.filter_map(|line| Stored::from_set_cookie(line, url, now)) {
            store.set(cookie, now);
        }
    }

    /// Imports `cookies` all at once: every one is checked before any is kept. One that has
    /// already expired is skipped and leaves its live namesake alone.
    pub(crate) fn import(&self, cookies: impl IntoIterator<Item = Cookie>) -> Result<(), Error> {
        let now = SystemTime::now();
        let checked: Vec<Stored> = cookies
            .into_iter()
            .map(|cookie| Stored::imported(&cookie, now))
            .collect::<Result<_, _>>()?;
        let mut store = self.store();
        for cookie in checked.into_iter().filter(|cookie| cookie.alive_at(now)) {
            store.set(cookie, now);
        }
        Ok(())
    }

    /// Every unexpired cookie, in the order they were created.
    pub(crate) fn export(&self) -> Vec<Cookie> {
        let now = SystemTime::now();
        let store = self.store();
        let mut alive: Vec<&Stored> = store
            .cookies
            .iter()
            .filter(|cookie| cookie.alive_at(now))
            .collect();
        alive.sort_by_key(|cookie| cookie.created);
        alive.into_iter().map(Stored::exported).collect()
    }
}

impl Store {
    /// Puts `cookie` in place of its namesake, keeping the namesake's creation time and order as
    /// RFC 6265 asks; an expired `cookie` only deletes it.
    fn set(&mut self, mut cookie: Stored, now: SystemTime) {
        if let Some(index) = self.cookies.iter().position(|kept| kept.same_key(&cookie)) {
            let replaced = self.cookies.swap_remove(index);
            cookie.inherit(&replaced);
        } else {
            cookie.created = self.created;
            self.created += 1;
        }
        if cookie.alive_at(now) {
            self.cookies.push(cookie);
            rules::evict(&mut self.cookies, now);
        }
    }
}

#[cfg(test)]
mod tests;
