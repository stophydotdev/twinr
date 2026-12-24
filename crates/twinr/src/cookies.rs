mod date;
mod evict;
mod line;
mod partition;
mod rules;
mod script;

use std::cell::LazyCell;
use std::cmp::Reverse;
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use twinr_h2::Field;
use url::Url;

use crate::error::Error;
use crate::site::{Ancestors, is_trustworthy, registrable};
pub use partition::CookiePartitionKey;
use partition::Exported;

/// A cookie as browsers export it, with the field names of the Chrome `DevTools` protocol's
/// `Network.Cookie` and Playwright's `cookies()`. Fields such as `size` are ignored.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", from = "Exported")]
pub struct Cookie {
    /// The name.
    pub name: String,
    /// The value.
    pub value: String,
    /// `.example.com` for a cookie its subdomains get too, `example.com` for that host only.
    pub domain: String,
    /// The path it applies under.
    pub path: String,
    /// When it expires, in seconds since the Unix epoch, or `-1` when the session ends.
    pub expires: f64,
    /// Hidden from page JavaScript.
    pub http_only: bool,
    /// Sent over HTTPS only.
    pub secure: bool,
    /// The `SameSite` attribute, if it had one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub same_site: Option<SameSite>,
    /// The `Priority` attribute: what the jar keeps longest when a site or the jar is full.
    pub priority: Priority,
    /// What a `Partitioned` cookie is kept for; `None` for any other cookie. Playwright's string, the
    /// site alone, is read too; its `addCookies` wants that back.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub partition_key: Option<CookiePartitionKey>,
}

/// A cookie's `Priority` attribute, spelled as the `DevTools` protocol spells it. A cookie
/// without one is `Medium`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum Priority {
    /// Evicted first.
    Low,
    /// What a cookie without the attribute gets.
    #[default]
    Medium,
    /// Evicted last.
    High,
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

/// What a request is to the site of the cookies it may send.
#[derive(Clone, Copy, Debug)]
pub(crate) enum Context {
    /// From the same site, or a navigation the user typed.
    SameSite,
    /// A navigation from another site, `safe` when its method is.
    CrossSiteNavigation { safe: bool },
    /// A request an open page of another site makes.
    CrossSitePage,
}

/// It follows RFC 6265bis as Chrome does: a cookie's identity is its name, domain, host-only flag,
/// path and partition; `Domain` may not name a public suffix; the `__Secure-` and `__Host-` prefixes,
/// matched case-insensitively, and `SameSite=None` require `Secure`; a lifetime is capped at 400
/// days; a name and value past 4096 bytes are refused. A registrable domain past 180 cookies or the
/// jar past 3300 drops its expired cookies, then evicts by priority, security and last access as
/// Chrome's `CookieMonster` does.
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

    /// The `cookie` header for a request to `url` made `within` some pages, or for a whole page's
    /// navigation there: longer paths first, then older cookies, as Chrome's `CookieSorter` orders
    /// them across every domain. Each cookie sent counts as accessed at `now`.
    pub(crate) fn header(
        &self,
        url: &Url,
        (context, within): (Context, Option<&Ancestors>),
        now: SystemTime,
    ) -> Option<String> {
        self.pairs(url, (context, within, now), |_| true)
    }

    /// The cookies that go to `url` and are `shown`, in the order and form of a `cookie` header.
    fn pairs(
        &self,
        url: &Url,
        (context, within, now): (Context, Option<&Ancestors>, SystemTime),
        shown: impl Fn(&Cookie) -> bool,
    ) -> Option<String> {
        let mut cookies = self.lock();
        if cookies.is_empty() {
            return None;
        }
        let key = LazyCell::new(|| CookiePartitionKey::of(url, within));
        let shares = |stored: &Stored| {
            let kept = stored.cookie.partition_key.as_ref();
            kept.is_none_or(|kept| key.as_ref() == Some(kept))
        };
        let sent = cookies
            .iter_mut()
            .filter(|stored| shown(&stored.cookie) && shares(stored))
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
            .map(|c| match c.name.as_str() {
                "" => c.value.clone(),
                name => format!("{name}={}", c.value),
            })
            .collect();
        (!pairs.is_empty()).then(|| pairs.join("; "))
    }

    /// Keeps the cookies a request to `url` made `within` some pages, or a whole page's navigation
    /// there, was answered with; of a `cross_site` one only those marked `SameSite=None`, as Chrome
    /// refuses the rest.
    pub(crate) fn remember(
        &self,
        (url, headers): (&Url, &[Field]),
        (within, cross_site): (Option<&Ancestors>, bool),
        now: SystemTime,
    ) {
        let lines = headers.iter().filter(|field| field.name == "set-cookie");
        let mut lines = lines
            .filter_map(|field| std::str::from_utf8(&field.value).ok())
            .peekable();
        if lines.peek().is_none() {
            return;
        }
        let mut cookies = self.lock();
        for cookie in lines
            .filter_map(|line| rules::parse(line, (url, within), now))
            .filter(|cookie| !cross_site || cookie.same_site == Some(SameSite::None))
        {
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
    let namesake = cookies
        .iter()
        .position(|stored| is_namesake(&stored.cookie, &cookie));
    let home = (site(&cookie).to_owned(), cookie.partition_key.clone());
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
    let partitioned = home.1.is_some();
    match home {
        (site, None) => evict::purge_site(cookies, now, &site),
        (site, Some(key)) => evict::purge_partition(cookies, now, (&site, &key)),
    }
    evict::purge_jar(cookies, now, partitioned);
}

fn is_namesake(kept: &Cookie, cookie: &Cookie) -> bool {
    kept.name == cookie.name
        && kept.domain == cookie.domain
        && kept.path == cookie.path
        && kept.partition_key == cookie.partition_key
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
