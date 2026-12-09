//! The session's cookie jar, and cookies in the shape browsers export them.

use std::cmp::Reverse;
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use cookie::time::OffsetDateTime;
use cookie_store::{CookieDomain, CookieError, CookieExpiration, CookieStore, RawCookie};
use serde::{Deserialize, Serialize};
use twinr_h2::Field;
use url::Url;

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
    /// `Strict`.
    Strict,
    /// `Lax`.
    Lax,
    /// `None`.
    None,
}

fn root_path() -> String {
    "/".to_owned()
}

const fn session_end() -> f64 {
    SESSION_END
}

/// Every cookie a session holds, shared by all its requests.
///
/// It follows RFC 6265 through `cookie_store`, without the public suffix list, so it accepts a
/// `Domain` attribute naming a public suffix such as `co.uk`, and it does not hold `SameSite`
/// cookies back: every request is a top-level navigation the user started.
#[derive(Debug, Default)]
pub(crate) struct Jar(Mutex<CookieStore>);

impl Jar {
    fn store(&self) -> MutexGuard<'_, CookieStore> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The `cookie` header for `url`: longer paths first, then the order the cookies were first
    /// set in, as RFC 6265 asks and Chrome does.
    pub(crate) fn header(&self, url: &Url) -> Option<String> {
        let store = self.store();
        let mut matching = store.matches(url);
        matching.sort_by_key(|cookie| Reverse(String::from(&cookie.path).len()));
        let pairs: Vec<String> = matching
            .iter()
            .map(|cookie| format!("{}={}", cookie.name(), cookie.value()))
            .collect();
        (!pairs.is_empty()).then(|| pairs.join("; "))
    }

    /// Keeps every `set-cookie` in `headers`, a response from `url`. A cookie the store refuses
    /// is dropped, as browsers drop it.
    pub(crate) fn remember(&self, url: &Url, headers: &[Field]) {
        let mut store = self.store();
        let parsed = headers
            .iter()
            .filter(|field| field.name == "set-cookie")
            .filter_map(|field| std::str::from_utf8(&field.value).ok())
            .filter_map(|text| RawCookie::parse(text.to_owned()).ok());
        for raw in parsed {
            store.insert_raw(&raw, url).ok();
        }
    }

    pub(crate) fn import(&self, cookies: impl IntoIterator<Item = Cookie>) -> Result<(), Error> {
        let raw: Vec<(RawCookie<'static>, Url)> = cookies
            .into_iter()
            .map(|cookie| cookie.to_raw())
            .collect::<Result<_, _>>()?;
        let mut store = self.store();
        raw.iter()
            .try_for_each(|(cookie, url)| insert(&mut store, cookie, url))
    }

    pub(crate) fn export(&self) -> Vec<Cookie> {
        self.store()
            .iter_unexpired()
            .filter_map(|stored| {
                let domain = match &stored.domain {
                    CookieDomain::HostOnly(host) => host.clone(),
                    CookieDomain::Suffix(suffix) => format!(".{suffix}"),
                    CookieDomain::NotPresent | CookieDomain::Empty => return None,
                };
                let expires = match &stored.expires {
                    CookieExpiration::AtUtc(at) => unix_seconds(*at),
                    CookieExpiration::SessionEnd => SESSION_END,
                };
                Some(Cookie {
                    name: stored.name().to_owned(),
                    value: stored.value().to_owned(),
                    domain,
                    path: String::from(&stored.path),
                    expires,
                    http_only: stored.http_only().unwrap_or(false),
                    secure: stored.secure().unwrap_or(false),
                    same_site: stored.same_site().map(SameSite::from),
                })
            })
            .collect()
    }
}

impl Cookie {
    fn to_raw(&self) -> Result<(RawCookie<'static>, Url), Error> {
        let refuse = |reason: String| Error::Cookie(format!("{}: {reason}", self.name));
        let host = self.domain.strip_prefix('.').unwrap_or(&self.domain);
        let url = Url::parse(&format!("https://{host}{}", self.path))
            .map_err(|error| refuse(format!("domain {:?}: {error}", self.domain)))?;
        let mut raw = RawCookie::new(self.name.clone(), self.value.clone());
        raw.set_path(self.path.clone());
        if self.domain.starts_with('.') {
            raw.set_domain(host.to_owned());
        }
        raw.set_secure(self.secure);
        raw.set_http_only(self.http_only);
        raw.set_same_site(self.same_site.map(SameSite::raw));
        if self.expires >= 0.0 {
            let at =
                expiry(self.expires).ok_or_else(|| refuse(format!("expires {}", self.expires)))?;
            raw.set_expires(at);
        }
        Ok((raw, url))
    }
}

/// Inserts an imported cookie; an expired one is skipped, as a browser would drop it.
fn insert(store: &mut CookieStore, cookie: &RawCookie<'static>, url: &Url) -> Result<(), Error> {
    match store.insert_raw(cookie, url) {
        Ok(_) | Err(CookieError::Expired) => Ok(()),
        Err(error) => Err(Error::Cookie(format!("{}: {error}", cookie.name()))),
    }
}

fn expiry(seconds: f64) -> Option<OffsetDateTime> {
    let whole = Duration::try_from_secs_f64(seconds).ok()?.as_secs();
    OffsetDateTime::from_unix_timestamp(i64::try_from(whole).ok()?).ok()
}

fn unix_seconds(at: OffsetDateTime) -> f64 {
    SystemTime::from(at)
        .duration_since(UNIX_EPOCH)
        .map_or(0.0, |since| since.as_secs_f64())
}

impl SameSite {
    const fn raw(self) -> cookie::SameSite {
        match self {
            Self::Strict => cookie::SameSite::Strict,
            Self::Lax => cookie::SameSite::Lax,
            Self::None => cookie::SameSite::None,
        }
    }
}

impl From<cookie::SameSite> for SameSite {
    fn from(raw: cookie::SameSite) -> Self {
        match raw {
            cookie::SameSite::Strict => Self::Strict,
            cookie::SameSite::Lax => Self::Lax,
            cookie::SameSite::None => Self::None,
        }
    }
}

#[cfg(test)]
mod tests;
