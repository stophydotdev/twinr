//! [`Stored`]: one cookie in the jar, made from a `set-cookie` line or an imported [`Cookie`].

use std::cmp::Reverse;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use url::Url;

use super::rules::{self, Attributes, Scope};
use super::{Context, Cookie, SESSION_END, SameSite};
use crate::error::Error;

/// Chrome caps a cookie's lifetime at 400 days from when it is set.
const MAX_LIFETIME: Duration = Duration::from_hours(400 * 24);

/// A cookie without `SameSite` this young still goes out on a cross-site `POST` navigation:
/// Chrome's "Lax-allowing-unsafe" two minutes.
const LAX_ALLOWING_UNSAFE: Duration = Duration::from_secs(120);

#[derive(Clone, Debug)]
pub(super) struct Stored {
    name: String,
    value: String,
    scope: Scope,
    path: String,
    /// `None` ends with the session.
    expires: Option<SystemTime>,
    secure: bool,
    http_only: bool,
    same_site: Option<SameSite>,
    /// Where it was created among every cookie of the jar.
    pub(super) created: u64,
    /// When it was created.
    since: SystemTime,
}

impl Stored {
    /// The cookie `line` sets from a response from `url`, or `None` when the rules drop it.
    pub(super) fn from_set_cookie(line: &str, url: &Url, now: SystemTime) -> Option<Self> {
        let parsed = cookie::Cookie::parse(line).ok()?;
        let secure = parsed.secure() == Some(true);
        let scope = rules::scope(
            url.host_str()?,
            parsed.domain().filter(|domain| !domain.is_empty()),
        )
        .ok()?;
        let path = parsed
            .path()
            .filter(|path| path.starts_with('/'))
            .map_or_else(|| rules::default_path(url.path()), str::to_owned);
        let same_site = parsed.same_site().map(SameSite::from);
        let attributes = Attributes {
            secure,
            path: parsed.path(),
            same_site,
        };
        rules::allowed(parsed.name(), &scope, &attributes).ok()?;
        rules::plain(parsed.name(), parsed.value()).ok()?;
        let expires = match (parsed.max_age(), parsed.expires_datetime()) {
            (Some(age), _) => {
                Some(Duration::try_from(age).map_or(UNIX_EPOCH, |age| now + age.min(MAX_LIFETIME)))
            }
            (None, Some(at)) => Some(SystemTime::from(at).min(now + MAX_LIFETIME)),
            (None, None) => None,
        };
        Some(Self {
            name: parsed.name().to_owned(),
            value: parsed.value().to_owned(),
            scope,
            path,
            expires,
            secure,
            http_only: parsed.http_only() == Some(true),
            same_site,
            created: 0,
            since: now,
        })
    }

    /// `cookie` as an import, checked by the rules a `set-cookie` must pass.
    pub(super) fn imported(cookie: &Cookie, now: SystemTime) -> Result<Self, Error> {
        let refuse = |reason: &str| Error::Cookie(format!("{}: {reason}", cookie.name));
        let scope = rules::imported_scope(&cookie.domain).map_err(refuse)?;
        if !cookie.path.starts_with('/') {
            return Err(refuse("the path must start with /"));
        }
        let attributes = Attributes {
            secure: cookie.secure,
            path: Some(&cookie.path),
            same_site: cookie.same_site,
        };
        rules::allowed(&cookie.name, &scope, &attributes).map_err(refuse)?;
        rules::plain(&cookie.name, &cookie.value).map_err(refuse)?;
        let expires = if cookie.expires < 0.0 {
            None
        } else {
            let at = Duration::try_from_secs_f64(cookie.expires)
                .ok()
                .and_then(|since_epoch| UNIX_EPOCH.checked_add(since_epoch));
            Some(at.ok_or_else(|| refuse("expires is not a time"))?)
        };
        Ok(Self {
            name: cookie.name.clone(),
            value: cookie.value.clone(),
            scope,
            path: cookie.path.clone(),
            expires,
            secure: cookie.secure,
            http_only: cookie.http_only,
            same_site: cookie.same_site,
            created: 0,
            since: now,
        })
    }

    pub(super) fn exported(&self) -> Cookie {
        let expires = self.expires.map_or(SESSION_END, |at| {
            at.duration_since(UNIX_EPOCH)
                .map_or(0.0, |since| since.as_secs_f64())
        });
        Cookie {
            name: self.name.clone(),
            value: self.value.clone(),
            domain: self.scope.exported(),
            path: self.path.clone(),
            expires,
            http_only: self.http_only,
            secure: self.secure,
            same_site: self.same_site,
        }
    }

    pub(super) fn alive_at(&self, now: SystemTime) -> bool {
        self.expires.is_none_or(|at| at > now)
    }

    /// Chrome's identity: name, domain with its host-only flag, and path.
    pub(super) fn same_key(&self, other: &Self) -> bool {
        self.name == other.name && self.scope == other.scope && self.path == other.path
    }

    pub(super) fn inherit(&mut self, replaced: &Self) {
        self.created = replaced.created;
        self.since = replaced.since;
    }

    /// The header order: longer paths first, then the one created first.
    pub(super) fn order(&self) -> (Reverse<usize>, u64) {
        (Reverse(self.path.len()), self.created)
    }

    pub(super) fn pair(&self) -> String {
        format!("{}={}", self.name, self.value)
    }

    pub(super) fn site(&self) -> &str {
        self.scope.site()
    }

    /// Whether this cookie goes out on a navigation to `url` at `now`.
    pub(super) fn goes_to(&self, url: &Url, context: Context, now: SystemTime) -> bool {
        let Some(host) = url.host_str() else {
            return false;
        };
        let lax = context.same_site || context.safe;
        let same_site = match self.same_site {
            Some(SameSite::Strict) => context.same_site,
            Some(SameSite::Lax) => lax,
            Some(SameSite::None) => true,
            None => {
                lax || now
                    .duration_since(self.since)
                    .is_ok_and(|age| age < LAX_ALLOWING_UNSAFE)
            }
        };
        self.alive_at(now)
            && same_site
            && self.scope.covers(host)
            && rules::path_matches(&self.path, url.path())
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
