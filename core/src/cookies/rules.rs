//! The rules a cookie must pass to be kept, and the ones that decide where it goes.

use std::time::SystemTime;

use url::Host;

use super::SameSite;
use super::stored::Stored;
use crate::site::registrable;

/// Past 180 cookies, Chrome garbage-collects a registrable domain down to 150.
const PER_SITE: (usize, usize) = (180, 150);

/// Past 3300 cookies, Chrome garbage-collects the whole store down to 3000.
const PER_JAR: (usize, usize) = (3300, 3000);

/// Where a cookie goes: a host alone, or a domain and every host under it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Scope {
    domain: String,
    host_only: bool,
}

impl Scope {
    pub(super) fn covers(&self, host: &str) -> bool {
        let below = || {
            host.strip_suffix(self.domain.as_str())
                .is_some_and(|rest| rest.ends_with('.'))
        };
        host == self.domain || (!self.host_only && below())
    }

    /// The domain as browsers export it: `.example.com` for a domain cookie.
    pub(super) fn exported(&self) -> String {
        if self.host_only {
            self.domain.clone()
        } else {
            format!(".{}", self.domain)
        }
    }

    /// The registrable domain the cookie counts against.
    pub(super) fn site(&self) -> &str {
        registrable(&self.domain).unwrap_or(&self.domain)
    }
}

/// The scope a `Domain` attribute gives a cookie that `host` sets, as Chromium's
/// `GetCookieDomainWithString` decides it: none makes a host-only cookie; a host with no
/// registrable domain, such as a public suffix or an IP address, may only name itself, which makes
/// a host-only cookie; any other host may name itself or a parent at or below its registrable
/// domain, which makes a domain cookie.
pub(super) fn scope(host: &str, attribute: Option<&str>) -> Result<Scope, &'static str> {
    let host = host.to_ascii_lowercase();
    let Some(domain) = attribute.map(str::to_ascii_lowercase) else {
        return Ok(Scope {
            domain: host,
            host_only: true,
        });
    };
    match registrable(&host) {
        None if domain == host => Ok(Scope {
            domain: host,
            host_only: true,
        }),
        None => Err("only the host itself may be the Domain of a public suffix or an IP address"),
        Some(registered) => {
            let covers = host == domain || host.ends_with(&format!(".{domain}"));
            if covers && registrable(&domain) == Some(registered) {
                Ok(Scope {
                    domain,
                    host_only: false,
                })
            } else {
                Err("the Domain must be the host or a parent of it below its public suffix")
            }
        }
    }
}

/// The scope of an imported cookie's `domain`: `.example.com` for a domain cookie, which needs a
/// registrable domain, or a host name or IP address for a host-only one.
pub(super) fn imported_scope(domain: &str) -> Result<Scope, &'static str> {
    let (host, host_only) = match domain.strip_prefix('.') {
        Some(parent) => (parent, false),
        None => (domain, true),
    };
    let host = match Host::parse(host) {
        Ok(Host::Domain(name)) => name,
        Ok(Host::Ipv4(ip)) if host_only => ip.to_string(),
        Ok(Host::Ipv6(ip)) if host_only => format!("[{ip}]"),
        Ok(Host::Ipv4(_) | Host::Ipv6(_)) => return Err("an IP address takes host-only cookies"),
        Err(_) => return Err("the domain is not a host name"),
    };
    if !host_only && registrable(&host).is_none() {
        return Err("a domain cookie cannot cover a public suffix");
    }
    Ok(Scope {
        domain: host,
        host_only,
    })
}

/// The attributes the prefix and `SameSite` rules read.
pub(super) struct Attributes<'a> {
    pub(super) secure: bool,
    /// The `Path` attribute as given, if any.
    pub(super) path: Option<&'a str>,
    pub(super) same_site: Option<SameSite>,
}

/// The prefix and `SameSite` rules: `__Secure-` needs `Secure`; `__Host-` also needs a host-only
/// scope and an explicit `Path=/`; both match case-insensitively, inferred from RFC 6265bis and
/// Chrome's case-insensitive prefix checks. `SameSite=None` needs `Secure`.
pub(super) fn allowed(
    name: &str,
    scope: &Scope,
    attributes: &Attributes<'_>,
) -> Result<(), &'static str> {
    let prefixed = |prefix: &str| {
        name.get(..prefix.len())
            .is_some_and(|head| head.eq_ignore_ascii_case(prefix))
    };
    let secure = attributes.secure;
    if prefixed("__Secure-") && !secure {
        return Err("a __Secure- cookie must be Secure");
    }
    if prefixed("__Host-") && !(secure && scope.host_only && attributes.path == Some("/")) {
        return Err("a __Host- cookie must be Secure, host-only and on Path=/");
    }
    if attributes.same_site == Some(SameSite::None) && !secure {
        return Err("a SameSite=None cookie must be Secure");
    }
    Ok(())
}

/// Names and values may not break the `cookie` header.
pub(super) fn plain(name: &str, value: &str) -> Result<(), &'static str> {
    let breaks = |text: &str| text.contains([';', '\r', '\n', '\0']);
    if breaks(name) || breaks(value) || name.contains('=') {
        return Err("a name or value holds ;, CR, LF or NUL, or the name holds =");
    }
    Ok(())
}

/// RFC 6265's default path: the request path up to its last `/`, or `/`.
pub(super) fn default_path(path: &str) -> String {
    match path.rfind('/') {
        Some(0) | None => "/".to_owned(),
        Some(end) => path.get(..end).unwrap_or("/").to_owned(),
    }
}

/// RFC 6265's path match: the cookie path is the request path or a directory above it.
pub(super) fn path_matches(cookie: &str, request: &str) -> bool {
    request
        .strip_prefix(cookie)
        .is_some_and(|rest| rest.is_empty() || cookie.ends_with('/') || rest.starts_with('/'))
}

/// Garbage-collects past the limits, as the newest cookie, last in `cookies`, may have crossed
/// one: its site's cookies, then the jar's, lose their expired ones, then their oldest.
pub(super) fn evict(cookies: &mut Vec<Stored>, now: SystemTime) {
    let Some(site) = cookies.last().map(|newest| newest.site().to_owned()) else {
        return;
    };
    collect(cookies, now, PER_SITE, |cookie| cookie.site() == site);
    collect(cookies, now, PER_JAR, |_| true);
}

/// When more than `high` cookies match `counted`, drops the expired among them, then the oldest
/// until `low` are left.
fn collect(
    cookies: &mut Vec<Stored>,
    now: SystemTime,
    (high, low): (usize, usize),
    counted: impl Fn(&Stored) -> bool,
) {
    if cookies.iter().filter(|cookie| counted(cookie)).count() <= high {
        return;
    }
    cookies.retain(|cookie| !counted(cookie) || cookie.alive_at(now));
    let mut ages: Vec<u64> = cookies
        .iter()
        .filter(|cookie| counted(cookie))
        .map(|cookie| cookie.created)
        .collect();
    if ages.len() <= high {
        return;
    }
    ages.sort_unstable();
    let surplus = ages.len() - low;
    let youngest_dropped = ages.get(surplus - 1).copied().unwrap_or_default();
    cookies.retain(|cookie| !counted(cookie) || cookie.created > youngest_dropped);
}
