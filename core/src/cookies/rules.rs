//! The rules a cookie must pass to be kept, and the ones that decide where it goes.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use url::{Host, Url};

use super::{Context, Cookie, SameSite, alive, session_end};
use crate::error::Error;
use crate::site::registrable;

/// Chrome caps a cookie's lifetime at 400 days from when it is set.
const MAX_LIFETIME: Duration = Duration::from_hours(400 * 24);

/// A cookie without `SameSite` this young still goes out on a cross-site `POST` navigation:
/// Chrome's "Lax-allowing-unsafe" two minutes.
const LAX_ALLOWING_UNSAFE: Duration = Duration::from_secs(120);

/// Whether `cookie`, set at `since`, goes out on a navigation to `url` at `now`.
pub(super) fn goes_to(
    (cookie, since): &(Cookie, SystemTime),
    url: &Url,
    context: Context,
    now: SystemTime,
) -> bool {
    let host = url.host_str().unwrap_or_default();
    let lax = context.same_site || context.safe;
    let young = now
        .duration_since(*since)
        .is_ok_and(|age| age < LAX_ALLOWING_UNSAFE);
    let same_site = match cookie.same_site {
        Some(SameSite::Strict) => context.same_site,
        Some(SameSite::Lax) => lax,
        Some(SameSite::None) => true,
        None => lax || young,
    };
    let covers = match cookie.domain.strip_prefix('.') {
        Some(domain) => host
            .strip_suffix(domain)
            .is_some_and(|rest| rest.is_empty() || rest.ends_with('.')),
        None => host == cookie.domain,
    };
    let path = &cookie.path;
    let below = url.path().strip_prefix(path.as_str());
    let path_matches =
        below.is_some_and(|rest| rest.is_empty() || path.ends_with('/') || rest.starts_with('/'));
    alive(cookie, now) && same_site && covers && path_matches
}

/// The cookie `line` sets from a response from `url`, or `None` when the rules refuse it.
///
/// `Domain` decides the scope as Chromium's `GetCookieDomainWithString` does: none makes a
/// host-only cookie; a host with no registrable domain, such as a public suffix or an IP address,
/// may only name itself, which makes a host-only cookie; any other may name itself or a parent at
/// or below its registrable domain.
pub(super) fn parse(line: &str, url: &Url, now: SystemTime) -> Option<Cookie> {
    let parsed = cookie::Cookie::parse(line).ok()?;
    let host = url.host_str()?.to_ascii_lowercase();
    let domain = match parsed.domain().filter(|domain| !domain.is_empty()) {
        None => host,
        Some(domain) => {
            let domain = domain.to_ascii_lowercase();
            let covers = host == domain || host.ends_with(&format!(".{domain}"));
            match registrable(&host) {
                None if domain == host => host,
                Some(site) if covers && registrable(&domain) == Some(site) => format!(".{domain}"),
                _ => return None,
            }
        }
    };
    let directory = url.path().rsplit_once('/').map(|(directory, _)| directory);
    let path = parsed.path().filter(|path| path.starts_with('/'));
    let path = path.or(directory.filter(|directory| !directory.is_empty()));
    let expires = match (parsed.max_age(), parsed.expires_datetime()) {
        (Some(age), _) => {
            Some(Duration::try_from(age).map_or(UNIX_EPOCH, |age| now + age.min(MAX_LIFETIME)))
        }
        (None, Some(at)) => Some(SystemTime::from(at).min(now + MAX_LIFETIME)),
        (None, None) => None,
    };
    let since_epoch = |at: SystemTime| {
        at.duration_since(UNIX_EPOCH)
            .map_or(0.0, |at| at.as_secs_f64())
    };
    let cookie = Cookie {
        name: parsed.name().to_owned(),
        value: parsed.value().to_owned(),
        domain,
        path: path.unwrap_or("/").to_owned(),
        expires: expires.map_or(session_end(), since_epoch),
        http_only: parsed.http_only() == Some(true),
        secure: parsed.secure() == Some(true),
        same_site: parsed.same_site().map(|same_site| match same_site {
            cookie::SameSite::Strict => SameSite::Strict,
            cookie::SameSite::Lax => SameSite::Lax,
            cookie::SameSite::None => SameSite::None,
        }),
    };
    allowed(&cookie, parsed.path() == Some("/")).ok()?;
    Some(cookie)
}

/// `cookie` checked as an import: `.example.com` for a domain cookie, which needs a registrable
/// domain, or a host name or IP address for a host-only one.
pub(super) fn imported(mut cookie: Cookie) -> Result<Cookie, Error> {
    let name = cookie.name.clone();
    let refuse = |reason: &str| Error::Cookie(format!("{name}: {reason}"));
    let (host, host_only) = match cookie.domain.strip_prefix('.') {
        Some(parent) => (parent, false),
        None => (cookie.domain.as_str(), true),
    };
    let host = match Host::parse(host) {
        Ok(Host::Domain(domain)) if host_only || registrable(&domain).is_some() => domain,
        Ok(Host::Domain(_)) => return Err(refuse("a domain cookie cannot cover a public suffix")),
        Ok(Host::Ipv4(ip)) if host_only => ip.to_string(),
        Ok(Host::Ipv6(ip)) if host_only => format!("[{ip}]"),
        Ok(Host::Ipv4(_) | Host::Ipv6(_)) => return Err(refuse("an IP takes host-only cookies")),
        Err(_) => return Err(refuse("the domain is not a host name")),
    };
    cookie.domain = if host_only { host } else { format!(".{host}") };
    let session = cookie.expires < 0.0;
    let time = Duration::try_from_secs_f64(cookie.expires).ok();
    if !session && time.and_then(|time| UNIX_EPOCH.checked_add(time)).is_none() {
        return Err(refuse("expires is not a time"));
    }
    allowed(&cookie, cookie.path == "/").map_err(refuse)?;
    Ok(cookie)
}

/// The rules every kept cookie passes: `__Secure-` needs `Secure`; `__Host-` also needs a
/// host-only scope and an explicit `Path=/`, both prefixes matched case-insensitively as Chrome
/// checks them; `SameSite=None` needs `Secure`; and no name or value may break the `cookie` header.
fn allowed(cookie: &Cookie, explicit_root: bool) -> Result<(), &'static str> {
    let prefixed = |prefix: &str| {
        let head = cookie.name.get(..prefix.len());
        head.is_some_and(|head| head.eq_ignore_ascii_case(prefix))
    };
    let breaks = |text: &str| text.contains([';', '\r', '\n', '\0']);
    let host_only = !cookie.domain.starts_with('.');
    if !cookie.path.starts_with('/') {
        Err("the path must start with /")
    } else if prefixed("__Secure-") && !cookie.secure {
        Err("a __Secure- cookie must be Secure")
    } else if prefixed("__Host-") && !(cookie.secure && host_only && explicit_root) {
        Err("a __Host- cookie must be Secure, host-only and on Path=/")
    } else if cookie.same_site == Some(SameSite::None) && !cookie.secure {
        Err("a SameSite=None cookie must be Secure")
    } else if breaks(&cookie.name) || breaks(&cookie.value) || cookie.name.contains('=') {
        Err("a name or value holds ;, CR, LF or NUL, or the name holds =")
    } else {
        Ok(())
    }
}
