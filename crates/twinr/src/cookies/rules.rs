use std::time::{Duration, SystemTime, UNIX_EPOCH};

use url::{Host, Url};

use super::{Context, Cookie, CookiePartitionKey, Priority, SameSite, Stored, alive, session_end};
use crate::error::Error;
use crate::site::{Ancestors, is_trustworthy, registrable};

/// Chrome caps a cookie's lifetime at 400 days from when it is set.
const MAX_LIFETIME: Duration = Duration::from_hours(400 * 24);

/// Chrome ignores an attribute value past 1024 bytes and refuses a name and value past 4096.
const MAX_ATTRIBUTE: usize = 1024;
const MAX_NAME_AND_VALUE: usize = 4096;

/// A cookie without `SameSite` this young still goes out on a cross-site `POST` navigation:
/// Chrome's "Lax-allowing-unsafe" two minutes.
const LAX_ALLOWING_UNSAFE: Duration = Duration::from_secs(120);

pub(super) fn goes_to(stored: &Stored, url: &Url, context: Context, now: SystemTime) -> bool {
    let cookie = &stored.cookie;
    let host = url.host_str().unwrap_or_default();
    let same = matches!(context, Context::SameSite);
    let lax = same || matches!(context, Context::CrossSiteNavigation { safe: true });
    let young = now
        .duration_since(stored.created)
        .is_ok_and(|age| age < LAX_ALLOWING_UNSAFE);
    let same_site = match cookie.same_site {
        Some(SameSite::Strict) => same,
        Some(SameSite::Lax) => lax,
        Some(SameSite::None) => true,
        None => lax || (young && !matches!(context, Context::CrossSitePage)),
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
    let secure = !cookie.secure || is_trustworthy(url);
    alive(cookie, now) && same_site && covers && path_matches && secure
}

/// Whether `cookie`, set from a URL that is not potentially trustworthy, would overlay a live
/// `Secure` cookie of the same name and partition: their domains cover one another and its path is
/// at or below the `Secure` one's. RFC 6265bis and Chrome leave such a `Secure` cookie alone.
pub(super) fn overlays_secure(cookies: &[Stored], cookie: &Cookie) -> bool {
    let bare = |domain: &str| domain.strip_prefix('.').unwrap_or(domain).to_owned();
    let within = |host: &str, domain: &str| {
        host.strip_suffix(domain)
            .is_some_and(|rest| rest.is_empty() || rest.ends_with('.'))
    };
    let domain = bare(&cookie.domain);
    cookies.iter().map(|stored| &stored.cookie).any(|kept| {
        let kept_domain = bare(&kept.domain);
        let related = within(&domain, &kept_domain) || within(&kept_domain, &domain);
        let below = cookie.path.strip_prefix(kept.path.as_str());
        let below = below.is_some_and(|rest| {
            rest.is_empty() || kept.path.ends_with('/') || rest.starts_with('/')
        });
        let same = kept.name == cookie.name && kept.partition_key == cookie.partition_key;
        kept.secure && same && related && below
    })
}

/// The cookie `line` sets from a response from `url` to a request made `within` some pages, or
/// `None` when the rules refuse it.
///
/// `Domain` decides the scope as Chromium's `GetCookieDomainWithString` does: none makes a
/// host-only cookie; a host with no registrable domain, such as a public suffix or an IP address,
/// may only name itself, which makes a host-only cookie; any other may name itself or a parent at
/// or below its registrable domain.
pub(super) fn parse(
    line: &str,
    (url, within): (&Url, Option<&Ancestors>),
    now: SystemTime,
) -> Option<Cookie> {
    let (line, priority) = attributes(line);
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
    let partition_key = match parsed.partitioned() {
        Some(true) => Some(CookiePartitionKey::of(url, within)?),
        Some(false) | None => None,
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
        priority,
        partition_key,
    };
    allowed(&cookie, parsed.path() == Some("/")).ok()?;
    (!cookie.secure || is_trustworthy(url)).then_some(cookie)
}

/// `line` without the attributes whose value passes 1024 bytes, which Chrome ignores, and its
/// `Priority`: the last one named, `Medium` when absent or unknown.
fn attributes(line: &str) -> (String, Priority) {
    let mut priority = Priority::Medium;
    let kept: Vec<&str> = line
        .split(';')
        .enumerate()
        .filter(|&(index, part)| {
            let Some((key, value)) = part.split_once('=').filter(|_| index > 0) else {
                return true;
            };
            let kept = value.trim().len() <= MAX_ATTRIBUTE;
            if kept && key.trim().eq_ignore_ascii_case("priority") {
                priority = match value.trim().to_ascii_lowercase().as_str() {
                    "low" => Priority::Low,
                    "high" => Priority::High,
                    _ => Priority::Medium,
                };
            }
            kept
        })
        .map(|(_, part)| part)
        .collect();
    (kept.join(";"), priority)
}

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
    if cookie.domain.len() > MAX_ATTRIBUTE {
        return Err(refuse("the domain is over 1024 bytes"));
    }
    if let Some(key) = cookie.partition_key.take() {
        let key = key.normal();
        let named = key.ok_or_else(|| refuse("the partition's top-level site is not a site"));
        cookie.partition_key = Some(named?);
    }
    allowed(&cookie, cookie.path == "/").map_err(refuse)?;
    Ok(cookie)
}

/// The rules every kept cookie passes: `__Secure-` needs `Secure`; `__Host-` also needs a
/// host-only scope and an explicit `Path=/`, both prefixes matched case-insensitively as Chrome
/// checks them; `SameSite=None` and `Partitioned` need `Secure`; and no name or value may break the `cookie` header.
fn allowed(cookie: &Cookie, explicit_root: bool) -> Result<(), &'static str> {
    let prefixed = |prefix: &str| {
        let head = cookie.name.get(..prefix.len());
        head.is_some_and(|head| head.eq_ignore_ascii_case(prefix))
    };
    let breaks = |text: &str| text.contains([';', '\r', '\n', '\0']);
    let host_only = !cookie.domain.starts_with('.');
    if cookie.name.len() + cookie.value.len() > MAX_NAME_AND_VALUE {
        Err("the name and value are over 4096 bytes")
    } else if cookie.path.len() > MAX_ATTRIBUTE {
        Err("the path is over 1024 bytes")
    } else if !cookie.path.starts_with('/') {
        Err("the path must start with /")
    } else if prefixed("__Secure-") && !cookie.secure {
        Err("a __Secure- cookie must be Secure")
    } else if prefixed("__Host-") && !(cookie.secure && host_only && explicit_root) {
        Err("a __Host- cookie must be Secure, host-only and on Path=/")
    } else if cookie.same_site == Some(SameSite::None) && !cookie.secure {
        Err("a SameSite=None cookie must be Secure")
    } else if cookie.partition_key.is_some() && !cookie.secure {
        Err("a Partitioned cookie must be Secure")
    } else if breaks(&cookie.name) || breaks(&cookie.value) || cookie.name.contains('=') {
        Err("a name or value holds ;, CR, LF or NUL, or the name holds =")
    } else {
        Ok(())
    }
}
