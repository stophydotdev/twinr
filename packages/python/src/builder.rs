//! The session settings both packages check the same way before the core builder sees them. Each
//! package includes this file as a module and raises its own error when a check fails.

use std::net::IpAddr;
use std::time::Duration;

/// The longest duration a setting takes, about 136 years: any longer could not be added to a
/// monotonic clock reading, and a request would get no deadline at all.
const MAX_SECONDS: f64 = 4_294_967_295.0;

/// `seconds` as a duration, or `None` for a negative, infinite or not-a-number value and one
/// past [`MAX_SECONDS`].
pub(crate) fn duration(seconds: f64) -> Option<Duration> {
    Some(seconds)
        .filter(|seconds| *seconds <= MAX_SECONDS)
        .and_then(|seconds| Duration::try_from_secs_f64(seconds).ok())
}

/// `addresses` as IP addresses, or `None` when one is not an IPv4 or IPv6 address.
pub(crate) fn addresses(addresses: &[String]) -> Option<Vec<IpAddr>> {
    addresses
        .iter()
        .map(|address| address.parse().ok())
        .collect()
}

/// The redirect policy `name` names.
pub(crate) fn redirect(name: &str) -> Option<twinr::RedirectPolicy> {
    Some(match name {
        "follow" => twinr::RedirectPolicy::Follow,
        "same-origin" => twinr::RedirectPolicy::SameOrigin,
        "manual" => twinr::RedirectPolicy::Manual,
        _ => return None,
    })
}

/// `builder` following the redirects `policy` names (`follow`, `same-origin` or `manual`) and
/// dropping each of `sensitive` on a redirect to another origin, or `None` for a policy twinr
/// does not know.
pub(crate) fn redirected(
    mut builder: twinr::SessionBuilder,
    policy: Option<&str>,
    sensitive: &[String],
) -> Option<twinr::SessionBuilder> {
    if let Some(policy) = policy {
        builder = builder.redirect_policy(redirect(policy)?);
    }
    for name in sensitive {
        builder = builder.sensitive_header(name);
    }
    Some(builder)
}

/// `request` asking in `locale` and held in `lane` where given, in place of the session's.
pub(crate) fn settled(
    mut request: twinr::RequestBuilder,
    locale: Option<String>,
    lane: Option<String>,
) -> twinr::RequestBuilder {
    if let Some(tag) = locale {
        request = request.locale(tag);
    }
    if let Some(lane) = lane {
        request = request.lane(lane);
    }
    request
}

/// `builder` holding its requests to `limiter` in `lane` (`""` when left out), or `None` when a
/// lane was given without a limiter.
pub(crate) fn limited(
    builder: twinr::SessionBuilder,
    limiter: Option<&twinr::Limiter>,
    lane: Option<String>,
) -> Option<twinr::SessionBuilder> {
    match (limiter, lane) {
        (Some(limiter), lane) => Some(builder.limiter(limiter, lane.unwrap_or_default())),
        (None, Some(_)) => None,
        (None, None) => Some(builder),
    }
}
