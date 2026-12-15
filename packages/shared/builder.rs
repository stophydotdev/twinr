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
