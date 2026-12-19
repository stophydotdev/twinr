use std::net::IpAddr;
use std::time::Duration;

/// The longest duration a setting takes, about 136 years: any longer could not be added to a
/// monotonic clock reading, and a request would get no deadline at all.
const MAX_SECONDS: f64 = 4_294_967_295.0;

pub(crate) fn duration(seconds: f64) -> Option<Duration> {
    Some(seconds)
        .filter(|seconds| *seconds <= MAX_SECONDS)
        .and_then(|seconds| Duration::try_from_secs_f64(seconds).ok())
}

pub(crate) fn addresses(addresses: &[String]) -> Option<Vec<IpAddr>> {
    addresses
        .iter()
        .map(|address| address.parse().ok())
        .collect()
}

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
