use std::time::Duration;

use napi::tokio::time::Instant;

use napi_derive::napi;

/// How a limiter is built.
#[napi(object)]
#[derive(Default)]
pub struct LimiterOptions {
    /// The most requests ever in flight to one site and lane, at least 1; 256 when left out.
    pub max: Option<f64>,
}

/// One site and lane as a limiter sees it. Times are in seconds.
#[napi(object)]
pub struct LimitSnapshot {
    /// How many requests may be in flight.
    pub limit: u32,
    /// How many are in flight now.
    pub in_flight: u32,
    /// The site's unloaded latency, once measured.
    pub baseline: Option<f64>,
    /// How long a `Retry-After` still holds requests back.
    pub paused_for: Option<f64>,
    /// How long ago the limit last halved.
    pub since_backoff: Option<f64>,
}

/// Learns how many requests each site takes at once and holds requests to it. Share one between
/// sessions with the session option `limiter`.
#[napi]
pub struct Limiter {
    pub(crate) inner: twinr::Limiter,
}

#[napi]
#[expect(
    clippy::needless_pass_by_value,
    reason = "napi-rs converts a JavaScript string only into an owned String"
)]
impl Limiter {
    /// A limiter that lets each site and lane grow to `max` requests in flight.
    ///
    /// # Errors
    ///
    /// When `max` is not a whole number.
    #[napi(constructor)]
    pub fn new(options: Option<LimiterOptions>) -> napi::Result<Self> {
        let max = options.unwrap_or_default().max;
        let max = max.map(|max| count("max", max)).transpose()?;
        let inner = max.map_or_else(twinr::Limiter::new, twinr::Limiter::with_max);
        Ok(Self { inner })
    }

    /// The state of `host`'s site in `lane` (`""` when left out), or `null` when the limiter has
    /// not seen it or has forgotten it.
    #[napi]
    #[must_use]
    pub fn snapshot(&self, host: String, lane: Option<String>) -> Option<LimitSnapshot> {
        let seen = self.inner.snapshot(&host, lane.as_deref().unwrap_or(""))?;
        let count = |value: usize| u32::try_from(value).unwrap_or(u32::MAX);
        let now = Instant::now();
        Some(LimitSnapshot {
            limit: count(seen.limit),
            in_flight: count(seen.in_flight),
            baseline: seen.baseline.map(|baseline| baseline.as_secs_f64()),
            paused_for: seen
                .paused_until
                .map(|until| until.saturating_duration_since(now).as_secs_f64()),
            since_backoff: seen
                .last_backoff
                .map(|at| now.saturating_duration_since(at).as_secs_f64()),
        })
    }
}

/// The longest duration a setting takes, about 136 years: any longer could not be added to a
/// monotonic clock reading, and a request would get no deadline at all.
const MAX_SECONDS: f64 = 4_294_967_295.0;

/// `seconds` as a duration, refusing a negative, infinite or not-a-number value and one past
/// [`MAX_SECONDS`].
pub(crate) fn seconds(name: &str, seconds: f64) -> napi::Result<Duration> {
    let duration = Some(seconds)
        .filter(|seconds| *seconds <= MAX_SECONDS)
        .and_then(|seconds| Duration::try_from_secs_f64(seconds).ok());
    duration.ok_or_else(|| invalid(format!("{name} must be a number of seconds, not {seconds}")))
}

/// `value` as a count, refusing anything but a whole number from 0 to 2^53 - 1.
pub(crate) fn count(name: &str, value: f64) -> napi::Result<usize> {
    const MAX_SAFE_INTEGER: f64 = 9_007_199_254_740_991.0;
    let whole = value.fract() == 0.0 && (0.0..=MAX_SAFE_INTEGER).contains(&value);
    let reason = || {
        invalid(format!(
            "{name} must be a whole number from 0 up, not {value}"
        ))
    };
    let digits = whole.then(|| format!("{value:.0}")).ok_or_else(reason)?;
    digits.parse().map_err(|_| reason())
}

fn invalid(reason: String) -> napi::Error {
    napi::Error::new(napi::Status::InvalidArg, reason)
}
