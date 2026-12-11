#![expect(
    clippy::too_many_arguments,
    reason = "PyO3's fastcall wrappers take five arguments"
)]

use pyo3::prelude::*;
use tokio::time::Instant;

/// Learns how many requests each site takes at once and holds requests to it; sessions share
/// one through their `limiter` argument.
#[pyclass(module = "twinr", frozen)]
pub(crate) struct Limiter {
    pub(crate) inner: twinr::Limiter,
}

/// One site and lane as a [`Limiter`] sees it; times are in seconds.
#[pyclass(module = "twinr", frozen, get_all)]
pub(crate) struct LimitSnapshot {
    limit: usize,
    in_flight: usize,
    baseline: Option<f64>,
    paused_for: Option<f64>,
    since_backoff: Option<f64>,
}

#[pymethods]
impl Limiter {
    #[new]
    #[pyo3(signature = (*, max = None))]
    fn new(max: Option<usize>) -> Self {
        let inner = max.map_or_else(twinr::Limiter::new, twinr::Limiter::with_max);
        Self { inner }
    }

    #[pyo3(signature = (host, lane = ""))]
    fn snapshot(&self, host: &str, lane: &str) -> Option<LimitSnapshot> {
        let seen = self.inner.snapshot(host, lane)?;
        let now = Instant::now();
        Some(LimitSnapshot {
            limit: seen.limit,
            in_flight: seen.in_flight,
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
