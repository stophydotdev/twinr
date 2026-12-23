use std::time::Duration;

use crate::BoxError;

/// Linux counts process CPU time in `USER_HZ` ticks, 100 per second on x86-64 and arm64.
const TICKS_PER_SECOND: f64 = 100.0;

/// User and system CPU time of every thread in this process so far.
pub(crate) fn cpu_seconds() -> Result<f64, BoxError> {
    let stat = std::fs::read_to_string("/proc/self/stat")?;
    let (_, after_name) = stat.rsplit_once(')').ok_or("unreadable stat")?;
    let mut fields = after_name.split_whitespace().skip(11);
    let mut ticks = || -> Result<f64, BoxError> { Ok(fields.next().ok_or("short stat")?.parse()?) };
    Ok((ticks()? + ticks()?) / TICKS_PER_SECOND)
}

/// The resident set size of this process now.
pub(crate) fn rss_kib() -> Result<u64, BoxError> {
    let status = std::fs::read_to_string("/proc/self/status")?;
    let line = status.lines().find_map(|line| line.strip_prefix("VmRSS:"));
    let kib = line.ok_or("no VmRSS")?.trim().trim_end_matches("kB").trim();
    Ok(kib.parse()?)
}

/// What a set of workers saw: the latency of every good response, and how many failed.
#[derive(Default)]
pub(crate) struct Tally {
    pub(crate) latencies: Vec<Duration>,
    pub(crate) errors: u64,
}

impl Tally {
    pub(crate) fn merge(&mut self, other: Self) {
        self.latencies.extend(other.latencies);
        self.errors += other.errors;
    }

    /// The JSON line `bench/run.py` reads for one measured phase.
    pub(crate) fn summary(mut self, elapsed: Duration, cpu: f64) -> String {
        self.latencies.sort_unstable();
        let millis = |share| percentile(&self.latencies, share).as_secs_f64() * 1e3;
        format!(
            "{{\"requests\": {}, \"errors\": {}, \"seconds\": {:.6}, \"cpu_seconds\": {cpu:.3}, \"p50_ms\": {:.4}, \"p99_ms\": {:.4}}}",
            self.latencies.len(),
            self.errors,
            elapsed.as_secs_f64(),
            millis(50),
            millis(99),
        )
    }
}

/// The nearest-rank percentile of sorted samples.
fn percentile(sorted: &[Duration], share: usize) -> Duration {
    let rank = (sorted.len() * share).div_ceil(100);
    sorted
        .get(rank.saturating_sub(1))
        .copied()
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::percentile;

    #[test]
    fn nearest_rank_percentiles() {
        let samples: Vec<Duration> = (1..=200).map(Duration::from_millis).collect();
        assert_eq!(percentile(&samples, 50), Duration::from_millis(100));
        assert_eq!(percentile(&samples, 99), Duration::from_millis(198));
        assert_eq!(percentile(&[], 99), Duration::ZERO);
    }
}
