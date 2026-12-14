use std::collections::BTreeMap;
use std::time::Duration;

pub type BoxError = Box<dyn std::error::Error + Send + Sync>;

/// Linux counts process CPU time in `USER_HZ` ticks, 100 per second on x86-64 and arm64.
const TICKS_PER_SECOND: f64 = 100.0;

/// User and system CPU time of every thread in this process so far.
pub fn cpu_seconds() -> Result<f64, BoxError> {
    let stat = std::fs::read_to_string("/proc/self/stat")?;
    let (_, after_name) = stat.rsplit_once(')').ok_or("unreadable stat")?;
    let mut fields = after_name.split_whitespace().skip(11);
    let mut ticks = || -> Result<f64, BoxError> { Ok(fields.next().ok_or("short stat")?.parse()?) };
    Ok((ticks()? + ticks()?) / TICKS_PER_SECOND)
}

/// A `/proc/self/status` field in KiB, such as `VmRSS` or `VmHWM`.
pub fn status_kib(field: &str) -> Result<u64, BoxError> {
    let status = std::fs::read_to_string("/proc/self/status")?;
    let line = status.lines().find_map(|line| line.strip_prefix(field)?.strip_prefix(':'));
    let kib = line.ok_or("no such field")?.trim().trim_end_matches("kB").trim();
    Ok(kib.parse()?)
}

/// What the workers saw: each good response's latency and each failure by kind.
#[derive(Default)]
pub struct Tally {
    pub latencies: Vec<Duration>,
    pub errors: BTreeMap<String, u64>,
}

impl Tally {
    pub fn merge(&mut self, other: Self) {
        self.latencies.extend(other.latencies);
        for (kind, count) in other.errors {
            *self.errors.entry(kind).or_default() += count;
        }
    }

    pub fn failed(&mut self, kind: String) {
        *self.errors.entry(kind).or_default() += 1;
    }

    /// One JSON line: counts, rate, CPU per request, latency and memory.
    pub fn summary(mut self, label: &str, elapsed: Duration, cpu: f64, rss: (u64, u64)) -> String {
        self.latencies.sort_unstable();
        let millis = |share| percentile(&self.latencies, share).as_secs_f64() * 1e3;
        let done = self.latencies.len();
        let errors: u64 = self.errors.values().sum();
        let tried = (done as f64 + errors as f64).max(1.0);
        let kinds: Vec<String> = self.errors.iter().map(|(kind, count)| format!("\"{kind}\": {count}")).collect();
        format!(
            "{{\"client\": \"{label}\", \"requests\": {done}, \"errors\": {errors}, \"error_kinds\": {{{}}}, \"seconds\": {:.3}, \"rps\": {:.1}, \"cpu_seconds\": {cpu:.3}, \"cpu_us_per_request\": {:.1}, \"p50_ms\": {:.2}, \"p99_ms\": {:.2}, \"rss_peak_mib\": {:.1}, \"rss_end_mib\": {:.1}}}",
            kinds.join(", "),
            elapsed.as_secs_f64(),
            done as f64 / elapsed.as_secs_f64(),
            cpu * 1e6 / tried,
            millis(50),
            millis(99),
            rss.0 as f64 / 1024.0,
            rss.1 as f64 / 1024.0,
        )
    }
}

fn percentile(sorted: &[Duration], share: usize) -> Duration {
    let rank = (sorted.len() * share).div_ceil(100);
    sorted.get(rank.saturating_sub(1)).copied().unwrap_or_default()
}

/// Samples `VmRSS` every 50 ms until dropped, keeping the highest.
pub fn watch_rss() -> std::sync::Arc<std::sync::atomic::AtomicU64> {
    let peak = std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0));
    let seen = std::sync::Arc::clone(&peak);
    tokio::spawn(async move {
        loop {
            let now = status_kib("VmRSS").unwrap_or_default();
            seen.fetch_max(now, std::sync::atomic::Ordering::Relaxed);
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    });
    peak
}
