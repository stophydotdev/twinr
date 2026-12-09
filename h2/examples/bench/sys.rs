//! CPU time and RSS from `/proc`, and percentiles.

use crate::BoxError;

/// Linux reports process CPU time in `USER_HZ` ticks, which is 100 per second on x86-64 and
/// arm64.
const MICROS_PER_TICK: u32 = 10_000;

/// CPU time used so far by this process and by the server process, in ticks.
#[derive(Clone, Copy)]
pub(crate) struct Cpu {
    client: u32,
    server: u32,
}

/// CPU time used between two [`Cpu`] readings.
pub(crate) struct CpuUsed {
    pub(crate) client_micros: f64,
    pub(crate) server_micros: f64,
}

impl Cpu {
    pub(crate) fn now(server_pid: u32) -> Result<Self, BoxError> {
        Ok(Self {
            client: ticks("/proc/self/stat")?,
            server: ticks(&format!("/proc/{server_pid}/stat"))?,
        })
    }

    pub(crate) fn since(self, before: Self) -> CpuUsed {
        let micros = |now: u32, then: u32| f64::from(now - then) * f64::from(MICROS_PER_TICK);
        CpuUsed {
            client_micros: micros(self.client, before.client),
            server_micros: micros(self.server, before.server),
        }
    }
}

fn ticks(path: &str) -> Result<u32, BoxError> {
    let stat = std::fs::read_to_string(path)?;
    let (_, after_name) = stat.rsplit_once(')').ok_or("unreadable stat")?;
    let mut fields = after_name.split_whitespace().skip(11);
    let mut next = || -> Result<u32, BoxError> { Ok(fields.next().ok_or("short stat")?.parse()?) };
    Ok(next()? + next()?)
}

/// This process's resident set size in KiB.
pub(crate) fn rss_kib() -> Result<u64, BoxError> {
    let status = std::fs::read_to_string("/proc/self/status")?;
    let line = status
        .lines()
        .find_map(|line| line.strip_prefix("VmRSS:"))
        .ok_or("no VmRSS")?;
    Ok(line.trim().trim_end_matches("kB").trim().parse()?)
}

/// The `pct`th percentile of sorted samples, or zero when there are none.
pub(crate) fn percentile(sorted: &[u32], pct: usize) -> u32 {
    let index = (sorted.len() * pct / 100).min(sorted.len().saturating_sub(1));
    sorted.get(index).copied().unwrap_or(0)
}

/// The median and range of samples, as `median [min-max]`.
pub(crate) fn spread(samples: &mut [f64]) -> String {
    samples.sort_by(f64::total_cmp);
    let median = samples.get(samples.len() / 2).copied().unwrap_or(0.0);
    let min = samples.first().copied().unwrap_or(0.0);
    let max = samples.last().copied().unwrap_or(0.0);
    let digits = if median >= 100.0 { 0 } else { 2 };
    format!("{median:.digits$} [{min:.digits$}-{max:.digits$}]")
}
