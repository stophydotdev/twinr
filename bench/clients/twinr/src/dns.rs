//! The `resolved` scenario: what the shared [`Resolver`] cache saves a new session whose host
//! needs a DNS lookup.

use std::time::Instant;

use bench_harness::{BoxError, Target};
use twinr::{Resolver, Roots};

use crate::builder;

/// Milliseconds from building a session on `resolver` to its first full response.
async fn first_response(target: &Target, resolver: &Resolver) -> Result<f64, BoxError> {
    let start = Instant::now();
    let session = builder(Roots::Pem(std::fs::read(&target.ca)?)).resolver(resolver);
    let page = session.build()?.get(&target.url).send().await?;
    if page.status != 200 || page.body.len() != target.body_bytes {
        return Err(format!("status {} with {} bytes", page.status, page.body.len()).into());
    }
    Ok(start.elapsed().as_secs_f64() * 1e3)
}

/// The median, the 90th percentile and new sessions per second of `samples`, in milliseconds.
fn summary(mut samples: Vec<f64>) -> String {
    samples.sort_by(f64::total_cmp);
    let rank = |share: usize| {
        samples
            .get(samples.len() * share / 100)
            .copied()
            .unwrap_or_default()
    };
    let total: f64 = samples.iter().sum();
    let count = f64::from(u32::try_from(samples.len()).unwrap_or(u32::MAX));
    format!(
        "{{\"p50_ms\": {:.3}, \"p90_ms\": {:.3}, \"sessions_per_s\": {:.1}}}",
        rank(50),
        rank(90),
        count * 1e3 / total.max(f64::MIN_POSITIVE),
    )
}

/// `rounds` new sessions that each look the host up, as a resolver of their own does, and
/// `rounds` sharing one resolver's cache, alternating, as one JSON line.
pub(crate) async fn resolved(target: &Target, rounds: usize) -> Result<String, BoxError> {
    let shared = Resolver::new();
    first_response(target, &shared).await?;
    let (mut per_session, mut cached) = (Vec::new(), Vec::new());
    for _ in 0..rounds {
        per_session.push(first_response(target, &Resolver::new()).await?);
        cached.push(first_response(target, &shared).await?);
    }
    Ok(format!(
        "{{\"rounds\": {rounds}, \"lookup_per_session\": {}, \"shared_cache\": {}}}",
        summary(per_session),
        summary(cached),
    ))
}
