//! The `hinted` scenario: what a [`HintMemory`] saves a new session on a site that answers with
//! `critical-ch`.

use std::time::Instant;

use bench_harness::{BoxError, Target};
use twinr::{HintMemory, Roots};

use crate::builder;

/// Milliseconds from building a session to its first full response, and the requests it took.
async fn first_response(
    target: &Target,
    memory: Option<&HintMemory>,
) -> Result<(f64, usize), BoxError> {
    let start = Instant::now();
    let mut session = builder(Roots::Pem(std::fs::read(&target.ca)?));
    if let Some(memory) = memory {
        session = session.hint_memory(memory);
    }
    let page = session.build()?.get(&target.url).send().await?;
    if page.status != 200 || page.body.len() != target.body_bytes {
        return Err(format!("status {} with {} bytes", page.status, page.body.len()).into());
    }
    Ok((start.elapsed().as_secs_f64() * 1e3, page.attempts.len()))
}

fn median(mut samples: Vec<f64>) -> f64 {
    samples.sort_by(f64::total_cmp);
    samples.get(samples.len() / 2).copied().unwrap_or_default()
}

/// `rounds` new sessions without a memory and `rounds` sharing one, alternating, as one JSON line
/// of median milliseconds and requests per first response.
pub(crate) async fn hinted(target: &Target, rounds: usize) -> Result<String, BoxError> {
    let memory = HintMemory::new();
    first_response(target, Some(&memory)).await?;
    first_response(target, None).await?;
    let (mut alone, mut shared) = (Vec::new(), Vec::new());
    let (mut alone_requests, mut shared_requests) = (0, 0);
    for _ in 0..rounds {
        let (alone_ms, sent_alone) = first_response(target, None).await?;
        alone.push(alone_ms);
        alone_requests += sent_alone;
        let (shared_ms, sent_shared) = first_response(target, Some(&memory)).await?;
        shared.push(shared_ms);
        shared_requests += sent_shared;
    }
    let per = |requests: usize| {
        f64::from(u32::try_from(requests).unwrap_or(u32::MAX))
            / f64::from(u32::try_from(rounds.max(1)).unwrap_or(u32::MAX))
    };
    Ok(format!(
        "{{\"rounds\": {rounds}, \"alone_ms\": {:.3}, \"alone_requests\": {:.2}, \"shared_ms\": {:.3}, \"shared_requests\": {:.2}}}",
        median(alone),
        per(alone_requests),
        median(shared),
        per(shared_requests),
    ))
}
