//! `fleet-twinr <http|https> <proxy port> <cert.pem> <in flight> <seconds> <fresh|shared>
//! [budget MiB] [cap MiB]` keeps `in flight` requests going through `fleet-infra`'s proxy for
//! `seconds` and prints one JSON line. `fresh` builds a session per request whose proxy login
//! names a new exit session, as a fleet retrying on a rotating exit does; `shared` spreads the
//! requests over 64 long-lived sessions. With a budget, every session shares a `BodyBudget` of
//! that size and caps each body at `cap`.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use tokio::task::JoinSet;
use twinr::{BodyBudget, Browser, Error, Os, Roots, Session};

use bytes as _;
use h2 as _;
use http as _;
use rcgen as _;
use rustls as _;
use tokio_rustls as _;

#[path = "measure.rs"]
mod measure;

use measure::{BoxError, Tally, cpu_seconds, status_kib, watch_rss};

const SHARED_SESSIONS: usize = 64;

struct Plan {
    url: String,
    proxy_port: u16,
    roots: Roots,
    fresh: bool,
    budget: Option<(BodyBudget, usize)>,
    shared: Vec<Session>,
    next: AtomicU64,
    until: Instant,
}

impl Plan {
    fn session(&self) -> Result<Session, Error> {
        let at = self.next.fetch_add(1, Ordering::Relaxed);
        if !self.fresh {
            let index = usize::try_from(at).unwrap_or_default() % self.shared.len().max(1);
            if let Some(session) = self.shared.get(index) {
                return Ok(session.clone());
            }
        }
        build(self, at)
    }
}

fn build(plan: &Plan, at: u64) -> Result<Session, Error> {
    let login = format!("http://acct-session-{at}:pw@127.0.0.1:{}", plan.proxy_port);
    let builder = Session::builder().browser(Browser::Chrome).os(Os::Linux);
    let builder = builder.roots(plan.roots.clone()).proxy(login);
    let builder = match &plan.budget {
        Some((budget, cap)) => builder.body_budget(budget).max_body_size(*cap),
        None => builder,
    };
    builder.build()
}

fn kind(error: &Error) -> String {
    let named = format!("{error:?}");
    let end = named.find(['(', ' ', '{']).unwrap_or(named.len());
    named.get(..end).unwrap_or_default().to_owned()
}

async fn worker(plan: Arc<Plan>) -> Tally {
    let mut tally = Tally::default();
    while Instant::now() < plan.until {
        let started = Instant::now();
        let read = match plan.session() {
            Ok(session) => session.get(&plan.url).send().await,
            Err(error) => Err(error),
        };
        match read {
            Ok(page) if page.status == 200 && !page.body.is_empty() => tally.latencies.push(started.elapsed()),
            Ok(page) => tally.failed(format!("status-{}", page.status)),
            Err(error) => tally.failed(kind(&error)),
        }
    }
    tally
}

fn main() -> Result<(), BoxError> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let runtime = tokio::runtime::Builder::new_multi_thread().enable_all().build()?;
    runtime.block_on(run(&args))
}

async fn run(args: &[String]) -> Result<(), BoxError> {
    let [scheme, proxy, cert, in_flight, seconds, mode, rest @ ..] = args else {
        return Err("usage: fleet-twinr <http|https> <proxy port> <cert.pem> <in flight> <seconds> <fresh|shared> [budget MiB] [cap MiB]".into());
    };
    let mib = |text: Option<&String>| -> Result<Option<usize>, BoxError> {
        Ok(text.map(|text| text.parse::<usize>()).transpose()?.map(|mib| mib << 20))
    };
    let budget = match (mib(rest.first())?, mib(rest.get(1))?) {
        (Some(bytes), cap) => Some((BodyBudget::new(bytes), cap.unwrap_or(20 << 20))),
        (None, _) => None,
    };
    let mut plan = Plan {
        url: format!("{scheme}://1.1.1.1/"),
        proxy_port: proxy.parse()?,
        roots: Roots::Pem(std::fs::read(cert)?),
        fresh: mode == "fresh",
        budget,
        shared: Vec::new(),
        next: AtomicU64::new(0),
        until: Instant::now(),
    };
    if !plan.fresh {
        plan.shared = (0..SHARED_SESSIONS).map(|at| build(&plan, at as u64)).collect::<Result<_, _>>()?;
    }
    let (in_flight, seconds): (usize, f64) = (in_flight.parse()?, seconds.parse()?);
    let peak = watch_rss();
    let (cpu, started) = (cpu_seconds()?, Instant::now());
    plan.until = started + Duration::from_secs_f64(seconds);
    let plan = Arc::new(plan);
    let mut workers = JoinSet::new();
    for _ in 0..in_flight {
        workers.spawn(worker(Arc::clone(&plan)));
    }
    let mut tally = Tally::default();
    while let Some(done) = workers.join_next().await {
        tally.merge(done?);
    }
    let (elapsed, cpu) = (started.elapsed(), cpu_seconds()? - cpu);
    let rss = (peak.load(Ordering::Relaxed).max(status_kib("VmHWM")?), status_kib("VmRSS")?);
    let label = format!("twinr {scheme} {mode} in_flight={in_flight}");
    let line = tally.summary(&label, elapsed, cpu, rss);
    std::io::Write::write_all(&mut std::io::stdout().lock(), format!("{line}\n").as_bytes())?;
    Ok(())
}
