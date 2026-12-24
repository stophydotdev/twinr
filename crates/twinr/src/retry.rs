use std::hash::{BuildHasher, RandomState};
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use tokio::time::Instant;
use url::Url;

use crate::error::Error;
use crate::http1::Http1Error;
use crate::navigation::Hop;
use crate::response::Response;
use crate::upload::Upload;
use crate::verdict::{self, Verdict};

/// Statuses a gateway answers when the origin behind it failed: the next try may reach a
/// healthy one.
const GATEWAY: [u16; 6] = [502, 503, 504, 521, 522, 524];
const FIRST_BACKOFF: Duration = Duration::from_secs(1);
const JITTER_MILLIS: u64 = 100;

/// The HTTP protocol of the connection selected for an attempt.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Protocol {
    /// HTTP/1.1.
    Http1,
    /// HTTP/2.
    H2,
}

pub(crate) struct Progress {
    started: Instant,
    pub(crate) connection: Option<(Protocol, bool)>,
    time_to_headers: Option<Duration>,
    pub(crate) encoded_body_len: Option<usize>,
    timing: Timing,
}

impl Progress {
    pub(crate) fn start() -> Self {
        Self {
            started: Instant::now(),
            connection: None,
            time_to_headers: None,
            encoded_body_len: None,
            timing: Timing::default(),
        }
    }

    pub(crate) fn headed(&mut self, sent: Option<Instant>) {
        self.time_to_headers = Some(self.started.elapsed());
        self.timing.sent = sent.map(|sent| sent.saturating_duration_since(self.started));
    }

    pub(crate) fn attempt(&self, url: &Url, result: Result<u16, Arc<Error>>) -> Attempt {
        Attempt {
            url: url.clone(),
            result,
            elapsed: self.started.elapsed(),
            protocol: self.connection.map(|(protocol, _)| protocol),
            connection_reused: self.connection.map(|(_, reused)| reused),
            time_to_headers: self.time_to_headers,
            encoded_body_len: self.encoded_body_len,
            timing: self.timing,
            resent: None,
        }
    }
}

/// One try at sending a request, in the order [`Response::attempts`] lists them.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct Attempt {
    /// The URL tried: the request's, or a redirect's.
    pub url: Url,
    /// The status that came back, or why no response did.
    pub result: Result<u16, Arc<Error>>,
    /// From waiting for a limiter slot to the response read, or the failure.
    pub elapsed: Duration,
    /// The selected connection's protocol, or `None` if no connection was acquired.
    pub protocol: Option<Protocol>,
    /// Whether the pool supplied an existing connection, or `None` if none was acquired.
    pub connection_reused: Option<bool>,
    /// From the same start as `elapsed` until the response head, or `None` without a head.
    pub time_to_headers: Option<Duration>,
    /// Body bytes consumed before content decoding, excluding HTTP framing and TLS overhead.
    /// `None` for an unread body, `Some(0)` for an empty body read to completion or one from the
    /// session's cache.
    pub encoded_body_len: Option<usize>,
    /// How long each step before the response took.
    pub timing: Timing,
    /// Why this try was sent again without spending a retry.
    pub resent: Option<Resend>,
}

/// Why a try was sent again as Chrome sends it again. Such a try spends none of
/// [`SessionBuilder::retries`](crate::SessionBuilder::retries), only time from the request
/// timeout.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Resend {
    /// The response's `critical-ch` named these client hints, which its `accept-ch` asks for, the
    /// persona has values for and the request lacked, so the navigation started again from its
    /// first request.
    CriticalCh(Vec<String>),
    /// A pooled connection failed before any byte of the response, as one the server or proxy
    /// closed while it sat idle does, or refused the stream, so a `GET`, `HEAD` or `OPTIONS` went
    /// out once more on another, as Chrome's `ShouldResendRequest` sends it; at most once per
    /// send.
    StaleConnection,
}

/// The tries one [`send`](crate::RequestBuilder::send) has made and may still make.
pub(crate) struct Retries {
    left: u32,
    backoffs: u32,
    resent_stale: bool,
    deadline: Option<Instant>,
    pub(crate) attempts: Vec<Attempt>,
}

impl Retries {
    pub(crate) const fn new(left: u32, deadline: Option<Instant>) -> Self {
        Self {
            left,
            backoffs: 0,
            resent_stale: false,
            deadline,
            attempts: Vec::new(),
        }
    }

    /// Records a try that got `status`.
    pub(crate) fn answered(&mut self, url: &Url, progress: &Progress, status: u16) {
        self.record(url, progress, Ok(status));
    }

    /// Marks the last try recorded as sent again for `why`, which spends no retry.
    pub(crate) fn resent(&mut self, why: Resend) {
        if let Some(attempt) = self.attempts.last_mut() {
            attempt.resent = Some(why);
        }
    }

    /// Records a try at `hop` that failed with `error` and waits to send it again, or gives
    /// `error` back when it is not safe to send again or no try is left. The first time a
    /// pooled connection fails it is sent again at once without spending a try.
    pub(crate) async fn after_error(
        &mut self,
        hop: &Hop,
        progress: &Progress,
        error: Error,
    ) -> Result<(), Error> {
        if hop.upload.as_ref().is_some_and(Upload::is_spent) {
            return Err(error);
        }
        let undialed = matches!(
            error,
            Error::Io(_)
                | Error::ResolverUnavailable { .. }
                | Error::ConnectTimeout { .. }
                | Error::ProxyFailed(_)
        );
        let refused = matches!(error, Error::H2(twinr_h2::Error::Refused));
        let lost = matches!(
            error,
            Error::H2(
                twinr_h2::Error::Closed | twinr_h2::Error::Io(_) | twinr_h2::Error::GoAway(_)
            ) | Error::H1(Http1Error::Lost(_))
        );
        let wait = if undialed {
            self.backoff()
        } else {
            Duration::ZERO
        };
        let safe = undialed || refused || lost && idempotent(&hop.method);
        let pooled = progress.connection.is_some_and(|(_, reused)| reused);
        let unanswered = matches!(error, Error::H1(Http1Error::Lost(_))) || refused;
        if pooled
            && unanswered
            && idempotent(&hop.method)
            && !std::mem::replace(&mut self.resent_stale, true)
        {
            self.record(&hop.url, progress, Err(Arc::new(error)));
            self.resent(Resend::StaleConnection);
            return Ok(());
        }
        if !safe || !self.may_wait(wait) {
            return Err(error);
        }
        self.record(&hop.url, progress, Err(Arc::new(error)));
        self.again(wait).await;
        Ok(())
    }

    /// Records a try at `hop` that read `page`. Returns `page`, with every try listed, when it
    /// is the answer; waits and returns `None` when a gateway failed and the method is safe to
    /// send again.
    pub(crate) async fn after_page(
        &mut self,
        hop: &Hop,
        progress: &Progress,
        mut page: Response,
    ) -> Option<Response> {
        self.answered(&hop.url, progress, page.status);
        if let Some(wait) = self.gateway_wait(hop, &page) {
            drop(page);
            self.again(wait).await;
            return None;
        }
        page.attempts = std::mem::take(&mut self.attempts);
        Some(page)
    }

    fn gateway_wait(&self, hop: &Hop, page: &Response) -> Option<Duration> {
        let gateway = GATEWAY.contains(&page.status);
        let spent = hop.upload.as_ref().is_some_and(Upload::is_spent);
        if !gateway || spent || self.left == 0 || !idempotent(&hop.method) {
            return None;
        }
        if page.verdict() != Verdict::Ok {
            return None;
        }
        let asked = page.header("retry-after");
        let asked = asked.and_then(|value| verdict::retry_after(value, SystemTime::now()));
        let wait = self.backoff().max(asked.unwrap_or_default());
        self.may_wait(wait).then_some(wait)
    }

    fn may_wait(&self, wait: Duration) -> bool {
        let fits = self.deadline.is_none_or(|deadline| {
            let left = deadline.checked_duration_since(Instant::now());
            left.is_some_and(|left| wait < left)
        });
        self.left > 0 && fits
    }

    async fn again(&mut self, wait: Duration) {
        self.left -= 1;
        if !wait.is_zero() {
            self.backoffs += 1;
            tokio::time::sleep(wait).await;
        }
    }

    /// got's backoff: 1 s, then 2 s, doubling, each give or take 100 ms.
    fn backoff(&self) -> Duration {
        let doubled = FIRST_BACKOFF.saturating_mul(1 << self.backoffs.min(16));
        let jitter = RandomState::new().hash_one(self.left) % (2 * JITTER_MILLIS + 1);
        doubled.saturating_sub(Duration::from_millis(JITTER_MILLIS)) + Duration::from_millis(jitter)
    }

    fn record(&mut self, url: &Url, progress: &Progress, result: Result<u16, Arc<Error>>) {
        if self.attempts.is_empty() {
            self.attempts.reserve_exact(1);
        }
        self.attempts.push(progress.attempt(url, result));
    }
}

/// Methods safe to repeat. `PUT` and `DELETE` are idempotent by the standard, but a server need
/// not honour it, so they are not repeated.
pub(crate) fn idempotent(method: &str) -> bool {
    matches!(method, "GET" | "HEAD" | "OPTIONS")
}

mod timing;
pub(crate) use timing::Step;
pub use timing::{Span, Timing};

#[cfg(test)]
mod tests;
