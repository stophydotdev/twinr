use std::sync::Arc;
use std::time::{Duration, SystemTime};

use bytes::Bytes;
use tokio::time::Instant;
use twinr_h2::Field;
use url::Url;

use crate::budget::Charged;
use crate::cache::{Cache, CacheMode, Cached, Lookup, Partition, Placed, Storing};
use crate::cookies::Jar;
use crate::error::Error;
use crate::limiter::{Limiter, Slot};
use crate::network::Track;
use crate::proxy::Proxy;
use crate::redirect::{Redirects, ReferrerPolicy};
use crate::request::OnHead;
use crate::response::{Answer, ResponseStream, StreamLimits};
use crate::retry::{Progress, Resend, Retries, idempotent};
use crate::session::{Inner, Reshaped};
use crate::subresource::{Sent, Subresource};
use crate::upload::Upload;
use changed::{Changed, going};
pub(crate) use initiated::Frame;
use initiated::Navigation;
use preflight::headed;
use run::head;
pub(crate) use run::page;

#[derive(Clone, Debug)]
pub(crate) struct Hop {
    pub(crate) method: String,
    pub(crate) url: Url,
    pub(crate) headers: Vec<Field>,
    pub(crate) body: Bytes,
    pub(crate) upload: Option<Upload>,
}

/// The fields a hop sends, whether its client hints go out late because `critical-ch`
/// restarted the navigation, how a page sends it when one does or its frame when that navigates,
/// whether it goes without credentials, and the proxy it goes through.
pub(crate) struct Outgoing<'a> {
    pub(crate) fields: Vec<Field>,
    pub(crate) hints_late: bool,
    pub(crate) page: Option<Sent<'a>>,
    pub(crate) framed: Option<Framed>,
    pub(crate) private: bool,
    /// How much body an HTTP/2 connection buffers; without it the body is streamed.
    pub(crate) max_body: Option<usize>,
    pub(crate) proxy: Option<&'a Arc<Proxy>>,
    pub(crate) charged: Option<&'a Charged>,
    /// What the cache adds to `fields`.
    pub(crate) placed: Placed,
    pub(crate) progress: &'a mut Progress,
    pub(crate) track: &'a Track,
    pub(crate) reshaped: Option<&'a Reshaped>,
}

/// What sets a frame's navigation apart: whether the page above loads it, so no user gesture did,
/// and the headers a third party's adds.
pub(crate) struct Framed {
    pub(crate) loaded: bool,
    pub(crate) added: Vec<Field>,
}

/// How one request is sent: the jar its cookies come from and go to, the proxy it goes through,
/// the limiter that holds it, which redirects it follows rather than answers with, how long
/// each try waits for its response head, how large its body may be, and who hears each head. It is
/// a navigation unless it is a `subresource`, and a whole page's unless it is a `frame`'s.
pub(crate) struct Sending<'a> {
    pub(crate) subresource: Option<&'a Subresource>,
    pub(crate) frame: Option<&'a Frame>,
    pub(crate) jar: &'a Jar,
    pub(crate) proxy: Option<&'a Arc<Proxy>>,
    pub(crate) limiter: Option<&'a (Limiter, String)>,
    pub(crate) redirects: Redirects<'a>,
    pub(crate) referrer_policy: Option<ReferrerPolicy>,
    pub(crate) header_timeout: Option<Duration>,
    pub(crate) max_body: usize,
    pub(crate) body_idle: Duration,
    pub(crate) on_head: Option<&'a OnHead>,
    pub(crate) cache: Option<&'a Arc<Cache>>,
    pub(crate) cache_mode: CacheMode,
    pub(crate) partition: Option<&'a Partition>,
    pub(crate) track: &'a Track,
}

/// A request on its way: the hop it is at, and what its redirects and retries did so far.
pub(crate) struct Following<'a> {
    inner: &'a Inner,
    sending: Sending<'a>,
    deadline: Option<Instant>,
    navigation: Navigation<'a>,
    /// What the page asked for.
    hop: Hop,
    /// What goes out for it, when a caller changed it.
    changed: Option<Box<Changed>>,
    first: Option<Hop>,
    followed: usize,
    via: Option<String>,
    retries: Retries,
    asked: bool,
}

/// A head kept, its body still to read, and the hop it redirects to.
struct Headed {
    next: Option<Hop>,
    answer: Answer,
    charged: Option<Charged>,
    slot: Slot,
    progress: Progress,
    cached: Option<Cached>,
    storing: Option<Storing>,
}

impl<'a> Following<'a> {
    pub(crate) fn start(
        inner: &'a Inner,
        mut hop: Hop,
        sending: Sending<'a>,
        deadline: Option<Instant>,
    ) -> Result<Self, Error> {
        Ok(Self {
            navigation: Navigation::start(inner, &mut hop, &sending)?,
            retries: Retries::new(inner.limits.retries, deadline),
            inner,
            sending,
            deadline,
            hop,
            changed: None,
            first: None,
            followed: 0,
            via: None,
            asked: false,
        })
    }

    /// The final response, its body left to the caller.
    pub(crate) async fn stream(mut self, max_body: Option<usize>) -> Result<ResponseStream, Error> {
        let mut headed = head(&mut self, true).await?;
        let status = headed.answer.status;
        headed.slot.headed(status, &headed.answer.headers);
        let sent = going(self.changed.as_deref(), &self.hop);
        self.retries.answered(&sent.url, &headed.progress, status);
        let limits = StreamLimits {
            whole: max_body,
            part: self.sending.max_body,
            idle: self.sending.body_idle,
        };
        let held = (headed.charged, headed.slot, headed.storing);
        let mut stream = ResponseStream::new(self.hop.url, headed.answer, limits, held)?;
        stream.attempts = self.retries.attempts;
        stream.cached = headed.cached;
        if let Some(page) = &self.navigation.page {
            page.show_stream(&mut stream);
        }
        Ok(stream)
    }

    /// Goes on to the `next` hop a redirect asks for.
    async fn redirect(&mut self, headed: Headed, next: Hop) -> Result<(), Error> {
        if let Some(storing) = headed.storing {
            storing.redirect();
        }
        let status = headed.answer.status;
        let sent = going(self.changed.as_deref(), &self.hop);
        self.retries.answered(&sent.url, &headed.progress, status);
        let via = sent.url.origin().ascii_serialization();
        if self.followed == self.inner.limits.max_redirects {
            return Err(Error::TooManyRedirects(self.followed));
        }
        self.followed += 1;
        self.navigation
            .redirected(headed.answer, self.deadline)
            .await;
        self.asked = false;
        self.changed = None;
        self.via = Some(via);
        let left = std::mem::replace(&mut self.hop, next);
        self.first.get_or_insert(left);
        self.navigation.refer(&mut self.hop);
        Ok(())
    }

    /// Starts again from the first hop, for the client hints an answer calls `critical`.
    fn restart(&mut self, critical: Vec<String>, progress: &Progress, status: u16) {
        let sent = going(self.changed.as_deref(), &self.hop);
        self.retries.answered(&sent.url, progress, status);
        self.changed = None;
        self.retries.resent(Resend::CriticalCh(critical));
        if let Some(first) = self.first.take() {
            self.hop = first;
        }
        self.asked = false;
        self.via = None;
    }

    /// Sends the hop once and keeps what its answer sets; `None` when it is to be sent again,
    /// after an error that is safe to retry or for the client hints the answer calls critical.
    async fn send(&mut self, streamed: bool) -> Result<Option<Headed>, Error> {
        if let Some(kept) = self.kept().await? {
            return Ok(Some(kept));
        }
        let (inner, sending) = (self.inner, &self.sending);
        let instead = self.changed.as_deref();
        let hop = going(instead, &self.hop);
        let mut progress = Progress::start();
        let mut slot = Slot::take(sending.limiter, &hop.url, self.deadline).await?;
        let charged = inner.reserve_body().map(Charged::new);
        let fields = self.navigation.fields(inner, sending.jar, (hop, &self.hop));
        let given = sending.cache.map_or_else(Vec::new, |_| fields.clone());
        let cacheable = instead.is_none_or(Changed::cacheable);
        let lookup = cacheable.then(|| sending.look_up(inner, hop, &given));
        let lookup = lookup.flatten();
        let validators = lookup.as_ref().map(Lookup::validators);
        let page = self.navigation.page.as_ref();
        let outgoing = Outgoing {
            fields,
            hints_late: !self.navigation.restarted.is_empty(),
            page: (sending.subresource).and_then(|sent| sent.sent_by(&inner.persona)),
            framed: self.navigation.framed(inner, &hop.url),
            private: page.is_some_and(|page| !page.credentialed()),
            max_body: (!streamed).then_some(sending.max_body),
            proxy: sending.proxy,
            charged: charged.as_ref(),
            placed: Placed::new(sending.cache_mode, validators.unwrap_or_default()),
            progress: &mut progress,
            track: sending.track,
            reshaped: instead.map(|to| &to.reshaped),
        };
        let sent = SystemTime::now();
        let exchange = inner.exchange(hop, outgoing, &mut slot.sent);
        let mut exchanged = match headed(sending.header_timeout, exchange).await {
            Ok(exchanged) => exchanged,
            Err(Error::PrivateAddress { host, .. }) => {
                let via = self.via.take();
                return Err(Error::PrivateAddress { host, via });
            }
            Err(error) => {
                drop(charged);
                drop(slot);
                self.retries.after_error(hop, &progress, error).await?;
                return Ok(None);
            }
        };
        progress.headed(slot.sent);
        let (mut cached, mut storing) = (None, None);
        if let Some(lookup) = lookup {
            let asked = (&sending.asked(inner, &given), sent);
            let answered = lookup.answered(exchanged.response, asked, self.deadline);
            (exchanged.response, cached, storing) = answered.await;
        }
        sending.invalidate(hop, exchanged.response.status);
        let (status, headers) = (exchanged.response.status, &exchanged.response.headers);
        slot.answered(status, headers);
        self.navigation
            .remember(inner, sending.jar, (&hop.url, headers));
        let track = sending.track;
        track.answered(&hop.url, &progress, (status, headers, cached));
        sending.hear(status, headers)?;
        self.navigation.check((&self.hop.url, status, headers))?;
        let next = self.next(status, headers)?;
        let method = &self.first.as_ref().unwrap_or(&self.hop).method;
        let replayable = next.is_none() && idempotent(method);
        let critical = replayable.then(|| self.navigation.restarts(inner, hop, &exchanged));
        if let Some(critical) = critical.flatten() {
            self.restart(critical, &progress, status);
            return Ok(None);
        }
        Ok(Some(Headed {
            next,
            answer: exchanged.response,
            charged,
            slot,
            progress,
            cached,
            storing,
        }))
    }
}

mod cached;
mod changed;
mod hooked;
mod initiated;
mod page;
mod preflight;
mod run;
