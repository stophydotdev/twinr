use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use tokio::time::Instant;
use twinr_h2::Field;
use url::Url;

use crate::budget::Charged;
use crate::cookies::Jar;
use crate::error::Error;
use crate::limiter::{Limiter, Slot};
use crate::proxy::Proxy;
use crate::redirect::{self, Redirects, ReferrerPolicy};
use crate::request::OnHead;
use crate::response::{Answer, Response};
use crate::retry::{Progress, Resend, Retries, idempotent};
use crate::session::{Exchanged, Inner};
use crate::subresource::Subresource;
use initiated::Navigation;

#[derive(Clone, Debug)]
pub(crate) struct Hop {
    pub(crate) method: String,
    pub(crate) url: Url,
    pub(crate) headers: Vec<Field>,
    pub(crate) body: Bytes,
}

/// The fields a hop sends, whether its client hints go out late because `critical-ch`
/// restarted the navigation, and the proxy it goes through.
pub(crate) struct Outgoing<'a> {
    pub(crate) fields: Vec<Field>,
    pub(crate) hints_late: bool,
    pub(crate) subresource: Option<&'a Subresource>,
    pub(crate) max_body: usize,
    pub(crate) proxy: Option<&'a Arc<Proxy>>,
    pub(crate) charged: Option<&'a Charged>,
    pub(crate) progress: &'a mut Progress,
}

/// How one request is sent: the jar its cookies come from and go to, the proxy it goes through,
/// the limiter that holds it, which redirects it follows rather than answers with, how long
/// each try waits for its response head, how large its body may be, and who hears each head. It is
/// a navigation unless it is a `subresource`.
pub(crate) struct Sending<'a> {
    pub(crate) subresource: Option<&'a Subresource>,
    pub(crate) jar: &'a Jar,
    pub(crate) proxy: Option<&'a Arc<Proxy>>,
    pub(crate) limiter: Option<&'a (Limiter, String)>,
    pub(crate) redirects: Redirects<'a>,
    pub(crate) referrer_policy: Option<ReferrerPolicy>,
    pub(crate) header_timeout: Option<Duration>,
    pub(crate) max_body: usize,
    pub(crate) body_idle: Duration,
    pub(crate) on_head: Option<&'a OnHead>,
}

pub(crate) async fn follow(
    inner: &Inner,
    mut hop: Hop,
    sending: Sending<'_>,
    deadline: Option<Instant>,
) -> Result<Response, Error> {
    let mut navigation = Navigation::start(inner, &mut hop, &sending)?;
    let mut first: Option<Hop> = None;
    let mut followed = 0;
    let mut via = None;
    let mut retries = Retries::new(inner.limits.retries, deadline);
    loop {
        if let Some(sent) = sending.subresource {
            sent.check_target(&hop.url)?;
        }
        let mut progress = Progress::start();
        let mut slot = Slot::take(sending.limiter, &hop.url, deadline).await?;
        let charged = inner.reserve_body().map(Charged::new);
        let outgoing = Outgoing {
            fields: navigation.fields(inner, sending.jar, &hop),
            hints_late: !navigation.restarted.is_empty(),
            subresource: sending.subresource,
            max_body: sending.max_body,
            proxy: sending.proxy,
            charged: charged.as_ref(),
            progress: &mut progress,
        };
        let exchange = inner.exchange(&hop, outgoing, &mut slot.sent);
        let exchanged = match headed(sending.header_timeout, exchange).await {
            Ok(exchanged) => exchanged,
            Err(Error::PrivateAddress { host, .. }) => {
                return Err(Error::PrivateAddress { host, via });
            }
            Err(error) => {
                drop(charged);
                drop(slot);
                retries.after_error(&hop, &progress, error).await?;
                continue;
            }
        };
        progress.headed();
        let (url, status) = (&hop.url, exchanged.response.status);
        let headers = &exchanged.response.headers;
        slot.answered(status, headers);
        navigation.remember(inner, sending.jar, (url, headers));
        if sending
            .on_head
            .is_some_and(|heard| heard(status, headers).is_break())
        {
            return Err(Error::Cancelled { status });
        }
        let next = redirect::next(&hop, status, headers, &sending.redirects)?;
        let replayable = next.is_none() && idempotent(&first.as_ref().unwrap_or(&hop).method);
        let critical = replayable.then(|| navigation.restarts(inner, &hop, &exchanged));
        if let Some(critical) = critical.flatten() {
            retries.answered(url, &progress, status);
            retries.resent(Resend::CriticalCh(critical));
            hop = first.take().unwrap_or(hop);
            via = None;
            continue;
        }
        let response = exchanged.response;
        let Some(next) = next else {
            let (page, encoded_len) = sending.read(&hop, response, charged).await?;
            progress.encoded_body_len = Some(encoded_len);
            slot.finished(page.verdict);
            drop(slot);
            match retries.after_page(&hop, &progress, page).await {
                Some(page) => return Ok(page),
                None => continue,
            }
        };
        retries.answered(&hop.url, &progress, response.status);
        if followed == inner.limits.max_redirects {
            return Err(Error::TooManyRedirects(followed));
        }
        followed += 1;
        navigation.redirected(response, deadline).await;
        via = Some(hop.url.origin().ascii_serialization());
        first.get_or_insert(hop);
        hop = next;
        navigation.refer(&mut hop);
    }
}

impl Sending<'_> {
    /// The final response to `hop`, its body read within the request's size and idle limits.
    async fn read(
        &self,
        hop: &Hop,
        answer: Answer,
        charged: Option<Charged>,
    ) -> Result<(Response, usize), Error> {
        let limits = (self.max_body, self.body_idle);
        Response::read(hop.url.clone(), answer, limits, charged).await
    }
}

/// `exchange`, failed with [`Error::HeaderTimeout`] once `limit` passes without a response head.
/// Dropping it resets an HTTP/2 stream with `CANCEL` and closes an HTTP/1.1 connection.
async fn headed(
    limit: Option<Duration>,
    exchange: impl Future<Output = Result<Exchanged, Error>>,
) -> Result<Exchanged, Error> {
    let exchange = Box::pin(exchange);
    let Some(limit) = limit else {
        return exchange.await;
    };
    tokio::time::timeout(limit, exchange)
        .await
        .map_err(|_| Error::HeaderTimeout)?
}

mod initiated;
