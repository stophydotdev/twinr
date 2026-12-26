use twinr_h2::Field;
use url::Url;

use super::changed::going;
use super::{Following, Headed};
use crate::budget::Charged;
use crate::cache::Cached;
use crate::error::Error;
use crate::limiter::Slot;
use crate::network::{Decision, NetworkEvent, NetworkRequest, RequestKind, Track};
use crate::response::{Answer, Body};
use crate::retry::Progress;
use crate::subresource::Kind;

const FRAMING: [&str; 3] = ["content-encoding", "content-length", "transfer-encoding"];

impl Following<'_> {
    pub(super) async fn intercepted(&mut self) -> Result<Option<Headed>, Error> {
        let track = self.sending.track;
        let asked = std::mem::replace(&mut self.asked, true);
        if asked || !(track.hears() || track.hooks.decides()) {
            return Ok(None);
        }
        let request = self.request(track, self.kind());
        track.started(&request);
        let mut answer = match track.hooks.decide(request).await {
            Decision::Continue => return Ok(None),
            Decision::Block => return Err(Error::Blocked),
            Decision::Change(changes) => {
                self.change(changes)?;
                return Ok(None);
            }
            Decision::Fulfill(answer) => answer,
        };
        let framing = |field: &Field| {
            let mut names = FRAMING.iter();
            names.any(|name| field.name.eq_ignore_ascii_case(name.as_bytes()))
        };
        answer.headers.retain(|field| !framing(field));
        for field in &mut answer.headers {
            field.name = field.name.to_ascii_lowercase().into();
        }
        let head = self.hop.method == "HEAD";
        let answer = Answer {
            status: answer.status,
            headers: answer.headers,
            body: Body::Kept(if head {
                bytes::Bytes::new()
            } else {
                answer.body
            }),
        };
        let (inner, jar) = (self.inner, self.sending.jar);
        let from = (&self.hop.url, &answer.headers[..]);
        self.navigation.remember(inner, jar, from);
        self.served(answer, None).await.map(Some)
    }

    /// The hop answered with `answer`, for which nothing was sent and no place in the limiter is
    /// waited for.
    pub(super) async fn served(
        &mut self,
        answer: Answer,
        cached: Option<Cached>,
    ) -> Result<Headed, Error> {
        let (inner, sending) = (self.inner, &self.sending);
        let hop = going(self.changed.as_deref(), &self.hop);
        let mut progress = Progress::start();
        progress.headed(None);
        let head = (answer.status, &answer.headers[..], cached);
        sending.track.answered(&hop.url, &progress, head);
        sending.hear(answer.status, &answer.headers)?;
        self.navigation
            .check((&self.hop.url, answer.status, &answer.headers))?;
        Ok(Headed {
            next: self.next(answer.status, &answer.headers)?,
            answer,
            charged: inner.reserve_body().map(Charged::new),
            slot: Slot::take(None, &hop.url, None).await?,
            progress,
            cached,
            storing: None,
        })
    }

    pub(super) fn request(&self, track: &Track, kind: RequestKind) -> NetworkRequest {
        let page = self.sending.subresource.and_then(|sent| sent.page.as_ref());
        NetworkRequest {
            id: track.id,
            method: self.hop.method.clone(),
            url: self.hop.url.clone(),
            headers: self.hop.headers.clone(),
            body: self.hop.body.clone(),
            kind,
            page: page.map(|page| page.url.clone()),
        }
    }

    fn kind(&self) -> RequestKind {
        match self.sending.subresource.map(|sent| sent.kind) {
            Some(Kind::Fetch(_)) => RequestKind::Fetch,
            Some(Kind::Load(load)) => RequestKind::Load(load),
            Some(Kind::Preflight) => RequestKind::Preflight,
            None if self.sending.frame.is_some() => RequestKind::Frame,
            None => RequestKind::Page,
        }
    }
}

impl Track {
    pub(super) fn answered(
        &self,
        url: &Url,
        progress: &Progress,
        (status, headers, cached): (u16, &[Field], Option<Cached>),
    ) {
        self.tell(|id| NetworkEvent::Answered {
            id,
            attempt: progress.attempt(url, Ok(status)),
            headers: headers.to_vec(),
            cached,
        });
    }
}
