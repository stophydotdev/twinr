use twinr_h2::Field;

use super::{Following, Headed, Hop, Sending};
use crate::budget::Charged;
use crate::cache::{Asked, Cached, Lookup};
use crate::error::Error;
use crate::limiter::Slot;
use crate::redirect::{self, RedirectPolicy};
use crate::retry::Progress;
use crate::session::Inner;

impl Following<'_> {
    /// The hop's answer when the cache has it fresh: nothing is sent, and no place in the limiter
    /// is waited for.
    pub(super) async fn kept(&mut self) -> Result<Option<Headed>, Error> {
        let (inner, sending, hop) = (self.inner, &self.sending, &self.hop);
        if sending.cache.is_none() {
            return Ok(None);
        }
        let fields = self.navigation.fields(inner, sending.jar, hop);
        let lookup = sending.look_up(inner, hop, &fields);
        let Some(answer) = lookup.and_then(|lookup| lookup.fresh(&hop.method)) else {
            return Ok(None);
        };
        let mut progress = Progress::start();
        progress.headed();
        sending.hear(answer.status, &answer.headers)?;
        self.navigation
            .check((&hop.url, answer.status, &answer.headers))?;
        Ok(Some(Headed {
            next: redirect::next(hop, answer.status, &answer.headers, &sending.redirects)?,
            answer,
            charged: inner.reserve_body().map(Charged::new),
            slot: Slot::take(None, &hop.url, None).await?,
            progress,
            cached: Some(Cached::Fresh),
            storing: None,
        }))
    }
}

impl<'a> Sending<'a> {
    pub(super) fn hear(&self, status: u16, headers: &[Field]) -> Result<(), Error> {
        match self.on_head {
            Some(heard) if heard(status, headers).is_break() => Err(Error::Cancelled { status }),
            _ => Ok(()),
        }
    }

    pub(super) const fn asked<'b>(&self, inner: &'b Inner, fields: &'b [Field]) -> Asked<'b>
    where
        'a: 'b,
    {
        Asked {
            inner,
            subresource: self.subresource,
            frame: self.frame,
            proxy: self.proxy,
            fields,
            follows: matches!(self.redirects.policy, RedirectPolicy::Follow),
        }
    }

    pub(super) fn look_up(&self, inner: &Inner, hop: &Hop, fields: &[Field]) -> Option<Lookup> {
        let asked = self.asked(inner, fields);
        Lookup::new((self.cache?, self.cache_mode), hop, &asked, self.partition)
    }

    /// Drops what is cached for a URL that an unsafe method may have changed, as RFC 9111
    /// (section 4.4) has it.
    pub(super) fn invalidate(&self, hop: &Hop, status: u16) {
        let safe = matches!(hop.method.as_str(), "GET" | "HEAD" | "OPTIONS" | "TRACE");
        if let Some(cache) = self.cache.filter(|_| !safe && (200..400).contains(&status)) {
            cache.invalidate(&hop.url);
        }
    }
}
