use twinr_h2::Field;

use super::changed::{Changed, going};
use super::{Following, Headed, Hop, Sending};
use crate::cache::{Asked, CacheMode, Cached, Lookup};
use crate::error::Error;
use crate::redirect::RedirectPolicy;
use crate::session::Inner;

impl Following<'_> {
    /// The hop's answer when the cache has it fresh: nothing is sent, and no place in the limiter
    /// is waited for.
    pub(super) async fn kept(&mut self) -> Result<Option<Headed>, Error> {
        let (inner, sending) = (self.inner, &self.sending);
        let hop = going(self.changed.as_deref(), &self.hop);
        let only_kept = sending.cache_mode == CacheMode::OnlyIfCached;
        if sending.cache.is_none() && !only_kept {
            return Ok(None);
        }
        let missing = if only_kept {
            Err(Error::NotCached)
        } else {
            Ok(None)
        };
        let fields = self.navigation.fields(inner, sending.jar, (hop, &self.hop));
        let cacheable = self.changed.as_deref().is_none_or(Changed::cacheable);
        let lookup = cacheable.then(|| sending.look_up(inner, hop, &fields));
        let lookup = lookup.flatten();
        let Some(answer) = lookup.and_then(|lookup| lookup.fresh(&hop.method)) else {
            return missing;
        };
        self.served(answer, Some(Cached::Fresh)).await.map(Some)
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
