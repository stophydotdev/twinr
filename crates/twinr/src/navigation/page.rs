use std::time::SystemTime;

use tokio::time::Instant;
use twinr_h2::Field;
use url::{Origin, Url};

use super::Hop;
use super::initiated::add;
use crate::cookies::{Context, Jar};
use crate::cors::{self, Ask, CorsError, Leave, Tainting};
use crate::error::Error;
use crate::response::{Response, ResponseStream};
use crate::session::Inner;
use crate::site::{Document, Relation};
use crate::subresource::{Credentials, Kind, Mode, Subresource, serialized};

/// What a method may do, by which a request names its `origin`.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Access {
    Reads,
    Writes,
}

impl Access {
    fn by(method: &str) -> Self {
        if matches!(method, "GET" | "HEAD") {
            Self::Reads
        } else {
            Self::Writes
        }
    }
}

/// A request an open page makes, and what its redirects have changed so far.
pub(super) struct PageRequest<'a> {
    sent: &'a Subresource,
    pub(super) document: &'a Document,
    page: Origin,
    /// The URL the page asked for.
    asked: Url,
    /// What it asked to do there.
    access: Access,
    /// How the page relates to every URL so far that it knows of, by which CORS judges.
    relation: Relation,
    /// How it relates to every URL the request went to, which a caller may have changed, and to
    /// those before this hop.
    went: Relation,
    before: Relation,
    /// How it relates to the URL it asks for in this hop, once it has arrived there.
    here: Option<Relation>,
    /// The origin of the hop last sent, and whether a redirect between two origins, neither the
    /// page's, has made the request's own `null`.
    last: Option<Origin>,
    tainted: bool,
    /// Whether the server gave leave for this hop.
    allowed: bool,
}

impl<'a> PageRequest<'a> {
    pub(super) fn new(sent: &'a Subresource, document: &'a Document, first: &Hop) -> Self {
        Self {
            sent,
            document,
            page: document.url.origin(),
            asked: first.url.clone(),
            access: Access::by(&first.method),
            relation: Relation::SameOrigin,
            went: Relation::SameOrigin,
            before: Relation::SameOrigin,
            here: None,
            last: None,
            tainted: false,
            allowed: false,
        }
    }

    /// Takes `url` as what the request goes to next, `redirected` there or not.
    pub(super) fn arrive(&mut self, url: &Url, redirected: bool) -> Result<(), Error> {
        self.document.within.check_target(url)?;
        let target = url.origin();
        let last = self.last.replace(target.clone());
        self.tainted |= last.is_some_and(|last| last != target && last != self.page);
        if self.here.is_none() {
            let here = Relation::between(&self.page, url);
            (self.here, self.before) = (Some(here), self.went);
            self.relation = self.relation.widen(here);
            self.went = self.went.widen(here);
        }
        if self.relation == Relation::SameOrigin || self.sent.ignore_cors {
            return Ok(());
        }
        let named = !url.username().is_empty() || url.password().is_some();
        let reason = match self.sent.mode() {
            Mode::SameOrigin => CorsError::OtherOrigin,
            Mode::Cors if redirected && named => CorsError::RedirectCredentials,
            Mode::Cors | Mode::NoCors => return Ok(()),
        };
        Err(refused(url, None, reason))
    }

    /// Takes `url` as where a caller sends the hop.
    pub(super) fn change(&mut self, url: &Url) {
        self.went = self.before.widen(Relation::between(&self.page, url));
    }

    pub(super) const fn redirected(&mut self) {
        (self.allowed, self.here) = (false, None);
    }

    pub(super) fn credentialed(&self) -> bool {
        self.sent.credentialed(self.went)
    }

    /// What the server must give leave for before `hop` goes out, unless it already has.
    /// `reuse` is whether leave given to an earlier request counts.
    pub(super) fn asks(&self, inner: &Inner, hop: &Hop, reuse: bool) -> Option<Ask> {
        if self.allowed || !self.governed() {
            return None;
        }
        let ask = Ask::of(hop)?;
        let site = self.document.within.top_site();
        let key = (&*site, &*self.origin(), &hop.url);
        let kept = reuse
            && !self.tainted
            && inner
                .leaves
                .cover(key, (&ask, self.includes()), Instant::now());
        (!kept).then_some(ask)
    }

    pub(super) fn preflight_fields(&self, preflight: &Hop) -> Vec<Field> {
        let mut fields = preflight.headers.clone();
        let here = self.here.unwrap_or(Relation::SameOrigin);
        let site = self.before.widen(here);
        fields.push(Field::new("sec-fetch-site", site.header()));
        fields.push(Field::new("origin", self.origin()));
        fields
    }

    /// Takes the answer to a preflight as leave for `ask`, and keeps it for later requests.
    pub(super) fn allow(
        &mut self,
        inner: &Inner,
        ask: &Ask,
        (url, status, headers): (&Url, u16, &[Field]),
    ) -> Result<(), Error> {
        let (now, origin) = (Instant::now(), self.origin());
        let leave = Leave::read((status, headers), (&origin, self.includes()), now);
        let leave = leave.and_then(|leave| leave.covers(ask, self.includes()).map(|()| leave));
        match leave {
            Ok(leave) if !self.tainted => {
                let site = self.document.within.top_site();
                inner.leaves.keep((&site, &origin, url), leave, now);
            }
            Err(reason) if !self.sent.ignore_cors => {
                return Err(refused(url, Some(status), reason));
            }
            Ok(_) | Err(_) => {}
        }
        self.allowed = true;
        Ok(())
    }

    /// The fields of the request itself, `hop` in place of what the page `asked` for. Client hints
    /// go only with what is asked of the page's origin, and only when every page it is framed in
    /// shares it, whose `accept-ch` Chrome's default permissions policy keeps to itself.
    pub(super) fn fields(
        &self,
        inner: &Inner,
        jar: &Jar,
        (hop, asked, detoured): (&Hop, &Hop, bool),
    ) -> Vec<Field> {
        let mut fields = hop.headers.clone();
        fields.push(Field::new("sec-fetch-site", self.went.header()));
        if self.sent.no_cors {
            fields.push(Field::new("sec-fetch-mode", "no-cors"));
        }
        let given = self.access == Access::Writes || self.sent.mode() == Mode::Cors;
        let method = if given { asked.method.as_str() } else { "GET" };
        let named = (method, self.tainted);
        let origin = self.sent.origin(&self.page, self.relation, named);
        if let Some(origin) = origin {
            add(&mut fields, Field::new("origin", origin));
        }
        let here = self.document.within.relation(&hop.url);
        let context = match here {
            Relation::CrossSite => Context::CrossSitePage,
            Relation::SameOrigin | Relation::SameSite => Context::SameSite,
        };
        if self.credentialed() && !fields.iter().any(|field| field.name == "cookie") {
            let cookie = jar.header(
                &hop.url,
                (context, Some(&self.document.within)),
                SystemTime::now(),
            );
            fields.extend(cookie.map(|cookie| Field::new("cookie", cookie)));
        }
        if here == Relation::CrossSite && self.includes() && !detoured {
            fields.extend(third_party(inner));
        }
        let asked_of = if std::ptr::eq(hop, asked) {
            here
        } else {
            self.document.within.relation(&asked.url)
        };
        let hinted = asked_of == Relation::SameOrigin;
        let hints = hinted.then(|| inner.hints.fields(&asked.url, &inner.persona));
        for hint in hints.into_iter().flatten() {
            add(&mut fields, hint);
        }
        fields
    }

    /// Keeps the cookies the answer from `url` sets, unless the request goes without them.
    pub(super) fn remember(&self, jar: &Jar, answer @ (url, _): (&Url, &[Field])) {
        if self.credentialed() {
            let within = &self.document.within;
            let cross_site = within.relation(url) == Relation::CrossSite;
            jar.remember(answer, (Some(within), cross_site), SystemTime::now());
        }
    }

    /// Refuses an answer CORS keeps from the page, a redirect's among them.
    pub(super) fn check(&self, (url, status, headers): (&Url, u16, &[Field])) -> Result<(), Error> {
        if self.sent.ignore_cors || !self.governed() {
            return Ok(());
        }
        let checked = cors::check(headers, &self.origin(), self.includes());
        checked.map_err(|reason| refused(url, Some(status), reason))
    }

    /// Leaves of the final `response` the part that a `fetch()` shows its page. What a page loads
    /// is no response to its JavaScript, so it stays whole.
    pub(super) fn show(&self, response: &mut Response) {
        let shown = (
            &mut response.url,
            &mut response.status,
            &mut response.headers,
        );
        if self.is_opaque_after(shown) {
            response.body.clear();
        }
    }

    /// As [`show`](Self::show), cancelling a body the page may not read.
    pub(super) fn show_stream(&self, stream: &mut ResponseStream) {
        let shown = (&mut stream.url, &mut stream.status, &mut stream.headers);
        if self.is_opaque_after(shown) {
            stream.close();
        }
    }

    /// Filters a response's head, and says whether that made it opaque.
    fn is_opaque_after(
        &self,
        (url, status, headers): (&mut Url, &mut u16, &mut Vec<Field>),
    ) -> bool {
        if self.sent.ignore_cors || !matches!(self.sent.kind, Kind::Fetch(_)) {
            return false;
        }
        let includes = self.includes();
        let tainting = match self.sent.mode() {
            _ if self.relation == Relation::SameOrigin => Tainting::Basic,
            Mode::NoCors => Tainting::Opaque,
            Mode::Cors | Mode::SameOrigin => Tainting::Cors { includes },
        };
        tainting.filter(headers);
        if tainting != Tainting::Opaque {
            return false;
        }
        *status = 0;
        url.clone_from(&self.asked);
        true
    }

    /// Whether CORS governs the request: it left the page's origin, and the page may read it.
    fn governed(&self) -> bool {
        self.sent.mode() == Mode::Cors && self.relation != Relation::SameOrigin
    }

    fn includes(&self) -> bool {
        self.sent.credentials() == Credentials::Include
    }

    fn origin(&self) -> String {
        serialized(&self.page, self.tainted)
    }
}

/// What a request that may carry a third party's cookies adds.
pub(super) fn third_party(inner: &Inner) -> impl Iterator<Item = Field> {
    let captured = inner.persona.subresources.iter();
    let added = captured.flat_map(|captured| &captured.cross_site);
    added.map(|(name, value)| Field::new(name.as_str().to_owned(), value.clone()))
}

fn refused(url: &Url, status: Option<u16>, reason: CorsError) -> Error {
    Error::Cors {
        origin: url.origin().ascii_serialization(),
        status,
        reason,
    }
}
