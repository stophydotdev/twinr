use bytes::Bytes;
use twinr_h2::Field;
use url::Origin;

use crate::cache::CacheMode;
use crate::cors::is_safelisted;
use crate::error::Error;
use crate::persona::Persona;
use crate::site::{Document, Relation};

pub(crate) use sent::{Sent, framed};

/// Which cookies a page's [`fetch`](crate::Tab::fetch) sends and keeps, as the `credentials`
/// option of JavaScript's `fetch()` says.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum Credentials {
    /// None, to any origin.
    Omit,
    /// Only to and from the page's own origin, as `fetch()` does unless told otherwise.
    #[default]
    SameOrigin,
    /// To and from every origin, within what each cookie's `SameSite` allows.
    Include,
}

/// What a page loads by itself, for [`Tab::load`](crate::Tab::load).
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Load {
    /// A classic `<script src>` that blocks the parser. A `<link rel=preload as=script>` sends the
    /// same.
    Script,
    /// A classic script that does not block it: `async`, `defer` or inserted by another script.
    AsyncScript,
    /// A module script, by `<script type=module>`, `import` or `<link rel=modulepreload>`.
    Module,
    /// A stylesheet that blocks rendering.
    Style,
    /// An image in the page's HTML, with the priority Chrome first gives one. Chrome raises it to
    /// that of [`Module`](Self::Module) when layout shows the image in view before it is sent.
    Image,
    /// A font a stylesheet names.
    Font,
    /// The script of a dedicated classic worker, which only the page's own origin may serve.
    Worker,
    /// An `EventSource`: [`stream`](crate::RequestBuilder::stream) the request and read its
    /// [`events`](crate::ResponseStream::events), since the answer may never end.
    Events,
    /// A `navigator.sendBeacon()`: a `POST` of the request's body, as `text/plain` unless its
    /// `content-type` says it is a form.
    Beacon,
    /// What an `<audio>` plays: all of it from its start, uncompressed, which a server that can
    /// answers with a `206`. Set `range` to seek, such as `bytes=1000-`.
    Audio,
    /// What a `<video>` plays, as [`Audio`](Self::Audio).
    Video,
    /// The subtitles a `<track>` names, which only the page's own origin may serve.
    Track,
    /// The page's web app manifest, asked for without cookies.
    Manifest,
    /// A `<link rel=prefetch>`: a page or file the user may open next.
    Prefetch,
    /// The script of a classic `SharedWorker`, which only the page's own origin may serve.
    SharedWorker,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Kind {
    Fetch(Credentials),
    Load(Load),
    /// The `OPTIONS` before a fetch from another origin.
    Preflight,
}

/// Who may read what another origin answers, as the Fetch standard's request modes say.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Mode {
    /// The page, when CORS allows it.
    Cors,
    /// Nobody, but the request goes out.
    NoCors,
    /// Nobody, and it does not.
    SameOrigin,
}

/// A request an open page makes, rather than a navigation.
#[derive(Clone, Debug)]
pub(crate) struct Subresource {
    pub(crate) kind: Kind,
    pub(crate) page: Option<Document>,
    pub(crate) no_cors: bool,
    pub(crate) ignore_cors: bool,
    pub(crate) cache_mode: CacheMode,
}

/// Headers the browser sets on a page's request and refuses from the page's JavaScript.
const SET_BY_BROWSER: [&str; 5] = [
    "accept-encoding",
    "access-control-request-headers",
    "access-control-request-method",
    "origin",
    "referer",
];

impl Subresource {
    pub(crate) const fn new(kind: Kind, page: Option<Document>) -> Self {
        Self {
            kind,
            page,
            no_cors: false,
            ignore_cors: false,
            cache_mode: CacheMode::Default,
        }
    }

    /// Refuses a request no page can send, or whose persona was captured without a page's.
    pub(crate) fn check(
        &self,
        persona: &Persona,
        (method, headers, body): (&str, &[Field], &Bytes),
    ) -> Result<(), Error> {
        if self.page.is_none() {
            return Err(Error::NoPage);
        }
        if let Some(field) = headers.iter().find(|field| self.refuses(field)) {
            let name = String::from_utf8_lossy(&field.name);
            let reason = format!("a page cannot set {name:?} on this request");
            return Err(Error::InvalidHeader(reason));
        }
        if self.no_cors && !matches!(method, "GET" | "HEAD" | "POST") {
            let reason = format!("a page cannot send {method} without CORS");
            return Err(Error::Conflict(reason));
        }
        if !body.is_empty() && matches!(method, "GET" | "HEAD") {
            let reason = format!("a page cannot send a body with {method}");
            return Err(Error::Conflict(reason));
        }
        if persona.subresources.is_none() {
            let persona = persona.name.clone();
            return Err(Error::NoSubresources { persona });
        }
        Ok(())
    }

    fn refuses(&self, field: &Field) -> bool {
        let name = String::from_utf8_lossy(&field.name);
        let safe = is_safelisted(&name, &field.value);
        match self.kind {
            Kind::Fetch(_) if self.no_cors => {
                let simple = [
                    "accept",
                    "accept-language",
                    "content-language",
                    "content-type",
                ];
                !(safe && simple.contains(&name.as_ref()))
            }
            Kind::Fetch(_) => {
                SET_BY_BROWSER.contains(&name.as_ref()) || name.starts_with("sec-fetch-")
            }
            Kind::Load(Load::Beacon) => !(safe && name == "content-type"),
            Kind::Load(Load::Audio | Load::Video) => name != "range",
            Kind::Load(_) | Kind::Preflight => true,
        }
    }

    pub(crate) const fn mode(&self) -> Mode {
        match self.kind {
            _ if matches!(self.cache_mode, CacheMode::OnlyIfCached) => Mode::SameOrigin,
            Kind::Fetch(_) if self.no_cors => Mode::NoCors,
            Kind::Fetch(_)
            | Kind::Preflight
            | Kind::Load(Load::Module | Load::Font | Load::Events | Load::Manifest) => Mode::Cors,
            Kind::Load(Load::Worker | Load::SharedWorker | Load::Track) => Mode::SameOrigin,
            Kind::Load(_) => Mode::NoCors,
        }
    }

    /// How `persona`'s browser sends the request; `None` when it was captured without one.
    pub(crate) fn sent_by<'a>(&self, persona: &'a Persona) -> Option<Sent<'a>> {
        let captured = persona.subresources.as_ref()?;
        Some(Sent::new(captured, self.kind))
    }

    pub(crate) const fn credentials(&self) -> Credentials {
        match self.kind {
            Kind::Fetch(credentials) => credentials,
            Kind::Preflight | Kind::Load(Load::Manifest) => Credentials::Omit,
            Kind::Load(
                Load::Module
                | Load::Font
                | Load::Worker
                | Load::Events
                | Load::SharedWorker
                | Load::Track,
            ) => Credentials::SameOrigin,
            Kind::Load(_) => Credentials::Include,
        }
    }

    /// Whether cookies go with the request, `relation` being its page's to every URL so far.
    pub(crate) fn credentialed(&self, relation: Relation) -> bool {
        match self.credentials() {
            Credentials::Omit => false,
            Credentials::SameOrigin => relation == Relation::SameOrigin,
            Credentials::Include => true,
        }
    }

    /// The `origin` the request names, as the Fetch standard appends one: to one CORS governs that
    /// has left the page's origin, and to one whose `method` may change something; `null` once
    /// `tainted`. Chrome names it on every module script and font too.
    pub(crate) fn origin(
        &self,
        page: &Origin,
        relation: Relation,
        (method, tainted): (&str, bool),
    ) -> Option<String> {
        let left = self.mode() == Mode::Cors && relation != Relation::SameOrigin;
        let always = matches!(self.kind, Kind::Load(Load::Module | Load::Font));
        let names = left || always || !matches!(method, "GET" | "HEAD");
        names.then(|| serialized(page, tainted))
    }
}

/// The origin a page's request and its server's leave name.
pub(crate) fn serialized(page: &Origin, tainted: bool) -> String {
    if tainted {
        "null".to_owned()
    } else {
        page.ascii_serialization()
    }
}

mod sent;
