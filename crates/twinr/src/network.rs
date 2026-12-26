use std::fmt;
use std::pin::Pin;
use std::sync::Arc;

use bytes::Bytes;
use twinr_h2::Field;
use url::Url;

use crate::cache::Cached;
use crate::retry::Attempt;
use crate::session::Session;
use crate::site::shown;
use crate::subresource::Load;
use crate::tab::Tab;

pub use changes::Changes;
pub(crate) use track::Track;

/// What a request loads.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum RequestKind {
    /// A page, or anything else asked for outside a page.
    Page,
    /// The page of a [`frame`](Tab::frame).
    Frame,
    /// A [`Tab::fetch`].
    Fetch,
    /// A [`Tab::load`].
    Load(Load),
    /// The `OPTIONS` that asks another origin's leave for a [`Tab::fetch`] or [`Tab::load`].
    Preflight,
}

/// A request about to go out, a redirect's included. Its `Debug` output shows origins and header
/// names, never a path, a query or a value.
#[non_exhaustive]
#[derive(Clone)]
pub struct NetworkRequest {
    /// The same for every event of one request and its redirects, and never used again.
    pub id: u64,
    /// The method.
    pub method: String,
    /// The URL.
    pub url: Url,
    /// The headers set for it so far, by the caller or its tab, such as `referer`. Those the
    /// browser and the cookie jar add as it goes out come with [`NetworkEvent::Sent`].
    pub headers: Vec<Field>,
    /// The body, empty for a [`body_reader`](crate::RequestBuilder::body_reader)'s.
    pub body: Bytes,
    /// What it loads.
    pub kind: RequestKind,
    /// The page that asks for it, `None` for a navigation.
    pub page: Option<Url>,
}

/// What happens to a request, for [`Session::on_event`]. After [`Started`](Self::Started) comes
/// exactly one of [`Finished`](Self::Finished) and [`Failed`](Self::Failed), whatever the caller
/// does with the request. Its `Debug` output shows no header's value, path or query.
#[non_exhaustive]
#[derive(Clone)]
pub enum NetworkEvent {
    /// A request starts, or follows a redirect: then the id is the one it had.
    Started(NetworkRequest),
    /// It goes out on a connection. A try sent again goes out again; an answer from the cache or
    /// from [`Session::intercept`] does without.
    Sent {
        /// The request.
        id: u64,
        /// Every header as sent, cookies included.
        headers: Vec<Field>,
    },
    /// A response's head came, a redirect's included.
    Answered {
        /// The request.
        id: u64,
        /// The status, connection and timing so far.
        attempt: Attempt,
        /// Every header as received, `set-cookie` included.
        headers: Vec<Field>,
        /// How the cache served it.
        cached: Option<Cached>,
    },
    /// A streamed response's reader took decoded bytes.
    Received {
        /// The request.
        id: u64,
        /// How many.
        bytes: usize,
    },
    /// The response was read to its end.
    Finished {
        /// The request.
        id: u64,
    },
    /// There will be no more of the response.
    Failed {
        /// The request.
        id: u64,
        /// Why, `None` when the caller dropped the request or its stream.
        error: Option<String>,
    },
}

/// What becomes of a request, for [`Session::intercept`].
#[non_exhaustive]
#[derive(Clone)]
pub enum Decision {
    /// It goes out as it is.
    Continue,
    /// It fails with [`Error::Blocked`](crate::Error::Blocked).
    Block,
    /// It goes out changed, and stays what the page asked for to CORS and to the page.
    Change(Changes),
    /// It is answered with this and never goes out.
    Fulfill(Fulfillment),
}

/// An answer made up for a request. CORS, cookies and redirects treat it as the server's, but the
/// cache does not keep it.
#[derive(Clone)]
pub struct Fulfillment {
    /// The status.
    pub status: u16,
    /// The headers. `content-encoding`, `content-length` and `transfer-encoding` are dropped.
    pub headers: Vec<Field>,
    /// The body, without a content coding.
    pub body: Bytes,
}

type Heard = dyn Fn(&NetworkEvent) + Send + Sync;
type Deciding = Pin<Box<dyn Future<Output = Decision> + Send>>;
type Decide = dyn Fn(NetworkRequest) -> Deciding + Send + Sync;

#[derive(Clone, Default)]
pub(crate) struct Hooks {
    heard: Option<Arc<Heard>>,
    decide: Option<Arc<Decide>>,
}

impl Hooks {
    pub(crate) const fn decides(&self) -> bool {
        self.decide.is_some()
    }

    pub(crate) async fn decide(&self, request: NetworkRequest) -> Decision {
        match &self.decide {
            Some(decide) => decide(request).await,
            None => Decision::Continue,
        }
    }
}

impl Session {
    /// This session, calling `heard` with what happens to each request made through the handle
    /// returned and the tabs it opens. It shares everything else with this one, which stays
    /// unwatched. Neither a [`fork`](Self::fork) nor a WebSocket is watched.
    ///
    /// `heard` runs on the request's own task, so it must be quick: pass the event on.
    ///
    /// ```no_run
    /// # fn run(session: &twinr::Session, events: std::sync::mpsc::Sender<twinr::NetworkEvent>) {
    /// let watched = session.on_event(move |event| {
    ///     events.send(event.clone()).ok();
    /// });
    /// let tab = watched.tab();
    /// # }
    /// ```
    #[must_use]
    pub fn on_event(&self, heard: impl Fn(&NetworkEvent) + Send + Sync + 'static) -> Self {
        let mut watched = self.clone();
        watched.hooks.heard = Some(Arc::new(heard));
        watched
    }

    /// This session, asking `decide` what becomes of each request made through the handle returned
    /// and the tabs it opens, once per redirect too, ahead of the cache and of any preflight. The
    /// request waits for the answer within its [`timeout`](crate::SessionBuilder::timeout). A try
    /// sent again is not asked about again, and neither is a preflight, a WebSocket or a
    /// [`fork`](Self::fork)'s request.
    ///
    /// ```no_run
    /// # fn run(session: &twinr::Session) {
    /// use twinr::{Decision, Load, RequestKind};
    ///
    /// let light = session.intercept(async |request| match request.kind {
    ///     RequestKind::Load(Load::Image | Load::Font) => Decision::Block,
    ///     _ => Decision::Continue,
    /// });
    /// # }
    /// ```
    #[must_use]
    pub fn intercept<Answer>(
        &self,
        decide: impl Fn(NetworkRequest) -> Answer + Send + Sync + 'static,
    ) -> Self
    where
        Answer: Future<Output = Decision> + Send + 'static,
    {
        let mut asked = self.clone();
        asked.hooks.decide = Some(Arc::new(move |request| Box::pin(decide(request))));
        asked
    }
}

impl Tab {
    /// This tab, on the same open page, watched as [`Session::on_event`] has it, such as to tell
    /// one [`frame`](Self::frame)'s requests from its page's.
    #[must_use]
    pub fn on_event(&self, heard: impl Fn(&NetworkEvent) + Send + Sync + 'static) -> Self {
        self.through(self.session().on_event(heard))
    }

    /// This tab, on the same open page, intercepted as [`Session::intercept`] has it.
    #[must_use]
    pub fn intercept<Answer>(
        &self,
        decide: impl Fn(NetworkRequest) -> Answer + Send + Sync + 'static,
    ) -> Self
    where
        Answer: Future<Output = Decision> + Send + 'static,
    {
        self.through(self.session().intercept(decide))
    }
}

fn names(headers: &[Field]) -> Vec<String> {
    let names = headers.iter().map(|field| &field.name);
    names
        .map(|name| String::from_utf8_lossy(name).into_owned())
        .collect()
}

impl fmt::Debug for NetworkRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NetworkRequest")
            .field("id", &self.id)
            .field("method", &self.method)
            .field("origin", &shown(&self.url))
            .field("headers", &names(&self.headers))
            .field("body_bytes", &self.body.len())
            .field("kind", &self.kind)
            .field("page", &self.page.as_ref().map(shown))
            .finish()
    }
}

impl fmt::Debug for NetworkEvent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Started(request) => f.debug_tuple("Started").field(request).finish(),
            Self::Sent { id, headers } => f
                .debug_struct("Sent")
                .field("id", id)
                .field("headers", &names(headers))
                .finish(),
            Self::Answered {
                id,
                attempt,
                headers,
                cached,
            } => f
                .debug_struct("Answered")
                .field("id", id)
                .field("status", &attempt.result.as_ref().ok())
                .field("headers", &names(headers))
                .field("cached", cached)
                .finish(),
            Self::Received { id, bytes } => f
                .debug_struct("Received")
                .field("id", id)
                .field("bytes", bytes)
                .finish(),
            Self::Finished { id } => f.debug_struct("Finished").field("id", id).finish(),
            Self::Failed { id, error } => f
                .debug_struct("Failed")
                .field("id", id)
                .field("cancelled", &error.is_none())
                .finish(),
        }
    }
}

impl fmt::Debug for Fulfillment {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Fulfillment")
            .field("status", &self.status)
            .field("headers", &names(&self.headers))
            .field("body_bytes", &self.body.len())
            .finish()
    }
}

impl fmt::Debug for Decision {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Continue => f.write_str("Continue"),
            Self::Block => f.write_str("Block"),
            Self::Change(changes) => f.debug_tuple("Change").field(changes).finish(),
            Self::Fulfill(answer) => f.debug_tuple("Fulfill").field(answer).finish(),
        }
    }
}

mod changes;
mod track;
