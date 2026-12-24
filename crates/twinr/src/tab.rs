use std::sync::{Arc, Mutex, PoisonError};

use url::Url;

use crate::error::Error;
use crate::navigation::Frame;
use crate::redirect::ReferrerPolicy;
use crate::request::RequestBuilder;
use crate::response::Response;
use crate::session::Session;
use crate::site::{Ancestors, Document};
use crate::subresource::{Credentials, Kind, Load, Subresource};

/// A browser tab over a [`Session`]: it keeps the page it has open, so each navigation from it is
/// a link click or a form submission from that page, as Chrome sends one. `referer` follows the
/// page's `referrer-policy`, and `origin`, `sec-fetch-site` and `SameSite` cookies follow from
/// the `referer`. Its page's own requests, [`fetch`](Self::fetch) and [`load`](Self::load), leave it
/// open, and [`frame`](Self::frame) is an `<iframe>` in it. Clones share the open page.
#[derive(Clone, Debug)]
pub struct Tab {
    session: Session,
    page: Arc<Mutex<Option<Page>>>,
    /// The page this is a frame of, as it was when the frame was made.
    parent: Option<Page>,
}

#[derive(Clone, Debug)]
struct Page {
    document: Document,
    policy: Option<ReferrerPolicy>,
}

impl Session {
    /// A tab with no page open, sending through this session.
    #[must_use]
    pub fn tab(&self) -> Tab {
        Tab {
            session: self.clone(),
            page: Arc::default(),
            parent: None,
        }
    }
}

impl Tab {
    /// The URL of the page the tab has open: the URL that answered its last navigation.
    #[must_use]
    pub fn current(&self) -> Option<Url> {
        self.page().map(|page| page.document.url)
    }

    /// Treats `url` as the open page without loading it, such as the page a real browser was on
    /// when it handed over its cookies, under Chrome's default referrer policy; `None` closes it.
    pub fn set_page(&self, url: Option<Url>) {
        let page = url.map(|url| Page {
            document: self.document(url),
            policy: None,
        });
        *self.page.lock().unwrap_or_else(PoisonError::into_inner) = page;
    }

    /// An empty `<iframe>` in the open page: a tab whose [`open`](Self::open) loads a page into
    /// the frame as its `src` does. What the frame sends says so, by `sec-fetch-dest`, the page
    /// above as `referer` and `sec-fetch-site`, and by which cookies go along: in another site's
    /// page only `SameSite=None` ones, there and in its own requests. A frame in a frame counts
    /// every page above it. The frame keeps to the page open now, should the tab go on to another.
    ///
    /// twinr loads what a page that forbids being framed, by `x-frame-options` or
    /// `frame-ancestors`, answers with.
    ///
    /// # Errors
    ///
    /// [`Error::NoPage`] without an open page, and [`Error::NoSubresources`] when the persona holds
    /// no capture of its browser's frames.
    ///
    /// ```no_run
    /// # async fn run(session: twinr::Session) -> Result<(), twinr::Error> {
    /// let tab = session.tab();
    /// tab.open("https://shop.example.com/checkout").await?;
    /// let frame = tab.frame()?;
    /// frame.open("https://pay.example.net/form").await?;
    /// let methods = frame.fetch("GET", "/methods").send().await?;
    /// # Ok(())
    /// # }
    /// ```
    pub fn frame(&self) -> Result<Self, Error> {
        let parent = self.page().ok_or(Error::NoPage)?;
        let persona = self.session.persona();
        if persona.subresources.is_none() {
            let persona = persona.name.clone();
            return Err(Error::NoSubresources { persona });
        }
        Ok(Self {
            session: self.session.clone(),
            page: Arc::default(),
            parent: Some(parent),
        })
    }

    /// Navigates to `url` as if typed in the address bar: no `referer`, whatever page is open. A
    /// [`frame`](Self::frame) loads `url`, resolved against the page above it, as its `src`.
    ///
    /// # Errors
    ///
    /// What [`RequestBuilder::send`] fails with, and in a frame [`Error::InvalidUrl`] for a URL
    /// that does not resolve.
    pub async fn open(&self, url: &str) -> Result<Response, Error> {
        let Some(parent) = &self.parent else {
            return self.navigate(self.session.get(url), true).await;
        };
        let target = resolved(Some(parent), url)?;
        let request = Self::from(self.session.get(target.as_str()), Some(parent.clone()));
        self.navigate(request, true).await
    }

    /// Follows a link to `url`, resolved against the open page, as a click on it there.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidUrl`] for a link that does not resolve, and what
    /// [`RequestBuilder::send`] fails with.
    pub async fn follow(&self, url: &str) -> Result<Response, Error> {
        let (target, page) = self.resolve(url)?;
        let request = Self::from(self.session.get(target.as_str()), page);
        self.navigate(request, false).await
    }

    /// Submits `fields` as a URL-encoded form with `POST` to `action`, resolved against the open
    /// page, as a submit button there sends it.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidUrl`] for an action that does not resolve, and what
    /// [`RequestBuilder::send`] fails with.
    pub async fn submit(&self, action: &str, fields: &[(&str, &str)]) -> Result<Response, Error> {
        let (target, page) = self.resolve(action)?;
        let request = self.session.post(target.as_str()).form(fields);
        self.navigate(Self::from(request, page), false).await
    }

    /// A `fetch()` or `XMLHttpRequest` with `method` to `url`, resolved against the open page, as
    /// that page's JavaScript sends one: `sec-fetch-*`, `origin`, `referer`, `priority`, cookies
    /// and the HTTP/2 priority follow from the page. The tab stays on it. `delete`, `get`, `head`,
    /// `options`, `post` and `put` are sent in uppercase, as the Fetch standard has it; any other
    /// method is sent as written.
    ///
    /// Without an open page [`send`](RequestBuilder::send) fails with [`Error::NoPage`], and with
    /// [`Error::NoSubresources`] when the persona holds no capture of its browser's fetches.
    /// `origin`, `referer`, `accept-encoding` and `sec-fetch-*` are the browser's to set. A page on
    /// `https` that asks for `http://`, or is redirected there, fails with [`Error::Conflict`].
    ///
    /// CORS governs it as in Chrome. A method, `content-type` or header CORS does not list as safe,
    /// JSON among them, asks another origin for leave with an `OPTIONS` first, on the connection
    /// Chrome keeps for requests without cookies, and the leave given holds as long as Chrome keeps
    /// it. An answer the page may not read fails with [`Error::Cors`], its cookies kept all the
    /// same, and one it may read shows only the headers the page would see, never `set-cookie`.
    /// [`no_cors`](RequestBuilder::no_cors) sends it without asking, and
    /// [`ignore_cors`](RequestBuilder::ignore_cors) gives the whole answer to a caller that is no
    /// page. [`on_head`](RequestBuilder::on_head) hears every head whole but the preflight's.
    ///
    /// ```no_run
    /// # async fn run(session: twinr::Session) -> Result<(), twinr::Error> {
    /// let tab = session.tab();
    /// tab.open("https://example.com/cart").await?;
    /// let added = tab
    ///     .fetch("POST", "/api/cart")
    ///     .json(&["sku-1", "sku-2"])
    ///     .send()
    ///     .await?;
    /// # Ok(())
    /// # }
    /// ```
    pub fn fetch(&self, method: &str, url: &str) -> RequestBuilder {
        self.subresource(method, url, Kind::Fetch(Credentials::default()))
    }

    /// Loads `url`, resolved against the open page, as the page's HTML, stylesheets or scripts
    /// load a `kind`. It fails as [`fetch`](Self::fetch) does: another origin must allow a
    /// [`Module`](Load::Module), [`Font`](Load::Font) or [`Events`](Load::Events) by CORS, and may
    /// not serve a [`Worker`](Load::Worker). The response is whole, for a caller that runs or
    /// renders it; a page could not read it.
    ///
    /// A `fetch()` with `keepalive` sends what [`fetch`](Self::fetch) does.
    ///
    /// ```no_run
    /// # async fn run(session: twinr::Session) -> Result<(), twinr::Error> {
    /// use twinr::Load;
    ///
    /// let tab = session.tab();
    /// tab.open("https://example.com/").await?;
    /// let style = tab.load(Load::Style, "/site.css").send().await?;
    /// tab.load(Load::Beacon, "/seen").body("home").send().await?;
    /// # Ok(())
    /// # }
    /// ```
    pub fn load(&self, kind: Load, url: &str) -> RequestBuilder {
        let method = if kind == Load::Beacon { "POST" } else { "GET" };
        self.subresource(method, url, Kind::Load(kind))
    }

    /// Loads a [`Load::Script`].
    pub fn script(&self, url: &str) -> RequestBuilder {
        self.load(Load::Script, url)
    }

    /// Loads a [`Load::AsyncScript`], which Chrome gives a lower priority than
    /// [`script`](Self::script).
    pub fn async_script(&self, url: &str) -> RequestBuilder {
        self.load(Load::AsyncScript, url)
    }

    fn subresource(&self, method: &str, url: &str, kind: Kind) -> RequestBuilder {
        let page = self.page();
        let url = resolved(page.as_ref(), url);
        let policy = page.as_ref().and_then(|page| page.policy);
        let sent = Subresource::new(kind, page.map(|page| page.document));
        RequestBuilder::from_page(self.session.clone(), method, url, sent).referrer_policy(policy)
    }

    /// `url` as this tab's page: a frame's has the pages above it.
    fn document(&self, url: Url) -> Document {
        match self.above() {
            Some(above) => Document::framed(url, above),
            None => Document::top(url),
        }
    }

    fn above(&self) -> Option<&Ancestors> {
        self.parent.as_ref().map(|parent| &parent.document.within)
    }

    fn page(&self) -> Option<Page> {
        self.page
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    fn resolve(&self, url: &str) -> Result<(Url, Option<Page>), Error> {
        let page = self.page();
        Ok((resolved(page.as_ref(), url)?, page))
    }

    fn from(request: RequestBuilder, page: Option<Page>) -> RequestBuilder {
        match page {
            Some(page) => request
                .header("referer", page.document.url.as_str().to_owned())
                .referrer_policy(page.policy),
            None => request,
        }
    }

    /// Sends `request` and opens what answers; a page above has `loaded` it, or the user went there.
    async fn navigate(&self, request: RequestBuilder, loaded: bool) -> Result<Response, Error> {
        let frame = self.above().cloned().map(|within| Frame { within, loaded });
        let response = request.framed(frame).send().await?;
        let page = Page {
            document: self.document(response.url.clone()),
            policy: ReferrerPolicy::from_headers(&response.headers),
        };
        *self.page.lock().unwrap_or_else(PoisonError::into_inner) = Some(page);
        Ok(response)
    }
}

fn resolved(page: Option<&Page>, url: &str) -> Result<Url, Error> {
    let target = match page {
        Some(page) => page.document.url.join(url),
        None => Url::parse(url),
    };
    target.map_err(|error| Error::InvalidUrl(format!("{url:?}: {error}")))
}

mod cookie;
