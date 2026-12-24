use std::sync::{Arc, Mutex, PoisonError};

use url::Url;

use crate::error::Error;
use crate::redirect::ReferrerPolicy;
use crate::request::RequestBuilder;
use crate::response::Response;
use crate::session::Session;
use crate::subresource::{Credentials, Kind, Subresource};

/// The methods the Fetch standard normalizes to uppercase.
const NORMALIZED: [&str; 6] = ["DELETE", "GET", "HEAD", "OPTIONS", "POST", "PUT"];

/// A browser tab over a [`Session`]: it keeps the page it has open, so each navigation from it is
/// a link click or a form submission from that page, as Chrome sends one. `referer` follows the
/// page's `referrer-policy`, and `origin`, `sec-fetch-site` and `SameSite` cookies follow from
/// the `referer`. Its page's own requests, [`fetch`](Self::fetch) and [`script`](Self::script),
/// leave it open. Clones share the open page.
#[derive(Clone, Debug)]
pub struct Tab {
    session: Session,
    page: Arc<Mutex<Option<Page>>>,
}

#[derive(Clone, Debug)]
struct Page {
    url: Url,
    policy: Option<ReferrerPolicy>,
}

impl Session {
    /// A tab with no page open, sending through this session.
    #[must_use]
    pub fn tab(&self) -> Tab {
        Tab {
            session: self.clone(),
            page: Arc::default(),
        }
    }
}

impl Tab {
    /// The URL of the page the tab has open: the URL that answered its last navigation.
    #[must_use]
    pub fn current(&self) -> Option<Url> {
        self.page().map(|page| page.url)
    }

    /// Treats `url` as the open page without loading it, such as the page a real browser was on
    /// when it handed over its cookies, under Chrome's default referrer policy; `None` closes it.
    pub fn set_page(&self, url: Option<Url>) {
        let page = url.map(|url| Page { url, policy: None });
        *self.page.lock().unwrap_or_else(PoisonError::into_inner) = page;
    }

    /// Navigates to `url` as if typed in the address bar: no `referer`, whatever page is open.
    ///
    /// # Errors
    ///
    /// What [`RequestBuilder::send`] fails with.
    pub async fn open(&self, url: &str) -> Result<Response, Error> {
        self.navigate(self.session.get(url)).await
    }

    /// Follows a link to `url`, resolved against the open page, as a click on it there.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidUrl`] for a link that does not resolve, and what
    /// [`RequestBuilder::send`] fails with.
    pub async fn follow(&self, url: &str) -> Result<Response, Error> {
        let (target, page) = self.resolve(url)?;
        self.navigate(Self::from(self.session.get(target.as_str()), page))
            .await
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
        self.navigate(Self::from(request, page)).await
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
    /// twinr sends no CORS preflight and hides no response a page could not read. Chrome asks
    /// another origin with `OPTIONS` before a method, `content-type` or header CORS does not list
    /// as safe, JSON among them, and a site can miss that request.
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
        let normalized = NORMALIZED
            .into_iter()
            .find(|name| name.eq_ignore_ascii_case(method));
        let method = normalized.unwrap_or(method);
        self.subresource(method, url, Kind::Fetch(Credentials::default()))
    }

    /// Loads the classic script at `url`, resolved against the open page, as a
    /// `<script src>` that blocks the parser does. It fails as [`fetch`](Self::fetch) does.
    pub fn script(&self, url: &str) -> RequestBuilder {
        self.subresource("GET", url, Kind::Script)
    }

    /// Loads the classic script at `url` as one that does not block the parser: a
    /// `<script async>` or `<script defer>`, or one another script inserted. Chrome gives it a
    /// lower priority than [`script`](Self::script).
    pub fn async_script(&self, url: &str) -> RequestBuilder {
        self.subresource("GET", url, Kind::AsyncScript)
    }

    fn subresource(&self, method: &str, url: &str, kind: Kind) -> RequestBuilder {
        let (url, page) = match self.resolve(url) {
            Ok((url, page)) => (Ok(url), page),
            Err(error) => (Err(error), self.page()),
        };
        let policy = page.as_ref().and_then(|page| page.policy);
        let page = page.map(|page| page.url);
        let sent = Subresource { kind, page };
        RequestBuilder::from_page(self.session.clone(), method, url, sent).referrer_policy(policy)
    }

    fn page(&self) -> Option<Page> {
        self.page
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    fn resolve(&self, url: &str) -> Result<(Url, Option<Page>), Error> {
        let page = self.page();
        let target = match &page {
            Some(page) => page.url.join(url),
            None => Url::parse(url),
        };
        let target = target.map_err(|error| Error::InvalidUrl(format!("{url:?}: {error}")))?;
        Ok((target, page))
    }

    fn from(request: RequestBuilder, page: Option<Page>) -> RequestBuilder {
        match page {
            Some(page) => request
                .header("referer", page.url.as_str().to_owned())
                .referrer_policy(page.policy),
            None => request,
        }
    }

    async fn navigate(&self, request: RequestBuilder) -> Result<Response, Error> {
        let response = request.send().await?;
        let page = Page {
            url: response.url.clone(),
            policy: ReferrerPolicy::from_headers(&response.headers),
        };
        *self.page.lock().unwrap_or_else(PoisonError::into_inner) = Some(page);
        Ok(response)
    }
}
