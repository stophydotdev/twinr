use std::sync::PoisonError;

use twinr_h2::Field;
use url::Url;

use super::{Page, Tab, resolved};
use crate::error::Error;
use crate::navigation::Frame;
use crate::redirect::ReferrerPolicy;
use crate::request::RequestBuilder;
use crate::response::{Response, ResponseStream};

impl Tab {
    /// Navigates to `url` as if typed in the address bar: no `referer`, whatever page is open. A
    /// [`frame`](Self::frame) loads `url`, resolved against the page above it, as its `src`.
    ///
    /// # Errors
    ///
    /// What [`RequestBuilder::send`] fails with, and in a frame [`Error::InvalidUrl`] for a URL
    /// that does not resolve.
    pub async fn open(&self, url: &str) -> Result<Response, Error> {
        self.navigate(self.opening(url)?).await
    }

    /// As [`open`](Self::open), but returns once the response's head arrives, so the page can be
    /// parsed while it downloads. The page is the open one from then on: its scripts, frames and
    /// fetches can go out before its body has ended.
    ///
    /// The body has no size limit. Dropping the stream stops the download and leaves the page open.
    ///
    /// # Errors
    ///
    /// What [`open`](Self::open) fails with before a body is read. The tab then stays on the page
    /// it had.
    ///
    /// ```no_run
    /// # async fn example(session: twinr::Session) -> Result<(), twinr::Error> {
    /// let tab = session.tab();
    /// let mut page = tab.open_stream("https://example.com/").await?;
    /// while let Some(html) = page.chunk().await? {
    ///     println!("{} bytes to parse", html.len());
    /// }
    /// # Ok(())
    /// # }
    /// ```
    pub async fn open_stream(&self, url: &str) -> Result<ResponseStream, Error> {
        self.navigate_stream(self.opening(url)?).await
    }

    /// Follows a link to `url`, resolved against the open page, as a click on it there.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidUrl`] for a link that does not resolve, and what
    /// [`RequestBuilder::send`] fails with.
    pub async fn follow(&self, url: &str) -> Result<Response, Error> {
        self.navigate(self.following(url)?).await
    }

    /// As [`follow`](Self::follow), but returns once the response's head arrives, as
    /// [`open_stream`](Self::open_stream) does.
    ///
    /// # Errors
    ///
    /// What [`follow`](Self::follow) fails with before a body is read. The tab then stays on the
    /// page it had.
    pub async fn follow_stream(&self, url: &str) -> Result<ResponseStream, Error> {
        self.navigate_stream(self.following(url)?).await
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
        self.navigate(self.sent_from(request, page, false)).await
    }

    /// Gives the open page the URL `url`, resolved against its own, without a request, as
    /// `history.pushState`, `history.replaceState` and a link to a `#fragment` do. What the page
    /// sends from then on has the new URL as its `referer`, under the referrer policy it came with,
    /// and a [`frame`](Self::frame) stays in the pages above it. As in Chrome,
    /// [`cookie`](Self::cookie) and [`set_cookie`](Self::set_cookie) keep to the URL it loaded from.
    ///
    /// # Errors
    ///
    /// [`Error::NoPage`] without an open page, [`Error::InvalidUrl`] for a URL that does not
    /// resolve, and [`Error::Conflict`] for one a page may not take, which a browser refuses with a
    /// `SecurityError`: another origin or login, or on a page that is not `http` or `https`,
    /// anything but another fragment.
    pub fn update_url(&self, url: &str) -> Result<(), Error> {
        let mut open = self.page.lock().unwrap_or_else(PoisonError::into_inner);
        let page = open.as_mut().ok_or(Error::NoPage)?;
        let target = resolved(Some(page), url)?;
        if !may_become(&page.document.url, &target) {
            let reason = "a page cannot take the URL of another origin without a navigation";
            return Err(Error::Conflict(reason.to_owned()));
        }
        page.document.url = target;
        Ok(())
    }

    fn opening(&self, url: &str) -> Result<RequestBuilder, Error> {
        let Some(parent) = &self.parent else {
            return Ok(self.session.get(url));
        };
        let target = resolved(Some(parent), url)?;
        let request = self.session.get(target.as_str());
        Ok(self.sent_from(request, Some(parent.clone()), true))
    }

    fn following(&self, url: &str) -> Result<RequestBuilder, Error> {
        let (target, page) = self.resolve(url)?;
        Ok(self.sent_from(self.session.get(target.as_str()), page, false))
    }

    fn resolve(&self, url: &str) -> Result<(Url, Option<Page>), Error> {
        let page = self.page();
        Ok((resolved(page.as_ref(), url)?, page))
    }

    /// `request` as `page` sends it: a page above has `loaded` it, or the user went there.
    fn sent_from(
        &self,
        request: RequestBuilder,
        page: Option<Page>,
        loaded: bool,
    ) -> RequestBuilder {
        let frame = self.above().cloned().map(|within| Frame { within, loaded });
        let request = request.framed(frame);
        match page {
            Some(page) => request
                .header("referer", page.document.url.as_str().to_owned())
                .referrer_policy(page.policy),
            None => request,
        }
    }

    async fn navigate(&self, request: RequestBuilder) -> Result<Response, Error> {
        let response = request.send().await?;
        self.show(&response.url, &response.headers);
        Ok(response)
    }

    async fn navigate_stream(&self, request: RequestBuilder) -> Result<ResponseStream, Error> {
        let response = request.stream().await?;
        self.show(&response.url, &response.headers);
        Ok(response)
    }

    fn show(&self, url: &Url, headers: &[Field]) {
        let page = Page {
            document: self.document(url.clone()),
            loaded: url.clone(),
            policy: ReferrerPolicy::from_headers(headers),
        };
        *self.page.lock().unwrap_or_else(PoisonError::into_inner) = Some(page);
    }
}

fn may_become(from: &Url, to: &Url) -> bool {
    let bare = |url: &Url| {
        let mut url = url.clone();
        url.set_fragment(None);
        if matches!(url.scheme(), "http" | "https") {
            url.set_path("");
            url.set_query(None);
        }
        url
    };
    bare(from) == bare(to)
}
