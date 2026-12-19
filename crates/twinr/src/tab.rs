use std::sync::{Arc, Mutex, PoisonError};

use url::Url;
use url::form_urlencoded::Serializer;

use crate::error::Error;
use crate::redirect::ReferrerPolicy;
use crate::request::RequestBuilder;
use crate::response::Response;
use crate::session::Session;

/// A browser tab over a [`Session`]: it keeps the page it has open, so each navigation from it is
/// a link click or a form submission from that page, as Chrome sends one. `referer` follows the
/// page's `referrer-policy`, and `origin`, `sec-fetch-site` and `SameSite` cookies follow from
/// the `referer`. Clones share the open page.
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
        let body = Serializer::new(String::new()).extend_pairs(fields).finish();
        let request = self.session.request("POST", target.as_str());
        let request = request.header("content-type", "application/x-www-form-urlencoded");
        self.navigate(Self::from(request.body(body), page)).await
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
