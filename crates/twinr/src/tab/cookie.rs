use std::time::SystemTime;

use super::Tab;
use crate::error::Error;
use crate::site::Document;

impl Tab {
    /// What `document.cookie` reads on the open page: `name=value` pairs joined by `; `, empty
    /// without any. It holds the cookies a request from the page to its own URL carries, by
    /// domain, path, `Secure`, `SameSite` and partition, but no `HttpOnly` one. In a
    /// [`frame`](Self::frame) of another site's page those are only `SameSite=None` ones.
    ///
    /// # Errors
    ///
    /// [`Error::NoPage`] without an open page.
    pub fn cookie(&self) -> Result<String, Error> {
        let page = self.scripted()?;
        Ok(self.session.jar.shown_to(&page, SystemTime::now()))
    }

    /// Does what `document.cookie = line` does on the open page: `line` is one cookie as
    /// `set-cookie` writes it, and requests carry it from then on. One that has expired, by
    /// `Max-Age=0` or an `Expires` in the past, deletes the cookie of its name, domain and path.
    ///
    /// As in a browser, a cookie the page may not set is ignored without an error: one marked
    /// `HttpOnly` or in place of an `HttpOnly` one, one for another site's domain, a `Secure` one,
    /// or one over a `Secure` one, from a page on plain `http`, and any but a `SameSite=None` one
    /// in a [`frame`](Self::frame) of another site's page. Read [`cookie`](Self::cookie) to see
    /// what was kept.
    ///
    /// # Errors
    ///
    /// [`Error::NoPage`] without an open page.
    ///
    /// ```no_run
    /// # async fn example(session: twinr::Session) -> Result<(), twinr::Error> {
    /// let tab = session.tab();
    /// tab.open("https://example.com/").await?;
    /// tab.set_cookie("theme=dark; Path=/; Max-Age=3600")?;
    /// assert!(tab.cookie()?.contains("theme=dark"));
    /// tab.set_cookie("theme=; Path=/; Max-Age=0")?;
    /// # Ok(())
    /// # }
    /// ```
    pub fn set_cookie(&self, line: &str) -> Result<(), Error> {
        let page = self.scripted()?;
        self.session.jar.write_from(&page, line, SystemTime::now());
        Ok(())
    }

    fn scripted(&self) -> Result<Document, Error> {
        let page = self.page().ok_or(Error::NoPage)?;
        let within = page.document.within;
        Ok(Document {
            url: page.loaded,
            within,
        })
    }
}
