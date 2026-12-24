use url::form_urlencoded::Serializer;

use super::RequestBuilder;

impl RequestBuilder {
    /// Appends form-encoded `pairs` to the URL's query.
    ///
    /// ```no_run
    /// # async fn run(session: twinr::Session) -> Result<(), twinr::Error> {
    /// let page = session
    ///     .get("https://example.com/search")
    ///     .query(&[("q", "blue shoes"), ("page", "2")])
    ///     .send()
    ///     .await?;
    /// # Ok(())
    /// # }
    /// ```
    pub fn query(mut self, pairs: &[(&str, &str)]) -> Self {
        if let Ok(url) = &mut self.url
            && !pairs.is_empty()
        {
            url.query_pairs_mut().extend_pairs(pairs);
        }
        self
    }

    /// Sets the body to `fields` as a URL-encoded form, with its `content-type`. To send the open
    /// page's `referer` and `origin` too, use [`Tab::submit`](crate::Tab::submit).
    pub fn form(self, fields: &[(&str, &str)]) -> Self {
        let body = Serializer::new(String::new()).extend_pairs(fields).finish();
        self.header("content-type", "application/x-www-form-urlencoded")
            .body(body)
    }
}

#[cfg(test)]
mod tests {
    use crate::tests::server::{Reply, Server};

    #[tokio::test]
    async fn a_form_and_its_query_arrive_encoded_as_a_browser_submits_them() {
        let server = Server::start(|_| Reply::ok("ok")).await;
        let session = server.session();
        let posted = session
            .post(&server.url("/search?a=1#top"))
            .query(&[("q", "blue & shoes"), ("ø", "")])
            .form(&[("name", "a b"), ("name", "c=d")]);
        posted.send().await.unwrap();
        let bare = session.get(&server.url("/bare")).query(&[]);
        bare.send().await.unwrap();
        let seen = server.seen();
        assert_eq!(seen[0].method, "POST");
        assert_eq!(seen[0].path, "/search?a=1&q=blue+%26+shoes&%C3%B8=");
        assert_eq!(seen[0].body, b"name=a+b&name=c%3Dd");
        let kind = seen[0].header("content-type");
        assert_eq!(kind, "application/x-www-form-urlencoded");
        assert_eq!(seen[1].path, "/bare");
    }
}
