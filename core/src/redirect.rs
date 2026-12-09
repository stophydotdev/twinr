//! Following a redirect the way a browser does: the next URL, method and request headers.

use bytes::Bytes;
use twinr_h2::Field;
use url::Url;

use crate::error::Error;

/// The headers that describe a request body, dropped when a redirect drops the body.
const BODY_HEADERS: [&str; 5] = [
    "content-type",
    "content-length",
    "content-encoding",
    "content-language",
    "content-location",
];

/// Where a redirect sends the request next.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Redirect {
    pub(crate) url: Url,
    pub(crate) method: String,
    /// The method became `GET` and the body is gone.
    pub(crate) drops_body: bool,
}

/// The redirect a response asks for, or `None` when a browser would show it instead: any status
/// but 301, 302, 303, 307 and 308, or one without `location`.
///
/// 301 and 302 turn `POST` into `GET`; 303 turns everything but `GET` and `HEAD` into `GET`; 307
/// and 308 keep the method and body. A `location` without a fragment keeps the current one.
pub(crate) fn next(
    status: u16,
    headers: &[Field],
    from: &Url,
    method: &str,
) -> Result<Option<Redirect>, Error> {
    if !matches!(status, 301 | 302 | 303 | 307 | 308) {
        return Ok(None);
    }
    let Some(location) = headers.iter().find(|field| field.name == "location") else {
        return Ok(None);
    };
    let location = String::from_utf8_lossy(&location.value);
    let mut url = from
        .join(&location)
        .map_err(|error| Error::InvalidUrl(format!("location {location:?}: {error}")))?;
    if url.fragment().is_none() {
        url.set_fragment(from.fragment());
    }
    let drops_body = match status {
        301 | 302 => method == "POST",
        303 => method != "GET" && method != "HEAD",
        _ => false,
    };
    let method = if drops_body { "GET" } else { method }.to_owned();
    Ok(Some(Redirect {
        url,
        method,
        drops_body,
    }))
}

impl Redirect {
    /// Drops or changes the request headers this hop no longer carries as they were, as
    /// Chromium's `RedirectUtil::UpdateHttpRequest` does: when the method changes and the body
    /// goes, the body headers and `origin` go too; when the hop leaves `from`'s origin, `origin`
    /// turns `null`. `authorization` goes when the hop leaves the origin, as the Fetch standard
    /// asks.
    pub(crate) fn carry(&self, headers: &mut Vec<Field>, from: &Url) {
        let leaves_origin = self.url.origin() != from.origin();
        headers.retain(|field| {
            let body_header =
                BODY_HEADERS.iter().any(|name| field.name == *name) || field.name == "origin";
            let dropped_with_body = self.drops_body && body_header;
            let credentials = leaves_origin && field.name == "authorization";
            !dropped_with_body && !credentials
        });
        let origins = headers.iter_mut().filter(|field| field.name == "origin");
        for origin in origins.filter(|_| leaves_origin) {
            origin.value = Bytes::from_static(b"null");
        }
    }
}

#[cfg(test)]
mod tests {
    use twinr_h2::Field;
    use url::Url;

    use super::next;

    fn hop(status: u16, location: &str, method: &str) -> Option<(String, String, bool)> {
        let from = Url::parse("https://example.com/a/b#top").unwrap();
        let headers = [Field::new("location", location.to_owned())];
        next(status, &headers, &from, method)
            .unwrap()
            .map(|redirect| {
                (
                    redirect.url.to_string(),
                    redirect.method,
                    redirect.drops_body,
                )
            })
    }

    #[test]
    fn methods_change_the_way_fetch_says() {
        let to = "https://example.com/c#top".to_owned();
        assert_eq!(
            hop(302, "/c", "POST"),
            Some((to.clone(), "GET".to_owned(), true))
        );
        assert_eq!(
            hop(301, "c", "PUT"),
            Some((
                "https://example.com/a/c#top".to_owned(),
                "PUT".to_owned(),
                false
            ))
        );
        assert_eq!(
            hop(303, "/c", "PUT"),
            Some((to.clone(), "GET".to_owned(), true))
        );
        assert_eq!(
            hop(303, "/c", "HEAD"),
            Some((to.clone(), "HEAD".to_owned(), false))
        );
        assert_eq!(hop(307, "/c", "POST"), Some((to, "POST".to_owned(), false)));
        assert_eq!(
            hop(308, "/c#end", "POST").unwrap().0,
            "https://example.com/c#end"
        );
        assert_eq!(hop(200, "/c", "GET"), None);
        assert_eq!(hop(304, "/c", "GET"), None);
    }

    #[test]
    fn hops_drop_body_headers_and_cross_origin_credentials() {
        let from = Url::parse("https://example.com/form").unwrap();
        let redirect = next(
            302,
            &[Field::new("location", "https://other.example/done")],
            &from,
            "POST",
        )
        .unwrap()
        .unwrap();
        let mut headers = vec![
            Field::new("content-type", "application/x-www-form-urlencoded"),
            Field::new("origin", "https://example.com"),
            Field::new("authorization", "Bearer x"),
            Field::new("x-kept", "1"),
        ];
        redirect.carry(&mut headers, &from);
        assert_eq!(headers, [Field::new("x-kept", "1")]);
    }

    fn carried(status: u16, to: &str, method: &str) -> Vec<Field> {
        let from = Url::parse("https://example.com/form").unwrap();
        let redirect = next(
            status,
            &[Field::new("location", to.to_owned())],
            &from,
            method,
        )
        .unwrap()
        .unwrap();
        let mut headers = vec![
            Field::new("origin", "https://example.com"),
            Field::new("content-type", "text/plain"),
        ];
        redirect.carry(&mut headers, &from);
        headers
    }

    #[test]
    fn origin_turns_null_across_origins_and_goes_with_a_method_change() {
        assert_eq!(
            carried(307, "https://other.example/", "POST"),
            [
                Field::new("origin", "null"),
                Field::new("content-type", "text/plain")
            ]
        );
        assert_eq!(
            carried(308, "/same", "PUT"),
            [
                Field::new("origin", "https://example.com"),
                Field::new("content-type", "text/plain")
            ]
        );
        assert_eq!(carried(303, "/same", "PUT"), []);
    }
}
