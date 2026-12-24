use twinr_h2::Field;

use crate::response::Response;

pub(crate) use preflight::{Ask, Leave, Leaves, is_safelisted};

/// Why a page may not read a response from another origin, or not ask for it, as Chrome judges it
/// by the Fetch standard's CORS protocol.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum CorsError {
    /// Only the page's own origin may answer, as for a worker's script.
    #[error("only the page's own origin may answer this request")]
    OtherOrigin,
    /// A redirect to another origin names a user or password.
    #[error("the redirect names credentials in its URL")]
    RedirectCredentials,
    /// The response has no `access-control-allow-origin`.
    #[error("the response has no access-control-allow-origin")]
    NoAllowOrigin,
    /// `access-control-allow-origin` is `*`, which allows no request with credentials.
    #[error("access-control-allow-origin is *, which allows no credentials")]
    WildcardWithCredentials,
    /// `access-control-allow-origin` is this rather than the page's origin.
    #[error("access-control-allow-origin is {0:?}, not the page's origin")]
    AllowOrigin(String),
    /// A request with credentials was answered without `access-control-allow-credentials: true`.
    #[error("access-control-allow-credentials is not true")]
    AllowCredentials,
    /// The preflight was answered with this status rather than one from 200 to 299.
    #[error("the preflight was answered with {0}")]
    PreflightStatus(u16),
    /// This header of the preflight's answer is not a list of names.
    #[error("the preflight's {0} is not a list of names")]
    InvalidList(&'static str),
    /// The preflight's `access-control-allow-methods` does not allow this method.
    #[error("the preflight does not allow the method {0}")]
    Method(String),
    /// The preflight's `access-control-allow-headers` does not allow this header.
    #[error("the preflight does not allow the header {0}")]
    Header(String),
}

/// The response headers a page may read from another origin that exposes none.
const READABLE: [&str; 7] = [
    "cache-control",
    "content-language",
    "content-length",
    "content-type",
    "expires",
    "last-modified",
    "pragma",
];

/// The Fetch standard's CORS check, as Chromium's `cors::CheckAccess` runs it: whether an answer
/// with `headers` lets `origin` read it, for a request that `includes` credentials.
pub(crate) fn check(headers: &[Field], origin: &str, includes: bool) -> Result<(), CorsError> {
    match joined(headers, "access-control-allow-origin").as_deref() {
        None => return Err(CorsError::NoAllowOrigin),
        Some("*") if includes => return Err(CorsError::WildcardWithCredentials),
        Some(allowed) if allowed != "*" && allowed != origin => {
            return Err(CorsError::AllowOrigin(allowed.to_owned()));
        }
        Some(_) => {}
    }
    let credentials = joined(headers, "access-control-allow-credentials");
    if includes && credentials.as_deref() != Some("true") {
        return Err(CorsError::AllowCredentials);
    }
    Ok(())
}

/// Which part of a response a page sees, as the Fetch standard filters it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Tainting {
    /// All but its cookies.
    Basic,
    /// The headers CORS lists as safe and those the response exposes; `includes` when the request
    /// carried credentials, which `*` exposes nothing to.
    Cors { includes: bool },
    /// Nothing.
    Opaque,
}

impl Tainting {
    pub(crate) fn filter(self, response: &mut Response) {
        let exposed = "access-control-expose-headers";
        let exposed = names(&response.headers, exposed).unwrap_or_default();
        let shown = |name: &str| match self {
            Self::Basic => true,
            Self::Opaque => false,
            Self::Cors { includes } => {
                let mut exposed = exposed.iter();
                READABLE.contains(&name)
                    || exposed
                        .any(|each| each.eq_ignore_ascii_case(name) || each == "*" && !includes)
            }
        };
        response.headers.retain(|field| {
            let name = String::from_utf8_lossy(&field.name).to_ascii_lowercase();
            !matches!(name.as_str(), "set-cookie" | "set-cookie2") && shown(&name)
        });
        if self == Self::Opaque {
            response.status = 0;
            response.body.clear();
        }
    }
}

impl Response {
    /// Whether this is the opaque answer to a [`no_cors`](crate::RequestBuilder::no_cors) request
    /// to another origin, which tells the page only that something answered: its `status` is 0,
    /// its headers and body are empty, and its `url` is the request's.
    #[must_use]
    pub const fn is_opaque(&self) -> bool {
        self.status == 0
    }
}

/// Every value of the header `name` as one, as Chromium's `GetNormalizedHeader` joins them.
fn joined(headers: &[Field], name: &str) -> Option<String> {
    let values = headers.iter().filter(|field| field.name == name);
    let values: Vec<_> = values
        .map(|field| String::from_utf8_lossy(&field.value))
        .collect();
    (!values.is_empty()).then(|| values.join(", "))
}

/// The names the header `name` lists; `None` when one of them is not a name.
fn names(headers: &[Field], name: &str) -> Option<Vec<String>> {
    let list = joined(headers, name).unwrap_or_default();
    let listed = list
        .split(',')
        .map(str::trim)
        .filter(|each| !each.is_empty());
    let listed: Vec<String> = listed.map(str::to_owned).collect();
    let valid = |each: &String| crate::http1::is_token(each.as_bytes());
    listed.iter().all(valid).then_some(listed)
}

mod preflight;

#[cfg(test)]
mod tests;
