use napi::Status;
use napi_derive::napi;
use serde_json::{Value, json};

/// The `code` of a `TwinrError`: the `twinr::Error` variant it carries. `index.js` makes one
/// error class per value, so this enum is the only list of them.
#[napi(string_enum)]
#[derive(Debug)]
pub enum ErrorCode {
    PersonaJson,
    InvalidPersona,
    NoBrowser,
    NoOs,
    NoProfile,
    UserAgent,
    InvalidLocale,
    Conflict,
    Tls,
    InvalidUrl,
    UnsupportedScheme,
    InvalidProxy,
    ProxyTls,
    ProxyRefused,
    ProxyFailed,
    PrivateAddress,
    NoSuchHost,
    ResolverUnavailable,
    Io,
    ConnectTimeout,
    Timeout,
    HeaderTimeout,
    BodyIdleTimeout,
    Cancelled,
    BodyBudgetExceeded,
    Overloaded,
    BodyTooLarge,
    Http1,
    H1,
    H2,
    TooManyRedirects,
    Decode,
    InvalidHeader,
    Cookie,
    Checkpoint,
    NotCached,
    Blocked,
    Upload,
    UploadSpent,
    NoPage,
    NoSubresources,
    Cors,
    Json,
    WebSocket,
}

/// Carries a `twinr::Error` to `index.js`, which raises the typed error class for its `code`.
///
/// napi-rs rejects a promise only with its own `Error`, whose `code` is a napi status, so the
/// reason holds a JSON object: `code` names the `twinr::Error` variant, `message` is its text,
/// and the variant's fields follow in camelCase. A variant newer than [`ErrorCode`] rejects with
/// its message alone, which `index.js` raises as a plain `Error`.
pub(crate) fn to_js(error: &twinr::Error) -> napi::Error {
    let Some((code, fields)) = describe(error) else {
        return napi::Error::new(Status::GenericFailure, error.to_string());
    };
    let mut detail = json!({ "code": format!("{code:?}"), "message": error.to_string() });
    if let (Value::Object(detail), Value::Object(fields)) = (&mut detail, fields) {
        detail.extend(fields);
    }
    napi::Error::new(Status::GenericFailure, detail.to_string())
}

fn describe(error: &twinr::Error) -> Option<(ErrorCode, Value)> {
    use ErrorCode as C;
    use twinr::Error as E;
    let none = Value::Null;
    Some(match error {
        E::PersonaJson(_) => (C::PersonaJson, none),
        E::InvalidPersona(_) => (C::InvalidPersona, none),
        E::NoBrowser => (C::NoBrowser, none),
        E::NoOs => (C::NoOs, none),
        E::NoProfile {
            browser,
            os,
            version,
            oldest,
            newest,
        } => (
            C::NoProfile,
            json!({ "browser": browser.key(), "os": os.key(), "version": version, "oldest": oldest, "newest": newest }),
        ),
        E::UserAgent(why) => (C::UserAgent, unmatched(why)),
        E::InvalidLocale(_) => (C::InvalidLocale, none),
        E::Conflict(_) => (C::Conflict, none),
        E::Tls(_) => (C::Tls, none),
        E::InvalidUrl(_) => (C::InvalidUrl, none),
        E::UnsupportedScheme(_) => (C::UnsupportedScheme, none),
        E::InvalidProxy(_) => (C::InvalidProxy, none),
        E::ProxyTls(_) => (C::ProxyTls, none),
        E::ProxyRefused(status) => (C::ProxyRefused, json!({ "status": status })),
        E::ProxyFailed(_) => (C::ProxyFailed, none),
        E::PrivateAddress { host, via } => (C::PrivateAddress, json!({ "host": host, "via": via })),
        E::NoSuchHost { host } => (C::NoSuchHost, json!({ "host": host })),
        E::ResolverUnavailable { host, .. } => (C::ResolverUnavailable, json!({ "host": host })),
        E::Io(_) => (C::Io, none),
        E::ConnectTimeout { origin } => (C::ConnectTimeout, json!({ "origin": origin })),
        E::Timeout => (C::Timeout, none),
        E::HeaderTimeout => (C::HeaderTimeout, none),
        E::BodyIdleTimeout(_) => (C::BodyIdleTimeout, none),
        E::Cancelled { status } => (C::Cancelled, json!({ "status": status })),
        E::BodyBudgetExceeded {
            limit,
            requested,
            available,
        } => (
            C::BodyBudgetExceeded,
            json!({ "limit": limit, "requested": requested, "available": available }),
        ),
        E::Overloaded { site, lane } => (C::Overloaded, json!({ "site": site, "lane": lane })),
        E::BodyTooLarge { limit } => (C::BodyTooLarge, json!({ "limit": limit })),
        E::Http1 { origin, persona } => (C::Http1, json!({ "origin": origin, "persona": persona })),
        E::H1(_) => (C::H1, none),
        E::H2(_) => (C::H2, none),
        E::TooManyRedirects(limit) => (C::TooManyRedirects, json!({ "limit": limit })),
        E::Decode { coding, reason } => (C::Decode, json!({ "coding": coding, "reason": reason })),
        E::InvalidHeader(_) => (C::InvalidHeader, none),
        E::Cookie(_) => (C::Cookie, none),
        E::Checkpoint(_) => (C::Checkpoint, none),
        E::NotCached => (C::NotCached, none),
        E::Blocked => (C::Blocked, none),
        E::Upload(_) => (C::Upload, none),
        E::UploadSpent => (C::UploadSpent, none),
        E::NoPage => (C::NoPage, none),
        E::NoSubresources { persona } => (C::NoSubresources, json!({ "persona": persona })),
        E::Cors {
            origin,
            status,
            reason,
        } => (
            C::Cors,
            json!({ "origin": origin, "status": status, "reason": reason.to_string() }),
        ),
        E::Json(_) => (C::Json, none),
        E::WebSocket(_) => (C::WebSocket, none),
        _ => return None,
    })
}

/// The fields of a `UserAgentError`: `reason` and what that reason names.
#[expect(
    clippy::match_same_arms,
    reason = "the wildcard arm is for reasons twinr adds later, and clippy::wildcard_enum_match_arm keeps the known ones out of it"
)]
fn unmatched(why: &twinr::Unmatched) -> Value {
    use twinr::Unmatched as U;
    let mut fields = json!({ "reason": why.key() });
    let named = match why {
        U::Derived { product, base } => json!({ "product": product, "base": base.key() }),
        U::UnknownOs { base } => json!({ "base": base.key() }),
        U::Differs { persona, expected } => json!({ "persona": persona, "expected": expected }),
        U::UnknownBrowser | U::Mobile | U::Hints(_) => Value::Null,
        _ => Value::Null,
    };
    if let (Value::Object(fields), Value::Object(named)) = (&mut fields, named) {
        fields.extend(named);
    }
    fields
}
