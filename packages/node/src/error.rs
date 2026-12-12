use napi::Status;
use serde_json::{Value, json};

/// Carries a `twinr::Error` to `index.js`, which raises the typed error class for its `code`.
///
/// napi-rs rejects a promise only with its own `Error`, whose `code` is a napi status, so the
/// reason holds a JSON object: `code` names the `twinr::Error` variant, `message` is its text,
/// and the variant's fields follow in camelCase.
pub(crate) fn to_js(error: &twinr::Error) -> napi::Error {
    let (code, fields) = describe(error);
    let mut detail = json!({ "code": code, "message": error.to_string() });
    if let (Value::Object(detail), Value::Object(fields)) = (&mut detail, fields) {
        detail.extend(fields);
    }
    napi::Error::new(Status::GenericFailure, detail.to_string())
}

fn describe(error: &twinr::Error) -> (&'static str, Value) {
    use twinr::Error as E;
    let none = Value::Null;
    match error {
        E::PersonaJson(_) => ("PersonaJson", none),
        E::InvalidPersona(_) => ("InvalidPersona", none),
        E::NoBrowser => ("NoBrowser", none),
        E::NoOs => ("NoOs", none),
        E::NoProfile {
            browser,
            os,
            version,
            oldest,
            newest,
        } => (
            "NoProfile",
            json!({ "browser": browser.key(), "os": os.key(), "version": version, "oldest": oldest, "newest": newest }),
        ),
        E::InvalidLocale(_) => ("InvalidLocale", none),
        E::Conflict(_) => ("Conflict", none),
        E::Tls(_) => ("Tls", none),
        E::InvalidUrl(_) => ("InvalidUrl", none),
        E::UnsupportedScheme(_) => ("UnsupportedScheme", none),
        E::InvalidProxy(_) => ("InvalidProxy", none),
        E::ProxyRefused(status) => ("ProxyRefused", json!({ "status": status })),
        E::ProxyFailed(_) => ("ProxyFailed", none),
        E::PrivateAddress { host, via } => ("PrivateAddress", json!({ "host": host, "via": via })),
        E::Io(_) => ("Io", none),
        E::ConnectTimeout { origin } => ("ConnectTimeout", json!({ "origin": origin })),
        E::Timeout => ("Timeout", none),
        E::Overloaded { site, lane } => ("Overloaded", json!({ "site": site, "lane": lane })),
        E::BodyTooLarge { limit } => ("BodyTooLarge", json!({ "limit": limit })),
        E::Http1 { origin, persona } => ("Http1", json!({ "origin": origin, "persona": persona })),
        E::H1(_) => ("H1", none),
        E::H2(_) => ("H2", none),
        E::TooManyRedirects(limit) => ("TooManyRedirects", json!({ "limit": limit })),
        E::Decode { coding, .. } => ("Decode", json!({ "coding": coding })),
        E::InvalidHeader(_) => ("InvalidHeader", none),
        E::InvalidBody(_) => ("InvalidBody", none),
        E::Cookie(_) => ("Cookie", none),
        E::Checkpoint(_) => ("Checkpoint", none),
    }
}
