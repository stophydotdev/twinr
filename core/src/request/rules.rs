//! What a request may set itself: checked before anything is dialed.

use twinr_h2::Field;

use crate::error::Error;
use crate::session::Settings;

/// Headers the session sets itself: `cookie` from the jar, `content-length` from the body.
const SET_BY_SESSION: [&str; 2] = ["cookie", "content-length"];

/// Headers that belong to one HTTP/1.1 hop, which HTTP/2 cannot carry. Chrome never sends `te`
/// on a navigation, so `te: trailers` is refused too.
const CONNECTION_SPECIFIC: [&str; 5] = [
    "connection",
    "keep-alive",
    "transfer-encoding",
    "upgrade",
    "te",
];

/// Headers meant for a proxy, which must never reach the origin.
const FOR_THE_PROXY: [&str; 2] = ["proxy-authorization", "proxy-connection"];

/// Headers that state the browser's identity: a request may repeat the persona's value, never
/// contradict it.
const IDENTITY: [&str; 3] = ["user-agent", "accept-language", "priority"];

/// The request's own headers, with every one meant for a proxy dropped.
///
/// # Errors
///
/// [`Error::InvalidHeader`] for a header the session sets itself or one HTTP/2 cannot carry, and
/// [`Error::Conflict`] for a `user-agent`, `accept-language`, `priority` or `sec-ch-ua*` value
/// that differs from what the session sends.
pub(crate) fn checked(headers: Vec<Field>, settings: &Settings) -> Result<Vec<Field>, Error> {
    let mut kept = Vec::with_capacity(headers.len());
    for field in headers {
        let name = String::from_utf8_lossy(&field.name);
        let is = |names: &[&str]| names.contains(&name.as_ref());
        if is(&SET_BY_SESSION) {
            return Err(Error::InvalidHeader(format!(
                "the session sets {name:?} itself"
            )));
        }
        if is(&CONNECTION_SPECIFIC) {
            return Err(Error::InvalidHeader(format!(
                "{name:?} is connection-specific, which HTTP/2 cannot carry"
            )));
        }
        if is(&FOR_THE_PROXY) {
            continue;
        }
        if (is(&IDENTITY) || name.starts_with("sec-ch-ua"))
            && sent(settings, &field.name) != Some(&field.value[..])
        {
            return Err(Error::Conflict(format!(
                "{name}: {:?} is not what persona {} sends",
                String::from_utf8_lossy(&field.value),
                settings.persona.name
            )));
        }
        kept.push(field);
    }
    Ok(kept)
}

/// The value the session sends for `name`: its template default, or the persona's client hint.
fn sent<'a>(settings: &'a Settings, name: &[u8]) -> Option<&'a [u8]> {
    settings
        .template
        .iter()
        .find(|slot| slot.name == name)
        .and_then(|slot| slot.value.as_deref())
        .or_else(|| settings.persona.client_hint(name).map(str::as_bytes))
}
