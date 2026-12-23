use crate::h2::Field;

use crate::error::Error;
use crate::session::Inner;

const SET_BY_SESSION: [&str; 3] = ["cookie", "content-length", "host"];

const CONNECTION_SPECIFIC: [&str; 5] = [
    "connection",
    "keep-alive",
    "transfer-encoding",
    "upgrade",
    "te",
];

const FOR_THE_PROXY: [&str; 2] = ["proxy-authorization", "proxy-connection"];

const IDENTITY: [&str; 3] = ["user-agent", "accept-language", "priority"];

pub(super) fn checked(headers: Vec<Field>, inner: &Inner) -> Result<Vec<Field>, Error> {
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
            let reason = format!("{name:?} is connection-specific, which HTTP/2 cannot carry");
            return Err(Error::InvalidHeader(reason));
        }
        let sent = || {
            let template = inner.template.iter().find(|(slot, _)| *slot == field.name);
            let default = template.and_then(|(_, value)| value.as_deref());
            default.or_else(|| inner.persona.client_hint(&field.name).map(str::as_bytes))
        };
        if is_identity(&name) && sent() != Some(&field.value[..]) {
            let value = String::from_utf8_lossy(&field.value);
            let persona = &inner.persona.name;
            let reason = format!("{name}: {value:?} is not what persona {persona} sends");
            return Err(Error::Conflict(reason));
        }
        if !is(&FOR_THE_PROXY) {
            kept.push(field);
        }
    }
    Ok(kept)
}

fn is_identity(name: &str) -> bool {
    IDENTITY.contains(&name) || name.starts_with("sec-ch-ua")
}

/// `headers` with each of `overrides` in place of a header of the same name.
pub(super) fn overridden(
    mut headers: Vec<Field>,
    overrides: Vec<Field>,
) -> Result<Vec<Field>, Error> {
    for field in overrides {
        let name = String::from_utf8_lossy(&field.name);
        if !is_identity(&name) {
            let reason = format!("{name:?} is not an identity header; set it with header()");
            return Err(Error::InvalidHeader(reason));
        }
        headers.retain(|set| set.name != field.name);
        headers.push(field);
    }
    Ok(headers)
}
