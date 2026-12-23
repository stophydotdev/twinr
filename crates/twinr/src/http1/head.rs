use crate::h2::Field;
use bytes::Bytes;

use crate::error::Error;
use crate::session::Template;

/// A persona's HTTP/1.1 template with each value given as bytes, names as the browser cases them.
pub(crate) fn template(slots: &[(String, Option<String>)]) -> Template {
    let slots = slots.iter().map(|(name, value)| {
        let value = value.clone().map(Bytes::from);
        (Bytes::from(name.clone()), value)
    });
    slots.collect()
}

/// The fields a request sends, in `template`'s order and casing: each slot takes the `given`
/// field its name matches without case, or else its default. A given field no slot names goes
/// after them, unless `navigation` names it. Over HTTP/1.1 `navigation` is the HTTP/2 template:
/// the browser sends a field only it names only over HTTP/2 or to a secure context, as Chrome
/// drops `priority` over HTTP/1.1, and `sec-fetch-*` and client hints over plain `http`.
pub(crate) fn ordered(
    template: &[(Bytes, Option<Bytes>)],
    navigation: &[(Bytes, Option<Bytes>)],
    given: Vec<Field>,
) -> Vec<Field> {
    let mut fields = Vec::with_capacity(template.len() + given.len());
    fields.extend(template.iter().filter_map(|(name, default)| {
        let set = given
            .iter()
            .find(|field| name.eq_ignore_ascii_case(&field.name));
        let value = set
            .map(|field| field.value.clone())
            .or_else(|| default.clone())?;
        Some(Field::new(name.clone(), value))
    }));
    let browsers = |field: &Field| {
        let mut slots = template.iter().chain(navigation);
        slots.any(|(slot, _)| slot.eq_ignore_ascii_case(&field.name))
    };
    fields.extend(given.into_iter().filter(|field| !browsers(field)));
    fields
}

/// The request line, `fields` and `body`, written into one buffer to go out in one write.
///
/// # Errors
///
/// [`Error::InvalidHeader`] for a method or header name that is not a token, or a value holding
/// CR, LF or NUL, which would let one request smuggle another.
pub(crate) fn encode(
    method: &str,
    target: &str,
    fields: &[Field],
    body: &[u8],
) -> Result<Vec<u8>, Error> {
    if !is_token(method.as_bytes()) {
        return Err(Error::InvalidHeader(format!(
            "method {method:?} is not a token"
        )));
    }
    let lines: usize = fields
        .iter()
        .map(|field| field.name.len() + field.value.len() + 4)
        .sum();
    let mut out = Vec::with_capacity(method.len() + target.len() + lines + body.len() + 13);
    for part in [method.as_bytes(), b" ", target.as_bytes(), b" HTTP/1.1\r\n"] {
        out.extend_from_slice(part);
    }
    for field in fields {
        if !is_token(&field.name) || field.value.iter().any(|byte| b"\r\n\0".contains(byte)) {
            let name = String::from_utf8_lossy(&field.name);
            return Err(Error::InvalidHeader(format!(
                "{name:?} cannot go over HTTP/1.1"
            )));
        }
        for part in [&field.name[..], b": ", &field.value, b"\r\n"] {
            out.extend_from_slice(part);
        }
    }
    out.extend_from_slice(b"\r\n");
    out.extend_from_slice(body);
    Ok(out)
}

/// Whether `name` is an RFC 9110 token, as a method and a field name must be.
pub(crate) fn is_token(name: &[u8]) -> bool {
    let symbol = |byte: &u8| b"!#$%&'*+-.^_`|~".contains(byte);
    !name.is_empty()
        && name
            .iter()
            .all(|byte| byte.is_ascii_alphanumeric() || symbol(byte))
}

#[cfg(test)]
mod tests {
    use crate::h2::Field;
    use bytes::Bytes;

    use super::{encode, ordered};
    use crate::Error;

    fn slots(names: &[(&str, Option<&str>)]) -> crate::session::Template {
        let slot = |&(name, value): &(&str, Option<&str>)| {
            (
                Bytes::from(name.to_owned()),
                value.map(|value| Bytes::from(value.to_owned())),
            )
        };
        names.iter().map(slot).collect()
    }

    #[test]
    fn slots_keep_the_template_case_and_browser_headers_it_lacks_are_dropped() {
        let template = slots(&[("Host", None), ("Accept", Some("*/*")), ("Cookie", None)]);
        let navigation = slots(&[("accept", Some("*/*")), ("priority", Some("u=0, i"))]);
        let given = ["cookie", "x-extra", "priority", "host"].map(|name| Field::new(name, "1"));
        let fields = ordered(&template, &navigation, given.into());
        let sent: Vec<(&[u8], &[u8])> = fields
            .iter()
            .map(|field| (&field.name[..], &field.value[..]))
            .collect();
        let expected: [(&[u8], &[u8]); 4] = [
            (b"Host", b"1"),
            (b"Accept", b"*/*"),
            (b"Cookie", b"1"),
            (b"x-extra", b"1"),
        ];
        assert_eq!(sent, expected);
    }

    #[test]
    fn the_head_goes_in_one_buffer_and_nothing_can_split_it() {
        let fields = [Field::new("Host", "a.test"), Field::new("x", "1")];
        let head = encode("POST", "/f?q=1", &fields, b"body").unwrap();
        assert_eq!(
            head,
            b"POST /f?q=1 HTTP/1.1\r\nHost: a.test\r\nx: 1\r\n\r\nbody"
        );
        for (method, field) in [
            ("GET", Field::new("x", "1\r\nInjected: 1")),
            ("GET", Field::new("x", "1\n")),
            ("GET", Field::new("x", "\0")),
            ("GET", Field::new("bad name", "1")),
            ("GET", Field::new("", "1")),
            ("GET /x HTTP/1.1\r\n", Field::new("x", "1")),
        ] {
            let failed = encode(method, "/", &[field], b"");
            assert!(matches!(failed, Err(Error::InvalidHeader(_))), "{failed:?}");
        }
    }
}
