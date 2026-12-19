use super::Headers;
use super::headers::headed;
use crate::{Capture, Error};

type Slots = Vec<(String, Option<String>)>;

/// What a form sends only sometimes or with a value of its own: slots the session fills.
const VARYING: [&str; 6] = [
    "host",
    "content-type",
    "content-length",
    "origin",
    "referer",
    "cookie",
];

/// Fills the `POST` templates of `headers` from the form submissions in `captures`, each only when
/// the browser orders it otherwise than the `GET` template beside it, as Safari does.
pub(super) fn templates(captures: &[Capture], headers: &mut Headers) -> Result<(), Error> {
    let http2 = captures.iter().find_map(|capture| {
        let request = capture.http2.as_ref()?.request()?;
        let value = |name: &str| {
            let field = request.fields.iter().find(|field| field.name == name);
            field.map(|field| field.value.as_str())
        };
        let form = value(":method") == Some("POST") && value("sec-fetch-dest") == Some("document");
        let fields = request
            .fields
            .iter()
            .filter(|field| !field.name.starts_with(':'));
        form.then(|| {
            fields
                .map(|field| (field.name.clone(), field.value.clone()))
                .collect()
        })
    });
    headers.navigation_post = differing(http2, &headers.navigation)?;
    headers.http1_post = differing(http1(captures, true), &headers.http1)?;
    headers.http1_insecure_post = differing(http1(captures, false), &headers.http1_insecure)?;
    Ok(())
}

/// The fields of the first form submitted over HTTP/1.1, by TLS when `secure`.
fn http1(captures: &[Capture], secure: bool) -> Option<Vec<(String, String)>> {
    captures.iter().find_map(|capture| {
        let kind = capture.tls.is_some() == secure && capture.error.is_none();
        let requests = capture.http1.as_ref().filter(|_| kind)?;
        let form = requests.iter().find(|request| request.method() == "POST")?;
        let fields = form.fields();
        Some(
            fields
                .map(|(name, value)| (name.to_owned(), value.to_owned()))
                .collect(),
        )
    })
}

/// The template `form` sends, its varying headers as slots and the rest valued as `get` values
/// them, or as sent when `get` lacks them; empty when `get` already orders every header `form`
/// sends the same way.
fn differing(form: Option<Vec<(String, String)>>, get: &Slots) -> Result<Slots, Error> {
    let Some(form) = form else {
        return Ok(Vec::new());
    };
    let in_get = |name: &str| {
        get.iter()
            .position(|(slot, _)| slot.eq_ignore_ascii_case(name))
    };
    let mut template = Vec::new();
    for (name, value) in &form {
        let varying = VARYING.contains(&name.to_ascii_lowercase().as_str());
        let value = match in_get(name) {
            _ if varying => None,
            Some(at) => get.get(at).and_then(|(_, default)| default.clone()),
            None => Some(headed(name, value)?),
        };
        template.push((name.clone(), value));
    }
    let positions: Option<Vec<usize>> = form.iter().map(|(name, _)| in_get(name)).collect();
    let ordered = positions.is_some_and(|positions| positions.is_sorted());
    Ok(if ordered { Vec::new() } else { template })
}

#[cfg(test)]
mod tests {
    use super::differing;

    fn slots(names: &[(&str, Option<&str>)]) -> Vec<(String, Option<String>)> {
        let owned = names
            .iter()
            .map(|(name, value)| ((*name).to_owned(), value.map(str::to_owned)));
        owned.collect()
    }

    fn sent(names: &[(&str, &str)]) -> Vec<(String, String)> {
        let sent = names
            .iter()
            .map(|(name, value)| ((*name).to_owned(), (*value).to_owned()));
        sent.collect()
    }

    #[test]
    fn a_form_in_the_get_order_needs_no_template_and_one_reordered_does() {
        let get = slots(&[
            ("sec-fetch-dest", Some("document")),
            ("accept", Some("text/html")),
            ("sec-fetch-site", Some("none")),
            ("content-type", None),
            ("cookie", None),
        ]);
        let in_order = sent(&[
            ("accept", "text/html"),
            ("content-type", "x"),
            ("cookie", "a=1"),
        ]);
        assert_eq!(differing(Some(in_order), &get).unwrap(), Vec::new());
        let reordered = Some(sent(&[
            ("accept", "text/html"),
            ("content-type", "application/x-www-form-urlencoded"),
            ("origin", "https://a.test"),
            ("sec-fetch-site", "same-origin"),
            ("sec-fetch-dest", "document"),
            ("x-new", "1"),
            ("cookie", "a=1"),
        ]));
        let expected = slots(&[
            ("accept", Some("text/html")),
            ("content-type", None),
            ("origin", None),
            ("sec-fetch-site", Some("none")),
            ("sec-fetch-dest", Some("document")),
            ("x-new", Some("1")),
            ("cookie", None),
        ]);
        assert_eq!(differing(reordered, &get).unwrap(), expected);
        assert_eq!(differing(None, &get).unwrap(), Vec::new());
    }
}
