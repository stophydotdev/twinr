use super::Headers;
use super::headers::{headed, is_client_hint};
use crate::http1::Http1Request;
use crate::{Capture, Error};

type Slots = Vec<(String, Option<String>)>;

const NO_HTTP1: &str = "http/1.1: no navigation over TLS or over plain http, so the profile cannot speak HTTP/1.1 there";

/// Fills both HTTP/1.1 templates of `headers` from `captures`, noting a missing one, and returns
/// the index of the capture each came from.
pub(super) fn templates(
    captures: &[Capture],
    headers: &mut Headers,
    notes: &mut Vec<String>,
) -> Result<(Option<usize>, Option<usize>), Error> {
    let secure = template(captures, true, &headers.navigation)?;
    let insecure = template(captures, false, &headers.navigation)?;
    if secure.is_none() || insecure.is_none() {
        notes.push(NO_HTTP1.to_owned());
    }
    let (http1, http1_golden) = secure.unzip();
    let (http1_insecure, plain_golden) = insecure.unzip();
    headers.http1 = http1.unwrap_or_default();
    headers.http1_insecure = http1_insecure.unwrap_or_default();
    Ok((http1_golden, plain_golden))
}

/// The HTTP/1.1 navigation template of the captures over TLS when `secure`, or over plain `http`
/// otherwise, and the index of the capture it came from; `None` when none navigated.
///
/// The navigation `GET /` gives the order, casing and values; the form submission on its
/// connection adds the slots of what only a form sends, such as `Cookie` and `Origin`, as the
/// browser cased them; and the HTTP/2 `navigation` template places the rest of its slots, such as
/// the client hints a server asks for, which plain `http` never sends. `Host` is a slot the
/// session fills.
///
/// A form ordered apart from the navigation, as Safari's is, gets a template of its own, so it
/// lends this one only the case its headers are named in, wherever it was sent.
fn template(
    captures: &[Capture],
    secure: bool,
    navigation: &[(String, Option<String>)],
) -> Result<Option<(Slots, usize)>, Error> {
    let navigated = captures.iter().enumerate().find_map(|(index, capture)| {
        let kind = capture.tls.is_some() == secure && capture.error.is_none();
        let requests = capture.http1.as_ref().filter(|_| kind)?;
        let first = requests.first()?;
        let navigates = first.method() == "GET" && first.target() == "/";
        navigates.then_some((index, requests))
    });
    let Some((index, requests)) = navigated else {
        return Ok(None);
    };
    let get = requests
        .first()
        .ok_or_else(|| Error::Profile("no request".to_owned()))?;
    let mut template = Vec::new();
    for (name, value) in get.fields() {
        let value = headed(name, value)?;
        let value = (!name.eq_ignore_ascii_case("host")).then_some(value);
        template.push((name.to_owned(), value));
    }
    let form = requests.iter().find(|request| request.method() == "POST");
    if let Some(form) = form.filter(|form| agrees(&template, form)) {
        let names: Vec<&str> = form.fields().map(|(name, _)| name).collect();
        place(&mut template, &names, |_| true);
    }
    let same_kind = captures
        .iter()
        .filter(|capture| capture.tls.is_some() == secure && capture.error.is_none());
    let mut forms = same_kind
        .filter_map(|capture| capture.http1.as_ref())
        .flatten();
    let cased_by = forms.find(|request| request.method() == "POST");
    let cased = |name: &str| {
        let mut sent = cased_by.into_iter().flat_map(Http1Request::fields);
        let sent = sent.find(|(header, _)| header.eq_ignore_ascii_case(name));
        sent.map_or_else(|| name.to_owned(), |(header, _)| header.to_owned())
    };
    let names: Vec<String> = navigation.iter().map(|(name, _)| cased(name)).collect();
    let names: Vec<&str> = names.iter().map(String::as_str).collect();
    place(&mut template, &names, |name| {
        let lowered = name.to_ascii_lowercase();
        let slot = navigation.contains(&(lowered.clone(), None));
        slot && (secure || !is_client_hint(&lowered))
    });
    Ok(Some((template, index)))
}

/// Whether `form` sends the headers it shares with `template` in the template's order.
fn agrees(template: &Slots, form: &Http1Request) -> bool {
    let at = |name: &str| {
        template
            .iter()
            .position(|(slot, _)| slot.eq_ignore_ascii_case(name))
    };
    let shared: Vec<usize> = form.fields().filter_map(|(name, _)| at(name)).collect();
    shared.is_sorted()
}

/// Adds a null slot for each of `names` the template lacks and `wanted` takes, after the nearest
/// name before it in `names` that the template has, or else before the nearest after it.
pub(super) fn place(template: &mut Slots, names: &[&str], wanted: impl Fn(&str) -> bool) {
    let at = |slots: &Slots, name: &str| {
        let mut slots = slots.iter();
        slots.position(|(slot, _)| slot.eq_ignore_ascii_case(name))
    };
    for (index, missing) in names.iter().enumerate() {
        if at(template, missing).is_some() || !wanted(missing) {
            continue;
        }
        let (before, after) = names.split_at(index);
        let earlier = before.iter().rev().find_map(|name| at(template, name));
        let later = after.iter().find_map(|name| at(template, name));
        let position = earlier.map_or(later.unwrap_or(template.len()), |earlier| earlier + 1);
        template.insert(position, ((*missing).to_owned(), None));
    }
}

#[cfg(test)]
mod tests {
    use super::place;

    #[test]
    fn missing_slots_go_after_their_nearest_earlier_neighbour_or_before_the_later() {
        let mut template = vec![
            ("Host".to_owned(), None),
            ("Accept".to_owned(), Some("*/*".to_owned())),
        ];
        let order = ["content-length", "host", "cookie", "skipped", "accept", "x"];
        place(&mut template, &order, |name| name != "skipped");
        let placed: Vec<&str> = template.iter().map(|(name, _)| name.as_str()).collect();
        assert_eq!(placed, ["content-length", "Host", "cookie", "Accept", "x"]);
    }
}
