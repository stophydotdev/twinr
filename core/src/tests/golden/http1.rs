use twinr_capture::Capture;
use twinr_capture::http1::Http1Request;
use twinr_h2::Field;

use crate::http1::{encode, ordered, template};
use crate::{Browser, Os};

const HTTP1: &str = include_str!("../../../../profiles/chrome/159.http1.capture.json");
const PLAIN: &str = include_str!("../../../../profiles/chrome/159.plain.capture.json");

/// What the session adds to a navigation, lowercased as it names them: the form's fields, and
/// `sec-fetch-site`, which only a secure context sends.
const ADDED: [&str; 8] = [
    "host",
    "content-length",
    "cache-control",
    "content-type",
    "origin",
    "sec-fetch-site",
    "referer",
    "cookie",
];

fn requests(capture: &str) -> (Http1Request, Http1Request) {
    let requests = Capture::from_json(capture).unwrap().http1.unwrap();
    let form = requests.iter().find(|request| request.method() == "POST");
    (requests[0].clone(), form.unwrap().clone())
}

fn added(request: &Http1Request, secure: bool) -> Vec<Field> {
    let value = |name: &str| match name {
        "sec-fetch-site" if !secure => Some("same-origin"),
        _ => request.header(name),
    };
    let added = ADDED
        .iter()
        .filter_map(|name| Some(Field::new(*name, value(name)?.to_owned())));
    added.collect()
}

/// The capture's form, as twinr sends it: a user's submission, with the `Sec-Fetch-User: ?1` a
/// script's lacks, which only a secure context sends.
fn user_submitted(form: &Http1Request, secure: bool) -> String {
    let mut head = form.head.replace("HeadlessChrome/", "Chrome/");
    if secure {
        let mode = "Sec-Fetch-Mode: navigate\r\n";
        head = head.replacen(mode, &format!("{mode}Sec-Fetch-User: ?1\r\n"), 1);
    }
    head
}

#[test]
fn chrome_159_http1_navigations_and_forms_match_the_capture_byte_for_byte() {
    let chrome = crate::catalog::persona(Browser::Chrome, Os::Linux, Some(159)).unwrap();
    let navigation = template(
        &chrome
            .headers
            .navigation
            .iter()
            .map(|(name, value)| (name.as_str().to_owned(), value.clone()))
            .collect::<Vec<_>>(),
    );
    for (capture, slots, secure) in [
        (HTTP1, &chrome.headers.http1, true),
        (PLAIN, &chrome.headers.http1_insecure, false),
    ] {
        let template = template(slots);
        let (get, form) = requests(capture);
        let sent = |request: &Http1Request| {
            let fields = ordered(&template, &navigation, added(request, secure));
            let target = request.target();
            let head = encode(request.method(), target, &fields, &request.body.0).unwrap();
            String::from_utf8(head).unwrap()
        };
        let headed = get.head.replace("HeadlessChrome/", "Chrome/");
        assert_eq!(sent(&get), headed, "secure: {secure}");
        let expected = [user_submitted(&form, secure).as_bytes(), &form.body.0].concat();
        assert_eq!(sent(&form), String::from_utf8(expected).unwrap());
    }
}
