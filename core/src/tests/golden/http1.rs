use std::sync::Arc;
use std::thread;

use boring::x509::X509;
use twinr_capture::Capture;
use twinr_capture::http1::Http1Request;
use twinr_capture::server::CaptureServer;
use twinr_h2::Field;
use twinr_tls::Roots;

use crate::http1::{encode, ordered, template};
use crate::tests::server::mapping_proxy;
use crate::{Browser, Os, PrivateAddresses, Session};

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

/// A session sends the capture's navigation and then its form on the same connection, by TLS and
/// by plain `http` to the host the capture used, which a proxy maps to a local capture server.
#[tokio::test(flavor = "multi_thread")]
async fn a_chrome_159_session_over_http1_sends_the_capture_byte_for_byte() {
    for (golden, secure) in [(HTTP1, true), (PLAIN, false)] {
        let (get, form) = requests(golden);
        let host = get.header("host").unwrap();
        let url = format!("{}://{host}/", if secure { "https" } else { "http" });
        let server = Arc::new(CaptureServer::bind("127.0.0.1:0").unwrap().http1());
        let pem = X509::from_der(server.certificate())
            .unwrap()
            .to_pem()
            .unwrap();
        let proxy = mapping_proxy(server.local_addr().unwrap().port()).await;
        let session = Session::builder()
            .browser(Browser::Chrome)
            .os(Os::Linux)
            .version(159);
        let session = session
            .roots(Roots::Pem(pem))
            .private_addresses(PrivateAddresses::Allow)
            .proxy(format!("http://127.0.0.1:{proxy}"));
        let session = session.build().unwrap();
        let capturing = thread::spawn(move || server.capture_next());
        session.get(&url).send().await.unwrap();
        let submitted = session.request("POST", &format!("{url}form"));
        let submitted = submitted.header("referer", url.clone());
        let submitted = submitted.header(
            "content-type",
            form.header("content-type").unwrap().to_owned(),
        );
        submitted.body(form.body.0.clone()).send().await.unwrap();
        let ours = capturing.join().unwrap().unwrap().http1.unwrap();
        let heads: Vec<&str> = ours.iter().map(|request| request.head.as_str()).collect();
        let navigation = get.head.replace("HeadlessChrome/", "Chrome/");
        assert_eq!(
            heads,
            [navigation, user_submitted(&form, secure)],
            "secure: {secure}"
        );
        assert_eq!(ours[1].body, form.body);
    }
}
