use std::fs;
use std::sync::Arc;
use std::thread;

use boring::x509::X509;
use twinr_capture::Capture;
use twinr_capture::http1::Http1Request;
use twinr_capture::server::CaptureServer;
use twinr_h2::Field;
use twinr_tls::Roots;

use crate::http1::{encode, ordered, template};
use crate::session::Template;
use crate::tests::profiles::{directory, http1_profiles, profile};
use crate::tests::server::Proxy;
use crate::{Browser, PrivateAddresses, Session};

fn captures((browser, major): (Browser, u32)) -> (String, String) {
    let read = |kind: &str| {
        let name = format!("{major}.{kind}.capture.json");
        fs::read_to_string(directory(browser).join(name)).unwrap()
    };
    (read("http1"), read("plain"))
}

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
        "sec-fetch-site" if !secure => request.header(name).or(Some("same-origin")),
        _ => request.header(name),
    };
    let added = ADDED
        .iter()
        .filter_map(|name| Some(Field::new(*name, value(name)?.to_owned())));
    added.collect()
}

/// The capture's form, as twinr sends it: a user's submission, with the `Sec-Fetch-User: ?1` a
/// script's lacks, which only a secure context sends, after the header the navigation sent it
/// after.
fn user_submitted(form: &Http1Request, navigation: &Http1Request, secure: bool) -> String {
    let mut head = form.head.replace("HeadlessChrome/", "Chrome/");
    let user = "Sec-Fetch-User: ?1\r\n";
    let lines: Vec<&str> = navigation.head.split_inclusive("\r\n").collect();
    let before = lines.iter().position(|line| *line == user);
    let before = before.and_then(|at| lines.get(at.checked_sub(1)?));
    if let (true, Some(before)) = (secure, before) {
        let name = before.split(':').next().unwrap_or_default();
        let line = head
            .split_inclusive("\r\n")
            .find(|line| line.starts_with(name));
        let line = line.unwrap_or_default().to_owned();
        head = head.replacen(&line, &format!("{line}{user}"), 1);
    }
    head
}

/// The HTTP/1.1 and HTTP/2 templates a persona sends a navigation and a form with.
struct Templates<'a> {
    get: &'a Template,
    form: &'a Template,
    navigation: &'a Template,
    form_navigation: &'a Template,
}

/// The head, and the body of a form, twinr sends for `request` with `templates`.
fn sent(request: &Http1Request, templates: &Templates<'_>, secure: bool) -> String {
    let (template, navigation) = if request.method() == "POST" {
        (templates.form, templates.form_navigation)
    } else {
        (templates.get, templates.navigation)
    };
    let fields = ordered(template, navigation, added(request, secure));
    let head = encode(request.method(), request.target(), &fields, &request.body.0).unwrap();
    String::from_utf8(head).unwrap()
}

#[test]
fn every_profiles_http1_navigations_and_forms_match_its_capture_byte_for_byte() {
    for profile in http1_profiles() {
        navigations_and_forms_match(profile);
    }
}

fn navigations_and_forms_match((browser, major): (Browser, u32)) {
    let persona = profile(browser, major);
    let (http1, plain) = captures((browser, major));
    let headers = &persona.headers;
    let owned = |slots: &[(twinr_h2::FieldName, Option<String>)]| {
        let slots = slots.iter();
        template(
            &slots
                .map(|(name, value)| (name.as_str().to_owned(), value.clone()))
                .collect::<Vec<_>>(),
        )
    };
    let navigation = owned(&headers.navigation);
    let post_navigation = owned(&headers.navigation_post);
    let form_navigation = if post_navigation.is_empty() {
        &navigation
    } else {
        &post_navigation
    };
    for (capture, slots, post, secure) in [
        (&http1, &headers.http1, &headers.http1_post, true),
        (
            &plain,
            &headers.http1_insecure,
            &headers.http1_insecure_post,
            false,
        ),
    ] {
        let get_template = template(slots);
        let post_template = template(post);
        let templates = Templates {
            get: &get_template,
            form: if post_template.is_empty() {
                &get_template
            } else {
                &post_template
            },
            navigation: &navigation,
            form_navigation,
        };
        let (get, form) = requests(capture);
        let sent = |request: &Http1Request| sent(request, &templates, secure);
        let headed = get.head.replace("HeadlessChrome/", "Chrome/");
        assert_eq!(sent(&get), headed, "{browser} {major}, secure: {secure}");
        let submitted = user_submitted(&form, &get, secure);
        let expected = [submitted.as_bytes(), &form.body.0].concat();
        assert_eq!(sent(&form), String::from_utf8(expected).unwrap());
    }
}

/// `head` with Brave's `accept-language` q-values masked: Brave draws them anew for each profile
/// and site, so its HTTP/2 and HTTP/1.1 captures, from separate launches, disagree there.
fn unfarbled(browser: Browser, head: &str) -> String {
    if browser != Browser::Brave {
        return head.to_owned();
    }
    let lines = head.split("\r\n").map(|line| {
        if line.starts_with("Accept-Language: ") {
            "Accept-Language: <farbled>"
        } else {
            line
        }
    });
    lines.collect::<Vec<_>>().join("\r\n")
}

/// A session sends the capture's navigation and then its form on the same connection, by TLS and
/// by plain `http` to the host the capture used, which a proxy maps to a local capture server.
#[tokio::test(flavor = "multi_thread")]
async fn every_profiles_session_over_http1_sends_the_capture_byte_for_byte() {
    for profile in http1_profiles() {
        session_sends_the_capture(profile).await;
    }
}

async fn session_sends_the_capture((browser, major): (Browser, u32)) {
    let (http1, plain) = captures((browser, major));
    for (golden, secure) in [(&http1, true), (&plain, false)] {
        let (get, form) = requests(golden);
        let host = get.header("host").unwrap();
        let url = format!("{}://{host}/", if secure { "https" } else { "http" });
        let server = Arc::new(CaptureServer::bind("127.0.0.1:0").unwrap().http1());
        let pem = X509::from_der(server.certificate())
            .unwrap()
            .to_pem()
            .unwrap();
        let proxy = Proxy::start(server.local_addr().unwrap().port(), None).await;
        let session = Session::builder().persona(profile(browser, major));
        let session = session
            .roots(Roots::Pem(pem))
            .private_addresses(PrivateAddresses::Allow)
            .proxy(proxy.url());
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
        let heads: Vec<String> = ours
            .iter()
            .map(|request| unfarbled(browser, &request.head))
            .collect();
        let navigation = get.head.replace("HeadlessChrome/", "Chrome/");
        let expected = [navigation, user_submitted(&form, &get, secure)];
        assert_eq!(
            heads,
            expected.map(|head| unfarbled(browser, &head)),
            "{browser} {major}, secure: {secure}"
        );
        assert_eq!(ours[1].body, form.body);
    }
}

/// Chromium orders a form's headers the same over HTTP/2, but no HTTP/2 form of a whole page was
/// captured.
#[test]
fn a_chromium_form_goes_over_http2_in_the_order_captured_over_http1() {
    for (browser, major) in http1_profiles() {
        let headers = &profile(browser, major).headers;
        if headers.post.is_empty() {
            continue;
        }
        let http2 = headers
            .navigation
            .iter()
            .map(|(name, _)| name.as_str().to_owned());
        let http2: Vec<String> = http2.filter(|name| name != "priority").collect();
        let http1 = headers
            .http1
            .iter()
            .map(|(name, _)| name.to_ascii_lowercase());
        let http1 = http1.filter(|name| !matches!(name.as_str(), "host" | "connection"));
        assert_eq!(http2, http1.collect::<Vec<_>>(), "{browser} {major}");
    }
}
