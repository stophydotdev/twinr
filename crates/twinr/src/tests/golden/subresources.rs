//! What each captured Chrome sent for a page's fetches and scripts, replayed through a
//! [`Tab`](crate::Tab) and compared byte for byte: HTTP/2 priority, header order, values and
//! HPACK, and whole HTTP/1.1 heads. A proxy maps the capture's hosts and ports to a local server.

use std::fs;
use std::sync::Arc;
use std::thread;

use boring::x509::X509;
use serde_json::json;
use twinr_capture::Capture;
use twinr_capture::http2::{Frame, HeaderBlock, Http2Capture};
use twinr_capture::profile::{SubresourceCapture, Subresources};
use twinr_capture::server::CaptureServer;
use twinr_h2::Field;
use twinr_tls::Roots;

use crate::tests::profiles::{directory, every_profile, profile};
use crate::tests::server::Proxy;
use crate::{
    Browser, Cookie, Credentials, Persona, Priority, PrivateAddresses, RequestBuilder, Session,
    Tab, Url,
};

fn golden(browser: Browser, major: u32, mode: &str) -> SubresourceCapture {
    let path = directory(browser).join(format!("{major}.{mode}.subresources.json"));
    serde_json::from_str(&fs::read_to_string(path).unwrap()).unwrap()
}

/// The profile naming the build the golden came from, which may be a later patch of its major.
fn persona(browser: Browser, major: u32, golden: &SubresourceCapture) -> Persona {
    let persona = profile(browser, major);
    let version = |build: &str| build.rsplit(' ').next().unwrap().to_owned();
    let (ours, captured) = (version(&persona.build), version(&golden.browser));
    let json = serde_json::to_string(&persona).unwrap();
    Persona::from_json(&json.replace(&ours, &captured)).unwrap()
}

fn request(tab: &Tab, path: &str, url: &str) -> RequestBuilder {
    let body = json!({"q": 1});
    let token = |request: RequestBuilder| request.header("authorization", "Bearer 1");
    let ajax = |request: RequestBuilder| request.header("x-requested-with", "XMLHttpRequest");
    let accept = |request: RequestBuilder| request.header("accept", "application/json");
    match path {
        "/get" => tab.fetch("GET", url),
        "/post" | "/cross-post" => tab.fetch("POST", url).json(&body),
        "/post-custom" => ajax(token(tab.fetch("POST", url).json(&body))),
        "/accept-get" => ajax(token(accept(tab.fetch("GET", url)))),
        "/accept-post" => token(accept(tab.fetch("POST", url).json(&body))),
        "/cross-get" => tab.fetch("GET", url).credentials(Credentials::Include),
        "/script" | "/cross-script" => tab.script(url),
        "/async-script" => tab.async_script(url),
        _ => panic!("{path}"),
    }
}

fn session(persona: Persona, server: &CaptureServer, proxy: &Proxy, page: &Url) -> Session {
    let authority = X509::from_der(server.certificate()).unwrap();
    let session = Session::builder()
        .persona(persona)
        .roots(Roots::Pem(authority.to_pem().unwrap()))
        .private_addresses(PrivateAddresses::Allow)
        .proxy(proxy.url())
        .build()
        .unwrap();
    let cookie = Cookie {
        name: "twinr".to_owned(),
        value: "1".to_owned(),
        domain: page.host_str().unwrap().to_owned(),
        path: "/".to_owned(),
        expires: -1.0,
        http_only: false,
        secure: false,
        same_site: None,
        priority: Priority::Medium,
    };
    session.import_cookies([cookie]).unwrap();
    session
}

fn hint_everything(session: &Session, page: &Url) {
    let hints = session.persona().headers.client_hints.iter();
    let hints: Vec<&str> = hints.map(|(name, _)| name.as_str()).collect();
    let asked = Field::new("accept-ch", hints.join(", "));
    session.inner.hints.remember(page, &[asked]);
}

fn headed(text: &str) -> String {
    text.replace("HeadlessChrome/", "Chrome/")
}

/// The request's HEADERS frame: its flags and stream, and its whole decoded block.
fn headers(http2: &Http2Capture) -> (u8, u32, HeaderBlock) {
    let of = |frame: &Frame| {
        let mut block = frame.body.header_block()?.clone();
        for field in &mut block.fields {
            field.value = headed(&field.value);
        }
        Some((frame.flags, frame.stream_id, block))
    };
    http2.frames.iter().find_map(of).unwrap()
}

/// What a tab on the golden's page sends for `path`, captured.
async fn sent(persona: &Persona, mode: &str, page: &Url, (path, url): (&str, &str)) -> Capture {
    let mut server = CaptureServer::bind("127.0.0.1:0").unwrap().subresources();
    if mode.starts_with("http1") {
        server = server.http1();
    }
    let server = Arc::new(server);
    let proxy = Proxy::start(server.local_addr().unwrap().port(), None).await;
    let session = session(persona.clone(), &server, &proxy, page);
    if mode.ends_with("-hinted") {
        hint_everything(&session, page);
    }
    let tab = session.tab();
    tab.set_page(Some(page.clone()));
    let capturing = thread::spawn(move || server.capture_next());
    let answer = request(&tab, path, url).send().await.unwrap();
    assert_eq!(answer.status, 200);
    assert_eq!(tab.current().as_ref(), Some(page));
    capturing.join().unwrap().unwrap()
}

fn page(golden: &SubresourceCapture, mode: &str) -> Url {
    let host = |head: &str| {
        let mut lines = head.split("\r\n");
        lines.find_map(|line| line.strip_prefix("Host: ").map(str::to_owned))
    };
    let host = golden.http1.get("/get").map_or_else(
        || {
            let (http2, _) = Http2Capture::decode(golden.http2["/get"].0.clone());
            http2.request().unwrap().fields[1].value.clone()
        },
        |head| host(head).unwrap(),
    );
    let scheme = if mode == "http1-insecure" {
        "http"
    } else {
        "https"
    };
    Url::parse(&format!("{scheme}://{host}/")).unwrap()
}

/// Where the golden's page sent `path`: its own origin, or the other site on the same port.
fn target(page: &Url, path: &str) -> String {
    let mut url = page.join(path).unwrap();
    if path.starts_with("/cross-") {
        url.set_host(Some("cross.test")).unwrap();
    }
    url.into()
}

async fn matches(browser: Browser, major: u32, mode: &str) {
    let golden = golden(browser, major, mode);
    let persona = persona(browser, major, &golden);
    let page = page(&golden, mode);
    let opened = |path: &str| {
        let scripts = path.ends_with("script");
        page.join(if scripts { "/scripts" } else { "/" }).unwrap()
    };
    for (path, raw) in &golden.http2 {
        let url = target(&page, path);
        let ours = sent(&persona, mode, &opened(path), (path, &url)).await;
        let (captured, verdict) = Http2Capture::decode(raw.0.clone());
        verdict.unwrap();
        let ours = headers(ours.http2.as_ref().unwrap());
        assert_eq!(ours, headers(&captured), "{browser} {major} {mode} {path}");
    }
    for (path, head) in &golden.http1 {
        let url = target(&page, path);
        let ours = sent(&persona, mode, &opened(path), (path, &url)).await;
        let ours = &ours.http1.as_ref().unwrap()[0];
        assert_eq!(ours.head, headed(head), "{browser} {major} {mode} {path}");
    }
    assert!(golden.http1.len() + golden.http2.len() >= 7, "{mode}");
}

#[tokio::test(flavor = "multi_thread")]
async fn every_captured_page_request_goes_out_as_its_browser_sent_it() {
    let captured =
        every_profile().filter(|(browser, major)| profile(*browser, *major).subresources.is_some());
    let captured: Vec<(Browser, u32)> = captured.collect();
    assert!(captured.contains(&(Browser::Chrome, 159)));
    let modes = |of| Subresources::MODES.map(|mode| (of, mode));
    for ((browser, major), mode) in captured.into_iter().flat_map(modes) {
        matches(browser, major, mode).await;
    }
}
