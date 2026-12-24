//! What each captured Chrome sent for a page's fetches, loads, preflights and frames, replayed through a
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
    Browser, Cookie, Credentials, Load, Persona, Priority, PrivateAddresses, RequestBuilder,
    Response, Session, Tab, Url,
};

fn golden(browser: Browser, major: u32, name: &str) -> SubresourceCapture {
    let path = directory(browser).join(format!("{major}.{name}.json"));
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
        "/get" | "/cross-frame-own" => tab.fetch("GET", url),
        "/post" | "/cross-post" => tab.fetch("POST", url).json(&body),
        "/cross-put" => tab.fetch("PUT", url),
        "/cross-custom" => ajax(accept(tab.fetch("GET", url))).header("x-a", "1"),
        "/cross-opaque" => tab
            .fetch("GET", url)
            .no_cors()
            .credentials(Credentials::Include),
        "/beacon" | "/cross-beacon" => tab.load(Load::Beacon, url).body("q"),
        "/module" | "/cross-module" => tab.load(Load::Module, url),
        "/style" | "/cross-style" => tab.load(Load::Style, url),
        "/cross-image" => tab.load(Load::Image, url),
        "/font" | "/cross-font" => tab.load(Load::Font, url),
        "/events" | "/cross-events" => tab.load(Load::Events, url),
        "/worker" => tab.load(Load::Worker, url),
        "/audio" | "/cross-audio" => tab.load(Load::Audio, url),
        "/video" | "/cross-video" => tab.load(Load::Video, url),
        "/track" => tab.load(Load::Track, url),
        "/manifest" | "/cross-manifest" => tab.load(Load::Manifest, url),
        "/prefetch" | "/cross-prefetch" => tab.load(Load::Prefetch, url),
        "/shared-worker" => tab.load(Load::SharedWorker, url),
        "/post-custom" => ajax(token(tab.fetch("POST", url).json(&body))),
        "/accept-get" => ajax(token(accept(tab.fetch("GET", url)))),
        "/accept-post" => token(accept(tab.fetch("POST", url).json(&body))),
        "/cross-get" | "/frame-get" | "/cross-frame-get" | "/cross-frame-top" | "/nested-get" => {
            tab.fetch("GET", url).credentials(Credentials::Include)
        }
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
        partition_key: None,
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

/// Has a page of `top`'s send the golden's request to `path` at `url`, from the document that
/// `from` names.
async fn replay(
    session: &Session,
    (top, from): (&Url, &Url),
    (path, url): (&str, &str),
) -> Response {
    let tab = session.tab();
    if !path.contains("frame") && !path.starts_with("/nested") {
        tab.set_page(Some(from.clone()));
        let answer = request(&tab, path, url).ignore_cors().send().await.unwrap();
        assert_eq!(tab.current().as_ref(), Some(from));
        return answer;
    }
    tab.set_page(Some(top.clone()));
    let mut frame = tab.frame().unwrap();
    if path == "/nested-get" {
        let mut other = top.clone();
        other.set_host(Some("cross.test")).unwrap();
        frame.set_page(Some(other));
        frame = frame.frame().unwrap();
    }
    frame.set_page(Some(from.clone()));
    let answer = match path {
        "/frame" | "/cross-frame" => frame.open(url).await,
        "/nested-frame" => frame.frame().unwrap().open(url).await,
        "/frame-next" | "/cross-frame-next" => frame.follow(url).await,
        "/frame-post" | "/cross-frame-post" => frame.submit(url, &[("q", "twinr")]).await,
        _ => request(&frame, path, url).ignore_cors().send().await,
    };
    answer.unwrap()
}

/// The capture of what twinr sends for the golden's request to `path`, a preflight's after
/// `OPTIONS `.
async fn sent(persona: &Persona, mode: &str, golden: &Sent, path: &str) -> Capture {
    let mut server = CaptureServer::bind("127.0.0.1:0").unwrap().subresources();
    if mode.starts_with("http1") {
        server = server.http1();
    }
    let server = Arc::new(server);
    let proxy = Proxy::start(server.local_addr().unwrap().port(), None).await;
    let top = golden.top(mode);
    let session = session(persona.clone(), &server, &proxy, &top);
    if mode.ends_with("-hinted") {
        hint_everything(&session, &top);
    }
    let preflight = path.strip_prefix("OPTIONS ");
    let path = preflight.unwrap_or(path);
    let asks = ["/cross-post", "/cross-put", "/cross-custom"].contains(&path);
    let capturing = thread::spawn(move || {
        let captures = (0..=usize::from(asks)).map(|_| server.capture_next().unwrap());
        captures.collect::<Vec<Capture>>()
    });
    let from = Url::parse(golden.header("referer")).unwrap();
    let answer = replay(&session, (&top, &from), (path, &golden.url(mode, path))).await;
    assert_eq!(answer.status, 200);
    let mut captures = capturing.join().unwrap();
    if preflight.is_some() {
        captures.truncate(1);
    }
    captures.pop().unwrap()
}

/// The fields of a request, the pseudo-headers of HTTP/2 left out.
struct Sent(Vec<(String, String)>);

impl Sent {
    fn h2(http2: &Http2Capture) -> Self {
        let fields = http2.request().unwrap().fields.iter();
        let fields = fields.map(|field| (field.name.clone(), headed(&field.value)));
        Self(fields.collect())
    }

    fn http1(head: &str) -> Self {
        let lines = head.split("\r\n").filter_map(|line| line.split_once(": "));
        Self(
            lines
                .map(|(name, value)| (name.to_owned(), headed(value)))
                .collect(),
        )
    }

    fn header(&self, name: &str) -> &str {
        let mut fields = self.0.iter();
        let field = fields.find(|(field, _)| field.eq_ignore_ascii_case(name));
        &field.unwrap_or_else(|| panic!("no {name}")).1
    }

    fn url(&self, mode: &str, path: &str) -> String {
        let http2 = self.0.iter().any(|(name, _)| name == ":authority");
        let host = self.header(if http2 { ":authority" } else { "host" });
        let scheme = if mode == "http1-insecure" {
            "http"
        } else {
            "https"
        };
        format!("{scheme}://{host}{path}")
    }

    /// The page of the capture's own site, which holds every frame.
    fn top(&self, mode: &str) -> Url {
        let mut top = Url::parse(&self.url(mode, "/frames")).unwrap();
        let own = if mode == "http1-insecure" {
            "h1.test"
        } else {
            "localhost"
        };
        top.set_host(Some(own)).unwrap();
        top
    }

    /// These as twinr sends them when the user, not a script, navigates the frame.
    fn clicked(mut self) -> Vec<(String, String)> {
        self.0
            .retain(|(name, _)| !name.eq_ignore_ascii_case("sec-fetch-user"));
        self.0
    }
}

async fn matches((browser, major): (Browser, u32), (mode, name): (&str, String)) {
    let golden = golden(browser, major, &name);
    let persona = persona(browser, major, &golden);
    let clicked = |path: &str| path.ends_with("-next") || path.ends_with("-post");
    let clicked = |path: &str| path.contains("frame") && clicked(path);
    for (path, raw) in &golden.http2 {
        let (captured, verdict) = Http2Capture::decode(raw.0.clone());
        verdict.unwrap();
        let ours = sent(&persona, mode, &Sent::h2(&captured), path).await;
        let ours = ours.http2.as_ref().unwrap();
        if clicked(path) {
            let (ours, captured) = (Sent::h2(ours).clicked(), Sent::h2(&captured).clicked());
            assert_eq!(ours, captured, "{browser} {major} {name} {path}");
            continue;
        }
        let (ours, captured) = (headers(ours), headers(&captured));
        assert_eq!(ours, captured, "{browser} {major} {name} {path}");
    }
    for (path, head) in &golden.http1 {
        let ours = sent(&persona, mode, &Sent::http1(head), path).await;
        let ours = &ours.http1.as_ref().unwrap()[0].head;
        if clicked(path) {
            let (ours, captured) = (Sent::http1(ours).clicked(), Sent::http1(head).clicked());
            assert_eq!(ours, captured, "{browser} {major} {name} {path}");
            continue;
        }
        assert_eq!(*ours, headed(head), "{browser} {major} {name} {path}");
    }
    assert!(
        !golden.http1.is_empty() || !golden.http2.is_empty(),
        "{name}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn every_captured_page_request_goes_out_as_its_browser_sent_it() {
    let captured =
        every_profile().filter(|(browser, major)| profile(*browser, *major).subresources.is_some());
    let captured: Vec<(Browser, u32)> = captured.collect();
    assert!(captured.contains(&(Browser::Chrome, 159)));
    let goldens = Subresources::golden_names();
    for (golden, of) in
        goldens.flat_map(|golden| captured.iter().map(move |of| (golden.clone(), of)))
    {
        matches(*of, golden).await;
    }
}
