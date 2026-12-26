mod agent;
mod http1;
mod http2;
mod https_proxy;
mod profiles;
mod resumption;
mod safari;
mod subresources;
pub(crate) mod third_party;
mod tls;
mod websocket;
mod websocket_h2;

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::thread;

use boring::x509::X509;
use twinr_capture::Capture;
use twinr_capture::http2::{HeaderField, Representation};
use twinr_capture::server::CaptureServer;
use twinr_h2::hpack::huffman_len;
use twinr_tls::Roots;

use super::chromium_session;
use crate::{Cookie, Error, Persona, Priority, RequestBuilder, Response, Session, Tab, Url};

const GOLDEN: &str = include_str!("../../profiles/chrome/156.capture.json");

struct Capturing {
    server: Arc<CaptureServer>,
    roots: Roots,
    url: String,
    port: u16,
}

impl Capturing {
    fn start() -> Self {
        Self::of(CaptureServer::bind("127.0.0.1:0").unwrap())
    }

    fn of(server: CaptureServer) -> Self {
        let server = Arc::new(server);
        let port = server.local_addr().unwrap().port();
        let pem = X509::from_der(server.certificate())
            .unwrap()
            .to_pem()
            .unwrap();
        Self {
            server,
            roots: Roots::Pem(pem),
            url: format!("https://localhost:{port}/"),
            port,
        }
    }

    fn chromium(&self) -> Session {
        chromium_session(self.roots.clone()).build().unwrap()
    }

    async fn capture(
        &self,
        session: &Session,
        request: impl FnOnce(&Session, &str) -> RequestBuilder,
    ) -> Capture {
        let capturing = thread::spawn({
            let server = Arc::clone(&self.server);
            move || server.capture_next()
        });
        let page = request(session, &self.url).send().await.unwrap();
        assert_eq!(page.status, 200);
        capturing.join().unwrap().unwrap()
    }

    /// The connection a tab of `session` with `page` open opens for `navigate`.
    async fn tab_capture(
        &self,
        session: &Session,
        page: &str,
        navigate: impl FnOnce(&Tab) -> Pin<Box<dyn Future<Output = Result<Response, Error>> + '_>>,
    ) -> Capture {
        let capturing = thread::spawn({
            let server = Arc::clone(&self.server);
            move || server.capture_next()
        });
        let tab = session.tab();
        tab.set_page(Some(Url::parse(&self.url).unwrap().join(page).unwrap()));
        assert_eq!(navigate(&tab).await.unwrap().status, 200);
        capturing.join().unwrap().unwrap()
    }
}

fn matches(ours: &Capture, golden: &Capture, persona: &Persona, port: u16) {
    assert_eq!(ours.error, None);
    let (hello, golden_hello) = (ours.tls.as_ref().unwrap(), golden.tls.as_ref().unwrap());
    tls::compare(hello, golden_hello, &persona.tls);
    http2::compare(ours, golden, port);
    let sent = ours.fingerprints.as_ref().unwrap();
    let captured = golden.fingerprints.as_ref().unwrap();
    assert_eq!(sent.ja4, captured.ja4);
    assert_eq!(sent.ja3_sorted_hash, captured.ja3_sorted_hash);
    assert_eq!(sent.akamai, captured.akamai);
    assert_eq!(
        ours.header("user-agent"),
        golden
            .header("user-agent")
            .map(|agent| agent.replace("HeadlessChrome/", "Chrome/"))
            .as_deref()
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn each_connection_permutes_the_extensions_anew() {
    let capturing = Capturing::start();
    let session = capturing.chromium();
    let golden = Capture::from_json(GOLDEN).unwrap();
    let mut orders = Vec::new();
    for _ in 0..4 {
        let ours = capturing.capture(&session, Session::get).await;
        let hello = ours.tls.as_ref().unwrap();
        tls::compare(hello, golden.tls.as_ref().unwrap(), &session.persona().tls);
        orders.push(tls::order(hello));
    }
    let first = orders.first().unwrap();
    assert!(
        orders.iter().any(|order| order != first),
        "four connections, one extension order"
    );
}

fn literal(name: &str, value: &str, index: Option<usize>) -> HeaderField {
    let shorter = |text: &str| huffman_len(text.as_bytes()) < text.len();
    HeaderField {
        name: name.to_owned(),
        value: value.to_owned(),
        hpack: Representation::IncrementalIndexing,
        index,
        name_huffman: index.is_none().then(|| shorter(name)),
        value_huffman: Some(shorter(value)),
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn extra_headers_and_cookies_take_their_template_slots() {
    let capturing = Capturing::start();
    let session = capturing.chromium();
    let ours = capturing
        .capture(&session, |session, url| {
            let jar = [("a", "1"), ("b", "2")].map(|(name, value)| Cookie {
                name: name.to_owned(),
                value: value.to_owned(),
                domain: "localhost".to_owned(),
                path: "/".to_owned(),
                expires: -1.0,
                http_only: false,
                secure: true,
                same_site: None,
                priority: Priority::Medium,
                partition_key: None,
            });
            session.import_cookies(jar).unwrap();
            session
                .get(url)
                .header("x-extra", "1")
                .header("Referer", "https://example.com/")
        })
        .await;
    let request = ours.http2.as_ref().unwrap().request().unwrap();
    let tail = &request.fields[request.fields.len() - 8..];
    let site = request
        .fields
        .iter()
        .find(|field| field.name == "sec-fetch-site")
        .unwrap();
    assert_eq!(site.value, "cross-site");
    assert_eq!(
        tail,
        [
            literal("sec-fetch-dest", "document", None),
            literal("referer", "https://example.com/", Some(51)),
            literal("accept-encoding", "gzip, deflate, br, zstd", Some(16)),
            literal("accept-language", "en-US,en;q=0.9", Some(17)),
            literal("cookie", "a=1", Some(32)),
            literal("cookie", "b=2", Some(32)),
            literal("priority", "u=0, i", None),
            literal("x-extra", "1", None),
        ]
    );
}
