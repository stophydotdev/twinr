use std::collections::HashMap;

use napi::bindgen_prelude::{Buffer, Either};
use napi::{Env, Result, Status};
use napi_derive::napi;

use crate::completions::CompletionQueue;
use crate::error::to_js;
use crate::limiter::{Limiter, count, seconds};
use crate::memory::HintMemory;
use crate::{Browser, Os};

/// How a session is built: `browser` and `os`, or `userAgent`, are required.
#[napi(object)]
pub struct SessionOptions {
    /// The browser the session is.
    pub browser: Option<Browser>,
    /// The operating system the browser runs on.
    pub os: Option<Os>,
    /// A real browser's exact `User-Agent`, in place of `browser`, `os` and `version`: the session
    /// is the bundled persona that sends it, so cookies that browser earned keep working. A
    /// mobile browser, Edge, Opera, `HeadlessChrome` and any other user agent no persona sends
    /// throw `UserAgentError`, or `NoProfileError` for a major twinr does not bundle.
    pub user_agent: Option<String>,
    /// The browser's `navigator.userAgentData` as JSON, checked against the persona `userAgent`
    /// picks: the same platform, mobile and brand at its major.
    pub user_agent_data: Option<String>,
    /// The `sec-ch-ua`, `sec-ch-ua-mobile` and `sec-ch-ua-platform` headers the browser sent,
    /// checked likewise.
    pub user_agent_hints: Option<HashMap<String, String>>,
    /// The browser's major version, such as `159`; the newest bundled one when left out.
    pub version: Option<u16>,
    /// The browser's language, such as `de-DE`; `accept-language` follows it.
    pub locale: Option<String>,
    /// An exact `accept-language`, which must prefer the locale.
    pub accept_language: Option<String>,
    /// A proxy every connection goes through: `http://`, `socks5://` (names resolved here) or
    /// `socks5h://` (names resolved by the proxy), as `scheme://[user:password@]host:port`.
    pub proxy: Option<String>,
    /// PEM certificates trusted as roots in place of the Chrome Root Store twinr bundles and
    /// verifies with by default on every OS.
    pub ca: Option<Either<String, Buffer>>,
    /// Whether hosts that are not public, such as `localhost`, a private network or a cloud
    /// metadata address, may be reached; refused with `PrivateAddressError` by default.
    pub allow_private_addresses: Option<bool>,
    /// Seconds one request may take, every redirect and the body included; 120 by default.
    pub timeout: Option<f64>,
    /// Seconds TCP, the proxy and the TLS handshake may take together; 30 by default.
    pub connect_timeout: Option<f64>,
    /// Seconds a connection may sit unused before it closes; 300 by default.
    pub idle_timeout: Option<f64>,
    /// The most bytes a body may take, as it arrives and decoded; 20 MiB by default.
    pub max_body_size: Option<f64>,
    /// How many redirects one request follows; 20 by default.
    pub max_redirects: Option<f64>,
    /// Which redirects a request follows: every one (`"follow"`, the default), only those to its
    /// own origin (`"same-origin"`) or none (`"manual"`). One not followed is the response.
    #[napi(ts_type = "\"follow\" | \"same-origin\" | \"manual\"")]
    pub redirect: Option<String>,
    /// Headers, such as `x-api-key`, a redirect to another origin drops with `authorization`.
    pub sensitive_headers: Option<Vec<String>>,
    /// How many more tries a request that failed in a way safe to repeat gets; 2 by default, 0
    /// never repeats one.
    pub retries: Option<f64>,
    /// How many idle connections the session keeps, and dials at once; 256 by default.
    pub max_connections: Option<f64>,
    /// Addresses to connect to for a host in place of asking DNS, as curl's `--resolve` does, such
    /// as `{ "lab.example": ["10.0.0.7"] }`. They still pass the private-address check: a pin to a
    /// loopback or private address needs `allowPrivateAddresses`. Every other host goes to the
    /// process's DNS cache, which keeps an answer for 60 seconds as Chrome does.
    pub resolve: Option<HashMap<String, Vec<String>>>,
    /// The lane of the limiter passed beside these options; `""` by default.
    pub lane: Option<String>,
}

/// What to send besides the URL: a `GET` with the persona's headers when left out.
#[napi(object)]
#[derive(Default)]
pub struct RequestInit {
    /// The method, such as `POST` for a form; `GET` when left out.
    pub method: Option<String>,
    /// Headers as `[name, value]` pairs, in the order they go after the persona's.
    pub headers: Option<Vec<(String, String)>>,
    /// The body, sent with `content-length`.
    pub body: Option<Either<String, Buffer>>,
    /// The locale its `accept-language` asks in, such as `de-DE`; the session's when left out.
    pub locale: Option<String>,
    /// The lane of the session's limiter that holds it; the session's when left out.
    pub lane: Option<String>,
}

/// One browser identity for life, with its own connections and cookie jar.
#[napi(js_name = "NativeSession")]
pub struct Session {
    inner: twinr::Session,
}

#[napi]
#[expect(
    clippy::needless_pass_by_value,
    reason = "napi-rs converts a JavaScript string only into an owned String"
)]
#[expect(
    clippy::too_many_arguments,
    reason = "napi-rs injects the environment alongside the request and its completion destination"
)]
impl Session {
    /// Builds the session, failing on settings that contradict each other or the persona.
    ///
    /// # Errors
    ///
    /// Every error `twinr::SessionBuilder::build` returns, carried as described in `error.rs`.
    #[napi(constructor)]
    pub fn new(
        options: SessionOptions,
        limiter: Option<&Limiter>,
        hint_memory: Option<&HintMemory>,
    ) -> Result<Self> {
        let mut builder = identity(twinr::Session::builder(), &options);
        builder = limits(builder, &options)?;
        if let Some(version) = options.version {
            builder = builder.version(version);
        }
        if let Some(locale) = options.locale {
            builder = builder.locale(locale);
        }
        if let Some(accept_language) = options.accept_language {
            builder = builder.accept_language(accept_language);
        }
        if let Some(proxy) = options.proxy {
            builder = builder.proxy(proxy);
        }
        if let Some(ca) = options.ca {
            let pem = match ca {
                Either::A(text) => text.into_bytes(),
                Either::B(bytes) => bytes.to_vec(),
            };
            builder = builder.roots(twinr::Roots::Pem(pem));
        }
        for (host, addresses) in options.resolve.iter().flatten() {
            builder = builder.resolve(host, resolve_addresses(host, addresses)?);
        }
        if let Some(memory) = hint_memory {
            builder = builder.hint_memory(&memory.inner);
        }
        if options.allow_private_addresses == Some(true) {
            builder = builder.private_addresses(twinr::PrivateAddresses::Allow);
        }
        let limiter = limiter.map(|limiter| &limiter.inner);
        let builder = crate::builder::limited(builder, limiter, options.lane)
            .ok_or_else(|| napi::Error::new(Status::InvalidArg, "lane needs a limiter"))?;
        let inner = builder.build().map_err(|error| to_js(&error))?;
        Ok(Self { inner })
    }

    /// Adds cookies to the jar from `json`, an array in the `DevTools` `Network.Cookie` format.
    ///
    /// # Errors
    ///
    /// A `CookieError` when `json` is not such an array or a cookie breaks the jar's rules;
    /// nothing is imported then.
    #[napi]
    pub fn import_cookies(&self, json: String) -> Result<()> {
        let cookies = serde_json::from_str::<Vec<twinr::Cookie>>(&json)
            .map_err(|error| twinr::Error::Cookie(error.to_string()));
        let imported = cookies.and_then(|cookies| self.inner.import_cookies(cookies));
        imported.map_err(|error| to_js(&error))
    }

    /// Every unexpired cookie in the jar, as a JSON array in the `DevTools` format.
    ///
    /// # Errors
    ///
    /// None in practice: a cookie always serializes.
    #[napi]
    pub fn export_cookies(&self) -> Result<String> {
        serde_json::to_string(&self.inner.export_cookies())
            .map_err(|error| napi::Error::from_reason(error.to_string()))
    }

    /// Sends a navigation and queues its final response for `completions` to deliver under `id`;
    /// it stops when the JavaScript environment that owns `completions` does.
    ///
    /// # Errors
    /// Node may reject referencing the completion queue during shutdown.
    #[napi]
    pub fn send(
        &self,
        env: Env,
        completions: &CompletionQueue,
        id: u32,
        url: String,
        init: Option<RequestInit>,
    ) -> Result<()> {
        completions.send(env, id, self.request(&url, init))
    }
}

fn resolve_addresses(host: &str, addresses: &[String]) -> Result<Vec<std::net::IpAddr>> {
    crate::builder::addresses(addresses).ok_or_else(|| {
        let reason = format!("resolve: {host} needs IP addresses, not {addresses:?}");
        napi::Error::new(Status::InvalidArg, reason)
    })
}

fn identity(mut builder: twinr::SessionBuilder, options: &SessionOptions) -> twinr::SessionBuilder {
    if let Some(browser) = options.browser {
        builder = builder.browser(browser.into());
    }
    if let Some(os) = options.os {
        builder = builder.os(os.into());
    }
    if let Some(agent) = &options.user_agent {
        builder = builder.user_agent(agent);
    }
    if let Some(data) = &options.user_agent_data {
        builder = builder.user_agent_data(data);
    }
    for (name, value) in options.user_agent_hints.iter().flatten() {
        builder = builder.user_agent_hint(name, value);
    }
    builder
}

fn limits(
    mut builder: twinr::SessionBuilder,
    options: &SessionOptions,
) -> Result<twinr::SessionBuilder> {
    if let Some(timeout) = options.timeout {
        builder = builder.timeout(seconds("timeout", timeout)?);
    }
    if let Some(timeout) = options.connect_timeout {
        builder = builder.connect_timeout(seconds("connectTimeout", timeout)?);
    }
    if let Some(timeout) = options.idle_timeout {
        builder = builder.idle_timeout(seconds("idleTimeout", timeout)?);
    }
    if let Some(bytes) = options.max_body_size {
        builder = builder.max_body_size(count("maxBodySize", bytes)?);
    }
    if let Some(max) = options.max_redirects {
        builder = builder.max_redirects(count("maxRedirects", max)?);
    }
    let sensitive = options.sensitive_headers.as_deref().unwrap_or_default();
    builder = crate::builder::redirected(builder, options.redirect.as_deref(), sensitive)
        .ok_or_else(|| napi::Error::new(Status::InvalidArg, "redirect: no such policy"))?;
    if let Some(retries) = options.retries {
        let retries = u32::try_from(count("retries", retries)?).unwrap_or(u32::MAX);
        builder = builder.retries(retries);
    }
    if let Some(connections) = options.max_connections {
        builder = builder.max_connections(count("maxConnections", connections)?);
    }
    Ok(builder)
}

impl Session {
    fn request(&self, url: &str, init: Option<RequestInit>) -> twinr::RequestBuilder {
        let RequestInit {
            method,
            headers,
            body,
            locale,
            lane,
        } = init.unwrap_or_default();
        let request = self.inner.request(method.as_deref().unwrap_or("GET"), url);
        let mut request = crate::builder::settled(request, locale, lane);
        for (name, value) in headers.into_iter().flatten() {
            request = request.header(&name, value);
        }
        match body {
            Some(Either::A(text)) => request = request.body(text),
            Some(Either::B(bytes)) => request = request.body(bytes.to_vec()),
            None => {}
        }
        request
    }
}
