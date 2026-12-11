use napi::bindgen_prelude::{Buffer, Either, PromiseRaw};
use napi::{Env, Result, Status};
use napi_derive::napi;

use crate::completions::{CompletionQueue, unless_stopped};
use crate::error::to_js;
use crate::limiter::{Limiter, count, seconds};
use crate::response::Response;
use crate::{Browser, Os};

/// How a session is built; only `browser` and `os` are required.
#[napi(object)]
pub struct SessionOptions {
    /// The browser the session is.
    pub browser: Browser,
    /// The operating system the browser runs on.
    pub os: Os,
    /// The browser's major version, such as `159`; the newest bundled one when left out.
    pub version: Option<u16>,
    /// The browser's language, such as `de-DE`; `accept-language` follows it.
    pub locale: Option<String>,
    /// An exact `accept-language`, which must prefer the locale.
    pub accept_language: Option<String>,
    /// A proxy every connection goes through: `http://`, `socks5://` (names resolved here) or
    /// `socks5h://` (names resolved by the proxy), as `scheme://[user:password@]host:port`.
    pub proxy: Option<String>,
    /// PEM certificates trusted as roots in place of the system's.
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
    /// How many more tries a request that failed in a way safe to repeat gets; 2 by default, 0
    /// never repeats one.
    pub retries: Option<f64>,
    /// How many idle connections the session keeps, and dials at once; 256 by default.
    pub max_connections: Option<f64>,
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
    pub fn new(options: SessionOptions, limiter: Option<&Limiter>) -> Result<Self> {
        let mut builder = twinr::Session::builder()
            .browser(options.browser.into())
            .os(options.os.into());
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
        if options.allow_private_addresses == Some(true) {
            builder = builder.private_addresses(twinr::PrivateAddresses::Allow);
        }
        match (limiter, options.lane) {
            (Some(limiter), lane) => {
                builder = builder.limiter(&limiter.inner, lane.unwrap_or_default());
            }
            (None, Some(_)) => {
                return Err(napi::Error::new(Status::InvalidArg, "lane needs a limiter"));
            }
            (None, None) => {}
        }
        let inner = builder.build().map_err(|error| to_js(&error))?;
        Ok(Self { inner })
    }

    /// Sends a navigation and resolves to its final response; it stops when the JavaScript
    /// environment that owns `completions` does.
    ///
    /// # Errors
    /// The promise rejects with every error `twinr::RequestBuilder::send` returns.
    #[napi(ts_return_type = "Promise<NativeResponse>")]
    pub fn send<'env>(
        &self,
        env: &'env Env,
        completions: &CompletionQueue,
        url: String,
        init: Option<RequestInit>,
    ) -> Result<PromiseRaw<'env, Response>> {
        let request = self.request(&url, init);
        env.spawn_future(unless_stopped(completions.stopped(), async move {
            let sent = request.send().await;
            sent.map(Response::new).map_err(|error| to_js(&error))
        }))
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

    /// Sends a navigation and queues its response after following redirects.
    ///
    /// # Errors
    /// Node may reject referencing the completion queue during shutdown.
    #[napi]
    pub fn send_batched(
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
        } = init.unwrap_or_default();
        let mut request = self.inner.request(method.as_deref().unwrap_or("GET"), url);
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
