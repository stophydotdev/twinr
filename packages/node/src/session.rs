use napi::bindgen_prelude::{Buffer, Either};
use napi::{Env, Result, Status};
use napi_derive::napi;
use serde_json::value::RawValue;

use crate::completions::CompletionQueue;
use crate::error::to_js;
use crate::limiter::{Limiter, count, seconds};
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
    /// Pairs appended to the URL's query.
    pub params: Option<Vec<(String, String)>>,
    /// Pairs sent as an `application/x-www-form-urlencoded` body.
    pub form: Option<Vec<(String, String)>>,
    /// JSON text sent as an `application/json` body.
    pub json: Option<String>,
    /// The user of `authorization: Basic`.
    pub user: Option<String>,
    /// The password of `authorization: Basic`.
    pub password: Option<String>,
    /// The token of `authorization: Bearer`.
    pub bearer: Option<String>,
    /// Seconds this request may take, in place of the session's timeout.
    pub timeout: Option<f64>,
    /// Whether redirects are followed; `true` when left out.
    pub follow_redirects: Option<bool>,
    /// How many redirects this request follows, in place of the session's.
    pub max_redirects: Option<f64>,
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
        completions.send(env, id, self.request(&url, init)?)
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
    fn request(&self, url: &str, init: Option<RequestInit>) -> Result<twinr::RequestBuilder> {
        let Some(init) = init else {
            return Ok(self.inner.get(url));
        };
        let mut request = self
            .inner
            .request(init.method.as_deref().unwrap_or("GET"), url);
        for (name, value) in init.headers.into_iter().flatten() {
            request = request.header(&name, value);
        }
        if let Some(params) = init.params {
            request = request.query(params);
        }
        match init.body {
            Some(Either::A(text)) => request = request.body(text),
            Some(Either::B(bytes)) => request = request.body(bytes.to_vec()),
            None => {}
        }
        if let Some(form) = init.form {
            request = request.form(form);
        }
        if let Some(json) = init.json {
            let json = RawValue::from_string(json)
                .map_err(|error| napi::Error::new(Status::InvalidArg, error.to_string()))?;
            request = request.json(&*json);
        }
        if let Some(user) = init.user {
            request = request.basic_auth(&user, init.password.as_deref());
        }
        if let Some(token) = init.bearer {
            request = request.bearer_auth(&token);
        }
        if let Some(timeout) = init.timeout {
            request = request.timeout(seconds("timeout", timeout)?);
        }
        if let Some(follow) = init.follow_redirects {
            request = request.follow_redirects(follow);
        }
        if let Some(max) = init.max_redirects {
            request = request.max_redirects(count("maxRedirects", max)?);
        }
        Ok(request)
    }
}
