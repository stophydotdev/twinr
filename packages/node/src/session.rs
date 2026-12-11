use napi::bindgen_prelude::{Buffer, Either, PromiseRaw};
use napi::{Env, Result};
use napi_derive::napi;

use crate::error::to_js;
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
    /// An `http://[user:password@]host:port` proxy every connection goes through.
    pub proxy: Option<String>,
    /// PEM certificates trusted as roots in place of the system's.
    pub ca: Option<Either<String, Buffer>>,
    /// Whether hosts that are not public, such as `localhost`, a private network or a cloud
    /// metadata address, may be reached; refused with `PrivateAddressError` by default.
    pub allow_private_addresses: Option<bool>,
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
impl Session {
    /// Builds the session, failing on settings that contradict each other or the persona.
    ///
    /// # Errors
    ///
    /// Every error `twinr::SessionBuilder::build` returns, carried as described in `error.rs`.
    #[napi(constructor)]
    pub fn new(options: SessionOptions) -> Result<Self> {
        let mut builder = twinr::Session::builder()
            .browser(options.browser.into())
            .os(options.os.into());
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
        let inner = builder.build().map_err(|error| to_js(&error))?;
        Ok(Self { inner })
    }

    /// Sends a navigation and resolves to the response it ended on, after every redirect.
    ///
    /// # Errors
    ///
    /// The promise rejects with every error `twinr::RequestBuilder::send` returns.
    #[napi(ts_return_type = "Promise<NativeResponse>")]
    pub fn send<'env>(
        &self,
        env: &'env Env,
        url: String,
        init: Option<RequestInit>,
    ) -> Result<PromiseRaw<'env, Response>> {
        let RequestInit {
            method,
            headers,
            body,
        } = init.unwrap_or_default();
        let mut request = self.inner.request(method.as_deref().unwrap_or("GET"), &url);
        for (name, value) in headers.into_iter().flatten() {
            request = request.header(&name, value);
        }
        match body {
            Some(Either::A(text)) => request = request.body(text),
            Some(Either::B(bytes)) => request = request.body(bytes.to_vec()),
            None => {}
        }
        env.spawn_future(async move {
            match request.send().await {
                Ok(response) => Ok(Response::new(response)),
                Err(error) => Err(to_js(&error)),
            }
        })
    }
}
