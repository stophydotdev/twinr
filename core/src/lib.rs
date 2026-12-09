//! twinr: an HTTP client that is indistinguishable from a real browser.
//!
//! One [`Persona`] describes one browser identity: its TLS `ClientHello`, HTTP/2 frames, header
//! order, client hints, locale and timezone. A [`Session`] holds exactly one persona for life and
//! refuses settings that contradict it.
//!
//! ```no_run
//! # async fn run(persona_json: &str) -> Result<(), twinr::Error> {
//! use twinr::{ExtensionType, Gap, Persona, Session};
//!
//! let persona = Persona::from_json(persona_json)?;
//! let alps_and_trust_anchors = [0x44cd, 0xca34].map(|kind| Gap::MissingExtension(ExtensionType(kind)));
//! let session = Session::builder(persona)
//!     .accept_tls_gaps(alps_and_trust_anchors)
//!     .locale("de-DE")
//!     .proxy("http://user:pass@de.proxy.example:8000")
//!     .build()?;
//! let page = session.get("https://example.com/").send().await?;
//! println!("{} {:?}", page.status, page.verdict);
//! # Ok(())
//! # }
//! ```
//!
//! HTTP/2 over TLS is the only transport so far: a server that picks HTTP/1.1 over ALPN fails
//! with [`Error::Http1`], and `http://` URLs with [`Error::UnsupportedScheme`].
//!
//! # Where a session still differs from Chrome
//!
//! - Accepting the Chromium persona's TLS gaps, as above, leaves ALPS and `trust_anchors` out of
//!   the ClientHello, which stock BoringSSL cannot send. Its JA4 starts `t13d1515h2` where
//!   Chrome's starts `t13d1517h2`, and its extension hash and JA3 differ too; see
//!   [`SessionBuilder::accept_tls_gaps`].
//! - Every origin gets its own connection: Chrome's coalescing of origins that share an IP
//!   address and a certificate is not modelled.
//! - Of the client hints `Accept-CH` asks for, only the user-agent ones go out, and
//!   `Critical-CH` never retries a request.
//! - Cookies are never partitioned: `Partitioned` cookies are kept as plain ones.

mod builder;
mod client_hints;
mod cookies;
mod decode;
mod error;
mod exchange;
mod headers;
mod limits;
mod locale;
mod navigation;
mod persona;
mod pool;
mod proxy;
mod redirect;
mod referrer;
mod request;
mod response;
mod session;
mod site;

pub use builder::SessionBuilder;
pub use cookies::{Cookie, SameSite};
pub use error::Error;
pub use locale::Locale;
pub use persona::{HeaderSlot, HeaderTemplates, Persona};
pub use request::RequestBuilder;
pub use response::Response;
pub use session::Session;
pub use twinr_h2::Field;
pub use twinr_tls::{ExtensionType, Gap, Roots};
pub use twinr_verdict::{Vendor, Verdict};
pub use url::Url;

#[cfg(test)]
mod tests;
