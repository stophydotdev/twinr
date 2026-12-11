//! twinr: an HTTP client that is indistinguishable from a real browser.
//!
//! One [`Persona`] describes one browser identity: its TLS `ClientHello`, HTTP/2 frames, header
//! order, client hints, locale and timezone. A [`Session`] holds exactly one persona for life and
//! refuses settings that contradict it. Pick a bundled one by [`Browser`], [`Os`] and version, or
//! bring your own with [`SessionBuilder::persona`].
//!
//! ```no_run
//! # async fn run() -> Result<(), twinr::Error> {
//! use twinr::{Browser, Os, Session};
//!
//! let session = Session::builder()
//!     .browser(Browser::Chrome)
//!     .os(Os::Linux)
//!     .version(159)
//!     .locale("de-DE")
//!     .proxy("http://user:pass@de.proxy.example:8000")
//!     .build()?;
//! let page = session.get("https://example.com/").send().await?;
//! println!("{} {:?}", page.status, page.verdict);
//! # Ok(())
//! # }
//! ```
//!
//! A session refuses hosts that resolve to private, loopback or other non-public addresses, on
//! every redirect hop, with [`Error::PrivateAddress`]; [`SessionBuilder::private_addresses`] turns
//! that off.
//!
//! HTTP/2 over TLS is the only transport so far: a server that picks HTTP/1.1 over ALPN fails
//! with [`Error::Http1`], and `http://` URLs with [`Error::UnsupportedScheme`].
//!
//! # Where a session still differs from Chrome
//!
//! - Every origin gets its own connection: Chrome's coalescing of origins that share an IP
//!   address and a certificate is not modelled.
//! - Of the client hints `Accept-CH` asks for, only the user-agent ones go out, and
//!   `Critical-CH` never retries a request.
//! - An `ACCEPT_CH` frame a server sends in ALPS, as Google's servers do, is not read, so the
//!   first request to that origin goes out without the hints Chrome would add from it.
//! - Cookies are never partitioned: `Partitioned` cookies are kept as plain ones.

mod address;
mod builder;
mod catalog;
mod cookies;
mod decode;
mod error;
mod limiter;
mod locale;
mod navigation;
mod persona;
mod pool;
mod profile;
mod proxy;
mod redirect;
mod request;
mod response;
mod retry;
mod session;
mod site;
mod verdict;

pub use address::{PrivateAddresses, is_public};
pub use builder::SessionBuilder;
pub use catalog::{Browser, Os};
pub use cookies::{Cookie, SameSite};
pub use error::Error;
pub use limiter::{LimitSnapshot, Limiter};
pub use locale::Locale;
pub use persona::{HeaderTemplates, Persona};
pub use request::RequestBuilder;
pub use response::Response;
pub use retry::Attempt;
pub use session::Session;
pub use twinr_h2::Field;
pub use twinr_tls::{ExtensionType, Gap, Roots};
pub use url::Url;
pub use verdict::{Vendor, Verdict};

#[cfg(test)]
mod tests;
