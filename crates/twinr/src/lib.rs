//! twinr: an HTTP client that is indistinguishable from a real browser.
//!
//! One [`Persona`] describes one browser identity: its TLS `ClientHello`, HTTP/2 frames, header
//! order over HTTP/2 and HTTP/1.1, client hints, locale and timezone. A [`Session`] holds exactly one persona for life and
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
//! println!("{} {:?}", page.status, page.verdict());
//! # Ok(())
//! # }
//! ```
//!
//! A session refuses hosts that resolve to private, loopback or other non-public addresses, on
//! every redirect hop, with [`Error::PrivateAddress`]; [`SessionBuilder::private_addresses`] turns
//! that off.
//!
//! A session speaks what the server chooses over ALPN: HTTP/2, or HTTP/1.1 when the server picks
//! it or none, as Chrome does. `http://` URLs go over HTTP/1.1 in plain TCP, with the headers
//! Chrome sends to an origin that is not potentially trustworthy: no client hints, no
//! `sec-fetch-*`, no `Secure` cookies. A persona captured before twinr recorded HTTP/1.1 fails such
//! an origin with [`Error::Http1`]; every bundled Chrome has been recorded.
//!
//! [`Session::websocket`] opens a WebSocket as a page's script does.
//!
//! # Where a session still differs from Chrome
//!
//! - Every origin gets its own connection: Chrome's coalescing of origins that share an IP
//!   address and a certificate is not modelled.
//! - An `http://` URL is never upgraded to `https`: HSTS and Chrome's HTTPS-Upgrades are not
//!   modelled, and through a proxy it goes in a `CONNECT` tunnel where Chrome sends the proxy an
//!   absolute-form request. Only the proxy sees that difference.
//! - A redirect's HTTP/1.1 body over 16 KiB, or one slower than 5 seconds, is not read: its
//!   connection closes rather than going back to the pool.
//! - Behind an `http://`, `https://` or `socks5h://` proxy a host is still looked up here first, for the
//!   [`PrivateAddresses`] check, and the proxy is given an address. Chrome gives it the name. See
//!   [`SessionBuilder::proxy`].

mod address;
mod budget;
mod builder;
mod cache;
mod catalog;
mod charset;
mod cookies;
mod cors;
#[cfg(feature = "crawl")]
pub mod crawl;
mod decode;
mod error;
#[cfg(feature = "fuzzing")]
pub mod fuzzing;
mod hints;
mod http1;
mod limiter;
mod locale;
mod navigation;
mod network;
mod persona;
mod pool;
mod profile;
mod proxy;
mod redirect;
mod request;
mod resolver;
mod response;
mod retry;
mod session;
mod settings;
mod site;
mod subresource;
mod tab;
mod upload;
mod verdict;
mod websocket;

pub use address::{PrivateAddresses, is_public};
pub use budget::BodyBudget;
pub use builder::SessionBuilder;
pub use builder::warm::warm;
pub use cache::{CacheEntry, CacheMode, Cached};
pub use catalog::{Browser, Os, Unmatched};
pub use cookies::{Cookie, CookiePartitionKey, Priority, SameSite};
pub use cors::CorsError;
pub use error::Error;
pub use hints::HintMemory;
pub use http1::Http1Error;
pub use limiter::{LimitSnapshot, Limiter};
pub use locale::Locale;
pub use network::{Changes, Decision, Fulfillment, NetworkEvent, NetworkRequest, RequestKind};
pub use persona::{
    HeaderOrders, HeaderTemplates, Persona, SubresourceKind, Subresources, WebSocketH2,
};
pub use redirect::{RedirectPolicy, ReferrerPolicy};
pub use request::RequestBuilder;
pub use resolver::Resolver;
pub use response::{EventStream, Response, ResponseStream, ServerEvent};
pub use retry::{Attempt, Protocol, Resend, Span, Timing};
pub use session::Session;
pub use subresource::{Credentials, Load};
pub use tab::Tab;
pub use twinr_h2::Field;
pub use twinr_tls::{ExtensionType, Gap, Roots};
pub use url::Url;
pub use verdict::{Vendor, Verdict, verdict};
pub use websocket::{Closed, Message, WebSocket, WebSocketBuilder, WebSocketError};

#[cfg(test)]
mod tests;
