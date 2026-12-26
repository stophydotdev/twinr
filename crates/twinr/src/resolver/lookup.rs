use std::future::Future;
use std::io;
use std::net::IpAddr;
use std::pin::Pin;
use std::sync::{Arc, Mutex};

use super::{Resolver, Shared};
use crate::error::Error;

type Answer = io::Result<Vec<IpAddr>>;
pub(super) type Lookup =
    dyn Fn(String) -> Pin<Box<dyn Future<Output = Answer> + Send>> + Send + Sync;

impl Resolver {
    /// A resolver with an empty cache that asks `lookup` for a host's addresses in place of the
    /// system's resolver, such as one that asks another process or DNS over HTTPS.
    ///
    /// Everything else stays as [`Resolver`] has it. An answer is kept for 60 seconds, requests
    /// for one host share a lookup, and every address must pass the session's
    /// [`PrivateAddresses`](crate::PrivateAddresses) each time a connection is dialed, so a
    /// `lookup` cannot open the way to a private one.
    ///
    /// `lookup` gets the host as URLs have it, in lowercase and punycode, but never an IP literal
    /// or a pinned host. A session with a [`proxy`](crate::SessionBuilder::proxy) asks it for the
    /// proxy's host too, so one that goes through that proxy must know that host or pin it with
    /// [`resolve`](Self::resolve). It must not send its own requests with a session that uses
    /// this resolver, which would wait for itself. The time it takes counts toward the
    /// [`connect_timeout`](crate::SessionBuilder::connect_timeout).
    ///
    /// No addresses, or an error of kind [`NotFound`](io::ErrorKind::NotFound), means that there
    /// is no such host: the request fails with [`Error::NoSuchHost`]. Any other error is
    /// [`Error::ResolverUnavailable`], which a session with
    /// [`retries`](crate::SessionBuilder::retries) tries again.
    ///
    /// ```no_run
    /// # use std::{io, net::IpAddr};
    /// # async fn ask_broker(host: &str) -> io::Result<Vec<IpAddr>> { Ok(Vec::new()) }
    /// use twinr::{Browser, Os, Resolver, Session};
    ///
    /// # fn run() -> Result<(), twinr::Error> {
    /// let resolver = Resolver::with_lookup(async |host: String| ask_broker(&host).await);
    /// let session = Session::builder()
    ///     .browser(Browser::Chrome)
    ///     .os(Os::Linux)
    ///     .resolver(&resolver)
    ///     .build()?;
    /// # Ok(())
    /// # }
    /// ```
    pub fn with_lookup<Found>(lookup: impl Fn(String) -> Found + Send + Sync + 'static) -> Self
    where
        Found: Future<Output = io::Result<Vec<IpAddr>>> + Send + 'static,
    {
        let shared = Shared {
            hosts: Mutex::default(),
            lookup: Box::new(move |host| Box::pin(lookup(host))),
        };
        Self {
            shared: Arc::new(shared),
        }
    }
}

/// Asks the system's resolver, as `getaddrinfo`, for `host`'s addresses.
pub(super) async fn system(host: String) -> Answer {
    let found = tokio::net::lookup_host((host.as_str(), 0)).await?;
    Ok(found.map(|address| address.ip()).collect())
}

/// What `getaddrinfo` says, as `gai_strerror` words it, when a name has no address: glibc's and
/// macOS's `EAI_NONAME` and `EAI_NODATA`, and musl's `EAI_NONAME`. On Unix the standard library
/// keeps only this text of the error code, and in English, since it never calls `setlocale`.
const NO_SUCH_HOST: [&str; 5] = [
    "Name or service not known",
    "No address associated with hostname",
    "nodename nor servname provided, or not known",
    "no address associated with nodename",
    "Name does not resolve",
];

/// Windows' `WSAHOST_NOT_FOUND` and `WSANO_DATA`, which its `getaddrinfo` returns for a name with
/// no address.
const NO_SUCH_HOST_WINDOWS: [i32; 2] = [11_001, 11_004];

/// [`Error::NoSuchHost`] when the system's resolver, or a caller's lookup with an error of its own
/// of kind [`NotFound`](io::ErrorKind::NotFound), said `host` has no address, else
/// [`Error::ResolverUnavailable`]: a failure it words otherwise blames the resolver, never the
/// name.
pub(super) fn unresolved(host: &str, error: io::Error) -> Error {
    let host = host.to_owned();
    let windows = cfg!(windows)
        && error
            .raw_os_error()
            .is_some_and(|code| NO_SUCH_HOST_WINDOWS.contains(&code));
    let said_so = error.raw_os_error().is_none() && error.kind() == io::ErrorKind::NotFound;
    let text = error.to_string();
    if windows || said_so || NO_SUCH_HOST.iter().any(|said| text.contains(said)) {
        Error::NoSuchHost { host }
    } else {
        Error::ResolverUnavailable {
            host,
            source: error,
        }
    }
}
