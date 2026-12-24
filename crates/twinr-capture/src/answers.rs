pub(crate) const CLIENT_HINTS: &str = "sec-ch-ua-arch, sec-ch-ua-bitness, sec-ch-ua-full-version, sec-ch-ua-full-version-list, sec-ch-ua-model, sec-ch-ua-platform-version, sec-ch-ua-wow64, sec-ch-ua-form-factor, sec-ch-ua-form-factors";
pub(crate) const PAGE: &[u8] = b"<!doctype html><title>twinr capture</title><p>Captured.</p>\n";

/// Fetches in turn what [`subresources`](crate::profile::Subresources) reads, then opens [`SCRIPTS`].
const FETCHES: &[u8] = b"<!doctype html><title>twinr capture</title><script>
document.cookie = 'twinr=1; path=/';
const cross = location.protocol + '//cross.test:' + location.port;
const json = {'content-type': 'application/json'};
const accept = {accept: 'application/json'};
const token = {authorization: 'Bearer 1'};
const ajax = {'x-requested-with': 'XMLHttpRequest'};
const send = (url, init) => fetch(url, init).catch(() => 0);
const post = (url, headers) => send(url, {method: 'POST', headers, body: '{\"q\":1}'});
(async () => {
  await send('/get');
  await post('/post', json);
  await post('/post-custom', {...json, ...token, ...ajax});
  await send('/accept-get', {headers: {...accept, ...token, ...ajax}});
  await post('/accept-post', {...accept, ...json, ...token});
  await send(cross + '/cross-get', {credentials: 'include'});
  await post(cross + '/cross-post', json);
  location = '/scripts';
})();
</script>\n";

/// Loads a script of each kind from the page's markup, `PORT` being the server's: a script that
/// writes one instead makes Chrome 155 and 156 add `intervention` to its request.
const SCRIPTS: &str = "<!doctype html><title>twinr capture</title><script src=/script></script>
<script src=//cross.test:PORT/cross-script></script><script async src=/async-script></script>\n";

/// How a page the server answers with may open a `WebSocket`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) enum Sockets {
    #[default]
    Http1,
    /// By extended `CONNECT`, on the connection that brought the page.
    ExtendedConnect,
}

/// What the capture server says to a request, apart from the form page HTTP/1.1 serves.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct Answers {
    pub(crate) client_hints: bool,
    pub(crate) subresources: bool,
    pub(crate) sockets: Sockets,
}

impl Answers {
    /// The headers after `content-type`: the client hints asked for, and what lets a page read
    /// another origin's answer and send it JSON.
    pub(crate) fn headers(self) -> impl Iterator<Item = (&'static str, &'static str)> {
        let hints = ["accept-ch", "critical-ch"].map(|name| (name, CLIENT_HINTS));
        let cors = [
            "access-control-allow-origin",
            "access-control-allow-headers",
        ];
        let cors = cors.map(|name| (name, "*"));
        let hints = hints.into_iter().filter(move |_| self.client_hints);
        hints.chain(cors.into_iter().filter(move |_| self.subresources))
    }

    /// The page at `path` of the server a client calls `authority`.
    pub(crate) fn page(self, path: &str, authority: &str) -> Vec<u8> {
        match path {
            "/" if self.subresources => FETCHES.to_vec(),
            "/scripts" if self.subresources => {
                let port = authority.rsplit(':').next().unwrap_or_default();
                SCRIPTS.replace("PORT", port).into_bytes()
            }
            _ => PAGE.to_vec(),
        }
    }
}
