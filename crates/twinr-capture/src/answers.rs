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
const opaque = {mode: 'no-cors', credentials: 'include'};
const events = (url) => new Promise((done) => {
  const source = new EventSource(url);
  source.onerror = () => done(source.close());
});
(async () => {
  await send('/get');
  await post('/post', json);
  await post('/post-custom', {...json, ...token, ...ajax});
  await send('/accept-get', {headers: {...accept, ...token, ...ajax}});
  await post('/accept-post', {...accept, ...json, ...token});
  await send(cross + '/cross-get', {credentials: 'include'});
  await post(cross + '/cross-post', json);
  await send(cross + '/cross-put', {method: 'PUT'});
  await send(cross + '/cross-custom', {headers: {...accept, ...ajax, 'x-a': '1'}});
  await send(cross + '/cross-opaque', opaque);
  await send('/keepalive', {keepalive: true});
  await send('/keepalive-post', {method: 'POST', keepalive: true, headers: json, body: '1'});
  await events('/events');
  await events(cross + '/cross-events');
  navigator.sendBeacon('/beacon', 'q');
  navigator.sendBeacon(cross + '/cross-beacon', 'q');
  new Worker('/worker').onerror = () => location = '/scripts';
})();
</script>\n";

/// Loads a script of each kind from the page's markup, `PORT` being the server's: a script that
/// writes one instead makes Chrome 155 and 156 add `intervention` to its request.
const SCRIPTS: &str = "<!doctype html><title>twinr capture</title><script src=/script></script>
<script src=//cross.test:PORT/cross-script></script><script async src=/async-script></script>
<script>onload = () => location = '/modules'</script>\n";

const MODULES: &str = "<!doctype html><title>twinr capture</title>
<script type=module src=/module></script>
<script type=module src=//cross.test:PORT/cross-module></script>
<script>onload = () => location = '/preloads'</script>\n";

const PRELOADS: &str = "<!doctype html><title>twinr capture</title>
<link rel=preload as=script href=/preload><link rel=modulepreload href=/modulepreload>
<script>onload = () => location = '/media'</script>\n";

/// Loads styles and fonts. A connection answers one request, and Chrome gives up on one it had to
/// move to another connection three times, so each page asks an origin for few things at once.
const MEDIA: &str = "<!doctype html><title>twinr capture</title>
<link rel=stylesheet href=/style><link rel=stylesheet href=//cross.test:PORT/cross-style>
<style>@font-face{font-family:a;src:url(/font)}
@font-face{font-family:b;src:url(//cross.test:PORT/cross-font)}</style>
<p style=font-family:a>a<p style=font-family:b>b
<script>onload = () => location = '/images'</script>\n";

/// Loads images Chrome finds ahead of the parser, which waits for a script: it gives one it finds
/// after layout a priority that follows from where the page shows it.
const IMAGES: &str = "<!doctype html><title>twinr capture</title>
<script src=/blocking-script></script>
<img src=/image><img src=//cross.test:PORT/cross-image>
<script>onload = () => location = '/playback'</script>\n";

/// Plays media, whose answers are none, so each fails and the page has loaded.
const PLAYBACK: &str = "<!doctype html><title>twinr capture</title>
<audio preload=auto src=/audio></audio><video preload=auto src=//cross.test:PORT/cross-video></video>
<script>onload = () => location = '/titles'</script>\n";

const TITLES: &str = "<!doctype html><title>twinr capture</title>
<link rel=manifest href=//cross.test:PORT/cross-manifest>
<video preload=auto src=/video><track default src=/track></video>
<audio preload=auto src=//cross.test:PORT/cross-audio></audio>
<script>onload = () => setTimeout(() => location = '/links', 1000)</script>\n";

/// Links what a page loads for later, then starts a worker that outlives it.
const LINKS: &str = "<!doctype html><title>twinr capture</title>
<link rel=manifest href=/manifest><link rel=prefetch href=/prefetch>
<link rel=prefetch href=//cross.test:PORT/cross-prefetch><script>
onload = () => {
  new SharedWorker('/shared-worker');
  setTimeout(() => location = '/frames', 1000);
};
</script>\n";

/// Frames a page of its own origin, then one of another once the first has gone through its three.
const FRAMES: &str = "<!doctype html><title>twinr capture</title><body><script>
const framed = (src) => document.body.append(Object.assign(document.createElement('iframe'),
  {src, onload: () => ++loads == 3 && framed('//cross.test:PORT/cross-frame')}));
let loads = 0;
framed('/frame');
</script>\n";

/// A frame's page at `PATH`: it fetches from its own origin and the top page's, then goes on to a
/// page that submits a form. The other origin's first one frames the top page's origin again.
const FRAME: &str = "<!doctype html><title>twinr capture</title><body>
<form method=post action=PATH-post><input name=q value=twinr></form><script>
const above = [...location.ancestorOrigins].pop();
const send = (url, credentials) => fetch(url, {credentials}).catch(() => 0);
const framed = (src) => new Promise((done) => {
  onmessage = done;
  document.body.append(Object.assign(document.createElement('iframe'), {src}));
});
onload = async () => {
  await send('PATH-get', 'include');
  await send('PATH-own', 'same-origin');
  await send(above + 'PATH-top', 'include');
  if (location.pathname == '/cross-frame') await framed(above + '/nested-frame');
  if (location.pathname == 'PATH') location = 'PATH-next';
  else document.forms[0].submit();
};
</script>\n";

/// The page of a frame in another site's frame, which it tells once its request was answered.
const NESTED: &[u8] = b"<!doctype html><title>twinr capture</title><script>
const sent = fetch('/nested-get', {credentials: 'include'}).catch(() => 0);
sent.then(() => parent.postMessage('done', '*'));
</script>\n";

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
            "access-control-allow-methods",
        ];
        let cors = cors.map(|name| (name, "*"));
        let hints = hints.into_iter().filter(move |_| self.client_hints);
        hints.chain(cors.into_iter().filter(move |_| self.subresources))
    }

    /// The page at `path` of the server a client calls `authority`.
    pub(crate) fn page(self, path: &str, authority: &str) -> Vec<u8> {
        let port = authority.rsplit(':').next().unwrap_or_default();
        let filled = |page: &str| page.replace("PORT", port).into_bytes();
        match path {
            _ if !self.subresources => PAGE.to_vec(),
            "/" => FETCHES.to_vec(),
            "/scripts" => filled(SCRIPTS),
            "/modules" => filled(MODULES),
            "/preloads" => filled(PRELOADS),
            "/media" => filled(MEDIA),
            "/images" => filled(IMAGES),
            "/playback" => filled(PLAYBACK),
            "/titles" => filled(TITLES),
            "/links" => filled(LINKS),
            "/frames" => filled(FRAMES),
            "/nested-frame" => NESTED.to_vec(),
            "/frame" | "/frame-next" => filled(&FRAME.replace("PATH", "/frame")),
            "/cross-frame" | "/cross-frame-next" => filled(&FRAME.replace("PATH", "/cross-frame")),
            _ => PAGE.to_vec(),
        }
    }
}
