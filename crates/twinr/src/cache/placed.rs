use twinr_h2::Field;

use super::CacheMode;

/// The headers the cache adds to a request, put where the browser puts them rather than in a slot
/// of the persona's template: a capture of a first visit has none of them.
///
/// Chromium's `HttpNetworkTransaction::BuildRequestHeaders` writes the reload headers ahead of
/// every header but `host`, `connection` and `content-length`. `HttpCache::Transaction` adds the
/// validators after the cookies, which come last, and `CreateSpdyHeadersFromHttpRequest` puts
/// `priority` after both.
#[derive(Default)]
pub(crate) struct Placed {
    reload: Vec<Field>,
    validators: Vec<Field>,
}

impl Placed {
    pub(crate) fn new(mode: CacheMode, validators: Vec<Field>) -> Self {
        let reload: &[_] = match mode {
            CacheMode::Default | CacheMode::ForceCache | CacheMode::OnlyIfCached => &[],
            CacheMode::Revalidate => &[("cache-control", "max-age=0")],
            CacheMode::Reload | CacheMode::NoStore => {
                &[("pragma", "no-cache"), ("cache-control", "no-cache")]
            }
        };
        let reload = reload.iter().map(|(name, value)| Field::new(*name, *value));
        Self {
            reload: reload.collect(),
            validators,
        }
    }

    /// `headers` with these among them, named as HTTP/1.1 names them when there is a `Host`.
    /// One the request already has stays as it is. `reload_first` is where Chromium has them;
    /// otherwise they go with the validators.
    pub(crate) fn among(mut self, mut headers: Vec<Field>, reload_first: bool) -> Vec<Field> {
        let has = |name: &[u8]| {
            let mut names = headers.iter().map(|field| &field.name);
            names.any(|set| set.eq_ignore_ascii_case(name))
        };
        self.reload.retain(|field| !has(&field.name));
        if has(b"host") {
            let fields = self.reload.iter_mut().chain(&mut self.validators);
            fields.for_each(|field| field.name = titled(&field.name).into());
        }
        let is = |field: &Field, names: &[&str]| {
            let mut names = names.iter();
            names.any(|name| field.name.eq_ignore_ascii_case(name.as_bytes()))
        };
        let last = headers.iter().position(|field| is(field, &["priority"]));
        let last = last.unwrap_or(headers.len());
        headers.splice(last..last, self.validators);
        let framing = |field: &&Field| is(field, &["host", "connection", "content-length"]);
        let first = if reload_first {
            headers.iter().take_while(framing).count()
        } else {
            last
        };
        headers.splice(first..first, self.reload);
        headers
    }
}

/// `name` with each of its words in title case.
fn titled(name: &[u8]) -> Vec<u8> {
    let mut starts = true;
    let cased = name.iter().map(|byte| {
        let starts = std::mem::replace(&mut starts, *byte == b'-');
        if starts {
            byte.to_ascii_uppercase()
        } else {
            *byte
        }
    });
    cased.collect()
}
