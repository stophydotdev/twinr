use bytes::Bytes;

use super::html::unescape;
use crate::decode::decode;
use crate::verdict::html::tag_end;
use crate::verdict::text::find_ci;

/// The most a sitemap may hold, as sitemaps.org bounds it: 50 MiB uncompressed and 50,000 URLs.
pub(crate) const MAX_SITEMAP_BYTES: usize = 50 * 1024 * 1024;
const MAX_LOCS: usize = 50_000;
const GZIP_MAGIC: &[u8] = b"\x1F\x8B";

/// What a sitemap file lists.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Sitemap {
    /// A `<urlset>`: the `<loc>` of each `<url>`.
    Urls(Vec<String>),
    /// A `<sitemapindex>`: the `<loc>` of each `<sitemap>`.
    Index(Vec<String>),
}

/// Reads a sitemap, gunzipping it first when it starts with the gzip magic bytes, as a
/// `.xml.gz` file comes without a `content-encoding`. `None` unless the root element is a
/// `urlset` or `sitemapindex`, every element closes in order and it stays within
/// [`MAX_SITEMAP_BYTES`]. Only a `<loc>` that is a child of a `<url>` or `<sitemap>` directly
/// under the root counts, at most 50,000 of them.
pub(crate) fn parse(body: Bytes) -> Option<Sitemap> {
    let body = if body.starts_with(GZIP_MAGIC) {
        decode(body, "gzip", MAX_SITEMAP_BYTES).ok()?
    } else {
        body
    };
    if body.len() > MAX_SITEMAP_BYTES {
        return None;
    }
    let mut reader = Reader::default();
    let mut rest = body.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(&body);
    while let Some(at) = rest.iter().position(|&byte| byte == b'<') {
        let (text, markup) = rest.split_at(at);
        let (tag, after) = next_tag(markup)?;
        rest = after;
        reader.text(text);
        match tag {
            Tag::Skip => {}
            Tag::Text(cdata) => reader.text(cdata),
            Tag::Open(name) => reader.open(name)?,
            Tag::Close(name) => reader.close(name)?,
        }
    }
    if !reader.open.is_empty() || !rest.trim_ascii().is_empty() {
        return None;
    }
    let locs = reader.locs.iter();
    let locs = locs.map(|found| unescape(&String::from_utf8_lossy(found)).trim().to_owned());
    let locs = locs.filter(|found| !found.is_empty()).collect();
    match reader.root? {
        b"urlset" => Some(Sitemap::Urls(locs)),
        _ => Some(Sitemap::Index(locs)),
    }
}

#[derive(Default)]
struct Reader<'a> {
    open: Vec<&'a [u8]>,
    root: Option<&'a [u8]>,
    reading: Option<Vec<u8>>,
    locs: Vec<Vec<u8>>,
}

impl<'a> Reader<'a> {
    fn text(&mut self, text: &[u8]) {
        if let Some(reading) = self.reading.as_mut() {
            reading.extend_from_slice(text);
        }
    }

    fn open(&mut self, name: &'a [u8]) -> Option<()> {
        if self.open.is_empty() {
            let roots: [&[u8]; 2] = [b"urlset", b"sitemapindex"];
            (self.root.is_none() && roots.contains(&name)).then_some(())?;
            self.root = Some(name);
        }
        self.open.push(name);
        if self.in_loc() {
            self.reading = Some(Vec::new());
        }
        Some(())
    }

    fn close(&mut self, name: &[u8]) -> Option<()> {
        let closes_loc = self.in_loc();
        (self.open.pop()? == name).then_some(())?;
        let done = self.reading.take_if(|_| closes_loc);
        if let Some(done) = done.filter(|_| self.locs.len() < MAX_LOCS) {
            self.locs.push(done);
        }
        Some(())
    }

    /// Whether the innermost open element is a `<loc>` in an entry directly under the root.
    fn in_loc(&self) -> bool {
        let entry: &[u8] = if self.root == Some(b"urlset") {
            b"url"
        } else {
            b"sitemap"
        };
        matches!(self.open.as_slice(), [_, parent, b"loc"] if *parent == entry)
    }
}

#[derive(Clone, Copy)]
enum Tag<'a> {
    Open(&'a [u8]),
    Close(&'a [u8]),
    Text(&'a [u8]),
    Skip,
}

/// The tag `markup` starts with, by local name without a namespace prefix, and what follows it.
fn next_tag(markup: &[u8]) -> Option<(Tag<'_>, &[u8])> {
    let inner = markup.get(1..)?;
    if let Some(comment) = inner.strip_prefix(b"!--") {
        let end = find_ci(comment, b"-->")?;
        return Some((Tag::Skip, comment.get(end + 3..)?));
    }
    if let Some(cdata) = inner.strip_prefix(b"![CDATA[") {
        let end = find_ci(cdata, b"]]>")?;
        return Some((Tag::Text(cdata.get(..end)?), cdata.get(end + 3..)?));
    }
    let (body, after) = tag_end(inner);
    if after.is_empty() && !inner.contains(&b'>') {
        return None;
    }
    let tag = match body.first()? {
        b'?' | b'!' => Tag::Skip,
        b'/' => Tag::Close(local_name(body.get(1..)?)),
        _ if body.last() == Some(&b'/') => Tag::Skip,
        _ => Tag::Open(local_name(body)),
    };
    Some((tag, after))
}

fn local_name(tag: &[u8]) -> &[u8] {
    let end = tag
        .iter()
        .position(|byte| byte.is_ascii_whitespace() || *byte == b'/')
        .unwrap_or(tag.len());
    let name = tag.get(..end).unwrap_or_default();
    let colon = name.iter().rposition(|&byte| byte == b':');
    colon
        .and_then(|colon| name.get(colon + 1..))
        .unwrap_or(name)
}

#[cfg(test)]
mod tests;
