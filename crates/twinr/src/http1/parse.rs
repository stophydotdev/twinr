use crate::h2::Field;
use bytes::{Bytes, BytesMut};

use super::Http1Error;
use super::head::is_token;

/// Chrome's limit on a response head, `kMaxHeaderBufSize`.
pub(super) const MAX_HEAD: usize = 256 * 1024;
const CRLF: &[u8] = b"\r\n";
const END: &[u8] = b"\r\n\r\n";
const TWO_LENGTHS: &str = "two different content-length values";
const NOT_CHUNKED: &str = "a transfer-encoding other than chunked once";

/// How the body after a head ends, by RFC 9112 section 6.3.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Framing {
    /// No body: a `HEAD` request, a 1xx, 204 or 304.
    Empty,
    /// `content-length` bytes.
    Length(u64),
    /// `transfer-encoding: chunked`.
    Chunked,
    /// Everything until the server closes the connection.
    Close,
}

/// A response head with every line checked and its framing known, its fields still unsplit.
#[derive(Debug)]
pub(crate) struct Head {
    pub(crate) status: u16,
    pub(crate) framing: Framing,
    /// Whether the connection may carry another request after this response.
    pub(crate) keep_alive: bool,
    lines: Bytes,
}

impl Head {
    /// Takes the head at the start of `unread` once it is whole; `scanned` is how far an earlier
    /// call looked for its end.
    pub(crate) fn take(
        unread: &mut BytesMut,
        scanned: &mut usize,
        head_request: bool,
    ) -> Result<Option<Self>, Http1Error> {
        let from = scanned.saturating_sub(END.len() - 1);
        let tail = unread.get(from..).unwrap_or_default();
        let Some(at) = tail.windows(END.len()).position(|end| end == END) else {
            *scanned = unread.len();
            let fits = unread.len() <= MAX_HEAD;
            return fits
                .then_some(None)
                .ok_or(Http1Error::Malformed("a response head over 256 KiB"));
        };
        *scanned = 0;
        let end = from + at + END.len();
        if end > MAX_HEAD {
            return Err(Http1Error::Malformed("a response head over 256 KiB"));
        }
        let head = unread.split_to(end).freeze();
        let block = head.slice(..head.len() - CRLF.len());
        Self::parse(&block, head_request).map(Some)
    }

    fn parse(block: &Bytes, head_request: bool) -> Result<Self, Http1Error> {
        let line_end = block.windows(2).position(|end| end == CRLF);
        let line_end = line_end.ok_or(Http1Error::Malformed("no status line"))?;
        let (status, http11) = status(block.get(..line_end).unwrap_or_default())?;
        let lines = block.slice(line_end + CRLF.len()..);
        let mut framing = Seen::default();
        for (name, value) in fields(&lines) {
            framing.note(name?, value)?;
        }
        let framing_kind = framing.framing(status, head_request)?;
        let keep_alive = http11
            && !framing.close
            && framing_kind != Framing::Close
            && !framing.names_an_ignored_body(status);
        Ok(Self {
            status,
            framing: framing_kind,
            keep_alive,
            lines,
        })
    }

    /// The header fields in the order received, names lowercased as HTTP/2 sends them, values
    /// sharing the head's bytes.
    pub(crate) fn fields(&self) -> Vec<Field> {
        let fields = fields(&self.lines).filter_map(|(name, value)| {
            let name = name.ok()?.to_ascii_lowercase();
            Some(Field::new(name, self.lines.slice_ref(value)))
        });
        fields.collect()
    }
}

/// The status code and whether the version is HTTP/1.1, from a status line such as
/// `HTTP/1.1 200 OK`.
fn status(line: &[u8]) -> Result<(u16, bool), Http1Error> {
    let not_status = Http1Error::Malformed("not an HTTP/1.x status line");
    if line.iter().any(|byte| b"\r\n\0".contains(byte)) {
        return Err(Http1Error::Malformed(
            "a bare CR, LF or NUL in the status line",
        ));
    }
    let (version, rest) = line.split_at_checked(8).ok_or(not_status)?;
    let http11 = match version {
        b"HTTP/1.1" => true,
        b"HTTP/1.0" => false,
        _ => return Err(Http1Error::Malformed("not an HTTP/1.x status line")),
    };
    let code = match rest {
        [b' ', a, b, c] | [b' ', a, b, c, b' ', ..] => [*a, *b, *c],
        _ => return Err(Http1Error::Malformed("no three-digit status code")),
    };
    let code = std::str::from_utf8(&code)
        .ok()
        .and_then(|code| code.parse::<u16>().ok());
    let code = code.filter(|code| *code >= 100);
    let code = code.ok_or(Http1Error::Malformed("no three-digit status code"))?;
    Ok((code, http11))
}

/// Each field line of `lines` as its name and trimmed value, or why the line is refused: an
/// obs-fold, a bare CR or LF, a NUL, or a name that is not a token, whitespace before the colon
/// included.
pub(super) fn fields(lines: &[u8]) -> impl Iterator<Item = (Result<&[u8], Http1Error>, &[u8])> {
    let lines = lines
        .split(|&byte| byte == b'\n')
        .filter(|line| !line.is_empty());
    lines.map(|line| {
        let Some(line) = line.strip_suffix(b"\r") else {
            return (Err(Http1Error::Malformed("a bare LF in the head")), line);
        };
        if line.iter().any(|byte| b"\r\0".contains(byte)) {
            return (
                Err(Http1Error::Malformed("a bare CR or NUL in the head")),
                line,
            );
        }
        if line.first().is_some_and(|byte| b" \t".contains(byte)) {
            return (Err(Http1Error::Malformed("an obs-fold line")), line);
        }
        let colon = line.iter().position(|&byte| byte == b':');
        let (name, value) = line.split_at(colon.unwrap_or(line.len()));
        if !is_token(name) || colon.is_none() {
            return (
                Err(Http1Error::Malformed("a field name that is not a token")),
                line,
            );
        }
        (Ok(name), value.get(1..).unwrap_or_default().trim_ascii())
    })
}

/// What the head's framing fields said.
#[derive(Default)]
struct Seen {
    length: Option<u64>,
    chunked: bool,
    close: bool,
}

impl Seen {
    fn note(&mut self, name: &[u8], value: &[u8]) -> Result<(), Http1Error> {
        let options = || value.split(|&byte| byte == b',').map(<[u8]>::trim_ascii);
        if name.eq_ignore_ascii_case(b"content-length") {
            let length = content_length(value)?;
            let differs = self.length.is_some_and(|seen| seen != length);
            self.length = Some(length);
            return (!differs)
                .then_some(())
                .ok_or(Http1Error::Malformed(TWO_LENGTHS));
        }
        if name.eq_ignore_ascii_case(b"transfer-encoding") {
            let mut codings = options();
            let chunked = codings
                .next()
                .is_some_and(|coding| coding.eq_ignore_ascii_case(b"chunked"));
            let once = !self.chunked && chunked && codings.next().is_none();
            self.chunked = true;
            return once.then_some(()).ok_or(Http1Error::Malformed(NOT_CHUNKED));
        }
        if name.eq_ignore_ascii_case(b"connection") {
            self.close |= options().any(|option| option.eq_ignore_ascii_case(b"close"));
        }
        Ok(())
    }

    /// A 204 that still names a body: any bytes it sends would be read as the next response, so
    /// its connection is not reused.
    fn names_an_ignored_body(&self, status: u16) -> bool {
        status == 204 && (self.chunked || self.length.is_some_and(|length| length > 0))
    }

    fn framing(&self, status: u16, head_request: bool) -> Result<Framing, Http1Error> {
        if self.chunked && self.length.is_some() {
            return Err(Http1Error::Malformed(
                "both content-length and transfer-encoding",
            ));
        }
        Ok(match (self.length, self.chunked) {
            _ if head_request || status < 200 || matches!(status, 204 | 304) => Framing::Empty,
            (_, true) => Framing::Chunked,
            (Some(length), false) => Framing::Length(length),
            (None, false) => Framing::Close,
        })
    }
}

/// A `content-length` value: decimal digits alone, at most `u64::MAX`.
fn content_length(value: &[u8]) -> Result<u64, Http1Error> {
    let digits = value.iter().all(u8::is_ascii_digit).then_some(value);
    let digits = digits.and_then(|digits| std::str::from_utf8(digits).ok());
    let length = digits.and_then(|digits| digits.parse().ok());
    length.ok_or(Http1Error::Malformed(
        "a content-length that is not one decimal number",
    ))
}

#[cfg(test)]
mod tests;
