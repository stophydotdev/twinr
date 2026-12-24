//! The HTTP/1.1 half of a capture: every request the client sent on the connection, its head
//! byte for byte.

use std::io::{self, Read, Write};

use serde::{Deserialize, Serialize};

use crate::Error;
use crate::answers::{Answers, PAGE};
use crate::tls::Hex;
use crate::websocket;

const MAX_HEAD: usize = 1 << 16;
const MAX_REQUESTS: usize = 8;
const HEAD_END: &[u8] = b"\r\n\r\n";

/// How a read ends when the client went quiet, or closed TLS without `close_notify` as Chrome
/// closes an idle connection.
const QUIET: [io::ErrorKind; 3] = [
    io::ErrorKind::TimedOut,
    io::ErrorKind::WouldBlock,
    io::ErrorKind::UnexpectedEof,
];

/// The page `GET /` answers with: it sets a cookie and submits a form at once, so the browser
/// shows its form submission, with `cookie`, `origin`, `referer` and `content-type`, on the same
/// connection.
const FORM: &[u8] = b"<!doctype html><title>twinr capture</title><form method=post action=/form><input name=q value=twinr></form><script>document.forms[0].submit()</script>\n";

/// One HTTP/1.1 request as the client sent it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Http1Request {
    /// The request line through the empty line that ends the head, exactly as sent.
    pub head: String,
    /// The body its `content-length` announced, or the frames sent after a WebSocket handshake.
    pub body: Hex,
}

impl Http1Request {
    /// The method, such as `GET`.
    #[must_use]
    pub fn method(&self) -> &str {
        self.line().next().unwrap_or_default()
    }

    /// The request target, such as `/`.
    #[must_use]
    pub fn target(&self) -> &str {
        self.line().nth(1).unwrap_or_default()
    }

    /// Each header field in the order sent, its name as the client cased it.
    pub fn fields(&self) -> impl Iterator<Item = (&str, &str)> {
        let lines = self.head.split("\r\n").skip(1);
        let fields = lines.filter_map(|line| line.split_once(':'));
        fields.map(|(name, value)| (name, value.trim_matches([' ', '\t'])))
    }

    /// The value of header `name`, matched without case, if the client sent it.
    #[must_use]
    pub fn header(&self, name: &str) -> Option<&str> {
        let mut fields = self.fields();
        let found = fields.find(|(field, _)| field.eq_ignore_ascii_case(name));
        found.map(|(_, value)| value)
    }

    fn line(&self) -> impl Iterator<Item = &str> {
        let line = self.head.split("\r\n").next().unwrap_or_default();
        line.split(' ')
    }
}

/// Reads requests and answers each until the client sends its form, closes, goes quiet, or
/// sends [`MAX_REQUESTS`]. `GET /` gets the [`FORM`] page, the form the captured page, and
/// anything else, such as `/favicon.ico`, a 404. `GET /websocket` gets a page that opens a
/// `WebSocket`, whose handshake is accepted and its frames read. A server that captures
/// subresources answers one request with its page and closes, so each comes on a connection of its
/// own.
pub(crate) fn exchange(
    stream: &mut (impl Read + Write),
    answers: Answers,
    requests: &mut Vec<Http1Request>,
) -> Result<(), Error> {
    let mut unread = Vec::new();
    while requests.len() < MAX_REQUESTS {
        let Some(mut request) = next_request(stream, &mut unread)? else {
            return Ok(());
        };
        if answers.subresources {
            stream.write_all(&answered(answers, &request))?;
            stream.flush()?;
            requests.push(request);
            return Ok(());
        }
        let upgraded = websocket::record(stream, &mut unread, &mut request);
        if !matches!(upgraded, Ok(false)) {
            requests.push(request);
            return upgraded.map(|_| ());
        }
        let form = request.method() == "POST";
        let answer = match (request.method(), request.target()) {
            ("GET", "/") => answer("200 OK", "Set-Cookie: twinr=1; Path=/\r\n", FORM),
            ("GET", "/websocket") => {
                answer("200 OK", "Set-Cookie: twinr=1; Path=/\r\n", websocket::PAGE)
            }
            (_, "/form") => answer("200 OK", "", PAGE),
            _ => answer("404 Not Found", "", b""),
        };
        requests.push(request);
        stream.write_all(&answer)?;
        stream.flush()?;
        if form {
            return Ok(());
        }
    }
    Ok(())
}

fn answered(answers: Answers, request: &Http1Request) -> Vec<u8> {
    let mut extra = String::new();
    for (name, value) in answers.headers() {
        extra.extend([name, ": ", value, "\r\n"]);
    }
    answer(
        "200 OK",
        &format!("Connection: close\r\n{extra}"),
        &answers.page(request.target(), request.header("host").unwrap_or_default()),
    )
}

fn answer(status: &str, extra: &str, body: &[u8]) -> Vec<u8> {
    let length = body.len();
    let head = format!(
        "HTTP/1.1 {status}\r\nContent-Type: text/html; charset=utf-8\r\n{extra}Content-Length: {length}\r\n\r\n"
    );
    [head.as_bytes(), body].concat()
}

fn next_request(
    stream: &mut impl Read,
    unread: &mut Vec<u8>,
) -> Result<Option<Http1Request>, Error> {
    let end = loop {
        if let Some(at) = unread
            .windows(HEAD_END.len())
            .position(|end| end == HEAD_END)
        {
            break at + HEAD_END.len();
        }
        if unread.len() > MAX_HEAD {
            return Err(Error::Malformed("a request head over 64 KiB"));
        }
        let filled = fill(stream, unread)?;
        if !filled && unread.is_empty() {
            return Ok(None);
        }
        if !filled {
            return Err(Error::Malformed("the client closed inside a request head"));
        }
    };
    let head: Vec<u8> = unread.drain(..end).collect();
    let head = String::from_utf8(head).map_err(|_| Error::Malformed("a request head not UTF-8"))?;
    let mut request = Http1Request {
        head,
        body: Hex::default(),
    };
    let length = request.header("content-length").map(str::parse::<usize>);
    let length = length
        .transpose()
        .map_err(|_| Error::Malformed("an invalid content-length"))?;
    let length = length.unwrap_or_default();
    while unread.len() < length {
        if length > MAX_HEAD || !fill(stream, unread)? {
            return Err(Error::Malformed("a request body cut short or over 64 KiB"));
        }
    }
    request.body = Hex(unread.drain(..length).collect());
    Ok(Some(request))
}

/// Reads more into `unread`; `false` when the client closed or went quiet.
fn fill(stream: &mut impl Read, unread: &mut Vec<u8>) -> Result<bool, Error> {
    let mut chunk = [0; 4096];
    match stream.read(&mut chunk) {
        Ok(0) => Ok(false),
        Ok(read) => {
            unread.extend_from_slice(chunk.get(..read).unwrap_or_default());
            Ok(true)
        }
        Err(error) if QUIET.contains(&error.kind()) => Ok(false),
        Err(error) => Err(error.into()),
    }
}

#[cfg(test)]
mod tests {
    use std::io::{Cursor, Read, Write};

    use super::{Answers, Http1Request, exchange};

    struct Client {
        sent: Cursor<Vec<u8>>,
        answers: Vec<u8>,
    }

    impl Read for Client {
        fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
            let small = buffer.len().min(7);
            self.sent.read(&mut buffer[..small])
        }
    }

    impl Write for Client {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.answers.write(bytes)
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn records_each_head_exactly_and_stops_after_the_form() {
        let navigation = "GET / HTTP/1.1\r\nHost: localhost\r\nConnection: keep-alive\r\nsec-ch-ua-mobile: ?0\r\n\r\n";
        let icon = "GET /favicon.ico HTTP/1.1\r\nHost: localhost\r\n\r\n";
        let form = "POST /form HTTP/1.1\r\nHost: localhost\r\nContent-Length: 7\r\nCookie: twinr=1\r\n\r\nq=twinr";
        let late = "GET /late HTTP/1.1\r\n\r\n";
        let mut client = Client {
            sent: Cursor::new([navigation, icon, form, late].concat().into_bytes()),
            answers: Vec::new(),
        };
        let mut requests = Vec::new();
        exchange(&mut client, Answers::default(), &mut requests).unwrap();
        let heads: Vec<&str> = requests
            .iter()
            .map(|request| request.head.as_str())
            .collect();
        let form_head = form.strip_suffix("q=twinr").unwrap();
        assert_eq!(heads, [navigation, icon, form_head]);
        let posted: &Http1Request = &requests[2];
        assert_eq!((posted.method(), posted.target()), ("POST", "/form"));
        assert_eq!(posted.body.0, b"q=twinr");
        assert_eq!(posted.header("cookie"), Some("twinr=1"));
        let names: Vec<&str> = requests[0].fields().map(|(name, _)| name).collect();
        assert_eq!(names, ["Host", "Connection", "sec-ch-ua-mobile"]);
        let answers = String::from_utf8(client.answers).unwrap();
        assert_eq!(answers.matches("HTTP/1.1 200 OK").count(), 2);
        assert_eq!(answers.matches("HTTP/1.1 404 Not Found").count(), 1);
        assert!(answers.contains("Set-Cookie: twinr=1; Path=/"));
    }

    #[test]
    fn a_client_closing_inside_a_head_is_malformed_and_between_heads_is_not() {
        for (sent, fails) in [("", false), ("GET / HTTP/1.1\r\nHost", true)] {
            let mut client = Client {
                sent: Cursor::new(sent.as_bytes().to_vec()),
                answers: Vec::new(),
            };
            let outcome = exchange(&mut client, Answers::default(), &mut Vec::new());
            assert_eq!(outcome.is_err(), fails, "{sent:?}");
        }
    }
}
