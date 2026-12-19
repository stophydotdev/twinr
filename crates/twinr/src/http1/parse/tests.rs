use bytes::BytesMut;

use super::{Framing, Head, MAX_HEAD};
use crate::http1::Http1Error;

fn parsed(head: &str, head_request: bool) -> Result<Head, Http1Error> {
    let mut unread = BytesMut::from(head.as_bytes());
    Head::take(&mut unread, &mut 0, head_request).map(Option::unwrap)
}

#[test]
fn framing_follows_rfc_9112_section_6_3() {
    use Framing::{Chunked, Close, Empty, Length};
    let cases = [
        ("200 OK\r\nContent-Length: 12", false, Length(12), true),
        (
            "200 OK\r\nContent-Length: 12\r\ncontent-length: 12",
            false,
            Length(12),
            true,
        ),
        (
            "200 OK\r\nContent-Length: 18446744073709551615",
            false,
            Length(u64::MAX),
            true,
        ),
        ("200 OK\r\nTransfer-Encoding: chunked", false, Chunked, true),
        (
            "200 OK\r\nTransfer-Encoding:  Chunked ",
            false,
            Chunked,
            true,
        ),
        ("200 OK\r\nX-A: b", false, Close, false),
        (
            "200 OK\r\nContent-Length: 5\r\nConnection: keep-alive, Close",
            false,
            Length(5),
            false,
        ),
        ("200 OK\r\nContent-Length: 5", true, Empty, true),
        ("204 No Content", false, Empty, true),
        ("204 No Content\r\nContent-Length: 0", false, Empty, true),
        ("204 No Content\r\nContent-Length: 5", false, Empty, false),
        (
            "204 No Content\r\nTransfer-Encoding: chunked",
            false,
            Empty,
            false,
        ),
        ("304 Not Modified\r\nContent-Length: 9", false, Empty, true),
        ("103 Early Hints\r\nLink: </a>", false, Empty, true),
        ("200\r\nContent-Length: 0", false, Length(0), true),
        (
            "599 Odd Reason \u{e9}\r\nContent-Length: 0",
            false,
            Length(0),
            true,
        ),
    ];
    for (head, head_request, framing, keep_alive) in cases {
        let text = format!("HTTP/1.1 {head}\r\n\r\n");
        let parsed = parsed(&text, head_request).unwrap();
        assert_eq!(
            (parsed.framing, parsed.keep_alive),
            (framing, keep_alive),
            "{head:?}"
        );
    }
    let old = parsed("HTTP/1.0 200 OK\r\nContent-Length: 5\r\n\r\n", false).unwrap();
    assert_eq!((old.status, old.keep_alive), (200, false));
}

#[test]
fn every_smuggling_vector_and_broken_line_is_refused() {
    let fields = [
        "Content-Length: 5\r\nTransfer-Encoding: chunked",
        "Transfer-Encoding: chunked\r\nContent-Length: 5",
        "Content-Length: 5\r\nContent-Length: 6",
        "Content-Length: 5, 5",
        "Content-Length: +5",
        "Content-Length: -1",
        "Content-Length: 0x5",
        "Content-Length: 5 5",
        "Content-Length: ",
        "Content-Length: 18446744073709551616",
        "Content-Length: \u{663}",
        "Transfer-Encoding: gzip, chunked",
        "Transfer-Encoding: chunked, chunked",
        "Transfer-Encoding: chunked\r\nTransfer-Encoding: chunked",
        "Transfer-Encoding: identity",
        "Transfer-Encoding:",
        "Transfer-Encoding : chunked",
        "Content-Length : 5",
        "X-A: 1\r\n folded",
        "X-A: 1\r\n\tfolded",
        "X-A: 1\rX-B: 2",
        "X-A: 1\nX-B: 2",
        "X-A: \0",
        ": 5",
        "X-A 5",
        "X\u{e9}: 5",
    ];
    for field in fields {
        let head = format!("HTTP/1.1 200 OK\r\n{field}\r\n\r\n");
        let refused = parsed(&head, false);
        assert!(
            matches!(refused, Err(Http1Error::Malformed(_))),
            "{field:?}: {refused:?}"
        );
    }
    let lines = [
        "HTTP/2 200 OK",
        "http/1.1 200 OK",
        "HTTP/1.1 20 OK",
        "HTTP/1.1 2000 OK",
        "HTTP/1.1 099 Low",
        "HTTP/1.1 +99 Low",
        "HTTP/1.1 OK",
        "HTTP/1.1  200 OK",
        "HTTP/1.1 200 OK\rjunk",
        "HTTP/1.1 200 OK\njunk: 1",
    ];
    for line in lines {
        let refused = parsed(&format!("{line}\r\n\r\n"), false);
        assert!(
            matches!(refused, Err(Http1Error::Malformed(_))),
            "{line:?}: {refused:?}"
        );
    }
}

#[test]
fn a_head_is_taken_once_whole_leaving_the_body_and_fields_keep_their_order() {
    let wire = b"HTTP/1.1 200 OK\r\nSet-Cookie: a=1\r\nX-Spaced:  v \t\r\nset-cookie: b=2\r\nContent-Length: 4\r\n\r\nbody";
    let (mut unread, mut scanned) = (BytesMut::new(), 0);
    let mut taken = None;
    for byte in wire {
        assert!(taken.is_none(), "taken before the head was whole");
        unread.extend_from_slice(&[*byte]);
        taken = Head::take(&mut unread, &mut scanned, false).unwrap();
        if taken.is_some() {
            break;
        }
    }
    let head = taken.unwrap();
    assert!(unread.is_empty());
    let fields = head.fields();
    let named: Vec<(&[u8], &[u8])> = fields
        .iter()
        .map(|field| (&field.name[..], &field.value[..]))
        .collect();
    let expected: [(&[u8], &[u8]); 4] = [
        (b"set-cookie", b"a=1"),
        (b"x-spaced", b"v"),
        (b"set-cookie", b"b=2"),
        (b"content-length", b"4"),
    ];
    assert_eq!(named, expected);
    assert_eq!(head.framing, Framing::Length(4));
}

#[test]
fn a_head_past_256_kib_is_refused_before_it_ends() {
    let filler = format!("HTTP/1.1 200 OK\r\nX-Big: {}", "a".repeat(MAX_HEAD));
    let mut unread = BytesMut::from(filler.as_bytes());
    let refused = Head::take(&mut unread, &mut 0, false);
    assert!(
        matches!(refused, Err(Http1Error::Malformed(_))),
        "{refused:?}"
    );
}

#[test]
fn a_head_past_256_kib_is_refused_when_its_end_arrives_in_the_same_read() {
    let head = |filler: usize| format!("HTTP/1.1 200 OK\r\nX-Big: {}\r\n\r\n", "a".repeat(filler));
    let mut over = BytesMut::from(head(MAX_HEAD).as_bytes());
    let refused = Head::take(&mut over, &mut 0, false);
    assert!(
        matches!(refused, Err(Http1Error::Malformed(_))),
        "{refused:?}"
    );
    let mut within = BytesMut::from(head(MAX_HEAD - 28).as_bytes());
    assert!(matches!(
        Head::take(&mut within, &mut 0, false),
        Ok(Some(_))
    ));
}
