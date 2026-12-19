use bytes::BytesMut;

use super::{Decoder, MAX_SIZE_LINE, Step};
use crate::http1::Http1Error;
use crate::http1::parse::Framing;
use crate::http1::parse::MAX_HEAD;

/// Decodes `pieces`, fed one at a time as the decoder asks for more, the connection closing
/// after the last; returns the body and what was left past it of the pieces fed.
fn decoded(framing: Framing, pieces: &[&[u8]]) -> Result<(Vec<u8>, Vec<u8>), Http1Error> {
    let mut decoder = Decoder::new(framing);
    let (mut unread, mut body) = (BytesMut::new(), Vec::new());
    let mut pieces = pieces.iter();
    let mut closed = false;
    loop {
        match decoder.step(&mut unread, closed, usize::MAX)? {
            Step::Data(bytes) => body.extend_from_slice(&bytes),
            Step::Done => return Ok((body, unread.to_vec())),
            Step::More => closed = !feed(&mut unread, pieces.next()),
        }
    }
}

/// Adds `piece` to `unread`; `false` when there is none left.
fn feed(unread: &mut BytesMut, piece: Option<&&[u8]>) -> bool {
    piece.map(|piece| unread.extend_from_slice(piece)).is_some()
}

fn bytewise(wire: &[u8]) -> Vec<&[u8]> {
    wire.chunks(1).collect()
}

/// A framing, the pieces that arrive, and the body and leftover expected.
type Case<'a> = (Framing, Vec<&'a [u8]>, &'a [u8], &'a [u8]);

#[test]
fn each_framing_reads_its_body_and_leaves_what_follows() {
    let chunked =
        b"5\r\nhello\r\nA;ext=1 ; b\r\n0123456789\r\n0\r\nExpires: never\r\nX-T: y\r\n\r\nnext";
    let cases: [Case<'_>; 6] = [
        (
            Framing::Length(5),
            vec![b"he", b"lloextra"],
            b"hello",
            b"extra",
        ),
        (Framing::Length(0), vec![b"next"], b"", b""),
        (Framing::Chunked, vec![chunked], b"hello0123456789", b"next"),
        (Framing::Chunked, bytewise(chunked), b"hello0123456789", b""),
        (Framing::Chunked, vec![b"0000\r\n\r\n"], b"", b""),
        (Framing::Close, vec![b"all ", b"of it"], b"all of it", b""),
    ];
    for (framing, pieces, body, left) in cases {
        let (read, rest) = decoded(framing, &pieces).unwrap();
        assert_eq!((&read[..], &rest[..]), (body, left), "{framing:?}");
    }
    let (empty, rest) = decoded(Framing::Empty, &[b"HTTP/1.1 200 OK"]).unwrap();
    assert_eq!((empty, rest), (Vec::new(), Vec::new()));
}

#[test]
fn every_broken_chunk_is_refused() {
    let chunks: [&[u8]; 10] = [
        b"g\r\nx\r\n0\r\n\r\n",
        b"\r\n",
        b"5 \r\nhello\r\n0\r\n\r\n",
        b"-5\r\nhello\r\n0\r\n\r\n",
        b"5\r\nhelloXX0\r\n\r\n",
        b"5\r5\r\nhello\r\n0\r\n\r\n",
        b"5\nhello\r\n0\r\n\r\n",
        b"10000000000000000\r\n",
        b"0\r\nX-A: 1\r\n folded\r\n\r\n",
        b"0\r\nno colon\r\n\r\n",
    ];
    for wire in chunks {
        let refused = decoded(Framing::Chunked, &[wire]);
        let shown = String::from_utf8_lossy(wire);
        assert!(
            matches!(refused, Err(Http1Error::Malformed(_))),
            "{shown:?}: {refused:?}"
        );
    }
    let long = [b"1".repeat(5000)];
    let refused = decoded(Framing::Chunked, &[&long[0]]);
    assert!(
        matches!(refused, Err(Http1Error::Malformed(_))),
        "{refused:?}"
    );
}

#[test]
fn a_body_cut_short_by_the_close_is_an_error() {
    let cases: [(Framing, &[u8]); 4] = [
        (Framing::Length(10), b"hello"),
        (Framing::Chunked, b"5\r\nhe"),
        (Framing::Chunked, b"5\r\nhello\r\n"),
        (Framing::Chunked, b"0\r\nX-T: y\r\n"),
    ];
    for (framing, wire) in cases {
        let cut = decoded(framing, &[wire]);
        assert!(
            matches!(cut, Err(Http1Error::Io(_))),
            "{framing:?}: {cut:?}"
        );
    }
}

#[test]
fn chunk_extensions_follow_the_rfc_9112_grammar() {
    let accepted: [&[u8]; 7] = [
        b"5;a",
        b"5 ; a = b",
        b"5\t;a;b=c",
        b"5;a=\"q \\\" ;=t\"",
        b"5;a=\"\"",
        b"5;a=\"\xc3\xa9t\xc3\xa9\"",
        b"5;!#$%&'*+-.^_`|~=x",
    ];
    for line in accepted {
        let wire = [line, b"\r\nhello\r\n0\r\n\r\n"].concat();
        let shown = String::from_utf8_lossy(line);
        let (body, _) = decoded(Framing::Chunked, &[&wire])
            .unwrap_or_else(|error| panic!("{shown}: {error:?}"));
        assert_eq!(body, b"hello", "{shown}");
    }
    let refused: [&[u8]; 11] = [
        b"5;",
        b"5;=b",
        b"5;a=",
        b"5;a b",
        b"5;a=b c",
        b"5;a=\"open",
        b"5;a=\"x\"y",
        b"5;a@",
        b"5 x",
        b"5;a=\"\x01\"",
        b"5;a=\"\\\x7f\"",
    ];
    for line in refused {
        let wire = [line, b"\r\nhello\r\n0\r\n\r\n"].concat();
        let shown = String::from_utf8_lossy(line);
        let refusal = decoded(Framing::Chunked, &[&wire]);
        assert!(
            matches!(refusal, Err(Http1Error::Malformed(_))),
            "{shown}: {refusal:?}"
        );
    }
}

#[test]
fn trailers_read_in_pieces_and_whole_lines_past_their_limit_are_refused() {
    let trailer = |length: usize| format!("X-T: {}\r\n", "a".repeat(length));
    let wire = format!("0\r\n{}{}\r\n", trailer(1000), trailer(1000));
    let pieces: Vec<&[u8]> = wire.as_bytes().chunks(7).collect();
    assert_eq!(decoded(Framing::Chunked, &pieces).unwrap().0, b"");
    let over = format!(
        "0\r\n{}{}\r\n",
        trailer(MAX_HEAD / 2),
        trailer(MAX_HEAD / 2)
    );
    let long_size = format!("{}1\r\na\r\n0\r\n\r\n", "0".repeat(MAX_SIZE_LINE));
    for refused_wire in [over, long_size] {
        let refused = decoded(Framing::Chunked, &[refused_wire.as_bytes()]);
        assert!(
            matches!(refused, Err(Http1Error::Malformed(_))),
            "{refused:?}"
        );
    }
}

/// The lengths of three steps of `framing` over `wire`, allowed 7, 0 and 13 bytes.
fn steps(framing: Framing, wire: &[u8]) -> Vec<usize> {
    let mut decoder = Decoder::new(framing);
    let mut unread = BytesMut::from(wire);
    let step = |max| match decoder.step(&mut unread, false, max) {
        Ok(Step::Data(bytes)) => bytes.len(),
        other => panic!("{framing:?}: {other:?} at {max}"),
    };
    [7, 0, 13].map(step).to_vec()
}

#[test]
fn a_step_takes_no_more_than_it_is_allowed_of_a_chunk_or_a_length() {
    let chunked = steps(Framing::Chunked, b"14\r\naaaaaaaaaaaaaaaaaaaa\r\n0\r\n\r\n");
    assert_eq!(chunked, [7, 0, 13]);
    assert_eq!(steps(Framing::Length(20), &[b'a'; 20]), [7, 0, 13]);
    assert_eq!(steps(Framing::Close, &[b'a'; 20]), [7, 0, 13]);
}
