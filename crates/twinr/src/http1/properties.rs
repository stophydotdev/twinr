//! Properties of the HTTP/1.1 response parser: a head and a chunked body read the same however
//! the bytes are cut into reads, and the size limits hold whatever the cuts.

use bytes::BytesMut;
use proptest::prelude::*;

use super::Http1Error;
use super::body::{Decoder, MAX_SIZE_LINE, Step};
use super::parse::{Framing, Head, MAX_HEAD};

/// What a parsed head says, comparable.
type Read = (u16, Framing, bool, Vec<(Vec<u8>, Vec<u8>)>);

/// `wire` cut at `cuts`, each a fraction of the way through it.
fn pieces(wire: &[u8], cuts: &[f64]) -> Vec<Vec<u8>> {
    let mut at: Vec<usize> = cuts
        .iter()
        .map(|cut| (cut * wire.len() as f64) as usize)
        .collect();
    at.extend([0, wire.len()]);
    at.sort_unstable();
    at.windows(2)
        .map(|pair| wire[pair[0]..pair[1]].to_vec())
        .collect()
}

/// Feeds `pieces` to [`Head::take`] one read at a time; the head and the bytes left after it.
fn take(pieces: &[Vec<u8>]) -> Result<Option<(Read, Vec<u8>)>, Http1Error> {
    let (mut unread, mut scanned) = (BytesMut::new(), 0);
    for piece in pieces {
        unread.extend_from_slice(piece);
        if let Some(head) = Head::take(&mut unread, &mut scanned, false)? {
            let fields = head.fields().into_iter();
            let fields = fields.map(|field| (field.name.to_vec(), field.value.to_vec()));
            let read = (head.status, head.framing, head.keep_alive, fields.collect());
            let rest: Vec<u8> = unread
                .iter()
                .copied()
                .chain(rest_of(pieces, piece))
                .collect();
            return Ok(Some((read, rest)));
        }
    }
    Ok(None)
}

/// The pieces after `piece`, joined.
fn rest_of<'a>(pieces: &'a [Vec<u8>], piece: &Vec<u8>) -> impl Iterator<Item = u8> + 'a {
    let at = pieces
        .iter()
        .position(|each| std::ptr::eq(each, piece))
        .unwrap_or(pieces.len());
    pieces[at + 1..].iter().flatten().copied()
}

/// Decodes a chunked body from `pieces`, each step taking at most `max` bytes; the body and the
/// bytes left after it.
fn chunked(pieces: &[Vec<u8>], max: usize) -> Result<(Vec<u8>, Vec<u8>), Http1Error> {
    let mut decoder = Decoder::new(Framing::Chunked);
    let (mut unread, mut body) = (BytesMut::new(), Vec::new());
    let mut pieces = pieces.iter();
    let mut closed = false;
    loop {
        match decoder.step(&mut unread, closed, max)? {
            Step::Data(bytes) => body.extend_from_slice(&bytes),
            Step::Done => {
                return Ok((
                    body,
                    unread
                        .iter()
                        .copied()
                        .chain(pieces.flatten().copied())
                        .collect(),
                ));
            }
            Step::More => match pieces.next() {
                Some(piece) => unread.extend_from_slice(piece),
                None => closed = true,
            },
        }
    }
}

fn token() -> impl Strategy<Value = String> {
    let byte = prop_oneof![
        b'a'..=b'z',
        b'A'..=b'Z',
        b'0'..=b'9',
        Just(b'-'),
        Just(b'_')
    ];
    proptest::collection::vec(byte, 1..16).prop_map(|bytes| String::from_utf8(bytes).unwrap())
}

fn value() -> impl Strategy<Value = String> {
    let byte = prop_oneof![b'!'..=b'~', Just(b' ')];
    let bytes = proptest::collection::vec(byte, 0..40);
    bytes.prop_map(|bytes| String::from_utf8(bytes).unwrap().trim().to_owned())
}

/// A head with any fields but the framing ones, and `content-length: length`.
fn head(fields: &[(String, String)], length: usize, padding: usize) -> Vec<u8> {
    let mut head = format!("HTTP/1.1 200 OK\r\ncontent-length: {length}\r\n");
    let framing = ["content-length", "transfer-encoding", "connection"];
    for (name, value) in fields
        .iter()
        .filter(|(name, _)| !framing.contains(&name.to_ascii_lowercase().as_str()))
    {
        head.push_str(&format!("{name}: {value}\r\n"));
    }
    if padding > 0 {
        head.push_str(&format!("x-pad: {}\r\n", "p".repeat(padding)));
    }
    head.push_str("\r\n");
    head.into_bytes()
}

/// A chunked body of `body` cut into chunks of `sizes`, each with or without an extension, then
/// the trailers.
fn chunks(body: &[u8], sizes: &[usize], trailers: &[(String, String)]) -> Vec<u8> {
    let mut wire = Vec::new();
    let mut rest = body;
    for (index, size) in sizes.iter().cycle().enumerate() {
        if rest.is_empty() {
            break;
        }
        let (chunk, after) = rest.split_at((*size).clamp(1, rest.len()));
        let extension = if index % 2 == 0 {
            ""
        } else {
            ";name=\"quoted value\""
        };
        wire.extend_from_slice(format!("{:x}{extension}\r\n", chunk.len()).as_bytes());
        wire.extend_from_slice(chunk);
        wire.extend_from_slice(b"\r\n");
        rest = after;
    }
    wire.extend_from_slice(b"0\r\n");
    for (name, value) in trailers {
        wire.extend_from_slice(format!("{name}: {value}\r\n").as_bytes());
    }
    wire.extend_from_slice(b"\r\n");
    wire
}

fn cuts() -> impl Strategy<Value = Vec<f64>> {
    proptest::collection::vec(0.0..1.0_f64, 0..24)
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]

    #[test]
    fn a_head_reads_the_same_however_it_is_cut(
        fields in proptest::collection::vec((token(), value()), 0..16),
        after in proptest::collection::vec(any::<u8>(), 0..64),
        cuts in cuts(),
    ) {
        let mut wire = head(&fields, after.len(), 0);
        wire.extend_from_slice(&after);
        let whole = take(&[wire.clone()]).unwrap().unwrap();
        prop_assert_eq!(&whole.1, &after);
        prop_assert_eq!(take(&pieces(&wire, &cuts)).unwrap().unwrap(), whole);
    }

    #[test]
    fn a_chunked_body_reads_the_same_however_it_is_cut_and_taken(
        body in proptest::collection::vec(any::<u8>(), 0..3_000),
        sizes in proptest::collection::vec(1..700_usize, 1..6),
        trailers in proptest::collection::vec((token(), value()), 0..4),
        after in proptest::collection::vec(any::<u8>(), 0..32),
        cuts in cuts(),
        max in 1..5_000_usize,
    ) {
        let mut wire = chunks(&body, &sizes, &trailers);
        wire.extend_from_slice(&after);
        let (read, rest) = chunked(&pieces(&wire, &cuts), max).unwrap();
        prop_assert_eq!(read, body);
        prop_assert_eq!(rest, after);
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(24))]

    #[test]
    fn a_head_over_256_kib_is_refused_however_it_is_cut(
        over in 1..3_000_usize,
        cuts in cuts(),
    ) {
        let base = head(&[], 0, 1).len() - 1;
        let refused = head(&[], 0, MAX_HEAD - base + over);
        prop_assert!(refused.len() > MAX_HEAD);
        prop_assert!(take(&pieces(&refused, &cuts)).is_err());
        prop_assert!(take(&[refused]).is_err());
        let fits = head(&[], 0, MAX_HEAD - base - over.min(MAX_HEAD - base - 1));
        prop_assert!(fits.len() <= MAX_HEAD);
        prop_assert!(take(&pieces(&fits, &cuts)).unwrap().is_some());
    }

    #[test]
    fn a_chunk_size_line_over_4_kib_is_refused_however_it_is_cut(
        over in 1..2_000_usize,
        cuts in cuts(),
    ) {
        let line = |length: usize| format!("5;n={}\r\nhello\r\n0\r\n\r\n", "v".repeat(length)).into_bytes();
        let refused = line(MAX_SIZE_LINE + over);
        prop_assert!(chunked(&pieces(&refused, &cuts), usize::MAX).is_err());
        let fits = line(MAX_SIZE_LINE - 16 - over.min(MAX_SIZE_LINE - 16));
        prop_assert_eq!(chunked(&pieces(&fits, &cuts), usize::MAX).unwrap().0, b"hello".to_vec());
    }
}
