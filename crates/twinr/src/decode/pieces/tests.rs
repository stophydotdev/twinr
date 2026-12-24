use bytes::Bytes;
use flate2::write::{GzEncoder, ZlibEncoder};
use flate2::{Compress, Compression, FlushCompress};
use ruzstd::encoding::{CompressionLevel, compress_to_vec};
use std::io::Write;

use super::{Piece, Pieces};
use crate::Error;
use crate::decode::{Coding, codings, decode};
use crate::tests::{PAGE, encoded, gzip};

const LIMIT: usize = 1 << 20;

/// What `body`, cut at every multiple of `step`, decodes to piece by piece.
fn in_pieces(body: &[u8], coding: &str, step: usize) -> Result<Vec<u8>, Error> {
    let mut pieces = Pieces::new(&codings(coding).unwrap(), LIMIT).unwrap();
    let (mut arriving, mut out) = (body.chunks(step), Vec::new());
    loop {
        match pieces.next()? {
            Piece::Decoded(decoded) => {
                assert!(!decoded.is_empty() && decoded.len() <= 64 * 1024);
                out.extend_from_slice(&decoded);
            }
            Piece::Starved if pieces.holds_back() && step % 2 == 1 => pieces.flush(),
            Piece::Starved => match arriving.next() {
                Some(chunk) => pieces.feed(Bytes::copy_from_slice(chunk)),
                None => pieces.end(),
            },
            Piece::End => return Ok(out),
        }
    }
}

/// Text long enough for several blocks, whose repeats reach back over all of it.
fn long() -> Vec<u8> {
    let line = |at: u32| {
        format!(
            "{at} {:x} the same words again\n",
            at.wrapping_mul(0x9e37_79b9)
        )
    };
    (0..5_000).map(line).collect::<String>().into_bytes()
}

#[test]
fn a_body_cut_anywhere_decodes_as_the_whole_does() {
    let long = long();
    let zstd = compress_to_vec(&long[..], CompressionLevel::Fastest);
    let skippable = [&0x184D_2A53_u32.to_le_bytes()[..], &[3, 0, 0, 0], b"abc"].concat();
    let frames = [&skippable[..], &zstd, &encoded("zstd"), &skippable].concat();
    let nested = compress_to_vec(&gzip(&long)[..], CompressionLevel::Fastest);
    let members = [gzip(&long), gzip(PAGE)].concat();
    let bodies = [
        (gzip(&long), "gzip"),
        (members, "gzip"),
        (encoded("deflate"), "deflate"),
        (encoded("raw-deflate"), "deflate"),
        (encoded("br"), "br"),
        ([encoded("br"), PAGE.to_vec()].concat(), "br"),
        (frames, "zstd"),
        (nested, "gzip, zstd"),
    ];
    for (body, coding) in bodies {
        let whole = decode(body.clone().into(), coding, LIMIT).unwrap();
        for step in [1, 2, 7, 1000, 1461, body.len()] {
            let cut = in_pieces(&body, coding, step).unwrap();
            assert!(cut == whole, "{coding} in steps of {step}");
        }
        for cut in [1, body.len() / 2, body.len() - 1] {
            let short = in_pieces(&body[..cut], coding, 100);
            let whole_short = decode(Bytes::copy_from_slice(&body[..cut]), coding, LIMIT);
            assert_eq!(
                short.is_err(),
                whole_short.is_err(),
                "{coding} cut at {cut}"
            );
        }
    }
}

#[test]
fn a_body_never_fed_ends_and_a_broken_one_gives_what_came_before() {
    assert_eq!(in_pieces(b"", "gzip", 1).unwrap(), b"");
    let mut broken = gzip(&long());
    let end = broken.len() - 8;
    broken[end] ^= 0xff;
    let mut pieces = Pieces::new(&[Coding::Gzip], LIMIT).unwrap();
    pieces.feed(broken.into());
    let mut read = 0;
    let failed = loop {
        match pieces.next() {
            Ok(Piece::Decoded(decoded)) => read += decoded.len(),
            Ok(_) => panic!("the broken checksum went unnoticed"),
            Err(error) => break error,
        }
    };
    assert_eq!(read, long().len());
    assert!(
        matches!(failed, Error::Decode { coding: "gzip", .. }),
        "{failed:?}"
    );
}

/// Two messages, each as a server that flushes after it sends it.
fn flushed(coding: Coding) -> [Vec<u8>; 2] {
    let messages = [&b"data: first\n\n"[..], b"data: second\n\n"];
    match coding {
        Coding::Gzip => {
            let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
            messages.map(|message| {
                encoder.write_all(message).unwrap();
                encoder.flush().unwrap();
                std::mem::take(encoder.get_mut())
            })
        }
        Coding::Deflate => {
            let mut encoder = ZlibEncoder::new(Vec::new(), Compression::default());
            messages.map(|message| {
                encoder.write_all(message).unwrap();
                encoder.flush().unwrap();
                std::mem::take(encoder.get_mut())
            })
        }
        Coding::Brotli => {
            let mut encoder = brotli::CompressorWriter::new(Vec::new(), 4096, 5, 22);
            messages.map(|message| {
                encoder.write_all(message).unwrap();
                encoder.flush().unwrap();
                std::mem::take(encoder.get_mut())
            })
        }
        Coding::Zstd => {
            let header = [0x28, 0xb5, 0x2f, 0xfd, 0, 11 << 3];
            let block = |message: &[u8]| {
                let size = u8::try_from(message.len()).unwrap();
                [&[size << 3, size >> 5, 0], message].concat()
            };
            let [first, second] = messages.map(block);
            [[&header[..], &first].concat(), second]
        }
    }
}

/// All that decodes from what was fed, flushed until nothing is held back.
fn all_there_is(pieces: &mut Pieces) -> Vec<u8> {
    let mut all = Vec::new();
    loop {
        match pieces.next().unwrap() {
            Piece::Decoded(decoded) => all.extend_from_slice(&decoded),
            Piece::Starved if pieces.holds_back() => pieces.flush(),
            Piece::Starved => return all,
            Piece::End => panic!("the body ended"),
        }
    }
}

#[test]
fn each_message_a_server_flushes_comes_out_before_the_next_arrives() {
    for coding in [Coding::Gzip, Coding::Deflate, Coding::Brotli, Coding::Zstd] {
        let mut pieces = Pieces::new(&[coding], LIMIT).unwrap();
        let mut heard = Vec::new();
        for arrived in flushed(coding) {
            pieces.feed(arrived.into());
            heard.push(String::from_utf8(all_there_is(&mut pieces)).unwrap());
        }
        assert_eq!(heard, ["data: first\n\n", "data: second\n\n"], "{coding:?}");
    }
}

#[test]
fn a_bomb_comes_out_in_bounded_pieces_and_under_another_coding_stops_at_the_limit() {
    let mut encoder = Compress::new(Compression::best(), true);
    let mut bomb = Vec::with_capacity(LIMIT);
    let zeros = vec![0; 8 * LIMIT];
    encoder
        .compress_vec(&zeros, &mut bomb, FlushCompress::Finish)
        .unwrap();
    let mut pieces = Pieces::new(&[Coding::Deflate], LIMIT).unwrap();
    pieces.feed(bomb.clone().into());
    let mut decoded = 0;
    while let Piece::Decoded(piece) = pieces.next().unwrap() {
        assert!(piece.len() <= 64 * 1024);
        decoded += piece.len();
    }
    assert_eq!(decoded, zeros.len());
    let nested = in_pieces(&gzip(&gzip(&zeros)), "gzip, gzip", 4096).map(|out| out.len());
    assert_eq!(nested.unwrap(), zeros.len());
    let inner_bomb = in_pieces(&bomb, "gzip, deflate", 4096);
    let refused = matches!(inner_bomb, Err(Error::Decode { coding: "gzip", .. }));
    assert!(refused, "{inner_bomb:?}");
    let members = gzip(&gzip(b"").repeat(2 * LIMIT / 20));
    let silent = in_pieces(&members, "gzip, gzip", 4096);
    assert!(
        matches!(silent, Err(Error::BodyTooLarge { limit: LIMIT })),
        "{silent:?}"
    );
}

#[test]
fn what_is_wrong_under_a_coding_that_ended_is_not_missed() {
    let inner = encoded("br");
    let outer = compress_to_vec(&inner[..], CompressionLevel::Fastest);
    let mut corrupt = outer.clone();
    *corrupt.last_mut().unwrap() ^= 1;
    let mut more = outer.clone();
    more.extend_from_slice(b"no frame");
    let gzipped = gzip(&inner);
    let cut = &gzipped[..gzipped.len() - 4];
    let bad = [
        (&corrupt[..], "br, zstd"),
        (&more, "br, zstd"),
        (cut, "br, gzip"),
    ];
    for step in [1, 7, 4096] {
        assert_eq!(in_pieces(&outer, "br, zstd", step).unwrap(), PAGE);
        for (body, coding) in bad {
            let streamed = in_pieces(body, coding, step);
            assert!(
                matches!(streamed, Err(Error::Decode { .. })),
                "{coding}: {streamed:?}"
            );
            let whole = decode(Bytes::copy_from_slice(body), coding, LIMIT);
            assert!(
                matches!(whole, Err(Error::Decode { .. })),
                "{coding}: {whole:?}"
            );
        }
    }
}
