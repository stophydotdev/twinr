use bytes::Bytes;
use ruzstd::encoding::{CompressionLevel, compress_to_vec};

use super::{Piece, Pieces, codings, decode};
use crate::Error;
use crate::tests::{PAGE, encoded, gzip};

const LIMIT: usize = 1024 * 1024;

fn decoded(body: impl Into<Bytes>, codings: &str) -> Result<Bytes, Error> {
    decode(body.into(), codings, LIMIT)
}

#[test]
fn every_advertised_coding_decodes_and_stacks_last_first() {
    for coding in ["gzip", "deflate", "br", "zstd", "identity"] {
        assert_eq!(decoded(encoded(coding), coding).unwrap(), PAGE, "{coding}");
    }
    assert_eq!(decoded(encoded("raw-deflate"), "deflate").unwrap(), PAGE);
    let gzip_then_zstd = compress_to_vec(&encoded("gzip")[..], CompressionLevel::Fastest);
    assert_eq!(decoded(gzip_then_zstd, "gzip, zstd").unwrap(), PAGE);
    let broken = decoded(&b"not gzip"[..], "gzip");
    assert!(
        matches!(broken, Err(Error::Decode { coding: "gzip", .. })),
        "{broken:?}"
    );
}

#[test]
fn an_unknown_coding_anywhere_keeps_the_body_as_it_arrived() {
    let gzipped = Bytes::from(encoded("gzip"));
    assert_eq!(decoded(gzipped.clone(), "gzip, sdch").unwrap(), gzipped);
    let body = Bytes::from_static(b"not gzip at all");
    assert_eq!(decoded(body.clone(), "sdch, gzip").unwrap(), body);
    assert_eq!(decoded(body.clone(), "gzip, identity").unwrap(), body);
}

#[test]
fn zstd_frames_decode_back_to_back_and_skippable_ones_are_skipped() {
    let frame = encoded("zstd");
    let twice = [frame.clone(), frame.clone()].concat();
    assert_eq!(decoded(twice, "zstd").unwrap(), [PAGE, PAGE].concat());
    let skippable = [
        &0x184D_2A53_u32.to_le_bytes()[..],
        &3_u32.to_le_bytes(),
        b"abc",
    ]
    .concat();
    let body = [skippable.clone(), frame, skippable].concat();
    assert_eq!(decoded(body, "zstd").unwrap(), PAGE);
}

#[test]
fn a_zip_bomb_stops_at_the_limit_in_every_layer() {
    let zeros = vec![0_u8; 8 * LIMIT];
    let bomb = gzip(&zeros);
    assert!(bomb.len() < LIMIT / 16, "{}", bomb.len());
    let nested = gzip(&bomb);
    let zstd_bomb = compress_to_vec(&zeros[..], CompressionLevel::Fastest);
    for (body, codings) in [(bomb, "gzip"), (nested, "gzip, gzip"), (zstd_bomb, "zstd")] {
        let refused = decoded(body, codings);
        assert!(
            matches!(refused, Err(Error::BodyTooLarge { limit: LIMIT })),
            "{codings}"
        );
    }
    assert_eq!(decoded(gzip(&zeros[..LIMIT]), "gzip").unwrap().len(), LIMIT);
}

#[test]
fn a_zstd_window_past_8_mib_is_refused() {
    let frame = |window_log: u8| {
        let raw_block_of_one = [0x09, 0x00, 0x00];
        let header = [0x00, (window_log - 10) << 3];
        [
            &0xFD2F_B528_u32.to_le_bytes()[..],
            &header,
            &raw_block_of_one,
            b"a",
        ]
        .concat()
    };
    assert_eq!(decoded(frame(23), "zstd").unwrap(), "a");
    let refused = decoded(frame(24), "zstd");
    assert!(
        matches!(refused, Err(Error::Decode { coding: "zstd", .. })),
        "{refused:?}"
    );
}

#[test]
fn five_stacked_codings_decode_and_a_sixth_is_refused() {
    let mut body = Bytes::from_static(PAGE);
    for _ in 0..5 {
        body = gzip(&body).into();
    }
    let five = ["gzip"; 5].join(", ");
    assert_eq!(decoded(body.clone(), &five).unwrap(), PAGE);
    let six = decoded(gzip(&body), &["gzip"; 6].join(", "));
    assert!(
        matches!(
            six,
            Err(Error::Decode {
                coding: "content-encoding",
                ..
            })
        ),
        "{six:?}"
    );
}

#[test]
fn a_zstd_header_cut_anywhere_decodes_the_same() {
    let content = [b'a'; 256];
    let mut frame = vec![0x28, 0xB5, 0x2F, 0xFD, 0x60, 0, 0, 1, 8, 0];
    frame.extend_from_slice(&content);
    assert_eq!(decoded(frame.clone(), "zstd").unwrap(), content[..]);
    for cut in 1..frame.len() {
        let (head, rest) = frame.split_at(cut);
        let whole = streamed([head, rest], false).unwrap();
        assert_eq!(whole, content, "cut at {cut}");
    }
}

/// What `parts` of a zstd body decode to as they arrive, `flush`ed after each.
fn streamed<const N: usize>(parts: [&[u8]; N], flush: bool) -> Result<Vec<u8>, Error> {
    let mut pieces = Pieces::new(&codings("zstd").unwrap(), LIMIT).unwrap();
    let mut whole = Vec::new();
    for part in parts {
        pieces.feed(Bytes::copy_from_slice(part));
        drain(&mut pieces, &mut whole)?;
        if flush && pieces.holds_back() {
            pieces.flush();
            drain(&mut pieces, &mut whole)?;
        }
    }
    pieces.end();
    drain(&mut pieces, &mut whole)?;
    Ok(whole)
}

fn drain(pieces: &mut Pieces, whole: &mut Vec<u8>) -> Result<(), Error> {
    while let Piece::Decoded(piece) = pieces.next()? {
        whole.extend_from_slice(&piece);
    }
    Ok(())
}

#[test]
fn a_zstd_frame_that_does_not_match_its_checksum_is_refused() {
    let page = PAGE.repeat(2000);
    let sound = compress_to_vec(&page[..], CompressionLevel::Fastest);
    assert_eq!(sound[4] & 4, 4, "the frame carries a checksum");
    let mut corrupt = sound.clone();
    *corrupt.last_mut().unwrap() ^= 1;
    let twice = [&corrupt[..], &sound].concat();
    for flush in [false, true] {
        let halves = |body: &[u8]| {
            let (head, rest) = body.split_at(body.len() / 2);
            streamed([head, rest], flush)
        };
        assert_eq!(halves(&sound).unwrap(), page);
        for body in [&corrupt, &twice] {
            assert!(matches!(halves(body), Err(Error::Decode { .. })), "{flush}");
        }
    }
    assert_eq!(decoded(sound, "zstd").unwrap(), page);
    assert!(matches!(
        decoded(corrupt, "zstd"),
        Err(Error::Decode { .. })
    ));
}

#[test]
fn a_zstd_frame_is_refused_over_its_checksum_size_and_reserved_bit_under_another_coding_too() {
    let stacked = b"\x28\xb5\x2f\xfd\x24\x0a\x51\0\0\x8f\x02\x80hello\n\x03\0\0\0\0";
    let empty = b"\x28\xb5\x2f\xfd\x24\0\x01\0\0\x99\xe9\xd8\x51";
    let short = b"\x28\xb5\x2f\xfd\x24\x01\x01\0\0\x99\xe9\xd8\x51";
    let long = b"\x28\xb5\x2f\xfd\x20\x01\x11\0\0ab";
    let reserved = b"\x28\xb5\x2f\xfd\x2c\0\x01\0\0\x99\xe9\xd8\x51";
    assert_eq!(streamed([&empty[..]], false).unwrap(), b"");
    for body in [&short[..], long, reserved] {
        let refused = streamed([body], false);
        assert!(matches!(refused, Err(Error::Decode { .. })), "{refused:?}");
    }
    let refused = decoded(stacked.to_vec(), "br, zstd");
    assert!(matches!(refused, Err(Error::Decode { .. })), "{refused:?}");
}
