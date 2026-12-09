//! Times the HPACK decoder alone on response blocks from twinr's own encoder: each connection's
//! first block is mostly literals, the rest mostly table indices with one changing literal.

use std::hint::black_box;
use std::io::Write;
use std::time::Instant;

use bytes::{Bytes, BytesMut};
use twinr_h2::hpack::{Decoder, Encoder};
use twinr_h2::{Field, H2Spec};

use crate::BoxError;
use crate::sys::spread;

const CHROME_LIKE: &str = include_str!("../../testdata/chrome_like.json");
const BLOCKS_PER_CONNECTION: usize = 100;
const CONNECTIONS: usize = 2_000;
const ROUNDS: usize = 7;

pub(crate) fn run() -> Result<(), BoxError> {
    let spec: H2Spec = serde_json::from_str(CHROME_LIKE)?;
    let mut encoder = Encoder::new(spec.hpack);
    let blocks: Vec<Bytes> = (0..BLOCKS_PER_CONNECTION)
        .map(|index| {
            let mut block = BytesMut::new();
            encoder.encode(&response(index), &mut block);
            block.freeze()
        })
        .collect();
    let mut nanos_per_block = Vec::with_capacity(ROUNDS);
    let mut field_count = 0;
    for _ in 0..ROUNDS {
        let started = Instant::now();
        field_count += decode_all(&blocks)?;
        let blocks_done = u32::try_from(CONNECTIONS * BLOCKS_PER_CONNECTION)?;
        nanos_per_block.push(started.elapsed().as_secs_f64() * 1e9 / f64::from(blocks_done));
    }
    writeln!(
        std::io::stdout().lock(),
        "hpack decode ns/block {} over {ROUNDS} rounds, {field_count} fields",
        spread(&mut nanos_per_block)
    )?;
    Ok(())
}

fn decode_all(blocks: &[Bytes]) -> Result<usize, BoxError> {
    let mut fields = Vec::new();
    let mut field_count = 0;
    for _ in 0..CONNECTIONS {
        let mut decoder = Decoder::new(65_536);
        for block in blocks {
            fields.clear();
            decoder.decode(block.clone(), &mut fields)?;
            field_count += black_box(&fields).len();
        }
    }
    Ok(field_count)
}

fn response(index: usize) -> [Field; 9] {
    [
        Field::new(":status", "200"),
        Field::new("content-type", "text/html; charset=utf-8"),
        Field::new("content-length", (1_000 + index).to_string()),
        Field::new("date", "Tue, 08 Dec 2026 12:00:00 GMT"),
        Field::new("server", "cloudflare"),
        Field::new("cache-control", "private, max-age=0, no-store"),
        Field::new("vary", "accept-encoding"),
        Field::new("x-frame-options", "SAMEORIGIN"),
        Field::new("cf-ray", "8f2a6c1d9e4b7a30-AMS"),
    ]
}
