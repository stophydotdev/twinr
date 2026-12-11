//! Measures the HTTP/3 layer on one core: building a connection's first flight, encoding a
//! request's HEADERS frame and decoding it again, with Chrome 159's spec and request.
//!
//! `taskset -c 0 cargo run --release -p twinr-h3 --example bench`. Each figure is the median of
//! five one-second runs.

use std::hint::black_box;
use std::io::{self, Write as _};
use std::time::{Duration, Instant};

use serde::Deserialize;
use twinr_h2::{Field, Request};
use twinr_h3::qpack::{Decoded, Decoder};
use twinr_h3::{
    ConnectionIds, H3Spec, QuicSpec, SystemRandom, control_stream_start, first_flight, read_frame,
    request_headers, transport_parameters,
};

const RUNS: usize = 5;
const RUN: Duration = Duration::from_secs(1);
const HELLO_LEN: usize = 1_912;

#[derive(Deserialize)]
struct Capture {
    request: String,
}

#[derive(Deserialize)]
struct Spec {
    quic: QuicSpec,
    h3: H3Spec,
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let spec: Spec = serde_json::from_str(include_str!("../testdata/chrome159.json"))?;
    let request = chrome_request()?;
    let hello = vec![0x16; HELLO_LEN];
    let mut random = SystemRandom;
    let flight = median(|| {
        let ids = ConnectionIds::random(&spec.quic, &mut random);
        black_box(transport_parameters(&spec.quic, &ids, &mut random));
        black_box(first_flight(&spec.quic, &ids, &hello, &mut random).ok());
        black_box(control_stream_start(&spec.h3, &mut random));
    });
    let encode = median(|| {
        black_box(request_headers(&spec.h3, black_box(&request)));
    });
    let frame = request_headers(&spec.h3, &request);
    let mut input = frame.as_slice();
    let section = read_frame(&mut input).ok_or("no frame")?.payload.to_vec();
    let decode = median(|| {
        let decoded = Decoder::new(65_536).decode(0, black_box(&section));
        black_box(matches!(decoded, Ok(Decoded::Fields(_))));
    });
    let mut out = io::stdout().lock();
    writeln!(out, "| Step, one core | Per second | Each |")?;
    writeln!(out, "|---|---:|---:|")?;
    for (step, rate) in [
        (
            "First flight: IDs, transport parameters, 2 sealed Initials, SETTINGS",
            flight,
        ),
        ("HEADERS for Chrome's captured navigation request", encode),
        ("QPACK decode of that section", decode),
    ] {
        writeln!(out, "| {step} | {rate:.0} | {:.2} µs |", 1e6 / rate)?;
    }
    writeln!(out, "\nHEADERS frame: {} bytes", frame.len())?;
    writeln!(
        out,
        "QPACK decoder per connection: {} bytes before inserts",
        size_of::<Decoder>()
    )?;
    Ok(())
}

/// The median over [`RUNS`] runs of how many times per second `step` runs.
fn median(mut step: impl FnMut()) -> f64 {
    let mut rates: Vec<f64> = (0..RUNS)
        .map(|_| {
            let start = Instant::now();
            let mut count = 0_u32;
            while start.elapsed() < RUN {
                step();
                count += 1;
            }
            f64::from(count) / start.elapsed().as_secs_f64()
        })
        .collect();
    rates.sort_by(f64::total_cmp);
    rates.get(RUNS / 2).copied().unwrap_or(0.0)
}

/// Chrome's navigation request from the capture, decoded.
fn chrome_request() -> Result<Request, Box<dyn std::error::Error>> {
    let capture: Capture =
        serde_json::from_str(include_str!("../testdata/chrome159.capture.json"))?;
    let digits: Vec<u8> = capture.request.bytes().collect();
    let stream: Vec<u8> = (digits.chunks(2))
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap_or("zz"), 16))
        .collect::<Result<_, _>>()?;
    let mut input = stream.as_slice();
    let headers = read_frame(&mut input).ok_or("no HEADERS frame")?;
    let Decoded::Fields(fields) = Decoder::new(0).decode(0, headers.payload)? else {
        return Err("the request refers to the dynamic table".into());
    };
    let pseudo = |name: &str| {
        let field = fields
            .iter()
            .find(|field| field.name.as_ref() == name.as_bytes());
        field.map_or_else(Default::default, |field| field.value.clone())
    };
    let mut request = Request::new(
        pseudo(":method"),
        pseudo(":scheme"),
        pseudo(":authority"),
        pseudo(":path"),
    );
    let regular = fields.iter().filter(|field| !field.name.starts_with(b":"));
    request.headers = regular.cloned().collect::<Vec<Field>>();
    Ok(request)
}
