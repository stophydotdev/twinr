use twinr_h2::{Field, Huffman};

use super::{Exchange, Step};
use crate::QpackPolicy;
use crate::client::error::{Error, code};
use crate::qpack::{Decoder, encode_field_section};

const PLAIN: QpackPolicy = QpackPolicy {
    huffman: Huffman::Never,
    cookie_crumbling: false,
};

fn headers(fields: &[(&'static str, &'static str)]) -> Vec<u8> {
    let fields: Vec<Field> = fields
        .iter()
        .map(|(name, value)| Field::new(*name, *value))
        .collect();
    let mut section = Vec::new();
    encode_field_section(&fields, PLAIN, &mut section);
    frame(0x01, &section)
}

fn frame(kind: u8, payload: &[u8]) -> Vec<u8> {
    let mut bytes = vec![kind, u8::try_from(payload.len()).unwrap()];
    bytes.extend_from_slice(payload);
    bytes
}

fn run(stream: &[u8], limit: usize) -> Step {
    let mut exchange = Exchange::new(0, limit);
    let mut decoder = Decoder::new(0);
    let (head, tail) = stream.split_at(stream.len() / 2);
    match exchange.on_bytes(head, false, &mut decoder) {
        Step::Wait => exchange.on_bytes(tail, true, &mut decoder),
        early @ (Step::Done(_) | Step::Cancel(_) | Step::Fail(..)) => early,
    }
}

#[test]
fn an_informational_head_is_skipped_and_the_body_collected() {
    let mut stream = headers(&[(":status", "103"), ("link", "</a.css>")]);
    stream.extend(headers(&[
        (":status", "200"),
        ("content-type", "text/plain"),
    ]));
    stream.extend(frame(0x00, b"hello"));
    stream.extend(frame(0x21, b"reserved"));
    stream.extend(frame(0x00, b" world"));
    let Step::Done(response) = run(&stream, 64) else {
        panic!("no response");
    };
    assert_eq!(response.status, 200);
    assert_eq!(response.headers, [Field::new("content-type", "text/plain")]);
    assert_eq!(response.body, "hello world");
}

#[test]
fn hostile_responses_end_the_request_or_the_connection() {
    let early = frame(0x00, b"body first");
    assert!(matches!(
        run(&early, 64),
        Step::Fail(code::FRAME_UNEXPECTED, _)
    ));
    let mut big = headers(&[(":status", "200")]);
    big.extend(frame(0x00, &[0; 65]));
    assert!(matches!(
        run(&big, 64),
        Step::Cancel(Error::BodyTooLarge(64))
    ));
    let headless = headers(&[("content-type", "text/plain")]);
    assert!(matches!(
        run(&headless, 64),
        Step::Cancel(Error::Malformed(_))
    ));
    let pushed = frame(0x05, b"push");
    assert!(matches!(run(&pushed, 64), Step::Fail(code::ID_ERROR, _)));
    let mut cut = headers(&[(":status", "200")]);
    cut.extend([0x00, 0x09, b'x']);
    assert!(matches!(run(&cut, 64), Step::Fail(code::FRAME_ERROR, _)));
}
