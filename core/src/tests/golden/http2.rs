//! The HTTP/2 connection preface, frames and first request against the golden ones.

use twinr_capture::Capture;
use twinr_capture::http2::{Frame, HeaderBlock, HeaderField};
use twinr_h2::hpack::huffman_len;

/// The golden `field` with the value the session sends by design: its own port in `:authority`,
/// and `Chrome/` for `HeadlessChrome/` in `user-agent`. Anything else is expected as captured.
fn expected(field: &HeaderField, port: u16) -> HeaderField {
    let mut field = field.clone();
    match field.name.as_str() {
        ":authority" => field.value = format!("localhost:{port}"),
        "user-agent" => field.value = field.value.replace("HeadlessChrome/", "Chrome/"),
        _ => {}
    }
    field
}

/// How much longer the HEADERS payload is for `ours` than for `golden`: each Huffman-coded value
/// that differs by design, in bytes. Both lengths stay under 127, so each prefix stays one byte.
fn grown(ours: &[HeaderField], golden: &[HeaderField]) -> isize {
    let coded = |field: &HeaderField| {
        let length = huffman_len(field.value.as_bytes());
        assert!(
            length < 127 && field.value_huffman == Some(true),
            "{}",
            field.name
        );
        isize::try_from(length).unwrap()
    };
    ours.iter()
        .zip(golden)
        .filter(|(sent, captured)| sent.value != captured.value)
        .map(|(sent, captured)| coded(sent) - coded(captured))
        .sum()
}

fn header_block(frame: &Frame) -> Option<&HeaderBlock> {
    frame.body.header_block()
}

pub(super) fn compare(ours: &Capture, golden: &Capture, port: u16) {
    let (ours, golden) = (ours.http2.as_ref().unwrap(), golden.http2.as_ref().unwrap());
    assert_eq!(ours.preface, golden.preface);
    let head = |frame: &Frame| (frame.kind, frame.name.clone(), frame.flags, frame.stream_id);
    let heads = |frames: &[Frame]| frames.iter().map(head).collect::<Vec<_>>();
    assert_eq!(heads(&ours.frames), heads(&golden.frames));
    for (sent, captured) in ours.frames.iter().zip(&golden.frames) {
        let (Some(block), Some(golden_block)) = (header_block(sent), header_block(captured)) else {
            assert_eq!(sent, captured, "{}", captured.name);
            continue;
        };
        assert_eq!(block.priority, golden_block.priority);
        assert_eq!(block.pad_length, golden_block.pad_length);
        assert_eq!(block.table_size_updates, golden_block.table_size_updates);
        let fields: Vec<HeaderField> = golden_block
            .fields
            .iter()
            .map(|field| expected(field, port))
            .collect();
        assert_eq!(
            block.fields, fields,
            "every field, its value and its HPACK form"
        );
        let growth = grown(&block.fields, &golden_block.fields);
        let length = isize::try_from(captured.length).unwrap() + growth;
        assert_eq!(
            isize::try_from(sent.length).unwrap(),
            length,
            "HEADERS payload length"
        );
    }
}
