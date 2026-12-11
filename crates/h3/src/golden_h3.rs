//! Golden tests: Chrome 159's control stream and first request against our encoders.

use twinr_h2::{Field, Request};

use crate::http::{H3Frame, read_frame};
use crate::qpack::{Decoded, Decoder};
use crate::testing::{Scripted, chrome_capture, chrome_spec, hex, unhex};
use crate::{control_stream_start, priority_update, request_headers, varint};

const SETTINGS: u64 = 0x04;
const PRIORITY_UPDATE_REQUEST: u64 = 0xf_0700;

fn frames(stream: &[u8]) -> Vec<H3Frame<'_>> {
    let mut input = stream;
    let mut frames = Vec::new();
    while let Some(frame) = read_frame(&mut input) {
        frames.push(frame);
    }
    assert_eq!(input, b"", "the stream ends on a frame boundary");
    frames
}

fn is_grease(id: u64) -> bool {
    id >= 0x21 && (id - 0x21).is_multiple_of(0x1f)
}

/// The 32-bit draw Chrome turned into a reserved identifier `0x1f * N + 0x21`.
fn draw_behind(id: u64) -> [u8; 4] {
    u32::try_from((id - 0x21) / 0x1f).unwrap().to_le_bytes()
}

#[test]
fn our_control_stream_is_chromes_given_its_grease() {
    let chrome = unhex(&chrome_capture().control);
    let (&kind, rest) = chrome.split_first().unwrap();
    assert_eq!(kind, 0x00, "control stream type");
    let chrome_frames = frames(rest);
    let settings = &chrome_frames[0];
    assert_eq!(settings.kind, SETTINGS);
    let mut payload = settings.payload;
    let mut pairs = Vec::new();
    while let Some(id) = varint::take(&mut payload) {
        pairs.push((id, varint::take(&mut payload).unwrap()));
    }
    let &(grease_id, grease_value) = pairs.iter().find(|(id, _)| is_grease(*id)).unwrap();
    let grease_frame = &chrome_frames[1];
    assert!(is_grease(grease_frame.kind));
    let mut script = Scripted::default();
    script.bytes.extend(draw_behind(grease_id));
    script
        .bytes
        .extend(u32::try_from(grease_value).unwrap().to_le_bytes());
    script.bytes.extend(draw_behind(grease_frame.kind));
    script.bytes.extend(grease_frame.payload);
    let ours = control_stream_start(&chrome_spec().h3, &mut script);
    let start = chrome.len() - frames_len(&chrome_frames[2..]);
    assert_eq!(hex(&ours), hex(&chrome[..start]));
}

fn frames_len(frames: &[H3Frame<'_>]) -> usize {
    let len = |frame: &H3Frame<'_>| {
        let mut header = Vec::new();
        varint::put(frame.kind, &mut header).unwrap();
        varint::put(u64::try_from(frame.payload.len()).unwrap(), &mut header).unwrap();
        header.len() + frame.payload.len()
    };
    frames.iter().map(len).sum()
}

#[test]
fn our_priority_updates_are_chromes() {
    let chrome = unhex(&chrome_capture().control);
    let updates: Vec<H3Frame<'_>> = (frames(&chrome[1..]).into_iter())
        .filter(|frame| frame.kind == PRIORITY_UPDATE_REQUEST)
        .collect();
    assert!(
        !updates.is_empty(),
        "Chrome announces its requests' priority"
    );
    for update in updates {
        let mut payload = update.payload;
        let stream_id = varint::take(&mut payload).unwrap();
        let mut frame = Vec::new();
        varint::put(PRIORITY_UPDATE_REQUEST, &mut frame).unwrap();
        varint::put(u64::try_from(update.payload.len()).unwrap(), &mut frame).unwrap();
        frame.extend(update.payload);
        assert_eq!(hex(&priority_update(stream_id, payload)), hex(&frame));
    }
}

#[test]
fn our_request_headers_are_chromes_byte_for_byte() {
    let chrome = unhex(&chrome_capture().request);
    let headers = &frames(&chrome)[0];
    assert_eq!(headers.kind, 0x01);
    let Decoded::Fields(fields) = Decoder::new(0).decode(0, headers.payload).unwrap() else {
        panic!("a section with no dynamic references never blocks");
    };
    let pseudo = |name: &str| {
        let found = fields
            .iter()
            .find(|field| field.name.as_ref() == name.as_bytes());
        found.unwrap().value.clone()
    };
    let mut request = Request::new(
        pseudo(":method"),
        pseudo(":scheme"),
        pseudo(":authority"),
        pseudo(":path"),
    );
    request.headers = (fields.iter())
        .filter(|field| !field.name.starts_with(b":"))
        .cloned()
        .collect::<Vec<Field>>();
    let pseudo_order: Vec<&[u8]> = (fields.iter())
        .map(|field| field.name.as_ref())
        .take_while(|name| name.starts_with(b":"))
        .collect();
    assert_eq!(
        pseudo_order,
        [&b":method"[..], b":authority", b":scheme", b":path"]
    );
    let mut frame = Vec::new();
    varint::put(0x01, &mut frame).unwrap();
    varint::put(u64::try_from(headers.payload.len()).unwrap(), &mut frame).unwrap();
    frame.extend(headers.payload);
    assert_eq!(
        hex(&request_headers(&chrome_spec().h3, &request)),
        hex(&frame),
        "{fields:#?}"
    );
}
