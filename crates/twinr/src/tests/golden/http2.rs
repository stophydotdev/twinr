use twinr_capture::Capture;
use twinr_capture::http2::{Frame, HeaderBlock, HeaderField, Representation};
use twinr_h2::hpack::huffman_len;

/// `field` as twinr sends it to the test's server on `port`: the captured `authority`, in the
/// `:authority` and in a `referer` or `origin` that names it, becomes `localhost:{port}`.
fn expected(field: &HeaderField, authority: &str, port: u16) -> HeaderField {
    let mut field = field.clone();
    let ours = format!("localhost:{port}");
    match field.name.as_str() {
        ":authority" => field.value = ours,
        "referer" | "origin" => field.value = field.value.replace(authority, &ours),
        "user-agent" => field.value = field.value.replace("HeadlessChrome/", "Chrome/"),
        _ => {}
    }
    field
}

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
        .filter(|(_, captured)| captured.hpack != Representation::Indexed)
        .filter(|(sent, captured)| sent.value != captured.value)
        .map(|(sent, captured)| coded(sent) - coded(captured))
        .sum()
}

fn header_block(frame: &Frame) -> Option<&HeaderBlock> {
    frame.body.header_block()
}

fn without_racy_settings_acks(frames: &[Frame]) -> Vec<&Frame> {
    let acknowledges = |frame: &&Frame| frame.kind == 4 && frame.flags & 1 == 1;
    frames.iter().filter(|frame| !acknowledges(frame)).collect()
}

pub(super) fn compare(ours: &Capture, golden: &Capture, port: u16) {
    let (ours, golden) = (ours.http2.as_ref().unwrap(), golden.http2.as_ref().unwrap());
    assert_eq!(ours.preface, golden.preface);
    compare_frames(&ours.frames, &golden.frames, port);
}

pub(super) fn compare_frames(ours: &[Frame], golden: &[Frame], port: u16) {
    let (sent_frames, golden_frames) = (
        without_racy_settings_acks(ours),
        without_racy_settings_acks(golden),
    );
    let head = |frame: &&Frame| (frame.kind, frame.name.clone(), frame.flags, frame.stream_id);
    let heads = |frames: &[&Frame]| frames.iter().map(head).collect::<Vec<_>>();
    assert_eq!(heads(&sent_frames), heads(&golden_frames));
    for (sent, captured) in sent_frames.into_iter().zip(golden_frames) {
        let (Some(block), Some(golden_block)) = (header_block(sent), header_block(captured)) else {
            assert_eq!(sent, captured, "{}", captured.name);
            continue;
        };
        assert_eq!(block.priority, golden_block.priority);
        assert_eq!(block.pad_length, golden_block.pad_length);
        assert_eq!(block.table_size_updates, golden_block.table_size_updates);
        let authority = golden_block
            .fields
            .iter()
            .find(|field| field.name == ":authority");
        let authority = authority.map_or("", |field| field.value.as_str());
        let fields: Vec<HeaderField> = golden_block
            .fields
            .iter()
            .map(|field| expected(field, authority, port))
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
