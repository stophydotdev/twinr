//! Decodes an arbitrary server's WebSocket frames: the first byte picks what `permessage-deflate`
//! agreed on, the second the message limit, the third how the rest is cut into reads. However it
//! is cut, the same messages must come out, none past the limit.

#![no_main]

use libfuzzer_sys::fuzz_target;
use twinr::Message;
use twinr::fuzzing::websocket;

const EXTENSIONS: [&str; 4] = [
    "",
    "permessage-deflate",
    "permessage-deflate; server_no_context_takeover",
    "permessage-deflate; client_max_window_bits=\"9\"",
];

fuzz_target!(|data: &[u8]| {
    let Some((&[pick, limit, cut], frames)) = data.split_first_chunk::<3>() else {
        return;
    };
    let extension = EXTENSIONS.iter().cycle().nth(usize::from(pick));
    let extension = extension.copied().unwrap_or_default();
    let limit = usize::from(limit) * 256;
    let whole = websocket(extension, limit, &[frames]);
    let chunks: Vec<&[u8]> = frames.chunks(usize::from(cut) + 1).collect();
    assert_eq!(whole, websocket(extension, limit, &chunks));
    for message in &whole.0 {
        let length = match message {
            Message::Text(text) => text.len(),
            Message::Binary(bytes) => bytes.len(),
        };
        assert!(length <= limit, "{length} bytes past {limit}");
    }
});
