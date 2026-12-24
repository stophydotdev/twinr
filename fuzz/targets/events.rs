//! Reads an arbitrary body as a `text/event-stream`: the first byte is the limit on a line and on
//! an event, the second how the rest is cut into reads. However it is cut, the same events must
//! come out, none with data past the limit.

#![no_main]

use libfuzzer_sys::fuzz_target;
use twinr::fuzzing::events;

fuzz_target!(|data: &[u8]| {
    let Some((&[limit, cut], body)) = data.split_first_chunk::<2>() else {
        return;
    };
    let limit = usize::from(limit) * 16;
    let whole = events(limit, &[body]);
    let chunks: Vec<&[u8]> = body.chunks(usize::from(cut) + 1).collect();
    assert_eq!(whole, events(limit, &chunks));
    for event in &whole.0 {
        let length = event.data.len();
        assert!(length <= limit, "{length} bytes past {limit}");
    }
});
