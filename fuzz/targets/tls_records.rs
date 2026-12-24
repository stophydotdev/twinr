//! Decrypts and reads what an arbitrary server sends once the TLS 1.3 handshake is over. The first
//! byte picks the cipher, the second how the rest is cut into reads; the rest is records, each a
//! type, a two-byte length and its content, encrypted here unless the type is 255. However it is
//! cut, the same must come of it, and every record the client answers with must decrypt.

#![no_main]

use std::cell::RefCell;

use libfuzzer_sys::fuzz_target;
use twinr_tls::fuzzing::{End, Records, Sent};

const RAW: u8 = 255;

thread_local! {
    static RECORDS: RefCell<Option<Records>> = RefCell::new(Records::new());
}

fuzz_target!(|data: &[u8]| {
    let Some((&[pick, cut], mut rest)) = data.split_first_chunk::<2>() else {
        return;
    };
    let mut sent = Vec::new();
    while let Some((&[kind, high, low], after)) = rest.split_first_chunk::<3>() {
        let length = usize::from(u16::from_be_bytes([high, low]));
        let (content, next) = after.split_at(length.min(after.len()));
        sent.push(match kind {
            RAW => Sent::Raw(content),
            _ => Sent::Record(kind, content),
        });
        rest = next;
    }
    RECORDS.with_borrow_mut(|records| {
        let records = records.as_mut();
        assert!(records.is_some(), "no TLS connection to read from");
        let Some(records) = records else {
            return;
        };
        let whole = records.run(pick, &sent, (usize::MAX, 1 << 16));
        let step = usize::from(cut) + 1;
        assert_eq!(whole, records.run(pick, &sent, (step, step)));
        let Some(whole) = whole else {
            return;
        };
        let answered = whole.answered.as_ref();
        assert!(answered.is_some(), "an answer does not decrypt");
        let last = answered.and_then(|records| records.last());
        if whole.end == End::Open {
            assert_eq!(last.map(Vec::as_slice), Some(&b"x\x17"[..]));
        }
    });
});
