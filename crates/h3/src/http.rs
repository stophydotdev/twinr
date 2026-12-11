//! HTTP/3 frames (RFC 9114 section 7) on the control and request streams.

use twinr_h2::{Field, PseudoHeader, Request};

use crate::random::Random;
use crate::spec::H3Spec;
use crate::{qpack, varint};

const CONTROL_STREAM: u64 = 0x00;
const DATA: u64 = 0x00;
const HEADERS: u64 = 0x01;
const SETTINGS: u64 = 0x04;
const PRIORITY_UPDATE_REQUEST: u64 = 0xf_0700;

/// What the client writes first on its control stream: the stream type, SETTINGS and, when the
/// spec says so, a reserved frame, as Chrome's `QuicSendControlStream` writes them.
pub fn control_stream_start(spec: &H3Spec, random: &mut dyn Random) -> Vec<u8> {
    let mut settings: Vec<(u64, u64)> =
        spec.settings.iter().map(|setting| setting.pair()).collect();
    if spec.grease.setting {
        let id = 0x1f * u64::from(random.u32()) + 0x21;
        settings.push((id, u64::from(random.u32())));
    }
    settings.sort_unstable();
    let mut payload = Vec::new();
    for (id, value) in settings {
        varint::put(id, &mut payload).ok();
        varint::put(value, &mut payload).ok();
    }
    let mut stream = Vec::new();
    varint::put(CONTROL_STREAM, &mut stream).ok();
    put_frame(SETTINGS, &payload, &mut stream);
    if spec.grease.frame {
        let drawn = random.u32();
        let mut body = vec![0; usize::try_from(drawn % 4).unwrap_or(0)];
        random.fill(&mut body);
        put_frame(0x1f * u64::from(drawn) + 0x21, &body, &mut stream);
    }
    stream
}

/// A `PRIORITY_UPDATE` frame (RFC 9218 section 7.1) announcing `priority`, a `priority` field
/// value such as `u=0, i`, for the request on `stream_id`.
#[must_use]
pub fn priority_update(stream_id: u64, priority: &[u8]) -> Vec<u8> {
    let mut payload = Vec::new();
    varint::put(stream_id, &mut payload).ok();
    payload.extend(priority);
    let mut frame = Vec::new();
    put_frame(PRIORITY_UPDATE_REQUEST, &payload, &mut frame);
    frame
}

/// The HEADERS frame for `request`: pseudo-header fields in the spec's order, then its header
/// fields as listed, QPACK encoded with the spec's policy and the static table only.
#[must_use]
pub fn request_headers(spec: &H3Spec, request: &Request) -> Vec<u8> {
    let pseudo = Vec::from(spec.pseudo_order).into_iter().map(|pseudo| {
        let value = match pseudo {
            PseudoHeader::Method => &request.method,
            PseudoHeader::Scheme => &request.scheme,
            PseudoHeader::Authority => &request.authority,
            PseudoHeader::Path => &request.path,
        };
        Field::new(pseudo.name(), value.clone())
    });
    let fields: Vec<Field> = pseudo.chain(request.headers.iter().cloned()).collect();
    let mut section = Vec::new();
    qpack::encode_field_section(&fields, spec.qpack, &mut section);
    let mut frame = Vec::new();
    put_frame(HEADERS, &section, &mut frame);
    frame
}

/// The header of a DATA frame carrying `len` bytes.
#[must_use]
pub fn data_frame_header(len: usize) -> Vec<u8> {
    let mut header = Vec::new();
    varint::put(DATA, &mut header).ok();
    varint::put(u64::try_from(len).unwrap_or(u64::MAX), &mut header).ok();
    header
}

fn put_frame(kind: u64, payload: &[u8], out: &mut Vec<u8>) {
    varint::put(kind, out).ok();
    varint::put(u64::try_from(payload.len()).unwrap_or(u64::MAX), out).ok();
    out.extend(payload);
}

/// One HTTP/3 frame read from a stream.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct H3Frame<'a> {
    /// The frame type.
    pub kind: u64,
    /// The payload.
    pub payload: &'a [u8],
}

/// Reads the frame at the front of `input` and advances past it, or returns `None` if `input`
/// ends inside it.
pub fn read_frame<'a>(input: &mut &'a [u8]) -> Option<H3Frame<'a>> {
    let mut rest = *input;
    let kind = varint::take(&mut rest)?;
    let len = usize::try_from(varint::take(&mut rest)?).ok()?;
    let (payload, rest) = rest.split_at_checked(len)?;
    *input = rest;
    Some(H3Frame { kind, payload })
}
