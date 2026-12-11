//! One request stream's response: its frames read, its fields decoded, its body collected.

use bytes::Bytes;
use twinr_h2::Field;

use super::error::{Error, code};
use crate::qpack::{Decoded, Decoder};
use crate::varint;

/// The largest field section we accept, the `SETTINGS_MAX_FIELD_SECTION_SIZE` Chrome sends.
pub(crate) const MAX_FIELD_SECTION: u64 = 262_144;
const DATA: u64 = 0x00;
const HEADERS: u64 = 0x01;

/// A response: status, fields and the whole body.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Response {
    /// The status code.
    pub status: u16,
    /// The header fields, as sent, pseudo-headers removed.
    pub headers: Vec<Field>,
    /// The body.
    pub body: Bytes,
}

/// What a stream's bytes led to.
#[derive(Debug)]
pub(crate) enum Step {
    /// More bytes are needed.
    Wait,
    /// The response is complete.
    Done(Response),
    /// The stream must be cancelled and the request fail.
    Cancel(Error),
    /// The connection must close with this HTTP/3 code.
    Fail(u64, &'static str),
}

#[derive(Debug, Default)]
pub(crate) struct Exchange {
    id: u64,
    buffer: Vec<u8>,
    head: Option<(u16, Vec<Field>)>,
    body: Vec<u8>,
    limit: usize,
    blocked: Option<Vec<u8>>,
    trailers: bool,
}

impl Exchange {
    /// The exchange on request stream `id`, whose body may grow to `limit` bytes.
    pub(crate) fn new(id: u64, limit: usize) -> Self {
        Self {
            id,
            limit,
            ..Self::default()
        }
    }

    /// Whether the stream waits for QPACK inserts.
    pub(crate) const fn is_blocked(&self) -> bool {
        self.blocked.is_some()
    }

    /// Takes in stream bytes, `fin` once the stream ended.
    pub(crate) fn on_bytes(&mut self, bytes: &[u8], fin: bool, decoder: &mut Decoder) -> Step {
        self.buffer.extend_from_slice(bytes);
        let step = self.frames(decoder);
        if matches!(step, Step::Wait) && fin && self.blocked.is_none() {
            return self.finish();
        }
        step
    }

    /// Retries a section that waited for QPACK inserts.
    pub(crate) fn unblock(&mut self, fin: bool, decoder: &mut Decoder) -> Step {
        let Some(section) = self.blocked.take() else {
            return Step::Wait;
        };
        if let Err(step) = self.section(section, decoder) {
            return step;
        }
        self.on_bytes(&[], fin, decoder)
    }

    /// Reads every complete frame buffered, until a section waits for QPACK inserts or a frame
    /// fails.
    fn frames(&mut self, decoder: &mut Decoder) -> Step {
        let mut buffer = std::mem::take(&mut self.buffer);
        let mut consumed = 0;
        let mut step = Ok(Some(0));
        while let Ok(Some(len)) = step {
            consumed += len;
            step = self.next_frame(buffer.get(consumed..).unwrap_or_default(), decoder);
        }
        buffer.drain(..consumed);
        self.buffer = buffer;
        step.err().unwrap_or(Step::Wait)
    }

    /// Reads the frame at the start of `input`, and returns its length, or `None` while it is
    /// incomplete or a section waits for QPACK inserts.
    fn next_frame(&mut self, input: &[u8], decoder: &mut Decoder) -> Result<Option<usize>, Step> {
        if self.blocked.is_some() {
            return Ok(None);
        }
        let mut header = input;
        let (Some(kind), Some(len)) = (varint::take(&mut header), varint::take(&mut header)) else {
            return Ok(None);
        };
        self.check_frame(kind, len)?;
        let Some(payload) = usize::try_from(len).ok().and_then(|len| header.get(..len)) else {
            return Ok(None);
        };
        let frame_len = input.len() - header.len() + payload.len();
        self.frame(kind, payload.to_vec(), decoder)?;
        Ok(Some(frame_len))
    }

    /// Refuses a frame by its header, before its payload is buffered.
    fn check_frame(&self, kind: u64, len: u64) -> Result<(), Step> {
        match kind {
            HEADERS if len > MAX_FIELD_SECTION => {
                Err(Step::Fail(code::EXCESSIVE_LOAD, "field section too large"))
            }
            DATA if self.head.is_none() => {
                Err(Step::Fail(code::FRAME_UNEXPECTED, "DATA before HEADERS"))
            }
            DATA if len > u64::try_from(self.limit - self.body.len()).unwrap_or(u64::MAX) => {
                Err(Step::Cancel(Error::BodyTooLarge(self.limit)))
            }
            0x02..=0x09 | 0x0d if kind != 0x05 => Err(Step::Fail(
                code::FRAME_UNEXPECTED,
                "control frame on a request stream",
            )),
            0x05 => Err(Step::Fail(code::ID_ERROR, "push without MAX_PUSH_ID")),
            _ => Ok(()),
        }
    }

    fn frame(&mut self, kind: u64, payload: Vec<u8>, decoder: &mut Decoder) -> Result<(), Step> {
        match kind {
            DATA => self.body.extend(payload),
            HEADERS if self.trailers => {
                return Err(Step::Fail(code::FRAME_UNEXPECTED, "HEADERS after trailers"));
            }
            HEADERS => self.section(payload, decoder)?,
            _ => {}
        }
        Ok(())
    }

    fn section(&mut self, section: Vec<u8>, decoder: &mut Decoder) -> Result<(), Step> {
        let fields = match decoder.decode(self.id, &section) {
            Ok(Decoded::Fields(fields)) => fields,
            Ok(Decoded::Blocked) => {
                self.blocked = Some(section);
                return Ok(());
            }
            Err(_) => {
                let reason = "undecodable field section";
                return Err(Step::Fail(code::QPACK_DECOMPRESSION_FAILED, reason));
            }
        };
        if self.head.is_some() {
            self.trailers = true;
            return Ok(());
        }
        let (status, headers) =
            response_head(fields).map_err(|reason| Step::Cancel(Error::Malformed(reason)))?;
        if !(100..200).contains(&status) {
            self.head = Some((status, headers));
        }
        Ok(())
    }

    fn finish(&mut self) -> Step {
        if !self.buffer.is_empty() {
            return Step::Fail(code::FRAME_ERROR, "stream ended inside a frame");
        }
        match self.head.take() {
            Some((status, headers)) => Step::Done(Response {
                status,
                headers,
                body: Bytes::from(std::mem::take(&mut self.body)),
            }),
            None => Step::Cancel(Error::Malformed("stream ended without a response")),
        }
    }
}

/// The status and regular fields of a response field section (RFC 9114 section 4.3.2).
fn response_head(fields: Vec<Field>) -> Result<(u16, Vec<Field>), &'static str> {
    let mut fields = fields.into_iter();
    let first = fields.next().filter(|field| field.name == ":status");
    let first = first.ok_or("response does not start with :status")?;
    let digits = std::str::from_utf8(&first.value)
        .ok()
        .filter(|text| text.len() == 3);
    let status = digits
        .and_then(|text| text.parse().ok())
        .ok_or("invalid :status")?;
    let headers: Vec<Field> = fields.collect();
    if headers.iter().any(|field| field.name.starts_with(b":")) {
        return Err("pseudo-header besides :status");
    }
    if headers
        .iter()
        .any(|field| field.name.iter().any(u8::is_ascii_uppercase))
    {
        return Err("uppercase field name");
    }
    Ok((status, headers))
}

#[cfg(test)]
mod tests;
