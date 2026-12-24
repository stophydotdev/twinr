use std::cmp::Reverse;
use std::collections::BTreeMap;
use std::sync::Arc;

use bytes::Bytes;
use tokio::sync::mpsc;

use super::super::tunnel::Pipe;
use super::super::{Body, CONNECTION_SPECIFIC, Command, Open, Responder, Response, Wanted};
use super::inbound::{CANCELLED, Inbound};
use crate::frame::{Data, ErrorCode, MAX_31_BIT, StreamId, Weight, WindowIncrement};
use crate::{Error, Field, WindowUpdatePercent};

#[cfg(kani)]
mod proofs;

pub(super) type StreamError = (ErrorCode, Error);

pub(super) const fn malformed(reason: &'static str) -> StreamError {
    (ErrorCode::PROTOCOL_ERROR, Error::Malformed(reason))
}

const fn closed(reason: &'static str) -> StreamError {
    (ErrorCode::STREAM_CLOSED, Error::Malformed(reason))
}

#[derive(Clone, Copy)]
pub(super) struct BlockStart {
    pub(super) stream_id: StreamId,
    pub(super) end_stream: bool,
    pub(super) promised: Option<StreamId>,
    pub(super) continuations: usize,
}

pub(super) enum Remote {
    AwaitingHead(Responder, Wanted),
    Streaming(Inbound),
    Closed,
}

pub(super) struct Stream {
    pub(super) remote: Remote,
    pub(super) pending: Bytes,
    /// Whether our side of the stream ends with `pending`.
    pub(super) ends: bool,
    tunnel: Option<Outbound>,
    pub(super) send_window: i64,
    pub(super) recv_window: RecvWindow,
    head_request: bool,
    weight: Option<Weight>,
}

/// The sending half of a tunnel's stream, which outlives the receiving one.
struct Outbound {
    max_data: u32,
    pipe: Arc<Pipe>,
}

impl Drop for Outbound {
    fn drop(&mut self) {
        self.pipe.close();
    }
}

/// The stream a request of `weight` depends on as Chromium's `Http2PriorityDependencies` picks it:
/// of the open streams at least as heavy, the last opened of the lightest. A stream that names no
/// weight weighs `default`.
pub(super) fn latest_as_heavy(
    streams: &BTreeMap<StreamId, Stream>,
    weight: Weight,
    default: Weight,
) -> Option<StreamId> {
    let weighed = streams
        .iter()
        .map(|(id, stream)| (stream.weight.unwrap_or(default).get(), *id));
    let heavy = weighed.filter(|(open, _)| *open >= weight.get());
    let parent = heavy.min_by_key(|(open, id)| (*open, Reverse(id.get())));
    parent.map(|(_, id)| id)
}

impl Stream {
    pub(super) fn new(
        Open {
            request,
            respond,
            wanted,
        }: Open,
        send_window: u32,
        recv_window: RecvWindow,
    ) -> Self {
        let tunnel = match &wanted {
            Wanted::Tunnel(opening) => Some(Outbound {
                max_data: opening.max_data.get(),
                pipe: Arc::clone(&opening.pipe),
            }),
            Wanted::Streamed(_) | Wanted::Buffered(..) => None,
        };
        Self {
            remote: Remote::AwaitingHead(respond, wanted),
            ends: tunnel.is_none(),
            tunnel,
            head_request: request.method == "HEAD",
            weight: request.weight,
            pending: request.body,
            send_window: i64::from(send_window),
            recv_window,
        }
    }

    pub(super) fn is_cancelled(&self) -> bool {
        matches!(&self.remote, Remote::AwaitingHead(respond, ..) if respond.is_closed())
    }

    pub(super) fn is_buffered(&self) -> bool {
        matches!(&self.remote, Remote::Streaming(inbound) if inbound.is_buffered())
    }

    pub(super) const fn is_tunnel(&self) -> bool {
        self.tunnel.is_some()
    }

    pub(super) fn is_closed(&self) -> bool {
        self.ends && self.pending.is_empty() && matches!(self.remote, Remote::Closed)
    }

    pub(super) fn send_data(
        &mut self,
        stream_id: StreamId,
        window: &mut i64,
        max_frame_size: u32,
    ) -> Option<Data> {
        let max_data = self
            .tunnel
            .as_ref()
            .map_or(max_frame_size, |tunnel| tunnel.max_data.min(max_frame_size));
        let allowed = self.send_window.min(*window).min(i64::from(max_data));
        let len = usize::try_from(allowed)
            .unwrap_or(0)
            .min(self.pending.len());
        if len == 0 {
            return None;
        }
        let payload = self.pending.split_to(len);
        let sent = i64::try_from(len).unwrap_or(i64::MAX);
        self.send_window -= sent;
        *window -= sent;
        if let Some(tunnel) = &self.tunnel {
            tunnel.pipe.sent(len);
        }
        let end_stream = self.ends && self.pending.is_empty();
        Some(Data {
            stream_id,
            payload,
            end_stream,
            pad_len: None,
        })
    }

    pub(super) fn fail(self, error: Error) {
        match self.remote {
            Remote::AwaitingHead(respond, ..) => drop(respond.send(Err(error))),
            Remote::Streaming(inbound) => inbound.fail(error),
            Remote::Closed => {}
        }
    }

    /// Notes that part of a DATA frame for the body arrived, before the frame is whole.
    pub(super) fn touch(&self) {
        if let Remote::Streaming(inbound) = &self.remote {
            inbound.touch();
        }
    }

    /// Hands the body what arrived for it since the last call.
    pub(super) fn flush(&mut self) -> Result<(), StreamError> {
        match &mut self.remote {
            Remote::Streaming(inbound) => inbound.flush(),
            Remote::AwaitingHead(..) | Remote::Closed => Ok(()),
        }
    }

    pub(super) fn on_data(&mut self, data: Data) -> Result<(), StreamError> {
        let inbound = match &mut self.remote {
            Remote::Streaming(inbound) => inbound,
            Remote::AwaitingHead(..) => return Err(malformed("DATA before the response head")),
            Remote::Closed => return Err(closed("DATA after END_STREAM")),
        };
        inbound.count(data.payload.len(), data.end_stream)?;
        inbound.push(data.payload)?;
        if data.end_stream {
            self.end(None);
        }
        Ok(())
    }

    pub(super) fn on_block(
        &mut self,
        start: BlockStart,
        fields: Vec<Field>,
        commands: &mpsc::WeakUnboundedSender<Command>,
    ) -> Result<(), StreamError> {
        let inbound = match &mut self.remote {
            Remote::AwaitingHead(..) => return self.on_head(start, fields, commands),
            Remote::Streaming(inbound) => inbound,
            Remote::Closed => return Err(closed("HEADERS after END_STREAM")),
        };
        if !start.end_stream {
            return Err(malformed("trailers without END_STREAM"));
        }
        inbound.count(0, true)?;
        check_regular(&fields)?;
        self.end(Some(fields));
        Ok(())
    }

    fn on_head(
        &mut self,
        start: BlockStart,
        mut fields: Vec<Field>,
        commands: &mpsc::WeakUnboundedSender<Command>,
    ) -> Result<(), StreamError> {
        let status = fields.first().filter(|first| first.name == ":status");
        let status = status.ok_or(malformed("response head must start with :status"))?;
        let status = match status.value.as_ref() {
            [
                hundreds @ b'1'..=b'9',
                tens @ b'0'..=b'9',
                units @ b'0'..=b'9',
            ] => {
                let digit = |byte: &u8| u16::from(byte - b'0');
                digit(hundreds) * 100 + digit(tens) * 10 + digit(units)
            }
            _ => return Err(malformed("status must be three digits from 100")),
        };
        if status == 101 {
            return Err(malformed(
                "101 Switching Protocols is not allowed in HTTP/2",
            ));
        }
        let headers = fields.split_off(1);
        check_regular(&headers)?;
        if (100..200).contains(&status) && start.end_stream {
            return Err(malformed("informational response ends the stream"));
        }
        if (100..200).contains(&status) {
            return Ok(());
        }
        let length = content_length(&headers)?;
        let no_content = self.head_request || self.is_tunnel() || matches!(status, 204 | 304);
        let remaining = length.filter(|_| !no_content);
        let Remote::AwaitingHead(respond, wanted) =
            std::mem::replace(&mut self.remote, Remote::Closed)
        else {
            return Err(malformed("a second response head"));
        };
        let limit = match &wanted {
            Wanted::Buffered(limit, _) => Some(*limit),
            Wanted::Streamed(_) | Wanted::Tunnel(_) => None,
        };
        let (mut inbound, events) = Inbound::new(wanted, remaining);
        if let Err((code, error)) = inbound.count(0, start.end_stream) {
            respond.send(Err(error.clone())).ok();
            return Err((code, error));
        }
        let body = Body {
            stream_id: start.stream_id,
            events: Some(events),
            commands: commands.upgrade().ok_or(CANCELLED)?,
            trailers: None,
        };
        let response = Response {
            status,
            headers,
            body,
        };
        self.remote = Remote::Streaming(inbound);
        respond.send(Ok(response)).map_err(|_| CANCELLED)?;
        if start.end_stream {
            self.end(None);
            return Ok(());
        }
        match (limit, remaining) {
            (Some(limit), Some(announced))
                if announced > u64::try_from(limit).unwrap_or(u64::MAX) =>
            {
                Err((ErrorCode::CANCEL, Error::BodyTooLarge(limit)))
            }
            _ => Ok(()),
        }
    }

    fn end(&mut self, trailers: Option<Vec<Field>>) {
        if let Remote::Streaming(inbound) = std::mem::replace(&mut self.remote, Remote::Closed) {
            inbound.end(trailers);
        }
    }
}

fn content_length(headers: &[Field]) -> Result<Option<u64>, StreamError> {
    let mut length = None;
    for field in headers
        .iter()
        .filter(|field| field.name == "content-length")
    {
        let digits = field.value.iter().all(u8::is_ascii_digit);
        let text = std::str::from_utf8(&field.value).ok().filter(|_| digits);
        let value = text.and_then(|text| text.parse().ok());
        let value = value.ok_or(malformed("invalid content-length"))?;
        if length.is_some_and(|seen| seen != value) {
            return Err(malformed("conflicting content-length"));
        }
        length = Some(value);
    }
    Ok(length)
}

fn check_regular(fields: &[Field]) -> Result<(), StreamError> {
    for Field { name, .. } in fields {
        if name.first() == Some(&b':') {
            return Err(malformed("pseudo-header out of place"));
        }
        if name.iter().any(u8::is_ascii_uppercase) {
            return Err(malformed("uppercase field name"));
        }
        if CONNECTION_SPECIFIC.contains(&name.as_ref()) {
            return Err(malformed("connection-specific field"));
        }
    }
    Ok(())
}

pub(super) struct RecvWindow {
    available: i64,
    owed: i64,
    update_past: i64,
}

impl RecvWindow {
    pub(super) fn new(size: u32, update: WindowUpdatePercent) -> Self {
        let size = i64::from(size);
        Self {
            available: size,
            owed: 0,
            update_past: size * i64::from(update.get()) / 100,
        }
    }

    pub(super) fn take(&mut self, len: usize) -> bool {
        self.available -= i64::try_from(len).unwrap_or(i64::MAX);
        self.available >= 0
    }

    pub(super) fn release(&mut self, len: usize) -> Option<WindowIncrement> {
        self.owed += i64::try_from(len).unwrap_or(0);
        if self.owed <= self.update_past {
            return None;
        }
        let increment = u32::try_from(self.owed.min(i64::from(MAX_31_BIT))).ok()?;
        self.owed -= i64::from(increment);
        self.available += i64::from(increment);
        WindowIncrement::new(increment)
    }
}
