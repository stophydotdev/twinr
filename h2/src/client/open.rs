//! Requests becoming streams: the queue behind the peer's concurrency limit, and the HEADERS
//! that open each stream.

use bytes::Bytes;

use super::conn::Conn;
use super::stream::Stream;
use super::{Open, Request, refuse};
use crate::frame::{BlockHead, ErrorCode, Priority, StreamId, encode_field_block};
use crate::{Dependency, Error, Field, PseudoHeader, PseudoOrder};

impl Conn {
    pub(super) fn submit(&mut self, open: Box<Open>) {
        if self.draining {
            refuse(open.respond);
            return;
        }
        self.queued.push_back(open);
    }

    /// Forgets queued requests whose caller gave up, and resets streams still waiting for a
    /// head nobody wants.
    pub(super) fn sweep_cancelled(&mut self) {
        self.queued.retain(|open| !open.respond.is_closed());
        let cancelled: Vec<StreamId> = self
            .streams
            .iter()
            .filter(|(_, stream)| stream.is_cancelled())
            .map(|(&stream_id, _)| stream_id)
            .collect();
        for stream_id in cancelled {
            self.reset(stream_id, ErrorCode::CANCEL, Error::Closed);
        }
    }

    /// Opens queued requests while the peer's concurrency limit allows. The driver calls it
    /// between reads, never while applying one, so frames read together all apply before a
    /// stream they freed opens.
    pub(super) fn open_queued(&mut self) {
        while self.has_capacity()
            && let Some(open) = self.queued.pop_front()
        {
            self.open_stream(*open);
        }
    }

    fn has_capacity(&self) -> bool {
        usize::try_from(self.peer.max_concurrent).is_ok_and(|max| self.streams.len() < max)
    }

    fn open_stream(&mut self, open: Open) {
        if open.respond.is_closed() {
            return;
        }
        let Some(stream_id) = StreamId::new(self.next_stream_id) else {
            self.stop_accepting();
            refuse(open.respond);
            return;
        };
        self.next_stream_id += 2;
        let priority = self.priority();
        let Open { request, respond } = open;
        self.block.clear();
        let pseudo = pseudo_fields(self.pseudo_order, &request);
        self.encoder
            .encode(pseudo.iter().chain(&request.headers), &mut self.block);
        let end_stream = request.body.is_empty();
        let head = BlockHead {
            stream_id,
            priority,
            end_stream,
        };
        encode_field_block(&mut self.out, head, &self.block, self.peer.max_frame_size);
        let (send_window, recv_window) = (self.peer.initial_window, self.local.initial_window);
        let stream = Stream::new(respond, request, send_window, recv_window);
        self.streams.insert(stream_id, stream);
    }

    fn priority(&self) -> Option<Priority> {
        let rule = self.headers_priority?;
        let dependency = match rule.dependency {
            Dependency::Root => None,
            Dependency::Stream(stream_id) => Some(stream_id),
            Dependency::LatestOpen => self.streams.keys().next_back().copied(),
        };
        Some(Priority {
            exclusive: rule.exclusive,
            dependency,
            weight: rule.weight,
        })
    }
}

fn pseudo_fields(order: PseudoOrder, request: &Request) -> [Field; 4] {
    order.get().map(|pseudo| {
        let value = match pseudo {
            PseudoHeader::Method => &request.method,
            PseudoHeader::Authority => &request.authority,
            PseudoHeader::Scheme => &request.scheme,
            PseudoHeader::Path => &request.path,
        };
        Field {
            name: Bytes::from_static(pseudo.name().as_bytes()),
            value: value.clone(),
        }
    })
}
