use bytes::Bytes;

use super::super::tunnel::Opening;
use super::{Conn, stream};
use crate::client::Request;
use crate::frame::{Priority, Weight};
use crate::{Dependency, PseudoHeader};

/// What a browser's encoded request head fits in, so a buffer an idle connection freed is
/// allocated once.
const HEAD_ROOM: usize = 1024;

impl Conn {
    /// `request`'s field block. A tunnel to a host has neither `:scheme` nor `:path` (RFC 9113,
    /// 8.5), and one that speaks a protocol names it after the other pseudo-headers.
    pub(super) fn encode_head(&mut self, request: &Request, opening: Option<&Opening>) -> Bytes {
        let protocol = opening.and_then(|opening| opening.protocol.as_ref());
        let to_host = opening.is_some() && protocol.is_none();
        let pseudo = self.pseudo_order.get().map(|pseudo| {
            let value = match pseudo {
                PseudoHeader::Method => Some(&request.method),
                PseudoHeader::Authority => Some(&request.authority),
                PseudoHeader::Scheme => (!to_host).then_some(&request.scheme),
                PseudoHeader::Path => (!to_host).then_some(&request.path),
            };
            (Bytes::from_static(pseudo.name().as_bytes()), value)
        });
        let extended = Bytes::from_static(b":protocol");
        let protocol = protocol.map(|value| (&extended, value));
        let pseudo = pseudo
            .iter()
            .filter_map(|(name, value)| Some((name, (*value)?)));
        let fields = request
            .headers
            .iter()
            .map(|field| (&field.name, &field.value));
        self.block.reserve(HEAD_ROOM);
        self.encoder
            .encode(pseudo.chain(protocol).chain(fields), &mut self.block);
        self.block.split().freeze()
    }

    pub(super) fn priority(&self, weight: Option<Weight>) -> Option<Priority> {
        let rule = self.headers_priority?;
        let weight = weight.unwrap_or(rule.weight);
        let dependency = match rule.dependency {
            Dependency::Root => None,
            Dependency::Stream(stream_id) => Some(stream_id),
            Dependency::LatestOpen => stream::latest_as_heavy(&self.streams, weight, rule.weight),
        };
        Some(Priority {
            exclusive: rule.exclusive,
            dependency,
            weight,
        })
    }
}
