use std::time::{Duration, Instant};

use super::{Connection, SpaceId};
use crate::quic::error::ConnectionError;
use crate::quic::recovery::Recovery;

impl Connection {
    /// The idle timeout: the lower of ours and the server's, and at least three probe timeouts
    /// (RFC 9000 section 10.1).
    fn idle_timeout(&self) -> Option<Duration> {
        let peer = self.peer.as_ref().and_then(|peer| peer.idle_timeout);
        let idle = match (self.limits.idle, peer) {
            (Some(ours), Some(theirs)) => Some(ours.min(theirs)),
            (ours, theirs) => ours.or(theirs),
        };
        idle.map(|idle| idle.max(3 * self.recovery.pto(true)))
    }

    /// When [`on_timeout`](Self::on_timeout) must next run, if ever.
    pub(crate) fn timeout(&self) -> Option<Instant> {
        if self.is_closed() {
            return None;
        }
        let idle = self
            .idle_timeout()
            .map(|idle| self.last_activity.max(self.last_sent) + idle);
        let spaces = [SpaceId::Initial, SpaceId::Handshake, SpaceId::Data].into_iter();
        let keyed = spaces.filter(|space| self.spaces.get(*space).write.is_some());
        let timers = keyed.flat_map(|space| {
            let state = self.spaces.get(space);
            let recovery = self.recovery.timer(&state.flight, space == SpaceId::Data);
            [recovery, state.ack_deadline]
        });
        let probe =
            (!self.is_connected()).then(|| self.last_sent + self.recovery.backed_off(false));
        timers.chain([idle, probe]).flatten().min()
    }

    /// Runs what is due at `now`: delayed ACKs, loss detection, probes and the idle timeout.
    pub(crate) fn on_timeout(&mut self, now: Instant) {
        if self.is_closed() {
            return;
        }
        let idle = self.idle_timeout();
        if idle.is_some_and(|idle| now >= self.last_activity.max(self.last_sent) + idle) {
            self.error = Some(ConnectionError::IdleTimeout);
            return;
        }
        let mut probed = false;
        for space in [SpaceId::Initial, SpaceId::Handshake, SpaceId::Data] {
            probed |= self.on_space_timeout(space, now);
        }
        let handshake_stalled =
            !self.is_connected() && now >= self.last_sent + self.recovery.backed_off(false);
        if handshake_stalled && !probed {
            self.probe(self.handshake_probe_space());
            probed = true;
        }
        if probed {
            self.recovery.pto_count += 1;
        }
    }

    /// Runs what is due in one space; true if it sent a probe.
    fn on_space_timeout(&mut self, space: SpaceId, now: Instant) -> bool {
        let state = self.spaces.get_mut(space);
        if state.write.is_none() {
            return false;
        }
        if state.ack_deadline.is_some_and(|at| at <= now) {
            state.ack_pending = true;
            state.ack_deadline = None;
        }
        if Recovery::loss_due(&state.flight, now) {
            let lost = self.recovery.detect_lost(&mut state.flight, now);
            self.requeue(space, &lost);
            return false;
        }
        let due = self.recovery.timer(&state.flight, space == SpaceId::Data);
        if due.is_none_or(|at| at > now) {
            return false;
        }
        self.probe(space);
        true
    }

    /// Resends what the space has in flight, as a probe.
    fn probe(&mut self, space: SpaceId) {
        let unacked = Recovery::unacked(&self.spaces.get(space).flight);
        self.requeue(space, &unacked);
        self.spaces.get_mut(space).probe = true;
    }

    /// The space a stalled handshake probes: Handshake once it has keys, else Initial.
    fn handshake_probe_space(&self) -> SpaceId {
        if self.spaces.get(SpaceId::Handshake).write.is_some() {
            SpaceId::Handshake
        } else {
            SpaceId::Initial
        }
    }
}
