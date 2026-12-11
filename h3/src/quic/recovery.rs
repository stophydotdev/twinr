//! Loss detection and congestion control (RFC 9002): RTT estimates, the loss and probe
//! timers, and `NewReno`.

use std::collections::BTreeMap;
use std::time::{Duration, Instant};

const INITIAL_RTT: Duration = Duration::from_millis(333);
const GRANULARITY: Duration = Duration::from_millis(1);
const PACKET_THRESHOLD: u64 = 3;
const MAX_DATAGRAM: u64 = 1_252;
const MIN_WINDOW: u64 = 2 * MAX_DATAGRAM;
/// Packets tracked per space at most; past it the oldest count as lost.
const MAX_TRACKED: usize = 4_096;

/// What a sent packet carried that must be resent if it is lost.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Sent {
    Crypto {
        offset: u64,
        len: u64,
    },
    Stream {
        id: u64,
        offset: u64,
        len: u64,
        fin: bool,
    },
    MaxData,
    MaxStreamData(u64),
    MaxStreamsUni,
    Reset(u64),
    StopSending(u64),
    RetireConnectionId(u64),
    PathResponse([u8; 8]),
}

#[derive(Debug)]
pub(crate) struct SentPacket {
    pub(crate) time: Instant,
    pub(crate) size: u64,
    pub(crate) eliciting: bool,
    pub(crate) frames: Vec<Sent>,
}

/// The packets in flight in one number space.
#[derive(Debug, Default)]
pub(crate) struct Flight {
    pub(crate) sent: BTreeMap<u64, SentPacket>,
    pub(crate) largest_acked: Option<u64>,
    loss_time: Option<Instant>,
    last_eliciting: Option<Instant>,
}

/// An ACK frame: its ranges, highest first, and its delay, already scaled.
#[derive(Debug)]
pub(crate) struct Ack<'a> {
    pub(crate) ranges: &'a [(u64, u64)],
    pub(crate) delay: Duration,
}

/// What an ACK or a timer settled: frames to forget and frames to resend.
#[derive(Debug, Default)]
pub(crate) struct Settled {
    pub(crate) acked: Vec<Sent>,
    pub(crate) lost: Vec<Sent>,
}

/// The connection's RTT estimate and congestion window.
#[derive(Debug)]
pub(crate) struct Recovery {
    smoothed: Option<Duration>,
    rttvar: Duration,
    min_rtt: Duration,
    pub(crate) max_ack_delay: Duration,
    pub(crate) pto_count: u32,
    window: u64,
    threshold: u64,
    in_flight: u64,
    congestion_since: Option<Instant>,
}

impl Default for Recovery {
    fn default() -> Self {
        Self {
            smoothed: None,
            rttvar: INITIAL_RTT / 2,
            min_rtt: Duration::MAX,
            max_ack_delay: Duration::from_millis(25),
            pto_count: 0,
            window: 10 * MAX_DATAGRAM,
            threshold: u64::MAX,
            in_flight: 0,
            congestion_since: None,
        }
    }
}

impl Recovery {
    pub(crate) fn smoothed(&self) -> Duration {
        self.smoothed.unwrap_or(INITIAL_RTT)
    }

    /// The probe timeout's base, without backoff; `with_ack_delay` in the application space.
    pub(crate) fn pto(&self, with_ack_delay: bool) -> Duration {
        let delay = if with_ack_delay {
            self.max_ack_delay
        } else {
            Duration::ZERO
        };
        self.smoothed() + (4 * self.rttvar).max(GRANULARITY) + delay
    }

    /// The backed-off probe timeout.
    pub(crate) fn backed_off(&self, with_ack_delay: bool) -> Duration {
        self.pto(with_ack_delay) * 2_u32.saturating_pow(self.pto_count.min(16))
    }

    pub(crate) const fn can_send(&self, bytes: u64) -> bool {
        self.in_flight + bytes <= self.window
    }

    /// Tracks a sent packet. Past [`MAX_TRACKED`] packets in flight the oldest count as lost:
    /// their frames come back to be resent.
    pub(crate) fn on_sent(
        &mut self,
        flight: &mut Flight,
        number: u64,
        packet: SentPacket,
    ) -> Vec<Sent> {
        if packet.eliciting {
            self.in_flight += packet.size;
            flight.last_eliciting = Some(packet.time);
        }
        flight.sent.insert(number, packet);
        let excess = flight.sent.len().saturating_sub(MAX_TRACKED);
        let dropped: Vec<SentPacket> = (0..excess)
            .filter_map(|_| flight.sent.pop_first().map(|(_, oldest)| oldest))
            .collect();
        for oldest in &dropped {
            self.forget(oldest);
        }
        dropped
            .into_iter()
            .flat_map(|oldest| oldest.frames)
            .collect()
    }

    fn forget(&mut self, packet: &SentPacket) {
        if packet.eliciting {
            self.in_flight = self.in_flight.saturating_sub(packet.size);
        }
    }

    /// Applies `ack` at `now`.
    pub(crate) fn on_ack(&mut self, flight: &mut Flight, ack: &Ack<'_>, now: Instant) -> Settled {
        let mut settled = Settled::default();
        let Some(&(_, largest)) = ack.ranges.first() else {
            return settled;
        };
        let numbers: Vec<u64> = (ack.ranges.iter())
            .flat_map(|&(low, high)| flight.sent.range(low..=high).map(|(number, _)| *number))
            .collect();
        let newly: Vec<(u64, SentPacket)> = (numbers.iter())
            .filter_map(|&number| flight.sent.remove(&number).map(|packet| (number, packet)))
            .collect();
        let Some((newest, newest_packet)) = newly.iter().max_by_key(|(number, _)| *number) else {
            return settled;
        };
        flight.largest_acked = flight.largest_acked.max(Some(largest));
        if *newest == largest && newly.iter().any(|(_, packet)| packet.eliciting) {
            self.sample(now.saturating_duration_since(newest_packet.time), ack.delay);
        }
        for (_, packet) in newly {
            self.on_acked(&packet);
            settled.acked.extend(packet.frames);
        }
        self.pto_count = 0;
        settled.lost = self.detect_lost(flight, now);
        settled
    }

    fn on_acked(&mut self, packet: &SentPacket) {
        self.forget(packet);
        let after_congestion = self
            .congestion_since
            .is_none_or(|since| packet.time > since);
        if packet.eliciting && after_congestion {
            self.grow(packet.size);
        }
    }

    fn sample(&mut self, latest: Duration, delay: Duration) {
        self.min_rtt = self.min_rtt.min(latest);
        let Some(smoothed) = self.smoothed else {
            self.smoothed = Some(latest);
            self.rttvar = latest / 2;
            return;
        };
        let delay = delay.min(self.max_ack_delay);
        let adjusted = if latest >= self.min_rtt + delay {
            latest.saturating_sub(delay)
        } else {
            latest
        };
        let gap = smoothed.abs_diff(adjusted);
        self.rttvar = (self.rttvar * 3 + gap) / 4;
        self.smoothed = Some((smoothed * 7 + adjusted) / 8);
    }

    fn grow(&mut self, bytes: u64) {
        if self.window < self.threshold {
            self.window += bytes;
        } else {
            self.window += MAX_DATAGRAM * bytes / self.window.max(1);
        }
    }

    /// Packets declared lost by the packet or time threshold, and when the next one would be.
    pub(crate) fn detect_lost(&mut self, flight: &mut Flight, now: Instant) -> Vec<Sent> {
        flight.loss_time = None;
        let Some(largest) = flight.largest_acked else {
            return Vec::new();
        };
        let rtt = self.smoothed().max(self.min_rtt.min(INITIAL_RTT * 10));
        let delay = (rtt * 9 / 8).max(GRANULARITY);
        let is_lost = |number: u64, packet: &SentPacket| {
            packet.time + delay <= now || largest >= number + PACKET_THRESHOLD
        };
        let numbers: Vec<u64> = (flight.sent.range(..largest))
            .filter(|(number, packet)| is_lost(**number, packet))
            .map(|(number, _)| *number)
            .collect();
        let lost: Vec<SentPacket> = (numbers.iter())
            .filter_map(|number| flight.sent.remove(number))
            .collect();
        flight.loss_time = (flight.sent.range(..largest))
            .map(|(_, packet)| packet.time + delay)
            .min();
        for packet in &lost {
            self.forget(packet);
        }
        let newest_lost = lost.iter().map(|packet| packet.time).max();
        if let Some(sent_at) = newest_lost
            && self.congestion_since.is_none_or(|since| sent_at > since)
        {
            self.congestion_since = Some(now);
            self.window = (self.window / 2).max(MIN_WINDOW);
            self.threshold = self.window;
        }
        lost.into_iter().flat_map(|packet| packet.frames).collect()
    }

    /// When this space's timer fires: its loss time, else its probe time if it has
    /// ack-eliciting packets in flight.
    pub(crate) fn timer(&self, flight: &Flight, with_ack_delay: bool) -> Option<Instant> {
        if let Some(at) = flight.loss_time {
            return Some(at);
        }
        let eliciting = flight.sent.values().any(|packet| packet.eliciting);
        eliciting
            .then_some(flight.last_eliciting?)
            .map(|sent| sent + self.backed_off(with_ack_delay))
    }

    /// Whether the space's loss timer, not its probe, is what fires at `now`.
    pub(crate) fn loss_due(flight: &Flight, now: Instant) -> bool {
        flight.loss_time.is_some_and(|at| at <= now)
    }

    /// Everything in flight in a space whose keys are discarded, without counting it lost.
    pub(crate) fn discard(&mut self, flight: &mut Flight) {
        for packet in std::mem::take(&mut flight.sent).into_values() {
            self.forget(&packet);
        }
        flight.loss_time = None;
        flight.last_eliciting = None;
    }

    /// The unacknowledged frames of a space, for a probe to resend.
    pub(crate) fn unacked(flight: &Flight) -> Vec<Sent> {
        let frames = flight.sent.values().flat_map(|packet| packet.frames.iter());
        frames.cloned().collect()
    }
}

#[cfg(test)]
mod tests;
