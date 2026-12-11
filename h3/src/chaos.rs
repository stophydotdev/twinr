//! How the ClientHello is laid out across the first flight's packets, following Chrome's
//! `QuicPacketCreator` and `QuicChaosProtector`.

use crate::frame::{FlightFrame, crypto_overhead};
use crate::random::Random;
use crate::spec::{Chaos, CryptoLayout};

/// The frames of each packet in the first flight. `capacities` gives the frame bytes each packet
/// holds, padding included; the last capacity repeats as needed.
pub(crate) fn lay_out(
    hello_len: usize,
    capacities: &[usize],
    layout: CryptoLayout,
    random: &mut dyn Random,
) -> Vec<Vec<FlightFrame>> {
    let capacity = |packet: usize| {
        let last = capacities.last().copied().unwrap_or(0);
        capacities.get(packet).copied().unwrap_or(last)
    };
    let mut packets = Vec::new();
    let (mut offset, mut end) = (0, hello_len);
    if let CryptoLayout::Chaos(chaos) = layout
        && let Some((first, last)) = split_first_packet(hello_len, capacity(0), chaos, random)
    {
        packets.push(vec![
            FlightFrame::Crypto {
                offset: 0,
                len: first,
            },
            FlightFrame::Crypto {
                offset: hello_len - last,
                len: last,
            },
        ]);
        (offset, end) = (first, hello_len - last);
    }
    while offset < end {
        let free = capacity(packets.len());
        let overhead = crypto_overhead(offset, end - offset);
        let len = (end - offset).min(free.saturating_sub(overhead)).max(1);
        packets.push(vec![FlightFrame::Crypto { offset, len }]);
        offset += len;
    }
    for (index, frames) in packets.iter_mut().enumerate() {
        let used: usize = frames.iter().map(|frame| frame.size()).sum();
        let padding = capacity(index).saturating_sub(used);
        *frames = match layout {
            CryptoLayout::Chaos(chaos) if padding > 0 => {
                protect(std::mem::take(frames), padding, chaos, random)
            }
            CryptoLayout::Chaos(_) | CryptoLayout::Plain => {
                frames.push(FlightFrame::Padding(padding));
                std::mem::take(frames)
            }
        };
        frames.retain(|frame| *frame != FlightFrame::Padding(0));
    }
    packets
}

/// `MultiPacketChaosProtect`: when the ClientHello needs more than one packet, the first packet
/// carries its first `first` bytes and its last `last` bytes, sized so every packet carries
/// about the same. `None` when the ClientHello fits one packet or the sizes do not work out.
fn split_first_packet(
    hello_len: usize,
    first_capacity: usize,
    chaos: Chaos,
    random: &mut dyn Random,
) -> Option<(usize, usize)> {
    let min_frame = crypto_overhead(hello_len.checked_sub(1)?, hello_len);
    let max_first_packet = first_capacity.checked_sub(2 * min_frame)?;
    let max_other_packets = first_capacity.checked_sub(min_frame)?;
    if hello_len <= max_first_packet {
        return None;
    }
    let occupied = max_other_packets - max_first_packet;
    let packets = (hello_len + occupied).div_ceil(max_other_packets);
    let in_other_packets = (hello_len + occupied).div_ceil(packets);
    let in_first_packet = in_other_packets.checked_sub(occupied)?;
    let random_part = random.below(u64::from(chaos.first_frame_random));
    let first = usize::from(chaos.first_frame_min) + usize::try_from(random_part).ok()?;
    if hello_len <= first || in_first_packet <= first {
        return None;
    }
    Some((first, in_first_packet - first))
}

/// `QuicChaosProtector::BuildDataPacket`: splits CRYPTO frames, adds PINGs, spreads `padding`
/// bytes of PADDING between the frames and shuffles them.
fn protect(
    mut frames: Vec<FlightFrame>,
    mut padding: usize,
    chaos: Chaos,
    random: &mut dyn Random,
) -> Vec<FlightFrame> {
    let ranges = frames.iter().filter_map(|frame| match frame {
        FlightFrame::Crypto { offset, len } => Some((*offset, offset + len)),
        FlightFrame::Padding(_) | FlightFrame::Ping => None,
    });
    let (start, end) = ranges.fold((usize::MAX, 0), |(start, end), (from, to)| {
        (start.min(from), end.max(to))
    });
    let max_split_overhead = crypto_overhead(end, end.saturating_sub(start));
    for _ in 0..draw(chaos.crypto_splits, random) {
        if padding < max_split_overhead {
            break;
        }
        let index = random.index(frames.len());
        let Some(FlightFrame::Crypto { offset, len }) = frames.get(index).copied() else {
            continue;
        };
        if len <= 1 {
            continue;
        }
        let kept = 1 + random.index(len - 1);
        let moved = FlightFrame::Crypto {
            offset: offset + kept,
            len: len - kept,
        };
        let shrunk = FlightFrame::Crypto { offset, len: kept };
        let before = FlightFrame::Crypto { offset, len }.size();
        let after = shrunk.size() + moved.size();
        padding = (padding + before).saturating_sub(after);
        if let Some(frame) = frames.get_mut(index) {
            *frame = shrunk;
        }
        frames.push(moved);
    }
    let pings = draw(chaos.pings, random).min(padding);
    frames.extend(std::iter::repeat_n(FlightFrame::Ping, pings));
    padding -= pings;
    let mut spread = Vec::with_capacity(2 * frames.len() + 1);
    for frame in frames {
        let here = random.index(padding + 1);
        if here > 0 {
            spread.push(FlightFrame::Padding(here));
            padding -= here;
        }
        spread.push(frame);
    }
    if padding > 0 {
        spread.push(FlightFrame::Padding(padding));
    }
    for last in (1..spread.len()).rev() {
        spread.swap(last, random.index(last + 1));
    }
    spread
}

/// A count drawn uniformly from the inclusive range `[low, high]`, as Chrome draws.
fn draw([low, high]: [u8; 2], random: &mut dyn Random) -> usize {
    let span = u64::from(high.saturating_sub(low)) + 1;
    usize::from(low) + usize::try_from(random.below(span)).unwrap_or(0)
}
