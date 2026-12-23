use tokio::time::{Duration, Instant};

use crate::h2::Error;
use crate::h2::frame::ErrorCode;

/// The most frames that move no request forward a peer may send, net of those that do,
/// within [`IDLE_WINDOW`].
///
/// A server facing Chrome sends a handful of SETTINGS and PINGs per connection, so a real one
/// stays far below this; a PING, SETTINGS, `WINDOW_UPDATE` or empty DATA flood
/// (CVE-2019-9512, 9515 and 9518) reaches it within a millisecond of CPU.
pub(crate) const IDLE_FRAMES: u32 = 1_000;

/// How long [`IDLE_FRAMES`] covers before the count starts again.
pub(super) const IDLE_WINDOW: Duration = Duration::from_secs(10);

/// How many idle frames pass between clock reads. A window that ended during a quiet spell is
/// noticed within this many frames of the next burst, so no burst gets more than
/// [`IDLE_FRAMES`] plus this many.
const CLOCK_EVERY: u32 = 64;

/// Charges one connection for the frames it receives, as the h2 crate, nginx and Envoy charge
/// floods, and ends it with `ENHANCE_YOUR_CALM` once a peer spends more than
/// [`IDLE_FRAMES`] in one [`IDLE_WINDOW`].
///
/// An idle frame costs one: PING, SETTINGS, `WINDOW_UPDATE`, PRIORITY, GOAWAY, an unknown
/// frame, DATA with neither payload nor `END_STREAM`, an informational head, a field block
/// fragment, a pushed stream, or any frame on a stream we no longer track. A frame that moves
/// a request forward earns one back: a response head or trailers, body bytes, `END_STREAM`, a
/// reset of a live stream, or a DATA frame we send, which is what the peer's `WINDOW_UPDATE`s
/// pay for. The clock is read once per [`CLOCK_EVERY`] idle frames, not per frame.
pub(super) struct IdleFrames {
    spent: u32,
    since: Instant,
    progressed: bool,
}

impl IdleFrames {
    pub(super) fn new() -> Self {
        Self {
            spent: 0,
            since: Instant::now(),
            progressed: false,
        }
    }

    /// Marks the frame being handled as one that moved a request forward.
    pub(super) fn progressed(&mut self) {
        self.progressed = true;
    }

    /// Settles the frame just handled: earns one back if it moved a request forward, and
    /// costs one otherwise.
    pub(super) fn charge(&mut self) -> Result<(), Error> {
        if std::mem::take(&mut self.progressed) {
            self.earn(1);
            return Ok(());
        }
        self.spent += 1;
        if self.spent <= IDLE_FRAMES && !self.spent.is_multiple_of(CLOCK_EVERY) {
            return Ok(());
        }
        let now = Instant::now();
        if now.duration_since(self.since) >= IDLE_WINDOW {
            self.spent = 1;
            self.since = now;
        }
        if self.spent <= IDLE_FRAMES {
            return Ok(());
        }
        let code = ErrorCode::ENHANCE_YOUR_CALM;
        let reason = "too many frames that move no request forward";
        Err(Error::Protocol { code, reason })
    }

    pub(super) fn earn(&mut self, frames: u32) {
        self.spent = self.spent.saturating_sub(frames);
    }
}

#[cfg(test)]
mod tests {
    use super::{CLOCK_EVERY, IDLE_FRAMES, IDLE_WINDOW, IdleFrames};
    use crate::h2::Error;
    use crate::h2::frame::ErrorCode;

    fn spend(idle: &mut IdleFrames, frames: u32) -> Result<(), Error> {
        (0..frames).try_for_each(|_| idle.charge())
    }

    fn idle_then_progress(idle: &mut IdleFrames) -> Result<(), Error> {
        idle.charge()?;
        idle.progressed();
        idle.charge()
    }

    #[tokio::test(start_paused = true)]
    async fn one_idle_frame_past_the_budget_ends_the_connection_calmly() {
        let mut idle = IdleFrames::new();
        spend(&mut idle, IDLE_FRAMES).unwrap();
        let error = idle.charge().unwrap_err();
        let calm = ErrorCode::ENHANCE_YOUR_CALM;
        assert!(matches!(error, Error::Protocol { code, .. } if code == calm));
    }

    #[tokio::test(start_paused = true)]
    async fn progress_pays_for_idle_frames_one_for_one() {
        let mut idle = IdleFrames::new();
        (0..10 * IDLE_FRAMES)
            .try_for_each(|_| idle_then_progress(&mut idle))
            .unwrap();
        spend(&mut idle, IDLE_FRAMES).unwrap();
        assert!(idle.charge().is_err());
    }

    #[tokio::test(start_paused = true)]
    async fn the_budget_refills_once_its_window_has_passed() {
        let mut idle = IdleFrames::new();
        spend(&mut idle, IDLE_FRAMES).unwrap();
        tokio::time::advance(IDLE_WINDOW).await;
        spend(&mut idle, IDLE_FRAMES).unwrap();
        assert!(idle.charge().is_err());
    }

    #[tokio::test(start_paused = true)]
    async fn a_burst_after_a_quiet_spell_gets_one_budget_not_two() {
        let mut idle = IdleFrames::new();
        tokio::time::advance(IDLE_WINDOW).await;
        assert!(spend(&mut idle, IDLE_FRAMES + CLOCK_EVERY).is_err());
    }
}
