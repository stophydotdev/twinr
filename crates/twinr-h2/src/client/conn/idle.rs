use tokio::time::{Duration, Instant};

use crate::Error;
use crate::frame::ErrorCode;

pub(crate) const IDLE_FRAMES: u32 = 1_000;

pub(super) const IDLE_WINDOW: Duration = Duration::from_secs(10);

const CLOCK_EVERY: u32 = 64;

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

    pub(super) fn progressed(&mut self) {
        self.progressed = true;
    }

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
    use crate::Error;
    use crate::frame::ErrorCode;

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
