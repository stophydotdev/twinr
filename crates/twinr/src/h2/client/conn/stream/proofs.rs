use super::RecvWindow;
use crate::h2::WindowUpdatePercent;
use crate::h2::frame::MAX_31_BIT;

const STEPS: usize = 3;

#[kani::proof]
#[kani::unwind(4)]
fn a_receive_window_never_grows_past_what_we_advertised() {
    let size: u32 = kani::any_where(|size| *size <= MAX_31_BIT);
    let percent: u8 = kani::any_where(|percent| *percent < 100);
    let Ok(update) = WindowUpdatePercent::try_from(percent) else {
        return;
    };
    let mut window = RecvWindow::new(size, update);
    let mut unread: i64 = 0;
    for _ in 0..STEPS {
        if kani::any() {
            let len: u32 = kani::any();
            if !window.take(usize::try_from(len).unwrap_or(usize::MAX)) {
                return;
            }
            unread += i64::from(len);
        } else {
            let len: i64 = kani::any_where(|len| (0..=unread).contains(len));
            let owed = window.owed;
            let increment = window.release(usize::try_from(len).unwrap_or(0));
            unread -= len;
            if let Some(increment) = increment {
                assert!(i64::from(increment.get()) <= owed + len);
            }
        }
        assert!(window.owed >= 0 && window.available >= 0);
        assert_eq!(window.available + window.owed + unread, i64::from(size));
        assert!(window.available <= i64::from(MAX_31_BIT));
    }
}
