use std::cell::RefCell;
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::task::{Context, Poll, Waker};

use super::Response;
use super::body::Whole;
use crate::Error;

/// How many finished slots each thread keeps to hand out again.
const KEPT: usize = 64;

/// A one-shot channel from the connection to one request: its response head, or its buffered
/// body. Whichever end lets go last gives the slot back to its thread's free list, so a busy
/// connection reuses slots instead of allocating two per request.
pub(super) struct Slot<T> {
    receiver_gone: AtomicBool,
    arrived: AtomicUsize,
    state: Mutex<State<T>>,
}

struct State<T> {
    value: Option<T>,
    waker: Option<Waker>,
    sender_gone: bool,
}

impl<T> Default for State<T> {
    fn default() -> Self {
        Self {
            value: None,
            waker: None,
            sender_gone: false,
        }
    }
}

/// A thread's finished slots of one kind.
type Free<T> = Vec<Arc<Slot<T>>>;

/// What a slot carries, each kind with its own free list on every thread.
pub(super) trait Kept: Sized + Send + 'static {
    /// Runs `use_free` on this thread's free list, unless the thread is shutting down.
    fn with_free<R>(use_free: impl FnOnce(&mut Free<Self>) -> R) -> Option<R>;
}

impl Kept for Result<Response, Error> {
    fn with_free<R>(use_free: impl FnOnce(&mut Free<Self>) -> R) -> Option<R> {
        thread_local! {
            static FREE: RefCell<Free<Result<Response, Error>>> =
                const { RefCell::new(Vec::new()) };
        }
        let free = FREE.try_with(|free| {
            free.try_borrow_mut()
                .ok()
                .map(|mut free| use_free(&mut free))
        });
        free.ok().flatten()
    }
}

impl Kept for Result<Whole, Error> {
    fn with_free<R>(use_free: impl FnOnce(&mut Free<Self>) -> R) -> Option<R> {
        thread_local! {
            static FREE: RefCell<Free<Result<Whole, Error>>> =
                const { RefCell::new(Vec::new()) };
        }
        let free = FREE.try_with(|free| {
            free.try_borrow_mut()
                .ok()
                .map(|mut free| use_free(&mut free))
        });
        free.ok().flatten()
    }
}

/// The connection's end: sends one value.
pub(super) struct Sender<T: Kept>(Option<Arc<Slot<T>>>);

/// The request's end: resolves to the value, or to [`Closed`] once the sender is dropped
/// without sending.
pub(super) struct Receiver<T: Kept>(Option<Arc<Slot<T>>>);

impl<T: Kept> std::fmt::Debug for Receiver<T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Receiver").finish_non_exhaustive()
    }
}

/// The sender was dropped without sending.
#[derive(Debug)]
pub(super) struct Closed;

/// A slot from this thread's free list, or a new one.
pub(super) fn channel<T: Kept>() -> (Sender<T>, Receiver<T>) {
    let kept = T::with_free(Vec::pop).flatten();
    let slot = kept.unwrap_or_else(|| {
        Arc::new(Slot {
            receiver_gone: AtomicBool::new(false),
            arrived: AtomicUsize::new(0),
            state: Mutex::new(State::default()),
        })
    });
    (Sender(Some(Arc::clone(&slot))), Receiver(Some(slot)))
}

impl<T: Kept> Sender<T> {
    /// Hands `value` to the receiver, or back when the receiver is gone.
    pub(super) fn send(mut self, value: T) -> Result<(), T> {
        let Some(slot) = self.0.take() else {
            return Err(value);
        };
        if slot.receiver_gone.load(Ordering::Acquire) {
            give_back(slot);
            return Err(value);
        }
        let waker = {
            let mut state = lock(&slot.state);
            state.value = Some(value);
            state.sender_gone = true;
            state.waker.take()
        };
        give_back(slot);
        waker.into_iter().for_each(Waker::wake);
        Ok(())
    }

    /// Counts `bytes` more of what the value is made of, before it is sent.
    pub(super) fn arrived(&self, bytes: usize) {
        if let Some(slot) = &self.0 {
            slot.arrived.fetch_add(bytes, Ordering::Relaxed);
        }
    }

    /// Whether the receiver is gone, so nothing sent would be read.
    pub(super) fn is_closed(&self) -> bool {
        let slot = self.0.as_ref();
        slot.is_none_or(|slot| slot.receiver_gone.load(Ordering::Acquire))
    }
}

impl<T: Kept> Drop for Sender<T> {
    fn drop(&mut self) {
        let Some(slot) = self.0.take() else {
            return;
        };
        let waker = {
            let mut state = lock(&slot.state);
            state.sender_gone = true;
            state.waker.take()
        };
        give_back(slot);
        waker.into_iter().for_each(Waker::wake);
    }
}

impl<T: Kept> Receiver<T> {
    /// The bytes the sender counted so far.
    pub(super) fn arrived(&self) -> usize {
        let slot = self.0.as_ref();
        slot.map_or(0, |slot| slot.arrived.load(Ordering::Relaxed))
    }

    /// The value if it was sent, without waiting.
    #[cfg(test)]
    pub(super) fn try_recv(&mut self) -> Result<T, Closed> {
        let slot = self.0.take().ok_or(Closed)?;
        let value = lock(&slot.state).value.take();
        give_back(slot);
        value.ok_or(Closed)
    }

    fn finish(&mut self, value: Option<T>) -> Poll<Result<T, Closed>> {
        if let Some(slot) = self.0.take() {
            give_back(slot);
        }
        Poll::Ready(value.ok_or(Closed))
    }
}

impl<T: Kept> Future for Receiver<T> {
    type Output = Result<T, Closed>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let receiver = self.get_mut();
        let Some(slot) = receiver.0.as_ref() else {
            return Poll::Ready(Err(Closed));
        };
        let mut state = lock(&slot.state);
        if state.value.is_some() || state.sender_gone {
            let value = state.value.take();
            drop(state);
            return receiver.finish(value);
        }
        if !state
            .waker
            .as_ref()
            .is_some_and(|waker| waker.will_wake(cx.waker()))
        {
            state.waker = Some(cx.waker().clone());
        }
        Poll::Pending
    }
}

impl<T: Kept> Drop for Receiver<T> {
    fn drop(&mut self) {
        if let Some(slot) = self.0.take() {
            slot.receiver_gone.store(true, Ordering::Release);
            give_back(slot);
        }
    }
}

/// Lets go of one end's hold on `slot`. The end that lets go last empties the slot and keeps
/// it on its thread's free list, unless the list is full.
fn give_back<T: Kept>(mut slot: Arc<Slot<T>>) {
    let Some(only) = Arc::get_mut(&mut slot) else {
        return;
    };
    *only.receiver_gone.get_mut() = false;
    *only.arrived.get_mut() = 0;
    *only.state.get_mut().unwrap_or_else(PoisonError::into_inner) = State::default();
    T::with_free(|free| {
        if free.len() < KEPT {
            free.push(slot);
        }
    });
}

fn lock<T>(state: &Mutex<T>) -> MutexGuard<'_, T> {
    state.lock().unwrap_or_else(PoisonError::into_inner)
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use bytes::Bytes;

    use super::{Closed, channel};
    use crate::Error;
    use crate::client::body::Whole;

    fn whole(body: &'static [u8]) -> Whole {
        let body = Bytes::from_static(body);
        Whole {
            body,
            trailers: None,
        }
    }

    #[tokio::test]
    async fn a_sent_value_arrives_and_its_slot_serves_the_next_request() {
        let (sender, receiver) = channel::<Result<Whole, Error>>();
        let first = Arc::as_ptr(sender.0.as_ref().unwrap());
        assert!(sender.send(Ok(whole(b"page"))).is_ok());
        let arrived = receiver.await;
        assert!(matches!(arrived, Ok(Ok(Whole { ref body, .. })) if body == "page"));
        let (again, _waiting) = channel::<Result<Whole, Error>>();
        assert_eq!(Arc::as_ptr(again.0.as_ref().unwrap()), first);
    }

    #[tokio::test]
    async fn a_sender_dropped_without_sending_closes_the_receiver() {
        let (sender, receiver) = channel::<Result<Whole, Error>>();
        drop(sender);
        assert!(matches!(receiver.await, Err(Closed)));
    }

    #[test]
    fn a_dropped_receiver_closes_the_sender_and_refuses_its_value() {
        let (sender, receiver) = channel::<Result<Whole, Error>>();
        assert!(!sender.is_closed());
        drop(receiver);
        assert!(sender.is_closed());
        assert!(sender.send(Ok(whole(b"late"))).is_err());
        let (fresh, _receiver) = channel::<Result<Whole, Error>>();
        assert!(!fresh.is_closed());
    }
}
