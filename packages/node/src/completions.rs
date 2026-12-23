use std::cell::Cell;
use std::future::{Future, poll_fn};
use std::mem;
use std::pin::pin;
use std::rc::Rc;
use std::sync::{Arc, Mutex, PoisonError, Weak};
use std::task::Poll;

use napi::bindgen_prelude::{Either, Either3, FnArgs, Function, spawn};
use napi::threadsafe_function::{ThreadsafeFunction, ThreadsafeFunctionCallMode};
use napi::tokio::sync::watch;
use napi::tokio::task::AbortHandle;
use napi::{Env, Error, Result, Status};
use napi_derive::napi;

use crate::error::to_js;
use crate::response::Response;

type Completion = (u32, Result<Response>);
type Batch = Vec<Either3<u32, Response, Error>>;
type CallbackArgs = FnArgs<(Either<u32, Batch>, Option<Either<Response, Error>>)>;
type Wake = ThreadsafeFunction<(), (), CallbackArgs, Status, false, true>;

#[derive(Default)]
struct Queue {
    ready: Vec<Completion>,
    wake: Option<Wake>,
    /// Set when the JavaScript environment stops: later completions have nowhere to go.
    stopped: bool,
}

impl Queue {
    #[expect(
        deprecated,
        reason = "cloning a TSFN does not change whether Node can exit"
    )]
    fn refer(&mut self, env: Env) -> Result<()> {
        if let Some(wake) = &mut self.wake {
            wake.refer(&env)?;
        }
        Ok(())
    }

    #[expect(
        deprecated,
        reason = "cloning a TSFN does not change whether Node can exit"
    )]
    fn drain(
        &mut self,
        env: Env,
        pending: &Cell<usize>,
        batch: &mut Vec<Completion>,
    ) -> Result<()> {
        mem::swap(batch, &mut self.ready);
        let remaining = pending.get() - batch.len();
        pending.set(remaining);
        if remaining == 0
            && let Some(wake) = &mut self.wake
        {
            wake.unref(&env)?;
        }
        Ok(())
    }

    /// Drops what is queued and the wake, so nothing calls into a stopping environment.
    fn stop(&mut self) {
        self.stopped = true;
        self.ready.clear();
        self.wake = None;
    }

    fn enqueue(&mut self, completion: Completion) {
        if self.stopped {
            return;
        }
        self.ready.push(completion);
        if self.ready.len() == 1
            && let Some(wake) = &self.wake
            && wake.call((), ThreadsafeFunctionCallMode::NonBlocking) != Status::Ok
        {
            self.ready.clear();
        }
    }
}

/// The completion queue shared by all sessions in a JavaScript environment. When the
/// environment stops, as a worker does when it is terminated, every request it started stops.
#[napi]
pub struct CompletionQueue {
    queue: Arc<Mutex<Queue>>,
    pending: Rc<Cell<usize>>,
    stopped: watch::Receiver<()>,
}

#[napi]
#[expect(
    clippy::needless_pass_by_value,
    reason = "napi-rs decodes an owned Function"
)]
impl CompletionQueue {
    /// Delivers either one result or a batch of alternating request IDs and results.
    ///
    /// # Errors
    /// Node may refuse to create the threadsafe function during shutdown.
    #[napi(constructor)]
    pub fn new(
        env: Env,
        #[napi(
            ts_arg_type = "(ids: number | (number | NativeResponse | Error)[], result?: NativeResponse | Error) => void"
        )]
        deliver: Function<'_, CallbackArgs, ()>,
    ) -> Result<Self> {
        let queue = Arc::new(Mutex::new(Queue::default()));
        let incoming = Arc::downgrade(&queue);
        let pending = Rc::new(Cell::new(0));
        let in_flight = Rc::clone(&pending);
        let mut batch = Vec::new();
        let wake = deliver
            .build_threadsafe_function::<()>()
            .weak::<true>()
            .build_callback(move |ctx| deliver_batch(&incoming, &in_flight, ctx.env, &mut batch))?;
        queue.lock().unwrap_or_else(PoisonError::into_inner).wake = Some(wake);
        let (stop, stopped) = watch::channel(());
        let stopping = Arc::clone(&queue);
        env.add_env_cleanup_hook((stop, stopping), |(stop, stopping)| {
            stopping
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .stop();
            drop(stop);
        })?;
        Ok(Self {
            queue,
            pending,
            stopped,
        })
    }

    pub(crate) fn send(
        &self,
        env: Env,
        id: u32,
        request: twinr::RequestBuilder,
    ) -> Result<Running> {
        let pending = self.pending.get();
        if pending == 0 {
            self.queue
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .refer(env)?;
        }
        self.pending.set(pending + 1);
        let completion = InFlight {
            queue: Arc::clone(&self.queue),
            id: Some(id),
        };
        let send = async move {
            let sent = request.send().await;
            sent.map(Response::new).map_err(|error| to_js(&error))
        };
        let send = unless_stopped(self.stopped.clone(), send);
        let task = spawn(async move { completion.finish(send.await) });
        Ok(Running(task.abort_handle()))
    }
}

/// A request in flight.
#[napi]
pub struct Running(AbortHandle);

#[napi]
impl Running {
    /// Stops the request, which then fails as cancelled; one already answered stays answered.
    #[napi]
    pub fn abort(&self) {
        self.0.abort();
    }
}

/// `work`, ended early with a cancellation once `stopped` says the JavaScript environment did.
async fn unless_stopped<T>(
    mut stopped: watch::Receiver<()>,
    work: impl Future<Output = Result<T>>,
) -> Result<T> {
    let mut work = pin!(work);
    let mut stop = pin!(stopped.changed());
    poll_fn(|cx| match stop.as_mut().poll(cx) {
        Poll::Ready(_) => Poll::Ready(Err(stopped_error())),
        Poll::Pending => work.as_mut().poll(cx),
    })
    .await
}

fn stopped_error() -> Error {
    Error::new(Status::Cancelled, "the JavaScript environment stopped")
}

fn deliver_batch(
    incoming: &Weak<Mutex<Queue>>,
    pending: &Cell<usize>,
    env: Env,
    batch: &mut Vec<Completion>,
) -> Result<CallbackArgs> {
    if let Some(queue) = incoming.upgrade() {
        queue
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .drain(env, pending, batch)?;
    }

    if batch.len() == 1
        && let Some((id, result)) = batch.pop()
    {
        let value = match result {
            Ok(response) => Either::A(response),
            Err(error) => Either::B(error),
        };
        return Ok((Either::A(id), Some(value)).into());
    }
    let mut values = Vec::with_capacity(batch.len() * 2);
    for (id, result) in batch.drain(..) {
        values.push(Either3::A(id));
        values.push(match result {
            Ok(response) => Either3::B(response),
            Err(error) => Either3::C(error),
        });
    }
    Ok((Either::B(values), None).into())
}

struct InFlight {
    queue: Arc<Mutex<Queue>>,
    id: Option<u32>,
}

impl InFlight {
    fn finish(mut self, result: Result<Response>) {
        if let Some(id) = self.id.take() {
            self.queue
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .enqueue((id, result));
        }
    }
}

impl Drop for InFlight {
    fn drop(&mut self) {
        if let Some(id) = self.id.take() {
            self.queue
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .enqueue((
                    id,
                    Err(Error::new(Status::Cancelled, "request was cancelled")),
                ));
        }
    }
}
