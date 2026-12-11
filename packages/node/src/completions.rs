use std::cell::Cell;
use std::mem;
use std::rc::Rc;
use std::sync::{Arc, Mutex, PoisonError, Weak};

use napi::bindgen_prelude::{Either, Either3, FnArgs, Function, spawn};
use napi::threadsafe_function::{ThreadsafeFunction, ThreadsafeFunctionCallMode};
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

    fn enqueue(&mut self, completion: Completion) {
        self.ready.push(completion);
        if self.ready.len() == 1
            && let Some(wake) = &self.wake
            && wake.call((), ThreadsafeFunctionCallMode::NonBlocking) != Status::Ok
        {
            self.ready.clear();
        }
    }
}

/// The completion queue shared by all sessions in a JavaScript environment.
#[napi]
pub struct CompletionQueue {
    queue: Arc<Mutex<Queue>>,
    pending: Rc<Cell<usize>>,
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
        Ok(Self { queue, pending })
    }

    pub(crate) fn send(&self, env: Env, id: u32, request: twinr::RequestBuilder) -> Result<()> {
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
        drop(spawn(async move {
            let result = request
                .send()
                .await
                .map(Response::new)
                .map_err(|error| to_js(&error));
            completion.finish(result);
        }));
        Ok(())
    }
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
