//! Demand-driven bounded stream consumer ([`Context::consume_stream`] and
//! [`StreamSubscription`]), directly inspired by CAF 1.2.0 `consume_on`.
//!
//! Uses a wait-free bounded [`crate::lockfree::SpscRing`] (`SpscRing::channel`)
//! between a lightweight stream puller task and the consuming actor:
//! - The puller task never polls more than `batch_credits` items ahead of what
//!   the actor has actually processed (`O(batch_credits)` peak memory).
//! - At most ONE coalesced drain trigger envelope enters the actor's mailbox at
//!   a time, so even a 1,000,000-element fast `Stream` feeding a slow async
//!   actor with `mailbox_capacity = 1` never overflows the mailbox or starves
//!   ordinary messages.
//! - Supports `AllSync`, `Mixed`, and `AllAsync` actors seamlessly, and
//!   automatically cancels + detaches when [`StreamSubscription::cancel`] is
//!   called or when the actor exits.

use std::collections::VecDeque;
use std::future::poll_fn;
use std::pin::pin;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::Poll;

use futures_core::Stream;
use tokio::sync::Notify;

use crate::actor::context::{ActorAction, StreamBatch};
use crate::actor::{Actor, ActorRef, Context, WeakActorRef};
use crate::lockfree::{SpscConsumer, SpscRing};
use crate::mailbox::Envelope;
use crate::protocol::Protocol;
use crate::runtime::DetachedHandle;
use crate::runtime::control_block::{AttachmentId, LocalWeakHeader};

type StreamOnDoneFn<P> = Box<dyn FnOnce() -> Option<P> + Send + 'static>;

/// Upper bound on a single puller burst before flushing into `SpscRing` so
/// large `batch_credits` (e.g. 1,024+) neither double peak memory in `staging`
/// nor delay first-item delivery to the consuming actor.
const MAX_PULL_BURST: usize = 64;

struct StreamBridge<P: Protocol> {
    batch_credits: usize,
    in_flight: AtomicUsize,
    drain_scheduled: AtomicBool,
    stream_eof: AtomicBool,
    cancelled: Arc<AtomicBool>,
    producer_wake: Notify,
    task_handle: Mutex<Option<DetachedHandle>>,
    term_attachment: Mutex<Option<(LocalWeakHeader, AttachmentId)>>,
    on_done: Mutex<Option<StreamOnDoneFn<P>>>,
    /// Optional strong self-keepalive held on the bridge (not the puller stack)
    /// so `consume_stream_with_keepalive` keeps the actor alive across buffered
    /// `SpscRing` tail batches and `on_done` even after the puller hits EOF (`R2-BUG-04`).
    keepalive: Mutex<Option<ActorRef<P>>>,
}

impl<P: Protocol> StreamBridge<P> {
    fn take_keepalive(&self) -> Option<ActorRef<P>> {
        self.keepalive
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .take()
    }

    fn release_keepalive(&self) {
        // Drop strictly outside the mutex (`RefCountCore::dec_strong` may enqueue Unreachable).
        let keepalive = self.take_keepalive();
        drop(keepalive);
    }

    fn cancel(&self) {
        if self.cancelled.swap(true, Ordering::SeqCst) {
            return;
        }
        // Detach termination callback for zero residue on long-lived actors.
        if let Some((hdr, att_id)) = self
            .term_attachment
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .take()
        {
            hdr.detach_on_terminate(att_id);
        }
        // Drop any pending on_done callback.
        let _ = self
            .on_done
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .take();
        // Wake & abort the detached stream puller task.
        self.producer_wake.notify_waiters();
        if let Some(handle) = self
            .task_handle
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .take()
        {
            handle.abort();
        }
        self.release_keepalive();
    }

    #[inline]
    fn is_cancelled(&self) -> bool {
        self.cancelled.load(Ordering::Acquire)
    }
}

/// Handle returned by [`Context::consume_stream`].
///
/// Calling [`Self::cancel`] immediately stops pulling from the underlying
/// `Stream`, aborts the puller task, drops unconsumed buffered items, and
/// detaches the actor termination hook (zero residue on long-lived actors).
/// Dropping a `StreamSubscription` does **not** cancel the stream; the stream
/// continues until completion, explicit [`Self::cancel`], or actor exit.
///
/// # Example
///
/// ```rust
/// # #[cfg(feature = "macros")]
/// # fn main() {
/// use std::collections::VecDeque;
/// use std::pin::Pin;
/// use std::task::{Context as TaskContext, Poll};
/// use std::time::Duration;
/// use futures_core::Stream;
/// use raf::actor::StreamSubscription;
/// use raf::prelude::*;
///
/// struct VecStream(VecDeque<u32>);
/// impl Stream for VecStream {
///     type Item = u32;
///     fn poll_next(mut self: Pin<&mut Self>, _cx: &mut TaskContext<'_>) -> Poll<Option<u32>> {
///         Poll::Ready(self.0.pop_front())
///     }
/// }
///
/// #[derive(Clone, Debug)]
/// struct Sum;
///
/// #[derive(Protocol, Clone, Debug)]
/// #[protocol(name = "doc.stream.sum")]
/// enum StreamProto {
///     Item(u32),
///     Done,
///     #[request(reply = u32, deferred)]
///     WaitSum(Sum),
/// }
///
/// struct SumActor {
///     total: u32,
///     done: bool,
///     waiter: Option<ResponsePromise<u32>>,
///     sub: Option<StreamSubscription>,
/// }
/// impl Actor for SumActor {
///     type Protocol = StreamProto;
///     async fn on_start(&mut self, ctx: &mut Context<Self>) -> Result<(), ActorError> {
///         let s = VecStream(VecDeque::from([1, 2, 3, 4]));
///         self.sub = Some(ctx.consume_stream(s, 4, StreamProto::Item, || Some(StreamProto::Done)));
///         Ok(())
///     }
/// }
/// impl StreamProtoHandler for SumActor {
///     fn handle_item(&mut self, _ctx: &mut Context<Self>, v: u32) { self.total += v; }
///     fn handle_done(&mut self, _ctx: &mut Context<Self>) {
///         self.done = true;
///         if let Some(p) = self.waiter.take() { p.deliver(self.total); }
///     }
///     fn handle_wait_sum(&mut self, _ctx: &mut Context<Self>, _req: Sum, p: ResponsePromise<u32>) {
///         if self.done { p.deliver(self.total); } else { self.waiter = Some(p); }
///     }
/// }
///
/// let sys = ActorSystem::new(ActorSystemConfig::default()).unwrap();
/// sys.block_on(async {
///     let actor = sys
///         .spawn_ready(SumActor { total: 0, done: false, waiter: None, sub: None })
///         .await
///         .unwrap();
///     let sum = sys
///         .async_client()
///         .mail(Sum)
///         .request(&actor, Duration::from_secs(5))
///         .await
///         .unwrap();
///     assert_eq!(sum, 10);
/// });
/// sys.shutdown_blocking().unwrap();
/// # }
/// # #[cfg(not(feature = "macros"))]
/// # fn main() {}
/// ```
#[derive(Clone)]
pub struct StreamSubscription {
    cancel_fn: Arc<dyn Fn() + Send + Sync>,
    cancelled_flag: Arc<AtomicBool>,
}

impl StreamSubscription {
    fn cancelled() -> Self {
        Self {
            cancel_fn: Arc::new(|| {}),
            cancelled_flag: Arc::new(AtomicBool::new(true)),
        }
    }

    /// Cancels stream consumption immediately (idempotent).
    #[inline]
    pub fn cancel(&self) {
        (self.cancel_fn)();
    }

    /// Returns `true` if [`Self::cancel`] was called or the consuming actor has
    /// exited.
    #[inline]
    pub fn is_cancelled(&self) -> bool {
        self.cancelled_flag.load(Ordering::Acquire)
    }
}

impl std::fmt::Debug for StreamSubscription {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StreamSubscription")
            .field("cancelled", &self.is_cancelled())
            .finish()
    }
}

struct ConsumerCell<P: Protocol> {
    rx: Mutex<Option<SpscConsumer<P>>>,
}

impl<P: Protocol> ConsumerCell<P> {
    fn new(rx: SpscConsumer<P>) -> Arc<Self> {
        Arc::new(Self {
            rx: Mutex::new(Some(rx)),
        })
    }

    fn pop_batch_deque(&self, max: usize) -> VecDeque<P> {
        let mut guard = self.rx.lock().unwrap_or_else(|p| p.into_inner());
        let Some(rx) = guard.as_mut() else {
            return VecDeque::new();
        };
        // `pop_bulk` amortizes the `Release` head store to once per batch and sizes
        // the `Vec` after refreshing `tail`; `VecDeque::from(Vec)` transfers the
        // buffer in O(1) with zero allocation and zero element copies.
        let mut items = Vec::new();
        rx.pop_bulk(&mut items, max);
        VecDeque::from(items)
    }

    fn is_empty(&self) -> bool {
        let guard = self.rx.lock().unwrap_or_else(|p| p.into_inner());
        guard.as_ref().is_none_or(SpscConsumer::is_empty)
    }

    fn clear(&self) {
        let _ = self.rx.lock().unwrap_or_else(|p| p.into_inner()).take();
    }
}

fn schedule_drain_if_needed<A: Actor>(
    weak_actor: &WeakActorRef<A::Protocol>,
    bridge: &Arc<StreamBridge<A::Protocol>>,
    consumer: &Arc<ConsumerCell<A::Protocol>>,
) -> bool {
    if bridge.is_cancelled() {
        return false;
    }
    // Fast read-only check before the `SeqCst` RMW: avoids cross-core write
    // contention when a drain action is already scheduled (`ACT-P1`). The
    // caller issues a `SeqCst` fence/store before calling here so this load
    // pairs with `finish_or_rearm`'s `drain_scheduled.store(false, SeqCst)`.
    if bridge.drain_scheduled.load(Ordering::SeqCst) {
        return true;
    }
    if bridge
        .drain_scheduled
        .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
        .is_err()
    {
        return true;
    }

    let Some(strong) = weak_actor.upgrade() else {
        bridge.cancel();
        consumer.clear();
        return false;
    };

    let weak_for_action = weak_actor.clone();
    let bridge_for_action = Arc::clone(bridge);
    let consumer_for_action = Arc::clone(consumer);
    let env = Envelope::<A::Protocol>::action(Box::new(ActorAction::<A>(Box::new(
        move |_actor, ctx| {
            run_drain_batch(ctx, weak_for_action, bridge_for_action, consumer_for_action);
        },
    ))));

    if strong.push_system_envelope(env).is_err() {
        bridge.cancel();
        consumer.clear();
        return false;
    }
    true
}

fn run_drain_batch<A: Actor>(
    ctx: &mut Context<A>,
    weak_actor: WeakActorRef<A::Protocol>,
    bridge: Arc<StreamBridge<A::Protocol>>,
    consumer: Arc<ConsumerCell<A::Protocol>>,
) {
    if bridge.is_cancelled() {
        consumer.clear();
        return;
    }

    let items = consumer.pop_batch_deque(bridge.batch_credits);
    let count = items.len();
    if count > 0 {
        // Queue the popped batch inside `Context::stream_batches` with a live
        // `cancelled` flag: if any item handler calls `sub.cancel()` mid-batch,
        // remaining items in the batch are immediately dropped without delivery
        // (CAF #2395 parity), while still honoring `batch_limit`, `Priority::High`,
        // and native AFIT async handlers!
        let bridge_rel = Arc::clone(&bridge);
        let consumer_rel = Arc::clone(&consumer);
        let weak_rel = weak_actor.clone();
        let on_batch_done = Envelope::<A::Protocol>::action(Box::new(ActorAction::<A>(Box::new(
            move |_actor, ctx| {
                on_batch_consumed(ctx, weak_rel, bridge_rel, consumer_rel, count);
            },
        ))));
        ctx.push_stream_batch(StreamBatch {
            cancelled: Arc::clone(&bridge.cancelled),
            items,
            on_batch_done: Some(on_batch_done),
        });
        return;
    }

    // Ring was empty: check for EOF completion or reset `drain_scheduled`
    // with Dekker re-check to prevent missed producer wakeups.
    finish_or_rearm(ctx, &weak_actor, &bridge, &consumer);
}

fn on_batch_consumed<A: Actor>(
    ctx: &mut Context<A>,
    weak_actor: WeakActorRef<A::Protocol>,
    bridge: Arc<StreamBridge<A::Protocol>>,
    consumer: Arc<ConsumerCell<A::Protocol>>,
    consumed: usize,
) {
    if bridge.is_cancelled() {
        consumer.clear();
        return;
    }

    let prev = bridge.in_flight.fetch_sub(consumed, Ordering::AcqRel);
    debug_assert!(prev >= consumed, "consume_stream credit underflow");
    // Wake the puller task now that `consumed` credits have been freed!
    bridge.producer_wake.notify_one();

    finish_or_rearm(ctx, &weak_actor, &bridge, &consumer);
}

fn finish_or_rearm<A: Actor>(
    ctx: &mut Context<A>,
    weak_actor: &WeakActorRef<A::Protocol>,
    bridge: &Arc<StreamBridge<A::Protocol>>,
    consumer: &Arc<ConsumerCell<A::Protocol>>,
) {
    if bridge.is_cancelled() {
        consumer.clear();
        return;
    }

    if bridge.stream_eof.load(Ordering::Acquire) && consumer.is_empty() {
        // Stream completed and all buffered items have been processed: deliver `on_done`!
        let done_fn = bridge
            .on_done
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .take();
        // Detach termination hook cleanly (zero residue on long-lived actors).
        if let Some((hdr, att_id)) = bridge
            .term_attachment
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .take()
        {
            hdr.detach_on_terminate(att_id);
        }
        // Release completed puller `DetachedHandle` on natural EOF so storing
        // `StreamSubscription` does not pin finished task metadata (`ACT-B3`).
        let _ = bridge
            .task_handle
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .take();
        consumer.clear();
        let keepalive = bridge.take_keepalive();
        if let Some(f) = done_fn
            && let Some(done_msg) = f()
        {
            let mut items = VecDeque::with_capacity(1);
            items.push_back(done_msg);
            // Hold `keepalive` until the `on_done` message has been dispatched
            // (and still drops cleanly if `drain_unstashed_on_close` discards it).
            let on_batch_done = keepalive.map(|ka| {
                Envelope::<A::Protocol>::action(Box::new(ActorAction::<A>(Box::new(
                    move |_actor, _ctx| {
                        drop(ka);
                    },
                ))))
            });
            ctx.push_stream_batch(StreamBatch {
                cancelled: Arc::clone(&bridge.cancelled),
                items,
                on_batch_done,
            });
        } else {
            drop(keepalive);
        }
        return;
    }

    // Release `drain_scheduled` and Dekker re-check whether the producer pushed
    // new items or set `stream_eof` while we were draining!
    bridge.drain_scheduled.store(false, Ordering::SeqCst);
    std::sync::atomic::fence(Ordering::SeqCst);
    if !consumer.is_empty() || bridge.stream_eof.load(Ordering::SeqCst) {
        let _ = schedule_drain_if_needed::<A>(weak_actor, bridge, consumer);
    }
}

pub(crate) fn start_stream_consumer<A, S, T, MapItem, OnDone>(
    ctx: &Context<A>,
    stream: S,
    batch_credits: usize,
    keep_actor_alive: bool,
    mut map_item: MapItem,
    on_done: OnDone,
) -> StreamSubscription
where
    A: Actor,
    S: Stream<Item = T> + Send + 'static,
    T: Send + 'static,
    MapItem: FnMut(T) -> A::Protocol + Send + 'static,
    OnDone: FnOnce() -> Option<A::Protocol> + Send + 'static,
{
    // If the actor's mailbox is already closed (e.g. called from `on_exit`),
    // return an immediately cancelled subscription without polling `stream`,
    // pinning a strong self-ref, or spawning a puller task (`ACT-B3` / `ACT-B4`).
    let self_hdr = ctx.self_header_weak();
    if self_hdr.as_ref().is_some_and(|hdr| hdr.is_closed()) {
        return StreamSubscription::cancelled();
    }

    let credits = batch_credits.max(1);
    let (mut tx, rx) = SpscRing::<A::Protocol>::channel(credits);
    let consumer = ConsumerCell::new(rx);
    let cancelled_flag = Arc::new(AtomicBool::new(false));

    let strong_keepalive = keep_actor_alive.then(|| ctx.self_ref());
    let bridge = Arc::new(StreamBridge::<A::Protocol> {
        batch_credits: credits,
        in_flight: AtomicUsize::new(0),
        drain_scheduled: AtomicBool::new(false),
        stream_eof: AtomicBool::new(false),
        cancelled: Arc::clone(&cancelled_flag),
        producer_wake: Notify::new(),
        task_handle: Mutex::new(None),
        term_attachment: Mutex::new(None),
        on_done: Mutex::new(Some(Box::new(on_done))),
        keepalive: Mutex::new(strong_keepalive),
    });

    // Wire automatic cancellation on actor exit (with revocable AttachmentId!).
    let weak_actor = ctx.self_weak();
    if let Some(hdr) = self_hdr {
        let bridge_term = Arc::clone(&bridge);
        let consumer_term = Arc::clone(&consumer);
        let att_id = hdr.attach_on_terminate(move |_reason| {
            bridge_term.cancel();
            consumer_term.clear();
        });
        if !att_id.is_none() {
            *bridge
                .term_attachment
                .lock()
                .unwrap_or_else(|p| p.into_inner()) = Some((hdr, att_id));
        } else {
            // Actor already terminated concurrently!
            bridge.cancel();
            consumer.clear();
            return StreamSubscription::cancelled();
        }
    }

    let bridge_task = Arc::clone(&bridge);
    let consumer_task = Arc::clone(&consumer);
    let weak_task = weak_actor.clone();
    let detached = ctx.system().spawn_detached(async move {
        struct PullerPanicGuard<P: Protocol> {
            bridge: Arc<StreamBridge<P>>,
            consumer: Arc<ConsumerCell<P>>,
            completed_cleanly: bool,
        }
        impl<P: Protocol> Drop for PullerPanicGuard<P> {
            fn drop(&mut self) {
                if !self.completed_cleanly {
                    self.bridge.cancel();
                    self.consumer.clear();
                }
            }
        }

        enum BurstOutcome {
            Items,
            Eof,
            Cancelled,
        }

        let mut guard = PullerPanicGuard {
            bridge: Arc::clone(&bridge_task),
            consumer: Arc::clone(&consumer_task),
            completed_cleanly: false,
        };
        let mut stream = pin!(stream);
        let mut staging: Vec<A::Protocol> = Vec::new();
        loop {
            if bridge_task.is_cancelled() {
                guard.completed_cleanly = true;
                break;
            }

            // Demand-driven gate: NEVER poll `stream` when `in_flight >= batch_credits`!
            let mut cur_in_flight = bridge_task.in_flight.load(Ordering::Acquire);
            while cur_in_flight >= bridge_task.batch_credits {
                if bridge_task.is_cancelled() {
                    guard.completed_cleanly = true;
                    return;
                }
                let notified = bridge_task.producer_wake.notified();
                tokio::pin!(notified);
                notified.as_mut().enable();
                if bridge_task.is_cancelled() {
                    guard.completed_cleanly = true;
                    return;
                }
                cur_in_flight = bridge_task.in_flight.load(Ordering::Acquire);
                if cur_in_flight < bridge_task.batch_credits {
                    break;
                }
                notified.await;
                cur_in_flight = bridge_task.in_flight.load(Ordering::Acquire);
            }

            if bridge_task.is_cancelled() {
                guard.completed_cleanly = true;
                break;
            }

            // Pull a ready burst of up to `budget` items (capped at `MAX_PULL_BURST`
            // so large `batch_credits` pipeline smoothly without doubling peak
            // memory), yielding immediately with zero extra latency if `stream`
            // returns `Pending` after 1+ items, and always keeping `producer_wake`
            // registered whenever returning `Poll::Pending` (`ACT-B3` / `ACT-P1`).
            let budget = (bridge_task.batch_credits - cur_in_flight).min(MAX_PULL_BURST);
            staging.clear();
            let outcome = {
                let notified = bridge_task.producer_wake.notified();
                tokio::pin!(notified);
                poll_fn(|cx| {
                    if bridge_task.is_cancelled() {
                        return Poll::Ready(BurstOutcome::Cancelled);
                    }
                    while staging.len() < budget {
                        if bridge_task.is_cancelled() {
                            return Poll::Ready(BurstOutcome::Cancelled);
                        }
                        match stream.as_mut().poll_next(cx) {
                            Poll::Ready(Some(raw)) => {
                                staging.push(map_item(raw));
                            }
                            Poll::Ready(None) => {
                                return Poll::Ready(BurstOutcome::Eof);
                            }
                            Poll::Pending => {
                                if !staging.is_empty() {
                                    return Poll::Ready(BurstOutcome::Items);
                                }
                                // No items ready yet; ensure `notified` stays
                                // armed on `producer_wake` before returning `Pending`.
                                while notified.as_mut().poll(cx).is_ready() {
                                    if bridge_task.is_cancelled() {
                                        return Poll::Ready(BurstOutcome::Cancelled);
                                    }
                                    notified.set(bridge_task.producer_wake.notified());
                                }
                                // Final Dekker check after registering on `producer_wake`:
                                // `Notify::notify_waiters()` stores no permit if it raced
                                // before our first `notified.poll(cx)`.
                                if bridge_task.is_cancelled() {
                                    return Poll::Ready(BurstOutcome::Cancelled);
                                }
                                return Poll::Pending;
                            }
                        }
                    }
                    Poll::Ready(BurstOutcome::Items)
                })
                .await
            };

            match outcome {
                BurstOutcome::Cancelled => {
                    guard.completed_cleanly = true;
                    break;
                }
                BurstOutcome::Items => {
                    let n = staging.len();
                    // Reserve credits BEFORE publishing into `SpscRing` so an
                    // actor consuming immediately on another thread can never
                    // underflow `in_flight`.
                    bridge_task.in_flight.fetch_add(n, Ordering::AcqRel);
                    let pushed = tx.push_bulk(staging.drain(..));
                    if pushed < n {
                        bridge_task
                            .in_flight
                            .fetch_sub(n - pushed, Ordering::AcqRel);
                        bridge_task.cancel();
                        guard.completed_cleanly = true;
                        break;
                    }
                    std::sync::atomic::fence(Ordering::SeqCst);
                    if !schedule_drain_if_needed::<A>(&weak_task, &bridge_task, &consumer_task) {
                        guard.completed_cleanly = true;
                        break;
                    }
                }
                BurstOutcome::Eof => {
                    let n = staging.len();
                    if n > 0 {
                        bridge_task.in_flight.fetch_add(n, Ordering::AcqRel);
                        let pushed = tx.push_bulk(staging.drain(..));
                        if pushed < n {
                            bridge_task
                                .in_flight
                                .fetch_sub(n - pushed, Ordering::AcqRel);
                            bridge_task.cancel();
                            guard.completed_cleanly = true;
                            break;
                        }
                    }
                    bridge_task.stream_eof.store(true, Ordering::SeqCst);
                    let _ = schedule_drain_if_needed::<A>(&weak_task, &bridge_task, &consumer_task);
                    guard.completed_cleanly = true;
                    break;
                }
            }
        }
    });

    // Lock `task_handle` BEFORE checking `is_cancelled()` to eliminate the
    // TOCTOU race where a concurrent `cancel()` runs before `Some(detached)` is stored.
    let to_abort = {
        let mut slot = bridge.task_handle.lock().unwrap_or_else(|p| p.into_inner());
        if bridge.is_cancelled() {
            Some(detached)
        } else {
            *slot = Some(detached);
            None
        }
    };
    if let Some(d) = to_abort {
        d.abort();
    }

    let bridge_sub = Arc::clone(&bridge);
    let consumer_sub = Arc::clone(&consumer);
    StreamSubscription {
        cancel_fn: Arc::new(move || {
            bridge_sub.cancel();
            consumer_sub.clear();
        }),
        cancelled_flag,
    }
}

#[cfg(all(test, feature = "macros"))]
mod tests {
    use std::pin::Pin;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::task::{Context as TaskContext, Poll};
    use std::time::{Duration, Instant};

    use futures_core::Stream;
    use raf_macros::Protocol;

    use super::StreamSubscription;
    use crate::actor::{Actor, Context};
    use crate::config::ActorSystemConfig;
    use crate::request::anon_mail;
    use crate::runtime::ActorSystem;

    /// Fast synchronous-ready test stream tracking peak items pulled ahead of
    /// what the actor has actually processed!
    struct FastCountStream {
        next: usize,
        total: usize,
        pulled: Arc<AtomicUsize>,
        consumed: Arc<AtomicUsize>,
        max_lead: Arc<AtomicUsize>,
    }

    impl Stream for FastCountStream {
        type Item = usize;

        fn poll_next(
            mut self: Pin<&mut Self>,
            _cx: &mut TaskContext<'_>,
        ) -> Poll<Option<Self::Item>> {
            if self.next >= self.total {
                return Poll::Ready(None);
            }
            let val = self.next;
            self.next += 1;
            let pulled = self.pulled.fetch_add(1, Ordering::SeqCst) + 1;
            let consumed = self.consumed.load(Ordering::Acquire);
            let lead = pulled.saturating_sub(consumed);
            self.max_lead.fetch_max(lead, Ordering::SeqCst);
            Poll::Ready(Some(val))
        }
    }

    #[derive(Debug)]
    struct StartFastStream {
        total: usize,
        batch_credits: usize,
        pulled: Arc<AtomicUsize>,
        max_lead: Arc<AtomicUsize>,
    }

    #[derive(Debug)]
    struct StreamItemMsg(usize);

    #[derive(Debug)]
    struct StreamFinished;

    #[derive(Debug)]
    struct CancelSub;

    #[derive(Debug, Protocol)]
    #[protocol(name = "test.stream_consumer.proto", async)]
    enum StreamProto {
        Start(StartFastStream),
        Item(StreamItemMsg),
        Done(StreamFinished),
        Cancel(CancelSub),
    }

    struct SlowConsumerActor {
        delay_every_n: usize,
        consumed: Arc<AtomicUsize>,
        sum: Arc<AtomicUsize>,
        done: Arc<AtomicBool>,
        sub: Option<StreamSubscription>,
    }

    impl Actor for SlowConsumerActor {
        type Protocol = StreamProto;
    }

    impl StreamProtoHandler for SlowConsumerActor {
        async fn handle_start(&mut self, ctx: &mut Context<Self>, msg: StartFastStream) {
            let stream = FastCountStream {
                next: 0,
                total: msg.total,
                pulled: msg.pulled,
                consumed: Arc::clone(&self.consumed),
                max_lead: msg.max_lead,
            };
            let sub = ctx.consume_stream(
                stream,
                msg.batch_credits,
                |v| StreamProto::Item(StreamItemMsg(v)),
                || Some(StreamProto::Done(StreamFinished)),
            );
            self.sub = Some(sub);
        }

        async fn handle_item(&mut self, _ctx: &mut Context<Self>, msg: StreamItemMsg) {
            let c = self.consumed.fetch_add(1, Ordering::SeqCst) + 1;
            self.sum.fetch_add(msg.0, Ordering::Relaxed);
            if self.delay_every_n > 0 && c.is_multiple_of(self.delay_every_n) {
                tokio::task::yield_now().await;
            }
        }

        async fn handle_done(&mut self, _ctx: &mut Context<Self>, _msg: StreamFinished) {
            self.done.store(true, Ordering::Release);
        }

        async fn handle_cancel(&mut self, _ctx: &mut Context<Self>, _msg: CancelSub) {
            if let Some(sub) = self.sub.take() {
                sub.cancel();
            }
        }
    }

    #[tokio::test]
    async fn s44_consume_stream_enforces_strict_o_batch_credits_backpressure_on_tiny_mailbox() {
        let sys = ActorSystem::new(ActorSystemConfig::default()).unwrap();
        let consumed = Arc::new(AtomicUsize::new(0));
        let sum = Arc::new(AtomicUsize::new(0));
        let done = Arc::new(AtomicBool::new(false));
        let pulled = Arc::new(AtomicUsize::new(0));
        let max_lead = Arc::new(AtomicUsize::new(0));

        // Even with mailbox_capacity = 2, 100,000 items flow with ZERO drops and
        // strict `max_lead <= batch_credits`!
        let consumer = sys
            .spawner()
            .mailbox_capacity(2)
            .spawn_ready(SlowConsumerActor {
                delay_every_n: 32,
                consumed: Arc::clone(&consumed),
                sum: Arc::clone(&sum),
                done: Arc::clone(&done),
                sub: None,
            })
            .await
            .unwrap();

        const TOTAL: usize = 50_000;
        const CREDITS: usize = 16;
        anon_mail(StartFastStream {
            total: TOTAL,
            batch_credits: CREDITS,
            pulled: Arc::clone(&pulled),
            max_lead: Arc::clone(&max_lead),
        })
        .send(&consumer)
        .unwrap();

        let deadline = Instant::now() + Duration::from_secs(10);
        while !done.load(Ordering::Acquire) && Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert!(done.load(Ordering::Acquire), "on_done must fire after EOF");
        assert_eq!(consumed.load(Ordering::SeqCst), TOTAL);
        assert_eq!(pulled.load(Ordering::SeqCst), TOTAL);
        assert_eq!(sum.load(Ordering::Relaxed), TOTAL * (TOTAL - 1) / 2);
        assert!(
            max_lead.load(Ordering::SeqCst) <= CREDITS,
            "demand-driven puller must never pull more than batch_credits ({CREDITS}) ahead, saw {}",
            max_lead.load(Ordering::SeqCst)
        );

        drop(consumer);
        sys.shutdown().await.unwrap();
    }

    #[tokio::test]
    async fn s44_consume_stream_cancels_cleanly_on_subscription_cancel_and_actor_kill() {
        let sys = ActorSystem::new(ActorSystemConfig::default()).unwrap();

        // 1. Explicit `StreamSubscription::cancel()` stops an infinite stream immediately!
        let consumed1 = Arc::new(AtomicUsize::new(0));
        let done1 = Arc::new(AtomicBool::new(false));
        let pulled1 = Arc::new(AtomicUsize::new(0));
        let a1 = sys
            .spawn_ready(SlowConsumerActor {
                delay_every_n: 1,
                consumed: Arc::clone(&consumed1),
                sum: Arc::new(AtomicUsize::new(0)),
                done: Arc::clone(&done1),
                sub: None,
            })
            .await
            .unwrap();

        anon_mail(StartFastStream {
            total: usize::MAX,
            batch_credits: 8,
            pulled: Arc::clone(&pulled1),
            max_lead: Arc::new(AtomicUsize::new(0)),
        })
        .send(&a1)
        .unwrap();

        let deadline = Instant::now() + Duration::from_secs(2);
        while consumed1.load(Ordering::SeqCst) < 16 && Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
        anon_mail(CancelSub).send(&a1).unwrap();
        tokio::time::sleep(Duration::from_millis(25)).await;
        let pulled_after_cancel = pulled1.load(Ordering::SeqCst);
        tokio::time::sleep(Duration::from_millis(25)).await;
        assert_eq!(
            pulled1.load(Ordering::SeqCst),
            pulled_after_cancel,
            "cancelled stream must stop pulling immediately"
        );
        assert!(
            !done1.load(Ordering::Acquire),
            "on_done must NOT run after cancel()"
        );

        // 2. Killing the actor automatically cancels & aborts the stream puller task!
        let pulled2 = Arc::new(AtomicUsize::new(0));
        let a2 = sys
            .spawn_ready(SlowConsumerActor {
                delay_every_n: 1,
                consumed: Arc::new(AtomicUsize::new(0)),
                sum: Arc::new(AtomicUsize::new(0)),
                done: Arc::new(AtomicBool::new(false)),
                sub: None,
            })
            .await
            .unwrap();
        anon_mail(StartFastStream {
            total: usize::MAX,
            batch_credits: 8,
            pulled: Arc::clone(&pulled2),
            max_lead: Arc::new(AtomicUsize::new(0)),
        })
        .send(&a2)
        .unwrap();
        let deadline = Instant::now() + Duration::from_secs(2);
        while pulled2.load(Ordering::SeqCst) == 0 && Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
        a2.kill();
        let deadline = Instant::now() + Duration::from_secs(2);
        while sys.active_detached_count() > 0 && Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert_eq!(
            sys.active_detached_count(),
            0,
            "actor exit must cancel and reap detached stream puller task"
        );

        drop(a1);
        drop(a2);
        sys.shutdown().await.unwrap();
    }

    #[tokio::test]
    async fn act_b3_finish_or_rearm_clears_task_handle_on_natural_eof() {
        use std::sync::Mutex;
        use tokio::sync::Notify;

        use super::{ConsumerCell, StreamBridge, finish_or_rearm};
        use crate::lockfree::SpscRing;
        use crate::runtime::DetachedHandle;

        let sys = ActorSystem::new(ActorSystemConfig::default()).unwrap();
        let actor = sys
            .spawn_ready(SlowConsumerActor {
                delay_every_n: 0,
                consumed: Arc::new(AtomicUsize::new(0)),
                sum: Arc::new(AtomicUsize::new(0)),
                done: Arc::new(AtomicBool::new(false)),
                sub: None,
            })
            .await
            .unwrap();

        let (_tx, rx) = SpscRing::<StreamProto>::channel(4);
        let consumer = ConsumerCell::new(rx);
        let dummy_join = tokio::spawn(async {});
        let dummy_handle = DetachedHandle::new(dummy_join.abort_handle());
        let _ = dummy_join.await;

        let bridge = Arc::new(StreamBridge::<StreamProto> {
            batch_credits: 4,
            in_flight: AtomicUsize::new(0),
            drain_scheduled: AtomicBool::new(true),
            stream_eof: AtomicBool::new(true),
            cancelled: Arc::new(AtomicBool::new(false)),
            producer_wake: Notify::new(),
            task_handle: Mutex::new(Some(dummy_handle)),
            term_attachment: Mutex::new(None),
            on_done: Mutex::new(None),
            keepalive: Mutex::new(None),
        });

        assert!(
            bridge.task_handle.lock().unwrap().is_some(),
            "precondition: task_handle must be present before EOF completion"
        );
        let mut ctx = Context::<SlowConsumerActor>::__new_test_context();
        finish_or_rearm::<SlowConsumerActor>(&mut ctx, &actor.downgrade(), &bridge, &consumer);
        assert!(
            bridge.task_handle.lock().unwrap().is_none(),
            "finish_or_rearm must clear task_handle on natural EOF so retained subscriptions do not pin finished handles"
        );

        drop(actor);
        sys.shutdown().await.unwrap();
    }
}
