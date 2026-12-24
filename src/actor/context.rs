#![allow(unsafe_code)]
//! Audited unsafe hot-path: shared-borrow [`Context<A>`] for event-based actors.
//!
//! All messaging, spawning, monitoring, and scheduling methods take `&self` so
//! multiple concurrent requests inside an `async fn handle_*` can fan out with
//! `tokio::join!` without `&mut Context<A>` borrowing conflicts.

use std::any::Any;
use std::cell::{Cell, RefCell, UnsafeCell};
use std::collections::{HashSet, VecDeque};
use std::future::Future;
use std::marker::PhantomData;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::task::{Context as TaskContext, Poll};
use std::time::{Duration, Instant};

use crate::actor::cell::spawn_event_actor_hooked;
use crate::actor::lifecycle::{
    allocate_node_monitor_id, demonitor_local_actor, link_local_actors, monitor_local_actor,
    unlink_local_actors,
};
use crate::actor::{Actor, ActorRef, HandlerDispatch, WeakActorRef};
use crate::blocking::BlockingActor;
use crate::config::{BlockingOptions, SpawnOptions};
use crate::error::{ActorError, ExitReason, RequestError, SendError};
use crate::id::{ActorAddr, MonitorId, NodeId, NodeMonitorId};
use crate::mailbox::{ControlSignal, Envelope, MessageOrigin, Priority, ResponseEnvelope};
use crate::protocol::{Payload, Protocol};
use crate::request::pending::{PendingTable, PollSlotOutcome, QuotaClass, SystemPendingQuota};
use crate::request::{MailBuilder, MessageId};
use crate::runtime::clock::RepeatingCancelState;
use crate::runtime::control_block::{LocalStrongKeepalive, LocalWeakRef};
use crate::runtime::{ActorSystem, DetachedHandle, Scheduled, TaskFailed};

// ── Audited Unsafe Hot-Path #3: Single-Task Zero-Oneshot Requester Cell ──────

struct SpinUnlockGuard<'a>(&'a AtomicBool);

impl Drop for SpinUnlockGuard<'_> {
    #[inline]
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

/// Single-task-optimized, thread-sound cell wrapping [`PendingTable`] inside
/// [`Context<A>`] (audited `unsafe` hot-path #3).
///
/// In normal single-task `ActorTask` execution, `locked` is uncontended (L1
/// cache hit) while guaranteeing strict exclusive access to `inner` even if
/// safe caller code moves sibling `RequestFuture<'c, R>` values across
/// `std::thread::scope` threads. All `Waker::wake`, `Scheduled::cancel`, and
/// `LocalStrongKeepalive` drops run strictly outside the guard, making
/// re-entrancy and deadlocks structurally impossible.
pub(crate) struct LocalRequesterCell {
    local_node: NodeId,
    locked: AtomicBool,
    inner: UnsafeCell<PendingTable>,
}

// SAFETY: Every access to `self.inner` is serialized through `self.locked`
// with `Acquire`/`Release` ordering, and `PendingTable` is `Send`.
unsafe impl Sync for LocalRequesterCell {}
// SAFETY: `PendingTable` is `Send` and `AtomicBool` is `Send`.
unsafe impl Send for LocalRequesterCell {}

impl LocalRequesterCell {
    pub(crate) fn new(
        local_node: NodeId,
        user_limit: usize,
        system_quota: Arc<SystemPendingQuota>,
    ) -> Self {
        Self {
            local_node,
            locked: AtomicBool::new(false),
            inner: UnsafeCell::new(PendingTable::new(user_limit, system_quota)),
        }
    }

    #[inline]
    fn with_mut<R>(&self, f: impl FnOnce(&mut PendingTable) -> R) -> R {
        if self
            .locked
            .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            // TTAS (test-and-test-and-set) avoids MESI Exclusive bounce storms
            // while waiting on contention.
            loop {
                while self.locked.load(Ordering::Relaxed) {
                    std::hint::spin_loop();
                }
                if self
                    .locked
                    .compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
                    .is_ok()
                {
                    break;
                }
            }
        }
        let _guard = SpinUnlockGuard(&self.locked);
        // SAFETY: `self.locked` was acquired with `Acquire` ordering and is
        // released by `_guard` on exit/unwind; no helper invokes user code,
        // `Waker::wake`, user `R::drop`, `Waker::drop`, or keepalive drops
        // while inside `f`, guaranteeing exclusive, non-reentrant mutable
        // access to `PendingTable`.
        let table = unsafe { &mut *self.inner.get() };
        f(table)
    }

    #[inline]
    #[cfg_attr(feature = "remote", allow(dead_code))]
    pub(crate) fn allocate(
        &self,
        class: QuotaClass,
        expected_peer: Option<NodeId>,
        keepalive: Option<LocalStrongKeepalive>,
    ) -> Result<MessageId, RequestError> {
        match self.with_mut(|t| t.allocate(class, expected_peer, keepalive)) {
            Ok(id) => Ok(id),
            Err((err, dropped_keepalive)) => {
                // Drop keepalive strictly outside spinlock.
                drop(dropped_keepalive);
                Err(err)
            }
        }
    }

    #[cfg(feature = "remote")]
    #[inline]
    pub(crate) fn allocate_with_nonce(
        &self,
        class: QuotaClass,
        expected_peer: Option<NodeId>,
        expected_peer_nonce: Option<crate::id::InstanceNonce>,
        keepalive: Option<LocalStrongKeepalive>,
    ) -> Result<MessageId, RequestError> {
        match self.with_mut(|t| {
            t.allocate_with_nonce(class, expected_peer, expected_peer_nonce, keepalive)
        }) {
            Ok(id) => Ok(id),
            Err((err, dropped_keepalive)) => {
                drop(dropped_keepalive);
                Err(err)
            }
        }
    }

    #[inline]
    pub(crate) fn attach_timeout(&self, id: MessageId, timeout: Scheduled) {
        if let Some(to_cancel) = self.with_mut(|t| t.attach_timeout(id, timeout)) {
            // Cancel strictly outside the spinlock (may lock TimerSlot mutex and
            // drop arbitrary captured resources).
            to_cancel.cancel();
        }
    }

    #[inline]
    pub(crate) fn attach_delivery_timer(&self, id: MessageId, timer: Scheduled) {
        if let Some(to_cancel) = self.with_mut(|t| t.attach_delivery_timer(id, timer)) {
            // Cancel strictly outside the spinlock (delivery closure owns user payload
            // `P`, `ActorRef`, and `RawReplyRoute`).
            to_cancel.cancel();
        }
    }

    #[inline]
    pub(crate) fn enable_ready_queue(&self) {
        self.with_mut(PendingTable::enable_ready_queue);
    }

    #[inline]
    pub(crate) fn take_next_ready_id(&self) -> Option<MessageId> {
        self.with_mut(PendingTable::take_next_ready_id)
    }

    #[inline]
    pub(crate) fn push_back_unmatched_ready_ids(&self, ids: Vec<MessageId>) {
        if !ids.is_empty() {
            self.with_mut(|t| t.push_back_unmatched_ready_ids(ids));
        }
    }

    #[inline]
    pub(crate) fn try_reserve_external_user_slot(&self) -> Result<(), RequestError> {
        self.with_mut(PendingTable::try_reserve_external_user_slot)
    }

    #[inline]
    pub(crate) fn release_external_user_slot(&self) {
        self.with_mut(PendingTable::release_external_user_slot);
    }

    /// Delivers a local, timeout, or remote [`ResponseEnvelope`] into the
    /// `PendingTable` and wakes any awaiting `RequestFuture` strictly outside
    /// the guard.
    ///
    /// For any inbound remote response (`sender.node_id != local_node`), strictly
    /// enforces `(MessageId, PeerNodeId)` validation before completing the slot!
    #[inline]
    pub(crate) fn deliver_response(&self, resp: ResponseEnvelope) {
        let inbound_remote_peer = resp
            .sender
            .map(|a| a.node_id)
            .filter(|&nid| nid != self.local_node);
        let outcome = self.with_mut(|t| {
            t.complete_with_nonce(
                resp.message_id,
                inbound_remote_peer,
                #[cfg(feature = "remote")]
                resp.source_nonce,
                resp.outcome,
            )
        });
        drop(outcome._released);
        if let Some(waker) = outcome.waker {
            waker.wake();
        }
    }

    /// Inline delivery called from `poll_with_3way_dispatch` immediately before
    /// polling the suspended handler future with `current_waker`. Skips
    /// `waker.wake()` when `waker.will_wake(current_waker)` to eliminate a
    /// redundant Tokio task self-reschedule on every async RPC reply, while
    /// still waking distinct sub-executor wakers (e.g. `FuturesUnordered`).
    #[inline]
    pub(crate) fn deliver_response_inline(
        &self,
        resp: ResponseEnvelope,
        current_waker: &std::task::Waker,
    ) {
        let inbound_remote_peer = resp
            .sender
            .map(|a| a.node_id)
            .filter(|&nid| nid != self.local_node);
        let outcome = self.with_mut(|t| {
            t.complete_with_nonce(
                resp.message_id,
                inbound_remote_peer,
                #[cfg(feature = "remote")]
                resp.source_nonce,
                resp.outcome,
            )
        });
        drop(outcome._released);
        if let Some(waker) = outcome.waker
            && !waker.will_wake(current_waker)
        {
            waker.wake();
        }
    }

    /// Collects all uncompleted pending `MessageId`s awaiting a reply from `peer`,
    /// optionally scoped to `old_nonce` (`R2-BUG-02`).
    #[cfg(feature = "remote")]
    #[inline]
    pub(crate) fn pending_ids_for_peer_incarnation(
        &self,
        peer: NodeId,
        old_nonce: Option<crate::id::InstanceNonce>,
    ) -> Vec<MessageId> {
        self.with_mut(|t| t.pending_ids_for_peer_incarnation(peer, old_nonce))
    }

    /// Collects all uncompleted pending `MessageId`s across all targets.
    #[inline]
    pub(crate) fn all_pending_ids(&self) -> Vec<MessageId> {
        self.with_mut(|t| t.all_pending_ids())
    }

    /// Delivers an inbound remote response frame after strictly verifying
    /// `(MessageId, PeerNodeId)` against the in-flight slot.
    #[allow(dead_code)]
    #[inline]
    pub(crate) fn deliver_remote_response(
        &self,
        id: MessageId,
        peer: NodeId,
        result: Result<Box<dyn Any + Send>, RequestError>,
    ) {
        let outcome = self.with_mut(|t| t.complete(id, Some(peer), result));
        drop(outcome._released);
        if let Some(waker) = outcome.waker {
            waker.wake();
        }
    }

    /// Harvests an already-completed slot without touching `Waker` (`R4-PERF-03`).
    #[inline]
    pub(crate) fn try_take_ready_slot(
        &self,
        id: MessageId,
    ) -> Option<Result<Box<dyn Any + Send>, RequestError>> {
        let res = self.with_mut(|t| t.try_take_ready_slot(id))?;
        match res {
            PollSlotOutcome::Ready { outcome, _released } => {
                drop(_released);
                Some(outcome)
            }
            PollSlotOutcome::Cancelled => Some(Err(RequestError::SystemShutdown)),
            PollSlotOutcome::Pending { .. } => None,
        }
    }

    /// Harvests a ready slot whose `id` was already popped via [`Self::take_next_ready_id`] (`GLM-PERF-08`).
    #[inline]
    pub(crate) fn poll_popped_ready_slot(
        &self,
        id: MessageId,
        cx: &mut TaskContext<'_>,
    ) -> Poll<Result<Box<dyn Any + Send>, RequestError>> {
        let res = self.with_mut(|t| t.poll_popped_ready_slot(id, cx));
        match res {
            PollSlotOutcome::Pending { _replaced_waker } => {
                drop(_replaced_waker);
                Poll::Pending
            }
            PollSlotOutcome::Ready { outcome, _released } => {
                drop(_released);
                Poll::Ready(outcome)
            }
            PollSlotOutcome::Cancelled => Poll::Ready(Err(RequestError::SystemShutdown)),
        }
    }

    /// Polls a pending request slot from `RequestFuture::poll`.
    #[inline]
    pub(crate) fn poll_slot(
        &self,
        id: MessageId,
        cx: &mut TaskContext<'_>,
    ) -> Poll<Result<Box<dyn Any + Send>, RequestError>> {
        let res = self.with_mut(|t| t.poll_slot(id, cx));
        match res {
            PollSlotOutcome::Pending { _replaced_waker } => {
                drop(_replaced_waker);
                Poll::Pending
            }
            PollSlotOutcome::Ready { outcome, _released } => {
                drop(_released);
                Poll::Ready(outcome)
            }
            PollSlotOutcome::Cancelled => Poll::Ready(Err(RequestError::SystemShutdown)),
        }
    }

    /// Cancels a pending slot immediately (called on `RequestFuture::drop` or
    /// immediate send bounce), dropping timers and keepalives outside the guard.
    #[inline]
    pub(crate) fn cancel(&self, id: MessageId) {
        let released = self.with_mut(|t| t.cancel(id));
        drop(released);
    }

    /// Cancels every remaining pending request (called in `ActorTask` exit step 2).
    pub(crate) fn cancel_all_pending(&self) {
        let released = self.with_mut(PendingTable::clear_all);
        drop(released);
    }

    /// Returns the number of currently active user-class pending requests on
    /// this endpoint.
    #[inline]
    pub(crate) fn active_user_requests(&self) -> usize {
        self.with_mut(|t| t.active_user_requests())
    }
}

pub(crate) type ActorActionFn<A> = Box<dyn FnOnce(&mut A, &mut Context<A>) + Send>;

/// Type-erased deferred actor closure pushed into the actor's mailbox by
/// `Context::run_delayed` and `Context::run_delayed_weak`.
pub(crate) struct ActorAction<A: Actor>(pub(crate) ActorActionFn<A>);

/// Reference-retention mode for [`Context::set_idle_timeout`].
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum IdleRefMode {
    /// Does **not** prevent `Unreachable` garbage collection (recommended default).
    Weak,
    /// Keeps the actor alive until the idle callback fires (with [`IdleRepeat::Once`])
    /// or [`Context::clear_idle_timeout`] is called.
    Strong,
}

/// Repetition mode for [`Context::set_idle_timeout`].
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum IdleRepeat {
    /// Fires once after the actor remains idle for `timeout`, then clears itself.
    Once,
    /// Re-arms automatically after each idle callback unless cleared or the actor quits.
    Repeat,
}

type IdleCallbackFn<A> = Box<dyn FnMut(&mut A, &mut Context<A>) + Send + 'static>;

struct IdleState<A: Actor> {
    generation: u64,
    timeout: Duration,
    ref_mode: IdleRefMode,
    repeat: IdleRepeat,
    last_activity: Instant,
    timer: Option<Scheduled>,
    callback: Option<IdleCallbackFn<A>>,
}

struct LiveBinding<P: Protocol> {
    addr: ActorAddr,
    self_weak: LocalWeakRef<P>,
    self_header: crate::runtime::control_block::LocalWeakHeader,
    system: ActorSystem,
}

impl<P: Protocol> Clone for LiveBinding<P> {
    #[inline]
    fn clone(&self) -> Self {
        Self {
            addr: self.addr,
            self_weak: self.self_weak.clone(),
            self_header: self.self_header.clone(),
            system: self.system.internal_view(),
        }
    }
}

pub(crate) struct StreamBatch<P: Protocol> {
    pub(crate) cancelled: Arc<AtomicBool>,
    pub(crate) items: VecDeque<P>,
    pub(crate) on_batch_done: Option<Envelope<P>>,
}

struct UnstashedFront<P: Protocol> {
    /// Envelopes unstashed during the CURRENT handler turn; flushed onto the
    /// front of `stashed_{high,normal}` in FIFO order on the next pop so BOTH:
    /// - repeated `unstash_one()` / mixed `unstash_all()` within a single turn
    ///   preserve strict FIFO order (`V02-M04`), AND
    /// - re-stashed envelopes unstashed in a LATER turn prepend strictly ahead
    ///   of envelopes left over from an earlier turn!
    staging_high: Vec<Envelope<P>>,
    staging_normal: Vec<Envelope<P>>,
    stashed_high: VecDeque<Envelope<P>>,
    stashed_normal: VecDeque<Envelope<P>>,
    prefetched_normal: VecDeque<(Envelope<P>, bool)>,
    stream_batches: VecDeque<StreamBatch<P>>,
}

impl<P: Protocol> UnstashedFront<P> {
    fn new() -> Self {
        Self {
            staging_high: Vec::new(),
            staging_normal: Vec::new(),
            stashed_high: VecDeque::new(),
            stashed_normal: VecDeque::new(),
            prefetched_normal: VecDeque::new(),
            stream_batches: VecDeque::new(),
        }
    }

    #[inline]
    fn is_empty(&self) -> bool {
        self.staging_high.is_empty()
            && self.staging_normal.is_empty()
            && self.stashed_high.is_empty()
            && self.stashed_normal.is_empty()
            && self.prefetched_normal.is_empty()
            && self.stream_batches.is_empty()
    }

    #[inline]
    fn push_stashed_back(&mut self, env: Envelope<P>) {
        if env.priority.is_high() {
            self.staging_high.push(env);
        } else {
            self.staging_normal.push(env);
        }
    }

    #[inline]
    fn flush_staging_high(&mut self) {
        if !self.staging_high.is_empty() {
            for env in self.staging_high.drain(..).rev() {
                self.stashed_high.push_front(env);
            }
        }
    }

    #[inline]
    fn flush_staging_normal(&mut self) {
        if !self.staging_normal.is_empty() {
            for env in self.staging_normal.drain(..).rev() {
                self.stashed_normal.push_front(env);
            }
        }
    }

    #[inline]
    fn push_stream_batch(&mut self, batch: StreamBatch<P>) {
        if !batch.items.is_empty() || batch.on_batch_done.is_some() {
            self.stream_batches.push_back(batch);
        }
    }

    fn pop_stream_next(&mut self) -> Option<Envelope<P>> {
        while let Some(batch) = self.stream_batches.front_mut() {
            if batch.cancelled.load(Ordering::Acquire) {
                self.stream_batches.pop_front();
                continue;
            }
            if let Some(msg) = batch.items.pop_front() {
                return Some(Envelope::one_way(
                    None,
                    Priority::Normal,
                    MessageOrigin::Direct,
                    Payload::Owned(msg),
                ));
            }
            let done = batch.on_batch_done.take();
            self.stream_batches.pop_front();
            if done.is_some() {
                return done;
            }
        }
        None
    }
}

pub(crate) struct InitTransfer<A: Actor> {
    adopted: bool,
    quit: Option<ExitReason>,
    idle_generation: u64,
    idle_state: Option<Box<IdleState<A>>>,
    unstashed_front: Option<Box<UnstashedFront<A::Protocol>>>,
    node_monitors: Option<HashSet<NodeMonitorId>>,
    intervals: Option<Vec<Weak<RepeatingCancelState>>>,
}

/// Execution context passed to event-based [`Actor`] lifecycle hooks and
/// protocol message handlers.
///
/// All messaging (`mail`), spawning (`spawn`), monitoring (`monitor` / `watch`),
/// linking (`link`), timers (`run_delayed`, `run_interval`, `set_idle_timeout`),
/// and stream ingestion (`consume_stream`) methods take `&self` so async
/// handlers can fan out concurrent requests with `tokio::join!`.
///
/// # Example
///
/// ```rust
/// # #[cfg(feature = "macros")]
/// # fn main() {
/// use std::time::Duration;
/// use raf::prelude::*;
///
/// #[derive(Clone, Debug)]
/// struct Double(i32);
///
/// #[derive(Protocol, Clone, Debug)]
/// #[protocol(name = "doc.context.math")]
/// enum MathProto {
///     #[request(reply = i32)]
///     Double(Double),
///     Stop,
/// }
///
/// struct MathActor;
/// impl Actor for MathActor { type Protocol = MathProto; }
/// impl MathProtoHandler for MathActor {
///     fn handle_double(&mut self, _ctx: &mut Context<Self>, msg: Double) -> i32 {
///         msg.0 * 2
///     }
///     fn handle_stop(&mut self, ctx: &mut Context<Self>) {
///         ctx.quit(ExitReason::Normal);
///     }
/// }
///
/// let sys = ActorSystem::new(ActorSystemConfig::default()).unwrap();
/// sys.block_on(async {
///     let actor = sys.spawn_ready(MathActor).await.unwrap();
///     let client = sys.async_client();
///     let v = client.mail(Double(21)).request(&actor, Duration::from_secs(5)).await.unwrap();
///     assert_eq!(v, 42);
///     client.mail(MathProto::Stop).send(&actor).unwrap();
/// });
/// sys.shutdown_blocking().unwrap();
/// # }
/// # #[cfg(not(feature = "macros"))]
/// # fn main() {}
/// ```
pub struct Context<A: Actor> {
    binding: Option<LiveBinding<A::Protocol>>,
    current_sender: Cell<Option<ActorAddr>>,
    current_broadcaster: Cell<Option<ActorAddr>>,
    current_priority: Cell<Priority>,
    has_current_broadcast: Cell<bool>,
    current_broadcast: RefCell<Option<Arc<A::Protocol>>>,
    has_unstashed: Cell<bool>,
    unstashed_front: RefCell<Option<Box<UnstashedFront<A::Protocol>>>>,
    idle_active: Cell<bool>,
    idle_generation: Cell<u64>,
    idle_state: RefCell<Option<Box<IdleState<A>>>>,
    node_monitors: RefCell<Option<HashSet<NodeMonitorId>>>,
    intervals: RefCell<Option<Vec<Weak<RepeatingCancelState>>>>,
    pending_quit: Cell<Option<ExitReason>>,
    /// Present only on the temporary `Context<A>` view passed into `spawn_with` /
    /// `spawn_ready_with` async initialization closures. Shares `LiveBinding`
    /// with the main actor context while relaying `quit()`, `idle_state`,
    /// `unstashed_front`, `node_monitors`, and `intervals` back to `ActorTask`
    /// and suppressing premature `cleanup_node_monitors()` on drop.
    init_transfer: Option<Arc<Mutex<InitTransfer<A>>>>,
    _actor: PhantomData<fn() -> A>,
}

// SAFETY: `Context<A>` is exclusively owned by a single Tokio actor task
// alongside its `HostAnchor<A::Protocol, A>`, and never shared concurrently
// across threads. Implementing `Send` (while remaining `!Sync` due to `Cell`)
// lets native AFIT async handler futures holding `&mut Context<A>` migrate
// cleanly across Tokio worker threads.
unsafe impl<A: Actor> Send for Context<A> {}

impl<A: Actor> Context<A> {
    /// Creates a live `Context<A>` bound to an active `ActorTask` with zero
    /// upfront heap allocations (requesters, node monitors, intervals, idle
    /// timers, and stash fronts are all lazily allocated on first use).
    #[inline]
    pub(crate) fn new_live(self_weak: LocalWeakRef<A::Protocol>, system: ActorSystem) -> Self {
        let addr = self_weak.addr();
        let self_header = self_weak.weak_header();
        Self {
            binding: Some(LiveBinding {
                addr,
                self_weak,
                self_header,
                system,
            }),
            current_sender: Cell::new(None),
            current_broadcaster: Cell::new(None),
            current_priority: Cell::new(Priority::Normal),
            has_current_broadcast: Cell::new(false),
            current_broadcast: RefCell::new(None),
            has_unstashed: Cell::new(false),
            unstashed_front: RefCell::new(None),
            idle_active: Cell::new(false),
            idle_generation: Cell::new(0),
            idle_state: RefCell::new(None),
            node_monitors: RefCell::new(None),
            intervals: RefCell::new(None),
            pending_quit: Cell::new(None),
            init_transfer: None,
            _actor: PhantomData,
        }
    }

    /// Creates an owned initialization-phase view of this `Context<A>` for
    /// `spawn_with` / `spawn_ready_with` async construction closures.
    ///
    /// Shares the exact same `LiveBinding` (`addr`, `self_weak`, `self_header`,
    /// `system`) and transfers any configured `set_idle_timeout`,
    /// `unstashed_front`, `node_monitors`, `intervals`, or `quit()` state back
    /// into the main `Context<A>` upon completion, failure, or panic.
    pub(crate) fn spawn_init_view(&self) -> (Self, Arc<Mutex<InitTransfer<A>>>) {
        let transfer = Arc::new(Mutex::new(InitTransfer {
            adopted: false,
            quit: None,
            idle_generation: self.idle_generation.get(),
            idle_state: None,
            unstashed_front: None,
            node_monitors: None,
            intervals: None,
        }));
        let view = Self {
            binding: self.binding.clone(),
            current_sender: Cell::new(None),
            current_broadcaster: Cell::new(None),
            current_priority: Cell::new(Priority::Normal),
            has_current_broadcast: Cell::new(false),
            current_broadcast: RefCell::new(None),
            has_unstashed: Cell::new(false),
            unstashed_front: RefCell::new(None),
            idle_active: Cell::new(false),
            idle_generation: Cell::new(self.idle_generation.get()),
            idle_state: RefCell::new(None),
            node_monitors: RefCell::new(None),
            intervals: RefCell::new(None),
            pending_quit: Cell::new(None),
            init_transfer: Some(Arc::clone(&transfer)),
            _actor: PhantomData,
        };
        (view, transfer)
    }

    /// Adopts `idle_state`, `idle_generation`, `unstashed_front`, `node_monitors`,
    /// and `intervals` produced inside a `spawn_with` / `spawn_ready_with`
    /// initialization closure, and returns any `quit()` reason requested during
    /// initialization.
    pub(crate) fn adopt_init_transfer(
        &self,
        transfer: &Mutex<InitTransfer<A>>,
    ) -> Option<ExitReason> {
        let mut guard = transfer.lock().unwrap_or_else(|p| p.into_inner());
        guard.adopted = true;
        self.idle_generation
            .set(self.idle_generation.get().max(guard.idle_generation));
        if let Some(idle) = guard.idle_state.take() {
            let old = self.idle_state.borrow_mut().replace(idle);
            if let Some(mut prev) = old
                && let Some(t) = prev.timer.take()
            {
                t.cancel();
            }
            self.idle_active.set(true);
        }
        if let Some(front) = guard.unstashed_front.take()
            && !front.is_empty()
        {
            *self.unstashed_front.borrow_mut() = Some(front);
            self.has_unstashed.set(true);
        }
        if let Some(nm) = guard.node_monitors.take()
            && !nm.is_empty()
        {
            *self.node_monitors.borrow_mut() = Some(nm);
        }
        if let Some(iv) = guard.intervals.take()
            && !iv.is_empty()
        {
            *self.intervals.borrow_mut() = Some(iv);
        }
        guard.quit.take()
    }

    /// Creates a minimal standalone context for macro/unit tests without an `ActorSystem`.
    #[doc(hidden)]
    pub fn __new_test_context() -> Self {
        Self {
            binding: None,
            current_sender: Cell::new(None),
            current_broadcaster: Cell::new(None),
            current_priority: Cell::new(Priority::Normal),
            has_current_broadcast: Cell::new(false),
            current_broadcast: RefCell::new(None),
            has_unstashed: Cell::new(false),
            unstashed_front: RefCell::new(None),
            idle_active: Cell::new(false),
            idle_generation: Cell::new(0),
            idle_state: RefCell::new(None),
            node_monitors: RefCell::new(None),
            intervals: RefCell::new(None),
            pending_quit: Cell::new(None),
            init_transfer: None,
            _actor: PhantomData,
        }
    }

    #[inline]
    fn live(&self) -> &LiveBinding<A::Protocol> {
        self.binding
            .as_ref()
            .expect("Context method requires a live ActorSystem-managed ActorTask")
    }

    /// Returns this actor's 16-byte global [`ActorAddr`].
    #[inline]
    pub fn self_addr(&self) -> ActorAddr {
        self.binding.as_ref().map_or(ActorAddr::INVALID, |b| b.addr)
    }

    /// Returns a strong [`ActorRef`] pointing to this actor.
    ///
    /// If invoked inside `on_exit` (after `CLOSED_BIT` is set), the returned
    /// handle points to the already-closed actor without resurrecting
    /// `WeakActorRef::upgrade()`.
    #[inline]
    pub fn self_ref(&self) -> ActorRef<A::Protocol> {
        ActorRef::from_local(self.live().self_weak.self_ref_from_host())
    }

    /// Returns a non-owning [`WeakActorRef`] pointing to this actor.
    #[inline]
    pub fn self_weak(&self) -> WeakActorRef<A::Protocol> {
        WeakActorRef::from_local(self.live().self_weak.clone())
    }

    /// Returns a reference to the owning [`ActorSystem`].
    #[inline]
    pub fn system(&self) -> &ActorSystem {
        &self.live().system
    }

    /// Returns the logical sender address of the message currently being handled,
    /// or `None` for anonymous messages (`anon_mail`) and lifecycle hooks.
    #[inline]
    pub fn sender(&self) -> Option<ActorAddr> {
        self.current_sender.get()
    }

    /// Returns the broadcaster address if the current message arrived via
    /// `BroadcastActor` or `Multicaster::push_from`, otherwise `None`.
    #[inline]
    pub fn broadcaster(&self) -> Option<ActorAddr> {
        self.current_broadcaster.get()
    }

    /// Returns the number of currently active in-flight user pending requests
    /// on this actor's `PendingTable`.
    #[inline]
    pub fn active_pending_requests(&self) -> usize {
        self.binding
            .as_ref()
            .and_then(|b| b.self_header.requester())
            .map_or(0, LocalRequesterCell::active_user_requests)
    }

    /// Begins constructing an outgoing message attributed to this actor (`sender = Some(self_addr)`).
    #[inline]
    pub fn mail<'c, M>(&'c self, msg: M) -> MailBuilder<'c, M> {
        match &self.binding {
            Some(b) => MailBuilder::new_actor(b.addr, &b.system, &b.self_header, msg),
            None => MailBuilder::new(None, None, msg),
        }
    }

    /// Registers a one-way ordered `monitor` on `who` (`Priority::Normal`).
    ///
    /// Default ordered semantics guarantee that prior messages sent by `who`
    /// arrive before [`Actor::on_watched_down`]. If `who` has already exited,
    /// `Down` is delivered immediately.
    #[inline]
    pub fn monitor<P: Protocol>(&self, who: &ActorRef<P>) -> MonitorId {
        monitor_local_actor(&self.live().self_header, who, Priority::Normal)
    }

    /// Synonym for [`Self::monitor`].
    #[inline(always)]
    pub fn watch<P: Protocol>(&self, who: &ActorRef<P>) -> MonitorId {
        self.monitor(who)
    }

    /// Registers a `Priority::High` monitor on `who` whose `Down` notification
    /// preempts queued `Normal` messages in this actor's mailbox.
    #[inline]
    pub fn monitor_urgent<P: Protocol>(&self, who: &ActorRef<P>) -> MonitorId {
        monitor_local_actor(&self.live().self_header, who, Priority::High)
    }

    /// Synonym for [`Self::monitor_urgent`].
    #[inline(always)]
    pub fn watch_urgent<P: Protocol>(&self, who: &ActorRef<P>) -> MonitorId {
        self.monitor_urgent(who)
    }

    /// Cancels a single `monitor` subscription identified by `id`.
    #[inline]
    pub fn demonitor(&self, id: MonitorId) {
        demonitor_local_actor(&self.live().self_header, id);
    }

    /// Synonym for [`Self::demonitor`].
    #[inline(always)]
    pub fn unwatch(&self, id: MonitorId) {
        self.demonitor(id);
    }

    /// Establishes a symmetric, idempotent bidirectional `link` between this
    /// actor and `who`.
    ///
    /// Uses weak references on both sides (never prevents `Unreachable` GC). If
    /// `who` has already terminated, immediately delivers `Exit` to this actor.
    #[inline]
    pub fn link<P: Protocol>(&self, who: &ActorRef<P>) {
        link_local_actors(&self.live().self_header, who);
    }

    /// Symmetrically removes any active `link` with `who`. Does not affect
    /// existing `monitor` subscriptions.
    #[inline]
    pub fn unlink<P: Protocol>(&self, who: &ActorRef<P>) {
        unlink_local_actors(&self.live().self_header, who);
    }

    /// Registers a node disconnect monitor on `node_id`.
    ///
    /// When the connection to `node_id` disconnects (or immediately if `node_id`
    /// is neither connected nor connecting, excluding this local node),
    /// [`Actor::on_node_down`] is invoked via the high-priority control channel.
    pub fn monitor_node(&self, node_id: NodeId) -> NodeMonitorId {
        let id = allocate_node_monitor_id();
        let b = self.live();
        if node_id == b.system.node_id() || b.self_header.is_closed() {
            return id;
        }
        self.node_monitors
            .borrow_mut()
            .get_or_insert_with(HashSet::new)
            .insert(id);
        let weak_hdr = b.self_weak.weak_header();
        b.system.register_node_monitor(
            id,
            node_id,
            Box::new(move |nd| {
                weak_hdr.push_control(ControlSignal::NodeDown(id, nd));
            }),
        );
        id
    }

    /// Synonym for [`Self::monitor_node`].
    #[inline(always)]
    pub fn watch_node(&self, node_id: NodeId) -> NodeMonitorId {
        self.monitor_node(node_id)
    }

    /// Cancels a previously registered node disconnect monitor and suppresses
    /// any already-queued [`NodeDown`](crate::actor::NodeDown) for `id` (`WL-B5`).
    pub fn demonitor_node(&self, id: NodeMonitorId) {
        let b = self.live();
        if let Some(ref mut nm) = *self.node_monitors.borrow_mut() {
            nm.remove(&id);
        }
        b.system.demonitor_node(id);
    }

    /// Synonym for [`Self::demonitor_node`].
    #[inline(always)]
    pub fn unwatch_node(&self, id: NodeMonitorId) {
        self.demonitor_node(id);
    }

    /// Consumes an active node monitor registration when popping
    /// `ControlSignal::NodeDown(id, _)`. Returns `false` if `demonitor_node` /
    /// `unwatch_node` already cancelled `id` (`WL-B5`).
    #[inline]
    pub(crate) fn accept_node_down(&self, id: NodeMonitorId) -> bool {
        self.node_monitors
            .borrow_mut()
            .as_mut()
            .is_some_and(|nm| nm.remove(&id))
    }

    pub(crate) fn cleanup_node_monitors(&self) {
        if let Some(b) = &self.binding
            && let Some(nm) = self.node_monitors.borrow_mut().take()
        {
            for id in nm {
                b.system.demonitor_node(id);
            }
        }
    }

    /// Requests voluntary termination with `reason` at the next message boundary
    /// (after the current handler or hook finishes).
    ///
    /// First `quit` reason wins until exit executes.
    #[inline]
    pub fn quit(&self, reason: ExitReason) {
        if let Some(prev) = self.pending_quit.take() {
            self.pending_quit.set(Some(prev));
        } else {
            if let Some(slot) = &self.init_transfer {
                let mut guard = slot.lock().unwrap_or_else(|p| p.into_inner());
                if guard.quit.is_none() {
                    guard.quit = Some(reason.clone());
                }
            }
            self.pending_quit.set(Some(reason));
        }
    }

    /// Idempotently sends a preemptive `Kill` signal to `who`.
    #[inline]
    pub fn kill<P: Protocol>(&self, who: &ActorRef<P>) {
        who.kill();
    }

    /// Returns a zero-allocation stack [`Spawner`](crate::Spawner) builder bound
    /// to this actor's [`ActorSystem`] for configuring and spawning child actors.
    #[inline]
    pub fn spawner(&self) -> crate::runtime::Spawner<'_> {
        self.system().spawner()
    }

    /// Spawns a child event-based actor on the same [`ActorSystem`].
    #[inline]
    pub fn spawn<C>(&self, actor: C) -> Result<ActorRef<C::Protocol>, ActorError>
    where
        C: Actor + HandlerDispatch,
    {
        self.system().spawn(actor)
    }

    /// Spawns a child event-based actor constructed asynchronously inside its
    /// own `ActorTask` via `init` (eliminating `Option<T>` boilerplate for
    /// async-initialized resources).
    ///
    /// `init` replaces [`Actor::on_start`] for this actor.
    #[inline]
    pub fn spawn_with<C, F, Fut>(&self, init: F) -> Result<ActorRef<C::Protocol>, ActorError>
    where
        C: Actor + HandlerDispatch,
        F: FnOnce(Context<C>) -> Fut + Send + 'static,
        Fut: Future<Output = Result<C, ActorError>> + Send + 'static,
    {
        self.system().spawn_with(init)
    }

    /// Spawns a child event-based actor with an explicit bounded mailbox capacity.
    #[inline]
    pub fn spawn_with_capacity<C>(
        &self,
        actor: C,
        capacity: Option<usize>,
    ) -> Result<ActorRef<C::Protocol>, ActorError>
    where
        C: Actor + HandlerDispatch,
    {
        self.system().spawn_with_capacity(actor, capacity)
    }

    /// Spawns a child event-based actor with explicit [`SpawnOptions`].
    #[inline]
    pub fn spawn_with_options<C>(
        &self,
        actor: C,
        opts: SpawnOptions,
    ) -> Result<ActorRef<C::Protocol>, ActorError>
    where
        C: Actor + HandlerDispatch,
    {
        self.system().spawn_with_options(actor, opts)
    }

    /// Atomically spawns `actor` and establishes a symmetric bidirectional
    /// [`Self::link`] **before** the child actor's task is scheduled on Tokio.
    ///
    /// Eliminates any startup race window even if the child panics or exits
    /// immediately inside `on_start`.
    #[inline]
    pub fn spawn_linked<C>(&self, actor: C) -> Result<ActorRef<C::Protocol>, ActorError>
    where
        C: Actor + HandlerDispatch,
    {
        self.spawn_linked_with_options(actor, SpawnOptions::default())
    }

    /// Atomically spawns `actor` with explicit [`SpawnOptions`] and establishes
    /// a symmetric bidirectional [`Self::link`] **before** the child actor's
    /// task is scheduled on Tokio.
    #[inline]
    pub fn spawn_linked_with_options<C>(
        &self,
        actor: C,
        opts: SpawnOptions,
    ) -> Result<ActorRef<C::Protocol>, ActorError>
    where
        C: Actor + HandlerDispatch,
    {
        spawn_event_actor_hooked(self.system(), actor, opts, None, |child| {
            self.link(child);
        })
    }

    /// Atomically spawns `actor` and installs a one-way ordered [`Self::monitor`]
    /// **before** the child actor's task is scheduled on Tokio.
    ///
    /// Eliminates any startup race window even if the child panics or exits
    /// immediately inside `on_start`.
    #[inline]
    pub fn spawn_monitored<C>(
        &self,
        actor: C,
    ) -> Result<(ActorRef<C::Protocol>, MonitorId), ActorError>
    where
        C: Actor + HandlerDispatch,
    {
        self.spawn_monitored_with_options(actor, SpawnOptions::default())
    }

    /// Synonym for [`Self::spawn_monitored`].
    #[inline(always)]
    pub fn spawn_watched<C>(
        &self,
        actor: C,
    ) -> Result<(ActorRef<C::Protocol>, MonitorId), ActorError>
    where
        C: Actor + HandlerDispatch,
    {
        self.spawn_monitored(actor)
    }

    /// Atomically spawns `actor` with explicit [`SpawnOptions`] and installs a
    /// one-way ordered [`Self::monitor`] **before** the child actor's task is
    /// scheduled on Tokio (`R4-BUG-08`).
    #[inline]
    pub fn spawn_monitored_with_options<C>(
        &self,
        actor: C,
        opts: SpawnOptions,
    ) -> Result<(ActorRef<C::Protocol>, MonitorId), ActorError>
    where
        C: Actor + HandlerDispatch,
    {
        let mut monitor_id = MonitorId::new(0);
        let child_ref = spawn_event_actor_hooked(self.system(), actor, opts, None, |child| {
            monitor_id = self.monitor(child);
        })?;
        Ok((child_ref, monitor_id))
    }

    /// Synonym for [`Self::spawn_monitored_with_options`].
    #[inline(always)]
    pub fn spawn_watched_with_options<C>(
        &self,
        actor: C,
        opts: SpawnOptions,
    ) -> Result<(ActorRef<C::Protocol>, MonitorId), ActorError>
    where
        C: Actor + HandlerDispatch,
    {
        self.spawn_monitored_with_options(actor, opts)
    }

    /// Spawns a child dedicated-thread [`BlockingActor`] on the same [`ActorSystem`].
    #[inline]
    pub fn spawn_blocking<C>(
        &self,
        actor: C,
        opts: BlockingOptions,
    ) -> Result<ActorRef<C::Protocol>, ActorError>
    where
        C: BlockingActor,
    {
        self.system().spawn_blocking(actor, opts)
    }

    /// Spawns a fire-and-forget detached Tokio task tracked by the system
    /// `DetachedRegistry` (aborted automatically in shutdown step 4).
    ///
    /// Does **not** keep this actor alive unless the caller explicitly captures
    /// `ctx.self_ref()`.
    #[inline]
    pub fn spawn_detached<Fut>(&self, fut: Fut) -> DetachedHandle
    where
        Fut: Future<Output = ()> + Send + 'static,
    {
        self.system().spawn_detached(fut)
    }

    /// Spawns a detached Tokio task and pipes its `Result<T, TaskFailed>` back
    /// to this actor at `Priority::Normal` via a weak self-reference.
    ///
    /// If this actor terminates before `fut` finishes, the mapped message is
    /// silently discarded (dead-lettered via `log::trace!`).
    pub fn pipe_to_self<Fut, T, Map>(&self, fut: Fut, map: Map) -> DetachedHandle
    where
        Fut: Future<Output = T> + Send + 'static,
        T: Send + 'static,
        Map: FnOnce(Result<T, TaskFailed>) -> A::Protocol + Send + 'static,
    {
        self.pipe_to_self_with_priority(fut, map, Priority::Normal)
    }

    /// Same as [`Self::pipe_to_self`], delivering the mapped protocol message at
    /// [`Priority::High`].
    pub fn pipe_to_self_urgent<Fut, T, Map>(&self, fut: Fut, map: Map) -> DetachedHandle
    where
        Fut: Future<Output = T> + Send + 'static,
        T: Send + 'static,
        Map: FnOnce(Result<T, TaskFailed>) -> A::Protocol + Send + 'static,
    {
        self.pipe_to_self_with_priority(fut, map, Priority::High)
    }

    /// Consumes a `futures_core::Stream` with strict demand-driven pull
    /// backpressure (inspired by CAF 1.2.0 `consume_on`).
    ///
    /// Pulls at most `batch_credits` items ahead from `stream` into a wait-free
    /// bounded [`crate::lockfree::SpscRing`] and replenishes credits only after
    /// this actor finishes processing each batch, bounding both buffer memory
    /// and mailbox pressure to `O(batch_credits)`.
    ///
    /// Automatically stops and cleans up when [`crate::StreamSubscription::cancel`]
    /// is called or when this actor terminates.
    pub fn consume_stream<S, T, MapItem, OnDone>(
        &self,
        stream: S,
        batch_credits: usize,
        map_item: MapItem,
        on_done: OnDone,
    ) -> crate::actor::StreamSubscription
    where
        S: futures_core::Stream<Item = T> + Send + 'static,
        T: Send + 'static,
        MapItem: FnMut(T) -> A::Protocol + Send + 'static,
        OnDone: FnOnce() -> Option<A::Protocol> + Send + 'static,
    {
        crate::actor::stream_consumer::start_stream_consumer(
            self,
            stream,
            batch_credits,
            false,
            map_item,
            on_done,
        )
    }

    /// Consumes a `futures_core::Stream` with strict demand-driven pull
    /// backpressure while holding a **strong** keepalive reference to this actor
    /// until the stream reaches EOF, is cancelled via [`crate::StreamSubscription::cancel`],
    /// or the actor explicitly quits/is killed.
    ///
    /// Use this variant for autonomous stream-consumer actors that have no
    /// external [`ActorRef`] keeping them alive across `Poll::Pending` pauses.
    pub fn consume_stream_with_keepalive<S, T, MapItem, OnDone>(
        &self,
        stream: S,
        batch_credits: usize,
        map_item: MapItem,
        on_done: OnDone,
    ) -> crate::actor::StreamSubscription
    where
        S: futures_core::Stream<Item = T> + Send + 'static,
        T: Send + 'static,
        MapItem: FnMut(T) -> A::Protocol + Send + 'static,
        OnDone: FnOnce() -> Option<A::Protocol> + Send + 'static,
    {
        crate::actor::stream_consumer::start_stream_consumer(
            self,
            stream,
            batch_credits,
            true,
            map_item,
            on_done,
        )
    }

    #[inline]
    fn is_closed(&self) -> bool {
        self.binding
            .as_ref()
            .is_some_and(|b| b.self_header.is_closed())
    }

    fn pipe_to_self_with_priority<Fut, T, Map>(
        &self,
        fut: Fut,
        map: Map,
        priority: Priority,
    ) -> DetachedHandle
    where
        Fut: Future<Output = T> + Send + 'static,
        T: Send + 'static,
        Map: FnOnce(Result<T, TaskFailed>) -> A::Protocol + Send + 'static,
    {
        let weak_deliver = self.live().self_weak.clone();
        let weak_cancel = weak_deliver.clone();
        let target_addr = self.self_addr();
        let sys = self.system();
        let sys_deliver = sys.clone();
        let sys_cancel = sys.clone();
        sys.detached_registry().spawn_piped_async(
            &sys.handle(),
            fut,
            map,
            move |msg| async move {
                if let Some(strong) = weak_deliver.upgrade() {
                    let env = Envelope::one_way(
                        None,
                        priority,
                        MessageOrigin::Direct,
                        Payload::Owned(msg),
                    );
                    if let Err(err) = strong
                        .send_envelope_async(env, Some(&sys_deliver), None)
                        .await
                        && log::log_enabled!(log::Level::Trace)
                    {
                        log::trace!(
                            "pipe_to_self dead-letter dropped for exited actor {target_addr} (protocol={}, err={err:?})",
                            A::Protocol::WIRE_NAME,
                        );
                    }
                } else if log::log_enabled!(log::Level::Trace) {
                    log::trace!(
                        "pipe_to_self dead-letter dropped for exited actor {target_addr} (protocol={})",
                        A::Protocol::WIRE_NAME,
                    );
                }
            },
            move |msg| {
                if let Some(strong) = weak_cancel.upgrade() {
                    let env = Envelope::one_way(
                        None,
                        priority,
                        MessageOrigin::Direct,
                        Payload::Owned(msg),
                    );
                    match strong.push_envelope_no_metric(env) {
                        Ok(_) => {}
                        Err((SendError::MailboxFull, undelivered)) => {
                            let sys_fallback = sys_cancel.clone();
                            // If `abort()` raced with a full bounded mailbox while the
                            // system is still live, offload async backpressure wait to a
                            // tracked detached task; during `ActorSystem::shutdown()` the
                            // registry is already closed so this drops cleanly with zero
                            // deadlock or orphan tasks (`ACT-B1`).
                            sys_cancel.detached_registry().spawn_detached(
                                &sys_cancel.handle(),
                                async move {
                                    let _ = strong
                                        .send_envelope_async_after_full(
                                            undelivered,
                                            Some(&sys_fallback),
                                            None,
                                        )
                                        .await;
                                },
                            );
                        }
                        Err((_, undelivered)) => {
                            undelivered.discard_on_close(target_addr);
                        }
                    }
                } else if log::log_enabled!(log::Level::Trace) {
                    log::trace!(
                        "pipe_to_self dead-letter dropped for exited actor {target_addr} (protocol={})",
                        A::Protocol::WIRE_NAME,
                    );
                }
            },
        )
    }

    /// Schedules a closure to run serially inside this actor's context after `delay`.
    ///
    /// Holds a **strong** self-reference until the timer fires (matching CAF
    /// `run_delayed`). Use [`Self::run_delayed_weak`] for periodic self-ticks to
    /// avoid preventing `Unreachable` garbage collection.
    pub fn run_delayed<F>(&self, delay: Duration, f: F) -> Scheduled
    where
        F: FnOnce(&mut A, &mut Context<A>) + Send + 'static,
    {
        if self.is_closed() {
            return Scheduled::cancelled();
        }
        let self_ref = self.self_ref();
        let clock = self.system().clock();
        let Some(deadline) = clock.now().checked_add(delay) else {
            return Scheduled::cancelled();
        };
        clock.schedule(
            deadline,
            Box::new(move || {
                let env = Envelope::<A::Protocol>::action(Box::new(ActorAction::<A>(Box::new(f))));
                let _ = self_ref.push_system_envelope(env);
            }),
        )
    }

    /// Schedules a closure to run serially inside this actor's context after `delay`,
    /// holding only a **weak** self-reference so the timer never keeps the actor alive.
    pub fn run_delayed_weak<F>(&self, delay: Duration, f: F) -> Scheduled
    where
        F: FnOnce(&mut A, &mut Context<A>) + Send + 'static,
    {
        if self.is_closed() {
            return Scheduled::cancelled();
        }
        let weak = self.self_weak();
        let clock = self.system().clock();
        let Some(deadline) = clock.now().checked_add(delay) else {
            return Scheduled::cancelled();
        };
        clock.schedule(
            deadline,
            Box::new(move || {
                if let Some(strong) = weak.upgrade() {
                    let env =
                        Envelope::<A::Protocol>::action(Box::new(ActorAction::<A>(Box::new(f))));
                    let _ = strong.push_system_envelope(env);
                }
            }),
        )
    }

    /// Configures a zero-heap-churn idle timeout automatically reset by every
    /// processed business message (CAF `set_idle_handler`).
    ///
    /// Unlike cancelling and rescheduling a timer on every incoming message,
    /// RAF records only `last_activity` in `Context<A>` (zero heap allocations
    /// and zero clock mutations per message) and schedules at most one wake
    /// timer per idle interval.
    ///
    /// Replacing an existing idle timeout automatically invalidates and cancels
    /// the previous one.
    pub fn set_idle_timeout<F>(
        &self,
        timeout: Duration,
        ref_mode: IdleRefMode,
        repeat: IdleRepeat,
        f: F,
    ) where
        F: FnMut(&mut A, &mut Context<A>) + Send + 'static,
    {
        if self.is_closed() {
            return;
        }
        let effective_timeout = if matches!(repeat, IdleRepeat::Repeat) && timeout.is_zero() {
            Duration::from_nanos(1)
        } else {
            timeout
        };
        let now = self.system().clock().now();
        let next_gen = self.idle_generation.get().wrapping_add(1).max(1);
        self.idle_generation.set(next_gen);

        let old_timer = {
            let mut slot = self.idle_state.borrow_mut();
            let old = slot.as_mut().and_then(|s| s.timer.take());
            *slot = Some(Box::new(IdleState {
                generation: next_gen,
                timeout: effective_timeout,
                ref_mode,
                repeat,
                last_activity: now,
                timer: None,
                callback: Some(Box::new(f)),
            }));
            old
        };
        if let Some(t) = old_timer {
            t.cancel();
        }
        self.idle_active.set(true);
        let Some(deadline) = now.checked_add(effective_timeout) else {
            // `Duration::MAX` (infinite timeout): never fires, no probe timer needed.
            return;
        };
        let sched = self.schedule_idle_probe(deadline, next_gen, ref_mode);
        if let Some(state) = self.idle_state.borrow_mut().as_mut()
            && state.generation == next_gen
        {
            state.timer = Some(sched);
        } else {
            sched.cancel();
        }
    }

    /// Clears and cancels any active idle timeout configured via
    /// [`Self::set_idle_timeout`], immediately releasing any `IdleRefMode::Strong`
    /// self-reference held by the timer.
    pub fn clear_idle_timeout(&self) {
        // Advance generation monotonically even on clear so a subsequent
        // `set_idle_timeout` inside an active idle callback or racing probe
        // can never collide with an older generation (eliminating ABA).
        let next_gen = self.idle_generation.get().wrapping_add(1).max(1);
        self.idle_generation.set(next_gen);
        self.idle_active.set(false);
        let old = self.idle_state.borrow_mut().take();
        if let Some(mut state) = old
            && let Some(t) = state.timer.take()
        {
            t.cancel();
        }
    }

    fn schedule_idle_probe(
        &self,
        deadline: Instant,
        generation: u64,
        ref_mode: IdleRefMode,
    ) -> Scheduled {
        let clock = self.system().clock();
        match ref_mode {
            IdleRefMode::Weak => {
                let weak = self.self_weak();
                clock.schedule(
                    deadline,
                    Box::new(move || {
                        if let Some(strong) = weak.upgrade() {
                            let env = Envelope::<A::Protocol>::action(Box::new(ActorAction::<A>(
                                Box::new(move |actor, ctx| {
                                    ctx.on_idle_timer_fired(actor, generation);
                                }),
                            )));
                            let _ = strong.push_system_envelope(env);
                        }
                    }),
                )
            }
            IdleRefMode::Strong => {
                // Keep `strong` alive inside the ActorAction until `on_idle_timer_fired`
                // has had a chance to re-arm a `Repeat` tick, preventing a transient
                // `strong_refs: 1 -> 0` Unreachable glitch!
                let strong = self.self_ref();
                clock.schedule(
                    deadline,
                    Box::new(move || {
                        let push_target = strong.clone();
                        let env = Envelope::<A::Protocol>::action(Box::new(ActorAction::<A>(
                            Box::new(move |actor, ctx| {
                                ctx.on_idle_timer_fired(actor, generation);
                                drop(strong);
                            }),
                        )));
                        let _ = push_target.push_system_envelope(env);
                    }),
                )
            }
        }
    }

    fn on_idle_timer_fired(&mut self, actor: &mut A, generation: u64) {
        enum IdleAction<A: Actor> {
            Ignore,
            Reschedule {
                deadline: Instant,
                ref_mode: IdleRefMode,
            },
            Fire {
                callback: IdleCallbackFn<A>,
                repeat: IdleRepeat,
                timeout: Duration,
                ref_mode: IdleRefMode,
            },
        }

        let now = self.system().clock().now();
        let action = {
            let mut slot = self.idle_state.borrow_mut();
            let Some(state) = slot.as_mut() else {
                return;
            };
            if state.generation != generation {
                return;
            }
            state.timer = None;
            let Some(due) = state.last_activity.checked_add(state.timeout) else {
                return;
            };
            if now < due {
                IdleAction::Reschedule {
                    deadline: due,
                    ref_mode: state.ref_mode,
                }
            } else if let Some(callback) = state.callback.take() {
                IdleAction::Fire {
                    callback,
                    repeat: state.repeat,
                    timeout: state.timeout,
                    ref_mode: state.ref_mode,
                }
            } else {
                IdleAction::Ignore
            }
        };

        match action {
            IdleAction::Ignore => {}
            IdleAction::Reschedule { deadline, ref_mode } => {
                let sched = self.schedule_idle_probe(deadline, generation, ref_mode);
                if let Some(state) = self.idle_state.borrow_mut().as_mut()
                    && state.generation == generation
                {
                    state.timer = Some(sched);
                } else {
                    sched.cancel();
                }
            }
            IdleAction::Fire {
                mut callback,
                repeat,
                timeout,
                ref_mode,
            } => {
                callback(actor, self);

                // Re-check whether the callback cleared/replaced the idle timeout or requested quit.
                if self.has_pending_quit()
                    || self
                        .binding
                        .as_ref()
                        .is_some_and(|b| b.self_header.is_closed())
                {
                    self.clear_idle_timeout();
                    return;
                }

                match repeat {
                    IdleRepeat::Once => {
                        let mut slot = self.idle_state.borrow_mut();
                        if slot.as_ref().is_some_and(|s| s.generation == generation) {
                            *slot = None;
                            self.idle_active.set(false);
                        }
                    }
                    IdleRepeat::Repeat => {
                        let next_base = self.system().clock().now();
                        let still_same = {
                            let mut slot = self.idle_state.borrow_mut();
                            if let Some(state) = slot.as_mut()
                                && state.generation == generation
                            {
                                state.last_activity = next_base;
                                state.callback = Some(callback);
                                true
                            } else {
                                false
                            }
                        };
                        if still_same && let Some(next_deadline) = next_base.checked_add(timeout) {
                            let sched =
                                self.schedule_idle_probe(next_deadline, generation, ref_mode);
                            if let Some(state) = self.idle_state.borrow_mut().as_mut()
                                && state.generation == generation
                            {
                                state.timer = Some(sched);
                            } else {
                                sched.cancel();
                            }
                        }
                    }
                }
            }
        }
    }

    /// Schedules a drift-free repeating callback (`MissedTickBehavior::Skip`)
    /// that holds a **strong** self-reference until [`Scheduled::cancel`] is
    /// called or the actor exits.
    ///
    /// Dropping the returned [`Scheduled`] handle does **not** cancel the
    /// interval; call [`Scheduled::cancel`] explicitly to stop it and release
    /// its strong self-reference.
    pub fn run_interval<F>(&self, period: Duration, f: F) -> Scheduled
    where
        F: FnMut(&mut A, &mut Context<A>) + Send + 'static,
    {
        self.run_interval_inner(period, true, Box::new(f))
    }

    /// Schedules a drift-free repeating callback (`MissedTickBehavior::Skip`)
    /// using a **weak** self-reference that never prevents `Unreachable` GC.
    pub fn run_interval_weak<F>(&self, period: Duration, f: F) -> Scheduled
    where
        F: FnMut(&mut A, &mut Context<A>) + Send + 'static,
    {
        self.run_interval_inner(period, false, Box::new(f))
    }

    fn run_interval_inner(
        &self,
        period: Duration,
        strong_self: bool,
        callback: IdleCallbackFn<A>,
    ) -> Scheduled {
        if self.is_closed() {
            return Scheduled::cancelled();
        }
        let effective_period = if period.is_zero() {
            Duration::from_nanos(1)
        } else {
            period
        };
        let Some(first_deadline) = self.system().clock().now().checked_add(effective_period) else {
            return Scheduled::cancelled();
        };
        let cancel_state = RepeatingCancelState::new();
        {
            let mut slot = self.intervals.borrow_mut();
            let list = slot.get_or_insert_with(Vec::new);
            list.retain(|w| w.strong_count() > 0);
            list.push(Arc::downgrade(&cancel_state));
        }
        Self::arm_next_interval_tick(
            self,
            first_deadline,
            effective_period,
            strong_self,
            Arc::clone(&cancel_state),
            callback,
        );
        Scheduled::from_repeating(cancel_state)
    }

    fn arm_next_interval_tick(
        ctx: &Context<A>,
        deadline: Instant,
        period: Duration,
        strong_self: bool,
        cancel_state: Arc<RepeatingCancelState>,
        mut callback: IdleCallbackFn<A>,
    ) {
        if cancel_state.is_cancelled() {
            return;
        }
        let clock = ctx.system().clock();
        let state_for_fire = Arc::clone(&cancel_state);
        let tick = if strong_self {
            let strong = ctx.self_ref();
            clock.schedule(
                deadline,
                Box::new(move || {
                    if state_for_fire.is_cancelled() {
                        return;
                    }
                    let push_target = strong.clone();
                    let env = Envelope::<A::Protocol>::action(Box::new(ActorAction::<A>(
                        Box::new(move |actor, ctx| {
                            if state_for_fire.is_cancelled() {
                                drop(strong);
                                return;
                            }
                            callback(actor, ctx);
                            if !state_for_fire.is_cancelled()
                                && !ctx.has_pending_quit()
                                && ctx
                                    .binding
                                    .as_ref()
                                    .is_none_or(|b| !b.self_header.is_closed())
                            {
                                let now = ctx.system().clock().now();
                                let next_opt = match deadline.checked_add(period) {
                                    Some(n) if n > now => Some(n),
                                    // MissedTickBehavior::Skip: jump ahead cleanly without burst catch-up.
                                    _ => now.checked_add(period),
                                };
                                if let Some(next) = next_opt {
                                    Self::arm_next_interval_tick(
                                        ctx,
                                        next,
                                        period,
                                        true,
                                        state_for_fire,
                                        callback,
                                    );
                                }
                            }
                            // Drop old strong keepalive AFTER next tick holds its own strong ref.
                            drop(strong);
                        }),
                    )));
                    let _ = push_target.push_system_envelope(env);
                }),
            )
        } else {
            let weak = ctx.self_weak();
            clock.schedule(
                deadline,
                Box::new(move || {
                    if state_for_fire.is_cancelled() {
                        return;
                    }
                    if let Some(strong) = weak.upgrade() {
                        let env = Envelope::<A::Protocol>::action(Box::new(ActorAction::<A>(
                            Box::new(move |actor, ctx| {
                                if state_for_fire.is_cancelled() {
                                    return;
                                }
                                callback(actor, ctx);
                                if !state_for_fire.is_cancelled()
                                    && !ctx.has_pending_quit()
                                    && ctx
                                        .binding
                                        .as_ref()
                                        .is_none_or(|b| !b.self_header.is_closed())
                                {
                                    let now = ctx.system().clock().now();
                                    let next_opt = match deadline.checked_add(period) {
                                        Some(n) if n > now => Some(n),
                                        _ => now.checked_add(period),
                                    };
                                    if let Some(next) = next_opt {
                                        Self::arm_next_interval_tick(
                                            ctx,
                                            next,
                                            period,
                                            false,
                                            state_for_fire,
                                            callback,
                                        );
                                    }
                                }
                            }),
                        )));
                        let _ = strong.push_system_envelope(env);
                    }
                }),
            )
        };
        cancel_state.set_current_tick(tick);
    }

    #[inline]
    fn has_pending_quit(&self) -> bool {
        let q = self.pending_quit.take();
        let is_some = q.is_some();
        self.pending_quit.set(q);
        is_some
    }

    #[inline(always)]
    pub(crate) fn touch_activity(&self) {
        if self.idle_active.get() {
            self.touch_activity_slow();
        }
    }

    #[cold]
    fn touch_activity_slow(&self) {
        let now = self.system().clock().now();
        if let Some(state) = self.idle_state.borrow_mut().as_mut() {
            state.last_activity = now;
        }
    }

    /// Cancels any active idle timeout and all repeating intervals owned by this
    /// actor (invoked during exit step 2).
    pub(crate) fn cleanup_timers(&self) {
        self.clear_idle_timeout();
        if let Some(states) = self.intervals.borrow_mut().take() {
            for weak in states {
                if let Some(state) = weak.upgrade() {
                    state.cancel();
                }
            }
        }
    }

    // ── Internal ActorTask Metadata & Stash Helpers ──────────────────────────

    #[inline]
    pub(crate) fn set_current_meta(
        &self,
        sender: Option<ActorAddr>,
        broadcaster: Option<ActorAddr>,
        priority: Priority,
    ) {
        self.current_sender.set(sender);
        self.current_broadcaster.set(broadcaster);
        self.current_priority.set(priority);
    }

    #[inline]
    pub(crate) fn set_current_broadcast(&self, arc: Arc<A::Protocol>) {
        *self.current_broadcast.borrow_mut() = Some(arc);
        self.has_current_broadcast.set(true);
    }

    #[inline]
    pub(crate) fn clear_current_meta(&self) {
        self.flush_unstashed_staging();
        self.current_sender.set(None);
        self.current_broadcaster.set(None);
        self.current_priority.set(Priority::Normal);
        if self.has_current_broadcast.get() {
            self.has_current_broadcast.set(false);
            *self.current_broadcast.borrow_mut() = None;
        }
    }

    /// Commits any same-turn unstashed messages from `staging_{high,normal}`
    /// onto the front of `stashed_{high,normal}` at turn boundaries so
    /// intervening `Priority::High` or control hooks in a subsequent turn
    /// cannot cause cross-turn `Normal` unstashed ordering reversals (`R2-BUG-11`).
    #[inline]
    pub(crate) fn flush_unstashed_staging(&self) {
        if !self.has_unstashed.get() {
            return;
        }
        let mut slot = self.unstashed_front.borrow_mut();
        if let Some(front) = slot.as_mut() {
            front.flush_staging_high();
            front.flush_staging_normal();
        }
    }

    #[inline]
    pub(crate) fn current_priority(&self) -> Priority {
        self.current_priority.get()
    }

    #[inline]
    pub(crate) fn current_broadcast_arc(&self) -> Option<Arc<A::Protocol>> {
        if !self.has_current_broadcast.get() {
            return None;
        }
        self.current_broadcast.borrow().as_ref().map(Arc::clone)
    }

    #[inline]
    pub(crate) fn self_header_weak(
        &self,
    ) -> Option<crate::runtime::control_block::LocalWeakHeader> {
        self.binding.as_ref().map(|b| b.self_header.clone())
    }

    #[inline]
    pub(crate) fn has_unstashed(&self) -> bool {
        self.has_unstashed.get()
    }

    pub(crate) fn push_unstashed_one(&self, env: Envelope<A::Protocol>) {
        let mut slot = self.unstashed_front.borrow_mut();
        let front = slot.get_or_insert_with(|| Box::new(UnstashedFront::new()));
        front.push_stashed_back(env);
        self.has_unstashed.set(true);
    }

    /// Appends a FIFO sequence of unstashed envelopes onto the stashed replay
    /// lane (strictly ahead of `prefetched_normal`, `stream_batches`, and
    /// un-popped external mailbox arrivals of the same priority, while preserving
    /// strict FIFO order across repeated `unstash_one` and `unstash_all` calls).
    pub(crate) fn push_unstashed_drain<I>(&self, iter: I)
    where
        I: IntoIterator<Item = Envelope<A::Protocol>>,
    {
        let mut slot = self.unstashed_front.borrow_mut();
        let front = slot.get_or_insert_with(|| Box::new(UnstashedFront::new()));
        let mut pushed_any = false;
        for env in iter {
            front.push_stashed_back(env);
            pushed_any = true;
        }
        if pushed_any {
            self.has_unstashed.set(true);
        }
    }

    /// Prepends leftover pre-fetched external-normal envelopes directly from a
    /// stack [`StackBatch`](crate::mailbox::StackBatch) onto the front of
    /// `prefetched_normal` in FIFO order without allocating an intermediate
    /// `Vec` (`R4-PERF-04`).
    pub(crate) fn prepend_prefetched_normal_from_batch<const N: usize>(
        &self,
        batch: &mut crate::mailbox::StackBatch<Envelope<A::Protocol>, N>,
        holds_slots: bool,
    ) {
        if batch.is_empty() {
            return;
        }
        let mut slot = self.unstashed_front.borrow_mut();
        let front = slot.get_or_insert_with(|| Box::new(UnstashedFront::new()));
        while let Some(env) = batch.pop_back() {
            let has_slot = holds_slots && env.counts_toward_capacity();
            front.prefetched_normal.push_front((env, has_slot));
        }
        self.has_unstashed.set(true);
    }

    /// Appends leftover pre-fetched external-normal envelopes onto
    /// `prefetched_normal` when `run_sync_batch` yields or exits (ordered
    /// strictly after `stashed_normal` and ahead of `stream_batches` / un-popped
    /// external mailbox arrivals).
    #[allow(dead_code)]
    pub(crate) fn push_unstashed_normal_back<I>(&self, iter: I)
    where
        I: IntoIterator<Item = Envelope<A::Protocol>>,
    {
        let mut slot = self.unstashed_front.borrow_mut();
        let front = slot.get_or_insert_with(|| Box::new(UnstashedFront::new()));
        let mut pushed_any = false;
        for env in iter {
            front.prefetched_normal.push_back((env, false));
            pushed_any = true;
        }
        if pushed_any {
            self.has_unstashed.set(true);
        }
    }

    /// Enqueues a cancellable `consume_stream` batch isolated from `Stash<P>`.
    pub(crate) fn push_stream_batch(&self, batch: StreamBatch<A::Protocol>) {
        if batch.items.is_empty() && batch.on_batch_done.is_none() {
            return;
        }
        let mut slot = self.unstashed_front.borrow_mut();
        let front = slot.get_or_insert_with(|| Box::new(UnstashedFront::new()));
        front.push_stream_batch(batch);
        self.has_unstashed.set(true);
    }

    #[inline]
    pub(crate) fn pop_unstashed_high(&self) -> Option<Envelope<A::Protocol>> {
        if !self.has_unstashed.get() {
            return None;
        }
        let mut slot = self.unstashed_front.borrow_mut();
        let front = slot.as_mut()?;
        front.flush_staging_high();
        let env = front.stashed_high.pop_front()?;
        if front.is_empty() {
            self.has_unstashed.set(false);
        }
        Some(env)
    }

    #[inline]
    pub(crate) fn pop_unstashed_normal_with_slot(&self) -> Option<(Envelope<A::Protocol>, bool)> {
        if !self.has_unstashed.get() {
            return None;
        }
        let mut slot = self.unstashed_front.borrow_mut();
        let front = slot.as_mut()?;
        front.flush_staging_normal();
        let entry = front
            .stashed_normal
            .pop_front()
            .map(|e| (e, false))
            .or_else(|| front.prefetched_normal.pop_front())
            .or_else(|| front.pop_stream_next().map(|e| (e, false)));
        if front.is_empty() {
            self.has_unstashed.set(false);
        }
        entry
    }

    pub(crate) fn drain_unstashed_on_close(&self, self_addr: ActorAddr) -> usize {
        if !self.has_unstashed.get() {
            return 0;
        }
        self.has_unstashed.set(false);
        let mut released_slots = 0usize;
        let front = self.unstashed_front.borrow_mut().take();
        if let Some(mut front) = front {
            front.flush_staging_high();
            front.flush_staging_normal();
            while let Some(env) = front.stashed_high.pop_front() {
                env.discard_on_close(self_addr);
            }
            while let Some(env) = front.stashed_normal.pop_front() {
                env.discard_on_close(self_addr);
            }
            while let Some((env, holds_slot)) = front.prefetched_normal.pop_front() {
                if holds_slot {
                    released_slots += 1;
                }
                env.discard_on_close(self_addr);
            }
            if !front.stream_batches.is_empty() {
                if log::log_enabled!(log::Level::Trace) {
                    let dropped_items: usize = front
                        .stream_batches
                        .iter()
                        .map(|b| b.items.len() + usize::from(b.on_batch_done.is_some()))
                        .sum();
                    if dropped_items > 0 {
                        log::trace!(
                            "actor {self_addr} dropped {dropped_items} unconsumed stream item(s) on close (protocol={})",
                            A::Protocol::WIRE_NAME,
                        );
                    }
                }
                front.stream_batches.clear();
            }
        }
        released_slots
    }

    /// Takes the pending quit reason if `quit()` was called.
    #[doc(hidden)]
    #[inline]
    pub fn __take_quit_reason(&self) -> Option<ExitReason> {
        self.pending_quit.take()
    }
}

impl<A: Actor> Drop for Context<A> {
    fn drop(&mut self) {
        // Initialization views hand back `idle_state`, `idle_generation`,
        // `unstashed_front`, `node_monitors`, and `intervals` to the main
        // `Context<A>` if dropped before `adopt_init_transfer` runs; if the
        // view outlived initialization (e.g., stored inside `A` or a detached
        // task), clean up its local resources directly here (`ACT-B5`).
        if let Some(transfer) = self.init_transfer.take() {
            let mut guard = transfer.lock().unwrap_or_else(|p| p.into_inner());
            if !guard.adopted {
                guard.idle_generation = guard.idle_generation.max(self.idle_generation.get());
                guard.idle_state = self.idle_state.borrow_mut().take();
                guard.unstashed_front = self.unstashed_front.borrow_mut().take();
                guard.node_monitors = self.node_monitors.borrow_mut().take();
                guard.intervals = self.intervals.borrow_mut().take();
                return;
            }
            drop(guard);
        }
        self.cleanup_timers();
        self.cleanup_node_monitors();
        let addr = self.binding.as_ref().map_or(ActorAddr::INVALID, |b| b.addr);
        let _ = self.drain_unstashed_on_close(addr);
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::task::{Context as TaskContext, Poll, Wake, Waker};

    use super::LocalRequesterCell;
    use crate::error::RequestError;
    use crate::id::{ActorAddr, ActorId, NodeId};
    use crate::mailbox::{Priority, ResponseEnvelope};
    use crate::request::pending::{QuotaClass, SystemPendingQuota};

    struct CountWaker(std::sync::atomic::AtomicUsize);
    impl Wake for CountWaker {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }
    }

    #[test]
    fn local_requester_cell_concurrent_alloc_poll_deliver_cancel_miri_safe() {
        let local_node = NodeId::new(1);
        let peer_node = NodeId::new(2);
        let rogue_node = NodeId::new(3);
        let quota = Arc::new(SystemPendingQuota::new(64));
        let cell = Arc::new(LocalRequesterCell::new(local_node, 32, Arc::clone(&quota)));

        // Single-thread allocate, poll Pending, spoofed peer rejected, real peer completes.
        let id = cell
            .allocate(QuotaClass::User, Some(peer_node), None)
            .expect("allocate");
        let waker_counter = Arc::new(CountWaker(std::sync::atomic::AtomicUsize::new(0)));
        let waker = Waker::from(Arc::clone(&waker_counter));
        let mut cx = TaskContext::from_waker(&waker);
        assert!(matches!(cell.poll_slot(id, &mut cx), Poll::Pending));

        // Spoofed peer response must be ignored without waking.
        cell.deliver_response(ResponseEnvelope::new(
            id,
            Some(ActorAddr::new(rogue_node, ActorId::new(10))),
            Priority::Normal,
            Ok(Box::new(99u32)),
        ));
        assert_eq!(
            waker_counter.0.load(std::sync::atomic::Ordering::Relaxed),
            0
        );

        // Concurrent producer thread delivers the genuine peer response while main polls.
        let cell_bg = Arc::clone(&cell);
        let h = std::thread::spawn(move || {
            cell_bg.deliver_response(ResponseEnvelope::new(
                id,
                Some(ActorAddr::new(peer_node, ActorId::new(10))),
                Priority::Normal,
                Ok(Box::new(42u32)),
            ));
        });
        h.join().unwrap();
        assert_eq!(
            waker_counter.0.load(std::sync::atomic::Ordering::Relaxed),
            1
        );
        match cell.poll_slot(id, &mut cx) {
            Poll::Ready(Ok(boxed)) => {
                assert_eq!(*boxed.downcast::<u32>().unwrap(), 42);
            }
            other => panic!("expected Ready(Ok(42)), got {other:?}"),
        }

        // Concurrent allocate + cancel + cancel_all_pending across threads.
        let ids: Vec<_> = (0..8)
            .map(|_| cell.allocate(QuotaClass::User, None, None).unwrap())
            .collect();
        let c1 = Arc::clone(&cell);
        let first_half = ids[..4].to_vec();
        let t1 = std::thread::spawn(move || {
            for mid in first_half {
                c1.deliver_response(ResponseEnvelope::new(
                    mid,
                    None,
                    Priority::Normal,
                    Err(RequestError::Timeout),
                ));
            }
        });
        for &mid in &ids[4..6] {
            cell.cancel(mid);
        }
        t1.join().unwrap();
        cell.cancel_all_pending();
        assert_eq!(quota.active_user(), 0);
    }

    #[test]
    fn act_b6_pop_unstashed_normal_prefers_prefetched_over_stream_batches() {
        use std::sync::Arc;
        use std::sync::atomic::AtomicBool;

        use super::{Context, StreamBatch};
        use crate::actor::Actor;
        use crate::id::{CodecId, ProtocolId, ProtocolVersion};
        use crate::mailbox::{Envelope, EnvelopeBody, MessageOrigin, Priority};
        use crate::protocol::{Payload, Protocol};

        #[derive(Clone, Debug, PartialEq, Eq)]
        enum TestProto {
            Val(u32),
        }
        impl Protocol for TestProto {
            const PROTOCOL_ID: ProtocolId = ProtocolId::new(0xAC7B_6001);
            const PROTOCOL_VERSION: ProtocolVersion = ProtocolVersion::new(1);
            const WIRE_NAME: &'static str = "test.act_b6";
            const CODEC_ID: CodecId = CodecId::RAF_BINARY;
            type BlockingMessage = Self;
            fn into_blocking_message(
                payload: Payload<Self>,
                _reply: Option<crate::request::promise::RawReplyRoute>,
            ) -> Self::BlockingMessage {
                match payload {
                    Payload::Owned(v) => v,
                    Payload::Shared(a) => (*a).clone(),
                }
            }
        }
        struct DummyActor;
        impl Actor for DummyActor {
            type Protocol = TestProto;
        }

        let ctx = Context::<DummyActor>::__new_test_context();

        // 1. Push a stream batch (lowest priority within normal unstashed front).
        let mut stream_items = std::collections::VecDeque::new();
        stream_items.push_back(TestProto::Val(300));
        ctx.push_stream_batch(StreamBatch {
            cancelled: Arc::new(AtomicBool::new(false)),
            items: stream_items,
            on_batch_done: None,
        });

        // 2. Push a prefetched normal envelope (must rank strictly ahead of stream_batches).
        ctx.push_unstashed_normal_back([Envelope::one_way(
            None,
            Priority::Normal,
            MessageOrigin::Direct,
            Payload::Owned(TestProto::Val(200)),
        )]);

        // 3. Stage a stashed normal envelope (highest priority within normal front).
        ctx.push_unstashed_drain([Envelope::one_way(
            None,
            Priority::Normal,
            MessageOrigin::Direct,
            Payload::Owned(TestProto::Val(100)),
        )]);
        ctx.flush_unstashed_staging();

        let mut popped = Vec::new();
        while let Some((env, _holds_slot)) = ctx.pop_unstashed_normal_with_slot() {
            if let EnvelopeBody::Message(Payload::Owned(TestProto::Val(v))) = env.body {
                popped.push(v);
            }
        }
        assert_eq!(popped, vec![100, 200, 300]);
    }
}
