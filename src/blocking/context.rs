//! Pull-model execution context [`BlockingCtx<A>`] for dedicated OS-thread
//! [`BlockingActor`]s.

use std::any::Any;
use std::cell::{Cell, RefCell};
use std::collections::{HashSet, VecDeque};
use std::future::Future;
use std::marker::PhantomData;
use std::sync::Arc;
use std::task::{Context as TaskContext, Poll, Waker};
use std::time::{Duration, Instant};

use crate::actor::context::LocalRequesterCell;
use crate::actor::lifecycle::{
    allocate_node_monitor_id, demonitor_local_actor, link_local_actors, monitor_local_actor,
    unlink_local_actors,
};
use crate::actor::{Actor, ActorRef, Context, HandlerDispatch, WeakActorRef};
use crate::blocking::handle::{BlockingMailBuilder, BlockingMailEndpoint};
use crate::blocking::{BlockingActor, BlockingEvent, ReceiveTimeout};
use crate::config::{BlockingOptions, SpawnOptions};
use crate::error::{ActorError, ErrorCode, ExitReason, RequestError};
use crate::id::{ActorAddr, MonitorId, NodeId, NodeMonitorId};
use crate::mailbox::{ControlSignal, EnvelopeBody, Priority, ResponseEnvelope};
use crate::protocol::Protocol;
use crate::request::MessageId;
use crate::request::promise::{LocalActorReplySink, RawReplyRoute};
use crate::runtime::control_block::{
    HostAnchor, LocalStrongKeepalive, LocalWeakHeader, ParkDecision,
};
use crate::runtime::{ActorSystem, DetachedHandle, Scheduled};

struct BlockingControlState {
    deferred_controls: VecDeque<ControlSignal>,
    node_monitors: Option<HashSet<NodeMonitorId>>,
    pending_stop: Option<ExitReason>,
    draining_shutdown: bool,
    unreachable_pending: bool,
}

/// Execution context passed to [`BlockingActor::on_start`],
/// [`BlockingActor::run`], and [`BlockingActor::on_exit`].
///
/// Single-threaded (`!Sync`), exclusively bound to the actor's dedicated OS thread.
pub struct BlockingCtx<A: BlockingActor> {
    addr: ActorAddr,
    anchor: HostAnchor<A::Protocol, ()>,
    weak_header: LocalWeakHeader,
    system: ActorSystem,
    requester: Arc<LocalRequesterCell>,
    trap_exit: Cell<bool>,
    current_sender: Cell<Option<ActorAddr>>,
    current_broadcaster: Cell<Option<ActorAddr>>,
    ctrl: RefCell<BlockingControlState>,
    _actor: PhantomData<fn() -> A>,
}

impl<A: BlockingActor> BlockingCtx<A> {
    pub(crate) fn new(
        addr: ActorAddr,
        anchor: HostAnchor<A::Protocol, ()>,
        weak_header: LocalWeakHeader,
        system: ActorSystem,
    ) -> Self {
        let _ = weak_header.get_or_init_requester(&system);
        let requester = weak_header
            .requester_arc()
            .expect("just initialized requester");
        requester.enable_ready_queue();
        Self {
            addr,
            anchor,
            weak_header,
            system,
            requester,
            trap_exit: Cell::new(false),
            current_sender: Cell::new(None),
            current_broadcaster: Cell::new(None),
            ctrl: RefCell::new(BlockingControlState {
                deferred_controls: VecDeque::new(),
                node_monitors: None,
                pending_stop: None,
                draining_shutdown: false,
                unreachable_pending: false,
            }),
            _actor: PhantomData,
        }
    }

    // ── Identity, Metadata & Lifecycle Controls ──────────────────────────────

    /// Returns this blocking actor's 16-byte global [`ActorAddr`].
    #[inline]
    pub fn self_addr(&self) -> ActorAddr {
        self.addr
    }

    /// Returns a strong [`ActorRef`] pointing to this blocking actor.
    #[inline]
    pub fn self_ref(&self) -> ActorRef<A::Protocol> {
        ActorRef::from_local(self.anchor.weak_ref().self_ref_from_host())
    }

    /// Returns a non-owning [`WeakActorRef`] pointing to this blocking actor.
    #[inline]
    pub fn self_weak(&self) -> WeakActorRef<A::Protocol> {
        WeakActorRef::from_local(self.anchor.weak_ref())
    }

    /// Returns a reference to the owning [`ActorSystem`].
    #[inline]
    pub fn system(&self) -> &ActorSystem {
        &self.system
    }

    /// Returns the logical sender address of the message most recently returned
    /// by [`Self::receive`] or [`Self::receive_timeout`].
    #[inline]
    pub fn sender(&self) -> Option<ActorAddr> {
        self.current_sender.get()
    }

    /// Returns the broadcaster address if the most recently received message
    /// arrived via multicast fan-out, otherwise `None`.
    #[inline]
    pub fn broadcaster(&self) -> Option<ActorAddr> {
        self.current_broadcaster.get()
    }

    /// Configures whether abnormal linked exits are delivered as
    /// [`BlockingEvent::LinkedDown`] (`true`) instead of automatically
    /// terminating the actor via [`BlockingEvent::Stop`] (`false`, the default).
    #[inline]
    pub fn set_trap_exit(&mut self, trap: bool) {
        self.trap_exit.set(trap);
    }

    /// Returns the current `trap_exit` setting (default `false`).
    #[inline]
    pub fn trap_exit(&self) -> bool {
        self.trap_exit.get()
    }

    /// Begins constructing an outgoing message attributed to this actor
    /// (`sender = Some(self_addr)`).
    #[inline]
    pub fn mail<'c, M>(&'c self, msg: M) -> BlockingMailBuilder<'c, M> {
        BlockingMailBuilder::new(self, msg)
    }

    /// Registers a one-way ordered `monitor` on `who` (`Priority::Normal`).
    /// Registers a one-way ordered `monitor` on `who`.
    #[inline]
    pub fn monitor<P: Protocol>(&self, who: &ActorRef<P>) -> MonitorId {
        monitor_local_actor(&self.weak_header, who, Priority::Normal)
    }

    /// Returns the number of currently active in-flight user pending requests
    /// on this blocking actor's `PendingTable`.
    #[inline]
    pub fn active_pending_requests(&self) -> usize {
        self.requester.active_user_requests()
    }

    /// Synonym for [`Self::monitor`].
    #[inline(always)]
    pub fn watch<P: Protocol>(&self, who: &ActorRef<P>) -> MonitorId {
        self.monitor(who)
    }

    /// Registers a `Priority::High` monitor on `who`.
    #[inline]
    pub fn monitor_urgent<P: Protocol>(&self, who: &ActorRef<P>) -> MonitorId {
        monitor_local_actor(&self.weak_header, who, Priority::High)
    }

    /// Synonym for [`Self::monitor_urgent`].
    #[inline(always)]
    pub fn watch_urgent<P: Protocol>(&self, who: &ActorRef<P>) -> MonitorId {
        self.monitor_urgent(who)
    }

    /// Cancels a previously registered monitor subscription.
    #[inline]
    pub fn demonitor(&self, id: MonitorId) {
        demonitor_local_actor(&self.weak_header, id);
    }

    /// Synonym for [`Self::demonitor`].
    #[inline(always)]
    pub fn unwatch(&self, id: MonitorId) {
        self.demonitor(id);
    }

    /// Establishes a symmetric, idempotent bidirectional `link` with `who`.
    #[inline]
    pub fn link<P: Protocol>(&self, who: &ActorRef<P>) {
        link_local_actors(&self.weak_header, who);
    }

    /// Symmetrically removes any active `link` with `who`.
    #[inline]
    pub fn unlink<P: Protocol>(&self, who: &ActorRef<P>) {
        unlink_local_actors(&self.weak_header, who);
    }

    /// Registers a node disconnect monitor on `node_id`.
    ///
    /// Delivers [`BlockingEvent::NodeDown`] via the high-priority control channel
    /// when `node_id` disconnects (or immediately if neither connected nor
    /// connecting, excluding the local node).
    pub fn monitor_node(&self, node_id: NodeId) -> NodeMonitorId {
        let id = allocate_node_monitor_id();
        if node_id == self.system.node_id() {
            return id;
        }
        self.ctrl
            .borrow_mut()
            .node_monitors
            .get_or_insert_with(HashSet::new)
            .insert(id);
        let weak_hdr = self.weak_header.clone();
        self.system.register_node_monitor(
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
    /// any already-queued [`BlockingEvent::NodeDown`] for `id` (`WL-B5`).
    pub fn demonitor_node(&self, id: NodeMonitorId) {
        if let Some(ref mut nm) = self.ctrl.borrow_mut().node_monitors {
            nm.remove(&id);
        }
        self.system.demonitor_node(id);
    }

    /// Synonym for [`Self::demonitor_node`].
    #[inline(always)]
    pub fn unwatch_node(&self, id: NodeMonitorId) {
        self.demonitor_node(id);
    }

    #[inline]
    fn accept_node_down(&self, id: NodeMonitorId) -> bool {
        self.ctrl
            .borrow_mut()
            .node_monitors
            .as_mut()
            .is_some_and(|nm| nm.remove(&id))
    }

    fn cleanup_node_monitors(&self) {
        if let Some(nm) = self.ctrl.borrow_mut().node_monitors.take() {
            for id in nm {
                self.system.demonitor_node(id);
            }
        }
    }

    /// Requests voluntary termination with `reason`.
    ///
    /// Subsequent [`Self::receive`] calls return [`BlockingEvent::Stop`], and
    /// returning from `run` invokes `on_exit(reason)`.
    #[inline]
    pub fn quit(&self, reason: ExitReason) {
        self.record_stop_reason(reason);
    }

    /// Idempotently sends a preemptive `Kill` signal to `who`.
    #[inline]
    pub fn kill<P: Protocol>(&self, who: &ActorRef<P>) {
        who.kill();
    }

    /// Returns a zero-allocation stack [`Spawner`](crate::Spawner) builder bound
    /// to this actor's [`ActorSystem`] for configuring and spawning child actors.
    #[inline]
    pub const fn spawner(&self) -> crate::runtime::Spawner<'_> {
        self.system.spawner()
    }

    /// Spawns a child event-based actor on the same [`ActorSystem`].
    #[inline]
    pub fn spawn<C>(&self, actor: C) -> Result<ActorRef<C::Protocol>, ActorError>
    where
        C: Actor + HandlerDispatch,
    {
        self.system.spawn(actor)
    }

    /// Spawns a child event-based actor constructed asynchronously inside its
    /// own `ActorTask` via `init` (eliminating `Option<T>` boilerplate for
    /// async-initialized resources).
    ///
    /// `init` replaces [`Actor::on_start`] for the spawned child actor.
    #[inline]
    pub fn spawn_with<C, F, Fut>(&self, init: F) -> Result<ActorRef<C::Protocol>, ActorError>
    where
        C: Actor + HandlerDispatch,
        F: FnOnce(Context<C>) -> Fut + Send + 'static,
        Fut: Future<Output = Result<C, ActorError>> + Send + 'static,
    {
        self.system.spawn_with(init)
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
        self.system.spawn_with_options(actor, opts)
    }

    /// Atomically spawns a child event-based actor and establishes a symmetric
    /// bidirectional [`Self::link`] **before** the child actor's task is
    /// scheduled on Tokio.
    #[inline]
    pub fn spawn_linked<C>(&self, actor: C) -> Result<ActorRef<C::Protocol>, ActorError>
    where
        C: Actor + HandlerDispatch,
    {
        self.spawn_linked_with_options(actor, SpawnOptions::default())
    }

    /// Atomically spawns a child event-based actor with explicit [`SpawnOptions`]
    /// and establishes a symmetric bidirectional [`Self::link`] **before** the
    /// child actor's task is scheduled on Tokio.
    #[inline]
    pub fn spawn_linked_with_options<C>(
        &self,
        actor: C,
        opts: SpawnOptions,
    ) -> Result<ActorRef<C::Protocol>, ActorError>
    where
        C: Actor + HandlerDispatch,
    {
        crate::actor::cell::spawn_event_actor_hooked(&self.system, actor, opts, None, |child| {
            self.link(child);
        })
    }

    /// Atomically spawns a child event-based actor and installs a one-way
    /// ordered [`Self::monitor`] **before** the child actor's task is
    /// scheduled on Tokio.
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

    /// Atomically spawns a child event-based actor with explicit [`SpawnOptions`]
    /// and installs a one-way ordered [`Self::monitor`] **before** the child
    /// actor's task is scheduled on Tokio (`R4-BUG-08`).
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
        let child_ref = crate::actor::cell::spawn_event_actor_hooked(
            &self.system,
            actor,
            opts,
            None,
            |child| {
                monitor_id = self.monitor(child);
            },
        )?;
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
        self.system.spawn_blocking(actor, opts)
    }

    /// Spawns a fire-and-forget detached Tokio task tracked by the system.
    #[inline]
    pub fn spawn_detached<Fut>(&self, fut: Fut) -> DetachedHandle
    where
        Fut: Future<Output = ()> + Send + 'static,
    {
        self.system.spawn_detached(fut)
    }

    // ── Pull-Model Blocking Receive API ──────────────────────────────────────

    /// Blocks the dedicated OS thread until the next [`BlockingEvent`] arrives.
    ///
    /// Strict channel order: `Control` -> `Response` (drained into `PendingTable`)
    /// -> `High` -> `Normal` (FIFO within each level).
    pub fn receive(&mut self) -> BlockingEvent<A::Protocol> {
        match self.receive_inner(None) {
            Ok(ev) => ev,
            Err(ReceiveTimeout) => unreachable!("unbounded receive cannot time out"),
        }
    }

    /// Blocks the dedicated OS thread up to `dur` waiting for the next
    /// [`BlockingEvent`], returning `Err(ReceiveTimeout)` if the deadline expires.
    ///
    /// Computes the deadline via the system's abstract [`crate::Clock`]; when a
    /// custom or virtual clock (such as `MockClock`) is configured, advancing
    /// the clock deterministically wakes this thread without real sleeps.
    pub fn receive_timeout(
        &mut self,
        dur: Duration,
    ) -> Result<BlockingEvent<A::Protocol>, ReceiveTimeout> {
        let deadline = self.system.clock().now().checked_add(dur);
        self.receive_inner(deadline)
    }

    fn receive_inner(
        &mut self,
        deadline: Option<Instant>,
    ) -> Result<BlockingEvent<A::Protocol>, ReceiveTimeout> {
        struct CancelTimerGuard(Option<Scheduled>);
        impl Drop for CancelTimerGuard {
            fn drop(&mut self) {
                if let Some(sched) = self.0.take() {
                    sched.cancel();
                }
            }
        }

        let use_custom_clock = deadline.is_some() && self.system.uses_custom_clock();
        let mut _custom_timer = CancelTimerGuard(None);
        if use_custom_clock
            && let Some(dl) = deadline
            && self.system.clock().now() < dl
            && let Some(weak_parker) = self.anchor.mailbox().wake_slot().weak_blocking_parker()
        {
            let sched = self.system.clock().schedule(
                dl,
                Box::new(move || {
                    if let Some(parker) = weak_parker.upgrade() {
                        parker.wake();
                    }
                }),
            );
            _custom_timer.0 = Some(sched);
        }

        loop {
            // 1. If a terminal stop reason is already recorded (e.g. `ctx.quit`,
            //    `Kill`, or untrapped abnormal `LinkedExit` during a request wait),
            //    surface it immediately!
            if let Some(reason) = self.peek_stop_reason() {
                self.clear_meta();
                return Ok(BlockingEvent::Stop(reason));
            }

            // 2. Drain deferred & live Control signals (highest priority).
            while let Some(sig) = self.pop_next_control() {
                match sig {
                    ControlSignal::Kill => {
                        self.record_kill_stop();
                        self.clear_meta();
                        return Ok(BlockingEvent::Stop(ExitReason::Kill));
                    }
                    ControlSignal::Unreachable => {
                        // Preserve send-then-drop delivery guarantee: finish
                        // draining any business envelopes enqueued strictly
                        // before the last external ActorRef dropped!
                        self.ctrl.borrow_mut().unreachable_pending = true;
                    }
                    ControlSignal::Quit(reason) => {
                        self.record_stop_reason(reason.clone());
                        self.clear_meta();
                        return Ok(BlockingEvent::Stop(reason));
                    }
                    ControlSignal::UserShutdown => {
                        self.ctrl.borrow_mut().draining_shutdown = true;
                    }
                    ControlSignal::NodeDown(id, nd) => {
                        if !self.accept_node_down(id) {
                            continue;
                        }
                        self.clear_meta();
                        return Ok(BlockingEvent::NodeDown(nd));
                    }
                    ControlSignal::LinkedExit(exit) => {
                        if !self.anchor.header().accept_linked_exit(exit.source) {
                            continue;
                        }
                        // SPEC §8.2: `ExitReason::Kill` is unconditionally fatal even with trap_exit=true.
                        if exit.reason == ExitReason::Kill {
                            self.record_kill_stop();
                            self.clear_meta();
                            return Ok(BlockingEvent::Stop(ExitReason::Kill));
                        }
                        if self.trap_exit.get() {
                            self.clear_meta();
                            return Ok(BlockingEvent::LinkedDown(exit));
                        }
                        if !exit.reason.is_normal() {
                            let r = exit.reason;
                            self.record_stop_reason(r.clone());
                            self.clear_meta();
                            return Ok(BlockingEvent::Stop(r));
                        }
                        // Default trap_exit=false ignores ExitReason::Normal.
                    }
                }
            }

            // 3. Drain any ready Response envelopes into PendingTable so
            //    concurrently issued BlockingRequestHandles stay up to date.
            while let Some(resp) = self.anchor.mailbox().pop_response() {
                self.requester.deliver_response(resp);
            }

            // 4. Pop next High/Normal business envelope.
            if let Some(env) = self.anchor.mailbox().pop_envelope() {
                let sender = env.sender();
                let broadcaster = env.broadcaster();
                self.current_sender.set(sender);
                self.current_broadcaster.set(broadcaster);
                match env.body {
                    EnvelopeBody::Message(payload) | EnvelopeBody::Multicast { payload, .. } => {
                        crate::telemetry::record_processed_messages(A::Protocol::WIRE_NAME, 1);
                        let blocking_msg =
                            <A::Protocol as Protocol>::into_blocking_message(payload, None);
                        return Ok(BlockingEvent::Message(blocking_msg));
                    }
                    EnvelopeBody::Request {
                        payload, reply_to, ..
                    } => {
                        crate::telemetry::record_processed_messages(A::Protocol::WIRE_NAME, 1);
                        let blocking_msg = <A::Protocol as Protocol>::into_blocking_message(
                            crate::protocol::Payload::Owned(payload),
                            Some(reply_to),
                        );
                        return Ok(BlockingEvent::Message(blocking_msg));
                    }
                    EnvelopeBody::Down(down) => {
                        let down = *down;
                        if !self.anchor.header().clear_fired_monitor(down.monitor_id) {
                            self.clear_meta();
                            continue;
                        }
                        self.clear_meta();
                        return Ok(BlockingEvent::WatchedDown(down));
                    }
                    EnvelopeBody::Action(_) => {
                        // Blocking actors do not expose closure `run_delayed`; ignore defensively.
                        continue;
                    }
                }
            }

            // 5. If unreachable or draining for system shutdown and mailbox is
            //    now empty -> emit terminal Stop event.
            if self.ctrl.borrow().unreachable_pending {
                self.record_stop_reason(ExitReason::Unreachable);
                self.clear_meta();
                return Ok(BlockingEvent::Stop(ExitReason::Unreachable));
            }
            if self.ctrl.borrow().draining_shutdown {
                self.record_stop_reason(ExitReason::UserShutdown);
                self.clear_meta();
                return Ok(BlockingEvent::Stop(ExitReason::UserShutdown));
            }

            // 6. Dekker-fenced park / unreachable check BEFORE checking an
            //    expired timeout so `receive_timeout(Duration::ZERO)` poll loops
            //    and post-timeout `is_closed()` races still detect `Unreachable`!
            match self.anchor.try_park_or_unreachable() {
                ParkDecision::Continue => continue,
                ParkDecision::Unreachable => {
                    self.record_stop_reason(ExitReason::Unreachable);
                    self.clear_meta();
                    return Ok(BlockingEvent::Stop(ExitReason::Unreachable));
                }
                ParkDecision::AlreadyClosed => {
                    let reason = self.inspect_closed_control_reason();
                    if matches!(reason, ExitReason::Unreachable)
                        && self.anchor.mailbox().has_envelopes()
                    {
                        self.ctrl.borrow_mut().unreachable_pending = true;
                        continue;
                    }
                    self.record_stop_reason(reason.clone());
                    self.clear_meta();
                    return Ok(BlockingEvent::Stop(reason));
                }
                ParkDecision::Park => match deadline {
                    None => {
                        self.anchor.mailbox().wake_slot().wait_blocking();
                        self.anchor.header().ensure_active_on_wake();
                    }
                    Some(dl) => {
                        if self.system.clock().now() >= dl {
                            self.anchor.header().ensure_active_on_wake();
                            if self.anchor.header().is_closed() {
                                continue;
                            }
                            return Err(ReceiveTimeout);
                        }
                        if use_custom_clock {
                            // Virtual / custom Clock mode: park until woken by either
                            // an incoming message/control signal or our scheduled clock timer.
                            self.anchor.mailbox().wake_slot().wait_blocking();
                            self.anchor.header().ensure_active_on_wake();
                            if self.system.clock().now() >= dl
                                && !self.anchor.mailbox().has_any_work()
                            {
                                if self.anchor.header().is_closed() {
                                    continue;
                                }
                                return Err(ReceiveTimeout);
                            }
                        } else {
                            let woken = self.anchor.mailbox().wake_slot().wait_blocking_until(dl);
                            // CRITICAL: Restore ACTIVE_BIT immediately upon returning
                            // from parked sleep (even on timeout) so concurrent
                            // external ref drops never treat a running thread as parked!
                            self.anchor.header().ensure_active_on_wake();
                            if !woken && !self.anchor.mailbox().has_any_work() {
                                if self.anchor.header().is_closed() {
                                    continue;
                                }
                                return Err(ReceiveTimeout);
                            }
                        }
                    }
                },
            }
        }
    }

    // ── Internal Control & Lifecycle Helpers ─────────────────────────────────

    #[inline]
    fn clear_meta(&self) {
        self.current_sender.set(None);
        self.current_broadcaster.set(None);
    }

    #[inline]
    fn pop_next_control(&self) -> Option<ControlSignal> {
        let deferred = self.ctrl.borrow_mut().deferred_controls.pop_front();
        deferred.or_else(|| self.anchor.mailbox().pop_control())
    }

    #[inline]
    fn record_stop_reason(&self, reason: ExitReason) {
        let mut ctrl = self.ctrl.borrow_mut();
        if ctrl.pending_stop.is_none() {
            ctrl.pending_stop = Some(reason);
        }
    }

    #[inline]
    fn record_kill_stop(&self) {
        // Kill always takes precedence as the terminal stop reason.
        self.ctrl.borrow_mut().pending_stop = Some(ExitReason::Kill);
    }

    #[inline]
    pub(crate) fn peek_stop_reason(&self) -> Option<ExitReason> {
        self.ctrl.borrow().pending_stop.clone()
    }

    fn inspect_closed_control_reason(&self) -> ExitReason {
        while let Some(sig) = self.anchor.mailbox().pop_control() {
            match sig {
                ControlSignal::Kill => return ExitReason::Kill,
                ControlSignal::LinkedExit(ref exit) if exit.reason == ExitReason::Kill => {
                    if self.anchor.header().accept_linked_exit(exit.source) {
                        return ExitReason::Kill;
                    }
                }
                ControlSignal::Unreachable => return ExitReason::Unreachable,
                ControlSignal::Quit(r) => return r,
                _ => {}
            }
        }
        ExitReason::Unreachable
    }

    pub(crate) fn check_early_control_before_start(&self) -> Option<ExitReason> {
        while let Some(sig) = self.anchor.mailbox().pop_control() {
            match sig {
                ControlSignal::Kill => {
                    self.record_kill_stop();
                    return Some(ExitReason::Kill);
                }
                ControlSignal::LinkedExit(ref exit) if exit.reason == ExitReason::Kill => {
                    if self.anchor.header().accept_linked_exit(exit.source) {
                        self.record_kill_stop();
                        return Some(ExitReason::Kill);
                    }
                }
                ControlSignal::Unreachable => {
                    self.record_stop_reason(ExitReason::Unreachable);
                    return Some(ExitReason::Unreachable);
                }
                other => self.ctrl.borrow_mut().deferred_controls.push_back(other),
            }
        }
        None
    }

    pub(crate) fn mark_running(&self) {
        self.anchor
            .header()
            .set_phase(crate::runtime::control_block::ActorPhase::Running);
    }

    /// Runs steps 1 and 2 of the unified 6-step exit sequence prior to `on_exit`.
    pub(crate) fn begin_unified_exit(&mut self, reason: &ExitReason) {
        // Record terminal stop reason BEFORE setting `CLOSED_BIT = 1` so any
        // `.request().receive()` invoked inside `on_exit` fails fast instead of
        // deadlocking forever on a closed mailbox that drops replies/timeouts.
        self.record_stop_reason(reason.clone());
        self.anchor.header().mark_closed();
        self.anchor
            .header()
            .set_phase(crate::runtime::control_block::ActorPhase::Exiting);
        let _ = self.anchor.mailbox().close_and_drain();
        self.requester.cancel_all_pending();
        self.cleanup_node_monitors();
        self.clear_meta();
    }

    /// Runs steps 4 & 5 of the unified 6-step exit sequence (`notify_terminated`).
    pub(crate) fn finish_termination_fanout(&self, reason: &ExitReason) {
        self.anchor.header().notify_terminated(reason);
    }
}

impl<A: BlockingActor> BlockingMailEndpoint for BlockingCtx<A> {
    #[inline]
    fn sender_addr(&self) -> ActorAddr {
        self.addr
    }

    #[inline]
    fn system_ref(&self) -> &ActorSystem {
        &self.system
    }

    #[inline]
    fn is_endpoint_closed(&self) -> bool {
        self.anchor.header().is_closed()
    }

    #[inline]
    fn requester_cell(&self) -> &LocalRequesterCell {
        &self.requester
    }

    #[inline]
    fn acquire_keepalive(&self) -> Option<LocalStrongKeepalive> {
        Some(self.weak_header.acquire_host_strong_keepalive())
    }

    fn make_reply_route(
        &self,
        message_id: MessageId,
        responder: Option<ActorAddr>,
        priority: Priority,
    ) -> RawReplyRoute {
        RawReplyRoute::new(LocalActorReplySink::new(
            self.weak_header.clone(),
            message_id,
            Some(self.addr),
            responder,
            priority,
        ))
    }

    fn schedule_timeout(
        &self,
        message_id: MessageId,
        priority: Priority,
        deadline: Instant,
    ) -> Scheduled {
        let header = self.weak_header.clone();
        self.system.clock().schedule(
            deadline,
            Box::new(move || {
                let _ = header.push_response_if_open(ResponseEnvelope::new(
                    message_id,
                    None,
                    priority,
                    Err(RequestError::Timeout),
                ));
            }),
        )
    }

    fn wait_for_response(
        &self,
        message_id: MessageId,
    ) -> Result<Box<dyn Any + Send>, RequestError> {
        match self.wait_for_any_response(&[message_id]) {
            Ok((_, res)) => res,
            Err(abort_err) => {
                self.requester.cancel(message_id);
                Err(abort_err)
            }
        }
    }

    fn wait_for_any_response(
        &self,
        message_ids: &[MessageId],
    ) -> crate::blocking::handle::BlockingAnyResponseOutcome {
        let waker = Waker::noop();
        let mut cx = TaskContext::from_waker(waker);

        loop {
            if let Some(reason) = self.peek_stop_reason() {
                return Err(match reason {
                    ExitReason::Failed(err) => RequestError::Failed(err),
                    _ => RequestError::SystemShutdown,
                });
            }
            if self.anchor.header().is_closed() {
                return Err(RequestError::SystemShutdown);
            }

            let mut deferred_keep = VecDeque::new();
            let mut deferred_pending = {
                let mut ctrl = self.ctrl.borrow_mut();
                std::mem::take(&mut ctrl.deferred_controls)
            };
            let mut control_abort: Option<RequestError> = None;
            while let Some(sig) = deferred_pending
                .pop_front()
                .or_else(|| self.anchor.mailbox().pop_control())
            {
                match sig {
                    ControlSignal::Kill => {
                        self.record_kill_stop();
                        control_abort = Some(RequestError::SystemShutdown);
                        break;
                    }
                    ControlSignal::Unreachable => {
                        self.record_stop_reason(ExitReason::Unreachable);
                        control_abort = Some(RequestError::SystemShutdown);
                        break;
                    }
                    ControlSignal::Quit(reason) => {
                        self.record_stop_reason(reason);
                        control_abort = Some(RequestError::SystemShutdown);
                        break;
                    }
                    ControlSignal::UserShutdown => {
                        self.ctrl.borrow_mut().draining_shutdown = true;
                    }
                    ControlSignal::LinkedExit(exit) => {
                        if exit.reason == ExitReason::Kill {
                            if !self.anchor.header().accept_linked_exit(exit.source) {
                                continue;
                            }
                            self.record_kill_stop();
                            control_abort = Some(RequestError::SystemShutdown);
                            break;
                        }
                        if self.trap_exit.get() {
                            deferred_keep.push_back(ControlSignal::LinkedExit(exit));
                        } else if !exit.reason.is_normal() {
                            if !self.anchor.header().accept_linked_exit(exit.source) {
                                continue;
                            }
                            let reason = exit.reason;
                            self.record_stop_reason(reason.clone());
                            control_abort = Some(match reason {
                                ExitReason::Failed(err) => RequestError::Failed(err),
                                other => RequestError::Failed(ActorError::with_message(
                                    ErrorCode::ActorSystemShutdown,
                                    format!("blocking request interrupted by linked exit: {other}"),
                                )),
                            });
                            break;
                        } else {
                            // `WL-B3`: Consume pending/suppressed accounting even when
                            // `trap_exit == false` ignores a `Normal` linked exit so
                            // `pending_linked_exits` never leaks and future abnormal
                            // exits are never falsely suppressed.
                            let _ = self.anchor.header().accept_linked_exit(exit.source);
                        }
                    }
                    ControlSignal::NodeDown(id, nd) => {
                        deferred_keep.push_back(ControlSignal::NodeDown(id, nd));
                    }
                }
            }
            if !deferred_keep.is_empty() || !deferred_pending.is_empty() {
                let mut ctrl = self.ctrl.borrow_mut();
                for sig in deferred_keep {
                    ctrl.deferred_controls.push_back(sig);
                }
                for sig in deferred_pending {
                    ctrl.deferred_controls.push_back(sig);
                }
            }
            if let Some(err) = control_abort {
                return Err(err);
            }

            while let Some(resp) = self.anchor.mailbox().pop_response() {
                self.requester.deliver_response(resp);
            }

            if message_ids.len() == 1 {
                if let Poll::Ready(res) = self.requester.poll_slot(message_ids[0], &mut cx) {
                    return Ok((0, res));
                }
            } else {
                let mut unmatched = Vec::new();
                while let Some(ready_mid) = self.requester.take_next_ready_id() {
                    if let Some(idx) = message_ids.iter().position(|&m| m == ready_mid) {
                        self.requester
                            .push_back_unmatched_ready_ids(std::mem::take(&mut unmatched));
                        if let Poll::Ready(res) =
                            self.requester.poll_popped_ready_slot(ready_mid, &mut cx)
                        {
                            return Ok((idx, res));
                        }
                        break;
                    } else {
                        unmatched.push(ready_mid);
                    }
                }
                if !unmatched.is_empty() {
                    self.requester
                        .push_back_unmatched_ready_ids(std::mem::take(&mut unmatched));
                }
            }

            self.anchor.mailbox().wake_slot().wait_blocking();
        }
    }

    #[inline]
    fn cancel_request(&self, message_id: MessageId) {
        self.requester.cancel(message_id);
    }
}

impl<A: BlockingActor> Drop for BlockingCtx<A> {
    fn drop(&mut self) {
        self.cleanup_node_monitors();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::actor::Exit;
    use crate::config::ActorSystemConfig;
    use crate::id::{ActorId, CodecId, ProtocolId, ProtocolVersion};
    use crate::mailbox::WakeSlot;
    use crate::protocol::{Payload, stable_protocol_id};

    enum UnitBlockingProto {}

    impl Protocol for UnitBlockingProto {
        const WIRE_NAME: &'static str = "raf.test.blocking.unit";
        const PROTOCOL_ID: ProtocolId = stable_protocol_id(Self::WIRE_NAME);
        const PROTOCOL_VERSION: ProtocolVersion = ProtocolVersion::V1;
        const CODEC_ID: CodecId = CodecId::RAF_BINARY;
        type BlockingMessage = ();
        fn into_blocking_message(_: Payload<Self>, _: Option<RawReplyRoute>) {}
    }

    struct DummyBlocking;
    impl BlockingActor for DummyBlocking {
        type Protocol = UnitBlockingProto;
        fn run(&mut self, _ctx: &mut BlockingCtx<Self>) {}
    }

    #[test]
    fn wl_b3_and_wl_b6_blocking_ctx_early_linked_kill_and_normal_wait_response_accounting() {
        let sys = ActorSystem::new(ActorSystemConfig::default()).unwrap();

        // 1. `WL-B6`: `check_early_control_before_start` must abort immediately on
        //    active `LinkedExit(Kill)` (while ignoring a suppressed one).
        let addr1 = sys.allocate_actor_addr();
        let (strong1, anchor1) =
            HostAnchor::<UnitBlockingProto, ()>::allocate_for_system_with_policy(
                addr1,
                None,
                crate::config::MailboxPolicy::StrictFifo,
                WakeSlot::new_blocking(),
                (),
                &sys,
            );
        let weak1 = strong1.weak_header();
        let ctx1 =
            BlockingCtx::<DummyBlocking>::new(addr1, anchor1, weak1.clone(), sys.internal_view());
        let killer_addr = ActorAddr::new(sys.node_id(), ActorId::new(9999));
        weak1.push_control(ControlSignal::LinkedExit(Exit {
            source: killer_addr,
            reason: ExitReason::Kill,
        }));
        assert_eq!(
            ctx1.check_early_control_before_start(),
            Some(ExitReason::Kill)
        );
        drop(ctx1);
        drop(strong1);

        // 2. `WL-B3`: `wait_for_any_response` must call `accept_linked_exit` when
        //    ignoring `Normal` `LinkedExit` under `trap_exit = false` so
        //    `pending_linked_exits` / `suppressed_linked_exits` drop to 0.
        let addr2 = sys.allocate_actor_addr();
        let (strong2, anchor2) =
            HostAnchor::<UnitBlockingProto, ()>::allocate_for_system_with_policy(
                addr2,
                None,
                crate::config::MailboxPolicy::StrictFifo,
                WakeSlot::new_blocking(),
                (),
                &sys,
            );
        let weak2 = strong2.weak_header();
        let ctx2 =
            BlockingCtx::<DummyBlocking>::new(addr2, anchor2, weak2.clone(), sys.internal_view());

        let (peer_strong, peer_anchor) =
            HostAnchor::<UnitBlockingProto, ()>::allocate_for_system_with_policy(
                sys.allocate_actor_addr(),
                None,
                crate::config::MailboxPolicy::StrictFifo,
                WakeSlot::new_blocking(),
                (),
                &sys,
            );
        let peer_weak = peer_strong.weak_header();
        LocalWeakHeader::link_pair(&weak2, &peer_weak);
        peer_anchor.header().notify_terminated(&ExitReason::Normal);
        assert_eq!(ctx2.anchor.header().pending_linked_exit_count(), 1);

        let mid = ctx2
            .requester
            .allocate(crate::request::pending::QuotaClass::User, None, None)
            .unwrap();
        ctx2.anchor.mailbox().push_response(ResponseEnvelope::new(
            mid,
            None,
            Priority::Normal,
            Ok(Box::new(42u32)),
        ));
        let (idx, res) = ctx2.wait_for_any_response(&[mid]).unwrap();
        assert_eq!(idx, 0);
        assert_eq!(*res.unwrap().downcast::<u32>().unwrap(), 42u32);
        assert_eq!(
            ctx2.anchor.header().pending_linked_exit_count(),
            0,
            "WL-B3: Normal LinkedExit ignored during wait_response must clear pending_linked_exits"
        );
        assert_eq!(ctx2.anchor.header().suppressed_linked_exit_count(), 0);

        drop(ctx2);
        drop(strong2);
        drop(peer_strong);
        drop(peer_anchor);
        sys.shutdown_blocking().unwrap();
    }
}
