//! Zero-thread external synchronous endpoint [`ScopedActor`] (CAF `scoped_actor`
//! equivalent) borrowing the caller's synchronous OS thread.

use std::any::Any;
use std::cell::{Cell, RefCell};
use std::collections::HashMap;
use std::fmt;
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use std::sync::{Arc, Weak};
use std::task::{Context as TaskContext, Poll, Waker};
use std::time::{Duration, Instant};

use concurrent_queue::ConcurrentQueue;

use crate::actor::context::LocalRequesterCell;
use crate::actor::handle::MonitorTarget;
use crate::actor::lifecycle::{allocate_monitor_id, allocate_node_monitor_id};
use crate::actor::{ActorRef, Down, NodeDown};
use crate::blocking::handle::{BlockingMailBuilder, BlockingMailEndpoint};
use crate::error::RequestError;
use crate::id::{ActorAddr, MonitorId, NodeId, NodeMonitorId};
use crate::mailbox::waker::BlockingParker;
use crate::mailbox::{Priority, ResponseEnvelope};
use crate::protocol::Protocol;
use crate::registry::endpoint_dir::ResponseEndpoint;
use crate::request::MessageId;
use crate::request::promise::{RawReplyRoute, ReplySink};
use crate::runtime::control_block::LocalStrongKeepalive;
use crate::runtime::{ActorSystem, Clock, Scheduled};

const QUOTA_EXCEEDED_TAG: u64 = 1u64 << 63;
const SHUTDOWN_TAG: u64 = 1u64 << 62;
const LOCAL_NODE_TAG: u64 = 1u64 << 61;

#[inline]
const fn is_quota_tagged(raw: u64) -> bool {
    (raw & QUOTA_EXCEEDED_TAG) != 0
}

#[inline]
const fn is_shutdown_tagged(raw: u64) -> bool {
    (raw & SHUTDOWN_TAG) != 0
}

#[inline]
const fn is_local_node_tagged(raw: u64) -> bool {
    (raw & LOCAL_NODE_TAG) != 0
}

struct ScopedInbox {
    /// Lazily allocated only if an urgent (`Priority::High`) response arrives (`R4-PERF-05`).
    responses_high: std::sync::OnceLock<ConcurrentQueue<ResponseEnvelope>>,
    responses_normal: ConcurrentQueue<ResponseEnvelope>,
    /// Lazily allocated only if an actor monitor `Down` is delivered (`R4-PERF-05`).
    downs: std::sync::OnceLock<ConcurrentQueue<Down>>,
    /// Lazily allocated only if a `NodeDown` notification is delivered (`R4-PERF-05`).
    node_downs: std::sync::OnceLock<ConcurrentQueue<(NodeMonitorId, NodeDown)>>,
    closed: AtomicBool,
    parker: Arc<BlockingParker>,
}

impl ScopedInbox {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            responses_high: std::sync::OnceLock::new(),
            responses_normal: ConcurrentQueue::unbounded(),
            downs: std::sync::OnceLock::new(),
            node_downs: std::sync::OnceLock::new(),
            closed: AtomicBool::new(false),
            parker: Arc::new(BlockingParker::new()),
        })
    }

    #[inline]
    fn push_response(&self, resp: ResponseEnvelope) {
        if self.closed.load(Ordering::Acquire) {
            return;
        }
        let _ = match resp.priority {
            Priority::High => self
                .responses_high
                .get_or_init(ConcurrentQueue::unbounded)
                .push(resp),
            Priority::Normal => self.responses_normal.push(resp),
        };
        self.parker.wake();
    }

    #[inline]
    fn pop_response(&self) -> Option<ResponseEnvelope> {
        self.responses_high
            .get()
            .and_then(|q| q.pop().ok())
            .or_else(|| self.responses_normal.pop().ok())
    }

    #[inline]
    fn push_down(&self, down: Down) {
        if self.closed.load(Ordering::Acquire) {
            return;
        }
        let _ = self
            .downs
            .get_or_init(ConcurrentQueue::unbounded)
            .push(down);
        self.parker.wake();
    }

    #[inline]
    fn push_node_down(&self, id: NodeMonitorId, nd: NodeDown) {
        if self.closed.load(Ordering::Acquire) {
            return;
        }
        let _ = self
            .node_downs
            .get_or_init(ConcurrentQueue::unbounded)
            .push((id, nd));
        self.parker.wake();
    }
}

struct ScopedReplySink {
    weak_inbox: Weak<ScopedInbox>,
    message_id: MessageId,
    original_sender: ActorAddr,
    responder: Option<ActorAddr>,
    priority: Priority,
    clock: Arc<dyn Clock>,
    system_shutdown: Arc<AtomicU8>,
}

impl ReplySink for ScopedReplySink {
    fn deliver_boxed(self: Box<Self>, value: Box<dyn Any + Send>) {
        if let Some(inbox) = self.weak_inbox.upgrade() {
            inbox.push_response(ResponseEnvelope::new(
                self.message_id,
                self.responder,
                self.priority,
                Ok(value),
            ));
        }
    }

    fn fail_request(self: Box<Self>, error: RequestError) {
        if let Some(inbox) = self.weak_inbox.upgrade() {
            inbox.push_response(ResponseEnvelope::new(
                self.message_id,
                self.responder,
                self.priority,
                Err(error),
            ));
        }
    }

    #[inline]
    fn message_id(&self) -> MessageId {
        self.message_id
    }

    #[inline]
    fn original_sender(&self) -> Option<ActorAddr> {
        Some(self.original_sender)
    }

    #[inline]
    fn priority(&self) -> Priority {
        self.priority
    }

    #[inline]
    fn clock(&self) -> Option<Arc<dyn Clock>> {
        Some(Arc::clone(&self.clock))
    }

    #[inline]
    fn is_system_shutting_down(&self) -> bool {
        self.system_shutdown.load(Ordering::Acquire) == crate::runtime::system::SYS_SHUTDOWN
    }
}

struct ScopedMonitorSlot {
    target: MonitorTarget,
    delivered: Option<Down>,
    quota_released: bool,
}

struct ScopedNodeMonitorSlot {
    delivered: Option<NodeDown>,
    quota_released: bool,
}

/// External synchronous interaction endpoint borrowing the caller's current OS
/// thread (zero extra OS threads created; `!Sync`).
///
/// Allocates a temporary [`ActorAddr`] for attributed sends, blocking
/// request-response fan-out via [`BlockingMailBuilder`] /
/// [`crate::BlockingRequestHandle`], and blocking `monitor` / `wait_down` /
/// `monitor_node` / `wait_node_down`. Automatically cancels remaining waits and
/// releases quotas on [`Drop`].
pub struct ScopedActor {
    addr: ActorAddr,
    system: ActorSystem,
    inbox: Arc<ScopedInbox>,
    parker_slot: usize,
    requester: Arc<LocalRequesterCell>,
    monitor_quota_active: Cell<usize>,
    monitors: RefCell<HashMap<MonitorId, ScopedMonitorSlot>>,
    node_monitors: RefCell<HashMap<NodeMonitorId, ScopedNodeMonitorSlot>>,
}

struct ScopedEndpointTarget {
    inbox: Weak<ScopedInbox>,
    requester: Weak<LocalRequesterCell>,
}

impl ResponseEndpoint for ScopedEndpointTarget {
    #[inline]
    fn deliver_response(&self, resp: ResponseEnvelope) -> bool {
        if let Some(inbox) = self.inbox.upgrade() {
            inbox.push_response(resp);
            true
        } else {
            false
        }
    }

    #[cfg(feature = "remote")]
    fn fail_requests_for_peer_incarnation(
        &self,
        peer: NodeId,
        old_nonce: Option<crate::id::InstanceNonce>,
        error: RequestError,
    ) {
        if let (Some(inbox), Some(req)) = (self.inbox.upgrade(), self.requester.upgrade()) {
            for id in req.pending_ids_for_peer_incarnation(peer, old_nonce) {
                inbox.push_response(ResponseEnvelope::new(
                    id,
                    None,
                    Priority::High,
                    Err(error.clone()),
                ));
            }
        }
    }

    fn fail_all_pending(&self, error: RequestError) {
        if let (Some(inbox), Some(req)) = (self.inbox.upgrade(), self.requester.upgrade()) {
            for id in req.all_pending_ids() {
                inbox.push_response(ResponseEnvelope::new(
                    id,
                    None,
                    Priority::High,
                    Err(error.clone()),
                ));
            }
        }
    }
}

struct ScopedCancelTimerGuard(Option<Scheduled>);

impl Drop for ScopedCancelTimerGuard {
    #[inline]
    fn drop(&mut self) {
        if let Some(s) = self.0.take() {
            s.cancel();
        }
    }
}

impl ScopedActor {
    /// Creates a new thread-affine [`ScopedActor`] bound to `system`.
    ///
    /// # Panics (Debug Builds)
    ///
    /// Panics with a `debug_assert!` if called from inside an event-based
    /// [`crate::Actor`] handler or lifecycle hook, because blocking on a Tokio
    /// runtime worker thread can deadlock the actor system.
    pub(crate) fn new(system: ActorSystem) -> Self {
        debug_assert!(
            !crate::actor::cell::is_in_event_actor_context(),
            "ScopedActor must NOT be created or waited on inside an event-based Actor handler/hook"
        );
        let addr = system.allocate_actor_addr();
        let endpoint_user_limit = system.config().max_user_pending_requests_per_endpoint;
        let requester = Arc::new(LocalRequesterCell::new(
            system.node_id(),
            endpoint_user_limit,
            Arc::clone(system.pending_quota()),
        ));
        requester.enable_ready_queue();
        let inbox = ScopedInbox::new();
        let parker_slot = system.register_scoped_parker(Arc::downgrade(&inbox.parker));
        system.endpoint_dir().register_external(
            addr.actor_id,
            ScopedEndpointTarget {
                inbox: Arc::downgrade(&inbox),
                requester: Arc::downgrade(&requester),
            },
        );
        Self {
            addr,
            system,
            inbox,
            parker_slot,
            requester,
            monitor_quota_active: Cell::new(0),
            monitors: RefCell::new(HashMap::new()),
            node_monitors: RefCell::new(HashMap::new()),
        }
    }

    /// Returns this scoped endpoint's temporary [`ActorAddr`].
    #[inline]
    pub fn addr(&self) -> ActorAddr {
        self.addr
    }

    /// Returns the number of currently active in-flight user pending requests
    /// (and active user monitors sharing the endpoint quota) on this scoped actor.
    #[inline]
    pub fn active_pending_requests(&self) -> usize {
        self.requester.active_user_requests()
    }

    /// Begins constructing an outgoing message attributed to this scoped actor
    /// (`sender = Some(self.addr())`).
    #[inline]
    pub fn mail<'c, M>(&'c self, msg: M) -> BlockingMailBuilder<'c, M> {
        BlockingMailBuilder::new(self, msg)
    }

    fn try_acquire_monitor_quota(&self) -> Result<(), RequestError> {
        // Share the exact per-endpoint user quota (SPEC §9.2) with pending requests!
        self.requester.try_reserve_external_user_slot()?;
        self.monitor_quota_active
            .set(self.monitor_quota_active.get() + 1);
        Ok(())
    }

    fn release_monitor_quota(&self) {
        let cur = self.monitor_quota_active.get();
        debug_assert!(cur > 0, "ScopedActor monitor quota underflow");
        self.monitor_quota_active.set(cur.saturating_sub(1));
        self.requester.release_external_user_slot();
    }

    fn drain_inbox(&self) {
        while let Some(resp) = self.inbox.pop_response() {
            self.requester.deliver_response(resp);
        }
        if let Some(downs) = self.inbox.downs.get() {
            while let Ok(down) = downs.pop() {
                let mut map = self.monitors.borrow_mut();
                if let Some(slot) = map.get_mut(&down.monitor_id)
                    && slot.delivered.is_none()
                {
                    slot.delivered = Some(down);
                    if !slot.quota_released {
                        slot.quota_released = true;
                        self.release_monitor_quota();
                    }
                }
            }
        }
        if let Some(node_downs) = self.inbox.node_downs.get() {
            while let Ok((id, nd)) = node_downs.pop() {
                let mut map = self.node_monitors.borrow_mut();
                if let Some(slot) = map.get_mut(&id)
                    && slot.delivered.is_none()
                {
                    slot.delivered = Some(nd);
                    if !slot.quota_released {
                        slot.quota_released = true;
                        self.release_monitor_quota();
                    }
                }
            }
        }
    }

    /// Registers a one-way ordered `monitor` on `who`.
    pub fn monitor<P: Protocol>(&self, who: &ActorRef<P>) -> MonitorId {
        if self.system.is_fully_shutdown() {
            return MonitorId::new(allocate_monitor_id().as_u64() | SHUTDOWN_TAG);
        }
        if self.try_acquire_monitor_quota().is_err() {
            return MonitorId::new(allocate_monitor_id().as_u64() | QUOTA_EXCEEDED_TAG);
        }

        let id = allocate_monitor_id();
        let target = who.monitor_target();
        self.monitors.borrow_mut().insert(
            id,
            ScopedMonitorSlot {
                target,
                delivered: None,
                quota_released: false,
            },
        );

        let weak_inbox = Arc::downgrade(&self.inbox);
        who.install_monitor_callback(
            id,
            Priority::Normal,
            Box::new(move |down, _prio| {
                if let Some(inbox) = weak_inbox.upgrade() {
                    inbox.push_down(down);
                }
            }),
        );

        // `WL-B4`: Re-check after installing the callback so concurrent system
        // shutdown never leaks an orphaned monitor entry or endpoint quota.
        if self.system.is_fully_shutdown() {
            self.drain_inbox();
            let detach = {
                let mut map = self.monitors.borrow_mut();
                if map.get(&id).is_some_and(|slot| slot.delivered.is_none()) {
                    map.remove(&id)
                } else {
                    None
                }
            };
            if let Some(mut slot) = detach {
                if !slot.quota_released {
                    slot.quota_released = true;
                    self.release_monitor_quota();
                }
                slot.target.remove_monitor_entry(id);
                return MonitorId::new(id.as_u64() | SHUTDOWN_TAG);
            }
        }
        id
    }

    /// Synonym for [`Self::monitor`].
    #[inline(always)]
    pub fn watch<P: Protocol>(&self, who: &ActorRef<P>) -> MonitorId {
        self.monitor(who)
    }

    /// Cancels a previously registered monitor subscription and releases its quota.
    pub fn demonitor(&self, id: MonitorId) {
        if is_quota_tagged(id.as_u64()) || is_shutdown_tagged(id.as_u64()) {
            return;
        }
        let removed = self.monitors.borrow_mut().remove(&id);
        if let Some(mut slot) = removed {
            if !slot.quota_released {
                slot.quota_released = true;
                self.release_monitor_quota();
            }
            slot.target.remove_monitor_entry(id);
        }
    }

    /// Synonym for [`Self::demonitor`].
    #[inline(always)]
    pub fn unwatch(&self, id: MonitorId) {
        self.demonitor(id);
    }

    /// Blocks the current thread until [`Down`] arrives for `id`.
    pub fn wait_down(&self, id: MonitorId) -> Result<Down, RequestError> {
        self.wait_down_inner(id, None)
    }

    /// Blocks the current thread up to `dur` (measured on `system.clock()`)
    /// waiting for [`Down`] for `id`.
    ///
    /// If `clock.now() + dur` overflows `Instant`, treats the wait as unbounded
    /// rather than panicking.
    pub fn wait_down_timeout(&self, id: MonitorId, dur: Duration) -> Result<Down, RequestError> {
        let deadline = self.system.clock().now().checked_add(dur);
        self.wait_down_inner(id, deadline)
    }

    fn park_until_deadline(
        &self,
        deadline: Option<Instant>,
        custom_timer: &mut Option<ScopedCancelTimerGuard>,
    ) -> bool {
        let Some(dl) = deadline else {
            self.inbox.parker.wait();
            return true;
        };
        if self.system.uses_custom_clock() {
            if self.system.clock().now() >= dl {
                return false;
            }
            if custom_timer.is_none() {
                let weak_parker = Arc::downgrade(&self.inbox.parker);
                *custom_timer = Some(ScopedCancelTimerGuard(Some(self.system.clock().schedule(
                    dl,
                    Box::new(move || {
                        if let Some(p) = weak_parker.upgrade() {
                            p.wake();
                        }
                    }),
                ))));
            }
            if self.system.clock().now() >= dl {
                return false;
            }
            self.inbox.parker.wait();
            self.system.clock().now() < dl
        } else {
            self.inbox.parker.wait_until(dl)
        }
    }

    fn wait_down_inner(
        &self,
        id: MonitorId,
        deadline: Option<Instant>,
    ) -> Result<Down, RequestError> {
        if is_shutdown_tagged(id.as_u64()) {
            return Err(RequestError::SystemShutdown);
        }
        if is_quota_tagged(id.as_u64()) {
            return Err(RequestError::TooManyPendingRequests);
        }

        let mut custom_timer = None;
        loop {
            self.drain_inbox();
            {
                let mut map = self.monitors.borrow_mut();
                let Some(slot) = map.get_mut(&id) else {
                    return Err(RequestError::BrokenPromise);
                };
                if let Some(down) = slot.delivered.take() {
                    let mut removed = map.remove(&id).expect("slot present");
                    if !removed.quota_released {
                        removed.quota_released = true;
                        self.release_monitor_quota();
                    }
                    return Ok(down);
                }
                if self.system.is_fully_shutdown() {
                    let mut removed = map.remove(&id).expect("slot present");
                    if !removed.quota_released {
                        removed.quota_released = true;
                        self.release_monitor_quota();
                    }
                    drop(map);
                    // `WL-B4`: Detach callback from surviving (e.g. cross-system)
                    // target strictly outside the borrow before returning.
                    removed.target.remove_monitor_entry(id);
                    return Err(RequestError::SystemShutdown);
                }
            }

            if !self.park_until_deadline(deadline, &mut custom_timer) {
                self.drain_inbox();
                let mut map = self.monitors.borrow_mut();
                if let Some(slot) = map.get_mut(&id)
                    && let Some(down) = slot.delivered.take()
                {
                    let mut removed = map.remove(&id).expect("slot present");
                    if !removed.quota_released {
                        removed.quota_released = true;
                        self.release_monitor_quota();
                    }
                    return Ok(down);
                }
                return Err(RequestError::Timeout);
            }
        }
    }

    /// Registers a node disconnect monitor on `node_id`.
    pub fn monitor_node(&self, node_id: NodeId) -> NodeMonitorId {
        if node_id == self.system.node_id() {
            return NodeMonitorId::new(allocate_node_monitor_id().as_u64() | LOCAL_NODE_TAG);
        }
        if self.system.is_shutting_down() {
            return NodeMonitorId::new(allocate_node_monitor_id().as_u64() | SHUTDOWN_TAG);
        }
        if self.try_acquire_monitor_quota().is_err() {
            return NodeMonitorId::new(allocate_node_monitor_id().as_u64() | QUOTA_EXCEEDED_TAG);
        }

        let id = allocate_node_monitor_id();
        self.node_monitors.borrow_mut().insert(
            id,
            ScopedNodeMonitorSlot {
                delivered: None,
                quota_released: false,
            },
        );

        let weak_inbox = Arc::downgrade(&self.inbox);
        self.system.register_node_monitor(
            id,
            node_id,
            Box::new(move |nd| {
                if let Some(inbox) = weak_inbox.upgrade() {
                    inbox.push_node_down(id, nd);
                }
            }),
        );

        // `WL-B4`: Re-check after registration so concurrent shutdown never
        // leaves an orphaned node-monitor slot or leaked quota.
        if self.system.is_shutting_down() {
            self.drain_inbox();
            let detach = {
                let mut map = self.node_monitors.borrow_mut();
                if map.get(&id).is_some_and(|slot| slot.delivered.is_none()) {
                    map.remove(&id)
                } else {
                    None
                }
            };
            if let Some(mut slot) = detach {
                self.system.demonitor_node(id);
                if !slot.quota_released {
                    slot.quota_released = true;
                    self.release_monitor_quota();
                }
                return NodeMonitorId::new(id.as_u64() | SHUTDOWN_TAG);
            }
        }
        id
    }

    /// Synonym for [`Self::monitor_node`].
    #[inline(always)]
    pub fn watch_node(&self, node_id: NodeId) -> NodeMonitorId {
        self.monitor_node(node_id)
    }

    /// Cancels a previously registered node monitor and releases its quota.
    pub fn demonitor_node(&self, id: NodeMonitorId) {
        if is_local_node_tagged(id.as_u64())
            || is_quota_tagged(id.as_u64())
            || is_shutdown_tagged(id.as_u64())
        {
            return;
        }
        self.system.demonitor_node(id);
        if let Some(mut slot) = self.node_monitors.borrow_mut().remove(&id)
            && !slot.quota_released
        {
            slot.quota_released = true;
            self.release_monitor_quota();
        }
    }

    /// Synonym for [`Self::demonitor_node`].
    #[inline(always)]
    pub fn unwatch_node(&self, id: NodeMonitorId) {
        self.demonitor_node(id);
    }

    /// Blocks until [`NodeDown`] arrives for `id`.
    pub fn wait_node_down(&self, id: NodeMonitorId) -> Result<NodeDown, RequestError> {
        self.wait_node_down_inner(id, None)
    }

    /// Blocks up to `dur` (measured on `system.clock()`) waiting for
    /// [`NodeDown`] for `id`.
    ///
    /// If `clock.now() + dur` overflows `Instant`, treats the wait as unbounded
    /// rather than panicking.
    pub fn wait_node_down_timeout(
        &self,
        id: NodeMonitorId,
        dur: Duration,
    ) -> Result<NodeDown, RequestError> {
        let deadline = self.system.clock().now().checked_add(dur);
        self.wait_node_down_inner(id, deadline)
    }

    fn wait_node_down_inner(
        &self,
        id: NodeMonitorId,
        deadline: Option<Instant>,
    ) -> Result<NodeDown, RequestError> {
        if is_local_node_tagged(id.as_u64()) {
            let mut custom_timer = None;
            loop {
                if self.system.is_shutting_down() {
                    return Err(RequestError::SystemShutdown);
                }
                if !self.park_until_deadline(deadline, &mut custom_timer) {
                    if self.system.is_shutting_down() {
                        return Err(RequestError::SystemShutdown);
                    }
                    return Err(RequestError::Timeout);
                }
            }
        }
        if is_shutdown_tagged(id.as_u64()) {
            return Err(RequestError::SystemShutdown);
        }
        if is_quota_tagged(id.as_u64()) {
            return Err(RequestError::TooManyPendingRequests);
        }

        let mut custom_timer = None;
        loop {
            self.drain_inbox();
            {
                let mut map = self.node_monitors.borrow_mut();
                let Some(slot) = map.get_mut(&id) else {
                    return Err(RequestError::BrokenPromise);
                };
                if let Some(nd) = slot.delivered.take() {
                    let mut removed = map.remove(&id).expect("slot present");
                    if !removed.quota_released {
                        removed.quota_released = true;
                        self.release_monitor_quota();
                    }
                    return Ok(nd);
                }
                if self.system.is_fully_shutdown() {
                    let mut removed = map.remove(&id).expect("slot present");
                    if !removed.quota_released {
                        removed.quota_released = true;
                        self.release_monitor_quota();
                    }
                    drop(map);
                    self.system.demonitor_node(id);
                    return Err(RequestError::SystemShutdown);
                }
            }

            if !self.park_until_deadline(deadline, &mut custom_timer) {
                self.drain_inbox();
                let mut map = self.node_monitors.borrow_mut();
                if let Some(slot) = map.get_mut(&id)
                    && let Some(nd) = slot.delivered.take()
                {
                    let mut removed = map.remove(&id).expect("slot present");
                    if !removed.quota_released {
                        removed.quota_released = true;
                        self.release_monitor_quota();
                    }
                    return Ok(nd);
                }
                return Err(RequestError::Timeout);
            }
        }
    }
}

impl BlockingMailEndpoint for ScopedActor {
    #[inline]
    fn sender_addr(&self) -> ActorAddr {
        self.addr
    }

    #[inline]
    fn system_ref(&self) -> &ActorSystem {
        &self.system
    }

    #[inline]
    fn requester_cell(&self) -> &LocalRequesterCell {
        &self.requester
    }

    #[inline]
    fn acquire_keepalive(&self) -> Option<LocalStrongKeepalive> {
        None
    }

    fn make_reply_route(
        &self,
        message_id: MessageId,
        responder: Option<ActorAddr>,
        priority: Priority,
    ) -> RawReplyRoute {
        RawReplyRoute::new(ScopedReplySink {
            weak_inbox: Arc::downgrade(&self.inbox),
            message_id,
            original_sender: self.addr,
            responder,
            priority,
            clock: Arc::clone(self.system.clock()),
            system_shutdown: self.system.shutdown_flag(),
        })
    }

    fn schedule_timeout(
        &self,
        message_id: MessageId,
        priority: Priority,
        deadline: Instant,
    ) -> Scheduled {
        let weak_inbox = Arc::downgrade(&self.inbox);
        self.system.clock().schedule(
            deadline,
            Box::new(move || {
                if let Some(inbox) = weak_inbox.upgrade() {
                    inbox.push_response(ResponseEnvelope::new(
                        message_id,
                        None,
                        priority,
                        Err(RequestError::Timeout),
                    ));
                }
            }),
        )
    }

    fn wait_for_response(
        &self,
        message_id: MessageId,
    ) -> Result<Box<dyn Any + Send>, RequestError> {
        match self.wait_for_any_response(&[message_id]) {
            Ok((_, res)) => res,
            Err(err) => Err(err),
        }
    }

    fn wait_for_any_response(
        &self,
        message_ids: &[MessageId],
    ) -> crate::blocking::handle::BlockingAnyResponseOutcome {
        let waker = Waker::noop();
        let mut cx = TaskContext::from_waker(waker);

        loop {
            self.drain_inbox();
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
            if self.system.is_fully_shutdown() {
                // Re-drain once in case a final reply raced with Step 5, then
                // cancel all remaining slots so Step 5 races can never hang.
                self.drain_inbox();
                for (idx, &mid) in message_ids.iter().enumerate() {
                    if let Poll::Ready(res) = self.requester.poll_slot(mid, &mut cx) {
                        return Ok((idx, res));
                    }
                }
                for &mid in message_ids {
                    self.requester.cancel(mid);
                }
                return Err(RequestError::SystemShutdown);
            }
            self.inbox.parker.wait();
        }
    }

    #[inline]
    fn cancel_request(&self, message_id: MessageId) {
        self.requester.cancel(message_id);
    }
}

impl Drop for ScopedActor {
    fn drop(&mut self) {
        self.inbox.closed.store(true, Ordering::Release);
        self.system.unregister_scoped_parker(self.parker_slot);
        self.system.endpoint_dir().remove(self.addr.actor_id);
        self.requester.cancel_all_pending();

        let leftover_monitors: Vec<(MonitorId, ScopedMonitorSlot)> =
            self.monitors.get_mut().drain().collect();
        for (id, mut slot) in leftover_monitors {
            if !slot.quota_released {
                slot.quota_released = true;
                self.release_monitor_quota();
            }
            slot.target.remove_monitor_entry(id);
        }

        let leftover_node_monitors: Vec<(NodeMonitorId, ScopedNodeMonitorSlot)> =
            self.node_monitors.get_mut().drain().collect();
        for (id, mut slot) in leftover_node_monitors {
            self.system.demonitor_node(id);
            if !slot.quota_released {
                slot.quota_released = true;
                self.release_monitor_quota();
            }
        }
    }
}

impl fmt::Debug for ScopedActor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ScopedActor")
            .field("addr", &self.addr)
            .finish()
    }
}
