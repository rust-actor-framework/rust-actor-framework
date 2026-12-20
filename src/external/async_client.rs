//! Sharded, `Clone + Send + Sync` external async endpoint [`AsyncClient`]
//! backed by a single lightweight `response-router` Tokio task (zero `oneshot`).

use std::any::Any;
use std::collections::HashMap;
use std::fmt;
use std::future::{Future, poll_fn};
use std::marker::PhantomData;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::task::{Context, Poll, Waker};
use std::time::{Duration, Instant};

use crate::lockfree::{ShardedMpsc, ShardedMpscReceiver, ShardedMpscSender};
use crate::mailbox::queue_backend::SingleConsumerWaker;

use crate::actor::handle::MonitorTarget;
use crate::actor::lifecycle::{allocate_monitor_id, allocate_node_monitor_id};
use crate::actor::recipient::RequestTargetSealed;
use crate::actor::{ActorRef, Down, NodeDown, OneWayTarget, RequestTarget};
use crate::constants::{INTERNAL_RESERVED_PENDING_REQUESTS_PER_ENDPOINT, async_client_shard_count};
use crate::error::{ActorError, ErrorCode, RequestError, SendError};
use crate::id::{ActorAddr, MonitorId, NodeId, NodeMonitorId, Timeout};
use crate::mailbox::{Priority, ResponseEnvelope};
use crate::protocol::Protocol;
use crate::registry::endpoint_dir::ResponseEndpoint;
use crate::request::MessageId;
use crate::request::pending::{QuotaClass, SlotGenSlab};
use crate::request::promise::{RawReplyRoute, ReplySink};
use crate::runtime::{ActorSystem, Scheduled};

/// High-bit sentinel tag encoded in opaque `MonitorId` / `NodeMonitorId` when
/// endpoint/system quota was exhausted during registration (avoids unbounded
/// error-map allocation while surfacing `Err(RequestError::TooManyPendingRequests)`
/// cleanly in `wait_down` / `wait_node_down`).
const QUOTA_EXCEEDED_TAG: u64 = 1u64 << 63;

/// High-bit sentinel tag indicating the system was shutting down during
/// monitor registration.
const SHUTDOWN_TAG: u64 = 1u64 << 62;

/// High-bit sentinel tag indicating a monitor on the local `NodeId` itself
/// (consumes zero quota and never fires `NodeDown`).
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

/// Cache-line-aligned wrapper preventing cross-core false sharing between
/// adjacent shard mutexes and hot atomic counters.
#[repr(align(64))]
struct CachePadded<T>(T);

enum RouterEvent {
    Response(ResponseEnvelope),
    Down(Down),
    NodeDown(NodeMonitorId, NodeDown),
}

struct ClientPendingSlot {
    quota_class: QuotaClass,
    quota_released: bool,
    #[allow(dead_code)]
    expected_peer: Option<NodeId>,
    #[cfg(feature = "remote")]
    expected_peer_nonce: Option<crate::id::InstanceNonce>,
    outcome: Option<Result<Box<dyn Any + Send>, RequestError>>,
    waker: Option<Waker>,
    timeout: Option<Scheduled>,
    delivery_timer: Option<Scheduled>,
}

struct DetachedTimers {
    timeout: Option<Scheduled>,
    delivery_timer: Option<Scheduled>,
}

impl DetachedTimers {
    #[inline]
    fn empty() -> Self {
        Self {
            timeout: None,
            delivery_timer: None,
        }
    }
}

impl Drop for DetachedTimers {
    fn drop(&mut self) {
        if let Some(ref t) = self.timeout {
            t.cancel();
        }
        if let Some(ref t) = self.delivery_timer {
            t.cancel();
        }
    }
}

struct MonitorWaitSlot {
    target: MonitorTarget,
    delivered: Option<Down>,
    failed: Option<RequestError>,
    waker: Option<Waker>,
    quota_released: bool,
}

struct NodeMonitorWaitSlot {
    delivered: Option<NodeDown>,
    failed: Option<RequestError>,
    waker: Option<Waker>,
    quota_released: bool,
}

pub(crate) struct AsyncClientInner {
    addr: ActorAddr,
    system: ActorSystem,
    shard_mask: usize,
    shards: Box<[CachePadded<Mutex<SlotGenSlab<ClientPendingSlot>>>]>,
    monitors: Mutex<HashMap<MonitorId, MonitorWaitSlot>>,
    node_monitors: Mutex<HashMap<NodeMonitorId, NodeMonitorWaitSlot>>,
    /// Clone-group-wide shared user pending counter (requests + monitors),
    /// padded onto its own cache line to prevent false sharing with `keepalive_count`.
    group_user_active: CachePadded<AtomicUsize>,
    group_user_limit: usize,
    group_internal_active: CachePadded<AtomicUsize>,
    group_internal_limit: usize,
    /// Combined count of live `AsyncClient` clones + live `ClientRequestFuture`s.
    /// When this hits `0`, the single `response-router` task shuts down cleanly.
    keepalive_count: CachePadded<AtomicUsize>,
    closed: AtomicBool,
    router_alive: AtomicBool,
    events_tx: ShardedMpscSender<RouterEvent>,
    router_wake: SingleConsumerWaker,
}

struct ClientEndpointTarget(Weak<AsyncClientInner>);

impl ResponseEndpoint for ClientEndpointTarget {
    #[inline]
    fn deliver_response(&self, resp: ResponseEnvelope) -> bool {
        if let Some(client) = self.0.upgrade() {
            client.push_router_event(RouterEvent::Response(resp));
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
        if let Some(client) = self.0.upgrade() {
            client.fail_requests_for_peer_incarnation(peer, old_nonce, error);
        }
    }

    fn fail_all_pending(&self, error: RequestError) {
        if let Some(client) = self.0.upgrade() {
            client.fail_all_pending(error);
        }
    }
}

impl Drop for AsyncClientInner {
    fn drop(&mut self) {
        // Fallback cleanup if the `response-router` task was aborted externally
        // before running `cleanup_on_router_exit()` (idempotent).
        if self.router_alive.swap(false, Ordering::AcqRel) {
            self.cleanup_on_router_exit();
        }
    }
}

impl AsyncClientInner {
    fn new(system: ActorSystem) -> Arc<Self> {
        let addr = system.allocate_actor_addr();
        let workers = system.config().worker_threads.unwrap_or_else(|| {
            std::thread::available_parallelism().map_or(8, std::num::NonZeroUsize::get)
        });
        let num_shards = async_client_shard_count(workers);
        let shards = (0..num_shards)
            .map(|idx| CachePadded(Mutex::new(SlotGenSlab::new(idx as u8))))
            .collect::<Vec<_>>()
            .into_boxed_slice();

        let (events_tx, events_rx) = ShardedMpsc::channel();
        let inner = Arc::new(Self {
            addr,
            group_user_limit: system.config().max_user_pending_requests_per_endpoint,
            group_internal_limit: INTERNAL_RESERVED_PENDING_REQUESTS_PER_ENDPOINT,
            system,
            shard_mask: num_shards - 1,
            shards,
            monitors: Mutex::new(HashMap::new()),
            node_monitors: Mutex::new(HashMap::new()),
            group_user_active: CachePadded(AtomicUsize::new(0)),
            group_internal_active: CachePadded(AtomicUsize::new(0)),
            keepalive_count: CachePadded(AtomicUsize::new(1)),
            closed: AtomicBool::new(false),
            router_alive: AtomicBool::new(true),
            events_tx,
            router_wake: SingleConsumerWaker::new(),
        });

        // `GLM-BUG-28`: Never register in `EndpointDirectory` or spawn a router task
        // onto an already-shutdown `ActorSystem`.
        if inner.system.is_fully_shutdown() {
            inner.closed.store(true, Ordering::Release);
            inner.router_alive.store(false, Ordering::Release);
            return inner;
        }

        inner
            .system
            .endpoint_dir()
            .register_external(addr.actor_id, ClientEndpointTarget(Arc::downgrade(&inner)));

        let router_inner = Arc::clone(&inner);
        inner
            .system
            .handle()
            .spawn(run_response_router(router_inner, events_rx));

        inner
    }

    #[inline]
    fn inc_keepalive(&self) {
        self.keepalive_count.0.fetch_add(1, Ordering::Relaxed);
    }

    #[inline]
    fn dec_keepalive(&self) {
        if self.keepalive_count.0.fetch_sub(1, Ordering::AcqRel) == 1 {
            self.closed.store(true, Ordering::Release);
            self.router_wake.wake();
        }
    }

    #[inline]
    fn shard_for(&self, id: MessageId) -> Option<&Mutex<SlotGenSlab<ClientPendingSlot>>> {
        self.shards.get(id.shard_index()).map(|p| &p.0)
    }

    fn try_acquire_quota(&self, class: QuotaClass) -> Result<(), RequestError> {
        let (counter, limit) = match class {
            QuotaClass::User | QuotaClass::Scheduled => {
                (&self.group_user_active.0, self.group_user_limit)
            }
            QuotaClass::Internal => (&self.group_internal_active.0, self.group_internal_limit),
        };
        let mut cur = counter.load(Ordering::Relaxed);
        loop {
            if cur >= limit {
                return Err(RequestError::TooManyPendingRequests);
            }
            match counter.compare_exchange_weak(cur, cur + 1, Ordering::AcqRel, Ordering::Relaxed) {
                Ok(_) => break,
                Err(actual) => cur = actual,
            }
        }
        if let Err(err) = self.system.pending_quota().try_acquire(class) {
            counter.fetch_sub(1, Ordering::Release);
            return Err(err);
        }
        Ok(())
    }

    #[inline]
    fn release_quota(&self, class: QuotaClass) {
        match class {
            QuotaClass::User | QuotaClass::Scheduled => {
                self.group_user_active.0.fetch_sub(1, Ordering::Release);
            }
            QuotaClass::Internal => {
                self.group_internal_active.0.fetch_sub(1, Ordering::Release);
            }
        }
        self.system.pending_quota().release(class);
    }

    #[inline]
    fn push_router_event(&self, ev: RouterEvent) {
        if self.closed.load(Ordering::Acquire) {
            return;
        }
        let _ = self.events_tx.push(ev);
        self.router_wake.wake();
    }

    fn allocate_request(
        self: &Arc<Self>,
        class: QuotaClass,
        expected_peer: Option<NodeId>,
        #[cfg(feature = "remote")] expected_peer_nonce: Option<crate::id::InstanceNonce>,
    ) -> Result<MessageId, RequestError> {
        self.try_acquire_quota(class)?;
        let shard_idx = crate::request::pending::local_shard_index(self.shard_mask);
        let slot = ClientPendingSlot {
            quota_class: class,
            quota_released: false,
            expected_peer,
            #[cfg(feature = "remote")]
            expected_peer_nonce,
            outcome: None,
            waker: None,
            timeout: None,
            delivery_timer: None,
        };
        let insert_res = {
            let mut shard = self.shards[shard_idx]
                .0
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            // Re-check `is_fully_shutdown` strictly under the shard lock so no
            // slot can be inserted after `shutdown()` Step 5's `fail_all_pending`
            // has already scanned this shard.
            if self.system.is_fully_shutdown() {
                drop(shard);
                self.release_quota(class);
                return Err(RequestError::SystemShutdown);
            }
            shard.insert(slot)
        };
        match insert_res {
            Ok(id) => Ok(id),
            Err(rejected_slot) => {
                drop(rejected_slot);
                self.release_quota(class);
                Err(RequestError::TooManyPendingRequests)
            }
        }
    }

    fn attach_timeout(&self, id: MessageId, timer: Scheduled) {
        if let Some(shard_mu) = self.shard_for(id) {
            let mut shard = shard_mu.lock().unwrap_or_else(|p| p.into_inner());
            if let Some(slot) = shard.get_mut(id)
                && slot.outcome.is_none()
            {
                if let Some(prev) = slot.timeout.replace(timer) {
                    drop(shard);
                    prev.cancel();
                }
                return;
            }
        }
        timer.cancel();
    }

    fn attach_delivery_timer(&self, id: MessageId, timer: Scheduled) {
        if let Some(shard_mu) = self.shard_for(id) {
            let mut shard = shard_mu.lock().unwrap_or_else(|p| p.into_inner());
            if let Some(slot) = shard.get_mut(id)
                && slot.outcome.is_none()
            {
                if let Some(prev) = slot.delivery_timer.replace(timer) {
                    drop(shard);
                    prev.cancel();
                }
                return;
            }
        }
        timer.cancel();
    }

    fn complete_response(&self, resp: ResponseEnvelope) {
        let local_node = self.system.node_id();
        let inbound_remote_peer = resp
            .sender
            .map(|a| a.node_id)
            .filter(|&nid| nid != local_node);
        let Some(shard_mu) = self.shard_for(resp.message_id) else {
            return;
        };
        // Move any rejected `resp.outcome` out of the shard Mutex before dropping
        // so user `R::drop` cannot self-deadlock on the same shard mutex.
        let (waker, timers, discarded) = {
            let mut shard = shard_mu.lock().unwrap_or_else(|p| p.into_inner());
            let Some(slot) = shard.get_mut(resp.message_id) else {
                drop(shard);
                drop(resp.outcome);
                return;
            };
            if let Some(remote_peer) = inbound_remote_peer
                && slot.expected_peer != Some(remote_peer)
            {
                let expected = slot.expected_peer;
                drop(shard);
                log::warn!(
                    "AsyncClient discarded remote response with mismatched peer: id={}, expected={expected:?}, got={remote_peer}",
                    resp.message_id,
                );
                drop(resp.outcome);
                return;
            }
            #[cfg(feature = "remote")]
            if inbound_remote_peer.is_some()
                && let Some(expected_nonce) = slot.expected_peer_nonce
                && resp.source_nonce != Some(expected_nonce)
            {
                drop(shard);
                log::warn!(
                    "AsyncClient discarded stale/spoofed remote response with mismatched InstanceNonce: id={}, expected={expected_nonce}, got={:?}",
                    resp.message_id,
                    resp.source_nonce,
                );
                drop(resp.outcome);
                return;
            }
            if slot.outcome.is_some() {
                (None, DetachedTimers::empty(), Some(resp.outcome))
            } else {
                if matches!(resp.outcome, Err(RequestError::Timeout)) {
                    crate::telemetry::record_request_timeout();
                }
                slot.outcome = Some(resp.outcome);
                let waker = slot.waker.take();
                let timers = DetachedTimers {
                    timeout: slot.timeout.take(),
                    delivery_timer: slot.delivery_timer.take(),
                };
                if !slot.quota_released {
                    slot.quota_released = true;
                    self.release_quota(slot.quota_class);
                }
                (waker, timers, None)
            }
        };
        drop(discarded);
        drop(timers);
        if let Some(w) = waker {
            w.wake();
        }
    }

    #[cfg(feature = "remote")]
    fn fail_requests_for_peer_incarnation(
        &self,
        peer: NodeId,
        old_nonce: Option<crate::id::InstanceNonce>,
        error: RequestError,
    ) {
        let mut wakers = Vec::new();
        let mut timers = Vec::new();
        for shard_padded in self.shards.iter() {
            let mut shard = shard_padded.0.lock().unwrap_or_else(|p| p.into_inner());
            for slot in shard.values_mut() {
                if slot.expected_peer != Some(peer)
                    || slot.outcome.is_some()
                    || matches!((old_nonce, slot.expected_peer_nonce), (Some(old), Some(exp)) if exp != old)
                {
                    continue;
                }
                slot.outcome = Some(Err(error.clone()));
                if !slot.quota_released {
                    slot.quota_released = true;
                    self.release_quota(slot.quota_class);
                }
                if let Some(w) = slot.waker.take() {
                    wakers.push(w);
                }
                timers.push(DetachedTimers {
                    timeout: slot.timeout.take(),
                    delivery_timer: slot.delivery_timer.take(),
                });
            }
        }
        drop(timers);
        for w in wakers {
            let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || w.wake()));
        }
    }

    fn fail_all_pending(&self, error: RequestError) {
        let mut wakers = Vec::new();
        let mut timers = Vec::new();
        for shard_padded in self.shards.iter() {
            let mut shard = shard_padded.0.lock().unwrap_or_else(|p| p.into_inner());
            for slot in shard.values_mut() {
                if slot.outcome.is_some() {
                    continue;
                }
                slot.outcome = Some(Err(error.clone()));
                if !slot.quota_released {
                    slot.quota_released = true;
                    self.release_quota(slot.quota_class);
                }
                if let Some(w) = slot.waker.take() {
                    wakers.push(w);
                }
                timers.push(DetachedTimers {
                    timeout: slot.timeout.take(),
                    delivery_timer: slot.delivery_timer.take(),
                });
            }
        }
        // Also wake any `wait_down` / `wait_node_down` callers still awaiting
        // an undelivered notification when the system reaches full shutdown,
        // and detach active callbacks on surviving (e.g. cross-system) targets
        // strictly outside locks (`R07`).
        let mut detached_monitors = Vec::new();
        {
            let mut map = self.monitors.lock().unwrap_or_else(|p| p.into_inner());
            for (&id, slot) in map.iter_mut() {
                if slot.delivered.is_some() || slot.failed.is_some() {
                    continue;
                }
                slot.failed = Some(error.clone());
                if !slot.quota_released {
                    slot.quota_released = true;
                    self.release_quota(QuotaClass::User);
                }
                if let Some(w) = slot.waker.take() {
                    wakers.push(w);
                }
                detached_monitors.push((id, slot.target.clone()));
            }
        }
        let mut detached_node_monitors = Vec::new();
        {
            let mut map = self.node_monitors.lock().unwrap_or_else(|p| p.into_inner());
            for (&id, slot) in map.iter_mut() {
                if slot.delivered.is_some() || slot.failed.is_some() {
                    continue;
                }
                slot.failed = Some(error.clone());
                if !slot.quota_released {
                    slot.quota_released = true;
                    self.release_quota(QuotaClass::User);
                }
                if let Some(w) = slot.waker.take() {
                    wakers.push(w);
                }
                detached_node_monitors.push(id);
            }
        }
        drop(timers);
        for (id, target) in detached_monitors {
            target.remove_monitor_entry(id);
        }
        for id in detached_node_monitors {
            self.system.demonitor_node(id);
        }
        for w in wakers {
            let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || w.wake()));
        }
    }

    fn try_take_ready_request_slot(
        &self,
        id: MessageId,
    ) -> Option<Result<Box<dyn Any + Send>, RequestError>> {
        let Some(shard_mu) = self.shard_for(id) else {
            return Some(Err(RequestError::SystemShutdown));
        };
        let (result, replaced_waker, timers) = {
            let mut shard = shard_mu.lock().unwrap_or_else(|p| p.into_inner());
            let is_ready = match shard.get(id) {
                Some(slot) => slot.outcome.is_some(),
                None => return Some(Err(RequestError::SystemShutdown)),
            };
            if is_ready {
                let mut slot = shard.remove(id).expect("slot verified present");
                if !slot.quota_released {
                    slot.quota_released = true;
                    self.release_quota(slot.quota_class);
                }
                let outcome = slot.outcome.take().expect("outcome verified Some");
                let timers = DetachedTimers {
                    timeout: slot.timeout.take(),
                    delivery_timer: slot.delivery_timer.take(),
                };
                (Some(outcome), slot.waker.take(), timers)
            } else if self.system.is_fully_shutdown() {
                let mut slot = shard.remove(id).expect("slot verified present");
                if !slot.quota_released {
                    slot.quota_released = true;
                    self.release_quota(slot.quota_class);
                }
                let timers = DetachedTimers {
                    timeout: slot.timeout.take(),
                    delivery_timer: slot.delivery_timer.take(),
                };
                (
                    Some(Err(RequestError::SystemShutdown)),
                    slot.waker.take(),
                    timers,
                )
            } else {
                return None;
            }
        };
        drop(replaced_waker);
        drop(timers);
        result
    }

    fn poll_request_slot(
        &self,
        id: MessageId,
        cx: &mut Context<'_>,
    ) -> Poll<Result<Box<dyn Any + Send>, RequestError>> {
        let Some(shard_mu) = self.shard_for(id) else {
            return Poll::Ready(Err(RequestError::SystemShutdown));
        };
        let (result, replaced_waker, timers) = {
            let mut shard = shard_mu.lock().unwrap_or_else(|p| p.into_inner());
            let is_ready = match shard.get(id) {
                Some(slot) => slot.outcome.is_some(),
                None => return Poll::Ready(Err(RequestError::SystemShutdown)),
            };
            if is_ready {
                let mut slot = shard.remove(id).expect("slot verified present");
                if !slot.quota_released {
                    slot.quota_released = true;
                    self.release_quota(slot.quota_class);
                }
                let outcome = slot.outcome.take().expect("outcome verified Some");
                let timers = DetachedTimers {
                    timeout: slot.timeout.take(),
                    delivery_timer: slot.delivery_timer.take(),
                };
                (Some(outcome), None, timers)
            } else if self.system.is_fully_shutdown() {
                let mut slot = shard.remove(id).expect("slot verified present");
                if !slot.quota_released {
                    slot.quota_released = true;
                    self.release_quota(slot.quota_class);
                }
                let timers = DetachedTimers {
                    timeout: slot.timeout.take(),
                    delivery_timer: slot.delivery_timer.take(),
                };
                (
                    Some(Err(RequestError::SystemShutdown)),
                    slot.waker.take(),
                    timers,
                )
            } else {
                let slot = shard.get_mut(id).expect("slot verified present");
                let replaced = match &mut slot.waker {
                    Some(existing) if existing.will_wake(cx.waker()) => None,
                    w => w.replace(cx.waker().clone()),
                };
                (None, replaced, DetachedTimers::empty())
            }
        };
        drop(replaced_waker);
        drop(timers);
        match result {
            Some(res) => Poll::Ready(res),
            None => Poll::Pending,
        }
    }

    fn cancel_request(&self, id: MessageId) {
        let Some(shard_mu) = self.shard_for(id) else {
            return;
        };
        // Move the entire removed `ClientPendingSlot` (containing user `outcome`,
        // `waker`, and timers) out of the shard lock before dropping.
        let removed = {
            let mut shard = shard_mu.lock().unwrap_or_else(|p| p.into_inner());
            let Some(mut slot) = shard.remove(id) else {
                return;
            };
            if !slot.quota_released {
                slot.quota_released = true;
                self.release_quota(slot.quota_class);
            }
            slot
        };
        let timers = DetachedTimers {
            timeout: removed.timeout,
            delivery_timer: removed.delivery_timer,
        };
        drop(removed.outcome);
        drop(removed.waker);
        drop(timers);
    }

    fn complete_down(&self, down: Down) {
        let waker = {
            let mut map = self.monitors.lock().unwrap_or_else(|p| p.into_inner());
            let Some(slot) = map.get_mut(&down.monitor_id) else {
                return;
            };
            if slot.delivered.is_some() || slot.failed.is_some() {
                return;
            }
            slot.delivered = Some(down);
            if !slot.quota_released {
                slot.quota_released = true;
                self.release_quota(QuotaClass::User);
            }
            slot.waker.take()
        };
        if let Some(w) = waker {
            w.wake();
        }
    }

    fn complete_node_down(&self, id: NodeMonitorId, nd: NodeDown) {
        let waker = {
            let mut map = self.node_monitors.lock().unwrap_or_else(|p| p.into_inner());
            let Some(slot) = map.get_mut(&id) else {
                return;
            };
            if slot.delivered.is_some() || slot.failed.is_some() {
                return;
            }
            slot.delivered = Some(nd);
            if !slot.quota_released {
                slot.quota_released = true;
                self.release_quota(QuotaClass::User);
            }
            slot.waker.take()
        };
        if let Some(w) = waker {
            w.wake();
        }
    }

    fn cleanup_on_router_exit(&self) {
        // 1. Drain any remaining request slots (dropping user outcomes, wakers,
        //    and timers strictly outside shard locks).
        let mut drained_slots = Vec::new();
        for shard_padded in self.shards.iter() {
            let mut shard = shard_padded.0.lock().unwrap_or_else(|p| p.into_inner());
            for mut slot in shard.drain_all() {
                if !slot.quota_released {
                    slot.quota_released = true;
                    self.release_quota(slot.quota_class);
                }
                drained_slots.push(slot);
            }
        }
        for slot in drained_slots {
            let timers = DetachedTimers {
                timeout: slot.timeout,
                delivery_timer: slot.delivery_timer,
            };
            drop(slot.outcome);
            drop(slot.waker);
            drop(timers);
        }

        // 2. Unregister any unawaited monitors from targets and release quotas.
        let leftover_monitors: Vec<(MonitorId, MonitorWaitSlot)> = {
            let mut map = self.monitors.lock().unwrap_or_else(|p| p.into_inner());
            map.drain()
                .map(|(id, mut slot)| {
                    if !slot.quota_released {
                        slot.quota_released = true;
                        self.release_quota(QuotaClass::User);
                    }
                    (id, slot)
                })
                .collect()
        };
        for (id, slot) in leftover_monitors {
            slot.target.remove_monitor_entry(id);
            drop(slot.waker);
        }

        // 3. Unregister and release any unawaited node monitors.
        let leftover_node_monitors: Vec<(NodeMonitorId, NodeMonitorWaitSlot)> = {
            let mut map = self.node_monitors.lock().unwrap_or_else(|p| p.into_inner());
            map.drain()
                .map(|(id, mut slot)| {
                    if !slot.quota_released {
                        slot.quota_released = true;
                        self.release_quota(QuotaClass::User);
                    }
                    (id, slot)
                })
                .collect()
        };
        for (id, slot) in leftover_node_monitors {
            self.system.demonitor_node(id);
            drop(slot.waker);
        }

        self.system.endpoint_dir().remove(self.addr.actor_id);
        self.router_alive.store(false, Ordering::Release);
    }
}

async fn run_response_router(
    inner: Arc<AsyncClientInner>,
    mut events_rx: ShardedMpscReceiver<RouterEvent>,
) {
    struct RouterCleanupGuard {
        inner: Arc<AsyncClientInner>,
    }
    impl Drop for RouterCleanupGuard {
        fn drop(&mut self) {
            // Ensure quotas, EndpointDirectory, and monitors are ALWAYS cleaned
            // even if the router task is aborted or an unexpected unwind occurs.
            if self.inner.router_alive.swap(false, Ordering::AcqRel) {
                self.inner.cleanup_on_router_exit();
            }
        }
    }

    let _cleanup_guard = RouterCleanupGuard {
        inner: Arc::clone(&inner),
    };

    const ROUTER_YIELD_BATCH: usize = 64;

    loop {
        let mut processed = 0usize;
        while let Some(ev) = events_rx.pop() {
            // Isolate user `R::drop` / custom `Waker::wake` panics so one
            // panicking reply can NEVER kill the shared router for sibling
            // `AsyncClient` clones!
            if let Err(payload) =
                std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| match ev {
                    RouterEvent::Response(resp) => inner.complete_response(resp),
                    RouterEvent::Down(down) => inner.complete_down(down),
                    RouterEvent::NodeDown(id, nd) => inner.complete_node_down(id, nd),
                }))
            {
                let panic_err = crate::error::PanicError::from_panic_payload(&*payload);
                log::error!(
                    "AsyncClient({}) response-router isolated panic while delivering event: {panic_err}",
                    inner.addr,
                );
            }
            processed += 1;
            if processed >= ROUTER_YIELD_BATCH {
                break;
            }
        }

        if processed >= ROUTER_YIELD_BATCH {
            tokio::task::yield_now().await;
            continue;
        }

        if inner.closed.load(Ordering::Acquire) && events_rx.is_empty() {
            break;
        }

        // `SingleConsumerWaker::notified()` forms a full `SeqCst` Dekker pair
        // with producer `wake()` (binary permit + cached `Waker::wake_by_ref`),
        // eliminating `Notify` mutex locking and `Waker::clone` churn.
        inner.router_wake.notified().await;
    }
    drop(_cleanup_guard);
}

struct ClientReplySink {
    weak_client: Weak<AsyncClientInner>,
    message_id: MessageId,
    original_sender: ActorAddr,
    responder: Option<ActorAddr>,
    priority: Priority,
}

impl ReplySink for ClientReplySink {
    fn deliver_boxed(self: Box<Self>, value: Box<dyn Any + Send>) {
        if let Some(client) = self.weak_client.upgrade() {
            client.push_router_event(RouterEvent::Response(ResponseEnvelope::new(
                self.message_id,
                self.responder,
                self.priority,
                Ok(value),
            )));
        }
    }

    fn fail_request(self: Box<Self>, error: RequestError) {
        if let Some(client) = self.weak_client.upgrade() {
            client.push_router_event(RouterEvent::Response(ResponseEnvelope::new(
                self.message_id,
                self.responder,
                self.priority,
                Err(error),
            )));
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
    fn clock(&self) -> Option<Arc<dyn crate::runtime::Clock>> {
        self.weak_client
            .upgrade()
            .map(|c| Arc::clone(c.system.clock()))
    }

    #[inline]
    fn is_system_shutting_down(&self) -> bool {
        self.weak_client
            .upgrade()
            .is_none_or(|c| c.system.is_fully_shutdown())
    }
}

/// Concurrent, sharded external async interaction endpoint (`Clone + Send + Sync`).
///
/// All clones in a group share one [`ActorAddr`], 8–64 power-of-two pending
/// table shards, one shared `1,024`-slot user quota (covering requests,
/// `monitor`, and `monitor_node`), and a single lightweight `response-router`
/// Tokio task (zero per-request `oneshot` or task spawn).
///
/// Once the last `AsyncClient` clone and all in-flight [`ClientRequestFuture`]s
/// are dropped, the `response-router` task stops automatically and cleans up
/// residual monitors and quotas.
pub struct AsyncClient {
    inner: Arc<AsyncClientInner>,
}

impl AsyncClient {
    pub(crate) fn new(system: ActorSystem) -> Self {
        Self {
            inner: AsyncClientInner::new(system),
        }
    }

    /// Returns this client clone group's logical [`ActorAddr`].
    #[inline]
    pub fn addr(&self) -> ActorAddr {
        self.inner.addr
    }

    /// Returns the shard count (power of two in `[8, 64]`) of this client's
    /// concurrent `PendingTable`.
    #[inline]
    pub fn shard_count(&self) -> usize {
        self.inner.shards.len()
    }

    /// Returns `true` while this client's background `response-router` task is active.
    #[inline]
    pub fn is_router_alive(&self) -> bool {
        self.inner.router_alive.load(Ordering::Acquire)
    }

    /// Returns the number of currently active in-flight user pending requests
    /// (and active user monitors sharing the endpoint quota) across all clones
    /// in this client group.
    #[inline]
    pub fn active_pending_requests(&self) -> usize {
        self.inner.group_user_active.0.load(Ordering::Acquire)
    }

    /// Begins constructing an outgoing message attributed to this client
    /// (`sender = Some(self.addr())`).
    #[inline]
    pub fn mail<M>(&self, msg: M) -> ClientMailBuilder<'_, M> {
        ClientMailBuilder {
            inner: &self.inner,
            priority: Priority::Normal,
            msg,
        }
    }

    /// Registers a one-way ordered `monitor` on `who` (`Priority::Normal`).
    ///
    /// Counts against this client group's `1,024`-slot user pending quota. Call
    /// [`Self::wait_down`] with the returned [`MonitorId`] to await termination,
    /// or [`Self::demonitor`] to cancel and release quota immediately.
    pub fn monitor<P: Protocol>(&self, who: &ActorRef<P>) -> MonitorId {
        if self.inner.system.is_fully_shutdown() || self.inner.closed.load(Ordering::Acquire) {
            return MonitorId::new(allocate_monitor_id().as_u64() | SHUTDOWN_TAG);
        }
        if self.inner.try_acquire_quota(QuotaClass::User).is_err() {
            return MonitorId::new(allocate_monitor_id().as_u64() | QUOTA_EXCEEDED_TAG);
        }

        let id = allocate_monitor_id();
        let target = who.monitor_target();
        {
            let mut map = self
                .inner
                .monitors
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            if self.inner.system.is_fully_shutdown() || self.inner.closed.load(Ordering::Acquire) {
                drop(map);
                self.inner.release_quota(QuotaClass::User);
                return MonitorId::new(id.as_u64() | SHUTDOWN_TAG);
            }
            map.insert(
                id,
                MonitorWaitSlot {
                    target,
                    delivered: None,
                    failed: None,
                    waker: None,
                    quota_released: false,
                },
            );
        }

        let weak_client = Arc::downgrade(&self.inner);
        who.install_monitor_callback(
            id,
            Priority::Normal,
            Box::new(move |down, _prio| {
                if let Some(client) = weak_client.upgrade() {
                    client.push_router_event(RouterEvent::Down(down));
                }
            }),
        );

        // `G17-BUG-19`: Re-check after installing the target callback outside
        // the lock so concurrent `demonitor`, `fail_all_pending`, router exit,
        // or full shutdown can never leave an orphaned callback or leaked quota.
        let (should_detach, wake_waiter) = {
            let mut map = self
                .inner
                .monitors
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            match map.get_mut(&id) {
                None => (true, None),
                Some(slot) if slot.failed.is_some() => (true, None),
                Some(slot)
                    if slot.delivered.is_none()
                        && (self.inner.system.is_fully_shutdown()
                            || self.inner.closed.load(Ordering::Acquire)) =>
                {
                    slot.failed = Some(RequestError::SystemShutdown);
                    if !slot.quota_released {
                        slot.quota_released = true;
                        self.inner.release_quota(QuotaClass::User);
                    }
                    (true, slot.waker.take())
                }
                Some(_) => (false, None),
            }
        };
        if should_detach {
            who.monitor_target().remove_monitor_entry(id);
        }
        if let Some(w) = wake_waiter {
            w.wake();
        }
        id
    }

    /// Synonym for [`Self::monitor`].
    #[inline(always)]
    pub fn watch<P: Protocol>(&self, who: &ActorRef<P>) -> MonitorId {
        self.monitor(who)
    }

    /// Cancels a monitor subscription registered via [`Self::monitor`],
    /// releasing its quota slot and discarding any already-buffered `Down`.
    pub fn demonitor(&self, id: MonitorId) {
        if is_quota_tagged(id.as_u64()) || is_shutdown_tagged(id.as_u64()) {
            return;
        }
        let removed = {
            let mut map = self
                .inner
                .monitors
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            map.remove(&id)
        };
        if let Some(mut slot) = removed {
            if !slot.quota_released {
                slot.quota_released = true;
                self.inner.release_quota(QuotaClass::User);
            }
            slot.target.remove_monitor_entry(id);
            if let Some(w) = slot.waker.take() {
                w.wake();
            }
        }
    }

    /// Synonym for [`Self::demonitor`].
    #[inline(always)]
    pub fn unwatch(&self, id: MonitorId) {
        self.demonitor(id);
    }

    /// Awaits the [`Down`] notification for a specific [`MonitorId`].
    pub async fn wait_down(&self, id: MonitorId) -> Result<Down, RequestError> {
        if is_shutdown_tagged(id.as_u64()) {
            return Err(RequestError::SystemShutdown);
        }
        if is_quota_tagged(id.as_u64()) {
            return Err(RequestError::TooManyPendingRequests);
        }

        poll_fn(|cx| {
            let mut map = self
                .inner
                .monitors
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            let Some(slot) = map.get_mut(&id) else {
                return Poll::Ready(Err(RequestError::BrokenPromise));
            };
            if let Some(down) = slot.delivered.take() {
                let mut removed = map.remove(&id).expect("slot present");
                if !removed.quota_released {
                    removed.quota_released = true;
                    self.inner.release_quota(QuotaClass::User);
                }
                return Poll::Ready(Ok(down));
            }
            if let Some(err) = slot.failed.take() {
                let mut removed = map.remove(&id).expect("slot present");
                if !removed.quota_released {
                    removed.quota_released = true;
                    self.inner.release_quota(QuotaClass::User);
                }
                drop(map);
                removed.target.remove_monitor_entry(id);
                return Poll::Ready(Err(err));
            }
            if self.inner.system.is_fully_shutdown() {
                let mut removed = map.remove(&id).expect("slot present");
                if !removed.quota_released {
                    removed.quota_released = true;
                    self.inner.release_quota(QuotaClass::User);
                }
                drop(map);
                removed.target.remove_monitor_entry(id);
                return Poll::Ready(Err(RequestError::SystemShutdown));
            }
            let replaced = match &mut slot.waker {
                Some(existing) if existing.will_wake(cx.waker()) => None,
                w => w.replace(cx.waker().clone()),
            };
            drop(map);
            drop(replaced);
            Poll::Pending
        })
        .await
    }

    /// Registers a node disconnect monitor on `node_id`.
    ///
    /// If `node_id` is neither connected nor connecting (including when the
    /// `remote` transport is disabled), immediately queues a [`NodeDown`]
    /// notification via the `response-router` (SPEC §12.2 / S21).
    pub fn monitor_node(&self, node_id: NodeId) -> NodeMonitorId {
        if node_id == self.inner.system.node_id() {
            return NodeMonitorId::new(allocate_node_monitor_id().as_u64() | LOCAL_NODE_TAG);
        }
        if self.inner.system.is_shutting_down() || self.inner.closed.load(Ordering::Acquire) {
            return NodeMonitorId::new(allocate_node_monitor_id().as_u64() | SHUTDOWN_TAG);
        }
        if self.inner.try_acquire_quota(QuotaClass::User).is_err() {
            return NodeMonitorId::new(allocate_node_monitor_id().as_u64() | QUOTA_EXCEEDED_TAG);
        }

        let id = allocate_node_monitor_id();
        {
            let mut map = self
                .inner
                .node_monitors
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            if self.inner.system.is_shutting_down() || self.inner.closed.load(Ordering::Acquire) {
                drop(map);
                self.inner.release_quota(QuotaClass::User);
                return NodeMonitorId::new(id.as_u64() | SHUTDOWN_TAG);
            }
            map.insert(
                id,
                NodeMonitorWaitSlot {
                    delivered: None,
                    failed: None,
                    waker: None,
                    quota_released: false,
                },
            );
        }

        let weak_client = Arc::downgrade(&self.inner);
        self.inner.system.register_node_monitor(
            id,
            node_id,
            Box::new(move |nd| {
                if let Some(client) = weak_client.upgrade() {
                    client.push_router_event(RouterEvent::NodeDown(id, nd));
                }
            }),
        );

        let (should_detach, wake_waiter) = {
            let mut map = self
                .inner
                .node_monitors
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            match map.get_mut(&id) {
                None => (true, None),
                Some(slot) if slot.failed.is_some() => (true, None),
                Some(slot)
                    if slot.delivered.is_none()
                        && (self.inner.system.is_shutting_down()
                            || self.inner.closed.load(Ordering::Acquire)) =>
                {
                    slot.failed = Some(RequestError::SystemShutdown);
                    if !slot.quota_released {
                        slot.quota_released = true;
                        self.inner.release_quota(QuotaClass::User);
                    }
                    (true, slot.waker.take())
                }
                Some(_) => (false, None),
            }
        };
        if should_detach {
            self.inner.system.demonitor_node(id);
        }
        if let Some(w) = wake_waiter {
            w.wake();
        }
        id
    }

    /// Synonym for [`Self::monitor_node`].
    #[inline(always)]
    pub fn watch_node(&self, node_id: NodeId) -> NodeMonitorId {
        self.monitor_node(node_id)
    }

    /// Cancels a previously registered node monitor, releasing its quota slot.
    pub fn demonitor_node(&self, id: NodeMonitorId) {
        if is_local_node_tagged(id.as_u64())
            || is_quota_tagged(id.as_u64())
            || is_shutdown_tagged(id.as_u64())
        {
            return;
        }
        self.inner.system.demonitor_node(id);
        let removed = {
            let mut map = self
                .inner
                .node_monitors
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            map.remove(&id)
        };
        if let Some(mut slot) = removed {
            if !slot.quota_released {
                slot.quota_released = true;
                self.inner.release_quota(QuotaClass::User);
            }
            if let Some(w) = slot.waker.take() {
                w.wake();
            }
        }
    }

    /// Synonym for [`Self::demonitor_node`].
    #[inline(always)]
    pub fn unwatch_node(&self, id: NodeMonitorId) {
        self.demonitor_node(id);
    }

    /// Awaits the [`NodeDown`] notification for a specific [`NodeMonitorId`].
    pub async fn wait_node_down(&self, id: NodeMonitorId) -> Result<NodeDown, RequestError> {
        if is_local_node_tagged(id.as_u64()) {
            self.inner.system.wait_shutdown().await;
            return Err(RequestError::SystemShutdown);
        }
        if is_shutdown_tagged(id.as_u64()) {
            return Err(RequestError::SystemShutdown);
        }
        if is_quota_tagged(id.as_u64()) {
            return Err(RequestError::TooManyPendingRequests);
        }

        poll_fn(|cx| {
            let mut map = self
                .inner
                .node_monitors
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            let Some(slot) = map.get_mut(&id) else {
                return Poll::Ready(Err(RequestError::BrokenPromise));
            };
            if let Some(nd) = slot.delivered.take() {
                let mut removed = map.remove(&id).expect("slot present");
                if !removed.quota_released {
                    removed.quota_released = true;
                    self.inner.release_quota(QuotaClass::User);
                }
                return Poll::Ready(Ok(nd));
            }
            if let Some(err) = slot.failed.take() {
                let mut removed = map.remove(&id).expect("slot present");
                if !removed.quota_released {
                    removed.quota_released = true;
                    self.inner.release_quota(QuotaClass::User);
                }
                drop(map);
                self.inner.system.demonitor_node(id);
                return Poll::Ready(Err(err));
            }
            if self.inner.system.is_fully_shutdown() {
                let mut removed = map.remove(&id).expect("slot present");
                if !removed.quota_released {
                    removed.quota_released = true;
                    self.inner.release_quota(QuotaClass::User);
                }
                drop(map);
                self.inner.system.demonitor_node(id);
                return Poll::Ready(Err(RequestError::SystemShutdown));
            }
            let replaced = match &mut slot.waker {
                Some(existing) if existing.will_wake(cx.waker()) => None,
                w => w.replace(cx.waker().clone()),
            };
            drop(map);
            drop(replaced);
            Poll::Pending
        })
        .await
    }
}

impl Clone for AsyncClient {
    #[inline]
    fn clone(&self) -> Self {
        self.inner.inc_keepalive();
        Self {
            inner: Arc::clone(&self.inner),
        }
    }
}

impl Drop for AsyncClient {
    #[inline]
    fn drop(&mut self) {
        self.inner.dec_keepalive();
    }
}

impl fmt::Debug for AsyncClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AsyncClient")
            .field("addr", &self.inner.addr)
            .field("shards", &self.inner.shards.len())
            .finish()
    }
}

// ── ClientMailBuilder, ClientDelayedMailBuilder & ClientRequestFuture ────────

/// Mail builder created by [`AsyncClient::mail`].
pub struct ClientMailBuilder<'a, M> {
    inner: &'a Arc<AsyncClientInner>,
    priority: Priority,
    msg: M,
}

impl<'a, M> ClientMailBuilder<'a, M> {
    /// Elevates this message to [`Priority::High`].
    #[inline]
    pub fn urgent(mut self) -> Self {
        self.priority = Priority::High;
        self
    }

    /// Converts this builder into a timed [`ClientDelayedMailBuilder`] scheduled
    /// after `delay` on the system `Clock`.
    #[inline]
    pub fn delay(self, delay: Duration) -> ClientDelayedMailBuilder<'a, M> {
        let deadline = self.inner.system.clock().now().checked_add(delay);
        ClientDelayedMailBuilder {
            inner: self.inner,
            priority: self.priority,
            deadline,
            weak_receiver: false,
            weak_self: false,
            msg: self.msg,
        }
    }

    /// Converts this builder into a timed [`ClientDelayedMailBuilder`] scheduled
    /// at monotonic `deadline` on the system `Clock`.
    #[inline]
    pub fn at(self, deadline: Instant) -> ClientDelayedMailBuilder<'a, M> {
        ClientDelayedMailBuilder {
            inner: self.inner,
            priority: self.priority,
            deadline: Some(deadline),
            weak_receiver: false,
            weak_self: false,
            msg: self.msg,
        }
    }

    /// Synchronously enqueues a one-way (`tell`) message into `target`.
    #[inline]
    pub fn send<T>(self, target: &T) -> Result<(), SendError>
    where
        M: Send + 'static,
        T: OneWayTarget<M>,
    {
        if self.inner.system.is_fully_shutdown() {
            return Err(SendError::SystemShutdown);
        }
        target.try_send_one_way(Some(self.inner.addr), self.priority, self.msg)
    }

    /// Asynchronously enqueues a one-way (`tell`) message into `target`,
    /// waiting for bounded mailbox or remote write-queue capacity.
    pub async fn send_async<T>(self, target: &T) -> Result<(), SendError>
    where
        M: Send + 'static,
        T: OneWayTarget<M>,
    {
        if self.inner.system.is_fully_shutdown() {
            return Err(SendError::SystemShutdown);
        }
        target
            .send_one_way_timeout(
                Some(self.inner.addr),
                self.priority,
                self.msg,
                Some(&self.inner.system),
                None,
            )
            .await
    }

    /// Bounded-wait variant of [`Self::send_async`]: returns `MailboxFull` or
    /// `WriteQueueFull` if capacity does not become available within `timeout`
    /// according to the system `Clock`.
    pub async fn send_timeout<T>(self, target: &T, timeout: Duration) -> Result<(), SendError>
    where
        M: Send + 'static,
        T: OneWayTarget<M>,
    {
        if self.inner.system.is_fully_shutdown() {
            return Err(SendError::SystemShutdown);
        }
        target
            .send_one_way_timeout(
                Some(self.inner.addr),
                self.priority,
                self.msg,
                Some(&self.inner.system),
                Some(timeout),
            )
            .await
    }

    /// Synchronously dispatches a typed request (`ask`) and returns a `'static + Send`
    /// [`ClientRequestFuture<T::Reply>`] routed through this client's shared
    /// sharded `PendingTable` and `response-router` (zero `oneshot`).
    pub fn request<T>(
        self,
        target: &T,
        timeout: impl Into<Timeout>,
    ) -> ClientRequestFuture<T::Reply>
    where
        M: Send + 'static,
        T: RequestTarget<M>,
    {
        let timeout = timeout.into();
        if self.inner.system.is_fully_shutdown() {
            return ClientRequestFuture::immediate_err(RequestError::SystemShutdown);
        }

        let target_addr = target.target_addr();
        let timeout_deadline = match timeout {
            Timeout::Duration(dur) => self.inner.system.clock().now().checked_add(dur),
            Timeout::Infinite => None,
        };

        let mid = match self.inner.allocate_request(
            QuotaClass::User,
            Some(target_addr.node_id),
            #[cfg(feature = "remote")]
            target
                .try_remote_pcb()
                .and_then(|pcb| pcb.bound_peer_nonce()),
        ) {
            Ok(id) => id,
            Err(err) => return ClientRequestFuture::immediate_err(err),
        };

        let priority = self.priority;
        let reply_route = RawReplyRoute::new(ClientReplySink {
            weak_client: Arc::downgrade(self.inner),
            message_id: mid,
            original_sender: self.inner.addr,
            responder: Some(target_addr),
            priority,
        });

        struct SingleClientSlotGuard<'a> {
            inner: &'a Arc<AsyncClientInner>,
            mid: Option<MessageId>,
        }
        impl Drop for SingleClientSlotGuard<'_> {
            fn drop(&mut self) {
                if let Some(id) = self.mid.take() {
                    self.inner.cancel_request(id);
                }
            }
        }
        let mut slot_guard = SingleClientSlotGuard {
            inner: self.inner,
            mid: Some(mid),
        };

        if let Err((req_err, mut unsent_route)) =
            target.try_push_request(Some(self.inner.addr), reply_route, mid, priority, self.msg)
        {
            if let Some(ref mut route) = unsent_route {
                route.defuse();
            }
            drop(slot_guard);
            return ClientRequestFuture::immediate_err(req_err);
        }
        if let Some(deadline) = timeout_deadline {
            let clock = self.inner.system.clock();
            let weak_client = Arc::downgrade(self.inner);
            let sched = clock.schedule(
                deadline,
                Box::new(move || {
                    if let Some(client) = weak_client.upgrade() {
                        client.push_router_event(RouterEvent::Response(ResponseEnvelope::new(
                            mid,
                            None,
                            priority,
                            Err(RequestError::Timeout),
                        )));
                    }
                }),
            );
            self.inner.attach_timeout(mid, sched);
        }
        let _ = slot_guard.mid.take();

        self.inner.inc_keepalive();
        ClientRequestFuture::pending(
            Arc::clone(self.inner),
            mid,
            #[cfg(feature = "remote")]
            target.remote_reply_decoder(),
        )
    }

    /// Scatter-gather fan-out request across a slice of targets
    /// (`&[ActorRef<P>]` or `&[RequestRecipient<M, R>]`).
    ///
    /// Atomically pre-allocates `targets.len()` slots across this client's
    /// sharded `PendingTable` before sending any message; rolls back every
    /// reservation with zero partial sends if quota is insufficient.
    pub fn fan_out_request<T>(
        self,
        targets: &[T],
        timeout: impl Into<Timeout>,
    ) -> crate::request::AsyncFanOutRequest<'static, T::Reply>
    where
        M: Clone + Send + 'static,
        T: RequestTarget<M>,
    {
        if targets.is_empty() {
            return crate::request::AsyncFanOutRequest::empty();
        }
        let timeout = timeout.into();
        if self.inner.system.is_fully_shutdown() {
            return crate::request::AsyncFanOutRequest::immediate_err(RequestError::SystemShutdown);
        }

        let timeout_deadline = match timeout {
            Timeout::Duration(dur) => self.inner.system.clock().now().checked_add(dur),
            Timeout::Infinite => None,
        };

        // RAII guard ensures all pre-allocated slots are cancelled if `M::clone()`
        // or `RequestMessage::into_protocol()` panics mid-dispatch!
        struct ClientAllocatedRollback<'a> {
            inner: &'a AsyncClientInner,
            ids: std::collections::VecDeque<MessageId>,
        }
        impl Drop for ClientAllocatedRollback<'_> {
            fn drop(&mut self) {
                while let Some(mid) = self.ids.pop_front() {
                    self.inner.cancel_request(mid);
                }
            }
        }

        // 1. Atomic quota pre-allocation for all `targets.len()` slots.
        let mut allocated = ClientAllocatedRollback {
            inner: self.inner,
            ids: std::collections::VecDeque::with_capacity(targets.len()),
        };
        for target in targets {
            let target_addr = target.target_addr();
            match self.inner.allocate_request(
                QuotaClass::User,
                Some(target_addr.node_id),
                #[cfg(feature = "remote")]
                target
                    .try_remote_pcb()
                    .and_then(|pcb| pcb.bound_peer_nonce()),
            ) {
                Ok(mid) => allocated.ids.push_back(mid),
                Err(err) => {
                    drop(allocated);
                    return crate::request::AsyncFanOutRequest::immediate_err(err);
                }
            }
        }

        // 2. Dispatch to every target (cloning for 0..N-1, moving for N-1).
        let priority = self.priority;
        let sender = Some(self.inner.addr);
        let last_idx = targets.len() - 1;
        let mut msg_opt = Some(self.msg);
        let mut fan_out = crate::request::AsyncFanOutRequest::with_capacity(targets.len());

        for (idx, target) in targets.iter().enumerate() {
            let target_addr = target.target_addr();
            let req_msg = if idx == last_idx {
                msg_opt.take().expect("last target consumes msg")
            } else {
                msg_opt.as_ref().expect("msg still present").clone()
            };
            let mid = allocated.ids.pop_front().expect("allocated slot present");
            let reply_route = RawReplyRoute::new(ClientReplySink {
                weak_client: Arc::downgrade(self.inner),
                message_id: mid,
                original_sender: self.inner.addr,
                responder: Some(target_addr),
                priority,
            });

            struct ClientSlotGuard<'a> {
                inner: &'a AsyncClientInner,
                mid: Option<MessageId>,
            }
            impl Drop for ClientSlotGuard<'_> {
                fn drop(&mut self) {
                    if let Some(id) = self.mid.take() {
                        self.inner.cancel_request(id);
                    }
                }
            }
            let mut slot_guard = ClientSlotGuard {
                inner: self.inner,
                mid: Some(mid),
            };

            if let Err((req_err, mut unsent_route)) =
                target.try_push_request(sender, reply_route, mid, priority, req_msg)
            {
                if let Some(ref mut route) = unsent_route {
                    route.defuse();
                }
                drop(slot_guard);
                fan_out.push_client_slot(ClientRequestFuture::immediate_err(req_err));
                continue;
            }

            if let Some(deadline) = timeout_deadline {
                let clock = self.inner.system.clock();
                let weak_client = Arc::downgrade(self.inner);
                let sched = clock.schedule(
                    deadline,
                    Box::new(move || {
                        if let Some(client) = weak_client.upgrade() {
                            client.push_router_event(RouterEvent::Response(ResponseEnvelope::new(
                                mid,
                                None,
                                priority,
                                Err(RequestError::Timeout),
                            )));
                        }
                    }),
                );
                self.inner.attach_timeout(mid, sched);
            }

            let committed_mid = slot_guard.mid.take().expect("mid still armed");
            self.inner.inc_keepalive();
            fan_out.push_client_slot(ClientRequestFuture::pending(
                Arc::clone(self.inner),
                committed_mid,
                #[cfg(feature = "remote")]
                target.remote_reply_decoder(),
            ));
        }

        fan_out
    }
}

/// RAII guard holding one strong keepalive on [`AsyncClientInner`] until a
/// delayed one-way send fires or is cancelled (disabled by `.weak_self()`).
struct ClientKeepaliveGuard(Arc<AsyncClientInner>);

impl ClientKeepaliveGuard {
    #[inline]
    fn acquire(inner: &Arc<AsyncClientInner>) -> Self {
        inner.inc_keepalive();
        Self(Arc::clone(inner))
    }
}

impl Drop for ClientKeepaliveGuard {
    #[inline]
    fn drop(&mut self) {
        self.0.dec_keepalive();
    }
}

/// Timed mail builder returned by [`ClientMailBuilder::delay`] or [`ClientMailBuilder::at`].
pub struct ClientDelayedMailBuilder<'a, M> {
    inner: &'a Arc<AsyncClientInner>,
    priority: Priority,
    deadline: Option<Instant>,
    weak_receiver: bool,
    weak_self: bool,
    msg: M,
}

impl<'a, M> ClientDelayedMailBuilder<'a, M> {
    /// Elevates this delayed message to [`Priority::High`].
    #[inline]
    pub fn urgent(mut self) -> Self {
        self.priority = Priority::High;
        self
    }

    /// Downgrades the target receiver reference to weak until delivery fires.
    #[inline]
    pub fn weak_receiver(mut self) -> Self {
        self.weak_receiver = true;
        self
    }

    /// Downgrades the sending [`AsyncClient`] keepalive to weak on `.send()` so
    /// a pending delayed tell does not prevent the client's `response-router`
    /// from shutting down once all external [`AsyncClient`] handles are dropped.
    ///
    /// Note: For `.request()`, the returned [`ClientRequestFuture`] necessarily
    /// keeps the client's `response-router` alive for its own lifetime so it can
    /// receive the reply or timeout; dropping the future cancels the request and
    /// releases the router keepalive immediately.
    #[inline]
    pub fn weak_self(mut self) -> Self {
        self.weak_self = true;
        self
    }

    /// Schedules a delayed one-way (`tell`) message on the system `Clock`.
    pub fn send<T>(self, target: &T) -> Result<Scheduled, SendError>
    where
        M: Send + 'static,
        T: OneWayTarget<M>,
    {
        if self.inner.system.is_fully_shutdown() {
            return Err(SendError::SystemShutdown);
        }
        let Some(deadline) = self.deadline else {
            return Ok(Scheduled::cancelled());
        };
        let sender_keepalive = if self.weak_self {
            None
        } else {
            Some(ClientKeepaliveGuard::acquire(self.inner))
        };
        let sender = Some(self.inner.addr);
        let priority = self.priority;
        let msg = self.msg;
        let target_addr = target.target_addr();
        let clock = self.inner.system.clock();

        let sched = if self.weak_receiver {
            let weak_target = target.downgrade_one_way();
            clock.schedule(
                deadline,
                Box::new(move || {
                    let _keep_sender = sender_keepalive;
                    if let Some(strong_target) = weak_target.upgrade() {
                        if let Err(err) = strong_target.try_send_one_way(sender, priority, msg) {
                            log::trace!("client delayed dead-letter to {target_addr}: {err}");
                        }
                    } else {
                        log::trace!(
                            "client delayed dead-letter to {target_addr}: receiver already gone"
                        );
                    }
                }),
            )
        } else {
            let strong_target = target.clone();
            clock.schedule(
                deadline,
                Box::new(move || {
                    let _keep_sender = sender_keepalive;
                    if let Err(err) = strong_target.try_send_one_way(sender, priority, msg) {
                        log::trace!("client delayed dead-letter to {target_addr}: {err}");
                    }
                }),
            )
        };
        Ok(sched)
    }

    /// Schedules a delayed request (`ask`) and returns a `'static + Send`
    /// [`ClientRequestFuture<T::Reply>`].
    pub fn request<T>(
        self,
        target: &T,
        timeout: impl Into<Timeout>,
    ) -> ClientRequestFuture<T::Reply>
    where
        M: Send + 'static,
        T: RequestTarget<M>,
    {
        let timeout = timeout.into();
        if self.inner.system.is_fully_shutdown() {
            return ClientRequestFuture::immediate_err(RequestError::SystemShutdown);
        }
        let Some(deadline) = self.deadline else {
            return ClientRequestFuture::immediate_err(RequestError::Failed(
                crate::error::ActorError::with_message(
                    crate::error::ErrorCode::InvalidArgument,
                    "delayed request deadline overflowed Instant",
                ),
            ));
        };
        let msg = self.msg;
        let target_addr = target.target_addr();
        let timeout_deadline = match timeout {
            Timeout::Duration(dur) => deadline.checked_add(dur),
            Timeout::Infinite => None,
        };
        let mid = match self.inner.allocate_request(
            QuotaClass::Scheduled,
            Some(target_addr.node_id),
            #[cfg(feature = "remote")]
            target
                .try_remote_pcb()
                .and_then(|pcb| pcb.bound_peer_nonce()),
        ) {
            Ok(id) => id,
            Err(err) => return ClientRequestFuture::immediate_err(err),
        };

        let priority = self.priority;
        let sender = Some(self.inner.addr);
        let clock = self.inner.system.clock();
        let reply_route = RawReplyRoute::new(ClientReplySink {
            weak_client: Arc::downgrade(self.inner),
            message_id: mid,
            original_sender: self.inner.addr,
            responder: Some(target_addr),
            priority,
        });

        let delivery_sched = if self.weak_receiver {
            let weak_target = target.downgrade_request();
            clock.schedule(
                deadline,
                Box::new(move || {
                    if let Some(strong_target) = weak_target.upgrade() {
                        if let Err((req_err, Some(route))) =
                            strong_target.try_push_request(sender, reply_route, mid, priority, msg)
                        {
                            route.fail_request(req_err);
                        }
                    } else {
                        reply_route.fail_request(RequestError::ReceiverDown);
                    }
                }),
            )
        } else {
            let strong_target = target.clone();
            clock.schedule(
                deadline,
                Box::new(move || {
                    if let Err((req_err, Some(route))) =
                        strong_target.try_push_request(sender, reply_route, mid, priority, msg)
                    {
                        route.fail_request(req_err);
                    }
                }),
            )
        };
        self.inner.attach_delivery_timer(mid, delivery_sched);

        if let Some(timeout_dl) = timeout_deadline {
            let weak_client = Arc::downgrade(self.inner);
            let timeout_sched = clock.schedule(
                timeout_dl,
                Box::new(move || {
                    if let Some(client) = weak_client.upgrade() {
                        client.push_router_event(RouterEvent::Response(ResponseEnvelope::new(
                            mid,
                            None,
                            priority,
                            Err(RequestError::Timeout),
                        )));
                    }
                }),
            );
            self.inner.attach_timeout(mid, timeout_sched);
        }

        self.inner.inc_keepalive();
        ClientRequestFuture::pending(
            Arc::clone(self.inner),
            mid,
            #[cfg(feature = "remote")]
            target.remote_reply_decoder(),
        )
    }
}

enum ClientFutureState {
    ImmediateErr(Option<RequestError>),
    Pending {
        inner: Arc<AsyncClientInner>,
        message_id: MessageId,
    },
    Done,
}

#[cfg(feature = "remote")]
type RemoteReplyDecodeFn<R> =
    fn(&mut &[u8], &mut crate::codec::DecodeCtx<'_>) -> Result<R, ActorError>;

/// `'static + Send + Unpin` future returned by [`ClientMailBuilder::request`].
///
/// Holds an internal keepalive unit on its `AsyncClient` clone group so the
/// `response-router` task stays alive even if all external `AsyncClient` handles
/// are dropped while this future is still in flight.
pub struct ClientRequestFuture<R: Send + 'static> {
    state: ClientFutureState,
    #[cfg(feature = "remote")]
    remote_decoder: Option<RemoteReplyDecodeFn<R>>,
    _reply: PhantomData<fn() -> R>,
}

impl<R: Send + 'static> ClientRequestFuture<R> {
    #[inline]
    fn immediate_err(err: RequestError) -> Self {
        Self {
            state: ClientFutureState::ImmediateErr(Some(err)),
            #[cfg(feature = "remote")]
            remote_decoder: None,
            _reply: PhantomData,
        }
    }

    #[inline]
    fn pending(
        inner: Arc<AsyncClientInner>,
        message_id: MessageId,
        #[cfg(feature = "remote")] remote_decoder: RemoteReplyDecodeFn<R>,
    ) -> Self {
        Self {
            state: ClientFutureState::Pending { inner, message_id },
            #[cfg(feature = "remote")]
            remote_decoder: Some(remote_decoder),
            _reply: PhantomData,
        }
    }

    /// Harvests the reply immediately if already available without allocating or
    /// registering a [`std::task::Waker`] (`R4-PERF-03`).
    pub(crate) fn try_take_ready(&mut self) -> Option<Result<R, RequestError>> {
        match &mut self.state {
            ClientFutureState::ImmediateErr(slot) => {
                let err = slot
                    .take()
                    .expect("ClientRequestFuture polled after completion");
                self.state = ClientFutureState::Done;
                Some(Err(err))
            }
            ClientFutureState::Pending { inner, message_id } => {
                let res = inner.try_take_ready_request_slot(*message_id)?;
                let old = std::mem::replace(&mut self.state, ClientFutureState::Done);
                if let ClientFutureState::Pending { inner, .. } = old {
                    inner.dec_keepalive();
                }
                Some(match res {
                    Ok(boxed) => match boxed.downcast::<R>() {
                        Ok(val) => Ok(*val),
                        Err(_boxed) => {
                            #[cfg(feature = "remote")]
                            if let Ok(wire) =
                                _boxed.downcast::<crate::remote::proxy::WireResponsePayload>()
                                && let Some(decoder) = self.remote_decoder
                            {
                                let mut src: &[u8] = &wire.bytes;
                                let mut dec = crate::codec::DecodeCtx::new(&wire.system)
                                    .with_backing_bytes(wire.bytes.clone());
                                return Some(match decoder(&mut src, &mut dec) {
                                    Ok(val) if src.is_empty() => Ok(val),
                                    Ok(_) => Err(RequestError::Failed(ActorError::with_message(
                                        ErrorCode::SerializationFailed,
                                        "trailing bytes in remote ResponseOk payload",
                                    ))),
                                    Err(err) => Err(RequestError::Failed(err)),
                                });
                            }
                            Err(RequestError::Failed(ActorError::with_message(
                                ErrorCode::ProtocolMismatch,
                                "response payload type mismatch",
                            )))
                        }
                    },
                    Err(err) => Err(err),
                })
            }
            ClientFutureState::Done => None,
        }
    }
}

impl<R: Send + 'static> Future for ClientRequestFuture<R> {
    type Output = Result<R, RequestError>;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.as_mut().get_mut();
        match &mut this.state {
            ClientFutureState::ImmediateErr(slot) => {
                let err = slot
                    .take()
                    .expect("ClientRequestFuture polled after completion");
                this.state = ClientFutureState::Done;
                Poll::Ready(Err(err))
            }
            ClientFutureState::Pending { inner, message_id } => {
                let mid = *message_id;
                match inner.poll_request_slot(mid, cx) {
                    Poll::Pending => Poll::Pending,
                    Poll::Ready(res) => {
                        let old = std::mem::replace(&mut this.state, ClientFutureState::Done);
                        if let ClientFutureState::Pending { inner, .. } = old {
                            inner.dec_keepalive();
                        }
                        match res {
                            Ok(boxed) => match boxed.downcast::<R>() {
                                Ok(val) => Poll::Ready(Ok(*val)),
                                Err(_boxed) => {
                                    #[cfg(feature = "remote")]
                                    if let Ok(wire) = _boxed
                                        .downcast::<crate::remote::proxy::WireResponsePayload>(
                                    ) && let Some(decoder) = this.remote_decoder
                                    {
                                        let mut src: &[u8] = &wire.bytes;
                                        let mut dec = crate::codec::DecodeCtx::new(&wire.system)
                                            .with_backing_bytes(wire.bytes.clone());
                                        return Poll::Ready(match decoder(&mut src, &mut dec) {
                                            Ok(val) if src.is_empty() => Ok(val),
                                            Ok(_) => {
                                                Err(RequestError::Failed(ActorError::with_message(
                                                    ErrorCode::SerializationFailed,
                                                    "trailing bytes in remote ResponseOk payload",
                                                )))
                                            }
                                            Err(err) => Err(RequestError::Failed(err)),
                                        });
                                    }
                                    Poll::Ready(Err(RequestError::Failed(
                                        ActorError::with_message(
                                            ErrorCode::ProtocolMismatch,
                                            "client response payload type mismatch",
                                        ),
                                    )))
                                }
                            },
                            Err(err) => Poll::Ready(Err(err)),
                        }
                    }
                }
            }
            ClientFutureState::Done => panic!("ClientRequestFuture polled after completion"),
        }
    }
}

impl<R: Send + 'static> Drop for ClientRequestFuture<R> {
    #[inline]
    fn drop(&mut self) {
        let old = std::mem::replace(&mut self.state, ClientFutureState::Done);
        if let ClientFutureState::Pending { inner, message_id } = old {
            inner.cancel_request(message_id);
            inner.dec_keepalive();
        }
    }
}

impl<R: Send + 'static> fmt::Debug for ClientRequestFuture<R> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.state {
            ClientFutureState::ImmediateErr(_) => f.write_str("ClientRequestFuture(ImmediateErr)"),
            ClientFutureState::Pending { message_id, .. } => f
                .debug_struct("ClientRequestFuture")
                .field("message_id", message_id)
                .finish(),
            ClientFutureState::Done => f.write_str("ClientRequestFuture(Done)"),
        }
    }
}
