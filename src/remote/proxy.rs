//! Remote actor proxy registry (`ProxyRegistry`), `ProxyControlBlock`,
//! `ProxyWatch`/`ProxyUnwatch` merged monitoring, non-resurrecting
//! `ProxyGeneration`, and server-side [`RemoteReplySink`] (SPEC §10.2, §12.2,
//! §14.1).

use std::any::Any;
use std::collections::{HashMap, HashSet, VecDeque};
use std::ops::Deref;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock, RwLock, Weak};

use bytes::{Buf, BufMut, Bytes, BytesMut};

use crate::actor::{ActorRef, Down};
use crate::codec::{EncodeCtx, WireActorRef, WireEncodePlan};
use crate::error::{ActorError, ErrorCode, ExitReason, RequestError, SendError};
use crate::id::{
    ActorAddr, ActorId, CodecId, ExportGeneration, InstanceNonce, MonitorId, NodeId, ProtocolId,
    ProtocolVersion, VariantId,
};
use crate::mailbox::backpressure::{AsyncDeadline, CancelOnDrop, SpaceWaiterSlot};
use crate::mailbox::{Envelope, EnvelopeBody, MessageOrigin, Priority, PushOutcome};
use crate::protocol::Protocol;
use crate::remote::AdvertisedEndpoint;
use crate::remote::connection::{ConnectionHandle, OutboundFrame};
use crate::remote::frame::{ROUTED_ENVELOPE_HEADER_LEN, ResponseErrFrame, WireFrame};

/// Payload threshold (`1 KiB`, `S3P-10`) at or above which `OneWay` remote
/// broadcasts enqueue `OutboundFrame::Segmented { header, payload }` to share
/// the pre-encoded payload `Bytes` across `N` remote connections with zero `memcpy`.
const SEGMENTED_BROADCAST_THRESHOLD: usize = 1024;
use crate::request::MessageId;
use crate::request::promise::ReplySink;
use crate::runtime::ActorSystem;
use crate::runtime::control_block::{AttachmentId, LocalWeakHeader};

/// Boxed raw wire payload delivered via `EndpointDirectory` on inbound remote
/// `ResponseOk`, decoded lazily inside `RequestFuture` / `BlockingRequestHandle`
/// / `ClientRequestFuture` with zero overhead on local requests.
pub(crate) struct WireResponsePayload {
    pub(crate) bytes: Bytes,
    pub(crate) system: ActorSystem,
}

/// Function pointer encoding a protocol message into variant bytes.
pub(crate) type ProtocolEncodeFn<P> =
    fn(&P, &mut BytesMut, &mut EncodeCtx<'_>) -> Result<VariantId, ActorError>;

/// Function pointer encoding a type-erased reply `&R` for a request variant.
pub(crate) type VariantReplyEncodeFn =
    fn(VariantId, &dyn Any, &mut BytesMut, &mut EncodeCtx<'_>) -> Result<(), ActorError>;

/// Function pointer computing the pre-sizing / bulk-alignment plan for a
/// type-erased reply `&R`.
pub(crate) type VariantReplyPlanFn = fn(VariantId, &dyn Any) -> WireEncodePlan;

/// Allocates an outbound frame buffer sized from `plan.contiguous_hint`
/// (using a small fallback for unknown or oversized estimates) and applies 32-byte relative
/// source/destination alignment strictly when `plan.align_target` is present
/// (copied bulk slices `>= 8 KiB`).
#[inline]
fn prepare_outbound_wire_buf(
    frame_hdr_len: usize,
    fallback_cap: usize,
    max_frame_size: usize,
    plan: WireEncodePlan,
) -> BytesMut {
    let Some(initial_cap) = plan
        .contiguous_hint
        .and_then(|hint| frame_hdr_len.checked_add(hint))
        .filter(|&size| size <= max_frame_size)
    else {
        // An overestimate is not a reason to allocate the entire frame budget
        // or to reject a message. The actual encoder checks every write.
        return BytesMut::with_capacity(fallback_cap.min(max_frame_size));
    };
    if let Some((body_off, src_mod)) = plan.align_target
        && body_off < initial_cap.saturating_sub(frame_hdr_len)
    {
        let mut buf = BytesMut::with_capacity(initial_cap.saturating_add(31));
        // Only the low five bits matter. Custom plans supply hints, not bounds.
        let dst_data_mod = (buf
            .as_ptr()
            .addr()
            .wrapping_add(frame_hdr_len)
            .wrapping_add(body_off))
            & 31;
        let pad = (usize::from(src_mod) + 32 - dst_data_mod) & 31;
        if pad > 0 {
            buf.put_bytes(0, pad);
            buf.advance(pad);
        }
        return buf;
    }
    BytesMut::with_capacity(initial_cap)
}

/// Callback delivering a `Down` notification to an external endpoint
/// (`AsyncClient` / `ScopedActor`).
pub(crate) type ProxyDownCallback = Box<dyn FnOnce(Down, Priority) + Send + 'static>;

/// One-shot termination callback registered via `attach_on_terminate`.
pub(crate) type ProxyTerminateFn = Box<dyn FnOnce(&ExitReason) + Send + 'static>;

/// Opaque unsized coercion wrapper hiding `ProxyControlBlock`'s internal
/// `Mutex`/`AtomicUsize` from `clippy::mutable_key_type` so `ActorRef<P>` and
/// `WeakActorRef<P>` remain warning-free `HashMap`/`HashSet` keys (their `Eq`
/// and `Hash` compare strictly immutable `ActorAddr`!).
pub(crate) trait ProxyToken: Send + Sync + 'static {
    fn as_pcb(&self) -> &ProxyControlBlock;
    fn clone_pcb_arc(&self) -> Arc<ProxyControlBlock>;
}

impl ProxyToken for ProxyControlBlock {
    #[inline]
    fn as_pcb(&self) -> &ProxyControlBlock {
        self
    }

    #[inline]
    fn clone_pcb_arc(&self) -> Arc<ProxyControlBlock> {
        self.self_weak
            .upgrade()
            .expect("live ProxyToken guarantees Arc<ProxyControlBlock> is alive")
    }
}

enum ProxyMonitorEntry {
    Actor {
        watcher: LocalWeakHeader,
        priority: Priority,
    },
    Callback {
        priority: Priority,
        cb: ProxyDownCallback,
    },
}

struct QueuedPreConnectFrame {
    priority: Priority,
    bytes: Bytes,
    /// Present for `Request` frames so flush failure during `Connecting -> Ready`
    /// promotion immediately bounces a `RequestError` back to the requester.
    request_meta: Option<(Option<ActorId>, MessageId)>,
}

#[allow(dead_code)]
enum ProxyConnState {
    Ready(Arc<ConnectionHandle>),
    /// Indirect multi-hop relay routing via `FrameKind::ReservedRouted (0xFF)` (`S59`).
    Routed,
    /// Non-blocking third-node lazy connect (`Connecting` state, SPEC §13).
    Connecting {
        queued: VecDeque<QueuedPreConnectFrame>,
        queued_bytes: usize,
        pending_controls: Vec<WireFrame>,
    },
    Closed(ExitReason),
}

struct ProxyState {
    conn: ProxyConnState,
    watch_sent: bool,
    unwatch_sent: bool,
    monitors: HashMap<MonitorId, ProxyMonitorEntry>,
    /// Active local actors linked to this remote proxy mapped to their latest
    /// `LinkSessionTable` outbound generation (`BUG-02` ABA-safe ownership).
    links: HashMap<ActorAddr, u64>,
    on_terminate: Vec<(AttachmentId, ProxyTerminateFn)>,
}

/// Tiny immutable identity + weak-token anchor allocated once per remote proxy
/// so [`RemoteWeakErased`] and [`RemoteWeakProxyRef`] remain a single 8-byte
/// thin pointer (`size_of::<WeakRecipient<M>>() <= 32`) while letting the full
/// [`ProxyControlBlock`] (including its `ActorSystem` view and state) drop
/// immediately once all strong proxy references vanish (`V02-H11`).
struct ProxyWeakAnchor {
    addr: ActorAddr,
    token: Weak<dyn ProxyToken>,
}

/// Shared, zero-`unsafe` control block backing all local `ActorRef<P>` handles
/// pointing to a single remote exported actor (`ActorAddr`).
///
/// Enforces SPEC §10.2 invariants:
/// - Single `ProxyWatch` sent on proxy creation (shared across all local
///   watchers/clones).
/// - Automatic `ProxyUnwatch` when `strong_refs + monitors + links == 0`.
/// - Permanent `Closed` state once `ProxyDown`, `ActorUnpublished`, or peer
///   disconnect occurs — old `ProxyGeneration` NEVER resurrects!
pub(crate) struct ProxyControlBlock {
    addr: ActorAddr,
    protocol_id: ProtocolId,
    protocol_version: ProtocolVersion,
    codec_id: CodecId,
    export_gen: ExportGeneration,
    endpoint: AdvertisedEndpoint,
    advertised_host: Option<(Arc<str>, u16)>,
    proxy_gen: u64,
    system: ActorSystem,
    self_weak: Weak<Self>,
    weak_anchor: Arc<ProxyWeakAnchor>,
    strong_refs: AtomicUsize,
    closed_fast: AtomicBool,
    /// Bound peer `InstanceNonce` pinned on first `Ready` attachment so retired
    /// reroutes, `Ready` promotions, and outbound `PendingTable` slots NEVER
    /// cross onto a restarted peer incarnation (`R2-BUG-02`).
    bound_nonce: OnceLock<InstanceNonce>,
    /// Pure leaf `RwLock` mirroring `ProxyConnState::Ready(conn)` so steady-state
    /// outbound business/control sends read the active connection concurrently
    /// without locking `self.state` or cloning/dropping `Arc<ConnectionHandle>`.
    ready_conn: RwLock<Option<Arc<ConnectionHandle>>>,
    state: Mutex<ProxyState>,
}

impl ProxyControlBlock {
    #[inline]
    pub(crate) const fn addr(&self) -> ActorAddr {
        self.addr
    }

    #[inline]
    #[allow(dead_code)]
    pub(crate) const fn protocol_id(&self) -> ProtocolId {
        self.protocol_id
    }

    #[inline]
    pub(crate) const fn export_gen(&self) -> ExportGeneration {
        self.export_gen
    }

    #[inline]
    pub(crate) const fn proxy_gen(&self) -> u64 {
        self.proxy_gen
    }

    #[inline]
    pub(crate) fn system(&self) -> &ActorSystem {
        &self.system
    }

    #[inline]
    pub(crate) fn bound_peer_nonce(&self) -> Option<InstanceNonce> {
        self.bound_nonce.get().copied()
    }

    #[inline]
    pub(crate) fn wire_actor_ref(&self) -> WireActorRef {
        WireActorRef {
            addr: self.addr,
            protocol_id: self.protocol_id,
            export_gen: self.export_gen,
            endpoint: self.endpoint,
            advertised_host: self.advertised_host.clone(),
        }
    }

    #[inline]
    pub(crate) fn closed_reason(&self) -> Option<ExitReason> {
        if !self.closed_fast.load(Ordering::Acquire) {
            return None;
        }
        let st = self.state.lock().unwrap_or_else(|p| p.into_inner());
        if let ProxyConnState::Closed(ref r) = st.conn {
            Some(r.clone())
        } else {
            None
        }
    }

    #[inline]
    fn set_ready_conn(&self, conn: Option<Arc<ConnectionHandle>>) {
        *self.ready_conn.write().unwrap_or_else(|p| p.into_inner()) = conn;
    }

    /// Sends `ProxyWatch` lazily when a `Ready` proxy transitions from
    /// unreferenced (`watch_sent == false`, e.g., promoted while draining
    /// pre-connect frames) back to referenced/monitored/linked.
    ///
    /// If the cached `conn` is retired and requires fallback routing through
    /// `RemoteManager::peers`, returns `Some(frame)` so the caller dispatches
    /// it STRICTLY OUTSIDE `ProxyRegistry::proxies` and `pcb.state` (`V02-H08`),
    /// eliminating AB-BA lock inversion with `RemoteManager::peers`.
    #[inline]
    #[must_use]
    fn ensure_watch_sent_locked(
        &self,
        st: &mut ProxyState,
    ) -> Option<(Option<InstanceNonce>, WireFrame)> {
        if !st.watch_sent && !st.unwatch_sent {
            let has_pending_unwatch = self
                .system
                .remote_manager()
                .proxy_registry()
                .pending_deferred_unwatches
                .load(Ordering::SeqCst)
                > 0;
            match st.conn {
                ProxyConnState::Ready(ref conn) if !conn.is_closed() => {
                    st.watch_sent = true;
                    let frame = WireFrame::ProxyWatch {
                        target: self.addr.actor_id,
                        export_gen: self.export_gen,
                    };
                    if has_pending_unwatch {
                        return Some((Some(conn.peer_nonce()), frame));
                    }
                    if conn.send_control_frame(&frame).is_err() && conn.is_writes_retired() {
                        return Some((Some(conn.peer_nonce()), frame));
                    }
                }
                ProxyConnState::Routed => {
                    st.watch_sent = true;
                    let frame = WireFrame::ProxyWatch {
                        target: self.addr.actor_id,
                        export_gen: self.export_gen,
                    };
                    return Some((None, frame));
                }
                _ => {}
            }
        }
        None
    }

    #[inline]
    fn dispatch_deferred_control(&self, frame: Option<(Option<InstanceNonce>, WireFrame)>) {
        if let Some((expected_nonce, frame)) = frame {
            let registry = self.system.remote_manager().proxy_registry();
            let is_unwatch = matches!(frame, WireFrame::ProxyUnwatch { .. });
            struct PendingUnwatchDecGuard<'a> {
                counter: &'a AtomicUsize,
                armed: bool,
            }
            impl Drop for PendingUnwatchDecGuard<'_> {
                #[inline]
                fn drop(&mut self) {
                    if self.armed {
                        self.counter.fetch_sub(1, Ordering::SeqCst);
                    }
                }
            }
            let _dec_guard = PendingUnwatchDecGuard {
                counter: &registry.pending_deferred_unwatches,
                armed: is_unwatch,
            };
            let _order = registry
                .deferred_watch_order
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            if let WireFrame::ProxyUnwatch { target, export_gen } = &frame {
                // `GLM-BUG-19`: Suppress a deferred `ProxyUnwatch` if a newer active
                // proxy for the same `(addr, export_gen)` was already registered in
                // `ProxyRegistry` after `maybe_unwatch_and_gc` released `proxies`.
                let map = registry.proxies.lock().unwrap_or_else(|p| p.into_inner());
                if let Some(cur) = map.get(&self.addr) {
                    let st = cur.state.lock().unwrap_or_else(|p| p.into_inner());
                    // Only suppress deferred `ProxyUnwatch` if the replacement proxy
                    // already sent `ProxyWatch` (`watch_sent == true`) and is neither
                    // `Closed` nor still `Connecting` (a `Connecting` proxy whose dial
                    // later fails never sends `ProxyUnwatch`, which would leak the
                    // remote watcher entry).
                    let alive = !matches!(
                        st.conn,
                        ProxyConnState::Closed(_) | ProxyConnState::Connecting { .. }
                    ) && st.watch_sent
                        && !st.unwatch_sent;
                    // Zero refs is transient until GC seals the entry under
                    // this same lock. A find or monitor may still retain it.
                    // If GC wins, it will send its own matching unwatch.
                    if alive && cur.addr.actor_id == *target && cur.export_gen == *export_gen {
                        return;
                    }
                }
            }
            let _ = self.system.remote_manager().send_control_frame_or_routed(
                &self.system,
                self.addr.node_id,
                expected_nonce,
                &frame,
            );
        }
    }

    /// Atomically increments `strong_refs` only when it is already `> 0`,
    /// preventing `0 -> 1` resurrection from a weak handle (`V02-H11`).
    #[inline]
    fn try_inc_strong_ref(&self) -> bool {
        let mut cur = self.strong_refs.load(Ordering::Acquire);
        loop {
            if cur == 0 {
                return false;
            }
            match self.strong_refs.compare_exchange_weak(
                cur,
                cur + 1,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return true,
                Err(actual) => cur = actual,
            }
        }
    }

    /// Records a local actor linked to this remote proxy at `outbound_gen` so
    /// `ProxyUnwatch` never fires while any link remains active. Uses monotonic
    /// generation update so a stale concurrent `establish_outbound` can never
    /// downgrade a newer generation (`BUG-02`). Returns `Some(reason)` if the
    /// proxy is already closed.
    pub(crate) fn add_link(&self, local_addr: ActorAddr, outbound_gen: u64) -> Option<ExitReason> {
        let (closed, deferred) = {
            let mut st = self.state.lock().unwrap_or_else(|p| p.into_inner());
            if let ProxyConnState::Closed(ref r) = st.conn {
                (Some(r.clone()), None)
            } else {
                st.links
                    .entry(local_addr)
                    .and_modify(|cur| {
                        if outbound_gen > *cur {
                            *cur = outbound_gen;
                        }
                    })
                    .or_insert(outbound_gen);
                (None, self.ensure_watch_sent_locked(&mut st))
            }
        };
        self.dispatch_deferred_control(deferred);
        closed
    }

    /// Removes `local_addr`'s link entry ONLY if its recorded generation matches
    /// `outbound_gen`, then runs `ProxyUnwatch` GC if `strong_refs + monitors +
    /// links` reached `0` (`BUG-02`).
    pub(crate) fn remove_link_if_gen(&self, local_addr: ActorAddr, outbound_gen: u64) {
        let removed = {
            let mut st = self.state.lock().unwrap_or_else(|p| p.into_inner());
            if st.links.get(&local_addr).copied() == Some(outbound_gen) {
                st.links.remove(&local_addr);
                true
            } else {
                false
            }
        };
        if removed {
            self.maybe_unwatch_and_gc();
        }
    }

    /// Returns the number of local actors currently registered in `pcb.links` (for tests).
    #[cfg(test)]
    pub(crate) fn link_count(&self) -> usize {
        self.state
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .links
            .len()
    }

    /// Sends a pre-encoded business frame (`OneWay` or `Request`) over the
    /// active peer connection (or node-shared bounded pre-connect queue),
    /// returning `frame` back on failure so backpressured callers can retry
    /// without re-encoding.
    fn send_business_frame_or_return(
        &self,
        priority: Priority,
        frame: OutboundFrame,
        request_meta: Option<(Option<ActorId>, MessageId)>,
    ) -> Result<(), (SendError, OutboundFrame)> {
        // Hot steady-state path: shared leaf `ready_conn.read()` + lock-free
        // enqueue (ZERO `Mutex<ProxyState>`, ZERO `Arc::clone`/`Arc::drop`,
        // ZERO payload copy for `OutboundFrame::Segmented`).
        {
            let guard = self.ready_conn.read().unwrap_or_else(|p| p.into_inner());
            if let Some(ref conn) = *guard {
                match conn.try_send_business_frame_or_return(frame, priority) {
                    Ok(()) => return Ok(()),
                    Err((SendError::ProxyUnreachable, returned)) if conn.is_writes_retired() => {
                        let old_attempt = conn.attempt_id();
                        let expected_nonce = conn.peer_nonce();
                        drop(guard);
                        let next_guard = self.ready_conn.read().unwrap_or_else(|p| p.into_inner());
                        if let Some(ref cur) = *next_guard
                            && cur.attempt_id() != old_attempt
                            && cur.peer_nonce() == expected_nonce
                        {
                            return cur.try_send_business_frame_or_return(returned, priority);
                        }
                        drop(next_guard);
                        if let Some(cur) = self
                            .system
                            .remote_manager()
                            .get_connection_for_nonce(self.addr.node_id, expected_nonce)
                            && cur.attempt_id() != old_attempt
                            && !cur.is_writes_retired()
                        {
                            return cur.try_send_business_frame_or_return(returned, priority);
                        }
                        return Err((SendError::ProxyUnreachable, returned));
                    }
                    Err(other) => return Err(other),
                }
            }
        }

        // Cold path: `Routed`, `Connecting`, or `Closed` (or raced right into `Ready`).
        let ready_conn = {
            let mut st = self.state.lock().unwrap_or_else(|p| p.into_inner());
            match &mut st.conn {
                ProxyConnState::Ready(conn) => Arc::clone(conn),
                ProxyConnState::Routed => {
                    drop(st);
                    let bytes = frame.into_contiguous();
                    return self
                        .system
                        .remote_manager()
                        .try_send_routed_business_bytes_or_return(
                            &self.system,
                            self.addr.node_id,
                            bytes,
                            priority,
                        )
                        .map_err(|(err, returned)| (err, OutboundFrame::Contiguous(returned)));
                }
                ProxyConnState::Connecting {
                    queued,
                    queued_bytes,
                    ..
                } => {
                    let cfg = self.system.config();
                    let byte_len = frame.len();
                    // Enforce per-target-node shared pre-connect quota (SPEC §13).
                    if !self
                        .system
                        .remote_manager()
                        .proxy_registry()
                        .try_reserve_connecting_quota(
                            self.addr.node_id,
                            byte_len,
                            cfg.max_write_queue_frames,
                            cfg.max_write_queue_bytes,
                        )
                    {
                        return Err((SendError::WriteQueueFull, frame));
                    }
                    let bytes = frame.into_contiguous();
                    *queued_bytes += byte_len;
                    queued.push_back(QueuedPreConnectFrame {
                        priority,
                        bytes,
                        request_meta,
                    });
                    return Ok(());
                }
                ProxyConnState::Closed(reason) => {
                    return Err((closed_reason_to_send_error(reason), frame));
                }
            }
        };
        match ready_conn.try_send_business_frame_or_return(frame, priority) {
            Ok(()) => Ok(()),
            Err((SendError::ProxyUnreachable, returned)) if ready_conn.is_writes_retired() => {
                if let Some(cur) = self
                    .system
                    .remote_manager()
                    .get_connection_for_nonce(self.addr.node_id, ready_conn.peer_nonce())
                    && cur.attempt_id() != ready_conn.attempt_id()
                    && !cur.is_writes_retired()
                {
                    return cur.try_send_business_frame_or_return(returned, priority);
                }
                Err((SendError::ProxyUnreachable, returned))
            }
            Err(other) => Err(other),
        }
    }

    /// Sends a pre-encoded business frame (`OneWay` or `Request`) over the
    /// active peer connection (or node-shared bounded pre-connect queue).
    fn send_business_frame(
        &self,
        priority: Priority,
        frame: OutboundFrame,
        request_meta: Option<(Option<ActorId>, MessageId)>,
    ) -> Result<(), SendError> {
        self.send_business_frame_or_return(priority, frame, request_meta)
            .map_err(|(err, _)| err)
    }

    /// Asynchronous backpressured send for an already-encoded remote business frame.
    ///
    /// Holds each target's [`AsyncSpaceGuard`] **outside** the retry loop so
    /// multi-writer wakeups never re-register / self-retrigger on every retry.
    async fn send_encoded_frame_async(
        &self,
        priority: Priority,
        mut frame: OutboundFrame,
        caller_system: Option<&ActorSystem>,
        timeout: Option<std::time::Duration>,
    ) -> Result<(), SendError> {
        let eff_sys = caller_system.unwrap_or(&self.system);
        if eff_sys.is_fully_shutdown() || self.system.is_fully_shutdown() {
            return Err(SendError::SystemShutdown);
        }
        // Fast path: single synchronous enqueue attempt.
        frame = match self.send_business_frame_or_return(priority, frame, None) {
            Ok(()) => return Ok(()),
            Err((SendError::WriteQueueFull, f)) => f,
            Err((err, _)) => return Err(self.refine_closed_error(err)),
        };
        if timeout == Some(std::time::Duration::ZERO) {
            return Err(SendError::WriteQueueFull);
        }

        let custom_clock = eff_sys.uses_custom_clock().then(|| eff_sys.clock());
        let mut deadline = timeout.map(|dur| AsyncDeadline::new(dur, custom_clock));
        let mut pending = Some(frame);

        loop {
            if eff_sys.is_fully_shutdown() || self.system.is_fully_shutdown() {
                return Err(SendError::SystemShutdown);
            }
            enum WaitTarget {
                Ready(Arc<ConnectionHandle>),
                Routed,
                Connecting,
                Closed(SendError),
            }
            let target = {
                let st = self.state.lock().unwrap_or_else(|p| p.into_inner());
                match &st.conn {
                    ProxyConnState::Ready(conn) => WaitTarget::Ready(Arc::clone(conn)),
                    ProxyConnState::Routed => WaitTarget::Routed,
                    ProxyConnState::Connecting { .. } => WaitTarget::Connecting,
                    ProxyConnState::Closed(reason) => {
                        WaitTarget::Closed(closed_reason_to_send_error(reason))
                    }
                }
            };

            match target {
                WaitTarget::Closed(err) => return Err(err),
                WaitTarget::Routed => {
                    let Some(relay_conn) = self
                        .system
                        .remote_manager()
                        .get_routed_next_hop_connection(&self.system, self.addr.node_id)
                    else {
                        return Err(self.refine_closed_error(SendError::NoRouteToReceivingNode));
                    };
                    let routed_len = pending
                        .as_ref()
                        .map_or(0, OutboundFrame::len)
                        .saturating_add(ROUTED_ENVELOPE_HEADER_LEN);
                    let max_routed_frame = self
                        .system
                        .config()
                        .max_frame_size
                        .min(crate::constants::HARD_MAX_FRAME_SIZE);
                    if routed_len > relay_conn.max_bytes() || routed_len > max_routed_frame {
                        return Err(SendError::WriteQueueFull);
                    }
                    let guard = relay_conn.write_space_slot().enter_async_bytes(routed_len);
                    loop {
                        if eff_sys.is_fully_shutdown() || self.system.is_fully_shutdown() {
                            return Err(SendError::SystemShutdown);
                        }
                        let space_notified = guard.notified();
                        tokio::pin!(space_notified);
                        space_notified.as_mut().enable();
                        std::sync::atomic::fence(Ordering::SeqCst);

                        let b = pending.take().expect("pending frame present");
                        match self.send_business_frame_or_return(priority, b, None) {
                            Ok(()) => {
                                guard.mark_succeeded_with_space(|| {
                                    relay_conn.available_write_budget()
                                });
                                return Ok(());
                            }
                            Err((SendError::WriteQueueFull, returned)) => {
                                pending = Some(returned);
                                // Re-check whether this proxy promoted to `Ready`
                                // or switched next-hop relay so we never park
                                // forever on a stale relay's space slot!
                                if self
                                    .ready_conn
                                    .read()
                                    .unwrap_or_else(|p| p.into_inner())
                                    .is_some()
                                    || relay_conn.is_writes_disabled()
                                    || self
                                        .system
                                        .remote_manager()
                                        .get_routed_next_hop_connection(
                                            &self.system,
                                            self.addr.node_id,
                                        )
                                        .is_none_or(|cur| {
                                            cur.attempt_id() != relay_conn.attempt_id()
                                        })
                                {
                                    break;
                                }
                                let (af, ab) = relay_conn.available_write_budget();
                                guard.forward_unused_credit_with_space(af, ab);
                            }
                            Err((err, _)) => return Err(self.refine_closed_error(err)),
                        }

                        if let Some(ref mut dl) = deadline {
                            if dl.is_expired() {
                                return Err(SendError::WriteQueueFull);
                            }
                            let got_space = dl.wait_or_space(space_notified).await;
                            if !got_space {
                                let b = pending.take().expect("pending frame present");
                                return match self.send_business_frame_or_return(priority, b, None) {
                                    Ok(()) => {
                                        guard.mark_succeeded_with_space(|| {
                                            relay_conn.available_write_budget()
                                        });
                                        Ok(())
                                    }
                                    Err((err, _)) => Err(self.refine_closed_error(err)),
                                };
                            }
                        } else {
                            space_notified.await;
                        }
                    }
                }
                WaitTarget::Ready(conn) => {
                    let frame_len = pending.as_ref().map_or(0, OutboundFrame::len);
                    if frame_len > conn.max_bytes() {
                        return Err(SendError::WriteQueueFull);
                    }
                    let guard = conn.write_space_slot().enter_async_bytes(frame_len);
                    loop {
                        if eff_sys.is_fully_shutdown() || self.system.is_fully_shutdown() {
                            return Err(SendError::SystemShutdown);
                        }
                        let space_notified = guard.notified();
                        tokio::pin!(space_notified);
                        space_notified.as_mut().enable();
                        std::sync::atomic::fence(Ordering::SeqCst);

                        let b = pending.take().expect("pending frame present");
                        match conn.try_send_business_frame_or_return(b, priority) {
                            Ok(()) => {
                                guard.mark_succeeded_with_space(|| conn.available_write_budget());
                                return Ok(());
                            }
                            Err((SendError::WriteQueueFull, returned)) => {
                                pending = Some(returned);
                                let (af, ab) = conn.available_write_budget();
                                guard.forward_unused_credit_with_space(af, ab);
                            }
                            Err((err, returned)) => {
                                if let Some(reason) = self.closed_reason() {
                                    return Err(closed_reason_to_send_error(&reason));
                                }
                                let switched = {
                                    let st = self.state.lock().unwrap_or_else(|p| p.into_inner());
                                    matches!(
                                        &st.conn,
                                        ProxyConnState::Ready(cur)
                                            if cur.attempt_id() != conn.attempt_id()
                                                && cur.peer_nonce() == conn.peer_nonce()
                                    )
                                };
                                if switched {
                                    pending = Some(returned);
                                    break;
                                }
                                return Err(err);
                            }
                        }

                        if let Some(ref mut dl) = deadline {
                            if dl.is_expired() {
                                return Err(SendError::WriteQueueFull);
                            }
                            let got_space = dl.wait_or_space(space_notified).await;
                            if !got_space {
                                let b = pending.take().expect("pending frame present");
                                // Use the unified proxy send path so a dedup-promoted
                                // connection can still deliver on the final retry (`G17-BUG-08`).
                                return match self.send_business_frame_or_return(priority, b, None) {
                                    Ok(()) => {
                                        guard.mark_succeeded_with_space(|| {
                                            conn.available_write_budget()
                                        });
                                        Ok(())
                                    }
                                    Err((err, _)) => Err(self.refine_closed_error(err)),
                                };
                            }
                        } else {
                            space_notified.await;
                        }
                    }
                }
                WaitTarget::Connecting => {
                    let frame_len = pending.as_ref().map_or(0, OutboundFrame::len);
                    if frame_len > self.system.config().max_write_queue_bytes {
                        return Err(SendError::WriteQueueFull);
                    }
                    let space_slot = self
                        .system
                        .remote_manager()
                        .proxy_registry()
                        .connecting_space_slot(self.addr.node_id);
                    let guard = space_slot.enter_async_bytes(frame_len);
                    loop {
                        if eff_sys.is_fully_shutdown() || self.system.is_fully_shutdown() {
                            return Err(SendError::SystemShutdown);
                        }
                        let space_notified = guard.notified();
                        tokio::pin!(space_notified);
                        space_notified.as_mut().enable();
                        std::sync::atomic::fence(Ordering::SeqCst);

                        let b = pending.take().expect("pending frame present");
                        match self.send_business_frame_or_return(priority, b, None) {
                            Ok(()) => {
                                guard.mark_succeeded();
                                return Ok(());
                            }
                            Err((SendError::WriteQueueFull, returned)) => {
                                pending = Some(returned);
                            }
                            Err((err, _)) => return Err(self.refine_closed_error(err)),
                        }

                        let still_connecting = matches!(
                            self.state.lock().unwrap_or_else(|p| p.into_inner()).conn,
                            ProxyConnState::Connecting { .. }
                        );
                        if !still_connecting {
                            // Proxy transitioned to `Ready` or `Closed`; re-enter
                            // outer loop to bind to the new connection's space slot.
                            break;
                        }
                        guard.forward_unused_credit();

                        if let Some(ref mut dl) = deadline {
                            if dl.is_expired() {
                                return Err(SendError::WriteQueueFull);
                            }
                            let got_space = dl.wait_or_space(space_notified).await;
                            if !got_space {
                                let b = pending.take().expect("pending frame present");
                                return match self.send_business_frame_or_return(priority, b, None) {
                                    Ok(()) => {
                                        guard.mark_succeeded();
                                        Ok(())
                                    }
                                    Err((err, _)) => Err(self.refine_closed_error(err)),
                                };
                            }
                        } else {
                            space_notified.await;
                        }
                    }
                }
            }
        }
    }

    /// Blocking backpressured send for an already-encoded remote business frame.
    ///
    /// Holds each target's [`BlockingSpaceGuard`] and optional custom-clock
    /// timer **outside** the retry loop to prevent wakeup storms and timer leaks.
    fn send_encoded_frame_blocking_timeout(
        &self,
        priority: Priority,
        mut frame: OutboundFrame,
        caller_system: &ActorSystem,
        timeout: std::time::Duration,
    ) -> Result<(), SendError> {
        if caller_system.is_fully_shutdown() || self.system.is_fully_shutdown() {
            return Err(SendError::SystemShutdown);
        }
        frame = match self.send_business_frame_or_return(priority, frame, None) {
            Ok(()) => return Ok(()),
            Err((SendError::WriteQueueFull, f)) => f,
            Err((err, _)) => return Err(self.refine_closed_error(err)),
        };
        if timeout.is_zero() {
            return Err(SendError::WriteQueueFull);
        }

        let clock = caller_system.clock();
        let uses_custom_clock = caller_system.uses_custom_clock();
        // `None` when `now + timeout` overflows (e.g. `Duration::MAX`) -> unbounded wait!
        let deadline = clock.now().checked_add(timeout);
        let mut pending = Some(frame);

        loop {
            if caller_system.is_fully_shutdown() || self.system.is_fully_shutdown() {
                return Err(SendError::SystemShutdown);
            }
            enum WaitTarget {
                Ready(Arc<ConnectionHandle>),
                Routed,
                Connecting,
                Closed(SendError),
            }
            let target = {
                let st = self.state.lock().unwrap_or_else(|p| p.into_inner());
                match &st.conn {
                    ProxyConnState::Ready(conn) => WaitTarget::Ready(Arc::clone(conn)),
                    ProxyConnState::Routed => WaitTarget::Routed,
                    ProxyConnState::Connecting { .. } => WaitTarget::Connecting,
                    ProxyConnState::Closed(reason) => {
                        WaitTarget::Closed(closed_reason_to_send_error(reason))
                    }
                }
            };

            match target {
                WaitTarget::Closed(err) => return Err(err),
                WaitTarget::Routed => {
                    let Some(relay_conn) = self
                        .system
                        .remote_manager()
                        .get_routed_next_hop_connection(&self.system, self.addr.node_id)
                    else {
                        return Err(self.refine_closed_error(SendError::NoRouteToReceivingNode));
                    };
                    let routed_len = pending
                        .as_ref()
                        .map_or(0, OutboundFrame::len)
                        .saturating_add(ROUTED_ENVELOPE_HEADER_LEN);
                    let max_routed_frame = self
                        .system
                        .config()
                        .max_frame_size
                        .min(crate::constants::HARD_MAX_FRAME_SIZE);
                    if routed_len > relay_conn.max_bytes() || routed_len > max_routed_frame {
                        return Err(SendError::WriteQueueFull);
                    }
                    let mut guard = relay_conn
                        .write_space_slot()
                        .enter_blocking_bytes(routed_len);
                    let expired = if uses_custom_clock {
                        deadline.map(|dl| {
                            let flag = Arc::new(AtomicBool::new(false));
                            let flag_cb = Arc::clone(&flag);
                            let weak_sig = guard.weak_signal();
                            let sched = clock.schedule(
                                dl,
                                Box::new(move || {
                                    flag_cb.store(true, Ordering::Release);
                                    if let Some(sig) = weak_sig.upgrade() {
                                        sig.wake_blocking_all();
                                    }
                                }),
                            );
                            (flag, CancelOnDrop::new(Some(sched)))
                        })
                    } else {
                        None
                    };
                    loop {
                        if caller_system.is_fully_shutdown() || self.system.is_fully_shutdown() {
                            return Err(SendError::SystemShutdown);
                        }
                        let observed_gen = guard.snapshot_gen();
                        std::sync::atomic::fence(Ordering::SeqCst);

                        let b = pending.take().expect("pending frame present");
                        match self.send_business_frame_or_return(priority, b, None) {
                            Ok(()) => {
                                guard.mark_succeeded();
                                return Ok(());
                            }
                            Err((SendError::WriteQueueFull, returned)) => {
                                pending = Some(returned);
                                if self
                                    .ready_conn
                                    .read()
                                    .unwrap_or_else(|p| p.into_inner())
                                    .is_some()
                                    || relay_conn.is_writes_disabled()
                                    || self
                                        .system
                                        .remote_manager()
                                        .get_routed_next_hop_connection(
                                            &self.system,
                                            self.addr.node_id,
                                        )
                                        .is_none_or(|cur| {
                                            cur.attempt_id() != relay_conn.attempt_id()
                                        })
                                {
                                    break;
                                }
                            }
                            Err((err, _)) => return Err(self.refine_closed_error(err)),
                        }

                        if let Some(dl) = deadline {
                            if let Some((ref flag, _)) = expired {
                                if flag.load(Ordering::Acquire) || clock.now() >= dl {
                                    return Err(SendError::WriteQueueFull);
                                }
                                let _ = guard.wait_changed(
                                    observed_gen,
                                    Some(std::time::Duration::from_millis(50)),
                                );
                            } else {
                                let cur_now = clock.now();
                                if cur_now >= dl {
                                    return Err(SendError::WriteQueueFull);
                                }
                                let rem = dl.saturating_duration_since(cur_now);
                                if !guard.wait_changed(observed_gen, Some(rem)) {
                                    let b = pending.take().expect("pending frame present");
                                    return match self
                                        .send_business_frame_or_return(priority, b, None)
                                    {
                                        Ok(()) => {
                                            guard.mark_succeeded();
                                            Ok(())
                                        }
                                        Err((err, _)) => Err(self.refine_closed_error(err)),
                                    };
                                }
                            }
                        } else {
                            let _ = guard.wait_changed(
                                observed_gen,
                                Some(std::time::Duration::from_millis(50)),
                            );
                        }
                    }
                }
                WaitTarget::Ready(conn) => {
                    let frame_len = pending.as_ref().map_or(0, OutboundFrame::len);
                    if frame_len > conn.max_bytes() {
                        return Err(SendError::WriteQueueFull);
                    }
                    let mut guard = conn.write_space_slot().enter_blocking_bytes(frame_len);
                    let expired = if uses_custom_clock {
                        deadline.map(|dl| {
                            let flag = Arc::new(AtomicBool::new(false));
                            let flag_cb = Arc::clone(&flag);
                            let weak_sig = guard.weak_signal();
                            let sched = clock.schedule(
                                dl,
                                Box::new(move || {
                                    flag_cb.store(true, Ordering::Release);
                                    if let Some(sig) = weak_sig.upgrade() {
                                        sig.wake_blocking_all();
                                    }
                                }),
                            );
                            (flag, CancelOnDrop::new(Some(sched)))
                        })
                    } else {
                        None
                    };

                    loop {
                        if caller_system.is_fully_shutdown() || self.system.is_fully_shutdown() {
                            return Err(SendError::SystemShutdown);
                        }
                        let observed_gen = guard.snapshot_gen();
                        std::sync::atomic::fence(Ordering::SeqCst);

                        let b = pending.take().expect("pending frame present");
                        match conn.try_send_business_frame_or_return(b, priority) {
                            Ok(()) => {
                                guard.mark_succeeded();
                                return Ok(());
                            }
                            Err((SendError::WriteQueueFull, returned)) => {
                                pending = Some(returned);
                            }
                            Err((err, returned)) => {
                                if let Some(reason) = self.closed_reason() {
                                    return Err(closed_reason_to_send_error(&reason));
                                }
                                let switched = {
                                    let st = self.state.lock().unwrap_or_else(|p| p.into_inner());
                                    matches!(
                                        &st.conn,
                                        ProxyConnState::Ready(cur)
                                            if cur.attempt_id() != conn.attempt_id()
                                                && cur.peer_nonce() == conn.peer_nonce()
                                    )
                                };
                                if switched {
                                    pending = Some(returned);
                                    break;
                                }
                                return Err(err);
                            }
                        }

                        if let Some(dl) = deadline {
                            if let Some((ref flag, _)) = expired {
                                if flag.load(Ordering::Acquire) || clock.now() >= dl {
                                    return Err(SendError::WriteQueueFull);
                                }
                                let _ = guard.wait_changed(
                                    observed_gen,
                                    Some(std::time::Duration::from_millis(50)),
                                );
                            } else {
                                let cur_now = clock.now();
                                if cur_now >= dl {
                                    return Err(SendError::WriteQueueFull);
                                }
                                let rem = dl.saturating_duration_since(cur_now);
                                if !guard.wait_changed(observed_gen, Some(rem)) {
                                    let b = pending.take().expect("pending frame present");
                                    // Use the unified proxy send path so a dedup-promoted
                                    // connection can still deliver on the final retry (`G17-BUG-08`).
                                    return match self
                                        .send_business_frame_or_return(priority, b, None)
                                    {
                                        Ok(()) => {
                                            guard.mark_succeeded();
                                            Ok(())
                                        }
                                        Err((err, _)) => Err(self.refine_closed_error(err)),
                                    };
                                }
                            }
                        } else {
                            let _ = guard.wait_changed(
                                observed_gen,
                                Some(std::time::Duration::from_millis(50)),
                            );
                        }
                    }
                }
                WaitTarget::Connecting => {
                    let frame_len = pending.as_ref().map_or(0, OutboundFrame::len);
                    if frame_len > self.system.config().max_write_queue_bytes {
                        return Err(SendError::WriteQueueFull);
                    }
                    let space_slot = self
                        .system
                        .remote_manager()
                        .proxy_registry()
                        .connecting_space_slot(self.addr.node_id);
                    let mut guard = space_slot.enter_blocking_bytes(frame_len);
                    let expired = if uses_custom_clock {
                        deadline.map(|dl| {
                            let flag = Arc::new(AtomicBool::new(false));
                            let flag_cb = Arc::clone(&flag);
                            let weak_sig = guard.weak_signal();
                            let sched = clock.schedule(
                                dl,
                                Box::new(move || {
                                    flag_cb.store(true, Ordering::Release);
                                    if let Some(sig) = weak_sig.upgrade() {
                                        sig.wake_blocking_all();
                                    }
                                }),
                            );
                            (flag, CancelOnDrop::new(Some(sched)))
                        })
                    } else {
                        None
                    };

                    loop {
                        if caller_system.is_fully_shutdown() || self.system.is_fully_shutdown() {
                            return Err(SendError::SystemShutdown);
                        }
                        let observed_gen = guard.snapshot_gen();
                        std::sync::atomic::fence(Ordering::SeqCst);

                        let b = pending.take().expect("pending frame present");
                        match self.send_business_frame_or_return(priority, b, None) {
                            Ok(()) => {
                                guard.mark_succeeded();
                                return Ok(());
                            }
                            Err((SendError::WriteQueueFull, returned)) => {
                                pending = Some(returned);
                            }
                            Err((err, _)) => return Err(self.refine_closed_error(err)),
                        }

                        let still_connecting = matches!(
                            self.state.lock().unwrap_or_else(|p| p.into_inner()).conn,
                            ProxyConnState::Connecting { .. }
                        );
                        if !still_connecting {
                            break;
                        }

                        if let Some(dl) = deadline {
                            if let Some((ref flag, _)) = expired {
                                if flag.load(Ordering::Acquire) || clock.now() >= dl {
                                    return Err(SendError::WriteQueueFull);
                                }
                                let _ = guard.wait_changed(
                                    observed_gen,
                                    Some(std::time::Duration::from_millis(50)),
                                );
                            } else {
                                let cur_now = clock.now();
                                if cur_now >= dl {
                                    return Err(SendError::WriteQueueFull);
                                }
                                let rem = dl.saturating_duration_since(cur_now);
                                if !guard.wait_changed(observed_gen, Some(rem)) {
                                    let b = pending.take().expect("pending frame present");
                                    return match self
                                        .send_business_frame_or_return(priority, b, None)
                                    {
                                        Ok(()) => {
                                            guard.mark_succeeded();
                                            Ok(())
                                        }
                                        Err((err, _)) => Err(self.refine_closed_error(err)),
                                    };
                                }
                            }
                        } else {
                            let _ = guard.wait_changed(
                                observed_gen,
                                Some(std::time::Duration::from_millis(50)),
                            );
                        }
                    }
                }
            }
        }
    }

    /// Sends a pre-encoded one-way variant body (`variant_id` + `payload_bytes`)
    /// Enqueues a pre-encoded one-way payload body onto this proxy without
    /// re-serializing the message payload (used by `Multicaster` single-encode
    /// remote broadcast fan-out).
    ///
    /// Preserves exact [`RemoteEncodeError::Codec`] vs [`RemoteEncodeError::Send`]
    /// so `FrameTooLarge` (including `+23 B` multi-hop `Routed` frames) is
    /// reported under `encode_failed` rather than `mailbox_full` or evicting
    /// healthy subscribers (`G4`, `GP3`).
    pub(crate) fn send_preencoded_one_way(
        &self,
        sender: Option<ActorAddr>,
        origin: MessageOrigin,
        priority: Priority,
        variant_id: VariantId,
        payload_bytes: &Bytes,
    ) -> Result<(), RemoteEncodeError> {
        if self.system.is_fully_shutdown() {
            return Err(RemoteEncodeError::Send(SendError::SystemShutdown));
        }
        if self.closed_fast.load(Ordering::Acquire) {
            let reason = self
                .closed_reason()
                .unwrap_or(ExitReason::RemoteLinkUnreachable);
            return Err(RemoteEncodeError::Send(closed_reason_to_send_error(
                &reason,
            )));
        }
        let sender_actor = sender.map(|a| a.actor_id);
        let sender_node =
            sender.and_then(|a| (a.node_id != self.system.node_id()).then_some(a.node_id));
        let broadcaster = origin.broadcaster();
        let has_sn = sender_actor.is_some() && sender_node.is_some();
        let exact_hdr_len = crate::remote::frame::FRAME_HEADER_LEN
            + if has_sn { 46 } else { 38 }
            + if broadcaster.is_some() { 16 } else { 0 };
        let use_segmented = payload_bytes.len() >= SEGMENTED_BROADCAST_THRESHOLD;

        // `S3P-10` zero-copy segmented broadcast fast path for `>= 1 KiB` payloads
        // on steady-state direct `Ready` connections.
        if use_segmented {
            let guard = self.ready_conn.read().unwrap_or_else(|p| p.into_inner());
            if let Some(ref conn) = *guard {
                let mut enc = EncodeCtx::new(&self.system);
                let header = WireFrame::encode_one_way_segmented_header(
                    &mut enc,
                    sender_actor,
                    sender_node,
                    self.addr.actor_id,
                    self.export_gen,
                    self.protocol_id,
                    self.protocol_version,
                    self.codec_id,
                    priority,
                    broadcaster,
                    variant_id,
                    payload_bytes.len(),
                )
                .map_err(RemoteEncodeError::Codec)?;
                let seg = OutboundFrame::Segmented {
                    header,
                    payload: payload_bytes.clone(),
                };
                return match conn.try_send_business_frame_or_return(seg, priority) {
                    Ok(()) => Ok(()),
                    Err((SendError::ProxyUnreachable, returned)) if conn.is_writes_retired() => {
                        let expected_nonce = conn.peer_nonce();
                        let old_attempt = conn.attempt_id();
                        drop(guard);
                        let next_guard = self.ready_conn.read().unwrap_or_else(|p| p.into_inner());
                        if let Some(ref cur) = *next_guard
                            && cur.attempt_id() != old_attempt
                            && cur.peer_nonce() == expected_nonce
                        {
                            return cur
                                .try_send_business_frame_or_return(returned, priority)
                                .map_err(|(e, _)| RemoteEncodeError::Send(e));
                        }
                        drop(next_guard);
                        if let Some(cur) = self
                            .system
                            .remote_manager()
                            .get_connection_for_nonce(self.addr.node_id, expected_nonce)
                            && cur.attempt_id() != old_attempt
                            && !cur.is_writes_retired()
                        {
                            return cur
                                .try_send_business_frame_or_return(returned, priority)
                                .map_err(|(e, _)| RemoteEncodeError::Send(e));
                        }
                        Err(RemoteEncodeError::Send(SendError::ProxyUnreachable))
                    }
                    Err((err, _)) => Err(RemoteEncodeError::Send(err)),
                };
            }
        }

        // Single-allocation `Routed` fast path (`GP3`, `G4`) for ALL payload sizes:
        // avoids 3x header allocation on `>= 1 KiB`, avoids 1 MiB copy before failing
        // on missing route, and reports `+23 B` routed `FrameTooLarge` accurately as
        // `RemoteEncodeError::Codec` rather than `WriteQueueFull`.
        let is_routed = self
            .ready_conn
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .is_none()
            && matches!(
                self.state.lock().unwrap_or_else(|p| p.into_inner()).conn,
                ProxyConnState::Routed
            );
        if is_routed {
            if !self.system.config().allow_indirect_routing {
                return Err(RemoteEncodeError::Send(SendError::NoRouteToReceivingNode));
            }
            // Prefer a live direct connection if one came up before promotion.
            if let Some(direct_conn) = self
                .system
                .remote_manager()
                .get_connection(self.addr.node_id)
                && !direct_conn.is_closed()
            {
                let mut enc = EncodeCtx::new(&self.system);
                let frame = if use_segmented {
                    let header = WireFrame::encode_one_way_segmented_header(
                        &mut enc,
                        sender_actor,
                        sender_node,
                        self.addr.actor_id,
                        self.export_gen,
                        self.protocol_id,
                        self.protocol_version,
                        self.codec_id,
                        priority,
                        broadcaster,
                        variant_id,
                        payload_bytes.len(),
                    )
                    .map_err(RemoteEncodeError::Codec)?;
                    OutboundFrame::Segmented {
                        header,
                        payload: payload_bytes.clone(),
                    }
                } else {
                    let mut wire_buf = BytesMut::with_capacity(exact_hdr_len + payload_bytes.len());
                    WireFrame::encode_one_way_in_place(
                        &mut wire_buf,
                        &mut enc,
                        sender_actor,
                        sender_node,
                        self.addr.actor_id,
                        self.export_gen,
                        self.protocol_id,
                        self.protocol_version,
                        self.codec_id,
                        priority,
                        broadcaster,
                        |dst, _ctx| {
                            dst.extend_from_slice(payload_bytes);
                            Ok(variant_id)
                        },
                    )
                    .map_err(RemoteEncodeError::Codec)?;
                    OutboundFrame::Contiguous(wire_buf.freeze())
                };
                return match direct_conn.try_send_business_frame_or_return(frame, priority) {
                    Ok(()) => Ok(()),
                    Err((SendError::ProxyUnreachable, returned))
                        if direct_conn.is_writes_retired() =>
                    {
                        if let Some(next) = self.system.remote_manager().get_connection_for_nonce(
                            direct_conn.peer_node_id(),
                            direct_conn.peer_nonce(),
                        ) && next.attempt_id() != direct_conn.attempt_id()
                            && !next.is_writes_retired()
                        {
                            next.try_send_business_frame_or_return(returned, priority)
                                .map_err(|(e, _)| RemoteEncodeError::Send(e))
                        } else {
                            Err(RemoteEncodeError::Send(SendError::ProxyUnreachable))
                        }
                    }
                    Err((e, _)) => Err(RemoteEncodeError::Send(e)),
                };
            }

            let Some(relay_conn) = self
                .system
                .remote_manager()
                .get_routed_next_hop_connection(&self.system, self.addr.node_id)
            else {
                return Err(RemoteEncodeError::Send(SendError::NoRouteToReceivingNode));
            };
            let mut enc = EncodeCtx::new(&self.system);
            let frame = if use_segmented {
                let header = WireFrame::encode_routed_one_way_preencoded(
                    &mut enc,
                    self.system.node_id(),
                    self.addr.node_id,
                    self.system.config().max_route_hops,
                    sender_actor,
                    sender_node,
                    self.addr.actor_id,
                    self.export_gen,
                    self.protocol_id,
                    self.protocol_version,
                    self.codec_id,
                    priority,
                    broadcaster,
                    variant_id,
                    payload_bytes.len(),
                    None,
                )
                .map_err(RemoteEncodeError::Codec)?;
                OutboundFrame::Segmented {
                    header,
                    payload: payload_bytes.clone(),
                }
            } else {
                let bytes = WireFrame::encode_routed_one_way_preencoded(
                    &mut enc,
                    self.system.node_id(),
                    self.addr.node_id,
                    self.system.config().max_route_hops,
                    sender_actor,
                    sender_node,
                    self.addr.actor_id,
                    self.export_gen,
                    self.protocol_id,
                    self.protocol_version,
                    self.codec_id,
                    priority,
                    broadcaster,
                    variant_id,
                    payload_bytes.len(),
                    Some(payload_bytes.as_ref()),
                )
                .map_err(RemoteEncodeError::Codec)?;
                OutboundFrame::Contiguous(bytes)
            };
            return match relay_conn.try_send_business_frame_or_return(frame, priority) {
                Ok(()) => Ok(()),
                Err((SendError::ProxyUnreachable, returned)) if relay_conn.is_writes_retired() => {
                    if let Some(replacement) =
                        self.system.remote_manager().get_connection_for_nonce(
                            relay_conn.peer_node_id(),
                            relay_conn.peer_nonce(),
                        )
                        && replacement.attempt_id() != relay_conn.attempt_id()
                        && !replacement.is_writes_retired()
                    {
                        replacement
                            .try_send_business_frame_or_return(returned, priority)
                            .map_err(|(e, _)| RemoteEncodeError::Send(e))
                    } else {
                        Err(RemoteEncodeError::Send(SendError::ProxyUnreachable))
                    }
                }
                Err((e, _)) => Err(RemoteEncodeError::Send(e)),
            };
        }

        // Exact-sized contiguous frame for `< 1 KiB` Ready or `Connecting` proxies (`GP3`).
        let mut wire_buf = BytesMut::with_capacity(exact_hdr_len + payload_bytes.len());
        let mut enc = EncodeCtx::new(&self.system);
        WireFrame::encode_one_way_in_place(
            &mut wire_buf,
            &mut enc,
            sender_actor,
            sender_node,
            self.addr.actor_id,
            self.export_gen,
            self.protocol_id,
            self.protocol_version,
            self.codec_id,
            priority,
            broadcaster,
            |dst, _ctx| {
                dst.extend_from_slice(payload_bytes);
                Ok(variant_id)
            },
        )
        .map_err(RemoteEncodeError::Codec)?;
        self.send_business_frame(priority, OutboundFrame::Contiguous(wire_buf.freeze()), None)
            .map_err(RemoteEncodeError::Send)
    }

    #[inline]
    fn refine_closed_error(&self, fallback: SendError) -> SendError {
        if let Some(reason) = self.closed_reason() {
            closed_reason_to_send_error(&reason)
        } else {
            fallback
        }
    }

    /// Sends a control frame targeting this remote exported actor (`KillActor`,
    /// `LinkEstablish`, `LinkExited`, etc.) on the unbounded control fast lane.
    ///
    /// Returns `true` if the frame was dispatched or buffered onto this proxy,
    /// or `false` if the proxy is already permanently `Closed`.
    pub(crate) fn send_control_frame(&self, frame: WireFrame) -> bool {
        {
            let guard = self.ready_conn.read().unwrap_or_else(|p| p.into_inner());
            if let Some(ref conn) = *guard {
                if conn.send_control_frame(&frame).is_ok() {
                    return true;
                }
                let retired = conn.is_writes_retired();
                let expected_nonce = conn.peer_nonce();
                drop(guard);
                if retired {
                    let _ = self
                        .system
                        .remote_manager()
                        .send_control_frame_to_peer_nonce(
                            self.addr.node_id,
                            expected_nonce,
                            &frame,
                        );
                }
                return true;
            }
        }
        let ready_conn = {
            let mut st = self.state.lock().unwrap_or_else(|p| p.into_inner());
            match &mut st.conn {
                ProxyConnState::Ready(conn) => Some(Arc::clone(conn)),
                ProxyConnState::Routed => {
                    drop(st);
                    let _ = self.system.remote_manager().send_control_frame_or_routed(
                        &self.system,
                        self.addr.node_id,
                        None,
                        &frame,
                    );
                    return true;
                }
                ProxyConnState::Connecting {
                    pending_controls, ..
                } => {
                    pending_controls.push(frame);
                    return true;
                }
                ProxyConnState::Closed(_) => return false,
            }
        };
        if let Some(conn) = ready_conn
            && conn.send_control_frame(&frame).is_err()
            && conn.is_writes_retired()
        {
            let _ = self
                .system
                .remote_manager()
                .send_control_frame_to_peer_nonce(self.addr.node_id, conn.peer_nonce(), &frame);
        }
        true
    }

    /// Sends an idempotent remote `KillActor` control frame for this exported actor.
    pub(crate) fn kill(&self) {
        let _ = self.send_control_frame(WireFrame::KillActor {
            target_exported: self.addr.actor_id,
            export_gen: self.export_gen,
        });
    }

    /// Installs a one-way `monitor` from a local actor (`EventActor` or
    /// `BlockingActor`) onto this remote proxy.
    ///
    /// Pre-registers a weak proxy handle on `watcher` BEFORE inserting into
    /// `pcb.state.monitors`, followed by a post-insert liveness re-check on
    /// `watcher` so concurrent `demonitor`, watcher exit, or `ProxyDown` can
    /// never leak a stale monitor entry or double-deliver `Down` (`V02-H15`,
    /// zero per-monitor `Arc`/`Box` allocations via `WL-P2`).
    pub(crate) fn install_monitor_from_actor(
        self: &Arc<Self>,
        watcher: &LocalWeakHeader,
        monitor_id: MonitorId,
        priority: Priority,
    ) {
        if !watcher.try_register_remote_monitor(monitor_id, Arc::downgrade(self)) {
            return;
        }

        let (already_closed, deferred, replaced) = {
            let mut st = self.state.lock().unwrap_or_else(|p| p.into_inner());
            if let ProxyConnState::Closed(ref reason) = st.conn {
                (Some(reason.clone()), None, None)
            } else {
                let replaced = st.monitors.insert(
                    monitor_id,
                    ProxyMonitorEntry::Actor {
                        watcher: watcher.clone(),
                        priority,
                    },
                );
                let deferred = self.ensure_watch_sent_locked(&mut st);
                (None, deferred, replaced)
            }
        };
        drop(replaced);
        self.dispatch_deferred_control(deferred);

        if let Some(reason) = already_closed {
            if watcher.unregister_remote_monitor(monitor_id) {
                watcher.push_ordered_down(
                    Down {
                        source: self.addr,
                        reason,
                        monitor_id,
                    },
                    priority,
                );
            }
            return;
        }

        // Step 3 re-check: if `demonitor` or watcher termination fired before
        // we inserted into `st.monitors`, remove the entry now and trigger GC.
        if !watcher.is_remote_monitor_registered(monitor_id) {
            self.remove_monitor_entry(monitor_id);
        }
    }

    /// Installs a callback-based `monitor` from `AsyncClient` or `ScopedActor`.
    pub(crate) fn install_monitor_callback(
        &self,
        monitor_id: MonitorId,
        priority: Priority,
        cb: ProxyDownCallback,
    ) {
        let (already_closed, deferred, replaced) = {
            let mut st = self.state.lock().unwrap_or_else(|p| p.into_inner());
            if let ProxyConnState::Closed(ref reason) = st.conn {
                (Some((reason.clone(), cb)), None, None)
            } else {
                let replaced = st
                    .monitors
                    .insert(monitor_id, ProxyMonitorEntry::Callback { priority, cb });
                let deferred = self.ensure_watch_sent_locked(&mut st);
                (None, deferred, replaced)
            }
        };
        // Drop any replaced callback strictly outside `self.state` (`V02-L20`).
        drop(replaced);
        self.dispatch_deferred_control(deferred);

        if let Some((reason, cb)) = already_closed {
            cb(
                Down {
                    source: self.addr,
                    reason,
                    monitor_id,
                },
                priority,
            );
        }
    }

    /// Removes a monitor subscription and triggers `ProxyUnwatch` + registry GC
    /// if no local `ActorRef`, monitor, or link remains.
    ///
    /// Returns `true` if `monitor_id` was removed prior to proxy termination
    /// (guaranteeing no `Down` will ever be delivered for it), or `false` if
    /// termination already drained `st.monitors` (`R2-BUG-05`).
    pub(crate) fn remove_monitor_entry(&self, monitor_id: MonitorId) -> bool {
        let removed = {
            let mut st = self.state.lock().unwrap_or_else(|p| p.into_inner());
            st.monitors.remove(&monitor_id)
        };
        let removed = removed.is_some();
        if removed {
            self.maybe_unwatch_and_gc();
        }
        removed
    }

    /// Attaches a one-shot termination callback (fires immediately outside lock
    /// and returns [`AttachmentId::NONE`] if already closed).
    pub(crate) fn attach_on_terminate<F>(&self, callback: F) -> AttachmentId
    where
        F: FnOnce(&ExitReason) + Send + 'static,
    {
        let already_closed = {
            let mut st = self.state.lock().unwrap_or_else(|p| p.into_inner());
            if let ProxyConnState::Closed(ref reason) = st.conn {
                Some(reason.clone())
            } else {
                let id = AttachmentId::next();
                st.on_terminate.push((id, Box::new(callback)));
                return id;
            }
        };
        if let Some(reason) = already_closed {
            callback(&reason);
        }
        AttachmentId::NONE
    }

    /// Revokes a previously attached termination callback by [`AttachmentId`],
    /// dropping the detached closure strictly outside `self.state`.
    pub(crate) fn detach_on_terminate(&self, id: AttachmentId) -> bool {
        if id.is_none() {
            return false;
        }
        let removed = {
            let mut st = self.state.lock().unwrap_or_else(|p| p.into_inner());
            st.on_terminate
                .iter()
                .position(|(existing, _)| *existing == id)
                .map(|pos| st.on_terminate.swap_remove(pos))
        };
        if let Some((_, cb)) = removed {
            drop(cb);
            true
        } else {
            false
        }
    }

    /// Returns the number of live `on_terminate` callbacks currently attached.
    #[cfg(test)]
    #[allow(dead_code)]
    pub(crate) fn on_terminate_len(&self) -> usize {
        self.state
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .on_terminate
            .len()
    }

    /// Permanently terminates this proxy with `reason`, removing it from
    /// `ProxyRegistry`, bouncing any queued pre-connect requests, and fanning
    /// out ordered `Down` and termination callbacks strictly outside locks.
    pub(crate) fn terminate(&self, reason: ExitReason) {
        let (monitors, links, callbacks, released_connecting, bounced_requests) = {
            let mut st = self.state.lock().unwrap_or_else(|p| p.into_inner());
            if matches!(st.conn, ProxyConnState::Closed(_)) {
                return;
            }
            self.closed_fast.store(true, Ordering::Release);
            self.set_ready_conn(None);
            let old = std::mem::replace(&mut st.conn, ProxyConnState::Closed(reason.clone()));
            let mut bounced = Vec::new();
            let released = if let ProxyConnState::Connecting {
                queued,
                queued_bytes,
                ..
            } = old
            {
                let count = queued.len();
                let req_err = closed_reason_to_send_error(&reason).into_request_error();
                for item in queued {
                    if let Some((src_actor, msg_id)) = item.request_meta {
                        bounced.push((src_actor, msg_id, item.priority, req_err.clone()));
                    }
                }
                Some((count, queued_bytes))
            } else {
                None
            };
            (
                std::mem::take(&mut st.monitors),
                std::mem::take(&mut st.links),
                std::mem::take(&mut st.on_terminate),
                released,
                bounced,
            )
        };

        if let Some((frames, bytes)) = released_connecting {
            self.system
                .remote_manager()
                .proxy_registry()
                .release_connecting_quota(self.addr.node_id, frames, bytes);
        }
        self.system
            .remote_manager()
            .proxy_registry()
            .notify_connecting_space(self.addr.node_id);

        // Bounce any queued pre-connect `Request` frames strictly outside `pcb.state`.
        for (src_actor, msg_id, prio, req_err) in bounced_requests {
            if let Some(dest) = src_actor {
                if dest == self.system.remote_manager().delegate_relay_id() {
                    self.system
                        .remote_manager()
                        .fail_delegate_relay_one(msg_id, req_err);
                } else {
                    let _ = self.system.endpoint_dir().deliver_response(
                        dest,
                        crate::mailbox::ResponseEnvelope::new(msg_id, None, prio, Err(req_err)),
                    );
                }
            }
        }

        // Remove from ProxyRegistry (only if still the active generation).
        self.system
            .remote_manager()
            .proxy_registry()
            .remove_if_gen(self.addr, self.proxy_gen);

        // Deliver `LinkedExit` exactly once for any remaining local actors linked
        // to this proxy (e.g., `ActorUnpublished`, `ProxyDown`, lazy-connect failure).
        if !links.is_empty() {
            self.system
                .remote_manager()
                .link_sessions()
                .on_proxy_terminated(self.addr, &links, &reason);
        }

        for (monitor_id, entry) in monitors {
            let down = Down {
                source: self.addr,
                reason: reason.clone(),
                monitor_id,
            };
            match entry {
                ProxyMonitorEntry::Actor { watcher, priority } => {
                    watcher.push_ordered_down(down, priority);
                }
                ProxyMonitorEntry::Callback { priority, cb } => {
                    if std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || {
                        cb(down, priority);
                    }))
                    .is_err()
                    {
                        log::error!(
                            "remote proxy monitor callback panicked during termination of {}",
                            self.addr
                        );
                    }
                }
            }
        }

        for (_id, cb) in callbacks {
            if std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| cb(&reason))).is_err() {
                log::error!(
                    "remote proxy on_terminate callback panicked during termination of {}",
                    self.addr
                );
            }
        }
    }

    /// Checks the zero-residue `ProxyUnwatch` invariant (SPEC §10.2 / Q76):
    /// when `strong_refs == 0 && monitors.is_empty() && links.is_empty()`, sends
    /// `ProxyUnwatch` once and evicts this proxy from `ProxyRegistry`.
    ///
    /// Acquires locks strictly in canonical order (`proxies -> pcb.state`) and
    /// pushes `ProxyUnwatch` onto the lock-free control queue BEFORE releasing
    /// `proxies`, making `ProxyUnwatch` / `ProxyWatch` wire inversion impossible.
    ///
    /// A `Connecting` proxy with buffered pre-connect business frames or pending
    /// controls (`KillActor`, etc.) stays resident until `promote_connecting_for_peer`
    /// flushes them (and then re-runs `maybe_unwatch_and_gc`) or `fail_connecting_for_peer`
    /// terminates it cleanly, preventing fire-and-forget tells/requests from being
    /// silently dropped when the caller drops its `ActorRef` before handshake finishes.
    fn maybe_unwatch_and_gc(&self) {
        let registry = self.system.remote_manager().proxy_registry();
        let (released_connecting, callbacks, deferred_unwatch) = {
            let mut map = registry.proxies.lock().unwrap_or_else(|p| p.into_inner());
            let mut st = self.state.lock().unwrap_or_else(|p| p.into_inner());
            if self.strong_refs.load(Ordering::Acquire) > 0
                || !st.monitors.is_empty()
                || !st.links.is_empty()
            {
                return;
            }
            let mut released: Option<(usize, usize)> = None;
            let mut cbs: Vec<(AttachmentId, ProxyTerminateFn)> = Vec::new();
            let mut deferred_unwatch: Option<(Option<InstanceNonce>, WireFrame)> = None;
            match &st.conn {
                ProxyConnState::Ready(conn) => {
                    let conn = Arc::clone(conn);
                    if st.watch_sent && !st.unwatch_sent {
                        st.unwatch_sent = true;
                        let frame = WireFrame::ProxyUnwatch {
                            target: self.addr.actor_id,
                            export_gen: self.export_gen,
                        };
                        if conn.send_control_frame(&frame).is_err() && conn.is_writes_retired() {
                            deferred_unwatch = Some((Some(conn.peer_nonce()), frame));
                        }
                    } else {
                        st.unwatch_sent = true;
                    }
                    // Seal evicted `Ready` proxy so surviving `WeakActorRef`s
                    // drop `Arc<ConnectionHandle>` immediately and any attached
                    // `on_terminate` callbacks fire instead of leaking forever.
                    self.closed_fast.store(true, Ordering::Release);
                    self.set_ready_conn(None);
                    st.conn = ProxyConnState::Closed(ExitReason::Unreachable);
                    cbs = std::mem::take(&mut st.on_terminate);
                }
                ProxyConnState::Routed => {
                    if st.watch_sent && !st.unwatch_sent {
                        st.unwatch_sent = true;
                        deferred_unwatch = Some((
                            None,
                            WireFrame::ProxyUnwatch {
                                target: self.addr.actor_id,
                                export_gen: self.export_gen,
                            },
                        ));
                    } else {
                        st.unwatch_sent = true;
                    }
                    self.closed_fast.store(true, Ordering::Release);
                    self.set_ready_conn(None);
                    st.conn = ProxyConnState::Closed(ExitReason::Unreachable);
                    cbs = std::mem::take(&mut st.on_terminate);
                }
                ProxyConnState::Connecting {
                    queued,
                    pending_controls,
                    ..
                } => {
                    if !queued.is_empty() || !pending_controls.is_empty() {
                        // Keep resident until background dial promotes and flushes
                        // all accepted frames/controls, or fails and bounces them.
                        return;
                    }
                    // Seal empty evicted `Connecting` proxy so `WeakActorRef::upgrade()`
                    // can never resurrect a detached zombie proxy!
                    self.closed_fast.store(true, Ordering::Release);
                    self.set_ready_conn(None);
                    st.unwatch_sent = true;
                    let old = std::mem::replace(
                        &mut st.conn,
                        ProxyConnState::Closed(ExitReason::Unreachable),
                    );
                    cbs = std::mem::take(&mut st.on_terminate);
                    if let ProxyConnState::Connecting {
                        queued,
                        queued_bytes,
                        ..
                    } = old
                    {
                        released = Some((queued.len(), queued_bytes));
                    }
                }
                ProxyConnState::Closed(_) => {
                    st.unwatch_sent = true;
                }
            }
            if let Some(current) = map.get(&self.addr)
                && current.proxy_gen() == self.proxy_gen
            {
                map.remove(&self.addr);
            }
            if deferred_unwatch.is_some() {
                registry
                    .pending_deferred_unwatches
                    .fetch_add(1, Ordering::SeqCst);
            }
            (released, cbs, deferred_unwatch)
        };

        self.dispatch_deferred_control(deferred_unwatch);
        if let Some((frames, bytes)) = released_connecting {
            registry.release_connecting_quota(self.addr.node_id, frames, bytes);
        }
        for (_id, cb) in callbacks {
            if std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                cb(&ExitReason::Unreachable);
            }))
            .is_err()
            {
                log::error!(
                    "remote proxy on_terminate callback panicked during GC of {}",
                    self.addr
                );
            }
        }
    }
}

fn closed_reason_to_send_error(reason: &ExitReason) -> SendError {
    match reason {
        ExitReason::RemoteLinkUnreachable => SendError::ProxyUnreachable,
        ExitReason::Failed(err) if err.code == ErrorCode::ActorUnpublished => {
            SendError::ActorUnpublished
        }
        ExitReason::Failed(err) if err.code == ErrorCode::NoRouteToReceivingNode => {
            SendError::NoRouteToReceivingNode
        }
        ExitReason::UserShutdown => SendError::SystemShutdown,
        _ => SendError::ActorStopped,
    }
}

// ── Typed Strong & Weak Remote Proxy Handles ─────────────────────────────────

/// Strongly-typed RAII handle to a remote exported actor inside `ActorRef<P>`.
pub(crate) struct RemoteProxyRef<P: Protocol> {
    token: Arc<dyn ProxyToken>,
    encode_fn: ProtocolEncodeFn<P>,
}

/// Pre-encoded remote business frame ready for synchronous or backpressured enqueue.
type EncodedWireEnvelope = (
    Priority,
    OutboundFrame,
    Option<(Option<ActorId>, MessageId)>,
);

impl<P: Protocol> RemoteProxyRef<P> {
    /// Creates a handle taking ownership of ONE already-incremented strong ref
    /// on `pcb`.
    #[inline]
    pub(crate) fn from_owned_ref(
        pcb: Arc<ProxyControlBlock>,
        encode_fn: ProtocolEncodeFn<P>,
    ) -> Self {
        let token: Arc<dyn ProxyToken> = pcb;
        Self { token, encode_fn }
    }

    #[inline]
    pub(crate) fn addr(&self) -> ActorAddr {
        self.token.as_pcb().addr()
    }

    #[inline]
    pub(crate) fn is_closed(&self) -> bool {
        self.token.as_pcb().closed_fast.load(Ordering::Acquire)
    }

    #[inline]
    pub(crate) fn pcb(&self) -> Arc<ProxyControlBlock> {
        self.token.clone_pcb_arc()
    }

    #[inline]
    pub(crate) fn downgrade(&self) -> RemoteWeakProxyRef<P> {
        RemoteWeakProxyRef {
            anchor: Arc::clone(&self.token.as_pcb().weak_anchor),
            encode_fn: self.encode_fn,
        }
    }

    #[inline]
    pub(crate) fn kill(&self) {
        self.token.as_pcb().kill();
    }

    #[inline]
    pub(crate) fn owner_system(&self) -> ActorSystem {
        self.token.as_pcb().system().internal_view()
    }

    #[inline]
    pub(crate) fn attach_on_terminate<F>(&self, callback: F) -> AttachmentId
    where
        F: FnOnce(&ExitReason) + Send + 'static,
    {
        self.token.as_pcb().attach_on_terminate(callback)
    }

    #[inline]
    pub(crate) fn detach_on_terminate(&self, id: AttachmentId) -> bool {
        self.token.as_pcb().detach_on_terminate(id)
    }

    #[inline]
    pub(crate) fn downgrade_pcb(&self) -> std::sync::Weak<ProxyControlBlock> {
        Arc::downgrade(&self.token.clone_pcb_arc())
    }

    /// Encodes `envelope` directly into a single wire `OneWay` or `Request` frame
    /// buffer (zero intermediate body buffer / zero payload `memcpy`).
    #[inline]
    fn encode_envelope_to_wire(
        &self,
        envelope: &Envelope<P>,
    ) -> Result<EncodedWireEnvelope, SendError> {
        encode_envelope_for_pcb_exact(self.token.as_pcb(), self.encode_fn, envelope)
            .map_err(RemoteEncodeError::into_send_error)
    }

    /// Encodes `envelope` directly into a single wire `OneWay` or `Request` frame
    /// buffer (zero intermediate body buffer / zero payload `memcpy`) and pushes
    /// it synchronously into the connection's bounded business write queue.
    pub(crate) fn push_envelope(
        &self,
        mut envelope: Envelope<P>,
    ) -> Result<PushOutcome, (SendError, Envelope<P>)> {
        let (priority, bytes, request_meta) = match self.encode_envelope_to_wire(&envelope) {
            Ok(v) => v,
            Err(err) => return Err((err, envelope)),
        };
        let pcb = self.token.as_pcb();
        match pcb.send_business_frame(priority, bytes, request_meta) {
            Ok(()) => {
                // Transfer response ownership to the wire ResponseOk/ResponseErr!
                envelope.defuse_reply_route();
                Ok(PushOutcome::Enqueued)
            }
            Err(send_err) => Err((send_err, envelope)),
        }
    }

    /// Request-path push preserving exact `ErrorCode::SerializationFailed` and
    /// `ErrorCode::FrameTooLarge` codec errors as `RequestError::Failed(actor_err)`
    /// instead of flattening them into `RemoteLinkUnreachable` or `WriteQueueFull`.
    pub(crate) fn push_request_envelope(
        &self,
        mut envelope: Envelope<P>,
    ) -> Result<PushOutcome, (RequestError, Envelope<P>)> {
        let pcb = self.token.as_pcb();
        let (priority, bytes, request_meta) =
            match encode_envelope_for_pcb_exact(pcb, self.encode_fn, &envelope) {
                Ok(v) => v,
                Err(err) => return Err((err.into_request_error(), envelope)),
            };
        match pcb.send_business_frame(priority, bytes, request_meta) {
            Ok(()) => {
                envelope.defuse_reply_route();
                Ok(PushOutcome::Enqueued)
            }
            Err(send_err) => Err((send_err.into_request_error(), envelope)),
        }
    }

    /// Returns the local system `NodeId` owning this remote proxy.
    #[inline]
    pub(crate) fn local_node_id(&self) -> NodeId {
        self.token.as_pcb().system().node_id()
    }

    /// Returns the unique process-local `ActorSystem` identity key owning this
    /// remote proxy (preventing cache cross-contamination across distinct
    /// `ActorSystem`s sharing a deterministic `NodeId`).
    #[inline]
    pub(crate) fn local_system_key(&self) -> usize {
        self.token.as_pcb().system().identity_key()
    }

    /// Encodes a broadcast protocol message payload body ONCE into `(VariantId, Bytes)`
    /// for zero-reserialization fan-out across multiple remote proxies, validating
    /// exact `OneWay` wire frame size against `max_frame_size` upfront.
    pub(crate) fn encode_broadcast_body(
        &self,
        msg: &P,
        has_broadcaster: bool,
        has_source_node: bool,
    ) -> Result<(VariantId, Bytes), RemoteEncodeError> {
        let pcb = self.token.as_pcb();
        if pcb.system().is_fully_shutdown() {
            return Err(RemoteEncodeError::Send(SendError::SystemShutdown));
        }
        if pcb.closed_fast.load(Ordering::Acquire) {
            let reason = pcb
                .closed_reason()
                .unwrap_or(ExitReason::RemoteLinkUnreachable);
            return Err(RemoteEncodeError::Send(closed_reason_to_send_error(
                &reason,
            )));
        }
        let plan = msg.remote_wire_encode_plan();
        let effective_limit = pcb
            .system()
            .config()
            .max_frame_size
            .min(crate::constants::HARD_MAX_FRAME_SIZE);
        let init_cap = plan
            .full_contiguous_hint()
            .filter(|&hint| hint <= effective_limit)
            .unwrap_or(128);
        let mut body_buf = BytesMut::with_capacity(init_cap);
        let mut enc =
            EncodeCtx::new(pcb.system()).with_planned_wincode_size(plan.exact_wincode_size);
        let variant_id = (self.encode_fn)(msg, &mut body_buf, &mut enc).map_err(|err| {
            log::warn!(
                "failed to encode remote broadcast message for `{}`: {err}",
                P::WIRE_NAME
            );
            RemoteEncodeError::Codec(err)
        })?;
        // Exact OneWay frame overhead:
        // 8 (FrameHeader) + 8 (source_actor) + [8 (source_node)] + 8 (dest_actor)
        // + 4 (export_gen) + 8 (protocol_id) + 4 (protocol_version) + 2 (codec_id)
        // + 4 (variant_id) + [16 (broadcaster ActorAddr)]
        let wire_overhead = crate::remote::frame::FRAME_HEADER_LEN
            + 38
            + if has_source_node { 8 } else { 0 }
            + if has_broadcaster { 16 } else { 0 };
        let total_wire_len = body_buf.len().saturating_add(wire_overhead);
        if total_wire_len > effective_limit {
            let err = ActorError::with_message(
                ErrorCode::FrameTooLarge,
                format!(
                    "encoded OneWay broadcast frame size {total_wire_len} exceeds limit {effective_limit}"
                ),
            );
            log::warn!(
                "failed to encode remote broadcast message for `{}`: {err}",
                P::WIRE_NAME
            );
            return Err(RemoteEncodeError::Codec(err));
        }
        Ok((variant_id, body_buf.freeze()))
    }

    /// Sends a pre-encoded one-way broadcast body through this proxy.
    #[inline]
    pub(crate) fn send_preencoded_one_way(
        &self,
        sender: Option<ActorAddr>,
        origin: MessageOrigin,
        priority: Priority,
        variant_id: VariantId,
        payload_bytes: &Bytes,
    ) -> Result<(), RemoteEncodeError> {
        self.token.as_pcb().send_preencoded_one_way(
            sender,
            origin,
            priority,
            variant_id,
            payload_bytes,
        )
    }

    /// Encodes a one-way `envelope` once and awaits remote write-queue capacity
    /// (with optional `timeout`).
    pub(crate) async fn send_envelope_async(
        &self,
        envelope: Envelope<P>,
        system: Option<&ActorSystem>,
        timeout: Option<std::time::Duration>,
    ) -> Result<(), SendError> {
        if system.is_some_and(ActorSystem::is_fully_shutdown) {
            return Err(SendError::SystemShutdown);
        }
        let (priority, bytes, _) = self.encode_envelope_to_wire(&envelope)?;
        let pcb = self.token.as_pcb();
        pcb.send_encoded_frame_async(priority, bytes, system, timeout)
            .await
    }

    /// Encodes a one-way `envelope` once and blocks up to `timeout` waiting for
    /// remote write-queue capacity.
    pub(crate) fn send_envelope_blocking_timeout(
        &self,
        envelope: Envelope<P>,
        system: &ActorSystem,
        timeout: std::time::Duration,
    ) -> Result<(), SendError> {
        if system.is_fully_shutdown() {
            return Err(SendError::SystemShutdown);
        }
        let (priority, bytes, _) = self.encode_envelope_to_wire(&envelope)?;
        let pcb = self.token.as_pcb();
        pcb.send_encoded_frame_blocking_timeout(priority, bytes, system, timeout)
    }

    /// Splits this typed proxy into a zero-allocation protocol-erased strong
    /// proxy handle (`RemoteStrongErased`) and its protocol encoder function
    /// pointer (used by `Recipient<M>` and `RequestRecipient<Req, Reply>`).
    #[inline]
    pub(crate) fn to_erased_parts(&self) -> (RemoteStrongErased, ProtocolEncodeFn<P>) {
        self.token
            .as_pcb()
            .strong_refs
            .fetch_add(1, Ordering::Relaxed);
        (
            RemoteStrongErased {
                token: Arc::clone(&self.token),
            },
            self.encode_fn,
        )
    }
}

/// Zero-allocation protocol-erased strong remote proxy handle sharing an
/// existing `Arc<dyn ProxyToken>` and `ProxyControlBlock::strong_refs`.
pub(crate) struct RemoteStrongErased {
    token: Arc<dyn ProxyToken>,
}

impl RemoteStrongErased {
    #[inline]
    pub(crate) fn addr(&self) -> ActorAddr {
        self.token.as_pcb().addr()
    }

    #[inline]
    pub(crate) fn pcb(&self) -> Arc<ProxyControlBlock> {
        self.token.clone_pcb_arc()
    }

    #[inline]
    pub(crate) fn owner_system(&self) -> ActorSystem {
        self.token.as_pcb().system().internal_view()
    }

    #[inline]
    pub(crate) fn downgrade(&self) -> RemoteWeakErased {
        RemoteWeakErased {
            anchor: Arc::clone(&self.token.as_pcb().weak_anchor),
        }
    }

    /// Reconstructs a typed [`RemoteProxyRef<P>`] clone sharing this proxy's
    /// `ProxyControlBlock` (increments `strong_refs`).
    #[inline]
    pub(crate) fn clone_typed<P: Protocol>(
        &self,
        encode_fn: ProtocolEncodeFn<P>,
    ) -> RemoteProxyRef<P> {
        debug_assert_eq!(self.token.as_pcb().protocol_id(), P::PROTOCOL_ID);
        self.token
            .as_pcb()
            .strong_refs
            .fetch_add(1, Ordering::Relaxed);
        RemoteProxyRef {
            token: Arc::clone(&self.token),
            encode_fn,
        }
    }

    /// Pushes `envelope` directly using this proxy's `ProxyControlBlock`
    /// without bumping `strong_refs` or cloning `Arc`.
    #[inline]
    pub(crate) fn push_envelope_with<P: Protocol>(
        &self,
        encode_fn: ProtocolEncodeFn<P>,
        mut envelope: Envelope<P>,
    ) -> Result<PushOutcome, (SendError, Envelope<P>)> {
        let pcb = self.token.as_pcb();
        debug_assert_eq!(pcb.protocol_id(), P::PROTOCOL_ID);
        let (priority, bytes, request_meta) =
            match encode_envelope_for_pcb(pcb, encode_fn, &envelope) {
                Ok(v) => v,
                Err(err) => return Err((err, envelope)),
            };
        match pcb.send_business_frame(priority, bytes, request_meta) {
            Ok(()) => {
                envelope.defuse_reply_route();
                Ok(PushOutcome::Enqueued)
            }
            Err(send_err) => Err((send_err, envelope)),
        }
    }

    /// Request-path push preserving exact `SerializationFailed` / `FrameTooLarge`
    /// codec errors as `RequestError::Failed(actor_err)`.
    #[inline]
    pub(crate) fn push_request_envelope_with<P: Protocol>(
        &self,
        encode_fn: ProtocolEncodeFn<P>,
        mut envelope: Envelope<P>,
    ) -> Result<PushOutcome, (RequestError, Envelope<P>)> {
        let pcb = self.token.as_pcb();
        debug_assert_eq!(pcb.protocol_id(), P::PROTOCOL_ID);
        let (priority, bytes, request_meta) =
            match encode_envelope_for_pcb_exact(pcb, encode_fn, &envelope) {
                Ok(v) => v,
                Err(err) => return Err((err.into_request_error(), envelope)),
            };
        match pcb.send_business_frame(priority, bytes, request_meta) {
            Ok(()) => {
                envelope.defuse_reply_route();
                Ok(PushOutcome::Enqueued)
            }
            Err(send_err) => Err((send_err.into_request_error(), envelope)),
        }
    }

    /// Blocking backpressured send using this proxy's `ProxyControlBlock`
    /// without bumping `strong_refs` or cloning `Arc`.
    pub(crate) fn send_envelope_blocking_with<P: Protocol>(
        &self,
        encode_fn: ProtocolEncodeFn<P>,
        envelope: Envelope<P>,
        system: &ActorSystem,
        timeout: std::time::Duration,
    ) -> Result<(), SendError> {
        if system.is_fully_shutdown() {
            return Err(SendError::SystemShutdown);
        }
        let pcb = self.token.as_pcb();
        let (priority, bytes, _) = encode_envelope_for_pcb(pcb, encode_fn, &envelope)?;
        pcb.send_encoded_frame_blocking_timeout(priority, bytes, system, timeout)
    }
}

impl Clone for RemoteStrongErased {
    #[inline]
    fn clone(&self) -> Self {
        self.token
            .as_pcb()
            .strong_refs
            .fetch_add(1, Ordering::Relaxed);
        Self {
            token: Arc::clone(&self.token),
        }
    }
}

impl Drop for RemoteStrongErased {
    #[inline]
    fn drop(&mut self) {
        let pcb = self.token.as_pcb();
        if pcb.strong_refs.fetch_sub(1, Ordering::AcqRel) == 1 {
            pcb.maybe_unwatch_and_gc();
        }
    }
}

/// Zero-allocation protocol-erased weak remote proxy handle (`V02-H11`).
///
/// Points to the proxy's tiny immutable `ProxyWeakAnchor` (`ActorAddr` +
/// `Weak<dyn ProxyToken>`) so weak handles stay 8 bytes (`WeakRecipient <= 32` B)
/// while dropped remote proxies release their `ProxyControlBlock` and
/// `ActorSystem` view immediately.
pub(crate) struct RemoteWeakErased {
    anchor: Arc<ProxyWeakAnchor>,
}

impl RemoteWeakErased {
    #[inline]
    pub(crate) fn addr(&self) -> ActorAddr {
        self.anchor.addr
    }

    #[allow(dead_code)]
    #[inline]
    pub(crate) fn attach_on_terminate_revocable<F>(
        &self,
        callback: F,
    ) -> crate::actor::handle::TerminateAttachment
    where
        F: FnOnce(&ExitReason) + Send + 'static,
    {
        if let Some(token) = self.anchor.token.upgrade() {
            let pcb = token.as_pcb();
            let id = pcb.attach_on_terminate(callback);
            crate::actor::handle::TerminateAttachment::from_remote(pcb.self_weak.clone(), id)
        } else {
            callback(&ExitReason::Unreachable);
            crate::actor::handle::TerminateAttachment::from_remote(Weak::new(), AttachmentId::NONE)
        }
    }

    pub(crate) fn upgrade(&self) -> Option<RemoteStrongErased> {
        let token = self.anchor.token.upgrade()?;
        let pcb = token.as_pcb();
        let (ok, deferred) = {
            let mut st = pcb.state.lock().unwrap_or_else(|p| p.into_inner());
            if matches!(st.conn, ProxyConnState::Closed(_)) || st.unwatch_sent {
                (false, None)
            } else if pcb.try_inc_strong_ref() {
                (true, pcb.ensure_watch_sent_locked(&mut st))
            } else {
                (false, None)
            }
        };
        pcb.dispatch_deferred_control(deferred);
        ok.then_some(RemoteStrongErased { token })
    }
}

impl Clone for RemoteWeakErased {
    #[inline]
    fn clone(&self) -> Self {
        Self {
            anchor: Arc::clone(&self.anchor),
        }
    }
}

/// Exact internal remote encoding error distinguishing transport/state
/// [`SendError`]s from codec [`ActorError`]s (`SerializationFailed` / `FrameTooLarge`).
pub(crate) enum RemoteEncodeError {
    Send(SendError),
    Codec(ActorError),
}

impl RemoteEncodeError {
    #[inline]
    pub(crate) fn into_send_error(self) -> SendError {
        match self {
            Self::Send(err) => err,
            Self::Codec(err) => {
                if err.code == ErrorCode::FrameTooLarge {
                    SendError::WriteQueueFull
                } else {
                    SendError::ProxyUnreachable
                }
            }
        }
    }

    #[inline]
    pub(crate) fn into_request_error(self) -> RequestError {
        match self {
            Self::Send(err) => err.into_request_error(),
            Self::Codec(err) => RequestError::Failed(err),
        }
    }
}

#[inline]
fn encode_envelope_for_pcb<P: Protocol>(
    pcb: &ProxyControlBlock,
    encode_fn: ProtocolEncodeFn<P>,
    envelope: &Envelope<P>,
) -> Result<EncodedWireEnvelope, SendError> {
    encode_envelope_for_pcb_exact(pcb, encode_fn, envelope)
        .map_err(RemoteEncodeError::into_send_error)
}

fn encode_envelope_for_pcb_exact<P: Protocol>(
    pcb: &ProxyControlBlock,
    encode_fn: ProtocolEncodeFn<P>,
    envelope: &Envelope<P>,
) -> Result<EncodedWireEnvelope, RemoteEncodeError> {
    if pcb.system().is_fully_shutdown() {
        return Err(RemoteEncodeError::Send(SendError::SystemShutdown));
    }
    if pcb.closed_fast.load(Ordering::Acquire) {
        let reason = pcb
            .closed_reason()
            .unwrap_or(ExitReason::RemoteLinkUnreachable);
        return Err(RemoteEncodeError::Send(closed_reason_to_send_error(
            &reason,
        )));
    }

    let sender = envelope.sender();
    let sender_actor = sender.map(|a| a.actor_id);
    let sender_node =
        sender.and_then(|a| (a.node_id != pcb.system().node_id()).then_some(a.node_id));
    let priority = envelope.priority;
    let is_request = envelope.is_request();
    let message_id = envelope.message_id();
    let broadcaster = envelope.broadcaster();

    let payload_ref: &P = match &envelope.body {
        EnvelopeBody::Message(payload) | EnvelopeBody::Multicast { payload, .. } => {
            payload.as_ref()
        }
        EnvelopeBody::Request { payload, .. } => payload,
        _ => return Err(RemoteEncodeError::Send(SendError::ActorStopped)),
    };

    let plan = payload_ref.remote_wire_encode_plan();
    let frame_hdr_len = if is_request {
        8 + 46
    } else {
        let has_sn = sender_actor.is_some() && sender_node.is_some();
        8 + if has_sn { 46 } else { 38 } + if broadcaster.is_some() { 16 } else { 0 }
    };
    let mut wire_buf = prepare_outbound_wire_buf(
        frame_hdr_len,
        192,
        pcb.system().config().max_frame_size,
        plan,
    );
    let mut enc = EncodeCtx::new(pcb.system()).with_planned_wincode_size(plan.exact_wincode_size);
    let encode_res = if is_request {
        WireFrame::encode_request_segmented_in_place(
            &mut wire_buf,
            &mut enc,
            sender_actor,
            pcb.addr.actor_id,
            pcb.export_gen,
            pcb.protocol_id,
            pcb.protocol_version,
            pcb.codec_id,
            message_id,
            priority,
            |dst, ctx| encode_fn(payload_ref, dst, ctx),
        )
    } else {
        WireFrame::encode_one_way_segmented_in_place(
            &mut wire_buf,
            &mut enc,
            sender_actor,
            sender_node,
            pcb.addr.actor_id,
            pcb.export_gen,
            pcb.protocol_id,
            pcb.protocol_version,
            pcb.codec_id,
            priority,
            broadcaster,
            |dst, ctx| encode_fn(payload_ref, dst, ctx),
        )
    };

    let detached_tail = match encode_res {
        Ok(tail) => tail,
        Err(err) => {
            log::warn!(
                "failed to encode remote message to {} ({}): {err}",
                pcb.addr,
                P::WIRE_NAME
            );
            return Err(RemoteEncodeError::Codec(err));
        }
    };

    let outbound = match detached_tail {
        Some(payload) => OutboundFrame::Segmented {
            header: wire_buf.freeze(),
            payload,
        },
        None => OutboundFrame::Contiguous(wire_buf.freeze()),
    };

    let request_meta = if is_request {
        Some((sender_actor, message_id))
    } else {
        None
    };
    Ok((priority, outbound, request_meta))
}

impl<P: Protocol> Clone for RemoteProxyRef<P> {
    #[inline]
    fn clone(&self) -> Self {
        self.token
            .as_pcb()
            .strong_refs
            .fetch_add(1, Ordering::Relaxed);
        Self {
            token: Arc::clone(&self.token),
            encode_fn: self.encode_fn,
        }
    }
}

impl<P: Protocol> Drop for RemoteProxyRef<P> {
    #[inline]
    fn drop(&mut self) {
        let pcb = self.token.as_pcb();
        if pcb.strong_refs.fetch_sub(1, Ordering::AcqRel) == 1 {
            pcb.maybe_unwatch_and_gc();
        }
    }
}

/// Non-owning weak handle to a remote proxy inside `WeakActorRef<P>`.
///
/// Shares the proxy's tiny immutable `ProxyWeakAnchor` (`ActorAddr` +
/// `Weak<dyn ProxyToken>`, `V02-H11`). Permanently returns `None` from
/// `upgrade()` once strong refs hit `0` or the proxy closes/unwatches — NEVER
/// resurrects a disconnected `ProxyGeneration`!
pub(crate) struct RemoteWeakProxyRef<P: Protocol> {
    anchor: Arc<ProxyWeakAnchor>,
    encode_fn: ProtocolEncodeFn<P>,
}

impl<P: Protocol> RemoteWeakProxyRef<P> {
    #[inline]
    pub(crate) fn addr(&self) -> ActorAddr {
        self.anchor.addr
    }

    pub(crate) fn upgrade(&self) -> Option<RemoteProxyRef<P>> {
        let token = self.anchor.token.upgrade()?;
        let pcb = token.as_pcb();
        let (ok, deferred) = {
            let mut st = pcb.state.lock().unwrap_or_else(|p| p.into_inner());
            if matches!(st.conn, ProxyConnState::Closed(_)) || st.unwatch_sent {
                (false, None)
            } else if pcb.try_inc_strong_ref() {
                (true, pcb.ensure_watch_sent_locked(&mut st))
            } else {
                (false, None)
            }
        };
        pcb.dispatch_deferred_control(deferred);
        ok.then_some(RemoteProxyRef {
            token,
            encode_fn: self.encode_fn,
        })
    }

    #[inline]
    pub(crate) fn attach_on_terminate<F>(&self, callback: F) -> AttachmentId
    where
        F: FnOnce(&ExitReason) + Send + 'static,
    {
        if let Some(token) = self.anchor.token.upgrade() {
            token.as_pcb().attach_on_terminate(callback)
        } else {
            callback(&ExitReason::Unreachable);
            AttachmentId::NONE
        }
    }

    #[allow(dead_code)]
    #[inline]
    pub(crate) fn detach_on_terminate(&self, id: AttachmentId) -> bool {
        self.anchor
            .token
            .upgrade()
            .is_some_and(|token| token.as_pcb().detach_on_terminate(id))
    }

    #[inline]
    pub(crate) fn to_erased_parts(&self) -> (RemoteWeakErased, ProtocolEncodeFn<P>) {
        (
            RemoteWeakErased {
                anchor: Arc::clone(&self.anchor),
            },
            self.encode_fn,
        )
    }
}

impl<P: Protocol> Clone for RemoteWeakProxyRef<P> {
    #[inline]
    fn clone(&self) -> Self {
        Self {
            anchor: Arc::clone(&self.anchor),
            encode_fn: self.encode_fn,
        }
    }
}

// ── ProxyRegistry ────────────────────────────────────────────────────────────

struct ConnectingNodeQuota {
    frames: usize,
    bytes: usize,
    /// Shared per-target-node backpressure waiter slot so releasing pre-connect
    /// quota on Proxy A wakes senders waiting on Proxy B targeting the same node!
    space: Arc<SpaceWaiterSlot>,
}

/// RAII lease over a per-node connecting-quota [`SpaceWaiterSlot`] that prunes
/// idle `(frames == 0, bytes == 0)` map entries once the last waiter exits
/// (`R2-BUG-13`), eliminating permanent map growth from timed-out/cancelled sends.
struct ConnectingSpaceSlotGuard<'a> {
    registry: &'a ProxyRegistry,
    peer: NodeId,
    slot: Arc<SpaceWaiterSlot>,
}

impl Deref for ConnectingSpaceSlotGuard<'_> {
    type Target = SpaceWaiterSlot;

    #[inline]
    fn deref(&self) -> &Self::Target {
        &self.slot
    }
}

impl Drop for ConnectingSpaceSlotGuard<'_> {
    fn drop(&mut self) {
        let mut quotas = self
            .registry
            .connecting_quotas
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        if let Some(entry) = quotas.get(&self.peer)
            && entry.frames == 0
            && entry.bytes == 0
            && Arc::ptr_eq(&entry.space, &self.slot)
            && Arc::strong_count(&entry.space) <= 2
        {
            quotas.remove(&self.peer);
        }
    }
}

/// Dual-indexed remote proxy table maintaining `by_addr` + `by_peer` (`S3P-11`)
/// so peer disconnect, lazy-connect promotion, and route removal execute in
/// O(K_peer) instead of scanning all N_global proxies across the cluster.
#[derive(Default)]
struct ProxyTable {
    by_addr: HashMap<ActorAddr, Arc<ProxyControlBlock>>,
    by_peer: HashMap<NodeId, HashSet<ActorAddr>>,
}

impl ProxyTable {
    #[inline]
    fn len(&self) -> usize {
        self.by_addr.len()
    }

    #[inline]
    fn get(&self, addr: &ActorAddr) -> Option<&Arc<ProxyControlBlock>> {
        self.by_addr.get(addr)
    }

    #[inline]
    fn insert(
        &mut self,
        addr: ActorAddr,
        pcb: Arc<ProxyControlBlock>,
    ) -> Option<Arc<ProxyControlBlock>> {
        self.by_peer.entry(addr.node_id).or_default().insert(addr);
        self.by_addr.insert(addr, pcb)
    }

    #[inline]
    fn remove(&mut self, addr: &ActorAddr) -> Option<Arc<ProxyControlBlock>> {
        let removed = self.by_addr.remove(addr)?;
        if let Some(set) = self.by_peer.get_mut(&addr.node_id) {
            set.remove(addr);
            if set.is_empty() {
                self.by_peer.remove(&addr.node_id);
            }
        }
        Some(removed)
    }

    fn take_for_peer(&mut self, peer: NodeId) -> Vec<Arc<ProxyControlBlock>> {
        let Some(addrs) = self.by_peer.remove(&peer) else {
            return Vec::new();
        };
        addrs
            .into_iter()
            .filter_map(|addr| self.by_addr.remove(&addr))
            .collect()
    }

    fn collect_for_peer(&self, peer: NodeId) -> Vec<Arc<ProxyControlBlock>> {
        let Some(addrs) = self.by_peer.get(&peer) else {
            return Vec::new();
        };
        addrs
            .iter()
            .filter_map(|addr| self.by_addr.get(addr).cloned())
            .collect()
    }

    fn drain_all(&mut self) -> Vec<Arc<ProxyControlBlock>> {
        self.by_peer.clear();
        self.by_addr.drain().map(|(_, p)| p).collect()
    }
}

/// Node-wide registry deduplicating remote actor proxies by [`ActorAddr`]
/// (SPEC §10.2).
pub(crate) struct ProxyRegistry {
    next_proxy_gen: AtomicU64,
    proxies: Mutex<ProxyTable>,
    /// Count of in-flight deferred `ProxyUnwatch` frames awaiting wire dispatch
    /// outside `self.proxies` (`GLM-BUG-19`; `0` in steady state).
    pending_deferred_unwatches: AtomicUsize,
    /// Top-level mutex serializing deferred `ProxyUnwatch`/`ProxyWatch` wire
    /// ordering outside `self.proxies` and `RemoteManager::peers` (`GLM-BUG-19`).
    deferred_watch_order: Mutex<()>,
    /// Per-target-node shared pre-connect queue accounting `(frames, bytes)` and
    /// shared waiter slot enforcing SPEC §13 (4,096 frames / 64 MiB shared
    /// across all proxies to a node).
    connecting_quotas: Mutex<HashMap<NodeId, ConnectingNodeQuota>>,
}

impl ProxyRegistry {
    pub(crate) fn new() -> Self {
        Self {
            next_proxy_gen: AtomicU64::new(1),
            proxies: Mutex::new(ProxyTable::default()),
            pending_deferred_unwatches: AtomicUsize::new(0),
            deferred_watch_order: Mutex::new(()),
            connecting_quotas: Mutex::new(HashMap::new()),
        }
    }

    /// Returns the number of currently tracked active remote proxies.
    #[inline]
    pub(crate) fn active_proxy_count(&self) -> usize {
        self.proxies.lock().unwrap_or_else(|p| p.into_inner()).len()
    }

    fn connecting_space_slot(&self, peer: NodeId) -> ConnectingSpaceSlotGuard<'_> {
        let slot = {
            let mut quotas = self
                .connecting_quotas
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            let entry = quotas.entry(peer).or_insert_with(|| ConnectingNodeQuota {
                frames: 0,
                bytes: 0,
                space: Arc::new(SpaceWaiterSlot::new()),
            });
            Arc::clone(&entry.space)
        };
        ConnectingSpaceSlotGuard {
            registry: self,
            peer,
            slot,
        }
    }

    fn notify_connecting_space(&self, peer: NodeId) {
        let slot = {
            let mut quotas = self
                .connecting_quotas
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            let slot = quotas.get(&peer).map(|e| Arc::clone(&e.space));
            if let Some(entry) = quotas.get(&peer)
                && entry.frames == 0
                && entry.bytes == 0
                && Arc::strong_count(&entry.space) <= 2
            {
                quotas.remove(&peer);
            }
            slot
        };
        if let Some(space) = slot {
            space.notify_released(usize::MAX);
        }
    }

    fn try_reserve_connecting_quota(
        &self,
        peer: NodeId,
        byte_len: usize,
        max_frames: usize,
        max_bytes: usize,
    ) -> bool {
        if max_frames == 0 || byte_len > max_bytes {
            return false;
        }
        let mut quotas = self
            .connecting_quotas
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        if let Some(entry) = quotas.get_mut(&peer) {
            if entry.frames >= max_frames || entry.bytes.saturating_add(byte_len) > max_bytes {
                return false;
            }
            entry.frames += 1;
            entry.bytes += byte_len;
            return true;
        }
        quotas.insert(
            peer,
            ConnectingNodeQuota {
                frames: 1,
                bytes: byte_len,
                space: Arc::new(SpaceWaiterSlot::new()),
            },
        );
        true
    }

    fn release_connecting_quota(&self, peer: NodeId, frames: usize, bytes: usize) {
        if frames == 0 && bytes == 0 {
            return;
        }
        let wake_slot = {
            let mut quotas = self
                .connecting_quotas
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            if let Some(entry) = quotas.get_mut(&peer) {
                entry.frames = entry.frames.saturating_sub(frames);
                entry.bytes = entry.bytes.saturating_sub(bytes);
                let slot = Arc::clone(&entry.space);
                if entry.frames == 0 && entry.bytes == 0 && Arc::strong_count(&entry.space) <= 2 {
                    quotas.remove(&peer);
                }
                Some(slot)
            } else {
                None
            }
        };
        if let Some(space) = wake_slot {
            space.notify_released(usize::MAX);
        }
    }

    /// Gets or creates a `Ready` proxy for `wire` bound to live connection `conn`.
    ///
    /// - Reuses the identical `ProxyControlBlock` (and skips duplicate
    ///   `ProxyWatch`) when an active proxy already exists for `(wire.addr, wire.export_gen)`.
    /// - Validates `P::PROTOCOL_ID` (`ProtocolMismatch` on mismatch).
    /// - Sends ONE `ProxyWatch` control frame when creating a new proxy.
    pub(crate) fn get_or_create_ready_proxy<P: Protocol>(
        &self,
        sys: &ActorSystem,
        wire: WireActorRef,
        conn: Arc<ConnectionHandle>,
        encode_fn: ProtocolEncodeFn<P>,
    ) -> Result<ActorRef<P>, ActorError> {
        if wire.protocol_id != P::PROTOCOL_ID {
            return Err(ActorError::with_message(
                ErrorCode::ProtocolMismatch,
                format!(
                    "proxy {} protocol id {} != expected {} ({})",
                    wire.addr,
                    wire.protocol_id,
                    P::PROTOCOL_ID,
                    P::WIRE_NAME
                ),
            ));
        }

        let wire_addr = wire.addr;
        let wire_export_gen = wire.export_gen;
        let (pcb, evicted, is_stale_closed, needs_promote, deferred_watch) = {
            let mut map = self.proxies.lock().unwrap_or_else(|p| p.into_inner());
            let (pcb, send_watch, evicted, stale_closed, needs_promote, existing_deferred) =
                if let Some(existing) = map.get(&wire_addr) {
                    let mut st = existing.state.lock().unwrap_or_else(|p| p.into_inner());
                    let alive = !matches!(st.conn, ProxyConnState::Closed(_)) && !st.unwatch_sent;
                    if alive {
                        let same_incarnation = existing
                            .bound_peer_nonce()
                            .is_none_or(|n| n == conn.peer_nonce());
                        if !same_incarnation {
                            // Peer restarted under the same NodeId with a new
                            // InstanceNonce (`R2-BUG-02`): evict old incarnation's
                            // proxy instead of reusing or rejecting fresh refs.
                            let old = Arc::clone(existing);
                            drop(st);
                            let fresh = self.allocate_ready_pcb::<P>(sys, wire, Arc::clone(&conn));
                            map.insert(wire_addr, Arc::clone(&fresh));
                            (
                                fresh,
                                true,
                                Some((old, ExitReason::RemoteLinkUnreachable)),
                                false,
                                false,
                                None,
                            )
                        } else {
                            let gen_delta = wire_export_gen
                                .as_u32()
                                .wrapping_sub(existing.export_gen.as_u32())
                                as i32;
                            if gen_delta == 0 {
                                if existing.protocol_id != P::PROTOCOL_ID
                                    || existing.protocol_version != P::PROTOCOL_VERSION
                                    || existing.codec_id != P::CODEC_ID
                                {
                                    return Err(ActorError::new(ErrorCode::ProtocolMismatch));
                                }
                                let should_promote = match &st.conn {
                                    ProxyConnState::Connecting { .. } | ProxyConnState::Routed => {
                                        true
                                    }
                                    ProxyConnState::Ready(old_conn) => {
                                        old_conn.peer_nonce() == conn.peer_nonce()
                                            && conn.install_seq() > old_conn.install_seq()
                                    }
                                    ProxyConnState::Closed(_) => false,
                                };
                                existing.strong_refs.fetch_add(1, Ordering::Relaxed);
                                let deferred = existing.ensure_watch_sent_locked(&mut st);
                                (
                                    Arc::clone(existing),
                                    false,
                                    None,
                                    false,
                                    should_promote,
                                    deferred,
                                )
                            } else if gen_delta < 0 {
                                // Stale WireActorRef from an earlier ExportGeneration MUST
                                // NOT evict the live newer proxy; return a standalone closed ref.
                                drop(st);
                                let closed = self.allocate_closed_pcb::<P>(
                                    sys,
                                    wire,
                                    ExitReason::Failed(ActorError::new(
                                        ErrorCode::ActorUnpublished,
                                    )),
                                );
                                (closed, false, None, true, false, None)
                            } else {
                                // Newer ExportGeneration supersedes the older live proxy.
                                let old = Arc::clone(existing);
                                drop(st);
                                let fresh =
                                    self.allocate_ready_pcb::<P>(sys, wire, Arc::clone(&conn));
                                map.insert(wire_addr, Arc::clone(&fresh));
                                (
                                    fresh,
                                    true,
                                    Some((
                                        old,
                                        ExitReason::Failed(ActorError::new(
                                            ErrorCode::ActorUnpublished,
                                        )),
                                    )),
                                    false,
                                    false,
                                    None,
                                )
                            }
                        }
                    } else {
                        drop(st);
                        let fresh = self.allocate_ready_pcb::<P>(sys, wire, Arc::clone(&conn));
                        map.insert(wire_addr, Arc::clone(&fresh));
                        (fresh, true, None, false, false, None)
                    }
                } else {
                    let fresh = self.allocate_ready_pcb::<P>(sys, wire, Arc::clone(&conn));
                    map.insert(wire_addr, Arc::clone(&fresh));
                    (fresh, true, None, false, false, None)
                };

            // Enqueue `ProxyWatch` onto lock-free `conn` WHILE holding `self.proxies`
            // so a racing `maybe_unwatch_and_gc` + fresh lookup can NEVER invert
            // `ProxyUnwatch` / `ProxyWatch` order on the wire!
            // If `conn` is already retired, defer fallback routing through
            // `RemoteManager::peers` until AFTER `self.proxies` is dropped (`V02-H08`).
            let mut deferred_watch = existing_deferred;
            if send_watch && !conn.is_closed() {
                let frame = WireFrame::ProxyWatch {
                    target: wire_addr.actor_id,
                    export_gen: wire_export_gen,
                };
                if self.pending_deferred_unwatches.load(Ordering::SeqCst) > 0
                    || (conn.send_control_frame(&frame).is_err() && conn.is_writes_retired())
                {
                    deferred_watch = Some((Some(conn.peer_nonce()), frame));
                }
            }
            (pcb, evicted, stale_closed, needs_promote, deferred_watch)
        };

        pcb.dispatch_deferred_control(deferred_watch);

        if let Some((old, reason)) = evicted {
            old.terminate(reason);
        }

        if needs_promote {
            self.promote_connecting_for_peer(wire_addr.node_id, Arc::clone(&conn));
        }

        // If same-incarnation connection dedup installed a winning replacement
        // socket while we were constructing `pcb` from `conn`, promote `pcb`
        // monotonically onto the surviving winner before checking `conn.is_closed()`
        // so a brand-new proxy for a live peer is never stuck on a retired socket
        // or spuriously killed (`G17-BUG-08`).
        if !is_stale_closed
            && let Some(winner) = sys
                .remote_manager()
                .get_connection_for_nonce(wire_addr.node_id, conn.peer_nonce())
            && winner.attempt_id() != conn.attempt_id()
            && !winner.is_closed()
        {
            self.promote_connecting_for_peer(wire_addr.node_id, winner);
        }

        // Re-check `conn.is_closed()` AFTER publishing into `self.proxies` and
        // checking same-nonce promotion so a racing disconnect whose
        // `on_peer_disconnected` already completed can never leave a permanent
        // zombie `Ready(closed_conn)` proxy!
        if !is_stale_closed && conn.is_closed() {
            let still_same = {
                let st = pcb.state.lock().unwrap_or_else(|p| p.into_inner());
                matches!(&st.conn, ProxyConnState::Ready(cur) if cur.attempt_id() == conn.attempt_id())
            };
            if still_same {
                pcb.terminate(ExitReason::RemoteLinkUnreachable);
            }
        }

        Ok(ActorRef::from_remote(RemoteProxyRef::from_owned_ref(
            pcb, encode_fn,
        )))
    }

    /// Gets or creates a **`Routed`-state** proxy (`S59`) when `wire.addr.node_id`
    /// is reachable via an explicit multi-hop static route (`allow_indirect_routing = true`)
    /// without opening a direct TCP/TLS connection to `wire.endpoint`.
    pub(crate) fn get_or_create_routed_proxy<P: Protocol>(
        &self,
        sys: &ActorSystem,
        wire: WireActorRef,
        encode_fn: ProtocolEncodeFn<P>,
    ) -> Result<ActorRef<P>, ActorError> {
        if wire.protocol_id != P::PROTOCOL_ID {
            return Err(ActorError::with_message(
                ErrorCode::ProtocolMismatch,
                format!(
                    "proxy {} protocol id {} != expected {} ({})",
                    wire.addr,
                    wire.protocol_id,
                    P::PROTOCOL_ID,
                    P::WIRE_NAME
                ),
            ));
        }
        let wire_addr = wire.addr;
        let wire_export_gen = wire.export_gen;
        let (pcb, send_watch, evicted, deferred_existing) = {
            let mut map = self.proxies.lock().unwrap_or_else(|p| p.into_inner());
            if let Some(existing) = map.get(&wire_addr) {
                let mut st = existing.state.lock().unwrap_or_else(|p| p.into_inner());
                let alive = !matches!(st.conn, ProxyConnState::Closed(_)) && !st.unwatch_sent;
                if alive {
                    let gen_delta = wire_export_gen
                        .as_u32()
                        .wrapping_sub(existing.export_gen.as_u32())
                        as i32;
                    if gen_delta == 0 {
                        if existing.protocol_id != P::PROTOCOL_ID
                            || existing.protocol_version != P::PROTOCOL_VERSION
                            || existing.codec_id != P::CODEC_ID
                        {
                            return Err(ActorError::new(ErrorCode::ProtocolMismatch));
                        }
                        existing.strong_refs.fetch_add(1, Ordering::Relaxed);
                        let deferred = existing.ensure_watch_sent_locked(&mut st);
                        (Arc::clone(existing), false, None, deferred)
                    } else if gen_delta < 0 {
                        drop(st);
                        let closed = self.allocate_closed_pcb::<P>(
                            sys,
                            wire,
                            ExitReason::Failed(ActorError::new(ErrorCode::ActorUnpublished)),
                        );
                        (closed, false, None, None)
                    } else {
                        let old = Arc::clone(existing);
                        drop(st);
                        let fresh = self.allocate_routed_pcb::<P>(sys, wire);
                        map.insert(wire_addr, Arc::clone(&fresh));
                        (fresh, true, Some(old), None)
                    }
                } else {
                    drop(st);
                    let fresh = self.allocate_routed_pcb::<P>(sys, wire);
                    map.insert(wire_addr, Arc::clone(&fresh));
                    (fresh, true, None, None)
                }
            } else {
                let fresh = self.allocate_routed_pcb::<P>(sys, wire);
                map.insert(wire_addr, Arc::clone(&fresh));
                (fresh, true, None, None)
            }
        };

        pcb.dispatch_deferred_control(deferred_existing);
        if send_watch {
            pcb.dispatch_deferred_control(Some((
                None,
                WireFrame::ProxyWatch {
                    target: wire_addr.actor_id,
                    export_gen: wire_export_gen,
                },
            )));
        }
        if let Some(old) = evicted {
            old.terminate(ExitReason::Failed(ActorError::new(
                ErrorCode::ActorUnpublished,
            )));
        }

        Ok(ActorRef::from_remote(RemoteProxyRef::from_owned_ref(
            pcb, encode_fn,
        )))
    }

    fn allocate_routed_pcb<P: Protocol>(
        &self,
        sys: &ActorSystem,
        wire: WireActorRef,
    ) -> Arc<ProxyControlBlock> {
        let proxy_gen = self.next_proxy_gen.fetch_add(1, Ordering::Relaxed);
        Arc::new_cyclic(|self_weak| {
            let weak_token: Weak<dyn ProxyToken> = self_weak.clone();
            ProxyControlBlock {
                addr: wire.addr,
                protocol_id: P::PROTOCOL_ID,
                protocol_version: P::PROTOCOL_VERSION,
                codec_id: P::CODEC_ID,
                export_gen: wire.export_gen,
                endpoint: wire.endpoint,
                advertised_host: wire.advertised_host,
                proxy_gen,
                system: sys.internal_view(),
                self_weak: self_weak.clone(),
                weak_anchor: Arc::new(ProxyWeakAnchor {
                    addr: wire.addr,
                    token: weak_token,
                }),
                strong_refs: AtomicUsize::new(1),
                closed_fast: AtomicBool::new(false),
                bound_nonce: OnceLock::new(),
                ready_conn: RwLock::new(None),
                state: Mutex::new(ProxyState {
                    conn: ProxyConnState::Routed,
                    watch_sent: true,
                    unwatch_sent: false,
                    monitors: HashMap::new(),
                    links: HashMap::new(),
                    on_terminate: Vec::new(),
                }),
            }
        })
    }

    /// Synchronously gets or creates a **`Connecting`-state** proxy for a
    /// third-node `ActorRef<P>` when no connection to `wire.addr.node_id`
    /// exists yet (SPEC §13 / Q75).
    ///
    /// NEVER blocks the caller or connection reader loop! Returns
    /// `(actor_ref, is_connecting)` so the caller can trigger a coalesced
    /// background dial when `is_connecting == true`.
    pub(crate) fn get_or_create_connecting_proxy<P: Protocol>(
        &self,
        sys: &ActorSystem,
        wire: WireActorRef,
        encode_fn: ProtocolEncodeFn<P>,
    ) -> Result<(ActorRef<P>, bool), ActorError> {
        if wire.protocol_id != P::PROTOCOL_ID {
            return Err(ActorError::with_message(
                ErrorCode::ProtocolMismatch,
                format!(
                    "proxy {} protocol id {} != expected {} ({})",
                    wire.addr,
                    wire.protocol_id,
                    P::PROTOCOL_ID,
                    P::WIRE_NAME
                ),
            ));
        }

        let wire_addr = wire.addr;
        let wire_export_gen = wire.export_gen;
        let (pcb, is_connecting, evicted, deferred_watch) = {
            let mut map = self.proxies.lock().unwrap_or_else(|p| p.into_inner());
            if let Some(existing) = map.get(&wire_addr) {
                let mut st = existing.state.lock().unwrap_or_else(|p| p.into_inner());
                let alive = !matches!(st.conn, ProxyConnState::Closed(_)) && !st.unwatch_sent;
                if alive {
                    let gen_delta = wire_export_gen
                        .as_u32()
                        .wrapping_sub(existing.export_gen.as_u32())
                        as i32;
                    if gen_delta == 0 {
                        if existing.protocol_id != P::PROTOCOL_ID
                            || existing.protocol_version != P::PROTOCOL_VERSION
                            || existing.codec_id != P::CODEC_ID
                        {
                            return Err(ActorError::new(ErrorCode::ProtocolMismatch));
                        }
                        let connecting = matches!(st.conn, ProxyConnState::Connecting { .. });
                        existing.strong_refs.fetch_add(1, Ordering::Relaxed);
                        let deferred = existing.ensure_watch_sent_locked(&mut st);
                        (Arc::clone(existing), connecting, None, deferred)
                    } else if gen_delta < 0 {
                        drop(st);
                        let closed = self.allocate_closed_pcb::<P>(
                            sys,
                            wire,
                            ExitReason::Failed(ActorError::new(ErrorCode::ActorUnpublished)),
                        );
                        (closed, false, None, None)
                    } else {
                        let old = Arc::clone(existing);
                        drop(st);
                        let fresh = self.allocate_connecting_pcb::<P>(sys, wire);
                        map.insert(wire_addr, Arc::clone(&fresh));
                        (fresh, true, Some(old), None)
                    }
                } else {
                    drop(st);
                    let fresh = self.allocate_connecting_pcb::<P>(sys, wire);
                    map.insert(wire_addr, Arc::clone(&fresh));
                    (fresh, true, None, None)
                }
            } else {
                let fresh = self.allocate_connecting_pcb::<P>(sys, wire);
                map.insert(wire_addr, Arc::clone(&fresh));
                (fresh, true, None, None)
            }
        };

        pcb.dispatch_deferred_control(deferred_watch);

        if let Some(old) = evicted {
            old.terminate(ExitReason::Failed(ActorError::new(
                ErrorCode::ActorUnpublished,
            )));
        }

        Ok((
            ActorRef::from_remote(RemoteProxyRef::from_owned_ref(pcb, encode_fn)),
            is_connecting,
        ))
    }

    fn allocate_connecting_pcb<P: Protocol>(
        &self,
        sys: &ActorSystem,
        wire: WireActorRef,
    ) -> Arc<ProxyControlBlock> {
        let proxy_gen = self.next_proxy_gen.fetch_add(1, Ordering::Relaxed);
        Arc::new_cyclic(|self_weak| {
            let weak_token: Weak<dyn ProxyToken> = self_weak.clone();
            ProxyControlBlock {
                addr: wire.addr,
                protocol_id: P::PROTOCOL_ID,
                protocol_version: P::PROTOCOL_VERSION,
                codec_id: P::CODEC_ID,
                export_gen: wire.export_gen,
                endpoint: wire.endpoint,
                advertised_host: wire.advertised_host,
                proxy_gen,
                system: sys.internal_view(),
                self_weak: self_weak.clone(),
                weak_anchor: Arc::new(ProxyWeakAnchor {
                    addr: wire.addr,
                    token: weak_token,
                }),
                strong_refs: AtomicUsize::new(1),
                closed_fast: AtomicBool::new(false),
                bound_nonce: OnceLock::new(),
                ready_conn: RwLock::new(None),
                state: Mutex::new(ProxyState {
                    conn: ProxyConnState::Connecting {
                        queued: VecDeque::new(),
                        queued_bytes: 0,
                        pending_controls: Vec::new(),
                    },
                    watch_sent: false,
                    unwatch_sent: false,
                    monitors: HashMap::new(),
                    links: HashMap::new(),
                    on_terminate: Vec::new(),
                }),
            }
        })
    }

    /// Promotes ALL `Connecting` proxies targeting `peer` to `Ready(conn)` once
    /// a verified connection matching `peer`'s `NodeId` is installed:
    /// 1. Sends `ProxyWatch` once (when still referenced or watched/linked).
    /// 2. Flushes pending control frames (`LinkEstablish`, `KillActor`, etc.).
    /// 3. Flushes queued pre-connect business frames in strict FIFO order.
    /// 4. If an unreferenced proxy was kept resident solely to flush pre-connect
    ///    frames, runs `maybe_unwatch_and_gc()` right after flushing.
    /// 5. Re-checks `conn.is_closed()` after transition so a racing disconnect
    ///    cannot strand a permanent zombie `Ready(closed_conn)` proxy.
    pub(crate) fn promote_connecting_for_peer(&self, peer: NodeId, conn: Arc<ConnectionHandle>) {
        // Stale or already-dead connection MUST NEVER overwrite a newer `Ready`
        // connection or kill unrelated fresh Dial #2 `Connecting` proxies!
        if conn.is_writes_retired() || conn.is_closed() {
            return;
        }
        let candidates: Vec<Arc<ProxyControlBlock>> = {
            let map = self.proxies.lock().unwrap_or_else(|p| p.into_inner());
            map.collect_for_peer(peer)
        };

        let new_seq = conn.install_seq();
        for pcb in candidates {
            let mut bounced_requests: Vec<(Option<ActorId>, MessageId, Priority, RequestError)> =
                Vec::new();
            let mut released_quota: Option<(usize, usize)> = None;
            let mut check_gc_after_flush = false;
            let mut touched = false;

            {
                // `GLM-BUG-19`: Serialize `ProxyWatch` transmission in `promote_connecting_for_peer`
                // strictly after any concurrent deferred `ProxyUnwatch` in flight, preserving
                // lock order `deferred_watch_order -> pcb.state` (matching `dispatch_deferred_control`).
                let _watch_order = (self.pending_deferred_unwatches.load(Ordering::Acquire) > 0)
                    .then(|| {
                        self.deferred_watch_order
                            .lock()
                            .unwrap_or_else(|p| p.into_inner())
                    });
                let mut st = pcb.state.lock().unwrap_or_else(|p| p.into_inner());
                match st.conn {
                    ProxyConnState::Connecting { .. } => {
                        touched = true;
                        let _ = pcb.bound_nonce.set(conn.peer_nonce());
                        let old = std::mem::replace(
                            &mut st.conn,
                            ProxyConnState::Ready(Arc::clone(&conn)),
                        );
                        let is_referenced = pcb.strong_refs.load(Ordering::Acquire) > 0
                            || !st.monitors.is_empty()
                            || !st.links.is_empty();
                        let send_watch = is_referenced && !st.watch_sent && !st.unwatch_sent;
                        if send_watch {
                            st.watch_sent = true;
                        }
                        if !is_referenced {
                            check_gc_after_flush = true;
                        }
                        if let ProxyConnState::Connecting {
                            queued,
                            queued_bytes,
                            pending_controls,
                        } = old
                        {
                            released_quota = Some((queued.len(), queued_bytes));
                            // Flush `ProxyWatch`, `pending_controls`, and pre-connect
                            // `queued` frames onto lock-free `conn` BEFORE exposing
                            // `pcb.ready_conn` and releasing `pcb.state`, guaranteeing
                            // strict FIFO order (no concurrent sender can overtake
                            // pre-connect frames or `ProxyWatch`)!
                            if send_watch {
                                let _ = conn.send_control_frame(&WireFrame::ProxyWatch {
                                    target: pcb.addr().actor_id,
                                    export_gen: pcb.export_gen(),
                                });
                            }
                            for ctrl in pending_controls {
                                let _ = conn.send_control_frame(&ctrl);
                            }
                            for item in queued {
                                if let Err(err) =
                                    conn.try_send_business_bytes(item.bytes, item.priority)
                                {
                                    log::trace!(
                                        "pre-connect queued frame to {} dropped during promote: {err}",
                                        pcb.addr()
                                    );
                                    if let Some((src_actor, msg_id)) = item.request_meta {
                                        bounced_requests.push((
                                            src_actor,
                                            msg_id,
                                            item.priority,
                                            err.into_request_error(),
                                        ));
                                    }
                                }
                            }
                        }
                        // Publish `ready_conn` strictly AFTER all pre-connect frames
                        // have been queued on `conn`!
                        pcb.set_ready_conn(Some(Arc::clone(&conn)));
                    }
                    ProxyConnState::Ready(ref old_conn) => {
                        // Never regress an existing `Ready` proxy back to an older
                        // connection OR migrate across peer incarnations (`R2-BUG-02`)!
                        if old_conn.peer_nonce() != conn.peer_nonce()
                            || new_seq <= old_conn.install_seq()
                            || old_conn.attempt_id() == conn.attempt_id()
                        {
                            continue;
                        }
                        touched = true;
                        st.conn = ProxyConnState::Ready(Arc::clone(&conn));
                        pcb.set_ready_conn(Some(Arc::clone(&conn)));
                        let is_referenced = pcb.strong_refs.load(Ordering::Acquire) > 0
                            || !st.monitors.is_empty()
                            || !st.links.is_empty();
                        if is_referenced && !st.unwatch_sent && !conn.is_closed() {
                            st.watch_sent = true;
                            let _ = conn.send_control_frame(&WireFrame::ProxyWatch {
                                target: pcb.addr().actor_id,
                                export_gen: pcb.export_gen(),
                            });
                        }
                    }
                    ProxyConnState::Routed => {
                        touched = true;
                        let _ = pcb.bound_nonce.set(conn.peer_nonce());
                        st.conn = ProxyConnState::Ready(Arc::clone(&conn));
                        pcb.set_ready_conn(Some(Arc::clone(&conn)));
                        let is_referenced = pcb.strong_refs.load(Ordering::Acquire) > 0
                            || !st.monitors.is_empty()
                            || !st.links.is_empty();
                        if is_referenced && !st.unwatch_sent && !conn.is_closed() {
                            st.watch_sent = true;
                            let _ = conn.send_control_frame(&WireFrame::ProxyWatch {
                                target: pcb.addr().actor_id,
                                export_gen: pcb.export_gen(),
                            });
                        } else if !is_referenced {
                            check_gc_after_flush = true;
                        }
                    }
                    ProxyConnState::Closed(_) => {}
                }
            }

            if !touched {
                continue;
            }

            if let Some((frames, bytes)) = released_quota {
                self.release_connecting_quota(peer, frames, bytes);
            }
            self.notify_connecting_space(peer);

            // Bounce any failed pre-connect `Request` frames strictly outside `pcb.state`!
            for (src_actor, msg_id, prio, req_err) in bounced_requests {
                if let Some(dest) = src_actor {
                    if dest == pcb.system().remote_manager().delegate_relay_id() {
                        pcb.system()
                            .remote_manager()
                            .fail_delegate_relay_one(msg_id, req_err);
                    } else {
                        let _ = pcb.system().endpoint_dir().deliver_response(
                            dest,
                            crate::mailbox::ResponseEnvelope::new(msg_id, None, prio, Err(req_err)),
                        );
                    }
                }
            }

            if conn.is_closed() {
                let still_same = {
                    let st = pcb.state.lock().unwrap_or_else(|p| p.into_inner());
                    matches!(&st.conn, ProxyConnState::Ready(cur) if cur.attempt_id() == conn.attempt_id())
                };
                if still_same {
                    pcb.terminate(ExitReason::RemoteLinkUnreachable);
                }
            } else if check_gc_after_flush {
                pcb.maybe_unwatch_and_gc();
            }
        }
    }

    /// Captures a snapshot of all currently `Connecting` proxies targeting `peer`
    /// without terminating them yet (allowing `RemoteManager` to atomically
    /// clear `connecting_nodes` before terminating only the failed dial's proxies).
    pub(crate) fn snapshot_connecting_for_peer(&self, peer: NodeId) -> Vec<Arc<ProxyControlBlock>> {
        let map = self.proxies.lock().unwrap_or_else(|p| p.into_inner());
        map.collect_for_peer(peer)
            .into_iter()
            .filter(|pcb| {
                matches!(
                    pcb.state.lock().unwrap_or_else(|p| p.into_inner()).conn,
                    ProxyConnState::Connecting { .. }
                )
            })
            .collect()
    }

    /// Terminates ALL `Connecting` proxies targeting `peer` (called when lazy
    /// background connect fails or the endpoint responds with a different
    /// `NodeId` indicating a same-port process restart).
    pub(crate) fn fail_connecting_for_peer(&self, peer: NodeId, reason: ExitReason) {
        let affected = self.snapshot_connecting_for_peer(peer);
        for pcb in affected {
            pcb.terminate(reason.clone());
        }
    }

    fn allocate_ready_pcb<P: Protocol>(
        &self,
        sys: &ActorSystem,
        wire: WireActorRef,
        conn: Arc<ConnectionHandle>,
    ) -> Arc<ProxyControlBlock> {
        let proxy_gen = self.next_proxy_gen.fetch_add(1, Ordering::Relaxed);
        Arc::new_cyclic(|self_weak| {
            let weak_token: Weak<dyn ProxyToken> = self_weak.clone();
            ProxyControlBlock {
                addr: wire.addr,
                protocol_id: P::PROTOCOL_ID,
                protocol_version: P::PROTOCOL_VERSION,
                codec_id: P::CODEC_ID,
                export_gen: wire.export_gen,
                endpoint: wire.endpoint,
                advertised_host: wire.advertised_host,
                proxy_gen,
                system: sys.internal_view(),
                self_weak: self_weak.clone(),
                weak_anchor: Arc::new(ProxyWeakAnchor {
                    addr: wire.addr,
                    token: weak_token,
                }),
                strong_refs: AtomicUsize::new(1),
                closed_fast: AtomicBool::new(false),
                bound_nonce: OnceLock::from(conn.peer_nonce()),
                ready_conn: RwLock::new(Some(Arc::clone(&conn))),
                state: Mutex::new(ProxyState {
                    conn: ProxyConnState::Ready(conn),
                    watch_sent: true,
                    unwatch_sent: false,
                    monitors: HashMap::new(),
                    links: HashMap::new(),
                    on_terminate: Vec::new(),
                }),
            }
        })
    }

    fn allocate_closed_pcb<P: Protocol>(
        &self,
        sys: &ActorSystem,
        wire: WireActorRef,
        reason: ExitReason,
    ) -> Arc<ProxyControlBlock> {
        let proxy_gen = self.next_proxy_gen.fetch_add(1, Ordering::Relaxed);
        Arc::new_cyclic(|self_weak| {
            let weak_token: Weak<dyn ProxyToken> = self_weak.clone();
            ProxyControlBlock {
                addr: wire.addr,
                protocol_id: P::PROTOCOL_ID,
                protocol_version: P::PROTOCOL_VERSION,
                codec_id: P::CODEC_ID,
                export_gen: wire.export_gen,
                endpoint: wire.endpoint,
                advertised_host: wire.advertised_host,
                proxy_gen,
                system: sys.internal_view(),
                self_weak: self_weak.clone(),
                weak_anchor: Arc::new(ProxyWeakAnchor {
                    addr: wire.addr,
                    token: weak_token,
                }),
                strong_refs: AtomicUsize::new(1),
                closed_fast: AtomicBool::new(true),
                bound_nonce: OnceLock::new(),
                ready_conn: RwLock::new(None),
                state: Mutex::new(ProxyState {
                    conn: ProxyConnState::Closed(reason),
                    watch_sent: false,
                    unwatch_sent: true,
                    monitors: HashMap::new(),
                    links: HashMap::new(),
                    on_terminate: Vec::new(),
                }),
            }
        })
    }

    /// Returns `true` if a non-closed remote proxy for `addr` is currently tracked (`S62`).
    pub(crate) fn is_proxy_alive(&self, addr: ActorAddr) -> bool {
        let map = self.proxies.lock().unwrap_or_else(|p| p.into_inner());
        let Some(pcb) = map.get(&addr) else {
            return false;
        };
        let st = pcb.state.lock().unwrap_or_else(|p| p.into_inner());
        !matches!(st.conn, ProxyConnState::Closed(_)) && !st.unwatch_sent
    }

    /// Asynchronously waits until any currently tracked remote proxy for `addr`
    /// terminates (`ProxyDown`, `ActorUnpublished`, or link/route disconnect) (`S62`).
    pub(crate) async fn wait_proxy_done(&self, addr: ActorAddr) {
        let Some(pcb) = self.get_existing(addr) else {
            return;
        };
        let notify = Arc::new(tokio::sync::Notify::new());
        let mon_id = crate::actor::lifecycle::allocate_monitor_id();

        struct MonitorCleanupGuard<'a>(&'a ProxyControlBlock, MonitorId);
        impl Drop for MonitorCleanupGuard<'_> {
            fn drop(&mut self) {
                self.0.remove_monitor_entry(self.1);
            }
        }

        // install_monitor_callback publishes the monitor and checks the
        // watch under one state lock. A racing close invokes it immediately.
        // There is just one waiter, so notify_one retains an early permit.
        let _guard = MonitorCleanupGuard(&pcb, mon_id);
        let wake = Arc::clone(&notify);
        pcb.install_monitor_callback(
            mon_id,
            Priority::Normal,
            Box::new(move |_, _| wake.notify_one()),
        );
        notify.notified().await;
    }

    /// Looks up a live remote proxy by [`ActorAddr`] for `ActorSystem::find::<P>`.
    pub(crate) fn find<P: Protocol>(&self, addr: ActorAddr) -> Option<ActorRef<P>> {
        let (pcb, deferred) = {
            let map = self.proxies.lock().unwrap_or_else(|p| p.into_inner());
            let pcb = map.get(&addr)?;
            if pcb.protocol_id != P::PROTOCOL_ID
                || pcb.protocol_version != P::PROTOCOL_VERSION
                || pcb.codec_id != P::CODEC_ID
            {
                return None;
            }
            let mut st = pcb.state.lock().unwrap_or_else(|p| p.into_inner());
            if matches!(st.conn, ProxyConnState::Closed(_)) || st.unwatch_sent {
                return None;
            }
            pcb.strong_refs.fetch_add(1, Ordering::Relaxed);
            let deferred = pcb.ensure_watch_sent_locked(&mut st);
            (Arc::clone(pcb), deferred)
        };
        pcb.dispatch_deferred_control(deferred);
        Some(ActorRef::from_remote(RemoteProxyRef::from_owned_ref(
            pcb,
            P::encode_remote_variant,
        )))
    }

    /// Resolves wire metadata for an active remote proxy when re-propagating an
    /// `ActorRef<P>` over the wire (S23 / S25).
    pub(crate) fn resolve_for_encode(
        &self,
        addr: ActorAddr,
        protocol_id: ProtocolId,
    ) -> Result<WireActorRef, ActorError> {
        let map = self.proxies.lock().unwrap_or_else(|p| p.into_inner());
        let Some(pcb) = map.get(&addr) else {
            return Err(ActorError::with_message(
                ErrorCode::SerializationFailed,
                format!("remote ActorRef {addr} is no longer active"),
            ));
        };
        if pcb.protocol_id != protocol_id {
            return Err(ActorError::new(ErrorCode::ProtocolMismatch));
        }
        Ok(pcb.wire_actor_ref())
    }

    /// Removes `addr` from the registry ONLY if the stored generation matches `proxy_gen`.
    pub(crate) fn remove_if_gen(&self, addr: ActorAddr, proxy_gen: u64) {
        let mut map = self.proxies.lock().unwrap_or_else(|p| p.into_inner());
        if map.get(&addr).is_some_and(|p| p.proxy_gen() == proxy_gen) {
            map.remove(&addr);
        }
    }

    /// Handles an inbound `WireFrame::ProxyDown` frame strictly after all prior
    /// frames on the connection have been dispatched (`R3-BUG-02` nonce-verified).
    pub(crate) fn on_proxy_down(
        &self,
        addr: ActorAddr,
        source_nonce: Option<InstanceNonce>,
        export_gen: ExportGeneration,
        reason: ExitReason,
    ) {
        let pcb = {
            let map = self.proxies.lock().unwrap_or_else(|p| p.into_inner());
            map.get(&addr)
                .filter(|p| {
                    p.export_gen() == export_gen
                        && p.bound_peer_nonce()
                            .is_none_or(|bound| source_nonce == Some(bound))
                })
                .cloned()
        };
        if let Some(p) = pcb {
            p.terminate(reason);
        }
    }

    /// Handles an inbound `WireFrame::ActorUnpublished` frame strictly in order (`R3-BUG-02`).
    pub(crate) fn on_actor_unpublished(
        &self,
        addr: ActorAddr,
        source_nonce: Option<InstanceNonce>,
        export_gen: ExportGeneration,
    ) {
        let pcb = {
            let map = self.proxies.lock().unwrap_or_else(|p| p.into_inner());
            map.get(&addr)
                .filter(|p| {
                    p.export_gen() == export_gen
                        && p.bound_peer_nonce()
                            .is_none_or(|bound| source_nonce == Some(bound))
                })
                .cloned()
        };
        if let Some(p) = pcb {
            p.terminate(ExitReason::Failed(ActorError::new(
                ErrorCode::ActorUnpublished,
            )));
        }
    }

    /// Removes and returns ALL proxies belonging to `peer` in O(K_peer) (`S3P-11`)
    /// without terminating them yet.
    pub(crate) fn take_for_peer(&self, peer: NodeId) -> Vec<Arc<ProxyControlBlock>> {
        let mut map = self.proxies.lock().unwrap_or_else(|p| p.into_inner());
        map.take_for_peer(peer)
    }

    /// Terminates proxies previously removed via [`Self::take_for_peer`].
    pub(crate) fn dispatch_peer_disconnected(affected: Vec<Arc<ProxyControlBlock>>) {
        for pcb in affected {
            pcb.terminate(ExitReason::RemoteLinkUnreachable);
        }
    }

    /// Terminates routed proxies whose static route or relay hop became unreachable (`S59`).
    pub(crate) fn dispatch_route_unreachable(affected: Vec<Arc<ProxyControlBlock>>) {
        let reason = ExitReason::Failed(ActorError::new(ErrorCode::NoRouteToReceivingNode));
        for pcb in affected {
            pcb.terminate(reason.clone());
        }
    }

    /// Terminates ALL proxies belonging to `peer` on disconnect (with
    /// `ExitReason::RemoteLinkUnreachable`).
    #[allow(dead_code)]
    pub(crate) fn on_peer_disconnected(&self, peer: NodeId) {
        let affected = self.take_for_peer(peer);
        Self::dispatch_peer_disconnected(affected);
    }

    /// Terminates and clears all proxies during `ActorSystem::shutdown()`.
    pub(crate) fn clear_all(&self) {
        let all: Vec<Arc<ProxyControlBlock>> = {
            let mut map = self.proxies.lock().unwrap_or_else(|p| p.into_inner());
            map.drain_all()
        };
        for pcb in all {
            pcb.terminate(ExitReason::UserShutdown);
        }
        let residual_slots: Vec<Arc<SpaceWaiterSlot>> = {
            let mut quotas = self
                .connecting_quotas
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            quotas.drain().map(|(_, entry)| entry.space).collect()
        };
        for slot in residual_slots {
            slot.notify_released(usize::MAX);
        }
    }

    /// Returns the number of currently tracked live proxies (for tests/soak).
    #[allow(dead_code)]
    pub(crate) fn len(&self) -> usize {
        self.proxies.lock().unwrap_or_else(|p| p.into_inner()).len()
    }

    pub(crate) fn get_existing(&self, addr: ActorAddr) -> Option<Arc<ProxyControlBlock>> {
        self.proxies
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .get(&addr)
            .cloned()
    }
}

// ── Server-Side RemoteReplySink (Supports Direct, Deferred, & Delegate!) ────

/// Server-side [`ReplySink`] attached to every inbound remote `Request` envelope.
///
/// Works transparently across direct handler return, async handler return,
/// deferred `ResponsePromise::deliver`/`fail`, AND cross-protocol
/// `ResponsePromise::delegate` (because `Reply` type `R` is invariant across
/// delegation!). Dropping without reply automatically bounces `BrokenPromise`
/// or `ReceiverDown` back to the remote requester over the control fast lane.
pub(crate) struct RemoteReplySink {
    sys: ActorSystem,
    peer: NodeId,
    peer_nonce: Option<InstanceNonce>,
    /// Weak fast-path handle to the connection that delivered the request,
    /// bypassing `RemoteManager::peers` lookup on steady-state replies while
    /// seamlessly falling back to canonical lookup on write retirement.
    conn_hint: Weak<ConnectionHandle>,
    source_actor: ActorId,
    dest_actor: Option<ActorId>,
    message_id: MessageId,
    priority: Priority,
    variant_id: VariantId,
    encode_reply: VariantReplyEncodeFn,
    plan_reply: VariantReplyPlanFn,
}

impl RemoteReplySink {
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn new(
        sys: ActorSystem,
        peer: NodeId,
        peer_nonce: Option<InstanceNonce>,
        conn_hint: Weak<ConnectionHandle>,
        source_actor: ActorId,
        dest_actor: Option<ActorId>,
        message_id: MessageId,
        priority: Priority,
        variant_id: VariantId,
        encode_reply: VariantReplyEncodeFn,
        plan_reply: VariantReplyPlanFn,
    ) -> Self {
        Self {
            sys,
            peer,
            peer_nonce,
            conn_hint,
            source_actor,
            dest_actor,
            message_id,
            priority,
            variant_id,
            encode_reply,
            plan_reply,
        }
    }

    #[inline]
    fn send_control_outbound_fast(&self, frame: OutboundFrame) {
        if let Some(nonce) = self.peer_nonce {
            if let Some(conn) = self.conn_hint.upgrade()
                && !conn.is_writes_retired()
            {
                match conn.send_control_outbound_or_return(frame) {
                    Ok(()) => return,
                    Err((SendError::ProxyUnreachable, returned)) => {
                        let _ = self
                            .sys
                            .remote_manager()
                            .send_control_outbound_to_peer_nonce(self.peer, nonce, returned);
                        return;
                    }
                    Err(_) => return,
                }
            }
            let _ = self
                .sys
                .remote_manager()
                .send_control_outbound_to_peer_nonce(self.peer, nonce, frame);
        } else if self.sys.config().allow_indirect_routing {
            let _ = self.sys.remote_manager().send_routed_encoded_frame(
                &self.sys,
                self.peer,
                frame.into_contiguous(),
            );
        } else {
            let _ = self
                .sys
                .remote_manager()
                .send_control_outbound_to_peer(self.peer, frame);
        }
    }

    fn send_err(&self, error: RequestError) {
        let Some(dest_actor) = self.dest_actor else {
            return;
        };
        let frame = WireFrame::ResponseErr(ResponseErrFrame {
            source_actor: Some(self.source_actor),
            dest_actor,
            message_id: self.message_id,
            priority: self.priority,
            error,
        });
        if self.peer_nonce.is_some()
            && let Some(conn) = self.conn_hint.upgrade()
            && !conn.is_writes_retired()
            && conn.send_control_frame(&frame).is_ok()
        {
            return;
        }
        let _ = self.sys.remote_manager().send_control_frame_or_routed(
            &self.sys,
            self.peer,
            self.peer_nonce,
            &frame,
        );
    }
}

impl ReplySink for RemoteReplySink {
    fn deliver_boxed(self: Box<Self>, value: Box<dyn Any + Send>) {
        let Some(dest_actor) = self.dest_actor else {
            return;
        };
        let variant_id = self.variant_id;
        let plan = (self.plan_reply)(variant_id, &*value);
        let mut wire_buf =
            prepare_outbound_wire_buf(8 + 24, 128, self.sys.config().max_frame_size, plan);
        let mut enc = EncodeCtx::new(&self.sys).with_planned_wincode_size(plan.exact_wincode_size);
        let encode_reply = self.encode_reply;
        match WireFrame::encode_response_ok_segmented_in_place(
            &mut wire_buf,
            &mut enc,
            Some(self.source_actor),
            dest_actor,
            self.message_id,
            self.priority,
            |dst, ctx| encode_reply(variant_id, &*value, dst, ctx),
        ) {
            Ok(Some(payload)) => {
                self.send_control_outbound_fast(OutboundFrame::Segmented {
                    header: wire_buf.freeze(),
                    payload,
                });
            }
            Ok(None) => {
                self.send_control_outbound_fast(OutboundFrame::Contiguous(wire_buf.freeze()));
            }
            Err(err) => {
                log::warn!(
                    "failed to encode remote reply for msg {} to {}: {err}",
                    self.message_id,
                    self.peer
                );
                self.send_err(RequestError::Failed(err));
            }
        }
    }

    fn fail_request(self: Box<Self>, error: RequestError) {
        self.send_err(error);
    }

    #[inline]
    fn message_id(&self) -> MessageId {
        self.message_id
    }

    #[inline]
    fn original_sender(&self) -> Option<ActorAddr> {
        self.dest_actor.map(|aid| ActorAddr::new(self.peer, aid))
    }

    #[inline]
    fn priority(&self) -> Priority {
        self.priority
    }

    #[inline]
    fn clock(&self) -> Option<Arc<dyn crate::runtime::Clock>> {
        Some(Arc::clone(self.sys.clock()))
    }

    #[inline]
    fn is_system_shutting_down(&self) -> bool {
        self.sys.is_fully_shutdown()
    }
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};
    use std::sync::Arc;
    use std::time::Duration;

    use bytes::{Bytes, BytesMut};
    use tokio::sync::Notify;

    use crate::actor::{Actor, Context, HandlerDispatch};
    use crate::codec::{DecodeCtx, EncodeCtx, RemoteProtocol, WireDecode, WireEncode};
    use crate::config::{ActorSystemConfig, ListenConfig};
    use crate::error::{ActorError, ErrorCode};
    use crate::id::{
        ApplicationId, CodecId, DeterministicIdentityGenerator, ProtocolId, ProtocolVersion,
        VariantId,
    };
    use crate::mailbox::Priority;
    use crate::protocol::{Payload, Protocol, RequestMessage, stable_protocol_id};
    use crate::remote::frame::{ResponseOkFrame, WireFrame};
    use crate::request::MessageId;
    use crate::request::promise::{RawReplyRoute, ResponsePromise};
    use crate::runtime::ActorSystem;

    #[derive(Clone, Debug)]
    struct SlowEcho(u32);

    #[derive(Clone, Debug)]
    enum EchoProto {
        Echo(SlowEcho),
    }

    impl Protocol for EchoProto {
        const WIRE_NAME: &'static str = "raf.test.s23.echo";
        const PROTOCOL_ID: ProtocolId = stable_protocol_id(Self::WIRE_NAME);
        const PROTOCOL_VERSION: ProtocolVersion = ProtocolVersion::V1;
        const CODEC_ID: CodecId = CodecId::RAF_BINARY;
        type BlockingMessage = Self;

        fn into_blocking_message(payload: Payload<Self>, _: Option<RawReplyRoute>) -> Self {
            match payload {
                Payload::Owned(v) => v,
                Payload::Shared(_) => Self::Echo(SlowEcho(0)),
            }
        }

        fn encode_remote_variant(
            &self,
            dst: &mut BytesMut,
            ctx: &mut EncodeCtx<'_>,
        ) -> Result<VariantId, ActorError> {
            <Self as RemoteProtocol>::encode_variant(self, dst, ctx)
        }
    }

    impl RequestMessage<EchoProto> for SlowEcho {
        type Reply = u32;
        const VARIANT_ID: VariantId = VariantId::new(1);

        fn into_protocol(self) -> EchoProto {
            EchoProto::Echo(self)
        }

        fn decode_remote_reply(
            src: &mut &[u8],
            ctx: &mut DecodeCtx<'_>,
        ) -> Result<u32, ActorError> {
            u32::wire_decode(src, ctx)
        }
    }

    impl RemoteProtocol for EchoProto {
        fn encode_variant(
            msg: &Self,
            dst: &mut BytesMut,
            ctx: &mut EncodeCtx<'_>,
        ) -> Result<VariantId, ActorError> {
            match msg {
                Self::Echo(SlowEcho(v)) => {
                    v.wire_encode(dst, ctx)?;
                    Ok(VariantId::new(1))
                }
            }
        }

        fn decode_variant(
            variant_id: VariantId,
            src: &mut &[u8],
            ctx: &mut DecodeCtx<'_>,
        ) -> Result<Self, ActorError> {
            if variant_id != VariantId::new(1) {
                return Err(ActorError::new(ErrorCode::ProtocolMismatch));
            }
            Ok(Self::Echo(SlowEcho(u32::wire_decode(src, ctx)?)))
        }

        fn encode_reply_for_variant(
            variant_id: VariantId,
            reply: &dyn std::any::Any,
            dst: &mut BytesMut,
            ctx: &mut EncodeCtx<'_>,
        ) -> Result<(), ActorError> {
            if variant_id != VariantId::new(1) {
                return Err(ActorError::new(ErrorCode::ProtocolMismatch));
            }
            let val = reply
                .downcast_ref::<u32>()
                .ok_or_else(|| ActorError::new(ErrorCode::ProtocolMismatch))?;
            val.wire_encode(dst, ctx)
        }
    }

    struct HeldEchoActor {
        release: Arc<Notify>,
        entered: Arc<Notify>,
        held: Option<(u32, ResponsePromise<u32>)>,
    }

    impl Actor for HeldEchoActor {
        type Protocol = EchoProto;
    }

    impl HandlerDispatch for HeldEchoActor {
        const IS_SYNC: bool = false;

        fn dispatch_sync(
            &mut self,
            _ctx: &mut Context<Self>,
            _payload: Payload<EchoProto>,
            _reply: Option<RawReplyRoute>,
        ) {
        }

        async fn dispatch_async(
            &mut self,
            _ctx: &mut Context<Self>,
            payload: Payload<EchoProto>,
            reply: Option<RawReplyRoute>,
        ) {
            if let Payload::Owned(EchoProto::Echo(SlowEcho(v))) = payload {
                let promise = ResponsePromise::<u32>::from_raw_route(reply);
                self.held = Some((v, promise));
                self.entered.notify_waiters();
                self.release.notified().await;
                if let Some((val, p)) = self.held.take() {
                    p.deliver(val + 1000);
                }
            }
        }
    }

    fn sys_node(id: u64, nonce: u64) -> ActorSystem {
        let cfg = ActorSystemConfig {
            application_id: ApplicationId::new(230),
            node_id_generator: Some(DeterministicIdentityGenerator::new(id, nonce).into_arc()),
            ..Default::default()
        };
        ActorSystem::new(cfg).unwrap()
    }

    #[tokio::test]
    async fn deferred_unwatch_during_last_ref_handoff_does_not_orphan_wait_actor_done() {
        use std::sync::atomic::Ordering;
        let a = sys_node(1, 100);
        let b = sys_node(2, 200);
        let ep = b
            .open(ListenConfig::tcp(SocketAddr::from(([127, 0, 0, 1], 0))))
            .await
            .unwrap();
        let actor = b
            .spawn_ready(HeldEchoActor {
                release: Arc::new(Notify::new()),
                entered: Arc::new(Notify::new()),
                held: None,
            })
            .await
            .unwrap();
        b.publish(actor.clone(), ep).await.unwrap();
        let proxy = a.remote_actor::<EchoProto>(ep.addr).await.unwrap();
        let addr = proxy.addr();
        let registry = a.remote_manager().proxy_registry();
        let pcb = registry.get_existing(addr).unwrap();
        let conn = a.remote_manager().get_connection(b.node_id()).unwrap();
        let deadline = Duration::from_secs(2);

        // Model the exact gap between the last proxy's fetch_sub and
        // maybe_unwatch_and_gc acquiring the registry. An old unwatch is
        // already in flight for the same address and export generation.
        registry
            .pending_deferred_unwatches
            .fetch_add(1, Ordering::SeqCst);
        assert_eq!(pcb.strong_refs.fetch_sub(1, Ordering::AcqRel), 1);
        pcb.dispatch_deferred_control(Some((
            Some(conn.peer_nonce()),
            WireFrame::ProxyUnwatch {
                target: addr.actor_id,
                export_gen: pcb.export_gen,
            },
        )));
        pcb.strong_refs.fetch_add(1, Ordering::Relaxed);
        // Ping on the same control FIFO is a fence for the server's watcher set.
        conn.measure_ping_rtt(deadline).await.unwrap();
        assert_eq!(
            b.remote_manager()
                .export_table()
                .export_gen_and_has_watcher_for_test(addr.actor_id, a.node_id(),),
            Some((pcb.export_gen, true))
        );

        {
            let mut cancelled = Box::pin(a.wait_actor_done(addr));
            std::future::poll_fn(|cx| {
                assert!(cancelled.as_mut().poll(cx).is_pending());
                std::task::Poll::Ready(())
            })
            .await;
        }
        assert!(pcb.state.lock().unwrap().monitors.is_empty());
        let mut wait = Box::pin(a.wait_actor_done(addr));
        std::future::poll_fn(|cx| {
            assert!(wait.as_mut().poll(cx).is_pending());
            std::task::Poll::Ready(())
        })
        .await;
        drop(proxy);
        b.unpublish(&actor).unwrap();
        tokio::time::timeout(deadline, wait).await.unwrap();
        assert_eq!(registry.len(), 0);
        a.shutdown().await.unwrap();
        b.shutdown().await.unwrap();
    }

    #[tokio::test]
    async fn spoofed_response_from_wrong_peer_is_dropped_and_proxy_unwatch_cleans_server() {
        let sys_a = sys_node(1, 100);
        let sys_b = sys_node(2, 200);
        let sys_c = sys_node(3, 300);

        let ep_a = sys_a
            .open(ListenConfig::tcp(SocketAddr::new(
                IpAddr::V4(Ipv4Addr::LOCALHOST),
                0,
            )))
            .await
            .unwrap();
        let ep_b = sys_b
            .open(ListenConfig::tcp(SocketAddr::new(
                IpAddr::V4(Ipv4Addr::LOCALHOST),
                0,
            )))
            .await
            .unwrap();

        let entered = Arc::new(Notify::new());
        let release = Arc::new(Notify::new());
        let b_actor = sys_b
            .spawn_ready(HeldEchoActor {
                release: Arc::clone(&release),
                entered: Arc::clone(&entered),
                held: None,
            })
            .await
            .unwrap();
        sys_b.publish(b_actor.clone(), ep_b).await.unwrap();

        // Connect C -> A so C holds a live authenticated connection to A!
        let _ = sys_c.connect(ep_a.addr).await.unwrap();
        tokio::time::sleep(Duration::from_millis(20)).await;

        // A looks up B's default actor (sends ONE ProxyWatch!)
        let proxy_b = sys_a.remote_actor::<EchoProto>(ep_b.addr).await.unwrap();
        tokio::time::sleep(Duration::from_millis(30)).await;
        assert_eq!(sys_a.remote_manager().proxy_registry().len(), 1);

        // A's AsyncClient issues a real request to B (message_id == 1, expected_peer == Node 2!)
        let client = sys_a.async_client();
        let req_fut = client
            .mail(SlowEcho(42))
            .request(&proxy_b, Duration::from_secs(5));
        entered.notified().await;

        // Node C (wrong peer Node 3!) injects a FORGED ResponseOk targeting A's client ActorId & MessageId 1!
        let conn_c_to_a = sys_c
            .remote_manager()
            .get_connection(sys_a.node_id())
            .unwrap();
        let mut forged_payload = BytesMut::new();
        let mut enc_c = EncodeCtx::new(&sys_c);
        999_999u32
            .wire_encode(&mut forged_payload, &mut enc_c)
            .unwrap();
        conn_c_to_a
            .send_control_frame(&WireFrame::ResponseOk(ResponseOkFrame {
                source_actor: None,
                dest_actor: client.addr().actor_id,
                message_id: MessageId::from_raw(1),
                priority: Priority::High,
                payload: forged_payload.freeze(),
            }))
            .unwrap();

        // Give forged frame time to arrive and be verified/dropped by A!
        tokio::time::sleep(Duration::from_millis(40)).await;

        // Now release B's authentic reply (42 + 1000 == 1042)!
        release.notify_waiters();
        let authentic = req_fut.await.expect("authentic reply from B");
        assert_eq!(
            authentic, 1042,
            "forged response from wrong peer C MUST be discarded in O(1)"
        );

        // Verify ProxyUnwatch: monitor proxy, demonitor, drop all refs -> ProxyRegistry shrinks to 0!
        let mid = client.monitor(&proxy_b);
        drop(proxy_b);
        // Monitor still holds proxy alive in ProxyRegistry!
        assert_eq!(sys_a.remote_manager().proxy_registry().len(), 1);
        client.demonitor(mid);
        // Now refs == 0 && monitors == 0 -> ProxyUnwatch sent & ProxyRegistry evicted!
        assert_eq!(sys_a.remote_manager().proxy_registry().len(), 0);

        // Also test wrong-target unknown MessageId dropped cleanly without breaking the connection!
        conn_c_to_a
            .send_control_frame(&WireFrame::ResponseOk(ResponseOkFrame {
                source_actor: None,
                dest_actor: client.addr().actor_id,
                message_id: MessageId::from_raw(99999),
                priority: Priority::Normal,
                payload: Bytes::from_static(b"junk"),
            }))
            .unwrap();
        // Verify A <-> C connection remains healthy and A still tracks C as live.
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert!(
            sys_a
                .remote_manager()
                .get_connection(sys_c.node_id())
                .is_some(),
            "unknown MessageId response must be silently discarded without killing peer connection"
        );

        sys_c.shutdown().await.unwrap();
        sys_a.shutdown().await.unwrap();
        sys_b.shutdown().await.unwrap();
    }

    #[tokio::test]
    async fn c2_stale_or_retired_conn_cannot_regress_ready_proxy_and_ready_promotes_connecting() {
        use std::sync::atomic::{AtomicBool, Ordering as AtomicOrdering};

        use super::{ProxyConnState, WireActorRef};
        use crate::id::{ActorAddr, ActorId, ExportGeneration, InstanceNonce, NodeId};
        use crate::remote::AdvertisedEndpoint;
        use crate::remote::connection::ConnectionHandle;
        use crate::remote::frame::FrameDecoder;
        use crate::remote::transport::TransportStream;

        let sys_a = ActorSystem::new(ActorSystemConfig {
            node_id_generator: Some(Arc::new(DeterministicIdentityGenerator::new(11, 1100))),
            ..ActorSystemConfig::default()
        })
        .unwrap();

        let peer_node = NodeId::new(22);
        let peer_nonce = InstanceNonce::new(2201);
        let make_conn = |attempt_id: u64, seq: u64| {
            let sys = sys_a.clone();
            async move {
                let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
                let addr = listener.local_addr().unwrap();
                let (cli, _srv) =
                    tokio::join!(tokio::net::TcpStream::connect(addr), listener.accept());
                let max_frame = sys.config().max_frame_size;
                let conn = ConnectionHandle::spawn(
                    sys,
                    peer_node,
                    peer_nonce,
                    attempt_id,
                    true,
                    TransportStream::Plain(cli.unwrap()),
                    FrameDecoder::new(max_frame),
                    Arc::new(|_, _| {}),
                    Arc::new(|_, _, _| {}),
                );
                conn.set_install_seq(seq);
                (conn, _srv.unwrap().0)
            }
        };

        let (conn1, _srv1) = make_conn(1, 1).await;
        let (conn2, _srv2) = make_conn(2, 2).await;

        let registry = sys_a.remote_manager().proxy_registry();
        let addr1 = ActorAddr::new(peer_node, ActorId::new(501));
        let wire1 = WireActorRef {
            addr: addr1,
            protocol_id: EchoProto::PROTOCOL_ID,
            export_gen: ExportGeneration::new(1),
            endpoint: AdvertisedEndpoint::tcp("127.0.0.1:9999".parse().unwrap()),
            advertised_host: None,
        };

        // 1. Create Connecting proxy, then call `get_or_create_ready_proxy` with `conn1`:
        //    must promote the existing Connecting proxy to Ready(conn1) (M-proxy fix).
        let (connecting_ref, is_conn) = registry
            .get_or_create_connecting_proxy::<EchoProto>(
                &sys_a,
                wire1.clone(),
                EchoProto::encode_remote_variant,
            )
            .unwrap();
        assert!(is_conn);
        let ready_ref = registry
            .get_or_create_ready_proxy::<EchoProto>(
                &sys_a,
                wire1.clone(),
                Arc::clone(&conn1),
                EchoProto::encode_remote_variant,
            )
            .unwrap();
        let pcb1 = registry
            .proxies
            .lock()
            .unwrap()
            .get(&addr1)
            .cloned()
            .unwrap();
        {
            let st = pcb1.state.lock().unwrap();
            assert!(
                matches!(&st.conn, ProxyConnState::Ready(c) if c.attempt_id() == 1),
                "get_or_create_ready_proxy must promote existing Connecting proxy to Ready(conn1)"
            );
        }

        // 2. Promote to newer `conn2` (install_seq = 2 > 1).
        registry.promote_connecting_for_peer(peer_node, Arc::clone(&conn2));
        {
            let st = pcb1.state.lock().unwrap();
            assert!(matches!(&st.conn, ProxyConnState::Ready(c) if c.attempt_id() == 2));
        }

        // 3. Stale `conn1` (install_seq = 1 < 2) MUST NOT regress `pcb1` back to `conn1`!
        registry.promote_connecting_for_peer(peer_node, Arc::clone(&conn1));
        {
            let st = pcb1.state.lock().unwrap();
            assert!(
                matches!(&st.conn, ProxyConnState::Ready(c) if c.attempt_id() == 2),
                "C2: lower install_seq conn MUST NOT regress newer Ready proxy"
            );
        }

        // 4. Retired/closed `conn1` MUST NOT touch `pcb1` OR kill a fresh Connecting proxy `pcb2`!
        let addr2 = ActorAddr::new(peer_node, ActorId::new(502));
        let wire2 = WireActorRef {
            addr: addr2,
            protocol_id: EchoProto::PROTOCOL_ID,
            export_gen: ExportGeneration::new(1),
            endpoint: AdvertisedEndpoint::tcp("127.0.0.1:9999".parse().unwrap()),
            advertised_host: None,
        };
        let (connecting_ref2, _) = registry
            .get_or_create_connecting_proxy::<EchoProto>(
                &sys_a,
                wire2,
                EchoProto::encode_remote_variant,
            )
            .unwrap();
        let pcb2 = registry
            .proxies
            .lock()
            .unwrap()
            .get(&addr2)
            .cloned()
            .unwrap();
        conn1.retire_writes();
        conn1.close();
        registry.promote_connecting_for_peer(peer_node, Arc::clone(&conn1));
        assert!(
            pcb1.closed_reason().is_none(),
            "C2: stale closed conn promotion must not close newer Ready proxy"
        );
        assert!(
            pcb2.closed_reason().is_none(),
            "C2: stale closed conn promotion must not kill fresh Connecting proxy"
        );

        // 5. H5: dropping all strong refs on Ready proxy seals it (`Unreachable`),
        //    clears `ready_conn`, and fires `on_terminate` hooks!
        let term_fired = Arc::new(AtomicBool::new(false));
        let term_fired_cl = Arc::clone(&term_fired);
        let _hook = pcb1.attach_on_terminate(move |reason| {
            if *reason == crate::error::ExitReason::Unreachable {
                term_fired_cl.store(true, AtomicOrdering::Release);
            }
        });
        drop(connecting_ref);
        drop(ready_ref);
        assert_eq!(
            pcb1.closed_reason(),
            Some(crate::error::ExitReason::Unreachable),
            "H5: evicted Ready proxy must transition to Closed(Unreachable)"
        );
        assert!(
            pcb1.ready_conn.read().unwrap().is_none(),
            "H5: evicted Ready proxy must clear ready_conn to drop Arc<ConnectionHandle>"
        );
        assert!(
            term_fired.load(AtomicOrdering::Acquire),
            "H5: evicted Ready proxy must fire on_terminate callbacks"
        );

        drop(connecting_ref2);
        conn2.close();
        sys_a.shutdown().await.unwrap();
    }

    #[tokio::test]
    async fn h7_send_control_frame_confirmed_until_obeys_single_total_timeout() {
        use std::time::Instant;

        use crate::id::{ActorId, InstanceNonce, NodeId};
        use crate::remote::connection::ConnectionHandle;
        use crate::remote::frame::FrameDecoder;
        use crate::remote::transport::TransportStream;

        let cfg = ActorSystemConfig {
            max_frame_size: 4 * 1024 * 1024,
            ..ActorSystemConfig::default()
        };
        let sys = ActorSystem::new(cfg).unwrap();

        // Constrain socket buffers on both ends and NEVER read on the server so
        // `write_all` blocks after the writer commits to the confirmed frame.
        let srv_sock = tokio::net::TcpSocket::new_v4().unwrap();
        let _ = srv_sock.set_recv_buffer_size(4096);
        srv_sock.bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let listener = srv_sock.listen(1).unwrap();
        let addr = listener.local_addr().unwrap();

        let cli_sock = tokio::net::TcpSocket::new_v4().unwrap();
        let _ = cli_sock.set_send_buffer_size(4096);
        let (cli_res, srv_res) = tokio::join!(cli_sock.connect(addr), listener.accept());
        let _stalled_srv = srv_res.unwrap().0;

        let max_frame = sys.config().max_frame_size;
        let conn = ConnectionHandle::spawn(
            sys.clone(),
            NodeId::new(99),
            InstanceNonce::new(9901),
            1,
            true,
            TransportStream::Plain(cli_res.unwrap()),
            FrameDecoder::new(max_frame),
            Arc::new(|_, _| {}),
            Arc::new(|_, _, _| {}),
        );

        // Pre-fill the kernel TCP send + recv window with an unconfirmed control frame
        // so the subsequent confirmed frame stalls in `write_all` right after commit.
        let filler = WireFrame::ResponseOk(ResponseOkFrame {
            source_actor: None,
            dest_actor: ActorId::new(1),
            message_id: MessageId::from_raw(1),
            priority: Priority::High,
            payload: Bytes::from(vec![0xABu8; 512 * 1024]),
        });
        let _ = conn.send_control_frame(&filler);
        tokio::time::sleep(Duration::from_millis(15)).await;

        let big_confirmed = WireFrame::ResponseOk(ResponseOkFrame {
            source_actor: None,
            dest_actor: ActorId::new(1),
            message_id: MessageId::from_raw(2),
            priority: Priority::High,
            payload: Bytes::from(vec![0xCDu8; 1024 * 1024]),
        });
        let (_cancel_tx, mut cancel_rx) = tokio::sync::watch::channel(None);
        let timeout = Duration::from_millis(90);
        let start = Instant::now();
        let res = conn
            .send_control_frame_confirmed_until(&big_confirmed, timeout, &mut cancel_rx)
            .await;
        let elapsed = start.elapsed();

        assert_eq!(res.unwrap_err().code, ErrorCode::RequestTimeout);
        assert!(
            elapsed >= Duration::from_millis(75) && elapsed < Duration::from_millis(165),
            "H7: confirmed write timeout must stay within single total budget (~90ms, never 2x=180ms); elapsed={elapsed:?}"
        );

        conn.close();
        sys.shutdown().await.unwrap();
    }

    #[test]
    fn oversized_alignment_offset_is_ignored() {
        let plan = super::WireEncodePlan::new(Some(8192), Some((usize::MAX, 0)));
        let buf = super::prepare_outbound_wire_buf(54, 192, 65536, plan);
        assert!(buf.is_empty());
        assert!(buf.capacity() >= 54 + 8192);

        for hint in [65536, usize::MAX] {
            let plan = super::WireEncodePlan::new(Some(hint), Some((12, 0)));
            let buf = super::prepare_outbound_wire_buf(54, 192, 65536, plan);
            assert!(buf.is_empty());
            assert_eq!(buf.capacity(), 192);
        }
    }

    #[test]
    fn prepare_outbound_wire_buf_achieves_exact_32b_relative_alignment() {
        for frame_hdr_len in [32usize, 46, 54] {
            for body_off in [4usize, 12, 20] {
                for src_mod in 0u8..32 {
                    let plan = super::WireEncodePlan::new(
                        Some(body_off + 8192),
                        Some((body_off, src_mod)),
                    );
                    let buf = super::prepare_outbound_wire_buf(frame_hdr_len, 192, 64 * 1024, plan);
                    assert!(buf.is_empty());
                    assert!(buf.capacity() >= frame_hdr_len + body_off + 8192);
                    let dst_mod = (buf.as_ptr().addr() + frame_hdr_len + body_off) & 31;
                    assert_eq!(dst_mod, usize::from(src_mod));
                }
            }
        }
    }

    #[tokio::test]
    async fn r4_proxy_registry_validates_protocol_version_and_codec_id() {
        #[derive(Clone, Debug)]
        enum EchoProtoV2 {
            Echo(u32),
        }
        impl Protocol for EchoProtoV2 {
            const WIRE_NAME: &'static str = EchoProto::WIRE_NAME;
            const PROTOCOL_ID: ProtocolId = EchoProto::PROTOCOL_ID;
            const PROTOCOL_VERSION: ProtocolVersion = ProtocolVersion::new(2);
            const CODEC_ID: CodecId = CodecId::RAF_BINARY;
            type BlockingMessage = Self;
            fn into_blocking_message(payload: Payload<Self>, _: Option<RawReplyRoute>) -> Self {
                match payload {
                    Payload::Owned(v) => v,
                    Payload::Shared(_) => Self::Echo(0),
                }
            }
            fn encode_remote_variant(
                &self,
                dst: &mut BytesMut,
                ctx: &mut EncodeCtx<'_>,
            ) -> Result<VariantId, ActorError> {
                <Self as RemoteProtocol>::encode_variant(self, dst, ctx)
            }
        }
        impl RemoteProtocol for EchoProtoV2 {
            fn encode_variant(
                msg: &Self,
                dst: &mut BytesMut,
                ctx: &mut EncodeCtx<'_>,
            ) -> Result<VariantId, ActorError> {
                let Self::Echo(v) = msg;
                v.wire_encode(dst, ctx)?;
                Ok(VariantId::new(1))
            }
            fn decode_variant(
                _: VariantId,
                src: &mut &[u8],
                ctx: &mut DecodeCtx<'_>,
            ) -> Result<Self, ActorError> {
                Ok(Self::Echo(u32::wire_decode(src, ctx)?))
            }
        }

        #[derive(Clone, Debug)]
        enum EchoProtoWrongCodec {
            Echo(u32),
        }
        impl Protocol for EchoProtoWrongCodec {
            const WIRE_NAME: &'static str = EchoProto::WIRE_NAME;
            const PROTOCOL_ID: ProtocolId = EchoProto::PROTOCOL_ID;
            const PROTOCOL_VERSION: ProtocolVersion = ProtocolVersion::V1;
            const CODEC_ID: CodecId = CodecId::WINCODE_SERDE;
            type BlockingMessage = Self;
            fn into_blocking_message(payload: Payload<Self>, _: Option<RawReplyRoute>) -> Self {
                match payload {
                    Payload::Owned(v) => v,
                    Payload::Shared(_) => Self::Echo(0),
                }
            }
            fn encode_remote_variant(
                &self,
                dst: &mut BytesMut,
                ctx: &mut EncodeCtx<'_>,
            ) -> Result<VariantId, ActorError> {
                <Self as RemoteProtocol>::encode_variant(self, dst, ctx)
            }
        }
        impl RemoteProtocol for EchoProtoWrongCodec {
            fn encode_variant(
                msg: &Self,
                dst: &mut BytesMut,
                ctx: &mut EncodeCtx<'_>,
            ) -> Result<VariantId, ActorError> {
                let Self::Echo(v) = msg;
                v.wire_encode(dst, ctx)?;
                Ok(VariantId::new(1))
            }
            fn decode_variant(
                _: VariantId,
                src: &mut &[u8],
                ctx: &mut DecodeCtx<'_>,
            ) -> Result<Self, ActorError> {
                Ok(Self::Echo(u32::wire_decode(src, ctx)?))
            }
        }

        struct SimpleEchoActor;
        impl Actor for SimpleEchoActor {
            type Protocol = EchoProto;
        }
        impl HandlerDispatch for SimpleEchoActor {
            const IS_SYNC: bool = true;
            fn dispatch_sync(
                &mut self,
                _ctx: &mut Context<Self>,
                _payload: Payload<EchoProto>,
                _reply_route: Option<RawReplyRoute>,
            ) {
            }
            async fn dispatch_async(
                &mut self,
                _ctx: &mut Context<Self>,
                _payload: Payload<EchoProto>,
                _reply_route: Option<RawReplyRoute>,
            ) {
            }
        }

        let srv = sys_node(81, 8100);
        let cli = sys_node(82, 8200);
        let ep = srv
            .open(ListenConfig::tcp("127.0.0.1:0".parse().unwrap()))
            .await
            .unwrap();
        let actor = srv.spawn_ready(SimpleEchoActor).await.unwrap();
        srv.publish(actor.clone(), ep).await.unwrap();

        let proxy = cli.remote_actor::<EchoProto>(ep.addr).await.unwrap();
        let remote_addr = proxy.addr();
        let proxies = cli.remote_manager().proxy_registry();

        // Matching `(ProtocolId, ProtocolVersion, CodecId)` succeeds.
        assert!(cli.find::<EchoProto>(remote_addr).is_some());

        // Same `ProtocolId` with different `ProtocolVersion` or `CodecId` MUST be rejected (`R4`).
        assert!(cli.find::<EchoProtoV2>(remote_addr).is_none());
        assert!(cli.find::<EchoProtoWrongCodec>(remote_addr).is_none());

        let conn = cli
            .remote_manager()
            .get_connection(srv.node_id())
            .expect("active peer connection");
        let wire = crate::codec::WireActorRef {
            addr: remote_addr,
            protocol_id: EchoProto::PROTOCOL_ID,
            export_gen: crate::id::ExportGeneration::INITIAL,
            endpoint: ep,
            advertised_host: None,
        };
        assert_eq!(
            proxies
                .get_or_create_ready_proxy::<EchoProtoV2>(
                    &cli,
                    wire.clone(),
                    Arc::clone(&conn),
                    EchoProtoV2::encode_remote_variant,
                )
                .unwrap_err()
                .code,
            ErrorCode::ProtocolMismatch
        );
        assert_eq!(
            proxies
                .get_or_create_ready_proxy::<EchoProtoWrongCodec>(
                    &cli,
                    wire.clone(),
                    conn,
                    EchoProtoWrongCodec::encode_remote_variant,
                )
                .unwrap_err()
                .code,
            ErrorCode::ProtocolMismatch
        );
        assert_eq!(
            proxies
                .get_or_create_routed_proxy::<EchoProtoWrongCodec>(
                    &cli,
                    wire.clone(),
                    EchoProtoWrongCodec::encode_remote_variant,
                )
                .unwrap_err()
                .code,
            ErrorCode::ProtocolMismatch
        );
        assert_eq!(
            proxies
                .get_or_create_connecting_proxy::<EchoProtoV2>(
                    &cli,
                    wire,
                    EchoProtoV2::encode_remote_variant,
                )
                .unwrap_err()
                .code,
            ErrorCode::ProtocolMismatch
        );

        drop(proxy);
        cli.shutdown().await.unwrap();
        srv.shutdown().await.unwrap();
    }

    #[tokio::test]
    async fn wl_b6_proxy_terminate_and_gc_survive_panicking_callbacks() {
        use std::sync::atomic::{AtomicBool, Ordering};

        use crate::error::ExitReason;

        struct PanicTestEchoActor;
        impl Actor for PanicTestEchoActor {
            type Protocol = EchoProto;
        }
        impl HandlerDispatch for PanicTestEchoActor {
            const IS_SYNC: bool = true;
            fn dispatch_sync(
                &mut self,
                _ctx: &mut Context<Self>,
                _payload: Payload<EchoProto>,
                _reply_route: Option<RawReplyRoute>,
            ) {
            }
            async fn dispatch_async(
                &mut self,
                _ctx: &mut Context<Self>,
                _payload: Payload<EchoProto>,
                _reply_route: Option<RawReplyRoute>,
            ) {
            }
        }

        let srv = ActorSystem::new(ActorSystemConfig::default()).unwrap();
        let cli = ActorSystem::new(ActorSystemConfig::default()).unwrap();

        let ep = srv
            .open(ListenConfig::tcp(SocketAddr::new(
                IpAddr::V4(Ipv4Addr::LOCALHOST),
                0,
            )))
            .await
            .unwrap();
        let ep_b = srv
            .open(ListenConfig::tcp(SocketAddr::new(
                IpAddr::V4(Ipv4Addr::LOCALHOST),
                0,
            )))
            .await
            .unwrap();
        let actor_a = srv.spawn_ready(PanicTestEchoActor).await.unwrap();
        let actor_b = srv.spawn_ready(PanicTestEchoActor).await.unwrap();
        srv.publish(actor_a.clone(), ep).await.unwrap();
        srv.publish(actor_b.clone(), ep_b).await.unwrap();

        // 1. `ProxyControlBlock::terminate` must survive a panicking monitor callback
        //    and a panicking `on_terminate` callback, still notifying all remaining ones.
        let proxy_a = cli.remote_actor::<EchoProto>(ep.addr).await.unwrap();
        let pcb_a = cli
            .remote_manager()
            .proxy_registry()
            .get_existing(proxy_a.addr())
            .expect("proxy_a tracked");

        let mon_ok = Arc::new(AtomicBool::new(false));
        let mon_ok_c = Arc::clone(&mon_ok);
        let term_ok = Arc::new(AtomicBool::new(false));
        let term_ok_c = Arc::clone(&term_ok);

        pcb_a.install_monitor_callback(
            crate::actor::lifecycle::allocate_monitor_id(),
            Priority::Normal,
            Box::new(|_, _| panic!("deliberate monitor callback panic")),
        );
        pcb_a.install_monitor_callback(
            crate::actor::lifecycle::allocate_monitor_id(),
            Priority::Normal,
            Box::new(move |_, _| mon_ok_c.store(true, Ordering::SeqCst)),
        );
        let _ = pcb_a.attach_on_terminate(|_| panic!("deliberate terminate callback panic"));
        let _ = pcb_a.attach_on_terminate(move |_| term_ok_c.store(true, Ordering::SeqCst));

        pcb_a.terminate(ExitReason::Normal);
        assert!(
            mon_ok.load(Ordering::SeqCst),
            "remaining monitor callback must run even if an earlier callback panics"
        );
        assert!(
            term_ok.load(Ordering::SeqCst),
            "remaining on_terminate callback must run even if an earlier callback panics"
        );

        // 2. `ProxyControlBlock::maybe_unwatch_and_gc` must also survive panicking
        //    `on_terminate` callbacks and invoke all remaining ones.
        let proxy_b = cli.remote_actor::<EchoProto>(ep_b.addr).await.unwrap();
        let pcb_b = cli
            .remote_manager()
            .proxy_registry()
            .get_existing(proxy_b.addr())
            .expect("proxy_b tracked");
        let gc_ok = Arc::new(AtomicBool::new(false));
        let gc_ok_c = Arc::clone(&gc_ok);
        let _ = pcb_b.attach_on_terminate(|_| panic!("deliberate gc callback panic"));
        let _ = pcb_b.attach_on_terminate(move |_| gc_ok_c.store(true, Ordering::SeqCst));

        drop(proxy_b);
        assert!(
            gc_ok.load(Ordering::SeqCst),
            "remaining on_terminate callback must run during maybe_unwatch_and_gc"
        );

        drop(proxy_a);
        cli.shutdown().await.unwrap();
        srv.shutdown().await.unwrap();
    }
}
