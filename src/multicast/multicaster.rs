//! Local [`Multicaster<P>`] fan-out primitive and zero-allocation
//! [`BroadcastReport`].
//!
//! Design invariants (SPEC §11.2 & §11.4, Q69 & Q79):
//! - Holds **strong** [`ActorRef<P>`] handles to subscribers (matching CAF's
//!   strong group keepalive so background subscribers do not unexpectedly exit
//!   with `Unreachable`).
//! - Attaches lightweight `attach_on_terminate` atomic flags on `subscribe` so
//!   terminated subscribers are lazily compacted out without requiring the
//!   host to be an Actor or implement `on_watched_down`.
//! - Zero-clone fan-out via `Payload::Shared(Arc<P>)` and zero-allocation
//!   [`BroadcastReport`].

use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use crate::actor::{Actor, ActorRef, Context};
use crate::blocking::{BlockingActor, BlockingCtx};
use crate::error::SendError;
use crate::id::ActorAddr;
use crate::mailbox::{Envelope, MessageOrigin, Priority};
use crate::protocol::{BroadcastPayload, Payload, Protocol};
use crate::runtime::control_block::AttachmentId;

/// Stack-allocated, zero-heap-allocation aggregate report returned by
/// [`Multicaster`] fan-out operations.
#[derive(Clone, Copy, PartialEq, Eq, Default, Debug)]
pub struct BroadcastReport {
    /// Number of subscribers whose mailbox / send queue accepted the message.
    pub accepted: usize,
    /// Number of subscribers skipped because their bounded mailbox or remote
    /// write queue was full.
    pub mailbox_full: usize,
    /// Number of subscribers skipped (and lazily pruned) because they had
    /// terminated or closed.
    pub closed: usize,
    /// Number of remote subscribers skipped because encoding or framing the
    /// broadcast payload failed (e.g. `FrameTooLarge` or unexported embedded
    /// `ActorRef`).
    pub encode_failed: usize,
}

struct MemberSlot<P: Protocol> {
    slot_id: u64,
    addr: ActorAddr,
    actor: ActorRef<P>,
    attachment_id: AttachmentId,
}

#[derive(Default)]
struct DeadTrackerSync {
    /// Slots whose `on_terminate` callback already incremented `dead_count`
    /// and have not yet been removed from `Multicaster::members`.
    fired_unclaimed: HashSet<u64>,
    /// Slots removed from `Multicaster::members` after `detach_on_terminate`
    /// returned `false` while their `on_terminate` callback was still in flight.
    /// When that callback executes, it consumes its entry here instead of
    /// incrementing `dead_count` (`BUG-03`).
    cancelled_in_flight: HashSet<u64>,
}

/// Shared dead-subscriber tracker preserving `GP1`'s zero per-member allocation
/// and lock-free `len()` / `is_empty()` / `push()` hot paths while closing the
/// in-flight `detach_on_terminate() == false` counter race (`BUG-03`).
struct DeadTracker {
    dead_count: AtomicUsize,
    sync: Mutex<DeadTrackerSync>,
}

impl DeadTracker {
    fn new() -> Self {
        Self {
            dead_count: AtomicUsize::new(0),
            sync: Mutex::new(DeadTrackerSync::default()),
        }
    }

    fn on_member_terminated(&self, slot_id: u64) {
        let mut st = self.sync.lock().unwrap_or_else(|p| p.into_inner());
        if st.cancelled_in_flight.remove(&slot_id) {
            return;
        }
        if st.fired_unclaimed.insert(slot_id) {
            self.dead_count.fetch_add(1, Ordering::Release);
        }
    }

    fn on_undetached_slot_removed(&self, slot_id: u64) {
        let mut st = self.sync.lock().unwrap_or_else(|p| p.into_inner());
        if st.fired_unclaimed.remove(&slot_id) {
            self.dead_count.fetch_sub(1, Ordering::Release);
        } else {
            st.cancelled_in_flight.insert(slot_id);
        }
    }

    #[inline]
    fn dead_count(&self) -> usize {
        self.dead_count.load(Ordering::Acquire)
    }

    fn maybe_shrink(&self) {
        if self.dead_count.load(Ordering::Acquire) != 0 {
            return;
        }
        let mut st = self.sync.lock().unwrap_or_else(|p| p.into_inner());
        if st.fired_unclaimed.is_empty() && st.fired_unclaimed.capacity() > 64 {
            st.fired_unclaimed.shrink_to_fit();
        }
        if st.cancelled_in_flight.is_empty() && st.cancelled_in_flight.capacity() > 64 {
            st.cancelled_in_flight.shrink_to_fit();
        }
    }
}

/// Subscriber count threshold above which `Multicaster` lazily builds an
/// `O(1)` address-to-slot index map, avoiding `O(N^2)` subscribe/unsubscribe
/// churn while keeping small groups (`<= 16`) zero-overhead and `const fn new()`.
const INDEX_PROMOTE_THRESHOLD: usize = 16;

/// Hysteresis threshold below which `Multicaster` drops its auxiliary index map
/// to reclaim memory after bulk unsubscriptions (`GP4`).
const INDEX_DEMOTE_THRESHOLD: usize = INDEX_PROMOTE_THRESHOLD / 2;

/// Embeddable single-protocol multicast fan-out container holding strong
/// [`ActorRef<P>`] subscriber references with automatic lazy termination cleanup
/// and zero-residue revocable termination hooks.
///
/// Can live inside any `Actor`, `BlockingActor`, or ordinary non-actor Rust
/// struct without adding an extra actor hop.
pub struct Multicaster<P: Protocol> {
    members: Vec<MemberSlot<P>>,
    index: Option<HashMap<ActorAddr, usize>>,
    next_slot_id: u64,
    /// Lazily allocated single shared dead-member tracker updated by each
    /// member's `attach_on_terminate` callback and reconciled whenever a slot
    /// whose callback could not be detached is removed. Eliminates per-member
    /// `Arc<AtomicBool>` allocations and pointer chasing during fan-out while
    /// keeping `len()` / `is_empty()` strictly `O(1)` lock-free, `new()`
    /// `const fn` (`GP1`), and immune to premature decrements when a callback
    /// is already in flight (`BUG-03`).
    dead_tracker: Option<Arc<DeadTracker>>,
}

impl<P: Protocol> Multicaster<P> {
    /// Creates an empty `Multicaster<P>`.
    #[inline]
    pub const fn new() -> Self {
        Self {
            members: Vec::new(),
            index: None,
            next_slot_id: 1,
            dead_tracker: None,
        }
    }

    #[inline]
    fn find_slot(&self, addr: ActorAddr) -> Option<usize> {
        if let Some(ref map) = self.index {
            map.get(&addr).copied()
        } else {
            self.members.iter().position(|m| m.addr == addr)
        }
    }

    /// Removes `members[pos]` via `swap_remove` and keeps `self.index` consistent in O(1).
    #[inline]
    fn swap_remove_slot(&mut self, pos: usize) -> MemberSlot<P> {
        let removed = self.members.swap_remove(pos);
        if let Some(ref mut map) = self.index {
            map.remove(&removed.addr);
            if pos < self.members.len() {
                map.insert(self.members[pos].addr, pos);
            }
        }
        removed
    }

    /// Removes `members[pos]`, revokes its termination hook, and reconciles
    /// `dead_tracker` if the callback had already been drained by termination.
    /// Returns `true` if the hook was still live and revoked cleanly.
    #[inline]
    fn remove_slot_and_detach(&mut self, pos: usize) -> (MemberSlot<P>, bool) {
        let removed = self.swap_remove_slot(pos);
        let was_detached = removed.actor.detach_on_terminate(removed.attachment_id);
        if !was_detached && let Some(ref tracker) = self.dead_tracker {
            tracker.on_undetached_slot_removed(removed.slot_id);
        }
        (removed, was_detached)
    }

    fn ensure_index(&mut self) {
        if self.index.is_none() && self.members.len() >= INDEX_PROMOTE_THRESHOLD {
            let mut map = HashMap::with_capacity(self.members.len() * 2);
            for (idx, slot) in self.members.iter().enumerate() {
                map.insert(slot.addr, idx);
            }
            self.index = Some(map);
        }
    }

    /// Reclaims over-allocated `members` / `index` capacity after bulk removal
    /// with hysteresis to avoid allocation oscillation (`GP4`).
    fn maybe_shrink(&mut self) {
        if let Some(ref tracker) = self.dead_tracker {
            tracker.maybe_shrink();
        }
        let len = self.members.len();
        if len == 0 {
            self.index = None;
            if self.members.capacity() > 64 {
                self.members.shrink_to_fit();
            }
            return;
        }
        if len <= INDEX_DEMOTE_THRESHOLD && self.index.is_some() {
            self.index = None;
        }
        if self.members.capacity() >= 128 && len.saturating_mul(4) <= self.members.capacity() {
            self.members.shrink_to(len.saturating_mul(2).max(16));
        }
        if let Some(ref mut map) = self.index
            && map.capacity() >= 128
            && map.len().saturating_mul(4) <= map.capacity()
        {
            map.shrink_to(map.len().saturating_mul(2).max(32));
        }
    }

    /// Subscribes `member` to this multicaster, returning `true` if newly added
    /// or `false` if already subscribed, already closed (including during
    /// `on_exit`), or already terminated (`G1`).
    ///
    /// Keeps `member` strongly alive until unsubscribed, dropped, or `member`
    /// terminates via `quit`/`kill`/panic/shutdown.
    pub fn subscribe(&mut self, member: ActorRef<P>) -> bool {
        if member.is_closed() {
            return false;
        }
        let addr = member.addr();
        if let Some(pos) = self.find_slot(addr) {
            if !self.members[pos].actor.is_closed() {
                return false;
            }
            let _ = self.remove_slot_and_detach(pos);
        }

        let slot_id = self.next_slot_id;
        self.next_slot_id = self.next_slot_id.wrapping_add(1).max(1);
        let tracker = Arc::clone(
            self.dead_tracker
                .get_or_insert_with(|| Arc::new(DeadTracker::new())),
        );
        let tracker_for_cb = Arc::clone(&tracker);
        let attachment_id = member.attach_on_terminate(move |_| {
            tracker_for_cb.on_member_terminated(slot_id);
        });
        if attachment_id.is_none() {
            // `attach_on_terminate` ran the callback synchronously before
            // returning `AttachmentId::NONE`; reclaim the recorded slot.
            tracker.on_undetached_slot_removed(slot_id);
            return false;
        }
        // Reject actors that entered `on_exit` (`CLOSED_BIT` set) concurrently
        // right before `attach_on_terminate` (`G1`).
        if member.is_closed() {
            if !member.detach_on_terminate(attachment_id) {
                tracker.on_undetached_slot_removed(slot_id);
            }
            return false;
        }

        let new_idx = self.members.len();
        self.members.push(MemberSlot {
            slot_id,
            addr,
            actor: member,
            attachment_id,
        });
        if let Some(ref mut map) = self.index {
            map.insert(addr, new_idx);
        } else if self.members.len() >= INDEX_PROMOTE_THRESHOLD {
            self.ensure_index();
        }
        true
    }

    /// Removes the subscriber with address `addr` and revokes its termination
    /// hook immediately (zero-residue cleanup), returning `true` if present
    /// and still live.
    pub fn unsubscribe(&mut self, addr: ActorAddr) -> bool {
        if let Some(pos) = self.find_slot(addr) {
            let (removed, was_detached) = self.remove_slot_and_detach(pos);
            let was_live = was_detached && !removed.actor.is_closed();
            self.maybe_shrink();
            was_live
        } else {
            false
        }
    }

    /// Immediately compacts all closed/terminated subscribers out of this
    /// multicaster, releasing their strong references and shrinking excess
    /// buffer capacity, returning the number of pruned slots (`GP4`).
    pub fn prune(&mut self) -> usize {
        let mut pruned = 0usize;
        let mut i = 0;
        while i < self.members.len() {
            if self.members[i].actor.is_closed() {
                let _ = self.remove_slot_and_detach(i);
                pruned += 1;
            } else {
                i += 1;
            }
        }
        if pruned > 0 {
            self.maybe_shrink();
        }
        pruned
    }

    /// Returns the number of currently live subscribers in `O(1)` (`GP1`).
    #[inline]
    pub fn len(&self) -> usize {
        let dead = self
            .dead_tracker
            .as_ref()
            .map_or(0usize, |t| t.dead_count());
        self.members.len().saturating_sub(dead)
    }

    /// Returns `true` if there are no live subscribers in `O(1)` (`GP1`).
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Broadcasts a `#[broadcast]`-typed message outside an actor context
    /// (`sender = None`, `broadcaster = None`, `Priority::Normal`), wrapping it
    /// in a single `Arc<P>` for zero-clone local fan-out.
    #[inline]
    pub fn push_msg<B: BroadcastPayload<P>>(&mut self, msg: B) -> BroadcastReport {
        self.push(msg.into_shared_protocol())
    }

    /// Broadcasts a `#[broadcast]`-typed message at [`Priority::High`] outside
    /// an actor context (`sender = None`, `broadcaster = None`, `G2`).
    #[inline]
    pub fn push_msg_urgent<B: BroadcastPayload<P>>(&mut self, msg: B) -> BroadcastReport {
        self.push_urgent(msg.into_shared_protocol())
    }

    /// Broadcasts a `#[broadcast]`-typed message from inside an event-based
    /// actor, setting `sender = Some(ctx.self_addr())` and
    /// `broadcaster = Some(ctx.self_addr())`.
    #[inline]
    pub fn push_msg_from<A: Actor, B: BroadcastPayload<P>>(
        &mut self,
        ctx: &Context<A>,
        msg: B,
    ) -> BroadcastReport {
        self.push_from(ctx, msg.into_shared_protocol())
    }

    /// Broadcasts a `#[broadcast]`-typed message at [`Priority::High`] from
    /// inside an event-based actor (`G2`).
    #[inline]
    pub fn push_msg_urgent_from<A: Actor, B: BroadcastPayload<P>>(
        &mut self,
        ctx: &Context<A>,
        msg: B,
    ) -> BroadcastReport {
        self.push_urgent_from(ctx, msg.into_shared_protocol())
    }

    /// Broadcasts a `#[broadcast]`-typed message from inside a `BlockingActor`,
    /// recording `sender = Some(ctx.self_addr())` and
    /// `broadcaster = Some(ctx.self_addr())` (`GP4`).
    #[inline]
    pub fn push_msg_from_blocking<A: BlockingActor, B: BroadcastPayload<P>>(
        &mut self,
        ctx: &BlockingCtx<A>,
        msg: B,
    ) -> BroadcastReport {
        self.push_from_blocking(ctx, msg.into_shared_protocol())
    }

    /// Broadcasts a pre-wrapped `Arc<P>` outside an actor context
    /// (`sender = None`, `broadcaster = None`, `Priority::Normal`).
    #[inline]
    pub fn push(&mut self, msg: Arc<P>) -> BroadcastReport {
        self.push_internal(msg, None, MessageOrigin::Direct, Priority::Normal)
    }

    /// Broadcasts a pre-wrapped `Arc<P>` at [`Priority::High`] outside an actor
    /// context (`sender = None`, `broadcaster = None`, `G2`).
    #[inline]
    pub fn push_urgent(&mut self, msg: Arc<P>) -> BroadcastReport {
        self.push_internal(msg, None, MessageOrigin::Direct, Priority::High)
    }

    /// Broadcasts a pre-wrapped `Arc<P>` from inside an event-based actor,
    /// recording `sender = Some(ctx.self_addr())` and
    /// `broadcaster = Some(ctx.self_addr())`.
    #[inline]
    pub fn push_from<A: Actor>(&mut self, ctx: &Context<A>, msg: Arc<P>) -> BroadcastReport {
        let addr = ctx.self_addr();
        self.push_internal(
            msg,
            Some(addr),
            MessageOrigin::Multicast { broadcaster: addr },
            Priority::Normal,
        )
    }

    /// Broadcasts a pre-wrapped `Arc<P>` at [`Priority::High`] from inside an
    /// event-based actor (`G2`).
    #[inline]
    pub fn push_urgent_from<A: Actor>(&mut self, ctx: &Context<A>, msg: Arc<P>) -> BroadcastReport {
        let addr = ctx.self_addr();
        self.push_internal(
            msg,
            Some(addr),
            MessageOrigin::Multicast { broadcaster: addr },
            Priority::High,
        )
    }

    /// Broadcasts a pre-wrapped `Arc<P>` from inside a `BlockingActor`,
    /// recording `sender = Some(ctx.self_addr())` and
    /// `broadcaster = Some(ctx.self_addr())`.
    #[inline]
    pub fn push_from_blocking<A: BlockingActor>(
        &mut self,
        ctx: &BlockingCtx<A>,
        msg: Arc<P>,
    ) -> BroadcastReport {
        let addr = ctx.self_addr();
        self.push_internal(
            msg,
            Some(addr),
            MessageOrigin::Multicast { broadcaster: addr },
            Priority::Normal,
        )
    }

    /// Broadcasts a pre-wrapped `Arc<P>` at [`Priority::High`] from inside a
    /// `BlockingActor` (`G2`).
    #[inline]
    pub fn push_urgent_from_blocking<A: BlockingActor>(
        &mut self,
        ctx: &BlockingCtx<A>,
        msg: Arc<P>,
    ) -> BroadcastReport {
        let addr = ctx.self_addr();
        self.push_internal(
            msg,
            Some(addr),
            MessageOrigin::Multicast { broadcaster: addr },
            Priority::High,
        )
    }

    /// Internal fan-out entry preserving an explicit logical `sender`,
    /// `origin`, and `priority` (used by `BroadcastActor` to keep the original
    /// publisher's `sender` and `.urgent()` priority while recording itself as
    /// `broadcaster`).
    pub(crate) fn push_internal(
        &mut self,
        msg: Arc<P>,
        sender: Option<ActorAddr>,
        origin: MessageOrigin,
        priority: Priority,
    ) -> BroadcastReport {
        let mut report = BroadcastReport::default();
        if !msg.is_broadcast_variant() {
            log::error!(
                "Multicaster rejected non-#[broadcast] variant on protocol `{}` (SPEC §11.2)",
                P::WIRE_NAME
            );
            return report;
        }
        if self.members.is_empty() {
            return report;
        }

        // Single-encode remote broadcast cache: serializes `msg` at most ONCE
        // per local `ActorSystem` instance across all N remote proxy subscribers
        // (zero-allocation single-slot fast path; spills lazily to a small Vec
        // only when proxies from multiple ActorSystems appear interleaved).
        #[cfg(feature = "remote")]
        enum CachedRemoteEntry {
            Encoded {
                variant_id: crate::id::VariantId,
                body: bytes::Bytes,
            },
            CodecFailed,
        }
        #[cfg(feature = "remote")]
        enum RemoteCache {
            Empty,
            Single(usize, CachedRemoteEntry),
            Multi(Vec<(usize, CachedRemoteEntry)>),
        }
        #[cfg(feature = "remote")]
        impl RemoteCache {
            #[inline]
            fn get(&self, key: usize) -> Option<&CachedRemoteEntry> {
                match self {
                    Self::Empty => None,
                    Self::Single(k, entry) => (*k == key).then_some(entry),
                    Self::Multi(entries) => entries.iter().find(|(k, _)| *k == key).map(|(_, e)| e),
                }
            }

            fn insert(&mut self, key: usize, entry: CachedRemoteEntry) {
                match self {
                    Self::Empty => *self = Self::Single(key, entry),
                    Self::Single(_, _) => {
                        let prev = std::mem::replace(self, Self::Empty);
                        if let Self::Single(k0, e0) = prev {
                            *self = Self::Multi(vec![(k0, e0), (key, entry)]);
                        }
                    }
                    Self::Multi(entries) => entries.push((key, entry)),
                }
            }
        }
        #[cfg(feature = "remote")]
        let mut remote_cache = RemoteCache::Empty;

        // Fast-path skip of per-member dead checks when zero termination
        // callbacks have fired (`GP1`); if a member closed mid-flight,
        // `push_envelope` / `encode_broadcast_body` / `send_preencoded_one_way`
        // still detects it immediately and evicts the slot cleanly.
        let has_dead = self
            .dead_tracker
            .as_ref()
            .is_some_and(|t| t.dead_count() > 0);
        let mut msg = Some(msg);
        let mut i = 0;
        while i < self.members.len() {
            if has_dead && self.members[i].actor.is_closed() {
                report.closed += 1;
                let _ = self.remove_slot_and_detach(i);
                continue;
            }

            #[cfg(feature = "remote")]
            if let Some(proxy) = self.members[i].actor.remote_proxy() {
                let sys_key = proxy.local_system_key();
                if remote_cache.get(sys_key).is_none() {
                    let has_broadcaster = origin.broadcaster().is_some();
                    let has_source_node =
                        sender.is_some_and(|s| s.node_id != proxy.local_node_id());
                    let msg_ref = msg.as_ref().expect("broadcast Arc still owned");
                    match proxy.encode_broadcast_body(msg_ref, has_broadcaster, has_source_node) {
                        Ok((variant_id, body)) => {
                            remote_cache
                                .insert(sys_key, CachedRemoteEntry::Encoded { variant_id, body });
                        }
                        Err(crate::remote::proxy::RemoteEncodeError::Codec(_err)) => {
                            remote_cache.insert(sys_key, CachedRemoteEntry::CodecFailed);
                        }
                        Err(crate::remote::proxy::RemoteEncodeError::Send(send_err)) => {
                            match send_err {
                                SendError::MailboxFull | SendError::WriteQueueFull => {
                                    report.mailbox_full += 1;
                                    i += 1;
                                }
                                SendError::ActorStopped
                                | SendError::ProxyUnreachable
                                | SendError::ActorUnpublished
                                | SendError::NoRouteToReceivingNode
                                | SendError::SystemShutdown => {
                                    report.closed += 1;
                                    let _ = self.remove_slot_and_detach(i);
                                }
                            }
                            continue;
                        }
                    }
                }

                let send_res = match remote_cache
                    .get(sys_key)
                    .expect("cache entry inserted above")
                {
                    CachedRemoteEntry::Encoded { variant_id, body } => {
                        proxy.send_preencoded_one_way(sender, origin, priority, *variant_id, body)
                    }
                    CachedRemoteEntry::CodecFailed => {
                        // Codec failure (e.g. FrameTooLarge or unpublished ActorRef):
                        // do NOT evict healthy remote subscribers from the group, and
                        // report accurately under `encode_failed` rather than `mailbox_full`.
                        report.encode_failed += 1;
                        i += 1;
                        continue;
                    }
                };

                match send_res {
                    Ok(()) => {
                        report.accepted += 1;
                        i += 1;
                    }
                    Err(crate::remote::proxy::RemoteEncodeError::Codec(_)) => {
                        report.encode_failed += 1;
                        i += 1;
                    }
                    Err(crate::remote::proxy::RemoteEncodeError::Send(
                        SendError::MailboxFull | SendError::WriteQueueFull,
                    )) => {
                        report.mailbox_full += 1;
                        i += 1;
                    }
                    Err(crate::remote::proxy::RemoteEncodeError::Send(
                        SendError::ActorStopped
                        | SendError::ProxyUnreachable
                        | SendError::ActorUnpublished
                        | SendError::NoRouteToReceivingNode
                        | SendError::SystemShutdown,
                    )) => {
                        report.closed += 1;
                        let _ = self.remove_slot_and_detach(i);
                    }
                }
                continue;
            }

            let target_addr = self.members[i].addr;
            // Move the original `Arc<P>` directly into the final local slot to
            // avoid an unnecessary `Arc::clone` + `Arc::drop` atomic RMW pair (`GP5`).
            let shared = if i + 1 == self.members.len() {
                msg.take().expect("broadcast Arc still owned")
            } else {
                Arc::clone(msg.as_ref().expect("broadcast Arc still owned"))
            };
            let env = Envelope::one_way(sender, priority, origin, Payload::Shared(shared));

            match self.members[i].actor.push_envelope(env) {
                Ok(_) => {
                    report.accepted += 1;
                    i += 1;
                }
                Err((SendError::MailboxFull | SendError::WriteQueueFull, undelivered)) => {
                    report.mailbox_full += 1;
                    undelivered.discard_on_close(target_addr);
                    i += 1;
                }
                Err((
                    SendError::ActorStopped
                    | SendError::ProxyUnreachable
                    | SendError::ActorUnpublished
                    | SendError::NoRouteToReceivingNode
                    | SendError::SystemShutdown,
                    undelivered,
                )) => {
                    report.closed += 1;
                    undelivered.discard_on_close(target_addr);
                    let _ = self.remove_slot_and_detach(i);
                }
            }
        }

        if report.closed > 0 {
            self.maybe_shrink();
        }
        report
    }
}

impl<P: Protocol> Drop for Multicaster<P> {
    fn drop(&mut self) {
        for slot in self.members.drain(..) {
            slot.actor.detach_on_terminate(slot.attachment_id);
        }
    }
}

impl<P: Protocol> Default for Multicaster<P> {
    #[inline]
    fn default() -> Self {
        Self::new()
    }
}

impl<P: Protocol> std::fmt::Debug for Multicaster<P> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Multicaster")
            .field("protocol", &P::WIRE_NAME)
            .field("live_members", &self.len())
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::id::{ActorId, CodecId, NodeId, ProtocolId, ProtocolVersion};
    use crate::mailbox::WakeSlot;
    use crate::protocol::stable_protocol_id;
    use crate::request::promise::RawReplyRoute;
    use crate::runtime::control_block::HostAnchor;

    #[derive(Debug)]
    enum McProto {
        Tick,
    }

    impl Protocol for McProto {
        const WIRE_NAME: &'static str = "raf.test.multicaster.proto";
        const PROTOCOL_ID: ProtocolId = stable_protocol_id(Self::WIRE_NAME);
        const PROTOCOL_VERSION: ProtocolVersion = ProtocolVersion::V1;
        const CODEC_ID: CodecId = CodecId::WINCODE_SERDE;
        type BlockingMessage = Self;
        fn into_blocking_message(payload: Payload<Self>, _: Option<RawReplyRoute>) -> Self {
            match payload {
                Payload::Owned(v) => v,
                Payload::Shared(_) => Self::Tick,
            }
        }
        fn is_broadcast_variant(&self) -> bool {
            true
        }
    }

    #[test]
    fn multicaster_subscribe_unsubscribe_and_drop_leave_zero_terminate_hooks() {
        let addr = ActorAddr::new(NodeId(1), ActorId(200));
        let (strong, _anchor) =
            HostAnchor::<McProto, ()>::allocate(addr, None, WakeSlot::new_async(), ());
        let member = ActorRef::from_local(strong);
        let hdr = member.local_weak_header();

        let mut mc = Multicaster::<McProto>::new();
        for _ in 0..10_000 {
            assert!(mc.subscribe(member.clone()));
            assert_eq!(hdr.on_terminate_len(), 1);
            assert!(mc.unsubscribe(addr));
            assert_eq!(hdr.on_terminate_len(), 0);
        }

        // Dropping Multicaster with active subscribers detaches all hooks.
        assert!(mc.subscribe(member.clone()));
        assert_eq!(hdr.on_terminate_len(), 1);
        drop(mc);
        assert_eq!(hdr.on_terminate_len(), 0);
    }

    #[test]
    fn g1_subscribe_rejects_closed_actor_in_on_exit_without_leaking_hooks() {
        let addr = ActorAddr::new(NodeId(1), ActorId(201));
        let (strong, anchor) =
            HostAnchor::<McProto, ()>::allocate(addr, None, WakeSlot::new_async(), ());
        let member = ActorRef::from_local(strong);
        let hdr = member.local_weak_header();

        // Simulate `on_exit` window: `CLOSED_BIT` set while `terminated_reason` is still `None`.
        anchor.header().mark_closed();
        assert!(member.is_closed());

        let mut mc = Multicaster::<McProto>::new();
        assert!(!mc.subscribe(member.clone()));
        assert_eq!(mc.len(), 0);
        assert!(mc.is_empty());
        assert_eq!(hdr.on_terminate_len(), 0);

        // Already-subscribed member entering `on_exit` is cleanly rejected on
        // `unsubscribe` (returns `false`) and detaches its hook without drifting `dead_count`.
        let addr2 = ActorAddr::new(NodeId(1), ActorId(202));
        let (strong2, anchor2) =
            HostAnchor::<McProto, ()>::allocate(addr2, None, WakeSlot::new_async(), ());
        let member2 = ActorRef::from_local(strong2);
        let hdr2 = member2.local_weak_header();
        assert!(mc.subscribe(member2.clone()));
        assert_eq!(mc.len(), 1);
        anchor2.header().mark_closed();
        assert!(!mc.unsubscribe(addr2));
        assert_eq!(hdr2.on_terminate_len(), 0);
        assert_eq!(mc.len(), 0);
        assert_eq!(mc.dead_tracker.as_ref().map_or(0, |t| t.dead_count()), 0);
    }

    #[test]
    fn gp1_gp4_gp5_shared_dead_count_o1_len_prune_shrink_and_last_arc_move() {
        let mut mc = Multicaster::<McProto>::new();
        let mut anchors = Vec::with_capacity(256);
        let mut refs = Vec::with_capacity(256);
        for i in 0..256u64 {
            let addr = ActorAddr::new(NodeId(1), ActorId(300 + i));
            let (strong, anchor) =
                HostAnchor::<McProto, ()>::allocate(addr, None, WakeSlot::new_async(), ());
            let r = ActorRef::from_local(strong);
            assert!(mc.subscribe(r.clone()));
            anchors.push(anchor);
            refs.push(r);
        }
        assert_eq!(mc.len(), 256);
        assert!(mc.index.is_some());

        // Terminate 250 subscribers: `len()` MUST drop to 6 in O(1) without calling `push()`.
        for anchor in anchors.iter().take(250) {
            anchor.header().mark_closed();
            anchor
                .header()
                .notify_terminated(&crate::error::ExitReason::Normal);
        }
        assert_eq!(mc.len(), 6);
        assert!(!mc.is_empty());

        // `prune()` removes all 250 dead slots, resets `dead_count` to 0, demotes
        // `index`, and shrinks excess Vec capacity (`GP4`).
        let pruned = mc.prune();
        assert_eq!(pruned, 250);
        assert_eq!(mc.len(), 6);
        assert_eq!(mc.members.len(), 6);
        assert!(mc.index.is_none());
        assert!(mc.members.capacity() <= 64);
        assert_eq!(mc.dead_tracker.as_ref().map_or(0, |t| t.dead_count()), 0);

        let report = mc.push(Arc::new(McProto::Tick));
        assert_eq!(report.accepted, 6);
        assert_eq!(report.closed, 0);

        // Unsubscribe down to 1 live subscriber and verify GP5 moves the sole
        // `Arc<McProto>` directly without an extra `Arc::clone`!
        for r in &refs[250..255] {
            assert!(mc.unsubscribe(r.addr()));
        }
        assert_eq!(mc.len(), 1);
        let msg = Arc::new(McProto::Tick);
        let weak = Arc::downgrade(&msg);
        let report_last = mc.push(msg);
        assert_eq!(report_last.accepted, 1);
        assert_eq!(
            weak.strong_count(),
            1,
            "GP5: final local subscriber must receive original Arc without extra clone"
        );
    }

    #[test]
    fn bug03_shared_dead_tracker_handles_in_flight_terminate_callback_without_underflow() {
        use std::sync::mpsc;

        // Exercise BOTH `unsubscribe()` and `prune()` while subscriber A is
        // already dead (`dead_count == 1`) and subscriber B has already passed
        // `attachments.take()` inside `notify_terminated` (so `detach_on_terminate`
        // returns `false`) but has NOT yet executed `Multicaster`'s callback.
        for use_prune in [false, true] {
            let mut mc = Multicaster::<McProto>::new();

            let addr_a = ActorAddr::new(NodeId(1), ActorId(401));
            let (strong_a, anchor_a) =
                HostAnchor::<McProto, ()>::allocate(addr_a, None, WakeSlot::new_async(), ());
            let sub_a = ActorRef::from_local(strong_a);

            let addr_b = ActorAddr::new(NodeId(1), ActorId(402));
            let (strong_b, anchor_b) =
                HostAnchor::<McProto, ()>::allocate(addr_b, None, WakeSlot::new_async(), ());
            let sub_b = ActorRef::from_local(strong_b);

            assert!(mc.subscribe(sub_a));

            // Install a deterministic barrier callback BEFORE subscribing `sub_b`
            // so `notify_terminated` drains BOTH callbacks atomically and blocks
            // strictly before `Multicaster`'s callback executes!
            let (entered_tx, entered_rx) = mpsc::channel();
            let (release_tx, release_rx) = mpsc::channel();
            let _barrier_id = sub_b.attach_on_terminate(move |_| {
                entered_tx.send(()).unwrap();
                release_rx.recv().unwrap();
            });
            assert!(mc.subscribe(sub_b));
            assert_eq!(mc.len(), 2);

            // Subscriber A terminates completely (`dead_count == 1`).
            anchor_a.header().mark_closed();
            anchor_a
                .header()
                .notify_terminated(&crate::error::ExitReason::Normal);
            assert_eq!(mc.len(), 1);
            assert!(!mc.is_empty());

            // Subscriber B starts terminating on another thread and pauses after
            // draining its attachment list but before running `Multicaster`'s hook.
            let b_thread = std::thread::spawn(move || {
                anchor_b.header().mark_closed();
                anchor_b
                    .header()
                    .notify_terminated(&crate::error::ExitReason::Normal);
            });
            entered_rx.recv().unwrap();

            if use_prune {
                // `prune()` sees both closed slots (`A` already fired, `B` in-flight).
                assert_eq!(mc.prune(), 2);
            } else {
                // `unsubscribe(B)` removes only `B`; dead `A` still occupies `members`.
                assert!(!mc.unsubscribe(addr_b));
            }

            // CRITICAL `BUG-03` assertion: while `B`'s callback is still blocked
            // in flight, `len()` MUST immediately be `0` and `is_empty()` MUST be
            // `true` (never `1` / `false` due to premature `dead_count` underflow!).
            assert_eq!(
                mc.len(),
                0,
                "BUG-03 (use_prune={use_prune}): len() must be 0 with 0 live subscribers"
            );
            assert!(
                mc.is_empty(),
                "BUG-03 (use_prune={use_prune}): is_empty() must be true with 0 live subscribers"
            );

            // Release `B`'s delayed termination callback and join cleanly.
            release_tx.send(()).unwrap();
            b_thread.join().unwrap();

            assert_eq!(mc.len(), 0);
            assert!(mc.is_empty());

            if !use_prune {
                assert_eq!(mc.prune(), 1);
            }
            let tracker = mc.dead_tracker.as_ref().expect("tracker initialized");
            assert_eq!(tracker.dead_count(), 0);
            let sync = tracker.sync.lock().unwrap();
            assert!(
                sync.fired_unclaimed.is_empty(),
                "BUG-03: fired_unclaimed must drain cleanly"
            );
            assert!(
                sync.cancelled_in_flight.is_empty(),
                "BUG-03: cancelled_in_flight must drain cleanly once delayed callback runs"
            );
        }
    }
}
