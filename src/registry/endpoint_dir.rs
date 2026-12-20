//! Weak-referenced, 64-shard local endpoint directory (`EndpointDirectory`).
//!
//! Tracks every live local endpoint (`Actor`, `BlockingActor`, `Probe`,
//! `AsyncClient`, `ScopedActor`) by [`ActorId`] using strictly **weak**
//! references so it NEVER prevents [`crate::ExitReason::Unreachable`] GC.
//!
//! Serves two roles (SPEC §10.1 / Q74):
//! 1. Powers `ActorSystem::find::<P>(addr)` for local actor handles (validating
//!    both `P::PROTOCOL_ID` and concrete `TypeId::of::<P>()` via zero-allocation
//!    [`LocalWeakHeader::try_upgrade_typed`] and never matching external endpoints).
//! 2. Powers inbound remote `ResponseOk`/`ResponseErr` delivery in M4 (S23)
//!    even for private unexported actors and external endpoints, executing all
//!    response deliveries and drops strictly OUTSIDE shard locks to prevent
//!    re-entrancy self-deadlocks.

use std::collections::HashMap;
use std::sync::{Arc, RwLock};

use crate::actor::ActorRef;
use crate::actor::context::LocalRequesterCell;
use crate::error::RequestError;
use crate::id::ActorId;
#[cfg(feature = "remote")]
use crate::id::NodeId;
use crate::mailbox::{Priority, ResponseEnvelope};
use crate::protocol::Protocol;
use crate::runtime::control_block::LocalWeakHeader;

const ENDPOINT_DIR_SHARDS: usize = 64;

#[repr(align(64))]
struct CachePadded<T>(T);

/// Type-erased weak response delivery target stored for inbound response routing.
#[allow(dead_code)]
pub(crate) trait ResponseEndpoint: Send + Sync + 'static {
    fn deliver_response(&self, resp: ResponseEnvelope) -> bool;

    #[cfg(feature = "remote")]
    fn fail_requests_for_peer_incarnation(
        &self,
        peer: NodeId,
        old_nonce: Option<crate::id::InstanceNonce>,
        error: RequestError,
    );

    fn fail_all_pending(&self, error: RequestError);
}

impl ResponseEndpoint for LocalWeakHeader {
    #[inline]
    fn deliver_response(&self, resp: ResponseEnvelope) -> bool {
        self.push_response_if_open(resp)
    }

    #[cfg(feature = "remote")]
    fn fail_requests_for_peer_incarnation(
        &self,
        _peer: NodeId,
        _old_nonce: Option<crate::id::InstanceNonce>,
        _error: RequestError,
    ) {
    }

    fn fail_all_pending(&self, _error: RequestError) {}
}

enum EndpointEntry {
    /// Typed local actor (`EventActor`, `BlockingActor`, `ActorCompanion`, or `Probe<P>`).
    /// Zero heap allocation beyond the map entry itself.
    TypedActor(LocalWeakHeader),
    /// Protocol-less external endpoint (`AsyncClient` or `ScopedActor`).
    /// Never returned by `system.find::<P>(addr)`.
    External {
        response_target: Arc<dyn ResponseEndpoint>,
    },
}

enum ActiveRequesterEntry {
    Typed(LocalWeakHeader, Arc<LocalRequesterCell>),
    External(Arc<dyn ResponseEndpoint>),
}

type EndpointShard = CachePadded<RwLock<HashMap<ActorId, EndpointEntry>>>;

/// Sharded weak-reference directory of all live local endpoints in an [`crate::ActorSystem`].
///
/// Lock order: `shards[idx]` -> `active_requesters` (pure leaf lock).
pub(crate) struct EndpointDirectory {
    shards: Box<[EndpointShard; ENDPOINT_DIR_SHARDS]>,
    /// Compact secondary index tracking ONLY endpoints that have initialized a
    /// [`LocalRequesterCell`] or registered as an external client (`AsyncClient` /
    /// `ScopedActor`), keeping peer-disconnect and shutdown request cleanup
    /// `O(K_active_requesters)` instead of scanning all 64 shards × all actors (`P3`).
    active_requesters: RwLock<HashMap<ActorId, ActiveRequesterEntry>>,
}

impl EndpointDirectory {
    pub(crate) fn new() -> Self {
        let mut v = Vec::with_capacity(ENDPOINT_DIR_SHARDS);
        for _ in 0..ENDPOINT_DIR_SHARDS {
            v.push(CachePadded(RwLock::new(HashMap::new())));
        }
        let shards = v
            .into_boxed_slice()
            .try_into()
            .unwrap_or_else(|_| unreachable!("exact shard count"));
        Self {
            shards,
            active_requesters: RwLock::new(HashMap::new()),
        }
    }

    #[inline]
    fn shard(&self, actor_id: ActorId) -> &RwLock<HashMap<ActorId, EndpointEntry>> {
        // Fibonacci multiply-shift maps any `u64` into `0..64` (top 6 bits).
        let idx = (actor_id.as_u64().wrapping_mul(0x9E37_79B9_7F4A_7C15) >> 58) as usize;
        &self.shards[idx].0
    }

    /// Registers a typed local actor using ONLY its weak control-block header
    /// (zero extra `Box` allocation).
    #[inline]
    pub(crate) fn register_actor(&self, actor_id: ActorId, response_target: LocalWeakHeader) {
        let mut map = self
            .shard(actor_id)
            .write()
            .unwrap_or_else(|p| p.into_inner());
        if let Some(req_arc) = response_target.requester_arc() {
            self.active_requesters
                .write()
                .unwrap_or_else(|p| p.into_inner())
                .insert(
                    actor_id,
                    ActiveRequesterEntry::Typed(response_target.clone(), req_arc),
                );
        }
        map.insert(actor_id, EndpointEntry::TypedActor(response_target));
    }

    /// Lazily records a typed local actor in `active_requesters` on first
    /// [`LocalRequesterCell`] initialization, guarded under the owning shard
    /// read lock so concurrent `remove()` can never leave a stale entry (`P3`).
    pub(crate) fn register_active_requester(
        &self,
        actor_id: ActorId,
        response_target: LocalWeakHeader,
        requester: Arc<LocalRequesterCell>,
    ) {
        let map = self
            .shard(actor_id)
            .read()
            .unwrap_or_else(|p| p.into_inner());
        if !map.contains_key(&actor_id) {
            return;
        }
        self.active_requesters
            .write()
            .unwrap_or_else(|p| p.into_inner())
            .insert(
                actor_id,
                ActiveRequesterEntry::Typed(response_target, requester),
            );
    }

    /// Registers a protocol-less external endpoint (`AsyncClient` / `ScopedActor`)
    /// using ONLY weak references.
    #[allow(dead_code)]
    pub(crate) fn register_external<E: ResponseEndpoint>(&self, actor_id: ActorId, target: E) {
        let response_target: Arc<dyn ResponseEndpoint> = Arc::new(target);
        let mut map = self
            .shard(actor_id)
            .write()
            .unwrap_or_else(|p| p.into_inner());
        self.active_requesters
            .write()
            .unwrap_or_else(|p| p.into_inner())
            .insert(
                actor_id,
                ActiveRequesterEntry::External(Arc::clone(&response_target)),
            );
        map.insert(actor_id, EndpointEntry::External { response_target });
    }

    /// Removes `actor_id` when the endpoint exits (dropping any removed entry
    /// strictly outside every lock). Actors that never initialized a requester
    /// cell skip `active_requesters` completely (`P3`).
    #[inline]
    pub(crate) fn remove(&self, actor_id: ActorId) {
        let (removed, removed_req) = {
            let mut map = self
                .shard(actor_id)
                .write()
                .unwrap_or_else(|p| p.into_inner());
            let removed = map.remove(&actor_id);
            let had_requester = match &removed {
                Some(EndpointEntry::External { .. }) => true,
                Some(EndpointEntry::TypedActor(hdr)) => hdr.requester().is_some(),
                None => false,
            };
            let removed_req = if had_requester {
                self.active_requesters
                    .write()
                    .unwrap_or_else(|p| p.into_inner())
                    .remove(&actor_id)
            } else {
                None
            };
            (removed, removed_req)
        };
        drop(removed_req);
        drop(removed);
    }

    /// Looks up a live local actor by `actor_id`, verifying `P::PROTOCOL_ID`
    /// and concrete `TypeId::of::<P>()` and upgrading its weak handle.
    ///
    /// Returns `None` if absent, protocol-mismatched, external (`AsyncClient` /
    /// `ScopedActor`), or already exiting (`upgrade() == None`).
    pub(crate) fn find<P: Protocol>(&self, actor_id: ActorId) -> Option<ActorRef<P>> {
        let map = self
            .shard(actor_id)
            .read()
            .unwrap_or_else(|p| p.into_inner());
        match map.get(&actor_id)? {
            EndpointEntry::TypedActor(weak_header) => weak_header
                .try_upgrade_typed::<P>()
                .map(ActorRef::from_local),
            EndpointEntry::External { .. } => None,
        }
    }

    /// Routes an inbound response envelope to a live local endpoint by `ActorId`
    /// (used in M4 S23 for remote `ResponseOk`/`ResponseErr` split-routing).
    ///
    /// Clones the lightweight endpoint target under the shard read lock and
    /// releases the lock BEFORE invoking `deliver_response` or dropping `resp`
    /// so user/client drops calling `endpoint_dir().remove()` can never deadlock.
    #[allow(dead_code)]
    pub(crate) fn deliver_response(&self, actor_id: ActorId, resp: ResponseEnvelope) -> bool {
        enum DeliveryTarget {
            Typed(LocalWeakHeader),
            External(Arc<dyn ResponseEndpoint>),
        }
        let target = {
            let map = self
                .shard(actor_id)
                .read()
                .unwrap_or_else(|p| p.into_inner());
            match map.get(&actor_id) {
                Some(EndpointEntry::TypedActor(response_target)) => {
                    DeliveryTarget::Typed(response_target.clone())
                }
                Some(EndpointEntry::External { response_target }) => {
                    DeliveryTarget::External(Arc::clone(response_target))
                }
                None => return false,
            }
        };
        match target {
            DeliveryTarget::Typed(hdr) => hdr.deliver_response(resp),
            DeliveryTarget::External(ext) => ext.deliver_response(resp),
        }
    }

    /// Fails all in-flight remote requests targeting `peer` across every live
    /// local endpoint (`EventActor`, `BlockingActor`, `AsyncClient`, `ScopedActor`)
    /// so disconnects fail fast with `RemoteLinkUnreachable` instead of stalling
    /// until request timeout.
    ///
    /// Snapshots endpoint handles shard-by-shard and executes all callbacks,
    /// user drops, and `Waker::wake()` calls strictly OUTSIDE every lock.
    #[cfg(feature = "remote")]
    pub(crate) fn fail_requests_for_peer_incarnation(
        &self,
        peer: NodeId,
        old_nonce: Option<crate::id::InstanceNonce>,
        error: RequestError,
    ) {
        let mut typed_targets = Vec::new();
        let mut external_targets = Vec::new();
        {
            let active = self
                .active_requesters
                .read()
                .unwrap_or_else(|p| p.into_inner());
            for entry in active.values() {
                match entry {
                    ActiveRequesterEntry::Typed(response_target, req_arc) => {
                        typed_targets.push((response_target.clone(), Arc::clone(req_arc)));
                    }
                    ActiveRequesterEntry::External(response_target) => {
                        external_targets.push(Arc::clone(response_target));
                    }
                }
            }
        }
        for (response_target, req_arc) in typed_targets {
            for id in req_arc.pending_ids_for_peer_incarnation(peer, old_nonce) {
                let _ = response_target.deliver_response(ResponseEnvelope::new(
                    id,
                    None,
                    Priority::High,
                    Err(error.clone()),
                ));
            }
        }
        for response_target in external_targets {
            response_target.fail_requests_for_peer_incarnation(peer, old_nonce, error.clone());
        }
    }

    #[cfg(feature = "remote")]
    pub(crate) fn fail_requests_for_peer(&self, peer: NodeId, error: RequestError) {
        self.fail_requests_for_peer_incarnation(peer, None, error);
    }

    /// Fails all remaining in-flight pending requests across every live local
    /// endpoint during `ActorSystem::shutdown()` Step 5 (`SYS_SHUTDOWN`).
    ///
    /// Snapshots active requester handles and executes all deliveries and user
    /// drops strictly OUTSIDE every lock (`P3`).
    pub(crate) fn fail_all_pending(&self, error: RequestError) {
        let mut typed_targets = Vec::new();
        let mut external_targets = Vec::new();
        {
            let active = self
                .active_requesters
                .read()
                .unwrap_or_else(|p| p.into_inner());
            for entry in active.values() {
                match entry {
                    ActiveRequesterEntry::Typed(response_target, req_arc) => {
                        typed_targets.push((response_target.clone(), Arc::clone(req_arc)));
                    }
                    ActiveRequesterEntry::External(response_target) => {
                        external_targets.push(Arc::clone(response_target));
                    }
                }
            }
        }
        for (response_target, req_arc) in typed_targets {
            for id in req_arc.all_pending_ids() {
                let _ = response_target.deliver_response(ResponseEnvelope::new(
                    id,
                    None,
                    Priority::High,
                    Err(error.clone()),
                ));
            }
        }
        for response_target in external_targets {
            response_target.fail_all_pending(error.clone());
        }
    }

    /// Returns the number of tracked active requester endpoints (for tests/diagnostics).
    #[cfg(test)]
    pub(crate) fn active_requester_len(&self) -> usize {
        self.active_requesters
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .len()
    }

    /// Returns the number of currently tracked weak endpoints (for diagnostics/soak).
    pub(crate) fn len(&self) -> usize {
        self.shards
            .iter()
            .map(|s| s.0.read().unwrap_or_else(|p| p.into_inner()).len())
            .sum()
    }

    #[cfg(all(test, feature = "macros", feature = "test-util"))]
    pub(crate) fn contains(&self, actor_id: ActorId) -> bool {
        self.shard(actor_id)
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .contains_key(&actor_id)
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicBool, Ordering};

    use super::*;
    use crate::request::MessageId;

    struct ReentrantDropPayload {
        dir: Arc<EndpointDirectory>,
        same_shard_id: ActorId,
        ran: Arc<AtomicBool>,
    }

    impl Drop for ReentrantDropPayload {
        fn drop(&mut self) {
            // Re-enter the EXACT same shard of `EndpointDirectory` (write lock
            // via `remove` + read lock via `deliver_response`). Before C1 fix
            // this deadlocked because `deliver_response` held the shard lock
            // while executing `deliver_response` / dropping the payload.
            self.dir.remove(self.same_shard_id);
            let _ = self.dir.deliver_response(
                self.same_shard_id,
                ResponseEnvelope::new(
                    MessageId::from_raw(99),
                    None,
                    Priority::High,
                    Err(RequestError::Timeout),
                ),
            );
            self.ran.store(true, Ordering::Release);
        }
    }

    struct DroppingEndpoint;

    impl ResponseEndpoint for DroppingEndpoint {
        fn deliver_response(&self, resp: ResponseEnvelope) -> bool {
            drop(resp);
            false
        }

        #[cfg(feature = "remote")]
        fn fail_requests_for_peer_incarnation(
            &self,
            _peer: NodeId,
            _old_nonce: Option<crate::id::InstanceNonce>,
            _error: RequestError,
        ) {
        }

        fn fail_all_pending(&self, _error: RequestError) {}
    }

    #[test]
    fn c1_endpoint_dir_deliver_response_reentrant_drop_no_deadlock() {
        let dir = Arc::new(EndpointDirectory::new());
        // Pick two distinct IDs that genuinely hash to the EXACT same shard
        // under `EndpointDirectory::shard`'s Fibonacci multiply-shift!
        let target_id = ActorId::new(100);
        let same_shard_id = (101u64..10_000)
            .map(ActorId::new)
            .find(|&cand| std::ptr::eq(dir.shard(target_id), dir.shard(cand)))
            .expect("must find a distinct ActorId on the exact same shard");
        assert_ne!(target_id, same_shard_id);
        assert!(std::ptr::eq(dir.shard(target_id), dir.shard(same_shard_id)));

        dir.register_external(target_id, DroppingEndpoint);
        dir.register_external(same_shard_id, DroppingEndpoint);

        let ran = Arc::new(AtomicBool::new(false));
        let payload: Box<dyn std::any::Any + Send> = Box::new(ReentrantDropPayload {
            dir: Arc::clone(&dir),
            same_shard_id,
            ran: Arc::clone(&ran),
        });
        let delivered = dir.deliver_response(
            target_id,
            ResponseEnvelope::new(MessageId::from_raw(1), None, Priority::High, Ok(payload)),
        );
        assert!(!delivered);
        assert!(ran.load(Ordering::Acquire));
        assert_eq!(dir.len(), 1);
    }
}
