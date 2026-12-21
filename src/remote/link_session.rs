//! Connection-level weak-reference symmetric remote Link session table
//! (`LinkSessionTable`) handling `LinkEstablish`, `LinkRemove`, `LinkExited`,
//! and peer-disconnect `Exit(RemoteLinkUnreachable)` propagation (SPEC §8.2 & §12.2).
//!
//! Security & GC invariants:
//! - Stores strictly **weak** [`LocalWeakHeader`] references — NEVER holds strong
//!   `ActorRef`s and NEVER prevents `ExitReason::Unreachable` GC.
//! - NEVER exports or exposes a private local actor to inbound `OneWay`/`Request`
//!   frames; private local actor crashes still propagate `LinkExited` back to
//!   the remote exported peer via this session table.

use std::collections::hash_map::Entry;
use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex, Weak};

use crate::actor::Exit;
use crate::error::{ActorError, ErrorCode, ExitReason};
use crate::id::{ActorAddr, ActorId, ExportGeneration, NodeId};
use crate::remote::frame::WireFrame;
use crate::remote::proxy::ProxyControlBlock;
use crate::runtime::ActorSystem;
use crate::runtime::control_block::{AttachmentId, LocalWeakHeader};

/// Unique key identifying one symmetric link edge across a peer connection.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub(crate) struct LinkEdgeKey {
    peer_node: NodeId,
    remote_actor: ActorId,
    local_actor: ActorId,
}

pub(crate) struct LinkEdgeEntry {
    local_header: LocalWeakHeader,
    /// `true` when the remote peer sent an inbound `LinkEstablish` targeting
    /// this local exported actor (`R2-BUG-06`). Tracked independently of `proxy`
    /// so crossing `B.unlink(A)` vs `A.link(B)` races never drop A's outbound link.
    inbound: bool,
    /// Optional weak handle to the local remote proxy (present on the initiator
    /// side so `LinkExited` / local exit cleanly decrements `proxy.links` for
    /// `ProxyUnwatch` zero-residue GC).
    proxy: Option<Weak<ProxyControlBlock>>,
    /// Monotonic generation stamped whenever `establish_outbound` claims the
    /// outbound half (`0` when `proxy.is_none()`), eliminating `edges` vs
    /// `ProxyControlBlock::links` double-lock & ABA races (`BUG-02`).
    outbound_gen: u64,
}

struct LocalHookSlot {
    gen_id: u64,
    local_header: LocalWeakHeader,
    attachment_id: Option<AttachmentId>,
}

/// Maximum active remote link session edges allowed from a single remote peer
/// (`V02-H15` DoS cap).
const MAX_LINK_EDGES_PER_PEER: usize = 65_536;
/// Global maximum active remote link session edges across all peers (`V02-H15`).
const MAX_LINK_EDGES_GLOBAL: usize = 262_144;

struct LinkSessionState {
    edges: HashMap<LinkEdgeKey, LinkEdgeEntry>,
    /// Secondary index by remote `NodeId` storing `(remote_actor, local_actor)`
    /// (`WL-P5`: eliminates O(N_global) disconnect scans and redundant `peer_edge_counts`).
    peer_edges: HashMap<NodeId, HashSet<(ActorId, ActorId)>>,
    /// Secondary index by local `ActorId` storing `(peer_node, remote_actor)`
    /// (`WL-P5`: eliminates O(N_global) exit/unpublish scans and redundant `edge_counts`).
    local_edges: HashMap<ActorId, HashSet<(NodeId, ActorId)>>,
    /// Active revocable termination hook per local `ActorId` (detached immediately
    /// when `local_edges` for that actor empties).
    hooks: HashMap<ActorId, LocalHookSlot>,
    next_hook_gen: u64,
    next_outbound_gen: u64,
}

/// Snapshot of peer link edges and newly orphaned termination hooks removed
/// atomically under `RemoteManager::peers` and dispatched strictly outside locks.
#[derive(Default)]
pub(crate) struct RemovedPeerLinks {
    edges: Vec<(LinkEdgeKey, LinkEdgeEntry)>,
    detach_hooks: Vec<(LocalWeakHeader, AttachmentId)>,
}

fn insert_edge_locked(
    st: &mut LinkSessionState,
    key: LinkEdgeKey,
    entry: LinkEdgeEntry,
) -> (bool, Option<u64>) {
    if let Entry::Vacant(e) = st.edges.entry(key) {
        let local_header = entry.local_header.clone();
        e.insert(entry);
        st.peer_edges
            .entry(key.peer_node)
            .or_default()
            .insert((key.remote_actor, key.local_actor));
        st.local_edges
            .entry(key.local_actor)
            .or_default()
            .insert((key.peer_node, key.remote_actor));
        let hook_gen = if !st.hooks.contains_key(&key.local_actor) {
            st.next_hook_gen = st.next_hook_gen.wrapping_add(1).max(1);
            let gen_id = st.next_hook_gen;
            st.hooks.insert(
                key.local_actor,
                LocalHookSlot {
                    gen_id,
                    local_header,
                    attachment_id: None,
                },
            );
            Some(gen_id)
        } else {
            None
        };
        (true, hook_gen)
    } else {
        (false, None)
    }
}

fn remove_edge_locked(
    st: &mut LinkSessionState,
    key: &LinkEdgeKey,
    to_detach: &mut Vec<(LocalWeakHeader, AttachmentId)>,
) -> Option<LinkEdgeEntry> {
    let removed = st.edges.remove(key)?;
    if let Some(set) = st.peer_edges.get_mut(&key.peer_node) {
        set.remove(&(key.remote_actor, key.local_actor));
        if set.is_empty() {
            st.peer_edges.remove(&key.peer_node);
        }
    }
    let local_empty = if let Some(set) = st.local_edges.get_mut(&key.local_actor) {
        set.remove(&(key.peer_node, key.remote_actor));
        set.is_empty()
    } else {
        true
    };
    if local_empty {
        st.local_edges.remove(&key.local_actor);
        if let Some(slot) = st.hooks.remove(&key.local_actor)
            && let Some(att_id) = slot.attachment_id
        {
            to_detach.push((slot.local_header, att_id));
        }
    }
    Some(removed)
}

#[inline]
fn detach_hooks_unlocked(hooks: Vec<(LocalWeakHeader, AttachmentId)>) {
    for (hdr, att_id) in hooks {
        hdr.detach_on_terminate(att_id);
    }
}

/// Number of striped per-edge wire-ordering mutexes serializing edge state
/// changes with outbound `LinkEstablish` / `LinkRemove` / `LinkExited` control
/// frame enqueue (`BUG-05`). Power of two for bitmask indexing.
const WIRE_ORDER_SHARDS: usize = 16;

#[inline]
fn wire_order_shard(key: LinkEdgeKey) -> usize {
    let mut h =
        key.peer_node.0 ^ key.remote_actor.0.rotate_left(21) ^ key.local_actor.0.rotate_left(42);
    h ^= h >> 33;
    h = h.wrapping_mul(0xff51_afd7_ed55_8ccd);
    h ^= h >> 33;
    (h as usize) & (WIRE_ORDER_SHARDS - 1)
}

/// Shared interior of [`LinkSessionTable`].
///
/// Strict lock hierarchy (prevents AB-BA deadlock with `RemoteManager::peers`
/// and `ProxyRegistry::proxies`):
/// 1. `wire_order[shard(key)]` (outermost; NEVER acquired while holding `state`,
///    `ProxyControlBlock::state`, `ProxyRegistry::proxies`, or `RemoteManager::peers`)
/// 2. `state` (always dropped BEFORE calling `send_control_frame`, `detach_on_terminate`,
///    or `ProxyControlBlock::remove_link_if_gen`)
/// 3. `ProxyControlBlock::send_control_frame` / `RemoteManager::send_control_frame_or_routed`
struct LinkSessionInner {
    wire_order: [Mutex<()>; WIRE_ORDER_SHARDS],
    state: Mutex<LinkSessionState>,
}

impl LinkSessionInner {
    #[inline]
    fn lock_wire_order(&self, key: LinkEdgeKey) -> std::sync::MutexGuard<'_, ()> {
        self.wire_order[wire_order_shard(key)]
            .lock()
            .unwrap_or_else(|p| p.into_inner())
    }
}

/// Connection-level weak symmetric remote Link session table.
pub(crate) struct LinkSessionTable {
    inner: Arc<LinkSessionInner>,
}

impl LinkSessionTable {
    pub(crate) fn new() -> Self {
        Self {
            inner: Arc::new(LinkSessionInner {
                wire_order: std::array::from_fn(|_| Mutex::new(())),
                state: Mutex::new(LinkSessionState {
                    edges: HashMap::new(),
                    peer_edges: HashMap::new(),
                    local_edges: HashMap::new(),
                    hooks: HashMap::new(),
                    next_hook_gen: 0,
                    next_outbound_gen: 0,
                }),
            }),
        }
    }

    /// Initiates a symmetric, idempotent remote link from `local_header`
    /// (which may be a **private unexported** local actor!) to `proxy`.
    pub(crate) fn establish_outbound(
        &self,
        local_header: &LocalWeakHeader,
        proxy: &Arc<ProxyControlBlock>,
    ) {
        self.establish_outbound_impl(local_header, proxy, || {}, || {}, || {});
    }

    fn establish_outbound_impl(
        &self,
        local_header: &LocalWeakHeader,
        proxy: &Arc<ProxyControlBlock>,
        before_add_link: impl FnOnce(),
        before_wire_lock: impl FnOnce(),
        after_still_owned_before_send: impl FnOnce(),
    ) {
        // Never install or emit `LinkEstablish` on behalf of an already-terminated
        // local actor (`WL-B2`; lock-free atomic fast check on live actors).
        if local_header.is_terminated() {
            return;
        }

        let local_addr = local_header.addr();
        let remote_addr = proxy.addr();
        let key = LinkEdgeKey {
            peer_node: remote_addr.node_id,
            remote_actor: remote_addr.actor_id,
            local_actor: local_addr.actor_id,
        };

        // Check if proxy is already closed before inserting.
        if let Some(reason) = proxy.closed_reason() {
            local_header.push_linked_exit(Exit {
                source: remote_addr,
                reason,
            });
            return;
        }

        let (my_gen, need_hook_gen) = {
            let mut st = self.inner.state.lock().unwrap_or_else(|p| p.into_inner());
            let st = &mut *st;
            if let Some(existing) = st.edges.get_mut(&key) {
                if existing.proxy.is_none() {
                    // Bidirectional LinkEstablish collision: inbound edge arrived
                    // first with `proxy: None`; populate the proxy weak handle so
                    // `ProxyUnwatch` and `remove_outbound` stay consistent (`V02-H15`).
                    let gen_id = st.next_outbound_gen.wrapping_add(1).max(1);
                    st.next_outbound_gen = gen_id;
                    existing.proxy = Some(Arc::downgrade(proxy));
                    existing.outbound_gen = gen_id;
                    (Some(gen_id), None)
                } else {
                    (None, None)
                }
            } else {
                let gen_id = st.next_outbound_gen.wrapping_add(1).max(1);
                st.next_outbound_gen = gen_id;
                let (ins, hook_gen) = insert_edge_locked(
                    st,
                    key,
                    LinkEdgeEntry {
                        local_header: local_header.clone(),
                        inbound: false,
                        proxy: Some(Arc::downgrade(proxy)),
                        outbound_gen: gen_id,
                    },
                );
                (ins.then_some(gen_id), hook_gen)
            }
        };

        let Some(my_gen) = my_gen else {
            // Idempotent duplicate link() call -> no duplicate frames or hooks!
            return;
        };

        before_add_link();

        if let Some(reason) = proxy.add_link(local_addr, my_gen) {
            // Raced with proxy termination / peer disconnect -> deliver fallback
            // Exit ONLY if this call still owns `my_gen` on the outbound half
            // (preventing duplicate LinkedExit when `on_peer_disconnected` or
            // `on_proxy_terminated` already fired it, and never disturbing a
            // newer re-established generation).
            // If a pre-existing `inbound` half exists (collision upgrade), clear
            // ONLY `proxy = None` so the peer's inbound link is preserved (`R2-BUG-06`).
            let mut to_detach = Vec::new();
            let still_owned = {
                let mut st = self.inner.state.lock().unwrap_or_else(|p| p.into_inner());
                if let Some(existing) = st.edges.get_mut(&key)
                    && existing.proxy.is_some()
                    && existing.outbound_gen == my_gen
                {
                    if existing.inbound {
                        existing.proxy = None;
                        existing.outbound_gen = 0;
                        true
                    } else {
                        remove_edge_locked(&mut st, &key, &mut to_detach).is_some()
                    }
                } else {
                    false
                }
            };
            detach_hooks_unlocked(to_detach);
            if let Some(gen_id) = need_hook_gen {
                // Still call install_local_exit_hook so any concurrent sibling edge
                // sharing `gen_id` receives its hook; if no edges remain, it immediately detaches.
                self.install_local_exit_hook(
                    proxy.system(),
                    local_header,
                    local_addr.actor_id,
                    gen_id,
                );
            }
            if still_owned {
                local_header.push_linked_exit(Exit {
                    source: remote_addr,
                    reason,
                });
            }
            return;
        }

        // Attach AT MOST ONE revocable weak termination hook per local actor;
        // revoked immediately once its last remote link edge is removed.
        if let Some(gen_id) = need_hook_gen {
            self.install_local_exit_hook(proxy.system(), local_header, local_addr.actor_id, gen_id);
        }

        before_wire_lock();

        // `BUG-02` & `BUG-05`: Serialize the `still_owned` generation check AND
        // `WireFrame::LinkEstablish` enqueue under the per-edge `wire_order` lock
        // (dropping `inner.state` before calling `send_control_frame` to preserve
        // lock hierarchy). Any concurrent `handle_inbound_remove`, `remove_outbound`,
        // or local exit hook for `key` acquires the same `wire_order` shard:
        // - If revocation ran first, `still_owned` is `false` -> roll back ONLY
        //   `my_gen` from `proxy.links` (ABA-safe) and abort without sending a
        //   stale `LinkEstablish`.
        // - If `LinkEstablish` ran first, revocation enqueues its compensating
        //   `LinkRemove` / `LinkExited` strictly AFTER `LinkEstablish` on the wire.
        let still_owned = {
            let _wire = self.inner.lock_wire_order(key);
            let owned = {
                let st = self.inner.state.lock().unwrap_or_else(|p| p.into_inner());
                st.edges
                    .get(&key)
                    .is_some_and(|e| e.proxy.is_some() && e.outbound_gen == my_gen)
            };
            if owned {
                after_still_owned_before_send();
                // Always send `LinkEstablish` on first outbound link (including collision
                // upgrade from an existing inbound edge) so the remote side validates
                // `export_gen` and crossing `LinkRemove` frames cannot silently erase our
                // outbound link (`R2-BUG-06`).
                let _ = proxy.send_control_frame(WireFrame::LinkEstablish {
                    local_actor: local_addr.actor_id,
                    target_exported: remote_addr.actor_id,
                    export_gen: proxy.export_gen(),
                });
            }
            owned
        };

        if !still_owned {
            proxy.remove_link_if_gen(local_addr, my_gen);
        }
    }

    /// Symmetrically removes an active outbound remote link without affecting
    /// any `monitor` subscriptions.
    pub(crate) fn remove_outbound(
        &self,
        local_header: &LocalWeakHeader,
        proxy: &Arc<ProxyControlBlock>,
    ) {
        let local_addr = local_header.addr();
        let remote_addr = proxy.addr();
        let key = LinkEdgeKey {
            peer_node: remote_addr.node_id,
            remote_actor: remote_addr.actor_id,
            local_actor: local_addr.actor_id,
        };

        let mut to_detach = Vec::new();
        let removed_entry = {
            let _wire = self.inner.lock_wire_order(key);
            let removed = {
                let mut st = self.inner.state.lock().unwrap_or_else(|p| p.into_inner());
                remove_edge_locked(&mut st, &key, &mut to_detach)
            };
            if let Some(ref entry) = removed {
                // Emit a single unambiguous `LinkRemove` frame tagged with
                // `revoke_both: entry.inbound` (`R3-BUG-05`) under `wire_order`
                // so a concurrent `establish_outbound` can never emit a stale
                // `LinkEstablish` after this `LinkRemove` (`BUG-05`).
                proxy.send_control_frame(WireFrame::LinkRemove {
                    local_actor: local_addr.actor_id,
                    target_exported: remote_addr.actor_id,
                    revoke_both: entry.inbound,
                });
            }
            removed
        };
        detach_hooks_unlocked(to_detach);

        // Suppress any already-queued remote `LinkedExit` from this peer actor
        // so `unlink` takes effect immediately even against in-flight control signals (`V02-M06`).
        local_header.suppress_queued_linked_exit(remote_addr);

        if let Some(entry) = removed_entry
            && entry.outbound_gen != 0
        {
            proxy.remove_link_if_gen(local_addr, entry.outbound_gen);
        }
    }

    /// Handles an inbound `WireFrame::LinkEstablish` from `peer_node`:
    /// - Strictly verifies `target_exported` is currently exported at `export_gen`.
    /// - If absent/unpublished/dead: immediately replies `LinkExited`!
    /// - If live: installs a weak session edge and termination hook on the
    ///   exported target (never creating a remote `ActorRef` for the caller!).
    pub(crate) fn handle_inbound_establish(
        &self,
        sys: &ActorSystem,
        peer_node: NodeId,
        remote_actor: ActorId,
        target_exported: ActorId,
        export_gen: ExportGeneration,
    ) {
        let target = match sys
            .remote_manager()
            .export_table()
            .resolve_inbound_target(target_exported, export_gen)
        {
            Ok(t) => t,
            Err(err) => {
                let reason = match err.code {
                    ErrorCode::ActorUnpublished => {
                        ExitReason::Failed(ActorError::new(ErrorCode::ActorUnpublished))
                    }
                    _ => ExitReason::Unknown,
                };
                Self::send_link_exited(sys, peer_node, target_exported, remote_actor, reason);
                return;
            }
        };

        let local_header = target.local_weak_header();
        let key = LinkEdgeKey {
            peer_node,
            remote_actor,
            local_actor: target_exported,
        };

        let (became_inbound, need_hook_gen, capacity_exceeded) = {
            let mut st = self.inner.state.lock().unwrap_or_else(|p| p.into_inner());
            if let Some(existing) = st.edges.get_mut(&key) {
                let was_inbound = existing.inbound;
                existing.inbound = true;
                (!was_inbound, None, false)
            } else {
                let peer_cnt = st.peer_edges.get(&peer_node).map_or(0, HashSet::len);
                if st.edges.len() >= MAX_LINK_EDGES_GLOBAL || peer_cnt >= MAX_LINK_EDGES_PER_PEER {
                    (false, None, true)
                } else {
                    let (ins, hook_gen) = insert_edge_locked(
                        &mut st,
                        key,
                        LinkEdgeEntry {
                            local_header: local_header.clone(),
                            inbound: true,
                            proxy: None,
                            outbound_gen: 0,
                        },
                    );
                    (ins, hook_gen, false)
                }
            }
        };

        if capacity_exceeded {
            log::warn!(
                "rejected inbound LinkEstablish from {peer_node}: remote link session limit exceeded"
            );
            Self::send_link_exited(
                sys,
                peer_node,
                target_exported,
                remote_actor,
                ExitReason::Failed(ActorError::with_message(
                    ErrorCode::TooManyPendingRequests,
                    "remote link session limit exceeded",
                )),
            );
            return;
        }

        // Re-verify export status AFTER inserting the edge to close the TOCTOU
        // window with concurrent `unpublish` (`V02-H15`), while preserving any
        // concurrent outbound link (`existing.proxy.is_some()`) that upgraded
        // this edge in the meantime (`R3-BUG-06`).
        if became_inbound
            && let Err(err) = sys
                .remote_manager()
                .export_table()
                .resolve_inbound_target(target_exported, export_gen)
        {
            let mut to_detach = Vec::new();
            let revoked_inbound = {
                let mut st = self.inner.state.lock().unwrap_or_else(|p| p.into_inner());
                if let Some(existing) = st.edges.get_mut(&key)
                    && existing.proxy.is_some()
                {
                    let was_inbound = existing.inbound;
                    existing.inbound = false;
                    was_inbound
                } else {
                    remove_edge_locked(&mut st, &key, &mut to_detach).is_some()
                }
            };
            detach_hooks_unlocked(to_detach);
            if let Some(gen_id) = need_hook_gen {
                self.install_local_exit_hook(sys, &local_header, target_exported, gen_id);
            }
            if revoked_inbound {
                let reason = match err.code {
                    ErrorCode::ActorUnpublished => {
                        ExitReason::Failed(ActorError::new(ErrorCode::ActorUnpublished))
                    }
                    _ => ExitReason::Unknown,
                };
                Self::send_link_exited(sys, peer_node, target_exported, remote_actor, reason);
            }
            return;
        }

        if let Some(gen_id) = need_hook_gen {
            // If `target_exported` already terminated right after lookup,
            // `attach_on_terminate` fires synchronously and sends `LinkExited`!
            self.install_local_exit_hook(sys, &local_header, target_exported, gen_id);
        }
    }

    /// Handles an inbound `WireFrame::LinkRemove` from `peer_node` (`R3-BUG-05`, `BUG-05`).
    pub(crate) fn handle_inbound_remove(
        &self,
        sys: &ActorSystem,
        peer_node: NodeId,
        remote_actor: ActorId,
        local_actor: ActorId,
        revoke_both: bool,
    ) {
        let key = LinkEdgeKey {
            peer_node,
            remote_actor,
            local_actor,
        };
        let mut to_detach = Vec::new();
        let removed = {
            let _wire = self.inner.lock_wire_order(key);
            let mut notify_peer_outbound_cancelled = false;
            let removed = {
                let mut st = self.inner.state.lock().unwrap_or_else(|p| p.into_inner());
                if !revoke_both {
                    if let Some(existing) = st.edges.get_mut(&key) {
                        if existing.proxy.is_some() {
                            // A 1-direction `LinkRemove(revoke_both = false)` cancels ONLY
                            // the peer's earlier inbound half (even if `inbound` was already
                            // cleared), preserving our active outbound link (`R2-BUG-06` / `R3-BUG-05`).
                            existing.inbound = false;
                            None
                        } else {
                            remove_edge_locked(&mut st, &key, &mut to_detach)
                        }
                    } else {
                        None
                    }
                } else {
                    if let Some(existing) = st.edges.get(&key)
                        && !existing.inbound
                        && existing.proxy.is_some()
                    {
                        // Crossing `B.unlink(A)` (`revoke_both = true`) arrived right
                        // after `A.unlink(B); A.link(B)`: remove our fresh outbound
                        // edge AND send ONE `LinkRemove(revoke_both = false)` under
                        // `wire_order` so it is strictly ordered after any already-sent
                        // `LinkEstablish`, or prevents a not-yet-sent `LinkEstablish`
                        // from ever being transmitted (`BUG-05`).
                        notify_peer_outbound_cancelled = true;
                    }
                    remove_edge_locked(&mut st, &key, &mut to_detach)
                }
            };
            if notify_peer_outbound_cancelled {
                let frame = WireFrame::LinkRemove {
                    local_actor,
                    target_exported: remote_actor,
                    revoke_both: false,
                };
                let sent_via_proxy = removed
                    .as_ref()
                    .and_then(|e| e.proxy.as_ref().and_then(Weak::upgrade))
                    .is_some_and(|pcb| pcb.send_control_frame(frame.clone()));
                if !sent_via_proxy {
                    let _ = sys
                        .remote_manager()
                        .send_control_frame_or_routed(sys, peer_node, None, &frame);
                }
            }
            removed
        };
        detach_hooks_unlocked(to_detach);
        if let Some(entry) = removed {
            // Suppress any in-flight `LinkedExit` queued before this symmetric unlink.
            entry
                .local_header
                .suppress_queued_linked_exit(ActorAddr::new(peer_node, remote_actor));
            if let Some(pcb) = entry.proxy.and_then(|w| w.upgrade()) {
                pcb.remove_link_if_gen(entry.local_header.addr(), entry.outbound_gen);
            }
        }
    }

    /// Handles an inbound `WireFrame::LinkExited` from `peer_node`, removing
    /// the session edge and delivering `ControlSignal::LinkedExit` strictly
    /// in connection stream order.
    pub(crate) fn handle_inbound_exited(
        &self,
        peer_node: NodeId,
        source_actor: ActorId,
        target_actor: ActorId,
        reason: ExitReason,
    ) {
        let key = LinkEdgeKey {
            peer_node,
            remote_actor: source_actor,
            local_actor: target_actor,
        };
        let is_unpublish = matches!(
            &reason,
            ExitReason::Failed(err) if err.code == ErrorCode::ActorUnpublished
        );
        let mut to_detach = Vec::new();
        let delivery = {
            let mut st = self.inner.state.lock().unwrap_or_else(|p| p.into_inner());
            if is_unpublish
                && let Some(existing) = st.edges.get_mut(&key)
                && existing.inbound
                && existing.proxy.is_some()
            {
                // The remote actor was only unpublished (still alive with an
                // active inbound link to our local actor): clear only the
                // outbound proxy half while still delivering `ActorUnpublished`
                // to `local_header` (`R2-BUG-06`).
                let proxy = existing.proxy.take();
                let out_gen = std::mem::take(&mut existing.outbound_gen);
                Some((existing.local_header.clone(), proxy.map(|p| (p, out_gen))))
            } else {
                remove_edge_locked(&mut st, &key, &mut to_detach).map(|entry| {
                    (
                        entry.local_header,
                        entry.proxy.map(|p| (p, entry.outbound_gen)),
                    )
                })
            }
        };
        detach_hooks_unlocked(to_detach);
        if let Some((local_header, proxy)) = delivery {
            if let Some((w, out_gen)) = proxy
                && let Some(pcb) = w.upgrade()
            {
                pcb.remove_link_if_gen(local_header.addr(), out_gen);
            }
            local_header.push_linked_exit(Exit {
                source: ActorAddr::new(peer_node, source_actor),
                reason,
            });
        }
    }

    /// Removes and returns all link edges associated with `peer_node` without
    /// invoking any external callbacks (allowing `RemoteManager` to snapshot
    /// atomically under `peers` and dispatch strictly outside locks).
    pub(crate) fn take_for_peer(&self, peer_node: NodeId) -> RemovedPeerLinks {
        let mut st = self.inner.state.lock().unwrap_or_else(|p| p.into_inner());
        let Some(peer_set) = st.peer_edges.remove(&peer_node) else {
            return RemovedPeerLinks::default();
        };
        let mut detach_hooks = Vec::new();
        let edges = peer_set
            .into_iter()
            .filter_map(|(remote_actor, local_actor)| {
                let k = LinkEdgeKey {
                    peer_node,
                    remote_actor,
                    local_actor,
                };
                remove_edge_locked(&mut st, &k, &mut detach_hooks).map(|e| (k, e))
            })
            .collect();
        RemovedPeerLinks {
            edges,
            detach_hooks,
        }
    }

    /// Dispatches `Exit { reason: RemoteLinkUnreachable }` and detaches any
    /// orphaned termination hooks for link edges removed via [`Self::take_for_peer`].
    pub(crate) fn dispatch_peer_disconnected(affected: RemovedPeerLinks) {
        detach_hooks_unlocked(affected.detach_hooks);
        for (key, entry) in affected.edges {
            if let Some(pcb) = entry.proxy.and_then(|w| w.upgrade()) {
                pcb.remove_link_if_gen(entry.local_header.addr(), entry.outbound_gen);
            }
            entry.local_header.push_linked_exit(Exit {
                source: ActorAddr::new(key.peer_node, key.remote_actor),
                reason: ExitReason::RemoteLinkUnreachable,
            });
        }
    }

    /// Fires `Exit { reason: RemoteLinkUnreachable }` to every locally linked
    /// actor associated with `peer_node` when the connection drops.
    pub(crate) fn on_peer_disconnected(&self, peer_node: NodeId) {
        let affected = self.take_for_peer(peer_node);
        Self::dispatch_peer_disconnected(affected);
    }

    /// Delivers `ControlSignal::LinkedExit` exactly once for all local actors
    /// linked to a remote proxy that just terminated (e.g., `ActorUnpublished`,
    /// `ProxyDown`, or lazy-connect failure), deduplicating against any
    /// concurrent `LinkExited` / `on_peer_disconnected` via edge ownership.
    pub(crate) fn on_proxy_terminated(
        &self,
        remote_addr: ActorAddr,
        linked_locals: &HashMap<ActorAddr, u64>,
        reason: &ExitReason,
    ) {
        if linked_locals.is_empty() {
            return;
        }
        let is_unpublish = matches!(
            reason,
            ExitReason::Failed(err) if err.code == ErrorCode::ActorUnpublished
        );
        let mut to_detach = Vec::new();
        let affected: Vec<LocalWeakHeader> = {
            let mut st = self.inner.state.lock().unwrap_or_else(|p| p.into_inner());
            linked_locals
                .iter()
                .filter_map(|(local_addr, &expected_gen)| {
                    let key = LinkEdgeKey {
                        peer_node: remote_addr.node_id,
                        remote_actor: remote_addr.actor_id,
                        local_actor: local_addr.actor_id,
                    };
                    let owns_gen = st
                        .edges
                        .get(&key)
                        .is_some_and(|e| e.proxy.is_some() && e.outbound_gen == expected_gen);
                    if !owns_gen {
                        return None;
                    }
                    if is_unpublish
                        && let Some(existing) = st.edges.get_mut(&key)
                        && existing.inbound
                    {
                        existing.proxy = None;
                        existing.outbound_gen = 0;
                        Some(existing.local_header.clone())
                    } else {
                        remove_edge_locked(&mut st, &key, &mut to_detach).map(|e| e.local_header)
                    }
                })
                .collect()
        };
        detach_hooks_unlocked(to_detach);
        for local_header in affected {
            local_header.push_linked_exit(Exit {
                source: remote_addr,
                reason: reason.clone(),
            });
        }
    }

    /// Cleans up inbound remote link edges targeting a local actor whose remote
    /// export count just dropped `>0 -> 0` (without stopping the local actor or
    /// disturbing any outbound links it initiated to other remote actors), and
    /// notifies each linked peer with `LinkExited(ActorUnpublished)`.
    pub(crate) fn on_local_actor_unpublished(
        &self,
        local_actor: ActorId,
    ) -> Vec<(NodeId, ActorId)> {
        let mut to_detach = Vec::new();
        let notify_peers = {
            let mut st = self.inner.state.lock().unwrap_or_else(|p| p.into_inner());
            let candidate_keys: Vec<LinkEdgeKey> = st
                .local_edges
                .get(&local_actor)
                .map(|s| {
                    s.iter()
                        .map(|&(peer_node, remote_actor)| LinkEdgeKey {
                            peer_node,
                            remote_actor,
                            local_actor,
                        })
                        .collect()
                })
                .unwrap_or_default();
            let mut remove_keys = Vec::new();
            let mut notify_only = Vec::new();
            for k in candidate_keys {
                if let Some(e) = st.edges.get_mut(&k)
                    && e.inbound
                {
                    if e.proxy.is_none() {
                        remove_keys.push(k);
                    } else {
                        // Bidirectional edge: revoke only the inbound half so the
                        // local actor's outbound link remains intact (`R2-BUG-06`).
                        e.inbound = false;
                        notify_only.push((k.peer_node, k.remote_actor));
                    }
                }
            }
            let mut peers = Vec::with_capacity(remove_keys.len() + notify_only.len());
            for k in remove_keys {
                if remove_edge_locked(&mut st, &k, &mut to_detach).is_some() {
                    peers.push((k.peer_node, k.remote_actor));
                }
            }
            peers.extend(notify_only);
            peers
        };
        detach_hooks_unlocked(to_detach);
        notify_peers
    }

    /// Clears all remaining link sessions during `ActorSystem::shutdown()`.
    pub(crate) fn clear_all(&self) {
        let to_detach: Vec<(LocalWeakHeader, AttachmentId)> = {
            let mut st = self.inner.state.lock().unwrap_or_else(|p| p.into_inner());
            st.edges.clear();
            st.peer_edges.clear();
            st.local_edges.clear();
            st.hooks
                .drain()
                .filter_map(|(_, slot)| slot.attachment_id.map(|id| (slot.local_header, id)))
                .collect()
        };
        detach_hooks_unlocked(to_detach);
    }

    /// Returns the number of currently active weak remote link edges (for tests/soak).
    #[allow(dead_code)]
    pub(crate) fn len(&self) -> usize {
        self.inner
            .state
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .edges
            .len()
    }

    fn install_local_exit_hook(
        &self,
        sys: &ActorSystem,
        local_header: &LocalWeakHeader,
        local_actor: ActorId,
        expected_gen: u64,
    ) {
        let weak_inner = Arc::downgrade(&self.inner);
        let weak_sys = sys.downgrade_inner();
        let att_id = local_header.attach_on_terminate(move |reason| {
            let Some(inner) = weak_inner.upgrade() else {
                return;
            };
            let affected: Vec<(LinkEdgeKey, LinkEdgeEntry)> = {
                let mut st = inner.state.lock().unwrap_or_else(|p| p.into_inner());
                st.hooks.remove(&local_actor);
                let keys = st.local_edges.remove(&local_actor).unwrap_or_default();
                keys.into_iter()
                    .filter_map(|(peer_node, remote_actor)| {
                        let k = LinkEdgeKey {
                            peer_node,
                            remote_actor,
                            local_actor,
                        };
                        let e = st.edges.remove(&k)?;
                        if let Some(set) = st.peer_edges.get_mut(&peer_node) {
                            set.remove(&(remote_actor, local_actor));
                            if set.is_empty() {
                                st.peer_edges.remove(&peer_node);
                            }
                        }
                        Some((k, e))
                    })
                    .collect()
            };
            let sys_opt = weak_sys.upgrade().map(ActorSystem::from_inner);
            for (key, entry) in affected {
                let frame = WireFrame::LinkExited {
                    source_actor: key.local_actor,
                    target_actor: key.remote_actor,
                    reason: reason.clone(),
                };
                // `WL-B1` & `BUG-05`: Serialize `LinkExited` enqueue under
                // `wire_order` so it ALWAYS follows any in-flight `LinkEstablish`
                // that already passed `still_owned`, and route through `pcb`
                // BEFORE `remove_link_if_gen` so `Connecting` proxies preserve
                // FIFO order and `Ready` proxies stay bound to `bound_peer_nonce`.
                let pcb_opt = entry.proxy.as_ref().and_then(Weak::upgrade);
                {
                    let _wire = inner.lock_wire_order(key);
                    let sent_via_proxy = pcb_opt
                        .as_ref()
                        .is_some_and(|pcb| pcb.send_control_frame(frame.clone()));
                    if !sent_via_proxy
                        && (entry.inbound || entry.proxy.is_none())
                        && let Some(ref s) = sys_opt
                    {
                        let _ = s.remote_manager().send_control_frame_or_routed(
                            s,
                            key.peer_node,
                            None,
                            &frame,
                        );
                    }
                }
                if let Some(pcb) = pcb_opt {
                    pcb.remove_link_if_gen(entry.local_header.addr(), entry.outbound_gen);
                }
            }
        });
        if att_id.is_none() {
            return;
        }
        let detach_now = {
            let mut st = self.inner.state.lock().unwrap_or_else(|p| p.into_inner());
            if st.local_edges.contains_key(&local_actor)
                && let Some(slot) = st.hooks.get_mut(&local_actor)
                && slot.gen_id == expected_gen
            {
                slot.attachment_id = Some(att_id);
                false
            } else {
                true
            }
        };
        if detach_now {
            local_header.detach_on_terminate(att_id);
        }
    }

    fn send_link_exited(
        sys: &ActorSystem,
        peer_node: NodeId,
        source_actor: ActorId,
        target_actor: ActorId,
        reason: ExitReason,
    ) {
        let _ = sys.remote_manager().send_control_frame_or_routed(
            sys,
            peer_node,
            None,
            &WireFrame::LinkExited {
                source_actor,
                target_actor,
                reason,
            },
        );
    }
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    use bytes::BytesMut;

    use crate::actor::{Actor, Context, Exit, HandlerDispatch};
    use crate::codec::{DecodeCtx, EncodeCtx, RemoteProtocol};
    use crate::config::{ActorSystemConfig, ListenConfig};
    use crate::error::{ActorError, ErrorCode, ExitReason};
    use crate::id::{
        ApplicationId, CodecId, DeterministicIdentityGenerator, ExportGeneration, ProtocolId,
        ProtocolVersion, VariantId,
    };
    use crate::protocol::{Payload, Protocol, stable_protocol_id};
    use crate::remote::frame::WireFrame;
    use crate::request::promise::RawReplyRoute;
    use crate::runtime::ActorSystem;

    enum LinkProto {}

    impl Protocol for LinkProto {
        const WIRE_NAME: &'static str = "raf.test.s24.link";
        const PROTOCOL_ID: ProtocolId = stable_protocol_id(Self::WIRE_NAME);
        const PROTOCOL_VERSION: ProtocolVersion = ProtocolVersion::V1;
        const CODEC_ID: CodecId = CodecId::RAF_BINARY;
        type BlockingMessage = ();
        fn into_blocking_message(_: Payload<Self>, _: Option<RawReplyRoute>) {}
    }

    impl RemoteProtocol for LinkProto {
        fn encode_variant(
            _: &Self,
            _: &mut BytesMut,
            _: &mut EncodeCtx<'_>,
        ) -> Result<VariantId, ActorError> {
            Err(ActorError::new(ErrorCode::SerializationFailed))
        }
        fn decode_variant(
            _: VariantId,
            _: &mut &[u8],
            _: &mut DecodeCtx<'_>,
        ) -> Result<Self, ActorError> {
            Err(ActorError::new(ErrorCode::SerializationFailed))
        }
    }

    struct TrappingActor {
        exits: Arc<Mutex<Vec<Exit>>>,
    }

    impl Actor for TrappingActor {
        type Protocol = LinkProto;

        fn on_linked_down(&mut self, _ctx: &mut Context<Self>, exit: Exit) {
            self.exits.lock().unwrap().push(exit);
        }
    }

    impl HandlerDispatch for TrappingActor {
        const IS_SYNC: bool = true;
        fn dispatch_sync(
            &mut self,
            _: &mut Context<Self>,
            _: Payload<LinkProto>,
            _: Option<RawReplyRoute>,
        ) {
        }
        async fn dispatch_async(
            &mut self,
            _: &mut Context<Self>,
            _: Payload<LinkProto>,
            _: Option<RawReplyRoute>,
        ) {
        }
    }

    struct PrivateLinker {
        target: crate::ActorRef<LinkProto>,
        exits: Arc<Mutex<Vec<Exit>>>,
        trap: bool,
    }

    impl Actor for PrivateLinker {
        type Protocol = LinkProto;

        async fn on_start(&mut self, ctx: &mut Context<Self>) -> Result<(), ActorError> {
            ctx.link(&self.target);
            // Idempotent duplicate link must NOT duplicate sessions!
            ctx.link(&self.target);
            Ok(())
        }

        fn on_linked_down(&mut self, ctx: &mut Context<Self>, exit: Exit) {
            self.exits.lock().unwrap().push(exit.clone());
            if !self.trap && !exit.reason.is_normal() {
                ctx.quit(exit.reason);
            }
        }
    }

    impl HandlerDispatch for PrivateLinker {
        const IS_SYNC: bool = true;
        fn dispatch_sync(
            &mut self,
            _: &mut Context<Self>,
            _: Payload<LinkProto>,
            _: Option<RawReplyRoute>,
        ) {
        }
        async fn dispatch_async(
            &mut self,
            _: &mut Context<Self>,
            _: Payload<LinkProto>,
            _: Option<RawReplyRoute>,
        ) {
        }
    }

    fn sys_node(id: u64, nonce: u64) -> ActorSystem {
        let cfg = ActorSystemConfig {
            application_id: ApplicationId::new(240),
            node_id_generator: Some(DeterministicIdentityGenerator::new(id, nonce).into_arc()),
            ..Default::default()
        };
        ActorSystem::new(cfg).unwrap()
    }

    #[tokio::test]
    async fn private_local_unreachable_propagates_link_exited_and_private_actor_is_immune_to_kill()
    {
        let sys_a = sys_node(1, 100);
        let sys_b = sys_node(2, 200);

        let ep_b = sys_b
            .open(ListenConfig::tcp(SocketAddr::new(
                IpAddr::V4(Ipv4Addr::LOCALHOST),
                0,
            )))
            .await
            .unwrap();

        let b_exits = Arc::new(Mutex::new(Vec::new()));
        let b_exported = sys_b
            .spawn_ready(TrappingActor {
                exits: Arc::clone(&b_exits),
            })
            .await
            .unwrap();
        let b_private = sys_b
            .spawn_ready(TrappingActor {
                exits: Arc::new(Mutex::new(Vec::new())),
            })
            .await
            .unwrap();
        sys_b.publish(b_exported.clone(), ep_b).await.unwrap();

        let proxy_b = sys_a.remote_actor::<LinkProto>(ep_b.addr).await.unwrap();

        // 1. Spawn a PRIVATE unexported actor on A linked to exported actor on B,
        //    then DROP its last ActorRef on A -> verify weak LinkSession does NOT
        //    block Unreachable GC AND propagates `ExitReason::Unreachable` to B!
        let a_exits = Arc::new(Mutex::new(Vec::new()));
        let a_private = sys_a
            .spawn_ready(PrivateLinker {
                target: proxy_b.clone(),
                exits: Arc::clone(&a_exits),
                trap: true,
            })
            .await
            .unwrap();
        let a_addr = a_private.addr();

        // Wait until B's LinkSessionTable records the symmetric edge (len == 1, deduplicated!)
        let dl = tokio::time::Instant::now() + Duration::from_secs(2);
        while sys_b.remote_manager().link_sessions().len() == 0 && tokio::time::Instant::now() < dl
        {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert_eq!(sys_a.remote_manager().link_sessions().len(), 1);
        assert_eq!(sys_b.remote_manager().link_sessions().len(), 1);

        // Drop last strong ref to private actor on A -> triggers Unreachable!
        drop(a_private);

        let dl2 = tokio::time::Instant::now() + Duration::from_secs(2);
        while b_exits.lock().unwrap().is_empty() && tokio::time::Instant::now() < dl2 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        {
            let ex = b_exits.lock().unwrap();
            assert_eq!(ex.len(), 1);
            assert_eq!(ex[0].source, a_addr);
            assert_eq!(ex[0].reason, ExitReason::Unreachable);
        }
        assert_eq!(sys_a.remote_manager().link_sessions().len(), 0);
        assert_eq!(sys_b.remote_manager().link_sessions().len(), 0);

        // 2. Spoofed KillActor targeting PRIVATE unexported `b_private` MUST be ignored!
        let conn_a_to_b = sys_a
            .remote_manager()
            .get_connection(sys_b.node_id())
            .unwrap();
        conn_a_to_b
            .send_control_frame(&WireFrame::KillActor {
                target_exported: b_private.addr().actor_id,
                export_gen: ExportGeneration::INITIAL,
            })
            .unwrap();
        tokio::time::sleep(Duration::from_millis(40)).await;
        assert!(
            b_private.downgrade().upgrade().is_some(),
            "private unexported actor MUST be immune to remote KillActor"
        );

        // 3. Legitimate cross-node `proxy_b.kill()` kills exported `b_exported`!
        let b_weak = b_exported.downgrade();
        proxy_b.kill();
        let dl3 = tokio::time::Instant::now() + Duration::from_secs(2);
        while b_weak.upgrade().is_some() && tokio::time::Instant::now() < dl3 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert!(
            b_weak.upgrade().is_none(),
            "remote KillActor must kill exported target"
        );

        sys_a.shutdown().await.unwrap();
        sys_b.shutdown().await.unwrap();
    }

    #[tokio::test]
    async fn fifty_thousand_remote_link_unlink_cycles_leave_zero_on_terminate_hooks() {
        let sys_a = sys_node(101, 1001);
        let sys_b = sys_node(102, 1002);

        let ep_b = sys_b
            .open(ListenConfig::tcp(SocketAddr::new(
                IpAddr::V4(Ipv4Addr::LOCALHOST),
                0,
            )))
            .await
            .unwrap();

        let b_exported = sys_b
            .spawn_ready(TrappingActor {
                exits: Arc::new(Mutex::new(Vec::new())),
            })
            .await
            .unwrap();
        sys_b.publish(b_exported.clone(), ep_b).await.unwrap();

        let a_local = sys_a
            .spawn_ready(TrappingActor {
                exits: Arc::new(Mutex::new(Vec::new())),
            })
            .await
            .unwrap();
        let a_hdr = a_local.local_weak_header();

        let proxy_b = sys_a.remote_actor::<LinkProto>(ep_b.addr).await.unwrap();
        let pcb = sys_a
            .remote_manager()
            .proxy_registry()
            .get_existing(proxy_b.addr())
            .expect("live proxy control block");

        // Exercise 50,000 outbound link/unlink cycles directly on LinkSessionTable +
        // verify zero residual on_terminate callbacks on the long-lived local actor!
        let sessions = sys_a.remote_manager().link_sessions();
        for _ in 0..50_000 {
            sessions.establish_outbound(&a_hdr, &pcb);
            sessions.remove_outbound(&a_hdr, &pcb);
        }
        assert_eq!(sessions.len(), 0);
        assert_eq!(
            a_hdr.on_terminate_len(),
            0,
            "50,000 link/unlink cycles must leave 0 residual on_terminate hooks"
        );

        // Also verify ProxyControlBlock attach/detach zero residue.
        let pid = pcb.attach_on_terminate(|_| {});
        assert!(!pid.is_none());
        assert_eq!(pcb.on_terminate_len(), 1);
        assert!(pcb.detach_on_terminate(pid));
        assert!(!pcb.detach_on_terminate(pid));
        assert_eq!(pcb.on_terminate_len(), 0);

        sys_a.shutdown().await.unwrap();
        sys_b.shutdown().await.unwrap();
    }

    #[tokio::test]
    async fn wl_b1_connecting_proxy_local_exit_queues_link_exited_behind_link_establish() {
        let sys_a = sys_node(111, 1111);
        let sys_b = sys_node(112, 1112);

        let ep_b = sys_b
            .open(ListenConfig::tcp(SocketAddr::new(
                IpAddr::V4(Ipv4Addr::LOCALHOST),
                0,
            )))
            .await
            .unwrap();

        let b_exits = Arc::new(Mutex::new(Vec::new()));
        let b_exported = sys_b
            .spawn_ready(TrappingActor {
                exits: Arc::clone(&b_exits),
            })
            .await
            .unwrap();
        sys_b.publish(b_exported.clone(), ep_b).await.unwrap();

        // Create a `Connecting` proxy on Node A BEFORE any TCP connection to Node B exists.
        let wire_b = crate::codec::WireActorRef {
            addr: b_exported.addr(),
            protocol_id: LinkProto::PROTOCOL_ID,
            export_gen: ExportGeneration::INITIAL,
            endpoint: ep_b,
            advertised_host: None,
        };
        let (connecting_ref, is_connecting) = sys_a
            .remote_manager()
            .proxy_registry()
            .get_or_create_connecting_proxy::<LinkProto>(
                &sys_a,
                wire_b,
                LinkProto::encode_remote_variant,
            )
            .unwrap();
        assert!(is_connecting);
        let pcb = sys_a
            .remote_manager()
            .proxy_registry()
            .get_existing(b_exported.addr())
            .expect("connecting proxy present");

        // Local private actor links to the `Connecting` proxy (queues `LinkEstablish`),
        // then exits with trappable `ExitReason::Unreachable` BEFORE the connection
        // to Node B is established.
        let a_local = sys_a
            .spawn_ready(TrappingActor {
                exits: Arc::new(Mutex::new(Vec::new())),
            })
            .await
            .unwrap();
        let a_addr = a_local.addr();
        let a_hdr = a_local.local_weak_header();
        sys_a
            .remote_manager()
            .link_sessions()
            .establish_outbound(&a_hdr, &pcb);
        assert_eq!(sys_a.remote_manager().link_sessions().len(), 1);

        drop(a_local);
        sys_a.wait_actor_done(a_addr).await;
        assert_eq!(sys_a.remote_manager().link_sessions().len(), 0);

        // Now connect Node A -> Node B, promoting the `Connecting` proxy and flushing
        // `pending_controls` (`LinkEstablish` followed strictly by `LinkExited(Unreachable)`).
        let _ = sys_a.connect(ep_b.addr).await.unwrap();

        let dl = tokio::time::Instant::now() + Duration::from_secs(3);
        while b_exits.lock().unwrap().is_empty() && tokio::time::Instant::now() < dl {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        {
            let ex = b_exits.lock().unwrap();
            assert_eq!(ex.len(), 1);
            assert_eq!(ex[0].source, a_addr);
            assert_eq!(ex[0].reason, ExitReason::Unreachable);
        }
        // `b_exported` is still alive (trapped `Unreachable`), so `len() == 0`
        // proves `LinkExited` arrived strictly AFTER `LinkEstablish` and tore down the edge.
        assert!(b_exported.downgrade().upgrade().is_some());

        // Wait briefly for Node B to finish tearing down any inbound edge.
        let dl2 = tokio::time::Instant::now() + Duration::from_secs(2);
        while sys_b.remote_manager().link_sessions().len() > 0 && tokio::time::Instant::now() < dl2
        {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert_eq!(
            sys_b.remote_manager().link_sessions().len(),
            0,
            "WL-B1: remote node must have zero zombie link edges after Connecting promotion"
        );

        drop(connecting_ref);
        sys_a.shutdown().await.unwrap();
        sys_b.shutdown().await.unwrap();
    }

    #[tokio::test]
    async fn wl_b2_establish_outbound_for_terminated_local_actor_emits_no_zombie_edge() {
        let sys_a = sys_node(113, 1113);
        let sys_b = sys_node(114, 1114);

        let ep_b = sys_b
            .open(ListenConfig::tcp(SocketAddr::new(
                IpAddr::V4(Ipv4Addr::LOCALHOST),
                0,
            )))
            .await
            .unwrap();

        let b_exits = Arc::new(Mutex::new(Vec::new()));
        let b_exported = sys_b
            .spawn_ready(TrappingActor {
                exits: Arc::clone(&b_exits),
            })
            .await
            .unwrap();
        sys_b.publish(b_exported.clone(), ep_b).await.unwrap();

        let proxy_b = sys_a.remote_actor::<LinkProto>(ep_b.addr).await.unwrap();
        let pcb = sys_a
            .remote_manager()
            .proxy_registry()
            .get_existing(proxy_b.addr())
            .expect("live proxy");

        // Spawn and terminate `a_local` BEFORE calling `establish_outbound`.
        let a_local = sys_a
            .spawn_ready(TrappingActor {
                exits: Arc::new(Mutex::new(Vec::new())),
            })
            .await
            .unwrap();
        let a_addr = a_local.addr();
        let a_hdr = a_local.local_weak_header();
        a_local.kill();
        sys_a.wait_actor_done(a_addr).await;
        assert!(a_hdr.is_terminated());

        sys_a
            .remote_manager()
            .link_sessions()
            .establish_outbound(&a_hdr, &pcb);

        // Flush control FIFO with a ping/round-trip on the connection.
        let conn = sys_a
            .remote_manager()
            .get_connection(sys_b.node_id())
            .expect("connection alive");
        conn.send_control_frame(&WireFrame::Ping { seq: 99 })
            .unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;

        assert_eq!(sys_a.remote_manager().link_sessions().len(), 0);
        assert_eq!(
            sys_b.remote_manager().link_sessions().len(),
            0,
            "WL-B2: establish_outbound for terminated actor must never create a remote zombie edge"
        );
        assert!(b_exits.lock().unwrap().is_empty());

        drop(proxy_b);
        sys_a.shutdown().await.unwrap();
        sys_b.shutdown().await.unwrap();
    }

    #[tokio::test]
    async fn bug02_establish_outbound_concurrent_inbound_remove_leaves_zero_orphan_links_and_aba_safe()
     {
        use crate::remote::ConnectConfig;

        let sys_a = sys_node(115, 1115);
        let sys_b = sys_node(116, 1116);

        let ep_b = sys_b
            .open(ListenConfig::tcp(SocketAddr::new(
                IpAddr::V4(Ipv4Addr::LOCALHOST),
                0,
            )))
            .await
            .unwrap();

        let b_exported = sys_b
            .spawn_ready(TrappingActor {
                exits: Arc::new(Mutex::new(Vec::new())),
            })
            .await
            .unwrap();
        sys_b.publish(b_exported.clone(), ep_b).await.unwrap();

        let a_exits = Arc::new(Mutex::new(Vec::new()));
        let a_local = sys_a
            .spawn_ready(TrappingActor {
                exits: Arc::clone(&a_exits),
            })
            .await
            .unwrap();
        let a_hdr = a_local.local_weak_header();
        let a_id = a_local.addr().actor_id;
        let b_addr = b_exported.addr();
        let sessions = sys_a.remote_manager().link_sessions();

        // 1. Exact `BUG-02` repro: inbound `LinkRemove(revoke_both = true)` arrives
        //    in the unlocked window between inserting `st.edges` and calling `proxy.add_link`.
        let remote_b = sys_a
            .remote_actor::<LinkProto>(ConnectConfig::tcp(ep_b.addr))
            .await
            .unwrap();
        let pcb = sys_a
            .remote_manager()
            .proxy_registry()
            .get_existing(b_addr)
            .expect("ready proxy present");
        sessions.establish_outbound_impl(
            &a_hdr,
            &pcb,
            || {
                sessions.handle_inbound_remove(&sys_a, b_addr.node_id, b_addr.actor_id, a_id, true);
            },
            || {},
            || {},
        );
        assert_eq!(
            sessions.len(),
            0,
            "BUG-02: LinkSessionTable must have 0 edges after revoked establish_outbound"
        );
        assert_eq!(
            pcb.link_count(),
            0,
            "BUG-02: ProxyControlBlock::links must be rolled back to 0 (no orphaned link)"
        );
        // Dropping the last external proxy reference MUST immediately GC the proxy
        // and emit `ProxyUnwatch` instead of retaining it indefinitely.
        sessions.remove_outbound(&a_hdr, &pcb);
        drop(remote_b);
        drop(pcb);
        assert!(
            !sys_a
                .remote_manager()
                .proxy_registry()
                .is_proxy_alive(b_addr),
            "BUG-02: proxy must GC cleanly once external refs drop with 0 active links"
        );
        // Wait for `ProxyUnwatch` to be processed on Node B so watcher registration clears.
        let dl = tokio::time::Instant::now() + Duration::from_secs(3);
        while sys_b
            .remote_manager()
            .export_table()
            .export_gen_and_has_watcher_for_test(b_addr.actor_id, sys_a.node_id())
            .is_some_and(|(_, watched)| watched)
            && tokio::time::Instant::now() < dl
        {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert_eq!(
            sys_b
                .remote_manager()
                .export_table()
                .export_gen_and_has_watcher_for_test(b_addr.actor_id, sys_a.node_id()),
            Some((ExportGeneration::INITIAL, false)),
            "BUG-02: ProxyUnwatch must reach Node B after proxy GC"
        );

        // 2. ABA safety: inside the unlocked window, the original edge (gen 1) is
        //    revoked AND a newer `establish_outbound` (gen 2) succeeds before gen 1
        //    resumes. Gen 1's rollback MUST NOT remove gen 2 from `pcb.links`!
        let remote_b2 = sys_a
            .remote_actor::<LinkProto>(ConnectConfig::tcp(ep_b.addr))
            .await
            .unwrap();
        let pcb2 = sys_a
            .remote_manager()
            .proxy_registry()
            .get_existing(b_addr)
            .expect("fresh ready proxy present");
        sessions.establish_outbound_impl(
            &a_hdr,
            &pcb2,
            || {
                sessions.handle_inbound_remove(&sys_a, b_addr.node_id, b_addr.actor_id, a_id, true);
                sessions.establish_outbound(&a_hdr, &pcb2);
            },
            || {},
            || {},
        );
        assert_eq!(
            sessions.len(),
            1,
            "BUG-02 ABA: newer link edge must remain installed"
        );
        assert_eq!(
            pcb2.link_count(),
            1,
            "BUG-02 ABA: stale gen-1 rollback must not clobber gen-2 in pcb.links"
        );
        sessions.remove_outbound(&a_hdr, &pcb2);
        assert_eq!(sessions.len(), 0);
        assert_eq!(pcb2.link_count(), 0);
        drop(remote_b2);
        drop(pcb2);

        // 3. Proxy termination inside the unlocked window delivers `LinkedExit`
        //    exactly once and leaves zero residual edges or `pcb.links`.
        let remote_b3 = sys_a
            .remote_actor::<LinkProto>(ConnectConfig::tcp(ep_b.addr))
            .await
            .unwrap();
        let pcb3 = sys_a
            .remote_manager()
            .proxy_registry()
            .get_existing(b_addr)
            .expect("third ready proxy present");
        sessions.establish_outbound_impl(
            &a_hdr,
            &pcb3,
            || {
                pcb3.terminate(ExitReason::RemoteLinkUnreachable);
            },
            || {},
            || {},
        );
        assert_eq!(sessions.len(), 0);
        assert_eq!(pcb3.link_count(), 0);
        let dl2 = tokio::time::Instant::now() + Duration::from_secs(3);
        while a_exits.lock().unwrap().is_empty() && tokio::time::Instant::now() < dl2 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert_eq!(
            a_exits.lock().unwrap().len(),
            1,
            "BUG-02: proxy termination during establish_outbound must deliver LinkedExit once"
        );

        drop(remote_b3);
        drop(pcb3);
        sys_a.shutdown().await.unwrap();
        sys_b.shutdown().await.unwrap();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn bug05_crossing_bidirectional_unlink_and_relink_wire_order_leaves_zero_zombie_edges() {
        use crate::remote::ConnectConfig;
        use std::sync::mpsc;

        let sys_a = sys_node(117, 1117);
        let sys_b = sys_node(118, 1118);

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

        let a_exported = sys_a
            .spawn_ready(TrappingActor {
                exits: Arc::new(Mutex::new(Vec::new())),
            })
            .await
            .unwrap();
        let b_exported = sys_b
            .spawn_ready(TrappingActor {
                exits: Arc::new(Mutex::new(Vec::new())),
            })
            .await
            .unwrap();
        sys_a.publish(a_exported.clone(), ep_a).await.unwrap();
        sys_b.publish(b_exported.clone(), ep_b).await.unwrap();

        let remote_b = sys_a
            .remote_actor::<LinkProto>(ConnectConfig::tcp(ep_b.addr))
            .await
            .unwrap();
        let remote_a = sys_b
            .remote_actor::<LinkProto>(ConnectConfig::tcp(ep_a.addr))
            .await
            .unwrap();
        let pcb_b = sys_a
            .remote_manager()
            .proxy_registry()
            .get_existing(b_exported.addr())
            .expect("proxy to B ready");
        let pcb_a = sys_b
            .remote_manager()
            .proxy_registry()
            .get_existing(a_exported.addr())
            .expect("proxy to A ready");

        let a_hdr = a_exported.local_weak_header();
        let b_hdr = b_exported.local_weak_header();
        let sessions_a = sys_a.remote_manager().link_sessions();
        let sessions_b = sys_b.remote_manager().link_sessions();

        // Run 5 consecutive rounds across BOTH interleaving points over real TCP:
        // - `pause_inside_wire_lock = false`: `handle_inbound_remove(revoke_both = true)`
        //   completes BEFORE `establish_outbound` acquires `wire_order` (stale
        //   `LinkEstablish` must be suppressed).
        // - `pause_inside_wire_lock = true`: `establish_outbound` already passed
        //   `still_owned == true` while holding `wire_order` and pauses before
        //   sending `LinkEstablish` while B's `LinkRemove(revoke_both = true)` arrives
        //   on A's real TCP reader thread (`wire_order` guarantees compensating
        //   `LinkRemove(revoke_both = false)` is enqueued strictly AFTER `LinkEstablish`).
        for round in 0..5 {
            for pause_inside_wire_lock in [false, true] {
                // 1. Establish genuine bidirectional link (A = 1, B = 1).
                sessions_a.establish_outbound(&a_hdr, &pcb_b);
                sessions_b.establish_outbound(&b_hdr, &pcb_a);
                let dl_init = tokio::time::Instant::now() + Duration::from_secs(3);
                while !(sessions_a.len() == 1 && sessions_b.len() == 1)
                    && tokio::time::Instant::now() < dl_init
                {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
                assert_eq!(sessions_a.len(), 1);
                assert_eq!(sessions_b.len(), 1);
                // Ensure both sides have processed each other's inbound `LinkEstablish`
                // so `inbound == true` on both A and B.
                let dl_bidir = tokio::time::Instant::now() + Duration::from_secs(3);
                while !(sessions_a
                    .inner
                    .state
                    .lock()
                    .unwrap()
                    .edges
                    .values()
                    .all(|e| e.inbound && e.proxy.is_some())
                    && sessions_b
                        .inner
                        .state
                        .lock()
                        .unwrap()
                        .edges
                        .values()
                        .all(|e| e.inbound && e.proxy.is_some()))
                {
                    assert!(tokio::time::Instant::now() < dl_bidir);
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }

                // 2. Crossing unlink/re-link: A unlinks B (dropping A's edge and
                //    clearing B's bidirectional edge), then immediately starts
                //    re-linking B while B's crossing `LinkRemove(revoke_both = true)`
                //    is delivered across the real TCP connection.
                sessions_a.remove_outbound(&a_hdr, &pcb_b);
                assert_eq!(sessions_a.len(), 0);
                let dl_b_clear = tokio::time::Instant::now() + Duration::from_secs(3);
                while sessions_b.len() > 0 && tokio::time::Instant::now() < dl_b_clear {
                    tokio::time::sleep(Duration::from_millis(2)).await;
                }
                assert_eq!(sessions_b.len(), 0);

                let (entered_tx, entered_rx) = mpsc::channel();
                let (release_tx, release_rx) = mpsc::channel();
                let sys_a_thread = sys_a.clone();
                let a_hdr_thread = a_hdr.clone();
                let pcb_b_thread = Arc::clone(&pcb_b);
                let relink_thread = std::thread::spawn(move || {
                    let s_a = sys_a_thread.remote_manager().link_sessions();
                    if pause_inside_wire_lock {
                        s_a.establish_outbound_impl(
                            &a_hdr_thread,
                            &pcb_b_thread,
                            || {},
                            || {},
                            || {
                                entered_tx.send(()).unwrap();
                                release_rx.recv().unwrap();
                            },
                        );
                    } else {
                        s_a.establish_outbound_impl(
                            &a_hdr_thread,
                            &pcb_b_thread,
                            || {},
                            || {
                                entered_tx.send(()).unwrap();
                                release_rx.recv().unwrap();
                            },
                            || {},
                        );
                    }
                });

                // Wait until A's re-link has inserted its fresh outbound edge
                // (`inbound == false, proxy.is_some()`) and reached the target window.
                entered_rx.recv().unwrap();
                assert_eq!(sessions_a.len(), 1);

                // Deliver B's in-flight crossing `LinkRemove(revoke_both = true)`
                // deterministically over the real TCP connection.
                assert!(pcb_a.send_control_frame(WireFrame::LinkRemove {
                    local_actor: b_exported.addr().actor_id,
                    target_exported: a_exported.addr().actor_id,
                    revoke_both: true,
                }));

                if pause_inside_wire_lock {
                    // Release from an independent OS thread so Tokio's timer driver
                    // cannot be stalled while A's TCP reader task blocks on `wire_order`.
                    let releaser = std::thread::spawn(move || {
                        std::thread::sleep(Duration::from_millis(20));
                        release_tx.send(()).unwrap();
                    });
                    relink_thread.join().unwrap();
                    releaser.join().unwrap();
                } else {
                    // Wait deterministically until A's real TCP reader thread processes
                    // B's `LinkRemove(revoke_both = true)` and removes A's fresh edge.
                    let dl_rm = tokio::time::Instant::now() + Duration::from_secs(3);
                    while sessions_a.len() > 0 && tokio::time::Instant::now() < dl_rm {
                        tokio::time::sleep(Duration::from_millis(2)).await;
                    }
                    assert_eq!(
                        sessions_a.len(),
                        0,
                        "round {round}: A must have processed inbound LinkRemove(revoke_both=true)"
                    );
                    release_tx.send(()).unwrap();
                    relink_thread.join().unwrap();
                }

                // Flush A -> B control stream and wait for full convergence.
                if let Some(conn_a) = sys_a.remote_manager().get_connection(sys_b.node_id()) {
                    let _ = conn_a.send_control_frame(&WireFrame::Ping { seq: 500 + round });
                }
                let dl_conv = tokio::time::Instant::now() + Duration::from_secs(3);
                while !(sessions_a.len() == 0
                    && sessions_b.len() == 0
                    && pcb_b.link_count() == 0
                    && pcb_a.link_count() == 0)
                    && tokio::time::Instant::now() < dl_conv
                {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
                // Extra settle check to make sure no delayed stale `LinkEstablish`
                // arrives on B after convergence.
                tokio::time::sleep(Duration::from_millis(15)).await;

                assert_eq!(
                    sessions_a.len(),
                    0,
                    "BUG-05 round {round} (inside_lock={pause_inside_wire_lock}): A must converge to 0 edges"
                );
                assert_eq!(
                    sessions_b.len(),
                    0,
                    "BUG-05 round {round} (inside_lock={pause_inside_wire_lock}): B must NOT retain a one-sided zombie edge"
                );
                assert_eq!(
                    pcb_b.link_count(),
                    0,
                    "BUG-05 round {round} (inside_lock={pause_inside_wire_lock}): pcb_b.links must be 0"
                );
                assert_eq!(
                    pcb_a.link_count(),
                    0,
                    "BUG-05 round {round} (inside_lock={pause_inside_wire_lock}): pcb_a.links must be 0"
                );
            }
        }

        drop(remote_a);
        drop(remote_b);
        drop(pcb_a);
        drop(pcb_b);
        sys_a.shutdown().await.unwrap();
        sys_b.shutdown().await.unwrap();
    }
}
