//! Remote actor export registry (`ExportTable`), 3-granularity `unpublish`
//! (`unpublish`, `unpublish_at`, `unpublish_named`), active remote binding
//! counting, `ExportGeneration` zero-transition invariant, and primary
//! `AdvertisedEndpoint` failover (SPEC §10.1 & §14.3).

use std::any::Any;
use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, RwLock, Weak};

use bytes::Bytes;

use crate::actor::ActorRef;
use crate::codec::{ActorRefWireResolver, DecodeCtx, RemoteProtocol, WireActorRef};
use crate::error::{ActorError, ErrorCode, ExitReason, RequestError, SendError};
use crate::id::{
    ActorAddr, ActorId, CodecId, ExportGeneration, NodeId, ProtocolId, ProtocolVersion, VariantId,
};
use crate::lockfree::CachePadded;
use crate::mailbox::{Envelope, MessageOrigin, Priority};
use crate::protocol::Payload;
use crate::registry::name_table::NameTableCleanup;
use crate::remote::AdvertisedEndpoint;
use crate::remote::connection::ConnectionHandle;
use crate::remote::proxy::{VariantReplyEncodeFn, VariantReplyPlanFn};
use crate::request::MessageId;
use crate::request::promise::RawReplyRoute;
use crate::runtime::ActorSystem;
use crate::runtime::control_block::LocalWeakHeader;

/// Callback invoked when an exported actor's active remote binding count drops
/// from `>0` to `0` (`ActorUnpublished { source, export_gen }`) or when an
/// exported actor exits (`ProxyDown { source, export_gen, reason }`).
pub(crate) type ExportNotifyFn = Arc<dyn Fn(ExportLifecycleEvent) + Send + Sync + 'static>;

/// Lifecycle notification emitted by [`ExportTable`] to [`crate::remote::manager::RemoteManager`]
/// strictly outside internal locks.
#[derive(Clone, Debug)]
pub(crate) enum ExportLifecycleEvent {
    Unpublished {
        source: ActorId,
        invalidated_gen: ExportGeneration,
        watchers: Vec<NodeId>,
    },
    Terminated {
        source: ActorId,
        export_gen: ExportGeneration,
        reason: ExitReason,
        watchers: Vec<NodeId>,
    },
}

/// Protocol-erased local exported actor target supporting remote lookup
/// validation, inbound `OneWay`/`Request` decoding & delivery (S23), remote
/// `ProxyWatch` / `LinkEstablish` (S23–S24), and `KillActor` (S24).
pub(crate) trait ExportedTarget: Send + Sync + 'static {
    fn addr(&self) -> ActorAddr;
    fn protocol_id(&self) -> ProtocolId;
    fn protocol_version(&self) -> ProtocolVersion;
    fn min_compatible_version(&self) -> ProtocolVersion;
    fn codec_id(&self) -> CodecId;
    fn wire_name(&self) -> &'static str;
    #[allow(dead_code)]
    fn kill(&self);
    #[allow(dead_code)]
    fn local_weak_header(&self) -> LocalWeakHeader;
    #[allow(dead_code)]
    fn clone_any_actor_ref(&self) -> Box<dyn Any + Send + Sync>;
    fn reply_encoder(&self) -> VariantReplyEncodeFn;
    fn reply_planner(&self) -> VariantReplyPlanFn;

    #[inline]
    fn accepts_protocol_version(&self, incoming: ProtocolVersion) -> bool {
        incoming.as_u32() >= self.min_compatible_version().as_u32()
            && incoming.as_u32() <= self.protocol_version().as_u32()
    }

    #[allow(clippy::too_many_arguments)]
    fn dispatch_one_way(
        &self,
        sys: &ActorSystem,
        ingress: Option<&ConnectionHandle>,
        sender: Option<ActorAddr>,
        broadcaster: Option<ActorAddr>,
        priority: Priority,
        incoming_version: ProtocolVersion,
        variant_id: VariantId,
        payload_bytes: Bytes,
    ) -> Result<(), ActorError>;

    #[allow(clippy::too_many_arguments)]
    fn dispatch_request(
        &self,
        sys: &ActorSystem,
        ingress: Option<&ConnectionHandle>,
        sender: Option<ActorAddr>,
        message_id: MessageId,
        priority: Priority,
        incoming_version: ProtocolVersion,
        variant_id: VariantId,
        payload_bytes: Bytes,
        reply_route: RawReplyRoute,
    ) -> Result<(), RequestError>;
}

struct TypedExportedTarget<P: RemoteProtocol> {
    actor: ActorRef<P>,
}

impl<P: RemoteProtocol> ExportedTarget for TypedExportedTarget<P> {
    #[inline]
    fn addr(&self) -> ActorAddr {
        self.actor.addr()
    }

    #[inline]
    fn protocol_id(&self) -> ProtocolId {
        P::PROTOCOL_ID
    }

    #[inline]
    fn protocol_version(&self) -> ProtocolVersion {
        P::PROTOCOL_VERSION
    }

    #[inline]
    fn min_compatible_version(&self) -> ProtocolVersion {
        P::MIN_COMPATIBLE_VERSION
    }

    #[inline]
    fn codec_id(&self) -> CodecId {
        P::CODEC_ID
    }

    #[inline]
    fn wire_name(&self) -> &'static str {
        P::WIRE_NAME
    }

    #[inline]
    fn kill(&self) {
        self.actor.kill();
    }

    #[inline]
    fn local_weak_header(&self) -> LocalWeakHeader {
        self.actor.local_weak_header()
    }

    #[inline]
    fn clone_any_actor_ref(&self) -> Box<dyn Any + Send + Sync> {
        Box::new(self.actor.clone())
    }

    #[inline]
    fn reply_encoder(&self) -> VariantReplyEncodeFn {
        P::encode_reply_for_variant
    }

    #[inline]
    fn reply_planner(&self) -> VariantReplyPlanFn {
        P::reply_plan_for_variant
    }

    fn dispatch_one_way(
        &self,
        sys: &ActorSystem,
        ingress: Option<&ConnectionHandle>,
        sender: Option<ActorAddr>,
        broadcaster: Option<ActorAddr>,
        priority: Priority,
        incoming_version: ProtocolVersion,
        variant_id: VariantId,
        payload_bytes: Bytes,
    ) -> Result<(), ActorError> {
        let mut dec = DecodeCtx::new(sys).with_backing_bytes(payload_bytes.clone());
        let mut src: &[u8] = &payload_bytes;
        let msg = P::decode_variant_for_version(incoming_version, variant_id, &mut src, &mut dec)?;
        if msg.is_request_variant() == Some(true) {
            return Err(ActorError::with_message(
                ErrorCode::ProtocolMismatch,
                format!(
                    "inbound OneWay frame carried #[request] variant {} for {}",
                    variant_id,
                    P::WIRE_NAME
                ),
            ));
        }
        if !src.is_empty() {
            return Err(ActorError::with_message(
                ErrorCode::SerializationFailed,
                format!(
                    "trailing {} bytes in OneWay payload for {}",
                    src.len(),
                    P::WIRE_NAME
                ),
            ));
        }
        let origin = match broadcaster {
            Some(b) => MessageOrigin::Multicast { broadcaster: b },
            None => MessageOrigin::Direct,
        };
        // The decoder may have outlived the ingress reader's drain grace.
        // Sample cancellation at delivery, after all user codec calls.
        if ingress.is_some_and(ConnectionHandle::offloads_cancelled) {
            return Ok(());
        }
        let env = Envelope::one_way(sender, priority, origin, Payload::Owned(msg));
        self.actor
            .push_envelope(env)
            .map(|_| ())
            .map_err(|(send_err, _)| send_err_to_actor_error(send_err))
    }

    fn dispatch_request(
        &self,
        sys: &ActorSystem,
        ingress: Option<&ConnectionHandle>,
        sender: Option<ActorAddr>,
        message_id: MessageId,
        priority: Priority,
        incoming_version: ProtocolVersion,
        variant_id: VariantId,
        payload_bytes: Bytes,
        mut reply_route: RawReplyRoute,
    ) -> Result<(), RequestError> {
        let mut dec = DecodeCtx::new(sys).with_backing_bytes(payload_bytes.clone());
        let mut src: &[u8] = &payload_bytes;
        let msg =
            match P::decode_variant_for_version(incoming_version, variant_id, &mut src, &mut dec) {
                Ok(m) => m,
                Err(err) => {
                    reply_route.defuse();
                    return Err(RequestError::Failed(err));
                }
            };
        if msg.is_request_variant() == Some(false) {
            reply_route.defuse();
            return Err(RequestError::Failed(ActorError::with_message(
                ErrorCode::ProtocolMismatch,
                format!(
                    "inbound Request frame carried one-way variant {} for {}",
                    variant_id,
                    P::WIRE_NAME
                ),
            )));
        }
        if !src.is_empty() {
            reply_route.defuse();
            return Err(RequestError::Failed(ActorError::with_message(
                ErrorCode::SerializationFailed,
                format!(
                    "trailing {} bytes in Request payload for {}",
                    src.len(),
                    P::WIRE_NAME
                ),
            )));
        }
        if ingress.is_some_and(ConnectionHandle::offloads_cancelled) {
            reply_route.defuse();
            return Ok(());
        }
        let env = Envelope::request(sender, reply_route, message_id, priority, msg);
        self.actor
            .push_envelope(env)
            .map(|_| ())
            .map_err(|(send_err, mut unsent)| {
                unsent.defuse_reply_route();
                send_err.into_request_error()
            })
    }
}

fn send_err_to_actor_error(err: SendError) -> ActorError {
    match err {
        SendError::MailboxFull => ActorError::new(ErrorCode::MailboxFull),
        SendError::ActorStopped => ActorError::new(ErrorCode::RequestReceiverDown),
        SendError::ActorUnpublished => ActorError::new(ErrorCode::ActorUnpublished),
        SendError::SystemShutdown => ActorError::new(ErrorCode::ActorSystemShutdown),
        SendError::ProxyUnreachable => ActorError::new(ErrorCode::RemoteLinkUnreachable),
        SendError::WriteQueueFull => ActorError::new(ErrorCode::WriteQueueFull),
        SendError::NoRouteToReceivingNode => ActorError::new(ErrorCode::NoRouteToReceivingNode),
    }
}

/// Individual remote export binding contributing 1 to an actor's active remote
/// export binding count (SPEC §14.3 / Q78).
#[derive(Clone, PartialEq, Eq, Debug)]
enum ExportBinding {
    DefaultSlot(AdvertisedEndpoint),
    Named {
        name: String,
        endpoint: AdvertisedEndpoint,
    },
    #[allow(dead_code)]
    RemoteSpawn(AdvertisedEndpoint),
}

impl ExportBinding {
    #[inline]
    const fn endpoint(&self) -> AdvertisedEndpoint {
        match self {
            Self::DefaultSlot(ep) | Self::Named { endpoint: ep, .. } | Self::RemoteSpawn(ep) => *ep,
        }
    }
}

struct ExportRecord {
    target: Arc<dyn ExportedTarget>,
    export_gen: ExportGeneration,
    /// Ordered list of active bindings; `bindings[0].endpoint()` is the primary
    /// `AdvertisedEndpoint` carried in serialized `ActorRef`s (auto-fails over
    /// when the first endpoint is unbound or closed).
    bindings: Vec<ExportBinding>,
}

const HOT_EXPORT_SHARDS: usize = 16;

struct HotExportEntry {
    export_gen: ExportGeneration,
    target: Arc<dyn ExportedTarget>,
}

type HotExportShard = CachePadded<RwLock<HashMap<ActorId, HotExportEntry>>>;

/// Dedicated leaf-lock watcher index separating `ProxyWatch`/`ProxyUnwatch`
/// and peer-disconnect cleanup (`O(K_peer)`) from `ExportTable::state` and hot
/// inbound dispatch (`P2`).
#[derive(Default)]
struct WatcherIndex {
    by_actor: HashMap<ActorId, (ExportGeneration, HashSet<NodeId>)>,
    by_peer: HashMap<NodeId, HashSet<ActorId>>,
}

impl WatcherIndex {
    fn insert(&mut self, actor_id: ActorId, export_gen: ExportGeneration, peer: NodeId) {
        let entry = self
            .by_actor
            .entry(actor_id)
            .or_insert_with(|| (export_gen, HashSet::new()));
        if entry.0 != export_gen {
            for old_peer in entry.1.drain() {
                if let Some(actors) = self.by_peer.get_mut(&old_peer) {
                    actors.remove(&actor_id);
                    if actors.is_empty() {
                        self.by_peer.remove(&old_peer);
                    }
                }
            }
            entry.0 = export_gen;
        }
        if entry.1.insert(peer) {
            self.by_peer.entry(peer).or_default().insert(actor_id);
        }
    }

    fn remove(&mut self, actor_id: ActorId, export_gen: ExportGeneration, peer: NodeId) {
        let remove_actor = if let Some((stored_gen, peers)) = self.by_actor.get_mut(&actor_id)
            && *stored_gen == export_gen
        {
            if peers.remove(&peer)
                && let Some(actors) = self.by_peer.get_mut(&peer)
            {
                actors.remove(&actor_id);
                if actors.is_empty() {
                    self.by_peer.remove(&peer);
                }
            }
            peers.is_empty()
        } else {
            false
        };
        if remove_actor {
            self.by_actor.remove(&actor_id);
        }
    }

    fn take_for_actor(&mut self, actor_id: ActorId) -> Vec<NodeId> {
        let Some((_, peers)) = self.by_actor.remove(&actor_id) else {
            return Vec::new();
        };
        let mut out = Vec::with_capacity(peers.len());
        for peer in peers {
            if let Some(actors) = self.by_peer.get_mut(&peer) {
                actors.remove(&actor_id);
                if actors.is_empty() {
                    self.by_peer.remove(&peer);
                }
            }
            out.push(peer);
        }
        out
    }

    fn remove_all_for_peer(&mut self, peer: NodeId) {
        let Some(actors) = self.by_peer.remove(&peer) else {
            return;
        };
        for actor_id in actors {
            let empty = if let Some((_, peers)) = self.by_actor.get_mut(&actor_id) {
                peers.remove(&peer);
                peers.is_empty()
            } else {
                false
            };
            if empty {
                self.by_actor.remove(&actor_id);
            }
        }
    }

    #[cfg(test)]
    fn has_watcher(&self, actor_id: ActorId, export_gen: ExportGeneration, peer: NodeId) -> bool {
        self.by_actor
            .get(&actor_id)
            .is_some_and(|(stored_gen, peers)| *stored_gen == export_gen && peers.contains(&peer))
    }

    fn clear(&mut self) {
        self.by_actor.clear();
        self.by_peer.clear();
    }
}

impl ExportRecord {
    #[inline]
    fn primary_endpoint(&self) -> Option<AdvertisedEndpoint> {
        self.bindings.first().map(ExportBinding::endpoint)
    }

    fn metadata_wire_ref(
        &self,
        override_ep: Option<AdvertisedEndpoint>,
        endpoint_hosts: Option<&HashMap<AdvertisedEndpoint, (Arc<str>, u16)>>,
    ) -> Option<WireActorRef> {
        let mut endpoint = override_ep.or_else(|| self.primary_endpoint())?;
        let advertised_host = endpoint_hosts.and_then(|hosts| {
            hosts
                .get(&endpoint)
                .or_else(|| {
                    self.primary_endpoint()
                        .and_then(|primary| hosts.get(&primary))
                })
                .cloned()
        });
        // Never leak unroutable wildcard `0.0.0.0`/`[::]` without an advertised
        // DNS host (`V02-H10`): normalize to loopback so local/same-host peers
        // still receive a valid WireActorRef and never poison `endpoint_to_peer`.
        if advertised_host.is_none() && endpoint.addr.ip().is_unspecified() {
            endpoint = normalize_unspecified_endpoint(endpoint);
        }
        Some(WireActorRef {
            addr: self.target.addr(),
            protocol_id: self.target.protocol_id(),
            export_gen: self.export_gen,
            endpoint,
            advertised_host,
        })
    }
}

#[inline]
fn normalize_unspecified_endpoint(ep: AdvertisedEndpoint) -> AdvertisedEndpoint {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
    let ip = match ep.addr.ip() {
        IpAddr::V4(v4) if v4.is_unspecified() => IpAddr::V4(Ipv4Addr::LOCALHOST),
        IpAddr::V6(v6) if v6.is_unspecified() => IpAddr::V6(Ipv6Addr::LOCALHOST),
        other => other,
    };
    AdvertisedEndpoint {
        addr: SocketAddr::new(ip, ep.addr.port()),
        transport: ep.transport,
    }
}

struct ExportTableState {
    closed: bool,
    records: HashMap<ActorId, ExportRecord>,
    /// Monotonic generation tracker per live local `ActorId` (survives
    /// `unpublish` -> re-`publish` so old proxies NEVER resurrect; cleared on
    /// actor termination).
    generations: HashMap<ActorId, ExportGeneration>,
    /// Tracks which local `ActorId`s already have an `attach_on_terminate` hook
    /// installed so we never install duplicate hooks across re-publishes.
    terminate_hooked: HashSet<ActorId>,
    /// Per-endpoint default published actor slot (`publish`).
    default_slots: HashMap<AdvertisedEndpoint, ActorId>,
    /// Named exported entries (`publish_named`), mirrored in `NameTable` with
    /// `exported = true`.
    named_bindings: HashMap<String, (ActorId, AdvertisedEndpoint)>,
    /// Secondary endpoint -> actor index keeping `on_endpoint_closed` `O(K_ep)`
    /// instead of scanning all exported actors (`P2`).
    actors_by_endpoint: HashMap<AdvertisedEndpoint, HashSet<ActorId>>,
}

impl ExportTableState {
    fn index_actor_endpoint(&mut self, endpoint: AdvertisedEndpoint, actor_id: ActorId) {
        self.actors_by_endpoint
            .entry(endpoint)
            .or_default()
            .insert(actor_id);
    }

    fn unindex_actor_endpoint_if_unused(
        &mut self,
        endpoint: AdvertisedEndpoint,
        actor_id: ActorId,
    ) {
        let still_bound = self
            .records
            .get(&actor_id)
            .is_some_and(|r| r.bindings.iter().any(|b| b.endpoint() == endpoint));
        if !still_bound && let Some(actors) = self.actors_by_endpoint.get_mut(&endpoint) {
            actors.remove(&actor_id);
            if actors.is_empty() {
                self.actors_by_endpoint.remove(&endpoint);
            }
        }
    }
}

/// Resolved snapshot of a live exported actor returned by lookup queries.
pub(crate) struct ResolvedExport {
    pub(crate) wire: WireActorRef,
    #[allow(dead_code)]
    pub(crate) target: Arc<dyn ExportedTarget>,
}

/// Manages all remotely exported local actors, 3-granularity unpublishing,
/// active binding counting, `ExportGeneration` transitions, and primary
/// `AdvertisedEndpoint` selection.
///
/// Lock hierarchy (strict acyclic DAG):
/// - `ExportTable::state` -> `ExportTable::hot_targets[shard]` (leaf)
/// - `ExportTable::state` -> `ExportTable::watchers` (leaf)
/// - `ExportTable::state` -> `NameTable::state`
/// - `ExportTable::state` -> `RemoteManager::listeners` -> `RemoteManager::listener_order`
///   -> `ExportTable::endpoint_hosts` (leaf).
pub(crate) struct ExportTable {
    local_node: NodeId,
    state: Arc<RwLock<ExportTableState>>,
    /// 16-shard cache-padded dispatch mirror serving hot inbound
    /// `resolve_inbound_target` and `verify_local_export_ref` without
    /// contending on `state` or `watchers` (`P2`).
    hot_targets: Box<[HotExportShard; HOT_EXPORT_SHARDS]>,
    /// Leaf-lock watcher index with `O(K_peer)` disconnect cleanup (`P2`).
    watchers: Mutex<WatcherIndex>,
    /// Pure leaf lock holding optional advertised DNS hostname + port metadata
    /// attached to open listeners via `ListenConfig::with_advertised_host`.
    /// Kept separate from `state` to eliminate ABBA deadlocks with
    /// `RemoteManager::listeners`.
    endpoint_hosts: RwLock<HashMap<AdvertisedEndpoint, (Arc<str>, u16)>>,
    /// Fast atomic flag skipping `endpoint_hosts` read lock when no listener
    /// carries `with_advertised_host`.
    has_endpoint_hosts: AtomicBool,
    on_lifecycle: Mutex<Option<ExportNotifyFn>>,
}

impl ExportTable {
    pub(crate) fn new(local_node: NodeId) -> Arc<Self> {
        let mut shards = Vec::with_capacity(HOT_EXPORT_SHARDS);
        for _ in 0..HOT_EXPORT_SHARDS {
            shards.push(CachePadded::new(RwLock::new(HashMap::new())));
        }
        let hot_targets = shards
            .into_boxed_slice()
            .try_into()
            .unwrap_or_else(|_| unreachable!("exact hot export shard count"));
        Arc::new(Self {
            local_node,
            state: Arc::new(RwLock::new(ExportTableState {
                closed: false,
                records: HashMap::new(),
                generations: HashMap::new(),
                terminate_hooked: HashSet::new(),
                default_slots: HashMap::new(),
                named_bindings: HashMap::new(),
                actors_by_endpoint: HashMap::new(),
            })),
            hot_targets,
            watchers: Mutex::new(WatcherIndex::default()),
            endpoint_hosts: RwLock::new(HashMap::new()),
            has_endpoint_hosts: AtomicBool::new(false),
            on_lifecycle: Mutex::new(None),
        })
    }

    #[inline]
    fn hot_shard(&self, actor_id: ActorId) -> &RwLock<HashMap<ActorId, HotExportEntry>> {
        let idx = (actor_id.as_u64().wrapping_mul(0x9E37_79B9_7F4A_7C15) >> 60) as usize;
        &self.hot_targets[idx]
    }

    #[inline]
    fn put_hot_target(
        &self,
        actor_id: ActorId,
        export_gen: ExportGeneration,
        target: Arc<dyn ExportedTarget>,
    ) {
        let old = self
            .hot_shard(actor_id)
            .write()
            .unwrap_or_else(|p| p.into_inner())
            .insert(actor_id, HotExportEntry { export_gen, target });
        drop(old);
    }

    #[inline]
    fn remove_hot_target(&self, actor_id: ActorId) -> Option<Arc<dyn ExportedTarget>> {
        self.hot_shard(actor_id)
            .write()
            .unwrap_or_else(|p| p.into_inner())
            .remove(&actor_id)
            .map(|e| e.target)
    }

    #[inline]
    fn take_watchers_for_actor(&self, actor_id: ActorId) -> Vec<NodeId> {
        self.watchers
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .take_for_actor(actor_id)
    }

    /// Returns the number of currently exported local actors.
    #[inline]
    pub(crate) fn exported_actor_count(&self) -> usize {
        self.state
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .records
            .len()
    }

    /// Associates an advertised DNS hostname + port with an open listener endpoint.
    pub(crate) fn set_endpoint_host(&self, endpoint: AdvertisedEndpoint, host: (Arc<str>, u16)) {
        let mut hosts = self
            .endpoint_hosts
            .write()
            .unwrap_or_else(|p| p.into_inner());
        hosts.insert(endpoint, host);
        self.has_endpoint_hosts.store(true, Ordering::Release);
    }

    /// Removes any advertised DNS hostname metadata when a listener closes.
    pub(crate) fn remove_endpoint_host(&self, endpoint: AdvertisedEndpoint) {
        let mut hosts = self
            .endpoint_hosts
            .write()
            .unwrap_or_else(|p| p.into_inner());
        hosts.remove(&endpoint);
        self.has_endpoint_hosts
            .store(!hosts.is_empty(), Ordering::Release);
    }

    #[inline]
    fn build_wire_ref(
        &self,
        rec: &ExportRecord,
        override_ep: Option<AdvertisedEndpoint>,
    ) -> Option<WireActorRef> {
        if !self.has_endpoint_hosts.load(Ordering::Acquire) {
            rec.metadata_wire_ref(override_ep, None)
        } else {
            let hosts = self
                .endpoint_hosts
                .read()
                .unwrap_or_else(|p| p.into_inner());
            rec.metadata_wire_ref(override_ep, Some(&hosts))
        }
    }

    /// Installs the lifecycle callback notified on `>0 -> 0` unpublish and
    /// exported actor termination.
    pub(crate) fn set_lifecycle_notifier(&self, cb: ExportNotifyFn) {
        *self.on_lifecycle.lock().unwrap_or_else(|p| p.into_inner()) = Some(cb);
    }

    fn emit_event(&self, event: ExportLifecycleEvent) {
        let cb = self
            .on_lifecycle
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone();
        if let Some(f) = cb {
            f(event);
        }
    }

    pub(crate) fn validate_local_exportable<P: RemoteProtocol>(
        &self,
        sys: &ActorSystem,
        actor: &ActorRef<P>,
    ) -> Result<(), ActorError> {
        if !sys.is_owned_local_actor(actor) {
            return Err(ActorError::with_message(
                ErrorCode::InvalidArgument,
                format!(
                    "cannot publish actor {} not owned by local ActorSystem on node {}",
                    actor.addr(),
                    self.local_node
                ),
            ));
        }
        if actor.downgrade().upgrade().is_none() {
            return Err(ActorError::with_message(
                ErrorCode::RequestReceiverDown,
                format!("cannot publish already stopped actor {}", actor.addr()),
            ));
        }
        Ok(())
    }

    /// Attaches the one-shot termination hook if not yet installed, returning
    /// `true` if the actor is still alive (not closed / not terminated) or
    /// `false` if it entered `on_exit` or terminated concurrently during publish (`R2`).
    #[must_use]
    fn install_terminate_hook_if_needed<P: RemoteProtocol>(
        self: &Arc<Self>,
        sys: &ActorSystem,
        actor: &ActorRef<P>,
        should_hook: bool,
    ) -> bool {
        if !should_hook {
            return actor.downgrade().upgrade().is_some();
        }
        let actor_id = actor.addr().actor_id;
        let weak_table: Weak<Self> = Arc::downgrade(self);
        let weak_sys = sys.downgrade_inner();
        let att_id = actor.attach_on_terminate(move |reason| {
            if let Some(table) = weak_table.upgrade() {
                let sys_opt = weak_sys.upgrade().map(ActorSystem::from_inner);
                table.on_actor_terminated(actor_id, reason.clone(), sys_opt.as_ref());
            }
        });
        // Even if `attach_on_terminate` returned a live attachment, the actor
        // may have already set `CLOSED_BIT` (entered async `on_exit`) before
        // `notify_terminated`; reject immediately so callers roll back cleanly (`R2`).
        !att_id.is_none() && actor.downgrade().upgrade().is_some()
    }

    /// Rolls back one specific newly-added binding when the actor concurrently
    /// entered `on_exit` or terminated before publish completed (`R2`).
    ///
    /// Drops strong references and detaches `NameTable` hooks strictly OUTSIDE
    /// every lock (`R5`).
    fn rollback_failed_publish(
        &self,
        sys: &ActorSystem,
        actor_id: ActorId,
        binding: ExportBinding,
    ) {
        let (dropped_target, dropped_hot, name_cleanup) = {
            let mut st = self.state.write().unwrap_or_else(|p| p.into_inner());
            let mut cleanup: Option<NameTableCleanup> = None;
            let ep = binding.endpoint();
            match &binding {
                ExportBinding::DefaultSlot(slot_ep) => {
                    if st.default_slots.get(slot_ep) == Some(&actor_id) {
                        st.default_slots.remove(slot_ep);
                    }
                }
                ExportBinding::Named { name, .. } => {
                    if st
                        .named_bindings
                        .get(name)
                        .is_some_and(|(aid, _)| *aid == actor_id)
                    {
                        st.named_bindings.remove(name);
                    }
                    cleanup = sys.name_table().remove_exported_if_addr_deferred(
                        name,
                        ActorAddr::new(self.local_node, actor_id),
                    );
                }
                ExportBinding::RemoteSpawn(_) => {}
            }

            let mut dropped_target = None;
            let mut dropped_hot = None;
            let mut remove_record = false;
            if let Some(rec) = st.records.get_mut(&actor_id) {
                if let Some(pos) = rec.bindings.iter().rposition(|b| *b == binding) {
                    rec.bindings.remove(pos);
                }
                remove_record = rec.bindings.is_empty();
            }
            if remove_record && let Some(rec) = st.records.remove(&actor_id) {
                dropped_target = Some(rec.target);
                dropped_hot = self.remove_hot_target(actor_id);
            }
            st.unindex_actor_endpoint_if_unused(ep, actor_id);
            (dropped_target, dropped_hot, cleanup)
        };
        if let Some(c) = name_cleanup {
            c.run();
        }
        drop(dropped_hot);
        drop(dropped_target);
    }

    /// Publishes `actor` as the default actor on `endpoint` (does NOT occupy the
    /// name table).
    pub(crate) fn publish_default<P: RemoteProtocol>(
        self: &Arc<Self>,
        sys: &ActorSystem,
        actor: ActorRef<P>,
        endpoint: AdvertisedEndpoint,
    ) -> Result<AdvertisedEndpoint, ActorError> {
        if sys.config().require_application_id_on_open
            && sys.application_id() == crate::id::ApplicationId::DEFAULT
        {
            return Err(ActorError::with_message(
                ErrorCode::InvalidArgument,
                "require_application_id_on_open is enabled: refusing to publish actor with ApplicationId::DEFAULT (0)",
            ));
        }
        self.validate_local_exportable(sys, &actor)?;
        sys.register_protocol::<P>()?;
        let actor_id = actor.addr().actor_id;

        let should_hook = {
            let mut st = self.state.write().unwrap_or_else(|p| p.into_inner());
            if st.closed || sys.is_shutting_down() {
                return Err(ActorError::new(ErrorCode::ActorSystemShutdown));
            }
            if actor.downgrade().upgrade().is_none() {
                return Err(ActorError::with_message(
                    ErrorCode::RequestReceiverDown,
                    format!("cannot publish already stopped actor {}", actor.addr()),
                ));
            }
            if !sys.remote_manager().has_open_listener(endpoint) {
                return Err(ActorError::with_message(
                    ErrorCode::InvalidArgument,
                    format!("listener endpoint {endpoint} is not open"),
                ));
            }

            if st.default_slots.contains_key(&endpoint) {
                return Err(ActorError::with_message(
                    ErrorCode::AlreadyPublished,
                    format!("endpoint {endpoint} already has a default published actor"),
                ));
            }

            let export_gen = *st
                .generations
                .entry(actor_id)
                .or_insert(ExportGeneration::INITIAL);

            let mut inserted_new = false;
            let rec = st.records.entry(actor_id).or_insert_with(|| {
                inserted_new = true;
                ExportRecord {
                    target: Arc::new(TypedExportedTarget {
                        actor: actor.clone(),
                    }),
                    export_gen,
                    bindings: Vec::new(),
                }
            });
            rec.bindings.push(ExportBinding::DefaultSlot(endpoint));
            if inserted_new {
                self.put_hot_target(actor_id, export_gen, Arc::clone(&rec.target));
            }
            st.default_slots.insert(endpoint, actor_id);
            st.index_actor_endpoint(endpoint, actor_id);
            st.terminate_hooked.insert(actor_id)
        };

        if !self.install_terminate_hook_if_needed(sys, &actor, should_hook) {
            self.rollback_failed_publish(sys, actor_id, ExportBinding::DefaultSlot(endpoint));
            return Err(ActorError::with_message(
                ErrorCode::RequestReceiverDown,
                format!("actor {} terminated during publish", actor.addr()),
            ));
        }
        Ok(endpoint)
    }

    /// Publishes `actor` under `name` bound to `endpoint` (enters single
    /// `NameTable` with `exported = true`; does NOT modify default slot).
    ///
    /// Acquires locks strictly in canonical order (`ExportTable::state -> NameTable`)
    /// and finalizes termination hooks / drops strictly outside locks (`R2`, `R5`).
    pub(crate) fn publish_named<P: RemoteProtocol>(
        self: &Arc<Self>,
        sys: &ActorSystem,
        name: String,
        actor: ActorRef<P>,
        endpoint: AdvertisedEndpoint,
    ) -> Result<AdvertisedEndpoint, ActorError> {
        if sys.config().require_application_id_on_open
            && sys.application_id() == crate::id::ApplicationId::DEFAULT
        {
            return Err(ActorError::with_message(
                ErrorCode::InvalidArgument,
                "require_application_id_on_open is enabled: refusing to publish actor with ApplicationId::DEFAULT (0)",
            ));
        }
        self.validate_local_exportable(sys, &actor)?;
        sys.register_protocol::<P>()?;
        let actor_id = actor.addr().actor_id;

        let (should_hook, pending_name_hook) = {
            let mut st = self.state.write().unwrap_or_else(|p| p.into_inner());
            if st.closed || sys.is_shutting_down() {
                return Err(ActorError::new(ErrorCode::ActorSystemShutdown));
            }
            if actor.downgrade().upgrade().is_none() {
                return Err(ActorError::with_message(
                    ErrorCode::RequestReceiverDown,
                    format!("cannot publish already stopped actor {}", actor.addr()),
                ));
            }
            if !sys.remote_manager().has_open_listener(endpoint) {
                return Err(ActorError::with_message(
                    ErrorCode::InvalidArgument,
                    format!("listener endpoint {endpoint} is not open"),
                ));
            }

            // Single-namespace NameTable enforces conflict rules:
            // - Occupied by another actor (local or exported) -> AlreadyRegistered.
            // - Already exported by same actor -> AlreadyPublished.
            // - Local registered by same actor -> upgrades exported = true!
            let pending_hook =
                sys.name_table()
                    .insert_entry_deferred(name.clone(), actor.clone(), true)?;

            let export_gen = *st
                .generations
                .entry(actor_id)
                .or_insert(ExportGeneration::INITIAL);

            let mut inserted_new = false;
            let rec = st.records.entry(actor_id).or_insert_with(|| {
                inserted_new = true;
                ExportRecord {
                    target: Arc::new(TypedExportedTarget {
                        actor: actor.clone(),
                    }),
                    export_gen,
                    bindings: Vec::new(),
                }
            });
            rec.bindings.push(ExportBinding::Named {
                name: name.clone(),
                endpoint,
            });
            if inserted_new {
                self.put_hot_target(actor_id, export_gen, Arc::clone(&rec.target));
            }
            st.named_bindings.insert(name.clone(), (actor_id, endpoint));
            st.index_actor_endpoint(endpoint, actor_id);
            (st.terminate_hooked.insert(actor_id), pending_hook)
        };

        let name_ok = pending_name_hook.finish(sys.name_table(), &actor).is_ok();
        let export_ok = self.install_terminate_hook_if_needed(sys, &actor, should_hook);
        if !name_ok || !export_ok {
            self.rollback_failed_publish(sys, actor_id, ExportBinding::Named { name, endpoint });
            return Err(ActorError::with_message(
                ErrorCode::RequestReceiverDown,
                format!("actor {} terminated during publish", actor.addr()),
            ));
        }
        Ok(endpoint)
    }

    /// Marks an actor spawned via `remote_spawn` (S26) as exported on `endpoint`
    /// without occupying a default slot or name-table entry.
    ///
    /// When `endpoint` is a wildcard listener (`0.0.0.0` / `[::]`) and the
    /// remote caller supplied a concrete routable `wire_ep_override`, the
    /// returned `WireActorRef` preserves `wire_ep_override` while the export
    /// binding remains keyed on `endpoint` so `close(endpoint)` still unbinds
    /// cleanly (`R2-BUG-12`).
    pub(crate) fn export_remote_spawned<P: RemoteProtocol>(
        self: &Arc<Self>,
        sys: &ActorSystem,
        actor: ActorRef<P>,
        endpoint: AdvertisedEndpoint,
        wire_ep_override: Option<AdvertisedEndpoint>,
    ) -> Result<WireActorRef, ActorError> {
        if sys.is_shutting_down() {
            return Err(ActorError::new(ErrorCode::ActorSystemShutdown));
        }
        self.validate_local_exportable(sys, &actor)?;
        sys.register_protocol::<P>()?;
        let actor_id = actor.addr().actor_id;

        let (wire, should_hook) = {
            let mut st = self.state.write().unwrap_or_else(|p| p.into_inner());
            if st.closed || sys.is_shutting_down() {
                return Err(ActorError::new(ErrorCode::ActorSystemShutdown));
            }
            if actor.downgrade().upgrade().is_none() {
                return Err(ActorError::with_message(
                    ErrorCode::RequestReceiverDown,
                    format!("cannot publish already stopped actor {}", actor.addr()),
                ));
            }
            if !sys.remote_manager().has_open_listener(endpoint) {
                return Err(ActorError::with_message(
                    ErrorCode::NoRouteToReceivingNode,
                    format!("listener endpoint {endpoint} is not open for remote_spawn export"),
                ));
            }
            let export_gen = *st
                .generations
                .entry(actor_id)
                .or_insert(ExportGeneration::INITIAL);
            let mut inserted_new = false;
            let rec = st.records.entry(actor_id).or_insert_with(|| {
                inserted_new = true;
                ExportRecord {
                    target: Arc::new(TypedExportedTarget {
                        actor: actor.clone(),
                    }),
                    export_gen,
                    bindings: Vec::new(),
                }
            });
            rec.bindings.push(ExportBinding::RemoteSpawn(endpoint));
            if inserted_new {
                self.put_hot_target(actor_id, export_gen, Arc::clone(&rec.target));
            }
            let chosen_wire_ep = wire_ep_override
                .filter(|ep| !ep.addr.ip().is_unspecified() && ep.addr.port() != 0)
                .unwrap_or(endpoint);
            let wire = st
                .records
                .get(&actor_id)
                .and_then(|r| self.build_wire_ref(r, Some(chosen_wire_ep)))
                .expect("binding just pushed");
            st.index_actor_endpoint(endpoint, actor_id);
            let hook = st.terminate_hooked.insert(actor_id);
            (wire, hook)
        };

        if !self.install_terminate_hook_if_needed(sys, &actor, should_hook) {
            self.rollback_failed_publish(sys, actor_id, ExportBinding::RemoteSpawn(endpoint));
            return Err(ActorError::with_message(
                ErrorCode::RequestReceiverDown,
                format!(
                    "actor {} terminated during export_remote_spawned",
                    actor.addr()
                ),
            ));
        }
        Ok(wire)
    }

    /// Granularity 1: Removes ALL remote export bindings for `actor_id`
    /// (`default_slots`, `publish_named` aliases, and `remote_spawn` export).
    ///
    /// Transitions active binding count from `>0 -> 0`, increments
    /// `ExportGeneration`, and emits `ActorUnpublished`. Does NOT stop the actor.
    pub(crate) fn unpublish_all(
        &self,
        sys: &ActorSystem,
        actor_id: ActorId,
    ) -> Result<(), ActorError> {
        let (dropped_target, dropped_hot, name_cleanups, event) = {
            let mut st = self.state.write().unwrap_or_else(|p| p.into_inner());
            let Some(rec) = st.records.remove(&actor_id) else {
                return Err(ActorError::with_message(
                    ErrorCode::ActorNotExported,
                    format!("actor {actor_id} is not currently exported"),
                ));
            };
            let dropped_hot = self.remove_hot_target(actor_id);

            let expected_addr = ActorAddr::new(self.local_node, actor_id);
            let mut cleanups = Vec::new();
            for b in &rec.bindings {
                st.unindex_actor_endpoint_if_unused(b.endpoint(), actor_id);
                match b {
                    ExportBinding::DefaultSlot(ep) => {
                        if st.default_slots.get(ep) == Some(&actor_id) {
                            st.default_slots.remove(ep);
                        }
                    }
                    ExportBinding::Named { name, .. } => {
                        if st
                            .named_bindings
                            .get(name)
                            .is_some_and(|(aid, _)| *aid == actor_id)
                        {
                            st.named_bindings.remove(name);
                        }
                        if let Some(c) = sys
                            .name_table()
                            .remove_exported_if_addr_deferred(name, expected_addr)
                        {
                            cleanups.push(c);
                        }
                    }
                    ExportBinding::RemoteSpawn(_) => {}
                }
            }

            let invalidated_gen = rec.export_gen;
            st.generations.insert(actor_id, invalidated_gen.next());
            let watchers = self.take_watchers_for_actor(actor_id);

            (
                rec.target,
                dropped_hot,
                cleanups,
                ExportLifecycleEvent::Unpublished {
                    source: actor_id,
                    invalidated_gen,
                    watchers,
                },
            )
        };

        // Detach NameTable hooks and drop strong references strictly outside locks (`R5`)!
        for c in name_cleanups {
            c.run();
        }
        drop(dropped_hot);
        drop(dropped_target);
        self.emit_event(event);
        Ok(())
    }

    /// Granularity 2: Removes ONLY `actor_id`'s bindings tied to `endpoint`.
    ///
    /// - If remaining active bindings `>= 1`: does NOT bump `ExportGeneration`
    ///   and does NOT emit `ActorUnpublished`; auto-fails over primary endpoint.
    /// - If remaining active bindings drop `>0 -> 0`: bumps `ExportGeneration`
    ///   and emits `ActorUnpublished`.
    pub(crate) fn unpublish_at(
        &self,
        sys: &ActorSystem,
        actor_id: ActorId,
        endpoint: AdvertisedEndpoint,
    ) -> Result<(), ActorError> {
        let (dropped_target, dropped_hot, name_cleanups, event) = {
            let mut st = self.state.write().unwrap_or_else(|p| p.into_inner());
            let Some(rec) = st.records.get_mut(&actor_id) else {
                return Err(ActorError::with_message(
                    ErrorCode::ActorNotExported,
                    format!("actor {actor_id} is not currently exported"),
                ));
            };

            let mut removed_any = false;
            let mut names = Vec::new();
            let mut remove_default = false;
            rec.bindings.retain(|b| {
                if b.endpoint() == endpoint {
                    removed_any = true;
                    match b {
                        ExportBinding::DefaultSlot(_) => remove_default = true,
                        ExportBinding::Named { name, .. } => names.push(name.clone()),
                        ExportBinding::RemoteSpawn(_) => {}
                    }
                    false
                } else {
                    true
                }
            });

            if !removed_any {
                return Err(ActorError::with_message(
                    ErrorCode::ActorNotExported,
                    format!("actor {actor_id} has no export binding at {endpoint}"),
                ));
            }

            let now_empty = rec.bindings.is_empty();
            st.unindex_actor_endpoint_if_unused(endpoint, actor_id);
            if remove_default && st.default_slots.get(&endpoint) == Some(&actor_id) {
                st.default_slots.remove(&endpoint);
            }
            let expected_addr = ActorAddr::new(self.local_node, actor_id);
            let mut cleanups = Vec::with_capacity(names.len());
            for n in &names {
                if st
                    .named_bindings
                    .get(n)
                    .is_some_and(|(aid, _)| *aid == actor_id)
                {
                    st.named_bindings.remove(n);
                }
                if let Some(c) = sys
                    .name_table()
                    .remove_exported_if_addr_deferred(n, expected_addr)
                {
                    cleanups.push(c);
                }
            }

            if now_empty {
                let rec = st.records.remove(&actor_id).expect("record present");
                let dropped_hot = self.remove_hot_target(actor_id);
                let invalidated_gen = rec.export_gen;
                st.generations.insert(actor_id, invalidated_gen.next());
                let watchers = self.take_watchers_for_actor(actor_id);
                (
                    Some(rec.target),
                    dropped_hot,
                    cleanups,
                    Some(ExportLifecycleEvent::Unpublished {
                        source: actor_id,
                        invalidated_gen,
                        watchers,
                    }),
                )
            } else {
                (None, None, cleanups, None)
            }
        };

        for c in name_cleanups {
            c.run();
        }
        drop(dropped_hot);
        drop(dropped_target);
        if let Some(ev) = event {
            self.emit_event(ev);
        }
        Ok(())
    }

    /// Granularity 3: Removes a single remotely exported alias `name`
    /// (`exported = true` in `NameTable`).
    ///
    /// Rejects locally registered (`exported = false`) names with
    /// [`ErrorCode::ActorNotExported`]. Only increments `ExportGeneration` and
    /// emits `ActorUnpublished` if this was the actor's last active remote binding.
    pub(crate) fn unpublish_named(&self, sys: &ActorSystem, name: &str) -> Result<(), ActorError> {
        let (dropped_target, dropped_hot, name_cleanup, event) = {
            let mut st = self.state.write().unwrap_or_else(|p| p.into_inner());
            // Acquire `NameTable` strictly under `ExportTable::state` (canonical lock order)
            // and defer hook detach + strong-ref drop until outside `ExportTable::state` (`R5`)!
            let (addr, cleanup) = sys.name_table().remove_exported_deferred(name)?;
            let actor_id = addr.actor_id;
            let removed_ep = st.named_bindings.remove(name).map(|(_, ep)| ep);

            if let Some(rec) = st.records.get_mut(&actor_id) {
                rec.bindings
                    .retain(|b| !matches!(b, ExportBinding::Named { name: n, .. } if n == name));
                let now_empty = rec.bindings.is_empty();
                if let Some(ep) = removed_ep {
                    st.unindex_actor_endpoint_if_unused(ep, actor_id);
                }
                if now_empty {
                    let rec = st.records.remove(&actor_id).expect("record present");
                    let dropped_hot = self.remove_hot_target(actor_id);
                    let invalidated_gen = rec.export_gen;
                    st.generations.insert(actor_id, invalidated_gen.next());
                    let watchers = self.take_watchers_for_actor(actor_id);
                    (
                        Some(rec.target),
                        dropped_hot,
                        cleanup,
                        Some(ExportLifecycleEvent::Unpublished {
                            source: actor_id,
                            invalidated_gen,
                            watchers,
                        }),
                    )
                } else {
                    (None, None, cleanup, None)
                }
            } else {
                if let Some(ep) = removed_ep {
                    st.unindex_actor_endpoint_if_unused(ep, actor_id);
                }
                (None, None, cleanup, None)
            }
        };

        name_cleanup.run();
        drop(dropped_hot);
        drop(dropped_target);
        if let Some(ev) = event {
            self.emit_event(ev);
        }
        Ok(())
    }

    /// Called by `RemoteManager::close(endpoint)` to unbind all default/named
    /// exports tied to `endpoint` in `O(K_endpoint)` (`P2`).
    ///
    /// Promotes primary endpoints for actors still bound on other open listeners,
    /// and bumps `ExportGeneration` + emits `ActorUnpublished` ONLY for actors
    /// whose active remote binding count drops to `0`.
    pub(crate) fn on_endpoint_closed(&self, sys: &ActorSystem, endpoint: AdvertisedEndpoint) {
        let (dropped_targets, dropped_hot, name_cleanups, events) = {
            let mut st = self.state.write().unwrap_or_else(|p| p.into_inner());
            st.default_slots.remove(&endpoint);

            let candidate_actors = st.actors_by_endpoint.remove(&endpoint).unwrap_or_default();
            let mut names = Vec::new();
            let mut affected_actors = Vec::new();
            for actor_id in candidate_actors {
                if let Some(rec) = st.records.get_mut(&actor_id) {
                    let mut touched = false;
                    rec.bindings.retain(|b| {
                        if b.endpoint() == endpoint {
                            touched = true;
                            if let ExportBinding::Named { name, .. } = b {
                                names.push((name.clone(), actor_id));
                            }
                            false
                        } else {
                            true
                        }
                    });
                    if touched && rec.bindings.is_empty() {
                        affected_actors.push(actor_id);
                    }
                }
            }

            let mut cleanups = Vec::with_capacity(names.len());
            for (n, aid) in &names {
                if st.named_bindings.get(n).is_some_and(|(id, _)| id == aid) {
                    st.named_bindings.remove(n);
                }
                if let Some(c) = sys
                    .name_table()
                    .remove_exported_if_addr_deferred(n, ActorAddr::new(self.local_node, *aid))
                {
                    cleanups.push(c);
                }
            }
            self.remove_endpoint_host(endpoint);

            let mut targets = Vec::with_capacity(affected_actors.len());
            let mut hot_targets = Vec::with_capacity(affected_actors.len());
            let mut evs = Vec::with_capacity(affected_actors.len());
            for actor_id in affected_actors {
                if let Some(rec) = st.records.remove(&actor_id) {
                    if let Some(h) = self.remove_hot_target(actor_id) {
                        hot_targets.push(h);
                    }
                    let invalidated_gen = rec.export_gen;
                    st.generations.insert(actor_id, invalidated_gen.next());
                    let watchers = self.take_watchers_for_actor(actor_id);
                    targets.push(rec.target);
                    evs.push(ExportLifecycleEvent::Unpublished {
                        source: actor_id,
                        invalidated_gen,
                        watchers,
                    });
                }
            }
            (targets, hot_targets, cleanups, evs)
        };

        for c in name_cleanups {
            c.run();
        }
        drop(dropped_hot);
        drop(dropped_targets);
        for ev in events {
            self.emit_event(ev);
        }
    }

    fn on_actor_terminated(
        &self,
        actor_id: ActorId,
        reason: ExitReason,
        sys: Option<&ActorSystem>,
    ) {
        let (removed_names, dropped_target, dropped_hot, event) = {
            let mut st = self.state.write().unwrap_or_else(|p| p.into_inner());
            st.generations.remove(&actor_id);
            st.terminate_hooked.remove(&actor_id);

            let Some(rec) = st.records.remove(&actor_id) else {
                let _ = self.remove_hot_target(actor_id);
                let _ = self.take_watchers_for_actor(actor_id);
                return;
            };
            let dropped_hot = self.remove_hot_target(actor_id);
            let mut names = Vec::new();
            for b in &rec.bindings {
                st.unindex_actor_endpoint_if_unused(b.endpoint(), actor_id);
                match b {
                    ExportBinding::DefaultSlot(ep) => {
                        if st.default_slots.get(ep) == Some(&actor_id) {
                            st.default_slots.remove(ep);
                        }
                    }
                    ExportBinding::Named { name, .. } => {
                        if st
                            .named_bindings
                            .get(name)
                            .is_some_and(|(aid, _)| *aid == actor_id)
                        {
                            st.named_bindings.remove(name);
                        }
                        names.push(name.clone());
                    }
                    ExportBinding::RemoteSpawn(_) => {}
                }
            }
            let watchers = self.take_watchers_for_actor(actor_id);
            (
                names,
                rec.target,
                dropped_hot,
                ExportLifecycleEvent::Terminated {
                    source: actor_id,
                    export_gen: rec.export_gen,
                    reason,
                    watchers,
                },
            )
        };

        if let Some(s) = sys {
            let expected_addr = ActorAddr::new(self.local_node, actor_id);
            for name in removed_names {
                // Only delete if still bound to this dying actor so a concurrently
                // re-published replacement actor under the same name is NEVER wiped!
                let _ = s.name_table().remove_exported_if_addr(&name, expected_addr);
            }
        }
        drop(dropped_hot);
        drop(dropped_target);
        self.emit_event(event);
    }

    // ── Lookup & Inbound Routing Queries ─────────────────────────────────────

    /// Looks up the default published actor at `endpoint`, validating the exact
    /// protocol 3-tuple `(ProtocolId, ProtocolVersion, CodecId)`.
    pub(crate) fn lookup_default(
        &self,
        endpoint: AdvertisedEndpoint,
        expected_protocol_id: ProtocolId,
        expected_version: ProtocolVersion,
        expected_codec: CodecId,
    ) -> Result<ResolvedExport, ActorError> {
        let st = self.state.read().unwrap_or_else(|p| p.into_inner());
        let (matched_ep, actor_id) = if let Some(&aid) = st.default_slots.get(&endpoint) {
            (endpoint, aid)
        } else if let Some((&bound_ep, &aid)) = st.default_slots.iter().find(|(ep, _)| {
            ep.transport == endpoint.transport
                && ep.addr.port() == endpoint.addr.port()
                && ep.addr.ip().is_unspecified()
        }) {
            (bound_ep, aid)
        } else {
            return Err(ActorError::with_message(
                ErrorCode::NoActorPublishedAtEndpoint,
                format!("no default actor published at {endpoint}"),
            ));
        };
        let Some(rec) = st.records.get(&actor_id) else {
            return Err(ActorError::with_message(
                ErrorCode::NoActorPublishedAtEndpoint,
                format!("no default actor published at {endpoint}"),
            ));
        };
        Self::validate_protocol_tuple(
            &rec.target,
            expected_protocol_id,
            expected_version,
            expected_codec,
        )?;
        // Prefer the concrete non-unspecified `endpoint` requested by the peer
        // over a wildcard listener key (`0.0.0.0`/`[::]`) while still consulting
        // `endpoint_hosts` under `bound_ep` (`V02-H10`).
        let wire_ep =
            if matched_ep.addr.ip().is_unspecified() && !endpoint.addr.ip().is_unspecified() {
                endpoint
            } else {
                matched_ep
            };
        let wire = self
            .build_wire_ref(rec, Some(wire_ep))
            .ok_or_else(|| ActorError::new(ErrorCode::NoActorPublishedAtEndpoint))?;
        Ok(ResolvedExport {
            wire,
            target: Arc::clone(&rec.target),
        })
    }

    /// Looks up a named exported actor (`exported == true`), optionally
    /// restricting to entries bound to `endpoint`, and validates the exact
    /// protocol 3-tuple `(ProtocolId, ProtocolVersion, CodecId)`.
    pub(crate) fn lookup_named(
        &self,
        endpoint: Option<AdvertisedEndpoint>,
        name: &str,
        expected_protocol_id: ProtocolId,
        expected_version: ProtocolVersion,
        expected_codec: CodecId,
    ) -> Result<ResolvedExport, ActorError> {
        let st = self.state.read().unwrap_or_else(|p| p.into_inner());
        let Some(&(actor_id, bound_ep)) = st.named_bindings.get(name) else {
            return Err(ActorError::with_message(
                ErrorCode::ActorNotExported,
                format!("no remotely exported actor registered under name `{name}`"),
            ));
        };
        if let Some(req_ep) = endpoint {
            let wildcard_match = bound_ep.transport == req_ep.transport
                && bound_ep.addr.port() == req_ep.addr.port()
                && bound_ep.addr.ip().is_unspecified();
            if bound_ep != req_ep && !wildcard_match {
                return Err(ActorError::with_message(
                    ErrorCode::ActorNotExported,
                    format!("exported actor `{name}` is not bound to endpoint {req_ep}"),
                ));
            }
        }
        let Some(rec) = st.records.get(&actor_id) else {
            return Err(ActorError::with_message(
                ErrorCode::ActorNotExported,
                format!("exported actor `{name}` is no longer active"),
            ));
        };
        Self::validate_protocol_tuple(
            &rec.target,
            expected_protocol_id,
            expected_version,
            expected_codec,
        )?;
        // Prefer the concrete non-unspecified requested `endpoint` if provided;
        // otherwise return the exact `bound_ep` this named alias is bound to (`R1`).
        let mut chosen_ep = endpoint
            .filter(|ep| !ep.addr.ip().is_unspecified())
            .unwrap_or(bound_ep);
        let advertised_host = if !self.has_endpoint_hosts.load(Ordering::Acquire) {
            None
        } else {
            let hosts = self
                .endpoint_hosts
                .read()
                .unwrap_or_else(|p| p.into_inner());
            hosts
                .get(&chosen_ep)
                .or_else(|| hosts.get(&bound_ep))
                .cloned()
        };
        if advertised_host.is_none() && chosen_ep.addr.ip().is_unspecified() {
            chosen_ep = normalize_unspecified_endpoint(chosen_ep);
        }
        let wire = WireActorRef {
            addr: rec.target.addr(),
            protocol_id: rec.target.protocol_id(),
            export_gen: rec.export_gen,
            endpoint: chosen_ep,
            advertised_host,
        };
        Ok(ResolvedExport {
            wire,
            target: Arc::clone(&rec.target),
        })
    }

    fn validate_protocol_tuple(
        target: &Arc<dyn ExportedTarget>,
        expected_protocol_id: ProtocolId,
        expected_version: ProtocolVersion,
        expected_codec: CodecId,
    ) -> Result<(), ActorError> {
        if target.protocol_id() != expected_protocol_id
            || !target.accepts_protocol_version(expected_version)
            || target.codec_id() != expected_codec
        {
            return Err(ActorError::with_message(
                ErrorCode::ProtocolMismatch,
                format!(
                    "remote actor {} ({}) has (proto={}, ver={}..={}, codec={}), incoming ({}, {}, {})",
                    target.addr(),
                    target.wire_name(),
                    target.protocol_id(),
                    target.min_compatible_version(),
                    target.protocol_version(),
                    target.codec_id(),
                    expected_protocol_id,
                    expected_version,
                    expected_codec
                ),
            ));
        }
        Ok(())
    }

    /// Resolves an inbound remote `OneWay`/`Request`/`KillActor`/`LinkEstablish`
    /// target by `(ActorId, ExportGeneration)` via the 16-shard hot dispatch
    /// table (`P2`), rejecting private actors and stale generations!
    #[allow(dead_code)]
    pub(crate) fn resolve_inbound_target(
        &self,
        actor_id: ActorId,
        export_gen: ExportGeneration,
    ) -> Result<Arc<dyn ExportedTarget>, ActorError> {
        {
            let shard = self
                .hot_shard(actor_id)
                .read()
                .unwrap_or_else(|p| p.into_inner());
            if let Some(entry) = shard.get(&actor_id) {
                if entry.export_gen == export_gen {
                    return Ok(Arc::clone(&entry.target));
                }
                return Err(ActorError::new(ErrorCode::ActorUnpublished));
            }
        }
        let st = self.state.read().unwrap_or_else(|p| p.into_inner());
        if let Some(rec) = st.records.get(&actor_id) {
            if rec.export_gen == export_gen {
                return Ok(Arc::clone(&rec.target));
            }
            return Err(ActorError::new(ErrorCode::ActorUnpublished));
        }
        if st.generations.contains_key(&actor_id) {
            return Err(ActorError::new(ErrorCode::ActorUnpublished));
        }
        Err(ActorError::new(ErrorCode::ActorNotExported))
    }

    /// Registers a remote peer node as watching an exported local actor (`ProxyWatch`).
    ///
    /// Acquires `state.read()` -> `watchers.lock()` (no global write lock on
    /// `ExportTable::state`, `P2`). Returns `Err(ActorUnpublished / ReceiverDown)`
    /// if the actor is no longer exported at `export_gen`.
    #[allow(dead_code)]
    pub(crate) fn add_proxy_watcher(
        &self,
        actor_id: ActorId,
        export_gen: ExportGeneration,
        peer: NodeId,
    ) -> Result<(), ErrorCode> {
        let st = self.state.read().unwrap_or_else(|p| p.into_inner());
        let Some(rec) = st.records.get(&actor_id) else {
            return Err(if st.generations.contains_key(&actor_id) {
                ErrorCode::ActorUnpublished
            } else {
                ErrorCode::RequestReceiverDown
            });
        };
        if rec.export_gen != export_gen {
            return Err(ErrorCode::ActorUnpublished);
        }
        self.watchers
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .insert(actor_id, export_gen, peer);
        Ok(())
    }

    #[cfg(test)]
    pub(crate) fn export_gen_and_has_watcher_for_test(
        &self,
        actor_id: ActorId,
        peer: NodeId,
    ) -> Option<(ExportGeneration, bool)> {
        let st = self.state.read().unwrap_or_else(|p| p.into_inner());
        let rec = st.records.get(&actor_id)?;
        let watched = self
            .watchers
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .has_watcher(actor_id, rec.export_gen, peer);
        Some((rec.export_gen, watched))
    }

    /// Removes a remote peer node's `ProxyWatch` registration (`ProxyUnwatch`)
    /// only when the current record still matches `export_gen` (leaf lock only, `P2`).
    pub(crate) fn remove_proxy_watcher(
        &self,
        actor_id: ActorId,
        export_gen: ExportGeneration,
        peer: NodeId,
    ) {
        self.watchers
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .remove(actor_id, export_gen, peer);
    }

    /// Returns `true` iff `wire` matches a live local actor export at the exact
    /// current `ExportGeneration` (16-shard hot lookup, `P2`).
    pub(crate) fn verify_local_export_ref(&self, wire: &WireActorRef) -> bool {
        if wire.addr.node_id != self.local_node {
            return false;
        }
        self.hot_shard(wire.addr.actor_id)
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .get(&wire.addr.actor_id)
            .is_some_and(|entry| entry.export_gen == wire.export_gen)
    }

    /// Removes `peer` from all exported actors' watcher sets in `O(K_peer)`
    /// without touching `ExportTable::state` or `hot_targets` (`P2`).
    pub(crate) fn remove_all_watchers_for_peer(&self, peer: NodeId) {
        self.watchers
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .remove_all_for_peer(peer);
    }

    /// Returns the current active remote export binding count for `actor_id`.
    #[allow(dead_code)]
    pub(crate) fn active_binding_count(&self, actor_id: ActorId) -> usize {
        self.state
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .records
            .get(&actor_id)
            .map_or(0, |r| r.bindings.len())
    }

    /// Returns the current `ExportGeneration` and primary `AdvertisedEndpoint`
    /// for `actor_id` if currently exported.
    #[allow(dead_code)]
    pub(crate) fn export_snapshot(
        &self,
        actor_id: ActorId,
    ) -> Option<(ExportGeneration, AdvertisedEndpoint)> {
        let st = self.state.read().unwrap_or_else(|p| p.into_inner());
        let rec = st.records.get(&actor_id)?;
        Some((rec.export_gen, rec.primary_endpoint()?))
    }

    /// Permanently closes the export table and clears all records on
    /// `ActorSystem::shutdown()` (dropping strong refs strictly outside locks).
    pub(crate) fn clear_all(&self) {
        let (dropped, dropped_hot) = {
            let mut st = self.state.write().unwrap_or_else(|p| p.into_inner());
            st.closed = true;
            st.default_slots.clear();
            st.named_bindings.clear();
            st.actors_by_endpoint.clear();
            let mut hot = Vec::new();
            for shard in self.hot_targets.iter() {
                hot.extend(
                    shard
                        .write()
                        .unwrap_or_else(|p| p.into_inner())
                        .drain()
                        .map(|(_, e)| e.target),
                );
            }
            self.watchers
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .clear();
            self.endpoint_hosts
                .write()
                .unwrap_or_else(|p| p.into_inner())
                .clear();
            self.has_endpoint_hosts.store(false, Ordering::Release);
            st.generations.clear();
            st.terminate_hooked.clear();
            let records: Vec<Arc<dyn ExportedTarget>> =
                st.records.drain().map(|(_, r)| r.target).collect();
            (records, hot)
        };
        drop(dropped_hot);
        drop(dropped);
    }
}

impl ActorRefWireResolver for ExportTable {
    fn resolve_for_encode(
        &self,
        addr: ActorAddr,
        protocol_id: ProtocolId,
    ) -> Result<WireActorRef, ActorError> {
        if addr.node_id != self.local_node {
            // Remote proxy serialization will be resolved by ProxyRegistry in S23/S25.
            return Err(ActorError::with_message(
                ErrorCode::SerializationFailed,
                format!("remote ActorRef {addr} serialization requires active ProxyRegistry"),
            ));
        }
        let st = self.state.read().unwrap_or_else(|p| p.into_inner());
        let Some(rec) = st.records.get(&addr.actor_id) else {
            return Err(ActorError::with_message(
                ErrorCode::SerializationFailed,
                format!("cannot serialize private unexported local ActorRef {addr}"),
            ));
        };
        if rec.target.protocol_id() != protocol_id {
            return Err(ActorError::new(ErrorCode::ProtocolMismatch));
        }
        self.build_wire_ref(rec, None).ok_or_else(|| {
            ActorError::with_message(
                ErrorCode::SerializationFailed,
                format!("exported actor {addr} has no active AdvertisedEndpoint"),
            )
        })
    }

    fn verify_local_export(&self, wire: &WireActorRef) -> bool {
        self.verify_local_export_ref(wire)
    }
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    use bytes::BytesMut;

    use crate::actor::{Actor, Context, HandlerDispatch};
    use crate::codec::{DecodeCtx, EncodeCtx, RemoteProtocol, WireDecode, WireEncode};
    use crate::config::{ActorSystemConfig, ConnectConfig, ListenConfig};
    use crate::error::{ActorError, ErrorCode, ExitReason, SendError};
    use crate::id::{
        ApplicationId, CodecId, DeterministicIdentityGenerator, ExportGeneration, NodeId,
        ProtocolId, ProtocolVersion, VariantId,
    };
    use crate::protocol::{Payload, Protocol, stable_protocol_id};
    use crate::remote::export::ExportLifecycleEvent;
    use crate::remote::registry_serv::RegistryServ;
    use crate::request::anon_mail;
    use crate::request::promise::RawReplyRoute;
    use crate::runtime::ActorSystem;

    // ── Minimal RemoteProtocol fixtures (v1 & v2 for 4-tuple check) ──────────

    #[derive(Clone, Debug, PartialEq, Eq)]
    enum CalcV1 {
        Ping(u32),
    }

    impl Protocol for CalcV1 {
        const WIRE_NAME: &'static str = "raf.test.s22.calc";
        const PROTOCOL_ID: ProtocolId = stable_protocol_id(Self::WIRE_NAME);
        const PROTOCOL_VERSION: ProtocolVersion = ProtocolVersion::new(1);
        const CODEC_ID: CodecId = CodecId::RAF_BINARY;
        type BlockingMessage = Self;
        fn into_blocking_message(payload: Payload<Self>, _: Option<RawReplyRoute>) -> Self {
            match payload {
                Payload::Owned(v) => v,
                Payload::Shared(_) => Self::Ping(0),
            }
        }
    }

    impl RemoteProtocol for CalcV1 {
        fn encode_variant(
            msg: &Self,
            dst: &mut BytesMut,
            ctx: &mut EncodeCtx<'_>,
        ) -> Result<VariantId, ActorError> {
            match msg {
                Self::Ping(v) => {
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
            Ok(Self::Ping(u32::wire_decode(src, ctx)?))
        }
    }

    // Same ProtocolId, DIFFERENT ProtocolVersion (v2)!
    #[derive(Clone, Debug)]
    enum CalcV2 {
        Ping(u32),
    }

    impl Protocol for CalcV2 {
        const WIRE_NAME: &'static str = "raf.test.s22.calc";
        const PROTOCOL_ID: ProtocolId = stable_protocol_id(Self::WIRE_NAME);
        const PROTOCOL_VERSION: ProtocolVersion = ProtocolVersion::new(2);
        const CODEC_ID: CodecId = CodecId::RAF_BINARY;
        type BlockingMessage = Self;
        fn into_blocking_message(payload: Payload<Self>, _: Option<RawReplyRoute>) -> Self {
            match payload {
                Payload::Owned(v) => v,
                Payload::Shared(_) => Self::Ping(0),
            }
        }
    }

    impl RemoteProtocol for CalcV2 {
        fn encode_variant(
            msg: &Self,
            dst: &mut BytesMut,
            ctx: &mut EncodeCtx<'_>,
        ) -> Result<VariantId, ActorError> {
            match msg {
                Self::Ping(v) => {
                    v.wire_encode(dst, ctx)?;
                    Ok(VariantId::new(1))
                }
            }
        }

        fn decode_variant(
            _: VariantId,
            src: &mut &[u8],
            ctx: &mut DecodeCtx<'_>,
        ) -> Result<Self, ActorError> {
            Ok(Self::Ping(u32::wire_decode(src, ctx)?))
        }
    }

    // Same ProtocolId & Version, DIFFERENT CodecId (WINCODE_SERDE vs RAF_BINARY)!
    #[derive(Clone, Debug)]
    enum CalcWrongCodec {
        Ping,
    }

    impl Protocol for CalcWrongCodec {
        const WIRE_NAME: &'static str = "raf.test.s22.calc";
        const PROTOCOL_ID: ProtocolId = stable_protocol_id(Self::WIRE_NAME);
        const PROTOCOL_VERSION: ProtocolVersion = ProtocolVersion::new(1);
        const CODEC_ID: CodecId = CodecId::WINCODE_SERDE;
        type BlockingMessage = Self;
        fn into_blocking_message(payload: Payload<Self>, _: Option<RawReplyRoute>) -> Self {
            match payload {
                Payload::Owned(v) => v,
                Payload::Shared(_) => Self::Ping,
            }
        }
    }

    impl RemoteProtocol for CalcWrongCodec {
        fn encode_variant(
            _: &Self,
            _: &mut BytesMut,
            _: &mut EncodeCtx<'_>,
        ) -> Result<VariantId, ActorError> {
            Ok(VariantId::new(1))
        }
        fn decode_variant(
            _: VariantId,
            _: &mut &[u8],
            _: &mut DecodeCtx<'_>,
        ) -> Result<Self, ActorError> {
            Ok(Self::Ping)
        }
    }

    struct CalcActor;

    impl Actor for CalcActor {
        type Protocol = CalcV1;
    }

    impl HandlerDispatch for CalcActor {
        const IS_SYNC: bool = true;
        fn dispatch_sync(
            &mut self,
            _ctx: &mut Context<Self>,
            _payload: Payload<CalcV1>,
            _reply: Option<RawReplyRoute>,
        ) {
        }
        async fn dispatch_async(
            &mut self,
            _ctx: &mut Context<Self>,
            _payload: Payload<CalcV1>,
            _reply: Option<RawReplyRoute>,
        ) {
        }
    }

    fn sys_node(id: u64, nonce: u64) -> ActorSystem {
        let cfg = ActorSystemConfig {
            application_id: ApplicationId::new(222),
            node_id_generator: Some(DeterministicIdentityGenerator::new(id, nonce).into_arc()),
            ..Default::default()
        };
        ActorSystem::new(cfg).unwrap()
    }

    fn localhost_zero() -> SocketAddr {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)
    }

    #[tokio::test]
    async fn three_granularity_unpublish_generation_zero_transition_and_primary_failover() {
        let sys = sys_node(1, 100);
        let export_table = Arc::clone(sys.remote_manager().export_table());

        // Capture ExportLifecycleEvents to assert exact zero-transition firing!
        let events: Arc<Mutex<Vec<ExportLifecycleEvent>>> = Arc::new(Mutex::new(Vec::new()));
        let ev_clone = Arc::clone(&events);
        export_table.set_lifecycle_notifier(Arc::new(move |ev| {
            ev_clone.lock().unwrap().push(ev);
        }));

        let ep1 = sys.open(ListenConfig::tcp(localhost_zero())).await.unwrap();
        let ep2 = sys.open(ListenConfig::tcp(localhost_zero())).await.unwrap();
        let actor_a = sys.spawn_ready(CalcActor).await.unwrap();
        let actor_b = sys.spawn_ready(CalcActor).await.unwrap();

        // 1. Default slot on ep1 does NOT occupy NameTable!
        let bound_ep1 = sys.publish(actor_a.clone(), ep1).await.unwrap();
        assert_eq!(bound_ep1, ep1);
        assert_eq!(sys.name_table().len(), 0);
        assert_eq!(
            export_table.active_binding_count(actor_a.addr().actor_id),
            1
        );
        assert_eq!(
            export_table.export_snapshot(actor_a.addr().actor_id),
            Some((ExportGeneration::INITIAL, ep1))
        );

        // Duplicate default slot on ep1 -> AlreadyPublished!
        assert_eq!(
            sys.publish(actor_b.clone(), ep1).await.unwrap_err().code,
            ErrorCode::AlreadyPublished
        );

        // 2. Named aliases on ep1 & ep2 share single NameTable (exported = true).
        sys.publish_named("calc_v1", actor_a.clone(), ep1)
            .await
            .unwrap();
        sys.publish_named("calc_stable", actor_a.clone(), ep2)
            .await
            .unwrap();
        assert_eq!(
            export_table.active_binding_count(actor_a.addr().actor_id),
            3
        );

        // Another actor trying to take same name (local OR exported) -> AlreadyRegistered!
        assert_eq!(
            sys.register("calc_v1", actor_b.clone()).unwrap_err().code,
            ErrorCode::AlreadyRegistered
        );
        assert_eq!(
            sys.publish_named("calc_v1", actor_b.clone(), ep2)
                .await
                .unwrap_err()
                .code,
            ErrorCode::AlreadyRegistered
        );

        // Isolation guard (Q78): `unregister` rejects exported name; `unpublish_named` rejects local name!
        sys.register("local_only", actor_b.clone()).unwrap();
        assert_eq!(
            sys.unregister("calc_v1").unwrap_err().code,
            ErrorCode::AlreadyPublished
        );
        assert_eq!(
            sys.unpublish_named("local_only").unwrap_err().code,
            ErrorCode::ActorNotExported
        );

        // 3. Remove ONE alias ("calc_v1"): count 3 -> 2 -> NO generation bump, NO ActorUnpublished!
        sys.unpublish_named("calc_v1").unwrap();
        assert_eq!(
            export_table.active_binding_count(actor_a.addr().actor_id),
            2
        );
        assert_eq!(
            export_table.export_snapshot(actor_a.addr().actor_id),
            Some((ExportGeneration::INITIAL, ep1))
        );
        assert!(events.lock().unwrap().is_empty());
        assert!(sys.lookup::<CalcV1>("calc_v1").unwrap().is_none());
        assert!(sys.lookup::<CalcV1>("calc_stable").unwrap().is_some());

        // 4. `unpublish_at(&actor_a, ep1)`: removes default slot on ep1 -> count 2 -> 1!
        //    - STILL NO generation bump, NO ActorUnpublished!
        //    - Primary AdvertisedEndpoint AUTOMATICALLY fails over from ep1 -> ep2!
        sys.unpublish_at(&actor_a, ep1).unwrap();
        assert_eq!(
            export_table.active_binding_count(actor_a.addr().actor_id),
            1
        );
        assert_eq!(
            export_table.export_snapshot(actor_a.addr().actor_id),
            Some((ExportGeneration::INITIAL, ep2))
        );
        assert!(events.lock().unwrap().is_empty());

        // Verify live ActorRef wire serialization carries the failed-over primary endpoint (ep2)!
        let mut wire_buf = BytesMut::new();
        let mut enc = EncodeCtx::new(&sys);
        actor_a.wire_encode(&mut wire_buf, &mut enc).unwrap();
        let mut rd: &[u8] = &wire_buf;
        let wire_ref = crate::codec::WireActorRef::decode_wire(&mut rd).unwrap();
        assert_eq!(wire_ref.endpoint, ep2);
        assert_eq!(wire_ref.export_gen, ExportGeneration::INITIAL);

        // Private actor_b (only locally registered, never published) MUST fail wire serialization!
        let mut priv_buf = BytesMut::new();
        assert_eq!(
            actor_b
                .wire_encode(&mut priv_buf, &mut enc)
                .unwrap_err()
                .code,
            ErrorCode::SerializationFailed
        );

        // 5. Remove the LAST remaining binding via `close(ep2)`: count 1 -> 0!
        //    MUST bump ExportGeneration (1 -> 2) AND emit ActorUnpublished(invalidated_gen = 1)!
        export_table
            .add_proxy_watcher(
                actor_a.addr().actor_id,
                ExportGeneration::INITIAL,
                NodeId::new(99),
            )
            .unwrap();
        sys.close(ep2).await.unwrap();
        assert_eq!(
            export_table.active_binding_count(actor_a.addr().actor_id),
            0
        );
        assert!(
            export_table
                .export_snapshot(actor_a.addr().actor_id)
                .is_none()
        );

        {
            let evs = events.lock().unwrap();
            assert_eq!(evs.len(), 1);
            match &evs[0] {
                ExportLifecycleEvent::Unpublished {
                    source,
                    invalidated_gen,
                    watchers,
                } => {
                    assert_eq!(*source, actor_a.addr().actor_id);
                    assert_eq!(*invalidated_gen, ExportGeneration::INITIAL);
                    assert_eq!(watchers, &[NodeId::new(99)]);
                }
                other => panic!("expected Unpublished, got {other:?}"),
            }
        }

        // 6. Actor is STILL ALIVE after unpublish; decoding stale gen=1 wire ref
        //    recovers as a stopped handle (old proxy NEVER resurrects!).
        assert!(actor_a.downgrade().upgrade().is_some());
        let mut stale_rd: &[u8] = &wire_buf;
        let mut dec = DecodeCtx::new(&sys);
        let stale_ref = crate::ActorRef::<CalcV1>::wire_decode(&mut stale_rd, &mut dec).unwrap();
        assert!(stale_ref.downgrade().upgrade().is_none());

        // 7. Re-publishing `actor_a` on ep1 MUST use incremented ExportGeneration!
        let gen2 = ExportGeneration::INITIAL.next();
        sys.publish(actor_a.clone(), ep1).await.unwrap();
        assert_eq!(
            export_table.export_snapshot(actor_a.addr().actor_id),
            Some((gen2, ep1))
        );

        // 8. Full `unpublish(&actor_a)` bumps gen -> gen3 and emits ActorUnpublished!
        sys.unpublish(&actor_a).unwrap();
        assert_eq!(
            export_table.active_binding_count(actor_a.addr().actor_id),
            0
        );
        assert_eq!(events.lock().unwrap().len(), 2);

        // 9. Re-publish at gen3 and kill actor -> automatic cleanup & Terminated event!
        let gen3 = gen2.next();
        sys.publish(actor_a.clone(), ep1).await.unwrap();
        assert_eq!(
            export_table.export_snapshot(actor_a.addr().actor_id),
            Some((gen3, ep1))
        );
        actor_a.kill();
        let deadline = tokio::time::Instant::now() + Duration::from_secs(1);
        while export_table.active_binding_count(actor_a.addr().actor_id) > 0
            && tokio::time::Instant::now() < deadline
        {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert_eq!(
            export_table.active_binding_count(actor_a.addr().actor_id),
            0
        );
        assert_eq!(
            export_table
                .lookup_default(
                    ep1,
                    CalcV1::PROTOCOL_ID,
                    CalcV1::PROTOCOL_VERSION,
                    CalcV1::CODEC_ID
                )
                .err()
                .unwrap()
                .code,
            ErrorCode::NoActorPublishedAtEndpoint
        );

        // Check actor_b wasn't affected
        let _ = anon_mail(CalcV1::Ping(1));
        let _ = SendError::ActorStopped;
        let _ = ExitReason::Normal;

        sys.shutdown().await.unwrap();
    }

    #[tokio::test]
    async fn registry_serv_remote_actor_and_remote_lookup_tcp_and_protocol_tuple_validation() {
        let srv = sys_node(10, 1000);
        let cli = sys_node(20, 2000);

        let ep1 = srv.open(ListenConfig::tcp(localhost_zero())).await.unwrap();
        let ep2 = srv.open(ListenConfig::tcp(localhost_zero())).await.unwrap();

        let default_actor = srv.spawn_ready(CalcActor).await.unwrap();
        let named_actor = srv.spawn_ready(CalcActor).await.unwrap();
        let private_actor = srv.spawn_ready(CalcActor).await.unwrap();

        // Register private_actor locally only (NOT exported!)
        srv.register("secret_local", private_actor.clone()).unwrap();

        // Before publishing default actor on ep1 -> NoActorPublishedAtEndpoint!
        let err = RegistryServ::query_default::<CalcV1>(&cli, ConnectConfig::tcp(ep1.addr))
            .await
            .unwrap_err();
        assert_eq!(err.code, ErrorCode::NoActorPublishedAtEndpoint);

        // Publish default on ep1, named on ep1, and another named on ep2.
        srv.publish(default_actor.clone(), ep1).await.unwrap();
        srv.publish_named("svc_ep1", named_actor.clone(), ep1)
            .await
            .unwrap();
        srv.publish_named("svc_ep2", named_actor.clone(), ep2)
            .await
            .unwrap();

        // 1. remote_actor (RegistryServ default lookup) succeeds with exact metadata!
        let wire_def = RegistryServ::query_default::<CalcV1>(&cli, ConnectConfig::tcp(ep1.addr))
            .await
            .expect("query_default CalcV1");
        assert_eq!(wire_def.addr, default_actor.addr());
        assert_eq!(wire_def.protocol_id, CalcV1::PROTOCOL_ID);
        assert_eq!(wire_def.export_gen, ExportGeneration::INITIAL);
        assert_eq!(wire_def.endpoint, ep1);

        // 2. Protocol 4-tuple validation: wrong version (CalcV2) & wrong codec (CalcWrongCodec) -> ProtocolMismatch!
        assert_eq!(
            RegistryServ::query_default::<CalcV2>(&cli, ConnectConfig::tcp(ep1.addr))
                .await
                .unwrap_err()
                .code,
            ErrorCode::ProtocolMismatch
        );
        assert_eq!(
            RegistryServ::query_default::<CalcWrongCodec>(&cli, ConnectConfig::tcp(ep1.addr))
                .await
                .unwrap_err()
                .code,
            ErrorCode::ProtocolMismatch
        );

        // 3. remote_lookup by AdvertisedEndpoint sees ONLY entries bound to that endpoint!
        let wire_named = RegistryServ::query_named::<CalcV1>(&cli, ep1.into(), "svc_ep1")
            .await
            .expect("query_named svc_ep1 on ep1");
        assert_eq!(wire_named.addr, named_actor.addr());
        assert_eq!(wire_named.endpoint, ep1);

        // Querying ep1 for an alias bound to ep2 -> ActorNotExported!
        assert_eq!(
            RegistryServ::query_named::<CalcV1>(&cli, ep1.into(), "svc_ep2")
                .await
                .unwrap_err()
                .code,
            ErrorCode::ActorNotExported
        );

        // Private locally-registered actor is NEVER visible to remote_lookup!
        assert_eq!(
            RegistryServ::query_named::<CalcV1>(&cli, ep1.into(), "secret_local")
                .await
                .unwrap_err()
                .code,
            ErrorCode::ActorNotExported
        );

        // 4. remote_lookup by already-connected NodeId (Q77!) sees exported entries across endpoints
        //    and returns the named alias's actual bound endpoint `ep2` (not `ep1`, R1)!
        let wire_by_nid =
            RegistryServ::query_named::<CalcV1>(&cli, srv.node_id().into(), "svc_ep2")
                .await
                .expect("query_named by NodeId");
        assert_eq!(wire_by_nid.addr, named_actor.addr());
        assert_eq!(wire_by_nid.endpoint, ep2);
        // Meanwhile, `resolve_for_encode` still carries the actor's primary endpoint (`ep1`).
        let enc_wire = crate::codec::ActorRefWireResolver::resolve_for_encode(
            srv.remote_manager().export_table().as_ref(),
            named_actor.addr(),
            CalcV1::PROTOCOL_ID,
        )
        .expect("resolve_for_encode");
        assert_eq!(enc_wire.endpoint, ep1);

        // 5. Self-connect short-circuit on `remote_actor` / `remote_lookup` returns live local ActorRef!
        let self_def = srv.remote_actor::<CalcV1>(ep1.addr).await.unwrap();
        assert_eq!(self_def, default_actor);
        let self_named = srv
            .remote_lookup::<CalcV1>(srv.node_id(), "svc_ep1")
            .await
            .unwrap();
        assert_eq!(self_named, named_actor);

        cli.shutdown().await.unwrap();
        srv.shutdown().await.unwrap();
    }

    #[cfg(feature = "tls")]
    #[tokio::test]
    async fn registry_serv_remote_lookup_over_mtls() {
        use rcgen::{
            BasicConstraints, CertificateParams, DistinguishedName, IsCa, KeyPair, SanType,
        };

        use crate::config::{TlsCaBundle, TlsClientConfig, TlsIdentity, TlsServerConfig};

        let mut ca_params = CertificateParams::default();
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let mut ca_dn = DistinguishedName::new();
        ca_dn.push(rcgen::DnType::CommonName, "RAF S22 CA");
        ca_params.distinguished_name = ca_dn;
        let ca_key = KeyPair::generate().unwrap();
        let ca_cert = ca_params.self_signed(&ca_key).unwrap();
        let ca_pem = ca_cert.pem();

        let sign = |cn: &str| {
            let mut p = CertificateParams::default();
            let mut dn = DistinguishedName::new();
            dn.push(rcgen::DnType::CommonName, cn);
            p.distinguished_name = dn;
            p.subject_alt_names = vec![SanType::IpAddress(IpAddr::V4(Ipv4Addr::LOCALHOST))];
            let kp = KeyPair::generate().unwrap();
            let cert = p.signed_by(&kp, &ca_cert, &ca_key).unwrap();
            (cert.pem(), kp.serialize_pem())
        };
        let (sc, sk) = sign("srv");
        let (cc, ck) = sign("cli");

        let srv = sys_node(31, 3100);
        let cli = sys_node(32, 3200);

        let srv_tls =
            TlsServerConfig::new(TlsIdentity::from_pem(sc.as_bytes(), sk.as_bytes()).unwrap())
                .with_client_ca(TlsCaBundle::from_pem(ca_pem.as_bytes()).unwrap());
        let actor = srv.spawn_ready(CalcActor).await.unwrap();
        // `publish_named` auto-opens a TLS listener when given ListenConfig::tls!
        let ep = srv
            .publish_named(
                "tls_calc",
                actor.clone(),
                ListenConfig::tls(localhost_zero(), srv_tls),
            )
            .await
            .expect("publish_named with auto-open TLS");
        assert_eq!(ep.transport, crate::remote::TransportKind::Tls);

        let cli_tls = TlsClientConfig::new(TlsCaBundle::from_pem(ca_pem.as_bytes()).unwrap())
            .with_identity(TlsIdentity::from_pem(cc.as_bytes(), ck.as_bytes()).unwrap());
        let wire = RegistryServ::query_named::<CalcV1>(
            &cli,
            ConnectConfig::tls(ep.addr, cli_tls).into(),
            "tls_calc",
        )
        .await
        .expect("mTLS remote_lookup");
        assert_eq!(wire.addr, actor.addr());
        assert_eq!(wire.endpoint, ep);

        // Subsequent lookup by NodeId reuses the mTLS connection cleanly!
        let wire2 = RegistryServ::query_named::<CalcV1>(&cli, srv.node_id().into(), "tls_calc")
            .await
            .expect("mTLS reuse by NodeId");
        assert_eq!(wire2, wire);

        cli.shutdown().await.unwrap();
        srv.shutdown().await.unwrap();
    }

    #[tokio::test]
    async fn v02_m17_export_dispatch_rejects_oneway_vs_request_kind_mismatch() {
        use crate::actor::ProtocolDispatch;
        use crate::error::RequestError;
        use crate::mailbox::Priority;
        use crate::remote::export::{ExportedTarget, TypedExportedTarget};
        use crate::request::MessageId;

        #[derive(Clone, Debug)]
        enum KindCheckProto {
            OneWay(u32),
            Req(u32),
        }
        impl Protocol for KindCheckProto {
            const WIRE_NAME: &'static str = "raf.test.v02_m17.kind_check";
            const PROTOCOL_ID: ProtocolId = stable_protocol_id(Self::WIRE_NAME);
            const PROTOCOL_VERSION: ProtocolVersion = ProtocolVersion::new(1);
            const CODEC_ID: CodecId = CodecId::RAF_BINARY;
            type BlockingMessage = Self;
            fn into_blocking_message(payload: Payload<Self>, _: Option<RawReplyRoute>) -> Self {
                match payload {
                    Payload::Owned(v) => v,
                    Payload::Shared(_) => Self::OneWay(0),
                }
            }
            fn is_request_variant(&self) -> Option<bool> {
                match self {
                    Self::OneWay(_) => Some(false),
                    Self::Req(_) => Some(true),
                }
            }
        }
        impl RemoteProtocol for KindCheckProto {
            fn encode_variant(
                msg: &Self,
                dst: &mut BytesMut,
                enc: &mut crate::codec::EncodeCtx<'_>,
            ) -> Result<VariantId, ActorError> {
                match msg {
                    Self::OneWay(v) => {
                        v.wire_encode(dst, enc)?;
                        Ok(VariantId::new(0))
                    }
                    Self::Req(v) => {
                        v.wire_encode(dst, enc)?;
                        Ok(VariantId::new(1))
                    }
                }
            }
            fn decode_variant(
                variant_id: VariantId,
                src: &mut &[u8],
                dec: &mut crate::codec::DecodeCtx<'_>,
            ) -> Result<Self, ActorError> {
                match variant_id.0 {
                    0 => Ok(Self::OneWay(u32::wire_decode(src, dec)?)),
                    1 => Ok(Self::Req(u32::wire_decode(src, dec)?)),
                    other => Err(ActorError::with_message(
                        ErrorCode::ProtocolMismatch,
                        format!("unknown variant {other}"),
                    )),
                }
            }
        }
        struct KindCheckActor;
        impl Actor for KindCheckActor {
            type Protocol = KindCheckProto;
        }
        impl ProtocolDispatch<KindCheckActor> for KindCheckProto {
            const IS_SYNC: bool = true;
            fn dispatch_sync(
                _actor: &mut KindCheckActor,
                _ctx: &mut Context<KindCheckActor>,
                _payload: Payload<Self>,
                _reply_route: Option<RawReplyRoute>,
            ) {
            }
            async fn dispatch_async(
                _actor: &mut KindCheckActor,
                _ctx: &mut Context<KindCheckActor>,
                _payload: Payload<Self>,
                _reply_route: Option<RawReplyRoute>,
            ) {
            }
        }

        let sys = sys_node(41, 4100);
        let actor = sys.spawn_ready(KindCheckActor).await.unwrap();
        let target = TypedExportedTarget { actor };

        let mut req_buf = BytesMut::new();
        let mut enc = crate::codec::EncodeCtx::new(&sys);
        let req_vid =
            KindCheckProto::encode_variant(&KindCheckProto::Req(7), &mut req_buf, &mut enc)
                .unwrap();
        let req_bytes = req_buf.freeze();

        let mut ow_buf = BytesMut::new();
        let ow_vid =
            KindCheckProto::encode_variant(&KindCheckProto::OneWay(42), &mut ow_buf, &mut enc)
                .unwrap();
        let ow_bytes = ow_buf.freeze();

        // Delivering a Request variant via `dispatch_one_way` MUST return ProtocolMismatch.
        let ow_err = target
            .dispatch_one_way(
                &sys,
                None,
                None,
                None,
                Priority::Normal,
                ProtocolVersion::V1,
                req_vid,
                req_bytes,
            )
            .unwrap_err();
        assert_eq!(ow_err.code, ErrorCode::ProtocolMismatch);

        // Delivering a OneWay variant via `dispatch_request` MUST return ProtocolMismatch.
        let reply_route = RawReplyRoute::empty();
        let req_err = target
            .dispatch_request(
                &sys,
                None,
                None,
                MessageId::from_raw(1),
                Priority::Normal,
                ProtocolVersion::V1,
                ow_vid,
                ow_bytes,
                reply_route,
            )
            .unwrap_err();
        match req_err {
            RequestError::Failed(ae) => assert_eq!(ae.code, ErrorCode::ProtocolMismatch),
            other => panic!("expected Failed(ProtocolMismatch), got {other:?}"),
        }

        sys.shutdown().await.unwrap();
    }

    #[tokio::test]
    async fn r1_lookup_named_by_node_id_preserves_bound_endpoint_and_advertised_host() {
        let srv = sys_node(71, 7100);
        let ep1 = srv
            .open(
                ListenConfig::tcp("127.0.0.1:0".parse().unwrap())
                    .with_advertised_host("ep1.example.test", 9001),
            )
            .await
            .unwrap();
        let ep2 = srv
            .open(
                ListenConfig::tcp("127.0.0.1:0".parse().unwrap())
                    .with_advertised_host("ep2.example.test", 9002),
            )
            .await
            .unwrap();
        let ep3 = srv
            .open(ListenConfig::tcp("127.0.0.1:0".parse().unwrap()))
            .await
            .unwrap();

        let actor = srv.spawn_ready(CalcActor).await.unwrap();
        srv.publish(actor.clone(), ep1).await.unwrap();
        srv.publish_named("svc_ep2", actor.clone(), ep2)
            .await
            .unwrap();
        srv.publish_named("svc_ep3", actor.clone(), ep3)
            .await
            .unwrap();

        let exports = srv.remote_manager().export_table();

        // NodeId lookup (`endpoint = None`) for `svc_ep2` MUST return `ep2` and `ep2`'s host.
        let res2 = exports
            .lookup_named(
                None,
                "svc_ep2",
                CalcV1::PROTOCOL_ID,
                CalcV1::PROTOCOL_VERSION,
                CalcV1::CODEC_ID,
            )
            .unwrap();
        assert_eq!(res2.wire.endpoint, ep2);
        assert_eq!(
            res2.wire
                .advertised_host
                .as_ref()
                .map(|(h, p)| (h.as_ref(), *p)),
            Some(("ep2.example.test", 9002))
        );

        // NodeId lookup for `svc_ep3` (no advertised_host) MUST return `ep3` and `None`
        // (never bleeding `ep1`'s advertised_host!).
        let res3 = exports
            .lookup_named(
                None,
                "svc_ep3",
                CalcV1::PROTOCOL_ID,
                CalcV1::PROTOCOL_VERSION,
                CalcV1::CODEC_ID,
            )
            .unwrap();
        assert_eq!(res3.wire.endpoint, ep3);
        assert_eq!(res3.wire.advertised_host, None);

        // Serializing the ActorRef directly still advertises the primary endpoint (`ep1`).
        let enc = crate::codec::ActorRefWireResolver::resolve_for_encode(
            exports.as_ref(),
            actor.addr(),
            CalcV1::PROTOCOL_ID,
        )
        .unwrap();
        assert_eq!(enc.endpoint, ep1);
        assert_eq!(
            enc.advertised_host.as_ref().map(|(h, p)| (h.as_ref(), *p)),
            Some(("ep1.example.test", 9001))
        );

        srv.shutdown().await.unwrap();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn r2_publish_during_on_exit_rejects_and_rolls_back_bindings_cleanly() {
        struct SlowExitActor {
            entered: Arc<tokio::sync::Notify>,
            release: Mutex<Option<std::sync::mpsc::Receiver<()>>>,
        }
        impl Actor for SlowExitActor {
            type Protocol = CalcV1;
            fn on_exit(&mut self, _ctx: &mut Context<Self>, _reason: ExitReason) {
                self.entered.notify_one();
                if let Some(rx) = self.release.lock().unwrap().take() {
                    let _ = rx.recv();
                }
            }
        }
        impl HandlerDispatch for SlowExitActor {
            const IS_SYNC: bool = true;
            fn dispatch_sync(
                &mut self,
                _ctx: &mut Context<Self>,
                _payload: Payload<CalcV1>,
                _reply_route: Option<crate::request::promise::RawReplyRoute>,
            ) {
            }
            async fn dispatch_async(
                &mut self,
                _ctx: &mut Context<Self>,
                _payload: Payload<CalcV1>,
                _reply_route: Option<crate::request::promise::RawReplyRoute>,
            ) {
            }
        }

        let srv = sys_node(72, 7200);
        let ep1 = srv
            .open(ListenConfig::tcp("127.0.0.1:0".parse().unwrap()))
            .await
            .unwrap();
        let ep2 = srv
            .open(ListenConfig::tcp("127.0.0.1:0".parse().unwrap()))
            .await
            .unwrap();
        let ep3 = srv
            .open(ListenConfig::tcp("127.0.0.1:0".parse().unwrap()))
            .await
            .unwrap();

        let entered1 = Arc::new(tokio::sync::Notify::new());
        let (release1_tx, release1_rx) = std::sync::mpsc::channel();
        let actor_with_binding = srv
            .spawn_ready(SlowExitActor {
                entered: Arc::clone(&entered1),
                release: Mutex::new(Some(release1_rx)),
            })
            .await
            .unwrap();
        // Give `actor_with_binding` an initial binding so `should_hook == false` on subsequent publishes.
        srv.publish(actor_with_binding.clone(), ep1).await.unwrap();

        let entered2 = Arc::new(tokio::sync::Notify::new());
        let (release2_tx, release2_rx) = std::sync::mpsc::channel();
        let actor_no_binding = srv
            .spawn_ready(SlowExitActor {
                entered: Arc::clone(&entered2),
                release: Mutex::new(Some(release2_rx)),
            })
            .await
            .unwrap();

        // Pause both actors inside `on_exit` (`CLOSED_BIT` set, `terminated_reason` still `None`).
        actor_with_binding.kill();
        actor_no_binding.kill();
        entered1.notified().await;
        entered2.notified().await;

        assert!(actor_with_binding.downgrade().upgrade().is_none());
        assert!(actor_no_binding.downgrade().upgrade().is_none());

        // Case A: already-bound actor (`should_hook == false`) MUST fail without leaking ep2 or name!
        assert_eq!(
            srv.publish(actor_with_binding.clone(), ep2)
                .await
                .unwrap_err()
                .code,
            ErrorCode::RequestReceiverDown
        );
        assert_eq!(
            srv.publish_named("during_exit", actor_with_binding.clone(), ep2)
                .await
                .unwrap_err()
                .code,
            ErrorCode::RequestReceiverDown
        );
        assert_eq!(
            srv.register("local_during_exit", actor_with_binding.clone())
                .unwrap_err()
                .code,
            ErrorCode::UnknownActor
        );

        // Case B: never-bound actor (`should_hook == true`) MUST also fail without leaking ep3 or name!
        assert_eq!(
            srv.publish(actor_no_binding.clone(), ep3)
                .await
                .unwrap_err()
                .code,
            ErrorCode::RequestReceiverDown
        );
        assert_eq!(
            srv.publish_named("first_during_exit", actor_no_binding.clone(), ep3)
                .await
                .unwrap_err()
                .code,
            ErrorCode::RequestReceiverDown
        );

        // Live replacement actor MUST immediately claim every slot and name while both exiting actors remain paused!
        let replacement = srv.spawn_ready(CalcActor).await.unwrap();
        srv.publish(replacement.clone(), ep2).await.unwrap();
        srv.publish_named("during_exit", replacement.clone(), ep2)
            .await
            .unwrap();
        srv.register("local_during_exit", replacement.clone())
            .unwrap();
        srv.publish(replacement.clone(), ep3).await.unwrap();
        srv.publish_named("first_during_exit", replacement.clone(), ep3)
            .await
            .unwrap();

        let _ = release1_tx.send(());
        let _ = release2_tx.send(());
        srv.shutdown().await.unwrap();
    }

    #[tokio::test]
    async fn r3_export_table_clear_all_seals_against_late_publish() {
        let srv = sys_node(73, 7300);
        let ep = srv
            .open(ListenConfig::tcp("127.0.0.1:0".parse().unwrap()))
            .await
            .unwrap();
        let actor = srv.spawn_ready(CalcActor).await.unwrap();
        let exports = srv.remote_manager().export_table();
        exports.clear_all();

        assert_eq!(
            exports
                .publish_default(&srv, actor.clone(), ep)
                .unwrap_err()
                .code,
            ErrorCode::ActorSystemShutdown
        );
        assert_eq!(
            exports
                .publish_named(&srv, "late".to_owned(), actor.clone(), ep)
                .unwrap_err()
                .code,
            ErrorCode::ActorSystemShutdown
        );
        assert_eq!(exports.exported_actor_count(), 0);

        srv.shutdown().await.unwrap();
    }

    #[tokio::test]
    async fn p2_hot_targets_watchers_by_peer_and_endpoint_index_stay_in_sync() {
        let srv = sys_node(74, 7400);
        let ep1 = srv
            .open(ListenConfig::tcp("127.0.0.1:0".parse().unwrap()))
            .await
            .unwrap();
        let ep2 = srv
            .open(ListenConfig::tcp("127.0.0.1:0".parse().unwrap()))
            .await
            .unwrap();

        let a1 = srv.spawn_ready(CalcActor).await.unwrap();
        let a2 = srv.spawn_ready(CalcActor).await.unwrap();
        srv.publish(a1.clone(), ep1).await.unwrap();
        srv.publish_named("a1_ep1", a1.clone(), ep1).await.unwrap();
        srv.publish(a2.clone(), ep2).await.unwrap();
        srv.publish_named("a2_ep2", a2.clone(), ep2).await.unwrap();

        let exports = srv.remote_manager().export_table();
        let id1 = a1.addr().actor_id;
        let id2 = a2.addr().actor_id;

        // Hot shard mirror resolves both actors at INITIAL generation.
        assert!(
            exports
                .resolve_inbound_target(id1, ExportGeneration::INITIAL)
                .is_ok()
        );
        assert!(
            exports
                .resolve_inbound_target(id2, ExportGeneration::INITIAL)
                .is_ok()
        );

        // Watcher secondary index (`by_peer`) removes only the disconnected peer across actors.
        let peer_a = NodeId::new(901);
        let peer_b = NodeId::new(902);
        exports
            .add_proxy_watcher(id1, ExportGeneration::INITIAL, peer_a)
            .unwrap();
        exports
            .add_proxy_watcher(id1, ExportGeneration::INITIAL, peer_b)
            .unwrap();
        exports
            .add_proxy_watcher(id2, ExportGeneration::INITIAL, peer_a)
            .unwrap();

        exports.remove_all_watchers_for_peer(peer_a);
        {
            let w = exports.watchers.lock().unwrap();
            assert!(!w.has_watcher(id1, ExportGeneration::INITIAL, peer_a));
            assert!(!w.has_watcher(id2, ExportGeneration::INITIAL, peer_a));
            assert!(w.has_watcher(id1, ExportGeneration::INITIAL, peer_b));
        }

        // Closing `ep1` via `on_endpoint_closed` unbinds `a1` (0 bindings left -> removed from hot_targets)
        // while leaving `a2` on `ep2` completely intact!
        exports.on_endpoint_closed(&srv, ep1);
        assert_eq!(
            exports
                .resolve_inbound_target(id1, ExportGeneration::INITIAL)
                .err()
                .unwrap()
                .code,
            ErrorCode::ActorUnpublished
        );
        assert!(
            exports
                .resolve_inbound_target(id2, ExportGeneration::INITIAL)
                .is_ok()
        );
        assert_eq!(a1.local_weak_header().on_terminate_len(), 1); // only export hook remains; NameTable hook detached!

        // Re-publishing `a1` on `ep2` increments ExportGeneration in BOTH records and hot_targets.
        srv.publish_named("a1_reborn", a1.clone(), ep2)
            .await
            .unwrap();
        let next_gen = ExportGeneration::INITIAL.next();
        assert_eq!(
            exports
                .resolve_inbound_target(id1, ExportGeneration::INITIAL)
                .err()
                .unwrap()
                .code,
            ErrorCode::ActorUnpublished
        );
        assert!(exports.resolve_inbound_target(id1, next_gen).is_ok());

        srv.shutdown().await.unwrap();
    }

    #[tokio::test]
    async fn bug04_same_node_id_cross_system_publish_and_unpublish_are_isolated() {
        // Two independent ActorSystems configured with the EXACT SAME `NodeId`
        // but distinct `InstanceNonce`s.
        let sys_a = sys_node(404, 4041);
        let sys_b = sys_node(404, 4042);

        let actor_a = sys_a.spawn_ready(CalcActor).await.unwrap();
        let actor_b = sys_b.spawn_ready(CalcActor).await.unwrap();
        assert_eq!(
            actor_a.addr(),
            actor_b.addr(),
            "both systems start with the same NodeId and first user ActorId"
        );

        // 1. `sys_a.publish(actor_b, ...)` MUST fail with `InvalidArgument`
        //    AND MUST NOT auto-open any listener on `sys_a`!
        let err_pub = sys_a
            .publish(
                actor_b.clone(),
                ListenConfig::tcp("127.0.0.1:0".parse().unwrap()),
            )
            .await
            .unwrap_err();
        assert_eq!(err_pub.code, ErrorCode::InvalidArgument);
        assert!(
            sys_a.remote_manager().snapshot_remote().0.is_empty(),
            "BUG-04: failed foreign publish must not auto-open a listener"
        );

        // 2. `sys_a.publish_named("foreign", actor_b, ...)` MUST fail with
        //    `InvalidArgument`, auto-open 0 listeners, and leave NameTable clean!
        let err_pub_named = sys_a
            .publish_named(
                "foreign",
                actor_b.clone(),
                ListenConfig::tcp("127.0.0.1:0".parse().unwrap()),
            )
            .await
            .unwrap_err();
        assert_eq!(err_pub_named.code, ErrorCode::InvalidArgument);
        assert!(
            sys_a.remote_manager().snapshot_remote().0.is_empty(),
            "BUG-04: failed foreign publish_named must not auto-open a listener"
        );
        assert!(sys_a.lookup::<CalcV1>("foreign").unwrap().is_none());

        // 3. `sys_a.register("foreign_reg", actor_b)` MUST fail with `InvalidArgument`.
        assert_eq!(
            sys_a
                .register("foreign_reg", actor_b.clone())
                .unwrap_err()
                .code,
            ErrorCode::InvalidArgument
        );

        // 4. Legitimately publish `actor_a` on `sys_a` (default + named).
        let ep_a = sys_a
            .publish(
                actor_a.clone(),
                ListenConfig::tcp("127.0.0.1:0".parse().unwrap()),
            )
            .await
            .unwrap();
        sys_a
            .publish_named("local_svc", actor_a.clone(), ep_a)
            .await
            .unwrap();
        let exports_a = sys_a.remote_manager().export_table();
        assert_eq!(exports_a.active_binding_count(actor_a.addr().actor_id), 2);

        // 5. Foreign handle `actor_b` (sharing `actor_a`'s exact `ActorAddr`!)
        //    MUST NOT be able to `unpublish` or `unpublish_at` `actor_a` on `sys_a`!
        assert_eq!(
            sys_a.unpublish(&actor_b).unwrap_err().code,
            ErrorCode::ActorNotExported
        );
        assert_eq!(
            sys_a.unpublish_at(&actor_b, ep_a).unwrap_err().code,
            ErrorCode::ActorNotExported
        );
        assert_eq!(
            exports_a.active_binding_count(actor_a.addr().actor_id),
            2,
            "BUG-04: foreign unpublish/unpublish_at must not affect sys_a's local actor"
        );
        assert!(
            exports_a
                .resolve_inbound_target(actor_a.addr().actor_id, ExportGeneration::INITIAL)
                .is_ok()
        );

        // 6. Serializing `actor_b` on `sys_a` MUST fail instead of resolving
        //    `actor_a`'s export metadata!
        let enc_ctx = crate::codec::EncodeCtx::new(&sys_a);
        assert_eq!(
            enc_ctx.resolve_wire_actor_ref(&actor_b).unwrap_err().code,
            ErrorCode::SerializationFailed
        );
        assert!(enc_ctx.resolve_wire_actor_ref(&actor_a).is_ok());

        // 7. Legitimate owner handle `actor_a` unpublishes cleanly.
        sys_a.unpublish(&actor_a).unwrap();
        assert_eq!(exports_a.active_binding_count(actor_a.addr().actor_id), 0);

        sys_a.shutdown().await.unwrap();
        sys_b.shutdown().await.unwrap();
    }
}
