//! Node connection manager (`RemoteManager`): TCP/TLS listeners (`open`/`close`),
//! phased `connect` / `connect_with_retry`, deterministic bidirectional
//! concurrent connect deduplication (smaller `NodeId` initiator wins),
//! `ConnectionAttemptId` isolation, and `NodeMonitor` dispatch.

use std::collections::HashMap;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

use bytes::Bytes;
use tokio::task::AbortHandle;

use crate::actor::{ActorRef, NodeDown};
use crate::codec::{DecodeCtx, RemoteProtocol, WireActorRef};
use crate::config::{ConnectConfig, ConnectTransport, ListenConfig, ListenTransport, RetryPolicy};
use crate::error::{ActorError, ErrorCode, ExitReason, RequestError, SendError};
use crate::id::{ActorAddr, ActorId, InstanceNonce, NodeId, NodeMonitorId};
use crate::mailbox::ResponseEnvelope;
use crate::remote::connection::{ConnectionClosedFn, ConnectionHandle, InboundFrameFn};
use crate::remote::dns::connect_tcp_endpoint;
use crate::remote::export::{ExportLifecycleEvent, ExportTable};
use crate::remote::frame::{ResponseErrFrame, WireFrame};
use crate::remote::handshake::{
    HandshakeOutcome, LocalHandshakeIdentity, perform_client_handshake, perform_server_handshake,
};
use crate::remote::link_session::LinkSessionTable;
use crate::remote::proxy::{ProtocolEncodeFn, ProxyRegistry, RemoteReplySink, WireResponsePayload};
use crate::remote::registry_serv::{RegistryServ, SystemServiceClient};
use crate::remote::spawn_serv::SpawnServ;
#[cfg(feature = "tls")]
use crate::remote::transport::connect_tcp;
use crate::remote::transport::{TransportStream, bind_tcp_listener, configure_tcp_stream};
use crate::remote::{AdvertisedEndpoint, EndpointAddr, EndpointSpec, TransportKind};
use crate::request::MessageId;
use crate::request::promise::RawReplyRoute;
use crate::runtime::ActorSystem;

/// Maximum global concurrent background lazy-dial tasks (`V02-H05`).
const MAX_CONCURRENT_LAZY_DIALS: usize = 64;

/// Maximum concurrent in-flight inbound TLS/RAF handshakes per open listener (`V02-H13`).
const MAX_CONCURRENT_INBOUND_HANDSHAKES: usize = 256;

/// Reserved internal actor ID (`0 < 3 < FIRST_USER_ID`) used as the local
/// response-routing endpoint for cross-node `ResponsePromise::delegate*` relays.
const DELEGATE_RELAY_ID: ActorId = ActorId::new(3);

/// Number of lock shards backing [`DelegationRelayTable`] (`R2-PERF-01`).
const DELEGATE_RELAY_SHARDS: usize = 16;

/// Dedicated default TTL for orphaned cross-node delegation relays, decoupled
/// from `remote_spawn_tombstone_ttl` (`R2-PERF-01`).
const DEFAULT_DELEGATION_RELAY_TTL: Duration = Duration::from_secs(300);

type DelegateReplyCallback = Box<dyn FnOnce(Result<WireResponsePayload, RequestError>) + Send>;

struct CancelOnDropScheduled(crate::runtime::clock::Scheduled);

impl Drop for CancelOnDropScheduled {
    #[inline]
    fn drop(&mut self) {
        self.0.cancel();
    }
}

struct DelegateRelayEntry {
    expected_peer: NodeId,
    expected_nonce: Option<InstanceNonce>,
    expires_at: Option<Instant>,
    _timer: Option<CancelOnDropScheduled>,
    _quota_permit: crate::request::pending::InternalQuotaPermit,
    callback: DelegateReplyCallback,
}

type DelegateRelayShard = Arc<Mutex<HashMap<MessageId, DelegateRelayEntry>>>;

/// Zero-task, 16-shard O(1) one-shot reply relay table for cross-node
/// `ResponsePromise::delegate*` / `delegate_delayed` targeting remote proxies
/// (`R2-PERF-01`, `R2-BUG-02`).
///
/// Enforces strict `(MessageId, PeerNodeId, InstanceNonce)` verification on
/// every inbound `ResponseOk` / `ResponseErr` frame and automatically fails
/// relays on TTL expiry (`V02-H17`), peer disconnect, lazy-connect failure, or
/// system shutdown.
struct DelegationRelayTable {
    next_id: AtomicU64,
    total_len: Arc<AtomicUsize>,
    shards: [DelegateRelayShard; DELEGATE_RELAY_SHARDS],
}

impl DelegationRelayTable {
    fn new() -> Self {
        Self {
            next_id: AtomicU64::new(1),
            total_len: Arc::new(AtomicUsize::new(0)),
            shards: std::array::from_fn(|_| Arc::new(Mutex::new(HashMap::new()))),
        }
    }

    #[inline]
    fn shard_idx(id: MessageId) -> usize {
        (id.as_raw() as usize) & (DELEGATE_RELAY_SHARDS - 1)
    }

    #[inline]
    fn try_reserve_slot(&self, max_entries: usize) -> bool {
        let mut cur = self.total_len.load(Ordering::Acquire);
        loop {
            if cur >= max_entries {
                return false;
            }
            match self.total_len.compare_exchange_weak(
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

    /// Cold-path full-table expiration sweep invoked ONLY when `total_len`
    /// reaches `max_entries` (`R2-PERF-01`).
    #[cold]
    fn sweep_expired_all(&self, now: Instant) -> Vec<DelegateReplyCallback> {
        let mut expired_cbs = Vec::new();
        for shard in &self.shards {
            let mut map = shard.lock().unwrap_or_else(|p| p.into_inner());
            if map.is_empty() {
                continue;
            }
            let expired_ids: Vec<MessageId> = map
                .iter()
                .filter_map(|(&id, entry)| {
                    entry.expires_at.is_some_and(|exp| now >= exp).then_some(id)
                })
                .collect();
            let removed = expired_ids.len();
            for id in expired_ids {
                if let Some(entry) = map.remove(&id) {
                    expired_cbs.push(entry.callback);
                }
            }
            if removed > 0 {
                self.total_len.fetch_sub(removed, Ordering::AcqRel);
            }
        }
        expired_cbs
    }

    fn register(
        &self,
        sys: &ActorSystem,
        expected_peer: NodeId,
        expected_nonce: Option<InstanceNonce>,
        max_entries: usize,
        ttl: Duration,
        callback: DelegateReplyCallback,
    ) -> Result<MessageId, DelegateReplyCallback> {
        let now = sys.clock().now();
        let expires_at = now.checked_add(ttl);

        if !self.try_reserve_slot(max_entries) {
            let expired_cbs = self.sweep_expired_all(now);
            for cb in expired_cbs {
                cb(Err(RequestError::Timeout));
            }
            if !self.try_reserve_slot(max_entries) {
                return Err(callback);
            }
        }
        let Ok(quota_permit) = sys.pending_quota().try_acquire_internal_permit() else {
            self.total_len.fetch_sub(1, Ordering::AcqRel);
            return Err(callback);
        };

        // Lock-free unique `MessageId` allocation (skipping `0` on u64 wrap).
        let id = loop {
            let raw = self.next_id.fetch_add(1, Ordering::Relaxed);
            if raw != 0 {
                break MessageId::from_raw(raw);
            }
        };
        let shard = &self.shards[Self::shard_idx(id)];

        // Arm the expiration timer BEFORE acquiring the shard mutex so steady-state
        // `register` takes ONE single shard lock (`R2-PERF-01`).
        let (timer_opt, timer_fired) = if let Some(deadline) = expires_at {
            let weak_shard = Arc::downgrade(shard);
            let total_len_cb = Arc::clone(&self.total_len);
            let fired = Arc::new(AtomicBool::new(false));
            let fired_cb = Arc::clone(&fired);
            let scheduled = sys.clock().schedule(
                deadline,
                Box::new(move || {
                    fired_cb.store(true, Ordering::SeqCst);
                    if let Some(shard) = weak_shard.upgrade() {
                        let cb = {
                            let mut map = shard.lock().unwrap_or_else(|p| p.into_inner());
                            let removed = map.remove(&id);
                            if removed.is_some() {
                                total_len_cb.fetch_sub(1, Ordering::AcqRel);
                            }
                            removed.map(|e| e.callback)
                        };
                        if let Some(cb) = cb {
                            cb(Err(RequestError::Timeout));
                        }
                    }
                }),
            );
            (Some(CancelOnDropScheduled(scheduled)), Some(fired))
        } else {
            (None, None)
        };

        let expired_early = {
            let mut map = shard.lock().unwrap_or_else(|p| p.into_inner());
            if timer_fired
                .as_ref()
                .is_some_and(|f| f.load(Ordering::SeqCst))
            {
                self.total_len.fetch_sub(1, Ordering::AcqRel);
                Some(callback)
            } else {
                let replaced = map.insert(
                    id,
                    DelegateRelayEntry {
                        expected_peer,
                        expected_nonce,
                        expires_at,
                        _timer: timer_opt,
                        _quota_permit: quota_permit,
                        callback,
                    },
                );
                if replaced.is_some() {
                    self.total_len.fetch_sub(1, Ordering::AcqRel);
                }
                None
            }
        };

        if let Some(cb) = expired_early {
            cb(Err(RequestError::Timeout));
        }

        Ok(id)
    }

    fn take_if_peer(
        &self,
        id: MessageId,
        peer: NodeId,
        peer_nonce: Option<InstanceNonce>,
    ) -> Option<DelegateReplyCallback> {
        let shard = &self.shards[Self::shard_idx(id)];
        let removed = {
            let mut map = shard.lock().unwrap_or_else(|p| p.into_inner());
            if let Some(entry) = map.get(&id) {
                let nonce_mismatch = entry
                    .expected_nonce
                    .is_some_and(|exp| peer_nonce != Some(exp));
                if entry.expected_peer != peer || nonce_mismatch {
                    log::warn!(
                        "discarded spoofed/stale-incarnation remote delegated response: id={id}, expected=({}, {:?}), got=({peer}, {peer_nonce:?})",
                        entry.expected_peer,
                        entry.expected_nonce
                    );
                    return None;
                }
                let removed = map.remove(&id);
                if removed.is_some() {
                    self.total_len.fetch_sub(1, Ordering::AcqRel);
                }
                removed
            } else {
                None
            }
        };
        removed.map(|e| e.callback)
    }

    fn take_any(&self, id: MessageId) -> Option<DelegateReplyCallback> {
        let shard = &self.shards[Self::shard_idx(id)];
        let removed = {
            let mut map = shard.lock().unwrap_or_else(|p| p.into_inner());
            let removed = map.remove(&id);
            if removed.is_some() {
                self.total_len.fetch_sub(1, Ordering::AcqRel);
            }
            removed
        };
        removed.map(|e| e.callback)
    }

    fn take_for_peer_incarnation(
        &self,
        peer: NodeId,
        old_nonce: Option<InstanceNonce>,
    ) -> Vec<DelegateReplyCallback> {
        let mut callbacks = Vec::new();
        for shard in &self.shards {
            let mut map = shard.lock().unwrap_or_else(|p| p.into_inner());
            if map.is_empty() {
                continue;
            }
            let ids: Vec<MessageId> = map
                .iter()
                .filter_map(|(&id, entry)| {
                    if entry.expected_peer == peer
                        && old_nonce.is_none_or(|n| entry.expected_nonce.is_none_or(|en| en == n))
                    {
                        Some(id)
                    } else {
                        None
                    }
                })
                .collect();
            let removed_count = ids.len();
            for id in ids {
                if let Some(entry) = map.remove(&id) {
                    callbacks.push(entry.callback);
                }
            }
            if removed_count > 0 {
                self.total_len.fetch_sub(removed_count, Ordering::AcqRel);
            }
        }
        callbacks
    }

    fn take_for_peer(&self, peer: NodeId) -> Vec<DelegateReplyCallback> {
        self.take_for_peer_incarnation(peer, None)
    }

    fn dispatch_failed(failed: Vec<DelegateReplyCallback>, error: RequestError) {
        for cb in failed {
            cb(Err(error.clone()));
        }
    }

    fn fail_for_peer(&self, peer: NodeId, error: RequestError) {
        let failed = self.take_for_peer(peer);
        Self::dispatch_failed(failed, error);
    }

    fn fail_all(&self, error: RequestError) {
        let mut removed = Vec::new();
        for shard in &self.shards {
            let mut map = shard.lock().unwrap_or_else(|p| p.into_inner());
            let count = map.len();
            if count > 0 {
                removed.extend(map.drain().map(|(_, e)| e));
                self.total_len.fetch_sub(count, Ordering::AcqRel);
            }
        }
        for entry in removed {
            (entry.callback)(Err(error.clone()));
        }
    }
}

/// Delivery callback for node-down notifications across all 4 endpoint kinds.
pub(crate) type NodeDownDeliveryFn = Box<dyn FnOnce(NodeDown) + Send + 'static>;

struct InFlightHandshakes {
    closed: bool,
    next_id: u64,
    tasks: HashMap<u64, Option<AbortHandle>>,
}

impl InFlightHandshakes {
    fn new() -> Self {
        Self {
            closed: false,
            next_id: 1,
            tasks: HashMap::new(),
        }
    }

    fn abort_all(&mut self) -> Vec<AbortHandle> {
        self.closed = true;
        self.tasks.drain().filter_map(|(_, h)| h).collect()
    }
}

struct ListenerEntry {
    abort: AbortHandle,
    in_flight: Arc<Mutex<InFlightHandshakes>>,
}

impl ListenerEntry {
    fn abort_all(self) {
        self.abort.abort();
        let handles = {
            let mut guard = self.in_flight.lock().unwrap_or_else(|p| p.into_inner());
            guard.abort_all()
        };
        for h in handles {
            h.abort();
        }
    }
}

struct PeerRecord {
    peer_nonce: InstanceNonce,
    /// Initiator-side monotonic `attempt_id` (`attempt_id` if `initiated_by_us`,
    /// else `peer_attempt_id`), used as a symmetric deterministic tie-breaker
    /// for concurrent same-direction connections.
    initiator_attempt_id: u64,
    active: Arc<ConnectionHandle>,
    registered_endpoints: Vec<AdvertisedEndpoint>,
    registered_hosts: Mutex<Vec<CanonicalHostKey>>,
}

enum InstallDecision {
    Accepted(Arc<ConnectionHandle>),
    UseExisting(
        Arc<ConnectionHandle>,
        Option<(TransportStream, crate::remote::frame::FrameDecoder)>,
    ),
}

type HostPeerKey = (Arc<str>, u16, TransportKind);
type HostPeerEntry = (NodeId, AdvertisedEndpoint);

/// Wrapper enabling zero-allocation `(host: &str, port: u16, transport: TransportKind)`
/// lookups in `RemoteManager::host_to_peer` via `Borrow<dyn HostKeyLookup>` (`S3P-15`).
#[derive(Clone, PartialEq, Eq, Hash, Debug)]
struct CanonicalHostKey(HostPeerKey);

trait HostKeyLookup {
    fn parts(&self) -> (&str, u16, TransportKind);
}

impl HostKeyLookup for CanonicalHostKey {
    #[inline]
    fn parts(&self) -> (&str, u16, TransportKind) {
        (self.0.0.as_ref(), self.0.1, self.0.2)
    }
}

struct BorrowedHostKey<'a>(&'a str, u16, TransportKind);

impl HostKeyLookup for BorrowedHostKey<'_> {
    #[inline]
    fn parts(&self) -> (&str, u16, TransportKind) {
        (self.0, self.1, self.2)
    }
}

impl PartialEq for dyn HostKeyLookup + '_ {
    #[inline]
    fn eq(&self, other: &Self) -> bool {
        self.parts() == other.parts()
    }
}

impl Eq for dyn HostKeyLookup + '_ {}

impl std::hash::Hash for dyn HostKeyLookup + '_ {
    #[inline]
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        let (h, p, t) = self.parts();
        h.hash(state);
        p.hash(state);
        t.hash(state);
    }
}

impl<'a> std::borrow::Borrow<dyn HostKeyLookup + 'a> for CanonicalHostKey {
    #[inline]
    fn borrow(&self) -> &(dyn HostKeyLookup + 'a) {
        self
    }
}

#[inline]
fn canonicalize_host(host: &str) -> Arc<str> {
    let trimmed = host.trim_end_matches('.');
    if trimmed.bytes().all(|b| !b.is_ascii_uppercase()) {
        Arc::<str>::from(trimmed)
    } else {
        Arc::<str>::from(trimmed.to_ascii_lowercase())
    }
}

struct RoutedTargetTeardown {
    link_edges: crate::remote::link_session::RemovedPeerLinks,
    proxies: Vec<Arc<crate::remote::proxy::ProxyControlBlock>>,
    relays: Vec<DelegateReplyCallback>,
    service_waiters: Vec<crate::remote::registry_serv::PendingServiceWaiter>,
    monitors: Vec<NodeDownDeliveryFn>,
}

struct PeerReapGuard<'a> {
    reaping_peers: &'a Mutex<HashMap<NodeId, Arc<tokio::sync::Notify>>>,
    peer: NodeId,
    notify: Arc<tokio::sync::Notify>,
}

impl Drop for PeerReapGuard<'_> {
    fn drop(&mut self) {
        let mut map = self.reaping_peers.lock().unwrap_or_else(|p| p.into_inner());
        if map
            .get(&self.peer)
            .is_some_and(|cur| Arc::ptr_eq(cur, &self.notify))
        {
            map.remove(&self.peer);
        }
        drop(map);
        self.notify.notify_waiters();
    }
}

#[cfg(feature = "tls")]
#[derive(Clone)]
struct DefaultTlsClientEntry {
    connector: tokio_rustls::TlsConnector,
    default_sni: Option<String>,
}

/// Peer-indexed `monitor_node` table providing `O(1)` insert/demonitor and
/// `O(K_peer)` disconnect drain without scanning unrelated peers (`WL-P6`).
#[derive(Default)]
struct NodeMonitorIndex {
    by_peer: HashMap<NodeId, HashMap<NodeMonitorId, NodeDownDeliveryFn>>,
    id_to_peer: HashMap<NodeMonitorId, NodeId>,
}

impl NodeMonitorIndex {
    fn insert(&mut self, id: NodeMonitorId, target_node: NodeId, deliver: NodeDownDeliveryFn) {
        if let Some(old_peer) = self.id_to_peer.insert(id, target_node)
            && let Some(bucket) = self.by_peer.get_mut(&old_peer)
        {
            bucket.remove(&id);
            if bucket.is_empty() {
                self.by_peer.remove(&old_peer);
            }
        }
        self.by_peer
            .entry(target_node)
            .or_default()
            .insert(id, deliver);
    }

    fn remove(&mut self, id: NodeMonitorId) {
        if let Some(peer) = self.id_to_peer.remove(&id)
            && let Some(bucket) = self.by_peer.get_mut(&peer)
        {
            bucket.remove(&id);
            if bucket.is_empty() {
                self.by_peer.remove(&peer);
            }
        }
    }

    fn take_for_peer(&mut self, node_id: NodeId) -> Vec<NodeDownDeliveryFn> {
        let Some(bucket) = self.by_peer.remove(&node_id) else {
            return Vec::new();
        };
        let mut out = Vec::with_capacity(bucket.len());
        for (id, cb) in bucket {
            self.id_to_peer.remove(&id);
            out.push(cb);
        }
        out
    }

    fn drain_all(&mut self) -> Vec<(NodeId, NodeDownDeliveryFn)> {
        self.id_to_peer.clear();
        let mut out = Vec::new();
        for (nid, bucket) in self.by_peer.drain() {
            out.reserve(bucket.len());
            for (_, cb) in bucket {
                out.push((nid, cb));
            }
        }
        out
    }
}

/// Manages all remote listeners, peer connections, deduplication state, and
/// `monitor_node(NodeId)` subscriptions for an [`ActorSystem`].
pub(crate) struct RemoteManager {
    next_attempt_id: AtomicU64,
    next_install_seq: AtomicU64,
    listeners: Mutex<HashMap<AdvertisedEndpoint, ListenerEntry>>,
    listener_order: Mutex<Vec<AdvertisedEndpoint>>,
    peers: RwLock<HashMap<NodeId, PeerRecord>>,
    /// Monotonic dial generation for in-flight outbound `Connecting` attempts
    /// targeting a known `NodeId` (used by S25 third-node lazy connect & `monitor_node`).
    connecting_nodes: Mutex<HashMap<NodeId, u64>>,
    /// Active node-down watchers indexed by peer `NodeId` (`WL-P6`).
    node_monitors: Mutex<NodeMonitorIndex>,
    /// Maps known remote `AdvertisedEndpoint`s to connected peer `NodeId`s for
    /// connection reuse on `RemoteTarget::Advertised`.
    endpoint_to_peer: Mutex<HashMap<AdvertisedEndpoint, NodeId>>,
    /// Maps known remote DNS `(host, port, transport)` targets to their
    /// connected `(NodeId, resolved AdvertisedEndpoint)` for zero-alloc O(1) reuse (`S3P-15`).
    host_to_peer: Mutex<HashMap<CanonicalHostKey, HostPeerEntry>>,
    /// Per-peer async barrier serializing Phase-2 old-incarnation reaping against
    /// concurrent reconnects (`R3-BUG-01`).
    reaping_peers: Mutex<HashMap<NodeId, Arc<tokio::sync::Notify>>>,
    /// Opt-In explicit static multi-hop routing table (`target_node -> next_hop_peer`, `S59`).
    static_routes: RwLock<HashMap<NodeId, NodeId>>,
    /// Local exported actors table (`publish`, `publish_named`, 3-granularity `unpublish`).
    export_table: Arc<ExportTable>,
    /// Remote actor proxy registry (deduplicated by `ActorAddr`, zero resurrection).
    proxy_registry: ProxyRegistry,
    /// Connection-level weak symmetric remote Link session table.
    link_sessions: LinkSessionTable,
    /// Outbound waiter table for reserved system services (`RegistryServ`, `SpawnServ`).
    service_client: SystemServiceClient,
    /// Built-in reserved system service `SpawnServ (ActorId = 2)` + `FactoryRegistry`.
    spawn_serv: SpawnServ,
    /// Cross-node `ResponsePromise::delegate*` one-shot reply relay table.
    delegate_relays: DelegationRelayTable,
    /// Bounds total concurrent background third-node lazy dial tasks (`V02-H05`).
    lazy_dial_sem: Arc<tokio::sync::Semaphore>,
    /// Cached verified TLS client connector + optional explicit SNI override
    /// used for third-node lazy direct connects to `TransportKind::Tls`
    /// endpoints (populated on explicit TLS `connect` or `set_default_tls_client_config`).
    #[cfg(feature = "tls")]
    default_tls_connector: Mutex<Option<DefaultTlsClientEntry>>,
    /// Pluggable inbound frame handler extended in S26 (`SpawnServ`).
    inbound_handler: Mutex<Option<InboundFrameFn>>,
}

impl RemoteManager {
    pub(crate) fn new(local_node: NodeId, local_nonce: InstanceNonce) -> Arc<Self> {
        let export_table = ExportTable::new(local_node);
        let mgr = Arc::new(Self {
            next_attempt_id: AtomicU64::new(1),
            next_install_seq: AtomicU64::new(1),
            listeners: Mutex::new(HashMap::new()),
            listener_order: Mutex::new(Vec::new()),
            peers: RwLock::new(HashMap::new()),
            connecting_nodes: Mutex::new(HashMap::new()),
            node_monitors: Mutex::new(NodeMonitorIndex::default()),
            endpoint_to_peer: Mutex::new(HashMap::new()),
            host_to_peer: Mutex::new(HashMap::new()),
            reaping_peers: Mutex::new(HashMap::new()),
            static_routes: RwLock::new(HashMap::new()),
            export_table: Arc::clone(&export_table),
            proxy_registry: ProxyRegistry::new(),
            link_sessions: LinkSessionTable::new(),
            service_client: SystemServiceClient::with_nonce(local_nonce),
            spawn_serv: SpawnServ::new(),
            delegate_relays: DelegationRelayTable::new(),
            lazy_dial_sem: Arc::new(tokio::sync::Semaphore::new(MAX_CONCURRENT_LAZY_DIALS)),
            #[cfg(feature = "tls")]
            default_tls_connector: Mutex::new(None),
            inbound_handler: Mutex::new(None),
        });

        let weak_mgr = Arc::downgrade(&mgr);
        export_table.set_lifecycle_notifier(Arc::new(move |event| {
            let Some(m) = weak_mgr.upgrade() else {
                return;
            };
            match event {
                ExportLifecycleEvent::Unpublished {
                    source,
                    invalidated_gen,
                    watchers,
                } => {
                    let linked_peers = m.link_sessions.on_local_actor_unpublished(source);
                    if !linked_peers.is_empty() {
                        let unpub_reason =
                            ExitReason::Failed(ActorError::new(ErrorCode::ActorUnpublished));
                        for (peer, target_actor) in linked_peers {
                            let _ = m.send_control_frame_to_peer_or_route(
                                local_node,
                                peer,
                                &WireFrame::LinkExited {
                                    source_actor: source,
                                    target_actor,
                                    reason: unpub_reason.clone(),
                                },
                            );
                        }
                    }
                    let frame = WireFrame::ActorUnpublished {
                        source,
                        export_gen: invalidated_gen,
                    };
                    for peer in watchers {
                        let _ = m.send_control_frame_to_peer_or_route(local_node, peer, &frame);
                    }
                }
                ExportLifecycleEvent::Terminated {
                    source,
                    export_gen,
                    reason,
                    watchers,
                } => {
                    let frame = WireFrame::ProxyDown {
                        source,
                        export_gen,
                        reason,
                    };
                    for peer in watchers {
                        let _ = m.send_control_frame_to_peer_or_route(local_node, peer, &frame);
                    }
                }
            }
        }));

        mgr
    }

    #[inline]
    pub(crate) fn export_table(&self) -> &Arc<ExportTable> {
        &self.export_table
    }

    #[inline]
    pub(crate) fn proxy_registry(&self) -> &ProxyRegistry {
        &self.proxy_registry
    }

    #[inline]
    pub(crate) fn link_sessions(&self) -> &LinkSessionTable {
        &self.link_sessions
    }

    #[inline]
    pub(crate) fn spawn_serv(&self) -> &SpawnServ {
        &self.spawn_serv
    }

    /// Returns `true` if `ep` is currently an open listener on this node.
    pub(crate) fn has_open_listener(&self, ep: AdvertisedEndpoint) -> bool {
        self.listeners
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .contains_key(&ep)
    }

    /// Resolves `ep` against open listeners, matching either an exact endpoint
    /// or a wildcard unspecified listener (`0.0.0.0` / `[::]`) on the same
    /// transport and port (consistent with `ExportTable::lookup_default`).
    pub(crate) fn resolve_open_listener(
        &self,
        ep: AdvertisedEndpoint,
    ) -> Option<AdvertisedEndpoint> {
        let listeners = self.listeners.lock().unwrap_or_else(|p| p.into_inner());
        if listeners.contains_key(&ep) {
            return Some(ep);
        }
        listeners.keys().copied().find(|bound| {
            bound.transport == ep.transport
                && bound.addr.port() == ep.addr.port()
                && bound.addr.ip().is_unspecified()
        })
    }

    /// Sends a control frame to `peer`, retrying once if the fetched connection
    /// just entered write retirement (`retire_writes`) during same-incarnation
    /// connection deduplication/supersession (`R2-BUG-02`).
    pub(crate) fn send_control_frame_to_peer(
        &self,
        peer: NodeId,
        frame: &WireFrame,
    ) -> Result<(), SendError> {
        let Some(conn) = self.get_connection(peer) else {
            return Err(SendError::ProxyUnreachable);
        };
        match conn.send_control_frame(frame) {
            Ok(()) => Ok(()),
            Err(SendError::ProxyUnreachable) if conn.is_writes_retired() => {
                if let Some(next) = self.get_connection_for_nonce(peer, conn.peer_nonce())
                    && next.attempt_id() != conn.attempt_id()
                {
                    return next.send_control_frame(frame);
                }
                Err(SendError::ProxyUnreachable)
            }
            Err(other) => Err(other),
        }
    }

    /// Sends a control frame strictly to the peer incarnation matching
    /// `(peer, expected_nonce)`, never crossing onto a restarted peer (`R2-BUG-02`).
    pub(crate) fn send_control_frame_to_peer_nonce(
        &self,
        peer: NodeId,
        expected_nonce: InstanceNonce,
        frame: &WireFrame,
    ) -> Result<(), SendError> {
        let Some(conn) = self.get_connection_for_nonce(peer, expected_nonce) else {
            return Err(SendError::ProxyUnreachable);
        };
        match conn.send_control_frame(frame) {
            Ok(()) => Ok(()),
            Err(SendError::ProxyUnreachable) if conn.is_writes_retired() => {
                if let Some(next) = self.get_connection_for_nonce(peer, expected_nonce)
                    && next.attempt_id() != conn.attempt_id()
                {
                    return next.send_control_frame(frame);
                }
                Err(SendError::ProxyUnreachable)
            }
            Err(other) => Err(other),
        }
    }

    /// Sends a pre-encoded control/response [`OutboundFrame`] to `peer`,
    /// retrying once without cloning on same-incarnation write retirement.
    pub(crate) fn send_control_outbound_to_peer(
        &self,
        peer: NodeId,
        frame: crate::remote::connection::OutboundFrame,
    ) -> Result<(), SendError> {
        let Some(conn) = self.get_connection(peer) else {
            return Err(SendError::ProxyUnreachable);
        };
        match conn.send_control_outbound_or_return(frame) {
            Ok(()) => Ok(()),
            Err((SendError::ProxyUnreachable, returned)) if conn.is_writes_retired() => {
                if let Some(next) = self.get_connection_for_nonce(peer, conn.peer_nonce())
                    && next.attempt_id() != conn.attempt_id()
                {
                    return next
                        .send_control_outbound_or_return(returned)
                        .map_err(|(e, _)| e);
                }
                Err(SendError::ProxyUnreachable)
            }
            Err((other, _)) => Err(other),
        }
    }

    /// Sends a pre-encoded control/response [`OutboundFrame`] strictly to
    /// `(peer, expected_nonce)`, never crossing onto a restarted incarnation.
    pub(crate) fn send_control_outbound_to_peer_nonce(
        &self,
        peer: NodeId,
        expected_nonce: InstanceNonce,
        frame: crate::remote::connection::OutboundFrame,
    ) -> Result<(), SendError> {
        let Some(conn) = self.get_connection_for_nonce(peer, expected_nonce) else {
            return Err(SendError::ProxyUnreachable);
        };
        match conn.send_control_outbound_or_return(frame) {
            Ok(()) => Ok(()),
            Err((SendError::ProxyUnreachable, returned)) if conn.is_writes_retired() => {
                if let Some(next) = self.get_connection_for_nonce(peer, expected_nonce)
                    && next.attempt_id() != conn.attempt_id()
                {
                    return next
                        .send_control_outbound_or_return(returned)
                        .map_err(|(e, _)| e);
                }
                Err(SendError::ProxyUnreachable)
            }
            Err((other, _)) => Err(other),
        }
    }

    /// Sends pre-encoded control/response bytes to `peer`, retrying once without
    /// cloning if the fetched connection just entered same-incarnation write retirement.
    #[allow(dead_code)]
    pub(crate) fn send_control_bytes_to_peer(
        &self,
        peer: NodeId,
        bytes: Bytes,
    ) -> Result<(), SendError> {
        self.send_control_outbound_to_peer(
            peer,
            crate::remote::connection::OutboundFrame::Contiguous(bytes),
        )
    }

    /// Sends pre-encoded control/response bytes strictly to `(peer, expected_nonce)`,
    /// never crossing onto a restarted peer incarnation (`R2-BUG-02`).
    #[allow(dead_code)]
    pub(crate) fn send_control_bytes_to_peer_nonce(
        &self,
        peer: NodeId,
        expected_nonce: InstanceNonce,
        bytes: Bytes,
    ) -> Result<(), SendError> {
        self.send_control_outbound_to_peer_nonce(
            peer,
            expected_nonce,
            crate::remote::connection::OutboundFrame::Contiguous(bytes),
        )
    }

    // ── Multi-Hop Indirect Routing (`FrameKind::ReservedRouted (0xFF)`, `S59`) ───

    /// Installs or updates an explicit static next-hop route (`target_node -> next_hop_peer`).
    pub(crate) fn add_route(
        &self,
        sys: &ActorSystem,
        target_node: NodeId,
        next_hop_peer: NodeId,
    ) -> Result<(), ActorError> {
        if sys.is_shutting_down() {
            return Err(ActorError::new(ErrorCode::ActorSystemShutdown));
        }
        if !sys.config().allow_indirect_routing {
            return Err(ActorError::with_message(
                ErrorCode::InvalidArgument,
                "ActorSystemConfig::allow_indirect_routing must be enabled to call add_route",
            ));
        }
        if target_node == NodeId::INVALID || next_hop_peer == NodeId::INVALID {
            return Err(ActorError::with_message(
                ErrorCode::InvalidArgument,
                "add_route target_node and next_hop_peer must not be NodeId::INVALID",
            ));
        }
        if target_node == sys.node_id() || next_hop_peer == sys.node_id() {
            return Err(ActorError::with_message(
                ErrorCode::InvalidArgument,
                "add_route cannot route to or via the local NodeId",
            ));
        }
        if target_node == next_hop_peer {
            return Err(ActorError::with_message(
                ErrorCode::InvalidArgument,
                "add_route target_node and next_hop_peer must be distinct nodes",
            ));
        }
        // `R4-BUG-05`: Follow canonical lock order `peers -> static_routes`.
        // If `add_route` re-points `target_node` to an offline `next_hop_peer`
        // while no direct connection to `target_node` exists, immediately tear
        // down any in-flight routed proxies/links/monitors/requests so they are
        // never orphaned when the previous relay later disconnects.
        let (prev_conn, unreachable_snap) = {
            let peers = self.peers.write().unwrap_or_else(|p| p.into_inner());
            let old_hop = self
                .static_routes
                .write()
                .unwrap_or_else(|p| p.into_inner())
                .insert(target_node, next_hop_peer);
            let prev_c = old_hop
                .filter(|&prev_nh| prev_nh != next_hop_peer)
                .and_then(|prev_nh| peers.get(&prev_nh).map(|rec| Arc::clone(&rec.active)));
            let snap = if old_hop.is_some()
                && !peers.contains_key(&target_node)
                && !peers.contains_key(&next_hop_peer)
            {
                Some(self.snapshot_routed_target_locked(target_node))
            } else {
                None
            };
            (prev_c, snap)
        };
        if let Some(prev_c) = prev_conn {
            prev_c.write_space_slot().notify_released(usize::MAX);
        }
        if let Some(snap) = unreachable_snap {
            Self::dispatch_routed_target_unreachable(Some(sys), target_node, snap);
        }
        Ok(())
    }

    /// Removes an explicit static route for `target_node`, returning `true` if
    /// an entry existed, and atomically failing any routed proxies/requests/monitors
    /// to `target_node` when no direct connection exists (strict canonical lock
    /// order `peers -> static_routes`).
    pub(crate) fn remove_route(&self, sys: &ActorSystem, target_node: NodeId) -> bool {
        let (removed, snapshot) = {
            let peers = self.peers.write().unwrap_or_else(|p| p.into_inner());
            let removed = self
                .static_routes
                .write()
                .unwrap_or_else(|p| p.into_inner())
                .remove(&target_node)
                .is_some();
            let snap = if removed && !peers.contains_key(&target_node) {
                Some(self.snapshot_routed_target_locked(target_node))
            } else {
                None
            };
            (removed, snap)
        };
        if let Some(snap) = snapshot {
            Self::dispatch_routed_target_unreachable(Some(sys), target_node, snap);
        }
        removed
    }

    /// Returns the configured static `next_hop_peer` for `target_node`, if any.
    #[inline]
    pub(crate) fn next_hop_for(&self, target_node: NodeId) -> Option<NodeId> {
        self.static_routes
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .get(&target_node)
            .copied()
    }

    /// Resolves the live next-hop [`ConnectionHandle`] for routing to `target_node`
    /// when `allow_indirect_routing` is enabled.
    #[inline]
    pub(crate) fn get_routed_next_hop_connection(
        &self,
        sys: &ActorSystem,
        target_node: NodeId,
    ) -> Option<Arc<ConnectionHandle>> {
        if !sys.config().allow_indirect_routing {
            return None;
        }
        if let Some(direct) = self.get_connection(target_node)
            && !direct.is_closed()
        {
            return Some(direct);
        }
        let next_hop = self.next_hop_for(target_node)?;
        self.get_connection(next_hop).filter(|c| !c.is_closed())
    }

    fn snapshot_routed_target_locked(&self, target_node: NodeId) -> RoutedTargetTeardown {
        let link_edges = self.link_sessions.take_for_peer(target_node);
        let proxies = self.proxy_registry.take_for_peer(target_node);
        let relays = self
            .delegate_relays
            .take_for_peer_incarnation(target_node, None);
        self.export_table.remove_all_watchers_for_peer(target_node);
        let service_waiters = self
            .service_client
            .take_all_for_peer_incarnation(target_node, None);
        let monitors = self.take_node_monitors_for_peer(target_node);
        RoutedTargetTeardown {
            link_edges,
            proxies,
            relays,
            service_waiters,
            monitors,
        }
    }

    fn dispatch_routed_target_unreachable(
        sys: Option<&ActorSystem>,
        target_node: NodeId,
        teardown: RoutedTargetTeardown,
    ) {
        let err = ActorError::with_message(
            ErrorCode::NoRouteToReceivingNode,
            format!("no route to indirect target node {target_node}"),
        );
        if let Some(s) = sys {
            s.endpoint_dir().fail_requests_for_peer_incarnation(
                target_node,
                None,
                RequestError::NoRouteToReceivingNode,
            );
        }
        LinkSessionTable::dispatch_peer_disconnected(teardown.link_edges);
        ProxyRegistry::dispatch_route_unreachable(teardown.proxies);
        DelegationRelayTable::dispatch_failed(
            teardown.relays,
            RequestError::NoRouteToReceivingNode,
        );
        SystemServiceClient::dispatch_failed_waiters(teardown.service_waiters, err.clone());
        Self::dispatch_node_down(teardown.monitors, target_node, err);
    }

    /// Sends a control/response frame strictly via `FrameKind::ReservedRouted (0xFF)`
    /// over the configured next-hop relay without hijacking any direct peer
    /// connection (`R08`).
    pub(crate) fn send_routed_control_frame_only(
        &self,
        sys: &ActorSystem,
        peer: NodeId,
        frame: &WireFrame,
    ) -> Result<(), SendError> {
        if !sys.config().allow_indirect_routing {
            return Err(SendError::NoRouteToReceivingNode);
        }
        let Some(relay_conn) = self.get_routed_next_hop_connection(sys, peer) else {
            return Err(SendError::NoRouteToReceivingNode);
        };
        let mut inner_buf = bytes::BytesMut::with_capacity(96);
        let mut enc = crate::codec::EncodeCtx::new(sys);
        frame
            .encode_into(&mut inner_buf, &mut enc)
            .map_err(|_| SendError::ProxyUnreachable)?;
        let (_, _, outer_hdr, body_slice) = WireFrame::split_encoded_for_routed(
            sys.node_id(),
            peer,
            sys.config().max_route_hops,
            inner_buf.freeze(),
            sys.config().max_frame_size,
        )
        .map_err(|_| SendError::ProxyUnreachable)?;
        relay_conn
            .send_control_outbound_or_return(crate::remote::connection::OutboundFrame::Routed {
                header: outer_hdr,
                payload: body_slice,
            })
            .map_err(|(e, _)| e)
    }

    /// Sends a `SpawnServ` control/response frame to `(peer, expected_nonce)`.
    ///
    /// When `expected_nonce` is `Some(nonce)`, delivers over a direct link ONLY
    /// if it matches that exact peer incarnation `nonce`; if no direct link for
    /// that incarnation exists and `allow_routed_fallback` is true (original
    /// request arrived via `ReservedRouted`), routes back strictly via the
    /// static relay path (`R08`).
    pub(crate) fn send_control_frame_for_spawn(
        &self,
        sys: &ActorSystem,
        peer: NodeId,
        expected_nonce: Option<InstanceNonce>,
        allow_routed_fallback: bool,
        frame: &WireFrame,
    ) -> Result<(), SendError> {
        if let Some(nonce) = expected_nonce {
            if self
                .send_control_frame_to_peer_nonce(peer, nonce, frame)
                .is_ok()
            {
                return Ok(());
            }
            if allow_routed_fallback {
                return self.send_routed_control_frame_only(sys, peer, frame);
            }
            return Err(SendError::ProxyUnreachable);
        }
        self.send_control_frame_or_routed(sys, peer, None, frame)
    }

    /// Sends a control/response frame either directly to `(peer, expected_nonce)`
    /// or wrapped in `FrameKind::ReservedRouted (0xFF)` when `expected_nonce` is `None` (`S59`).
    pub(crate) fn send_control_frame_or_routed(
        &self,
        sys: &ActorSystem,
        peer: NodeId,
        expected_nonce: Option<InstanceNonce>,
        frame: &WireFrame,
    ) -> Result<(), SendError> {
        if let Some(nonce) = expected_nonce {
            return self.send_control_frame_to_peer_nonce(peer, nonce, frame);
        }
        if self.send_control_frame_to_peer(peer, frame).is_ok() {
            return Ok(());
        }
        self.send_routed_control_frame_only(sys, peer, frame)
    }

    /// System-free fallback used by `ExportTable` lifecycle hooks to deliver
    /// `ProxyDown` / `ActorUnpublished` / `LinkExited` to either direct or
    /// statically routed watchers (`S59`).
    fn send_control_frame_to_peer_or_route(
        &self,
        local_node: NodeId,
        peer: NodeId,
        frame: &WireFrame,
    ) -> Result<(), SendError> {
        if self.send_control_frame_to_peer(peer, frame).is_ok() {
            return Ok(());
        }
        let Some(next_hop) = self.next_hop_for(peer) else {
            return Err(SendError::NoRouteToReceivingNode);
        };
        let Some(relay_conn) = self.get_connection(next_hop) else {
            return Err(SendError::NoRouteToReceivingNode);
        };
        let mut inner_buf = bytes::BytesMut::with_capacity(96);
        // Use connection's own system handle for max_frame_size + hops!
        let sys = relay_conn.system();
        if !sys.config().allow_indirect_routing {
            return Err(SendError::NoRouteToReceivingNode);
        }
        let mut enc = crate::codec::EncodeCtx::new(sys);
        frame
            .encode_into(&mut inner_buf, &mut enc)
            .map_err(|_| SendError::ProxyUnreachable)?;
        let (_, _, outer_hdr, body_slice) = WireFrame::split_encoded_for_routed(
            local_node,
            peer,
            sys.config().max_route_hops,
            inner_buf.freeze(),
            sys.config().max_frame_size,
        )
        .map_err(|_| SendError::ProxyUnreachable)?;
        relay_conn
            .send_control_outbound_or_return(crate::remote::connection::OutboundFrame::Routed {
                header: outer_hdr,
                payload: body_slice,
            })
            .map_err(|(e, _)| e)
    }

    /// Wraps an already-encoded control/response wire frame into `ReservedRouted (0xFF)`
    /// zero-copy (`OutboundFrame::Routed`) and enqueues it onto the next-hop
    /// control fast lane (`S59` + `R4-PERF-02`).
    pub(crate) fn send_routed_encoded_frame(
        &self,
        sys: &ActorSystem,
        target_node: NodeId,
        encoded_inner: Bytes,
    ) -> Result<(), SendError> {
        // If a direct connection to `target_node` exists, send the unwrapped
        // inner frame directly with zero `Bytes::copy_from_slice` (`R4-PERF-02`).
        if let Some(direct_conn) = self.get_connection(target_node)
            && !direct_conn.is_closed()
        {
            return match direct_conn.send_control_bytes_or_return(encoded_inner) {
                Ok(()) => Ok(()),
                Err((SendError::ProxyUnreachable, returned)) if direct_conn.is_writes_retired() => {
                    if let Some(next) = self.get_connection_for_nonce(
                        direct_conn.peer_node_id(),
                        direct_conn.peer_nonce(),
                    ) && next.attempt_id() != direct_conn.attempt_id()
                    {
                        return next.send_control_bytes(returned);
                    }
                    Err(SendError::ProxyUnreachable)
                }
                Err((other, _)) => Err(other),
            };
        }
        let Some(relay_conn) = self.get_routed_next_hop_connection(sys, target_node) else {
            return Err(SendError::NoRouteToReceivingNode);
        };
        let (_, _, outer_hdr, body_slice) = WireFrame::split_encoded_for_routed(
            sys.node_id(),
            target_node,
            sys.config().max_route_hops,
            encoded_inner,
            sys.config().max_frame_size,
        )
        .map_err(|(e, _)| {
            if e.code == ErrorCode::FrameTooLarge {
                SendError::WriteQueueFull
            } else {
                SendError::ProxyUnreachable
            }
        })?;
        let outbound = crate::remote::connection::OutboundFrame::Routed {
            header: outer_hdr,
            payload: body_slice,
        };
        match relay_conn.send_control_outbound_or_return(outbound) {
            Ok(()) => Ok(()),
            Err((SendError::ProxyUnreachable, returned)) if relay_conn.is_writes_retired() => {
                if let Some(next) = self
                    .get_connection_for_nonce(relay_conn.peer_node_id(), relay_conn.peer_nonce())
                    && next.attempt_id() != relay_conn.attempt_id()
                {
                    return next
                        .send_control_outbound_or_return(returned)
                        .map_err(|(e, _)| e);
                }
                Err(SendError::ProxyUnreachable)
            }
            Err((other, _)) => Err(other),
        }
    }

    /// Wraps an already-encoded business `OneWay` or `Request` frame in
    /// zero-copy `OutboundFrame::Routed` (`S59` + `R4-PERF-02`) and enqueues it
    /// onto the next-hop bounded business write queue, returning the original
    /// `inner_bytes` on failure so backpressured callers can retry cleanly.
    pub(crate) fn try_send_routed_business_bytes_or_return(
        &self,
        sys: &ActorSystem,
        target_node: NodeId,
        inner_bytes: Bytes,
        priority: crate::mailbox::Priority,
    ) -> Result<(), (SendError, Bytes)> {
        // Send unwrapped when a direct connection to `target_node` is live!
        if let Some(direct_conn) = self.get_connection(target_node)
            && !direct_conn.is_closed()
        {
            return match direct_conn.try_send_business_bytes_or_return(inner_bytes, priority) {
                Ok(()) => Ok(()),
                Err((SendError::ProxyUnreachable, returned)) if direct_conn.is_writes_retired() => {
                    if let Some(next) = self.get_connection_for_nonce(
                        direct_conn.peer_node_id(),
                        direct_conn.peer_nonce(),
                    ) && next.attempt_id() != direct_conn.attempt_id()
                        && !next.is_writes_retired()
                    {
                        return next.try_send_business_bytes_or_return(returned, priority);
                    }
                    Err((SendError::ProxyUnreachable, returned))
                }
                Err(other) => Err(other),
            };
        }
        let Some(relay_conn) = self.get_routed_next_hop_connection(sys, target_node) else {
            return Err((SendError::NoRouteToReceivingNode, inner_bytes));
        };
        let (_, _, outer_hdr, body_slice) = match WireFrame::split_encoded_for_routed(
            sys.node_id(),
            target_node,
            sys.config().max_route_hops,
            inner_bytes.clone(),
            sys.config().max_frame_size,
        ) {
            Ok(parts) => parts,
            Err((e, _)) => {
                let err = if e.code == ErrorCode::FrameTooLarge {
                    SendError::WriteQueueFull
                } else {
                    SendError::ProxyUnreachable
                };
                return Err((err, inner_bytes));
            }
        };
        let outbound = crate::remote::connection::OutboundFrame::Routed {
            header: outer_hdr,
            payload: body_slice,
        };
        match relay_conn.try_send_business_frame_or_return(outbound, priority) {
            Ok(()) => Ok(()),
            Err((SendError::ProxyUnreachable, returned_routed))
                if relay_conn.is_writes_retired() =>
            {
                if let Some(next) = self
                    .get_connection_for_nonce(relay_conn.peer_node_id(), relay_conn.peer_nonce())
                    && next.attempt_id() != relay_conn.attempt_id()
                    && !next.is_writes_retired()
                {
                    return next
                        .try_send_business_frame_or_return(returned_routed, priority)
                        .map_err(|(e, _)| (e, inner_bytes));
                }
                Err((SendError::ProxyUnreachable, inner_bytes))
            }
            Err((err, _)) => Err((err, inner_bytes)),
        }
    }

    /// Inserts a DNS `(host, port, transport) -> (peer, endpoint)` mapping ONLY
    /// while `peer` is still live under `peers.read()` (strictly following
    /// canonical lock order `peers -> host_to_peer` so `on_connection_closed`
    /// can never race and leave a stale cache entry behind).
    fn record_host_to_peer_if_connected(
        &self,
        host: &str,
        port: u16,
        transport: TransportKind,
        peer_node_id: NodeId,
        connected_ep: AdvertisedEndpoint,
    ) {
        let peers = self.peers.read().unwrap_or_else(|p| p.into_inner());
        if let Some(rec) = peers.get(&peer_node_id)
            && !rec.active.is_closed()
        {
            let key = CanonicalHostKey((canonicalize_host(host), port, transport));
            self.host_to_peer
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .insert(key.clone(), (peer_node_id, connected_ep));
            let mut rh = rec
                .registered_hosts
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            if !rh.contains(&key) {
                rh.push(key);
            }
        }
    }

    #[cfg(feature = "tls")]
    pub(crate) fn set_default_tls_client_config(
        &self,
        cfg: &crate::config::TlsClientConfig,
    ) -> Result<(), ActorError> {
        let connector = crate::remote::tls::build_tls_connector(cfg)?;
        let default_sni = cfg.server_name.clone();
        *self
            .default_tls_connector
            .lock()
            .unwrap_or_else(|p| p.into_inner()) = Some(DefaultTlsClientEntry {
            connector,
            default_sni,
        });
        Ok(())
    }

    /// Synchronously resolves a decoded remote [`WireActorRef`] into either:
    /// - A `Ready` proxy when a live connection to `wire.addr.node_id` already exists; or
    /// - A non-blocking `Connecting` proxy + coalesced background direct dial
    ///   (NEVER blocking the connection Reader loop!) with strict post-handshake
    ///   `NodeId == wire.addr.node_id` verification (SPEC §13 / Q75).
    pub(crate) fn resolve_or_lazy_connect_proxy<P: crate::protocol::Protocol>(
        self: &Arc<Self>,
        sys: &ActorSystem,
        wire: WireActorRef,
        encode_fn: ProtocolEncodeFn<P>,
    ) -> Result<ActorRef<P>, ActorError> {
        if let Some(conn) = self.get_connection(wire.addr.node_id) {
            return self
                .proxy_registry
                .get_or_create_ready_proxy(sys, wire, conn, encode_fn);
        }
        if sys.config().allow_indirect_routing
            && self
                .get_routed_next_hop_connection(sys, wire.addr.node_id)
                .is_some()
        {
            return self
                .proxy_registry
                .get_or_create_routed_proxy(sys, wire, encode_fn);
        }

        let expected_node_id = wire.addr.node_id;
        let wire_endpoint = wire.endpoint;
        let advertised_host = wire.advertised_host.clone();

        let (actor_ref, is_connecting) = self
            .proxy_registry
            .get_or_create_connecting_proxy(sys, wire, encode_fn)?;

        if is_connecting {
            self.spawn_coalesced_lazy_dial(sys, expected_node_id, wire_endpoint, advertised_host);
        }

        Ok(actor_ref)
    }

    fn spawn_coalesced_lazy_dial(
        self: &Arc<Self>,
        sys: &ActorSystem,
        expected_node_id: NodeId,
        endpoint: AdvertisedEndpoint,
        advertised_host: Option<(Arc<str>, u16)>,
    ) {
        if sys.is_shutting_down() {
            self.fail_lazy_dial(
                sys,
                expected_node_id,
                ActorError::new(ErrorCode::ActorSystemShutdown),
            );
            return;
        }

        // Coalesce concurrent third-node dials to the same `expected_node_id`
        // into a single background connection attempt tagged with a unique `dial_gen`.
        let my_dial_gen = {
            let peers = self.peers.read().unwrap_or_else(|p| p.into_inner());
            if let Some(rec) = peers.get(&expected_node_id) {
                let conn = Arc::clone(&rec.active);
                drop(peers);
                self.proxy_registry
                    .promote_connecting_for_peer(expected_node_id, conn);
                return;
            }
            let mut connecting = self
                .connecting_nodes
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            if connecting.contains_key(&expected_node_id) {
                // Already dialing this target node in background!
                return;
            }
            let gen_id = self.allocate_attempt_id();
            connecting.insert(expected_node_id, gen_id);
            gen_id
        };

        let mgr = Arc::clone(self);
        let sys_bg = sys.internal_view();
        sys.handle().spawn(async move {
            let dial_permit = tokio::time::timeout(
                sys_bg.config().tcp_connect_timeout,
                Arc::clone(&mgr.lazy_dial_sem).acquire_owned(),
            )
            .await;
            let outcome = match dial_permit {
                Ok(Ok(_permit)) => {
                    mgr.perform_lazy_dial_verified(
                        &sys_bg,
                        expected_node_id,
                        endpoint,
                        advertised_host,
                    )
                    .await
                }
                Ok(Err(_)) => Err(ActorError::new(ErrorCode::ActorSystemShutdown)),
                Err(_) => Err(ActorError::with_message(
                    ErrorCode::ConnectionTimeout,
                    format!(
                        "lazy dial concurrency limit ({MAX_CONCURRENT_LAZY_DIALS}) saturated for {expected_node_id}"
                    ),
                )),
            };

            match outcome {
                Ok(conn) => {
                    // Atomically remove our `connecting_nodes` marker under `peers`
                    // and check if the newly installed connection ALREADY closed
                    // in the race window between `install_verified_connection` and
                    // now; if so, drain any `node_monitors` registered during that
                    // window so they never miss `NodeDown`!
                    let missed_monitors: Vec<NodeDownDeliveryFn> = {
                        let peers = mgr.peers.read().unwrap_or_else(|p| p.into_inner());
                        let mut connecting = mgr
                            .connecting_nodes
                            .lock()
                            .unwrap_or_else(|p| p.into_inner());
                        if connecting.get(&expected_node_id) == Some(&my_dial_gen) {
                            connecting.remove(&expected_node_id);
                        }
                        if !peers.contains_key(&expected_node_id)
                            && !connecting.contains_key(&expected_node_id)
                        {
                            mgr.take_node_monitors_for_peer(expected_node_id)
                        } else {
                            Vec::new()
                        }
                    };
                    mgr.proxy_registry
                        .promote_connecting_for_peer(expected_node_id, conn);
                    if !missed_monitors.is_empty() {
                        Self::dispatch_node_down(
                            missed_monitors,
                            expected_node_id,
                            ActorError::new(ErrorCode::NoRouteToReceivingNode),
                        );
                    }
                }
                Err(err) => {
                    // Atomically check whether an inbound connection raced and won;
                    // otherwise snapshot ONLY the proxies, links, relays, and
                    // node monitors belonging to this failed dial generation and
                    // clear `connecting_nodes` in the same critical section.
                    // `fail_requests_for_peer` and all callbacks run STRICTLY
                    // OUTSIDE `peers` + `connecting_nodes` locks (`V02-H09`).
                    let raced_conn: Option<Arc<ConnectionHandle>>;
                    let mut affected_proxies = Vec::new();
                    let mut affected_links =
                        crate::remote::link_session::RemovedPeerLinks::default();
                    let mut affected_relays = Vec::new();
                    let mut affected_monitors: Vec<NodeDownDeliveryFn> = Vec::new();
                    let mut should_fail = false;

                    {
                        let peers = mgr.peers.read().unwrap_or_else(|p| p.into_inner());
                        let mut connecting = mgr
                            .connecting_nodes
                            .lock()
                            .unwrap_or_else(|p| p.into_inner());
                        if let Some(rec) = peers.get(&expected_node_id) {
                            raced_conn = Some(Arc::clone(&rec.active));
                            if connecting.get(&expected_node_id) == Some(&my_dial_gen) {
                                connecting.remove(&expected_node_id);
                            }
                        } else {
                            raced_conn = None;
                            if connecting.get(&expected_node_id) == Some(&my_dial_gen) {
                                should_fail = true;
                                affected_proxies = mgr
                                    .proxy_registry
                                    .snapshot_connecting_for_peer(expected_node_id);
                                affected_links = mgr.link_sessions.take_for_peer(expected_node_id);
                                affected_relays =
                                    mgr.delegate_relays.take_for_peer(expected_node_id);
                                affected_monitors =
                                    mgr.take_node_monitors_for_peer(expected_node_id);
                                connecting.remove(&expected_node_id);
                            }
                        }
                    }

                    if let Some(existing_conn) = raced_conn {
                        mgr.proxy_registry
                            .promote_connecting_for_peer(expected_node_id, existing_conn);
                    } else if should_fail {
                        let (route_err, req_err, exit_reason) =
                            if err.code == ErrorCode::ActorSystemShutdown {
                                (
                                    ActorError::new(ErrorCode::ActorSystemShutdown),
                                    RequestError::SystemShutdown,
                                    ExitReason::UserShutdown,
                                )
                            } else {
                                let re = ActorError::with_message(
                                    ErrorCode::NoRouteToReceivingNode,
                                    format!("lazy connect to {expected_node_id} failed: {err}"),
                                );
                                (
                                    re.clone(),
                                    RequestError::NoRouteToReceivingNode,
                                    ExitReason::Failed(re),
                                )
                            };
                        sys_bg
                            .endpoint_dir()
                            .fail_requests_for_peer(expected_node_id, req_err.clone());
                        LinkSessionTable::dispatch_peer_disconnected(affected_links);
                        for pcb in affected_proxies {
                            pcb.terminate(exit_reason.clone());
                        }
                        DelegationRelayTable::dispatch_failed(affected_relays, req_err);
                        Self::dispatch_node_down(affected_monitors, expected_node_id, route_err);
                    }
                }
            }
        });
    }

    async fn perform_lazy_dial_verified(
        self: &Arc<Self>,
        sys: &ActorSystem,
        expected_node_id: NodeId,
        endpoint: AdvertisedEndpoint,
        advertised_host: Option<(Arc<str>, u16)>,
    ) -> Result<Arc<ConnectionHandle>, ActorError> {
        let tcp_timeout = sys.config().tcp_connect_timeout;
        let raf_timeout = sys.config().raf_handshake_timeout;
        let dial_target = match &advertised_host {
            Some((host, port)) => EndpointAddr::Host {
                host: Arc::clone(host),
                port: *port,
            },
            None => {
                // Reject unroutable wildcard / zero-port endpoints (`V02-H10`).
                if endpoint.addr.ip().is_unspecified() || endpoint.addr.port() == 0 {
                    return Err(ActorError::with_message(
                        ErrorCode::NoRouteToReceivingNode,
                        format!("refusing lazy dial to unroutable endpoint {endpoint}"),
                    ));
                }
                EndpointAddr::Socket(endpoint.addr)
            }
        };
        let (tcp, connected_addr) = connect_tcp_endpoint(&dial_target, tcp_timeout).await?;
        let connected_ep = AdvertisedEndpoint {
            addr: connected_addr,
            transport: endpoint.transport,
        };

        let mut stream = match endpoint.transport {
            TransportKind::Tcp => TransportStream::Plain(tcp),
            TransportKind::Tls => {
                #[cfg(feature = "tls")]
                {
                    let DefaultTlsClientEntry {
                        connector,
                        default_sni,
                    } = self
                        .default_tls_connector
                        .lock()
                        .unwrap_or_else(|p| p.into_inner())
                        .clone()
                        .ok_or_else(|| {
                            ActorError::with_message(
                                ErrorCode::NoRouteToReceivingNode,
                                format!(
                                    "no TLS client config available for third-node lazy connect to {dial_target}"
                                ),
                            )
                        })?;
                    // Prefer the target's advertised DNS hostname (FLAG_HOST_ADDR),
                    // falling back to default TLS SNI override, then concrete IP SAN.
                    let server_name = crate::remote::tls::resolve_server_name(
                        advertised_host
                            .as_ref()
                            .map(|(h, _)| h.as_ref())
                            .or(default_sni.as_deref()),
                        None,
                        connected_addr.ip(),
                    )?;
                    crate::remote::tls::connect_tls(
                        &connector,
                        tcp,
                        server_name,
                        sys.config().tls_handshake_timeout,
                    )
                    .await?
                }
                #[cfg(not(feature = "tls"))]
                {
                    return Err(ActorError::with_message(
                        ErrorCode::NoRouteToReceivingNode,
                        format!("TLS feature disabled; cannot lazy-connect to {dial_target}"),
                    ));
                }
            }
        };

        let attempt_id = self.allocate_attempt_id();
        let local_id = LocalHandshakeIdentity {
            application_id: sys.application_id(),
            node_id: sys.node_id(),
            instance_nonce: sys.instance_nonce(),
            attempt_id,
            advertised_endpoint: self.primary_routable_advertised_endpoint(),
        };

        let outcome = perform_client_handshake(&mut stream, local_id, sys, raf_timeout).await?;
        match outcome {
            HandshakeOutcome::SelfConnect => Err(ActorError::with_message(
                ErrorCode::NoRouteToReceivingNode,
                format!(
                    "third-node endpoint {dial_target} resolved to local node instead of {expected_node_id}"
                ),
            )),
            HandshakeOutcome::Peer(verified) => {
                // SPEC §13 CRITICAL GUARD: prevent misrouting messages to a restarted
                // process reusing the same IP:port with a different NodeId!
                if verified.peer_node_id != expected_node_id {
                    return Err(ActorError::with_message(
                        ErrorCode::NoRouteToReceivingNode,
                        format!(
                            "endpoint {dial_target} responded with NodeId {} != expected {expected_node_id} (peer restarted)",
                            verified.peer_node_id
                        ),
                    ));
                }

                let mut endpoints = Vec::with_capacity(3);
                endpoints.push(endpoint);
                if connected_ep != endpoint {
                    endpoints.push(connected_ep);
                }
                if let Some(peer_ep) = verified.peer_advertised {
                    endpoints.push(peer_ep);
                }
                let conn = self
                    .install_verified_connection(
                        sys,
                        verified.peer_node_id,
                        verified.peer_nonce,
                        attempt_id,
                        verified.peer_attempt_id,
                        true,
                        stream,
                        verified.decoder,
                        &endpoints,
                    )
                    .await?;
                if let Some((host, port)) = advertised_host {
                    self.record_host_to_peer_if_connected(
                        &host,
                        port,
                        endpoint.transport,
                        verified.peer_node_id,
                        connected_ep,
                    );
                }

                Ok(conn)
            }
        }
    }

    fn fail_lazy_dial(&self, sys: &ActorSystem, expected_node_id: NodeId, err: ActorError) {
        // Preserve `ActorSystemShutdown` instead of downgrading to generic
        // `NoRouteToReceivingNode` (`V02-L19`).
        let (node_err, req_err, exit_reason) = if err.code == ErrorCode::ActorSystemShutdown {
            (err, RequestError::SystemShutdown, ExitReason::UserShutdown)
        } else {
            let route_err = ActorError::with_message(
                ErrorCode::NoRouteToReceivingNode,
                format!("lazy connect to {expected_node_id} failed: {err}"),
            );
            (
                route_err.clone(),
                RequestError::NoRouteToReceivingNode,
                ExitReason::Failed(route_err),
            )
        };
        self.proxy_registry
            .fail_connecting_for_peer(expected_node_id, exit_reason);
        self.delegate_relays
            .fail_for_peer(expected_node_id, req_err.clone());
        sys.endpoint_dir()
            .fail_requests_for_peer(expected_node_id, req_err);
        self.link_sessions.on_peer_disconnected(expected_node_id);
        self.notify_node_down(expected_node_id, node_err);
    }

    #[inline]
    pub(crate) const fn delegate_relay_id(&self) -> ActorId {
        DELEGATE_RELAY_ID
    }

    pub(crate) fn register_delegate_relay(
        &self,
        sys: &ActorSystem,
        expected_peer: NodeId,
        expected_nonce: Option<InstanceNonce>,
        callback: impl FnOnce(Result<WireResponsePayload, RequestError>) + Send + 'static,
    ) -> Result<MessageId, DelegateReplyCallback> {
        if sys.is_fully_shutdown() {
            return Err(Box::new(callback));
        }
        let max_entries = sys.config().max_system_pending_requests.max(1);
        self.delegate_relays.register(
            sys,
            expected_peer,
            expected_nonce,
            max_entries,
            DEFAULT_DELEGATION_RELAY_TTL,
            Box::new(callback),
        )
    }

    pub(crate) fn cancel_delegate_relay(&self, id: MessageId) -> Option<DelegateReplyCallback> {
        self.delegate_relays.take_any(id)
    }

    pub(crate) fn fail_delegate_relay_one(&self, id: MessageId, error: RequestError) {
        if let Some(cb) = self.delegate_relays.take_any(id) {
            cb(Err(error));
        }
    }

    /// Connects to an `AdvertisedEndpoint` (`Tcp` or `Tls`), reusing an existing
    /// connection when present and falling back to the cached default verified
    /// TLS client connector (`set_default_tls_client_config` / prior TLS connect)
    /// for unconnected `TransportKind::Tls` endpoints.
    pub(crate) async fn connect_to_advertised(
        self: &Arc<Self>,
        sys: &ActorSystem,
        ep: AdvertisedEndpoint,
    ) -> Result<NodeId, ActorError> {
        if sys.is_shutting_down() {
            return Err(ActorError::new(ErrorCode::ActorSystemShutdown));
        }
        if let Some(existing) = self.peer_for_endpoint(ep) {
            return Ok(existing);
        }
        match ep.transport {
            TransportKind::Tcp => sys.connect(ConnectConfig::tcp(ep.addr)).await,
            TransportKind::Tls => {
                #[cfg(feature = "tls")]
                {
                    let DefaultTlsClientEntry {
                        connector,
                        default_sni,
                    } = self
                        .default_tls_connector
                        .lock()
                        .unwrap_or_else(|p| p.into_inner())
                        .clone()
                        .ok_or_else(|| {
                            ActorError::with_message(
                                ErrorCode::InvalidArgument,
                                format!(
                                    "not yet connected to TLS endpoint {ep}; pass ConnectConfig::tls(...), call connect(), or configure set_default_tls_client_config() first"
                                ),
                            )
                        })?;
                    let tcp = connect_tcp(ep.addr, sys.config().tcp_connect_timeout).await?;
                    let server_name = crate::remote::tls::resolve_server_name(
                        default_sni.as_deref(),
                        None,
                        ep.addr.ip(),
                    )?;
                    let mut stream = crate::remote::tls::connect_tls(
                        &connector,
                        tcp,
                        server_name,
                        sys.config().tls_handshake_timeout,
                    )
                    .await?;
                    let attempt_id = self.allocate_attempt_id();
                    let local_id = LocalHandshakeIdentity {
                        application_id: sys.application_id(),
                        node_id: sys.node_id(),
                        instance_nonce: sys.instance_nonce(),
                        attempt_id,
                        advertised_endpoint: self.primary_routable_advertised_endpoint(),
                    };
                    let outcome = perform_client_handshake(
                        &mut stream,
                        local_id,
                        sys,
                        sys.config().raf_handshake_timeout,
                    )
                    .await?;
                    match outcome {
                        HandshakeOutcome::SelfConnect => Ok(sys.node_id()),
                        HandshakeOutcome::Peer(verified) => {
                            let mut endpoints = Vec::with_capacity(2);
                            endpoints.push(ep);
                            if let Some(peer_ep) = verified.peer_advertised {
                                endpoints.push(peer_ep);
                            }
                            let _ = self
                                .install_verified_connection(
                                    sys,
                                    verified.peer_node_id,
                                    verified.peer_nonce,
                                    attempt_id,
                                    verified.peer_attempt_id,
                                    true,
                                    stream,
                                    verified.decoder,
                                    &endpoints,
                                )
                                .await?;
                            Ok(verified.peer_node_id)
                        }
                    }
                }
                #[cfg(not(feature = "tls"))]
                {
                    Err(ActorError::with_message(
                        ErrorCode::InvalidArgument,
                        format!("TLS feature disabled; cannot connect to TLS endpoint {ep}"),
                    ))
                }
            }
        }
    }

    /// Connects to a DNS hostname + port (`RemoteTarget::Host`), reusing an
    /// existing connection when available or performing Happy-Eyeballs DNS connect.
    pub(crate) async fn connect_to_host(
        self: &Arc<Self>,
        sys: &ActorSystem,
        host: Arc<str>,
        port: u16,
        transport: TransportKind,
    ) -> Result<(NodeId, AdvertisedEndpoint), ActorError> {
        if sys.is_shutting_down() {
            return Err(ActorError::new(ErrorCode::ActorSystemShutdown));
        }
        if let Some(cached) = self.peer_for_host(&host, port, transport) {
            return Ok(cached);
        }
        match transport {
            TransportKind::Tcp => {
                let cfg = ConnectConfig::tcp_host(host, port);
                self.connect_resolved(sys, &cfg).await
            }
            TransportKind::Tls => {
                #[cfg(feature = "tls")]
                {
                    let DefaultTlsClientEntry {
                        connector,
                        default_sni,
                    } = self
                        .default_tls_connector
                        .lock()
                        .unwrap_or_else(|p| p.into_inner())
                        .clone()
                        .ok_or_else(|| {
                            ActorError::with_message(
                                ErrorCode::InvalidArgument,
                                format!(
                                    "not yet connected to TLS host {host}:{port}; pass ConnectConfig::tls_host(...), call connect(), or configure set_default_tls_client_config() first"
                                ),
                            )
                        })?;
                    let target = EndpointAddr::Host {
                        host: Arc::clone(&host),
                        port,
                    };
                    let (tcp, connected_addr) =
                        connect_tcp_endpoint(&target, sys.config().tcp_connect_timeout).await?;
                    let connected_ep = AdvertisedEndpoint::tls(connected_addr);
                    // Target DNS hostname ALWAYS takes precedence over any
                    // fallback `default_sni` from `set_default_tls_client_config`.
                    let server_name = crate::remote::tls::resolve_server_name(
                        Some(host.as_ref()),
                        default_sni.as_deref(),
                        connected_addr.ip(),
                    )?;
                    let mut stream = crate::remote::tls::connect_tls(
                        &connector,
                        tcp,
                        server_name,
                        sys.config().tls_handshake_timeout,
                    )
                    .await?;
                    let attempt_id = self.allocate_attempt_id();
                    let local_id = LocalHandshakeIdentity {
                        application_id: sys.application_id(),
                        node_id: sys.node_id(),
                        instance_nonce: sys.instance_nonce(),
                        attempt_id,
                        advertised_endpoint: self.primary_routable_advertised_endpoint(),
                    };
                    let outcome = perform_client_handshake(
                        &mut stream,
                        local_id,
                        sys,
                        sys.config().raf_handshake_timeout,
                    )
                    .await?;
                    match outcome {
                        HandshakeOutcome::SelfConnect => Ok((sys.node_id(), connected_ep)),
                        HandshakeOutcome::Peer(verified) => {
                            let mut endpoints = Vec::with_capacity(2);
                            endpoints.push(connected_ep);
                            if let Some(peer_ep) = verified.peer_advertised {
                                endpoints.push(peer_ep);
                            }
                            let _ = self
                                .install_verified_connection(
                                    sys,
                                    verified.peer_node_id,
                                    verified.peer_nonce,
                                    attempt_id,
                                    verified.peer_attempt_id,
                                    true,
                                    stream,
                                    verified.decoder,
                                    &endpoints,
                                )
                                .await?;
                            self.record_host_to_peer_if_connected(
                                &host,
                                port,
                                TransportKind::Tls,
                                verified.peer_node_id,
                                connected_ep,
                            );
                            Ok((verified.peer_node_id, connected_ep))
                        }
                    }
                }
                #[cfg(not(feature = "tls"))]
                {
                    Err(ActorError::with_message(
                        ErrorCode::InvalidArgument,
                        format!("TLS feature disabled; cannot connect to TLS host {host}:{port}"),
                    ))
                }
            }
        }
    }

    /// Captures a read-only point-in-time snapshot of remote listeners,
    /// active peer connections, exported actor count, and active remote proxy
    /// count under separate short non-blocking locks (`< 5µs`).
    pub(crate) fn snapshot_remote(
        &self,
    ) -> (
        Vec<AdvertisedEndpoint>,
        Vec<crate::runtime::PeerSnapshot>,
        usize,
        usize,
    ) {
        let open_listeners = self
            .listener_order
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone();
        let connected_peers = {
            let peers = self.peers.read().unwrap_or_else(|p| p.into_inner());
            peers
                .iter()
                .map(|(&peer_node_id, rec)| crate::runtime::PeerSnapshot {
                    peer_node_id,
                    transport: rec.active.transport(),
                    queued_outbound_frames: rec.active.queued_business_frames(),
                    queued_outbound_bytes: rec.active.queued_business_bytes(),
                })
                .collect()
        };
        let exported_actors = self.export_table.exported_actor_count();
        let active_remote_proxies = self.proxy_registry.active_proxy_count();
        (
            open_listeners,
            connected_peers,
            exported_actors,
            active_remote_proxies,
        )
    }

    #[inline]
    pub(crate) fn system_service_client(&self) -> &SystemServiceClient {
        &self.service_client
    }

    /// Zero-heap-allocation DNS `(host, port, transport)` peer cache lookup (`S3P-15`).
    #[inline]
    pub(crate) fn peer_for_host(
        &self,
        host: &str,
        port: u16,
        transport: TransportKind,
    ) -> Option<(NodeId, AdvertisedEndpoint)> {
        let trimmed = host.trim_end_matches('.');
        let mut stack_buf = [0u8; 256];
        let heap_lower: String;
        let lookup_host: &str = if trimmed.bytes().all(|b| !b.is_ascii_uppercase()) {
            trimmed
        } else if trimmed.len() <= stack_buf.len() {
            for (dst, src) in stack_buf[..trimmed.len()].iter_mut().zip(trimmed.bytes()) {
                *dst = src.to_ascii_lowercase();
            }
            std::str::from_utf8(&stack_buf[..trimmed.len()]).unwrap_or(trimmed)
        } else {
            heap_lower = trimmed.to_ascii_lowercase();
            heap_lower.as_str()
        };

        let borrowed = BorrowedHostKey(lookup_host, port, transport);
        let lookup_ref: &dyn HostKeyLookup = &borrowed;
        let (nid, ep) = self
            .host_to_peer
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .get(lookup_ref)
            .copied()?;
        if self.get_connection(nid).is_some_and(|c| !c.is_closed()) {
            Some((nid, ep))
        } else {
            None
        }
    }

    #[inline]
    pub(crate) fn peer_for_endpoint(&self, ep: AdvertisedEndpoint) -> Option<NodeId> {
        let nid = self
            .endpoint_to_peer
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .get(&ep)
            .copied()?;
        if self.get_connection(nid).is_some_and(|c| !c.is_closed()) {
            Some(nid)
        } else {
            None
        }
    }

    /// Resolves a verified [`WireActorRef`] into an [`ActorRef<P>`].
    ///
    /// - If `wire.addr.node_id == sys.node_id()`: returns the live local handle
    ///   (or a stopped local handle if already exited/unpublished).
    /// - If remote and a `Ready` connection exists: creates or reuses the
    ///   canonical proxy in [`ProxyRegistry`] (sending `ProxyWatch` once).
    pub(crate) fn resolve_wire_actor_ref<P: RemoteProtocol>(
        &self,
        sys: &ActorSystem,
        wire: WireActorRef,
    ) -> Result<ActorRef<P>, ActorError> {
        if wire.protocol_id != P::PROTOCOL_ID {
            return Err(ActorError::new(ErrorCode::ProtocolMismatch));
        }
        if wire.addr.node_id == sys.node_id() {
            if self.export_table.verify_local_export_ref(&wire)
                && let Some(live) = sys.find::<P>(wire.addr)
            {
                return Ok(live);
            }
            return Ok(ActorRef::stopped_local(wire.addr, ExitReason::Unknown, sys));
        }
        if let Some(conn) = self.get_connection(wire.addr.node_id) {
            return self.proxy_registry.get_or_create_ready_proxy(
                sys,
                wire,
                conn,
                P::encode_variant,
            );
        }
        if sys.config().allow_indirect_routing
            && self
                .get_routed_next_hop_connection(sys, wire.addr.node_id)
                .is_some()
        {
            return self
                .proxy_registry
                .get_or_create_routed_proxy(sys, wire, P::encode_variant);
        }
        Err(ActorError::with_message(
            ErrorCode::NoRouteToReceivingNode,
            format!(
                "no active connection or static route to node {}",
                wire.addr.node_id
            ),
        ))
    }

    #[inline]
    fn allocate_attempt_id(&self) -> u64 {
        self.next_attempt_id.fetch_add(1, Ordering::Relaxed)
    }

    /// Returns the primary advertised listening endpoint (first bound listener),
    /// or `None` if this node is outbound-only.
    pub(crate) fn primary_advertised_endpoint(&self) -> Option<AdvertisedEndpoint> {
        self.listener_order
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .first()
            .copied()
    }

    /// Returns the first non-wildcard (`!ip.is_unspecified() && port != 0`)
    /// open listening endpoint suitable for advertising in `HandshakeFrame`
    /// (`V02-H10`), preventing `0.0.0.0`/`[::]` from polluting peer routing tables.
    pub(crate) fn primary_routable_advertised_endpoint(&self) -> Option<AdvertisedEndpoint> {
        self.listener_order
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .iter()
            .copied()
            .find(|ep| !ep.addr.ip().is_unspecified() && ep.addr.port() != 0)
    }

    /// Installs an inbound frame dispatcher (used by S22–S26).
    #[allow(dead_code)]
    pub(crate) fn set_inbound_handler(&self, handler: InboundFrameFn) {
        *self
            .inbound_handler
            .lock()
            .unwrap_or_else(|p| p.into_inner()) = Some(handler);
    }

    /// Returns `true` iff `(peer, peer_nonce)` currently matches the active
    /// installed peer incarnation in `self.peers` (`R3-BUG-02`), preventing
    /// stale control frames drained from a superseded socket of incarnation `N1`
    /// from mutating or terminating incarnation `N2` state!
    #[inline]
    fn is_active_peer_incarnation(&self, peer: NodeId, peer_nonce: InstanceNonce) -> bool {
        self.peers
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .get(&peer)
            .is_some_and(|rec| rec.peer_nonce == peer_nonce)
    }

    /// Strict inbound frame split-routing (SPEC §14.1 & §20.4):
    /// - `OneWay` / `Request`: queries `ExportTable` ONLY (enforcing `ExportGeneration`
    ///   and `(ProtocolId, ProtocolVersion, CodecId)` — private local actors are
    ///   NEVER reachable!).
    /// - `ResponseOk` / `ResponseErr`: routes through weak `EndpointDirectory`
    ///   (covering private `EventActor`/`BlockingActor`/`AsyncClient`/`ScopedActor`),
    ///   enforcing `(MessageId, PeerNodeId)` verification against in-flight `PendingTable`!
    /// - `ProxyWatch` / `ProxyUnwatch` / `ProxyDown` / `ActorUnpublished`: drives
    ///   merged proxy lifecycle in exact stream order behind prior business frames!
    #[inline]
    fn dispatch_inbound(
        &self,
        sys: &ActorSystem,
        conn_opt: Option<&Arc<ConnectionHandle>>,
        peer: NodeId,
        peer_nonce: InstanceNonce,
        attempt_id: u64,
        frame: WireFrame,
    ) {
        self.dispatch_inbound_inner(sys, conn_opt, peer, Some(peer_nonce), attempt_id, frame);
    }

    fn dispatch_inbound_inner(
        &self,
        sys: &ActorSystem,
        conn_opt: Option<&Arc<ConnectionHandle>>,
        peer: NodeId,
        peer_nonce: Option<InstanceNonce>,
        attempt_id: u64,
        frame: WireFrame,
    ) {
        if conn_opt.is_some_and(|conn| conn.offloads_cancelled()) {
            return;
        }
        // Control operations need the live peer check. Business frames
        // use the export table and replies validate their pending slot.
        // Avoid taking the peer table read lock for every such frame.
        let is_live_peer_source = || match peer_nonce {
            Some(nonce) => self.is_active_peer_incarnation(peer, nonce),
            None => sys.config().allow_indirect_routing,
        };

        match frame {
            WireFrame::Routed(routed) => {
                self.handle_inbound_routed(sys, conn_opt, peer, peer_nonce, attempt_id, routed);
            }
            WireFrame::OneWay(f) if f.dest_actor == ActorId::SPAWN_SERV => {
                if !is_live_peer_source() {
                    return;
                }
                self.spawn_serv
                    .handle_inbound_one_way(sys, peer, peer_nonce, f);
            }
            WireFrame::OneWay(f) => {
                let target = match self
                    .export_table
                    .resolve_inbound_target(f.dest_actor, f.export_gen)
                {
                    Ok(t) => t,
                    Err(err) => {
                        log::trace!(
                            "dropped inbound OneWay from {peer} to {} (gen={}): {err}",
                            f.dest_actor,
                            f.export_gen
                        );
                        return;
                    }
                };
                if target.protocol_id() != f.protocol_id
                    || !target.accepts_protocol_version(f.protocol_version)
                    || target.codec_id() != f.codec_id
                {
                    log::warn!(
                        "dropped inbound OneWay from {peer} to {}: protocol mismatch (got ver={}, accepted={}..={})",
                        f.dest_actor,
                        f.protocol_version,
                        target.min_compatible_version(),
                        target.protocol_version(),
                    );
                    return;
                }
                let validated_broadcaster = f.broadcaster.filter(|b| {
                    let ok = b.node_id == peer
                        && b.actor_id != ActorId::INVALID
                        && !b.actor_id.is_reserved_system();
                    if !ok {
                        log::warn!(
                            "clamped forged inbound OneWay broadcaster {b} from peer {peer}"
                        );
                    }
                    ok
                });
                let effective_source_node = match f.source_node {
                    None => Some(peer),
                    Some(sn)
                        if sn == NodeId::INVALID
                            || sn == sys.node_id()
                            || (validated_broadcaster.is_none() && sn != peer) =>
                    {
                        // Never synthesize a bogus `(peer, foreign_actor_id)` address
                        // when `source_node` fails validation (including Node A -> remote
                        // BroadcastActor on Node B -> subscriber on Node A); clear sender
                        // to `None` while preserving `validated_broadcaster` (`G5`).
                        log::warn!(
                            "clamped inbound OneWay source_node {sn} from peer {peer}; clearing sender"
                        );
                        None
                    }
                    Some(sn) => Some(sn),
                };
                let sender = effective_source_node.and_then(|node| {
                    f.source_actor
                        .filter(|aid| *aid != ActorId::INVALID && !aid.is_reserved_system())
                        .map(|aid| ActorAddr::new(node, aid))
                });
                if let Err(err) = target.dispatch_one_way(
                    sys,
                    conn_opt.map(Arc::as_ref),
                    sender,
                    validated_broadcaster,
                    f.priority,
                    f.protocol_version,
                    f.variant_id,
                    f.payload,
                ) {
                    log::trace!(
                        "inbound OneWay from {peer} to {} not delivered: {err}",
                        f.dest_actor
                    );
                }
            }
            WireFrame::Request(req) if req.dest_actor == ActorId::REGISTRY_SERV => {
                RegistryServ::handle_inbound_request(sys, peer, peer_nonce, req);
            }
            WireFrame::Request(req) if req.dest_actor == ActorId::SPAWN_SERV => {
                if !is_live_peer_source() {
                    return;
                }
                self.spawn_serv
                    .handle_inbound_request(sys, peer, peer_nonce, req);
            }
            WireFrame::Request(req) => {
                let bounce_err = |err: RequestError| {
                    if conn_opt.is_some_and(|conn| conn.offloads_cancelled()) {
                        return;
                    }
                    if let Some(dest_actor) = req.source_actor {
                        let _ = self.send_control_frame_or_routed(
                            sys,
                            peer,
                            peer_nonce,
                            &WireFrame::ResponseErr(ResponseErrFrame {
                                source_actor: Some(req.dest_actor),
                                dest_actor,
                                message_id: req.message_id,
                                priority: req.priority,
                                error: err,
                            }),
                        );
                    }
                };

                let target = match self
                    .export_table
                    .resolve_inbound_target(req.dest_actor, req.export_gen)
                {
                    Ok(t) => t,
                    Err(err) => {
                        let req_err = match err.code {
                            ErrorCode::ActorUnpublished => RequestError::ActorUnpublished,
                            _ => RequestError::Failed(err),
                        };
                        bounce_err(req_err);
                        return;
                    }
                };
                if target.protocol_id() != req.protocol_id
                    || !target.accepts_protocol_version(req.protocol_version)
                    || target.codec_id() != req.codec_id
                {
                    bounce_err(RequestError::Failed(ActorError::new(
                        ErrorCode::ProtocolMismatch,
                    )));
                    return;
                }

                let sender = req
                    .source_actor
                    .filter(|aid| *aid != ActorId::INVALID && !aid.is_reserved_system())
                    .map(|aid| ActorAddr::new(peer, aid));
                let conn_hint = if peer_nonce.is_some() {
                    conn_opt.map(Arc::downgrade).unwrap_or_default()
                } else {
                    std::sync::Weak::new()
                };
                let reply_route = RawReplyRoute::new(RemoteReplySink::new(
                    sys.internal_view(),
                    peer,
                    peer_nonce,
                    conn_hint,
                    req.dest_actor,
                    req.source_actor,
                    req.message_id,
                    req.priority,
                    req.variant_id,
                    target.reply_encoder(),
                    target.reply_planner(),
                ));
                if let Err(req_err) = target.dispatch_request(
                    sys,
                    conn_opt.map(Arc::as_ref),
                    sender,
                    req.message_id,
                    req.priority,
                    req.protocol_version,
                    req.variant_id,
                    req.payload,
                    reply_route,
                ) {
                    bounce_err(req_err);
                }
            }
            WireFrame::ResponseOk(resp)
                if resp.dest_actor == ActorId::REGISTRY_SERV
                    || resp.dest_actor == ActorId::SPAWN_SERV =>
            {
                self.service_client.complete_ok(
                    peer,
                    peer_nonce,
                    resp.dest_actor,
                    resp.message_id,
                    resp.payload,
                );
            }
            WireFrame::ResponseOk(resp) if resp.dest_actor == DELEGATE_RELAY_ID => {
                if let Some(cb) =
                    self.delegate_relays
                        .take_if_peer(resp.message_id, peer, peer_nonce)
                {
                    cb(Ok(WireResponsePayload {
                        bytes: resp.payload,
                        system: sys.internal_view(),
                    }));
                }
            }
            WireFrame::ResponseOk(resp) => {
                let mut env = ResponseEnvelope::new(
                    resp.message_id,
                    Some(ActorAddr::new(
                        peer,
                        resp.source_actor.unwrap_or(ActorId::new(0)),
                    )),
                    resp.priority,
                    Ok(Box::new(WireResponsePayload {
                        bytes: resp.payload,
                        system: sys.internal_view(),
                    })),
                );
                if let Some(nonce) = peer_nonce {
                    env = env.with_source_nonce(nonce);
                }
                let _ = sys.endpoint_dir().deliver_response(resp.dest_actor, env);
            }
            WireFrame::ResponseErr(resp)
                if resp.dest_actor == ActorId::REGISTRY_SERV
                    || resp.dest_actor == ActorId::SPAWN_SERV =>
            {
                self.service_client.complete_err(
                    peer,
                    peer_nonce,
                    resp.dest_actor,
                    resp.message_id,
                    resp.error,
                );
            }
            WireFrame::ResponseErr(resp) if resp.dest_actor == DELEGATE_RELAY_ID => {
                if let Some(cb) =
                    self.delegate_relays
                        .take_if_peer(resp.message_id, peer, peer_nonce)
                {
                    cb(Err(resp.error));
                }
            }
            WireFrame::ResponseErr(resp) => {
                let mut env = ResponseEnvelope::new(
                    resp.message_id,
                    Some(ActorAddr::new(
                        peer,
                        resp.source_actor.unwrap_or(ActorId::new(0)),
                    )),
                    resp.priority,
                    Err(resp.error),
                );
                if let Some(nonce) = peer_nonce {
                    env = env.with_source_nonce(nonce);
                }
                let _ = sys.endpoint_dir().deliver_response(resp.dest_actor, env);
            }
            WireFrame::ProxyWatch { target, export_gen } => {
                if !is_live_peer_source() {
                    return;
                }
                if let Err(err_code) = self
                    .export_table
                    .add_proxy_watcher(target, export_gen, peer)
                {
                    let reply = match err_code {
                        ErrorCode::ActorUnpublished => WireFrame::ActorUnpublished {
                            source: target,
                            export_gen,
                        },
                        _ => WireFrame::ProxyDown {
                            source: target,
                            export_gen,
                            reason: ExitReason::Unknown,
                        },
                    };
                    let _ = self.send_control_frame_or_routed(sys, peer, peer_nonce, &reply);
                }
            }
            WireFrame::ProxyUnwatch { target, export_gen } => {
                if !is_live_peer_source() {
                    return;
                }
                self.export_table
                    .remove_proxy_watcher(target, export_gen, peer);
            }
            WireFrame::ProxyDown {
                source,
                export_gen,
                reason,
            } => {
                if !is_live_peer_source() {
                    return;
                }
                self.proxy_registry.on_proxy_down(
                    ActorAddr::new(peer, source),
                    peer_nonce,
                    export_gen,
                    reason,
                );
            }
            WireFrame::ActorUnpublished { source, export_gen } => {
                if !is_live_peer_source() {
                    return;
                }
                self.proxy_registry.on_actor_unpublished(
                    ActorAddr::new(peer, source),
                    peer_nonce,
                    export_gen,
                );
            }
            WireFrame::LinkEstablish {
                local_actor,
                target_exported,
                export_gen,
            } => {
                if !is_live_peer_source() {
                    return;
                }
                self.link_sessions.handle_inbound_establish(
                    sys,
                    peer,
                    local_actor,
                    target_exported,
                    export_gen,
                );
            }
            WireFrame::LinkRemove {
                local_actor,
                target_exported,
                revoke_both,
            } => {
                if !is_live_peer_source() {
                    return;
                }
                self.link_sessions.handle_inbound_remove(
                    sys,
                    peer,
                    local_actor,
                    target_exported,
                    revoke_both,
                );
            }
            WireFrame::LinkExited {
                source_actor,
                target_actor,
                reason,
            } => {
                if !is_live_peer_source() {
                    return;
                }
                self.link_sessions
                    .handle_inbound_exited(peer, source_actor, target_actor, reason);
            }
            WireFrame::KillActor {
                target_exported,
                export_gen,
            } => {
                if !is_live_peer_source() {
                    return;
                }
                if let Ok(target) = self
                    .export_table
                    .resolve_inbound_target(target_exported, export_gen)
                {
                    target.kill();
                } else {
                    log::trace!(
                        "ignored remote KillActor from {peer} for {target_exported} (gen={export_gen})"
                    );
                }
            }
            WireFrame::CancelSpawn { spawn_id } => {
                if !is_live_peer_source() {
                    return;
                }
                self.spawn_serv
                    .handle_cancel_spawn(sys, peer, peer_nonce, spawn_id);
            }
            other => {
                let _ = attempt_id;
                let handler = self
                    .inbound_handler
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .clone();
                if let (Some(cb), Some(conn), Some(_)) = (handler, conn_opt, peer_nonce) {
                    cb(conn, other);
                }
            }
        }
    }

    /// Processes an inbound `FrameKind::ReservedRouted (0xFF)` envelope (`S59`):
    /// - Drops immediately when `allow_indirect_routing == false` (never an open relay!).
    /// - Delivers locally when `routed.final_node == sys.node_id()`.
    /// - Decrements `hop_ttl` and relays toward `routed.final_node` otherwise,
    ///   bouncing `ResponseErr(NoRouteToReceivingNode / WriteQueueFull)` back to
    ///   `routed.origin_node` when an encapsulated `Request` cannot be forwarded.
    fn handle_inbound_routed(
        &self,
        sys: &ActorSystem,
        conn_opt: Option<&Arc<ConnectionHandle>>,
        ingress_peer: NodeId,
        ingress_nonce: Option<InstanceNonce>,
        attempt_id: u64,
        routed: crate::remote::frame::RoutedFrame,
    ) {
        if !sys.config().allow_indirect_routing {
            log::warn!(
                "dropped inbound ReservedRouted (0xFF) frame from {ingress_peer}: allow_indirect_routing is false"
            );
            return;
        }
        // Routed frames must arrive over an active direct transport incarnation
        // (never nested, never stale-incarnation, never self-looped!).
        let Some(ing_nonce) = ingress_nonce else {
            log::warn!("dropped nested ReservedRouted frame from {ingress_peer}");
            return;
        };
        if !self.is_active_peer_incarnation(ingress_peer, ing_nonce)
            || routed.origin_node == NodeId::INVALID
            || routed.final_node == NodeId::INVALID
            || routed.origin_node == sys.node_id()
            || routed.origin_node == routed.final_node
        {
            log::warn!(
                "dropped malformed/spoofed/stale ReservedRouted frame from {ingress_peer} (origin={}, final={})",
                routed.origin_node,
                routed.final_node
            );
            return;
        }

        if routed.final_node == sys.node_id() {
            let origin_node = routed.origin_node;
            // `R4-BUG-05`: Enforce strict Reverse-Path Filtering (RPF) across ALL
            // inbound `ReservedRouted (0xFF)` frame kinds BEFORE decoding the inner
            // frame so unrouted/forged `LinkEstablish`, `ProxyWatch`, `KillActor`,
            // or `Response*` frames can never leak session state or spoof replies.
            if self.get_connection(origin_node).is_some()
                || self.next_hop_for(origin_node) != Some(ingress_peer)
            {
                log::warn!(
                    "dropped routed frame {:?} from {origin_node} via unexpected/direct-shadowed ingress {ingress_peer}",
                    routed.inner_kind
                );
                return;
            }
            let mut dec = DecodeCtx::new(sys);
            match WireFrame::decode_routed_inner(routed, &mut dec, sys.config().max_frame_size) {
                Ok(inner_wf) => {
                    // Retain the ingress attempt for late-decode cancellation.
                    // A routed origin still has no direct nonce or reply hint.
                    self.dispatch_inbound_inner(
                        sys,
                        conn_opt,
                        origin_node,
                        None,
                        attempt_id,
                        inner_wf,
                    );
                }
                Err(err) => {
                    log::warn!(
                        "failed to decode inner RoutedFrame from {origin_node} via {ingress_peer}: {err}"
                    );
                }
            }
            return;
        }

        let bounce_routed_request = |req_err: RequestError| {
            if let Some((Some(requester), target_actor, msg_id, prio)) =
                WireFrame::peek_routed_request_bounce_meta(&routed)
            {
                let err_frame = WireFrame::ResponseErr(ResponseErrFrame {
                    source_actor: Some(target_actor),
                    dest_actor: requester,
                    message_id: msg_id,
                    priority: prio,
                    error: req_err,
                });
                let mut inner_buf = bytes::BytesMut::with_capacity(64);
                let mut enc = crate::codec::EncodeCtx::new(sys);
                if err_frame.encode_into(&mut inner_buf, &mut enc).is_ok()
                    && let Ok((_, _, outer_hdr, body_slice)) = WireFrame::split_encoded_for_routed(
                        routed.final_node,
                        routed.origin_node,
                        sys.config().max_route_hops,
                        inner_buf.freeze(),
                        sys.config().max_frame_size,
                    )
                {
                    let outbound = crate::remote::connection::OutboundFrame::Routed {
                        header: outer_hdr,
                        payload: body_slice,
                    };
                    if let Some(rev_conn) =
                        self.get_routed_next_hop_connection(sys, routed.origin_node)
                    {
                        let _ = rev_conn.try_send_relayed_control_outbound(outbound);
                    } else if let Some(conn) = conn_opt {
                        let _ = conn.try_send_relayed_control_outbound(outbound);
                    }
                }
            }
        };

        let clamped_ttl = routed.hop_ttl.min(sys.config().max_route_hops);
        if clamped_ttl <= 1 {
            log::warn!(
                "dropped ReservedRouted frame ({} -> {}) at relay {}: hop_ttl={} (max={}) exhausted",
                routed.origin_node,
                routed.final_node,
                sys.node_id(),
                routed.hop_ttl,
                sys.config().max_route_hops
            );
            bounce_routed_request(RequestError::NoRouteToReceivingNode);
            return;
        }

        let next_conn = if routed.final_node != ingress_peer
            && let Some(direct) = self.get_connection(routed.final_node)
            && !direct.is_closed()
        {
            Some(direct)
        } else if let Some(nh) = self.next_hop_for(routed.final_node)
            && nh != ingress_peer
        {
            self.get_connection(nh).filter(|c| !c.is_closed())
        } else {
            None
        };

        let Some(egress_conn) = next_conn else {
            bounce_routed_request(RequestError::NoRouteToReceivingNode);
            return;
        };

        let is_high = (routed.inner_flags & crate::remote::frame::frame_flags::URGENT) != 0;
        let prio = if is_high {
            crate::mailbox::Priority::High
        } else {
            crate::mailbox::Priority::Normal
        };
        let is_ctrl = routed.inner_kind.is_control_or_response()
            || (routed.inner_kind == crate::remote::frame::FrameKind::Request
                && routed.inner_payload.len() >= 16
                && {
                    let dst_raw = u64::from_le_bytes(
                        routed.inner_payload[8..16].try_into().unwrap_or([0; 8]),
                    );
                    ActorId::new(dst_raw).is_reserved_system()
                });

        // `R4-PERF-02`: Zero-copy relay forwarding! Construct ONLY the 31-byte
        // outer header on the stack and share `routed.inner_payload` (`0` heap
        // allocations, `0` payload `memcpy` even for 64 MiB frames).
        let Ok(outer_hdr) = WireFrame::encode_routed_outer_header(
            routed.origin_node,
            routed.final_node,
            clamped_ttl - 1,
            routed.inner_kind,
            routed.inner_flags,
            routed.inner_payload.len(),
            sys.config().max_frame_size,
        ) else {
            bounce_routed_request(RequestError::NoRouteToReceivingNode);
            return;
        };
        let outbound = crate::remote::connection::OutboundFrame::Routed {
            header: outer_hdr,
            payload: routed.inner_payload.clone(),
        };
        if is_ctrl {
            if let Err(err) = egress_conn.try_send_relayed_control_outbound(outbound) {
                bounce_routed_request(err.into_request_error());
            }
        } else if let Err((err, _)) = egress_conn.try_send_business_frame_or_return(outbound, prio)
        {
            bounce_routed_request(err.into_request_error());
        }
    }

    /// Returns the active [`ConnectionHandle`] for `peer`, if currently `Ready`.
    #[allow(dead_code)]
    pub(crate) fn get_connection(&self, peer: NodeId) -> Option<Arc<ConnectionHandle>> {
        self.peers
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .get(&peer)
            .map(|rec| Arc::clone(&rec.active))
    }

    /// Returns the active [`ConnectionHandle`] for `peer` ONLY when its
    /// `InstanceNonce` matches `expected_nonce` (`R2-BUG-02`).
    pub(crate) fn get_connection_for_nonce(
        &self,
        peer: NodeId,
        expected_nonce: InstanceNonce,
    ) -> Option<Arc<ConnectionHandle>> {
        self.peers
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .get(&peer)
            .filter(|rec| rec.peer_nonce == expected_nonce)
            .map(|rec| Arc::clone(&rec.active))
    }

    /// Returns the number of currently active peer connections.
    pub(crate) fn active_connection_count(&self) -> usize {
        self.peers.read().unwrap_or_else(|p| p.into_inner()).len()
    }

    /// Opens a TCP or TLS listener (`ActorSystem::open`) and starts accepting
    /// inbound RAF peer connections.
    pub(crate) fn open(
        self: &Arc<Self>,
        sys: &ActorSystem,
        listen: ListenConfig,
    ) -> Result<AdvertisedEndpoint, ActorError> {
        if sys.is_shutting_down() {
            return Err(ActorError::new(ErrorCode::ActorSystemShutdown));
        }
        if sys.config().require_application_id_on_open
            && sys.application_id() == crate::id::ApplicationId::DEFAULT
        {
            return Err(ActorError::with_message(
                ErrorCode::InvalidArgument,
                "require_application_id_on_open is enabled: refusing to open remote listener with ApplicationId::DEFAULT (0)",
            ));
        }
        listen.validate()?;

        let tcp_listener = bind_tcp_listener(listen.bind_addr)?;
        let bound_addr = tcp_listener.local_addr().map_err(|err| {
            ActorError::with_message(
                ErrorCode::InvalidArgument,
                format!("failed to query listener local_addr: {err}"),
            )
        })?;

        #[cfg(feature = "tls")]
        let (transport_kind, tls_acceptor) = match listen.transport {
            ListenTransport::Plain => (crate::remote::TransportKind::Tcp, None),
            ListenTransport::Tls(tls_cfg) => {
                let acceptor = crate::remote::tls::build_tls_acceptor(&tls_cfg)?;
                (crate::remote::TransportKind::Tls, Some(acceptor))
            }
        };
        #[cfg(not(feature = "tls"))]
        let transport_kind = match listen.transport {
            ListenTransport::Plain => crate::remote::TransportKind::Tcp,
        };

        let advertised = AdvertisedEndpoint {
            addr: listen.advertised_addr.unwrap_or(bound_addr),
            transport: transport_kind,
        };
        let advertised_host: Option<(Arc<str>, u16)> =
            listen.advertised_host.map(|(host, port)| {
                let effective_port = if port == 0 {
                    advertised.addr.port()
                } else {
                    port
                };
                (Arc::<str>::from(host), effective_port)
            });

        {
            let listeners = self.listeners.lock().unwrap_or_else(|p| p.into_inner());
            if listeners.contains_key(&advertised) {
                return Err(ActorError::with_message(
                    ErrorCode::AlreadyPublished,
                    format!("listener already open at {advertised}"),
                ));
            }
        }

        let mgr = Arc::clone(self);
        let sys_clone = sys.internal_view();
        let in_flight = Arc::new(Mutex::new(InFlightHandshakes::new()));
        let in_flight_loop = Arc::clone(&in_flight);
        let handshake_sem = Arc::new(tokio::sync::Semaphore::new(
            MAX_CONCURRENT_INBOUND_HANDSHAKES,
        ));
        let join = sys.handle().spawn(async move {
            loop {
                let (tcp_stream, _peer_addr) = match tcp_listener.accept().await {
                    Ok(pair) => pair,
                    Err(err) => {
                        log::debug!("listener {advertised} accept error: {err}");
                        if sys_clone.is_shutting_down() {
                            break;
                        }
                        tokio::time::sleep(Duration::from_millis(10)).await;
                        continue;
                    }
                };

                if configure_tcp_stream(&tcp_stream).is_err() {
                    continue;
                }

                // Bound concurrent pre-handshake tasks per listener (`V02-H13`)
                // so slowloris bursts cannot exhaust FDs or Tokio tasks.
                let Ok(permit) = Arc::clone(&handshake_sem).try_acquire_owned() else {
                    log::warn!(
                        "inbound handshake concurrency limit ({MAX_CONCURRENT_INBOUND_HANDSHAKES}) reached on {advertised}; dropping connection"
                    );
                    drop(tcp_stream);
                    continue;
                };

                let hs_id = {
                    let mut guard = in_flight_loop.lock().unwrap_or_else(|p| p.into_inner());
                    if guard.closed {
                        break;
                    }
                    let id = guard.next_id;
                    guard.next_id = guard.next_id.wrapping_add(1).max(1);
                    // Pre-register placeholder BEFORE `spawn` so rapid completion or
                    // pre-first-poll `abort()` can never leak an entry (`G17-BUG-04`).
                    guard.tasks.insert(id, None);
                    id
                };

                let mgr_conn = Arc::clone(&mgr);
                let sys_conn = sys_clone.internal_view();
                let in_flight_task = Arc::clone(&in_flight_loop);
                #[cfg(feature = "tls")]
                let acceptor_clone = tls_acceptor.clone();

                struct HandshakeTrackGuard {
                    in_flight: Arc<Mutex<InFlightHandshakes>>,
                    hs_id: u64,
                    _permit: tokio::sync::OwnedSemaphorePermit,
                }
                impl Drop for HandshakeTrackGuard {
                    fn drop(&mut self) {
                        let mut guard = self.in_flight.lock().unwrap_or_else(|p| p.into_inner());
                        guard.tasks.remove(&self.hs_id);
                    }
                }

                // Construct guard OUTSIDE `async move` so aborting before first poll
                // still cleans up `guard.tasks` and releases `permit` (`G17-BUG-04`).
                let track_guard = HandshakeTrackGuard {
                    in_flight: in_flight_task,
                    hs_id,
                    _permit: permit,
                };
                let hs_join = sys_clone.handle().spawn(async move {
                    let _track = track_guard;
                    let stream = match () {
                        #[cfg(feature = "tls")]
                        () if acceptor_clone.is_some() => {
                            let acc = acceptor_clone.as_ref().unwrap();
                            match crate::remote::tls::accept_tls(
                                acc,
                                tcp_stream,
                                sys_conn.config().tls_handshake_timeout,
                            )
                            .await
                            {
                                Ok(s) => s,
                                Err(err) => {
                                    log::debug!("inbound TLS handshake failed: {err}");
                                    return;
                                }
                            }
                        }
                        _ => TransportStream::Plain(tcp_stream),
                    };

                    if let Err(err) = mgr_conn.handle_inbound_stream(&sys_conn, stream).await {
                        log::debug!("inbound RAF handshake rejected: {err}");
                    }
                });

                let abort = hs_join.abort_handle();
                let should_abort = {
                    let mut guard = in_flight_loop.lock().unwrap_or_else(|p| p.into_inner());
                    if guard.closed {
                        guard.tasks.remove(&hs_id);
                        true
                    } else if let Some(slot) = guard.tasks.get_mut(&hs_id) {
                        *slot = Some(abort.clone());
                        false
                    } else {
                        false
                    }
                };
                if should_abort {
                    abort.abort();
                    break;
                }
            }
        });

        {
            let mut listeners = self.listeners.lock().unwrap_or_else(|p| p.into_inner());
            // Re-check shutdown and duplicate endpoint under the final lock to
            // close the TOCTOU window between concurrent `open()` and `close_listeners()`.
            if sys.is_shutting_down() {
                join.abort();
                let aborts = in_flight
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .abort_all();
                for h in aborts {
                    h.abort();
                }
                return Err(ActorError::new(ErrorCode::ActorSystemShutdown));
            }
            if listeners.contains_key(&advertised) {
                join.abort();
                let aborts = in_flight
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .abort_all();
                for h in aborts {
                    h.abort();
                }
                return Err(ActorError::with_message(
                    ErrorCode::AlreadyPublished,
                    format!("listener already open at {advertised}"),
                ));
            }
            listeners.insert(
                advertised,
                ListenerEntry {
                    abort: join.abort_handle(),
                    in_flight,
                },
            );
            let mut order = self
                .listener_order
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            order.push(advertised);
            if let Some(host_meta) = advertised_host {
                self.export_table.set_endpoint_host(advertised, host_meta);
            }
        }

        Ok(advertised)
    }

    /// Ensures a listening endpoint matching `spec` is open (auto-opening if not
    /// yet listening) and returns its concrete [`AdvertisedEndpoint`].
    pub(crate) fn ensure_open(
        self: &Arc<Self>,
        sys: &ActorSystem,
        spec: EndpointSpec,
    ) -> Result<AdvertisedEndpoint, ActorError> {
        match spec {
            EndpointSpec::Existing(ep) => {
                let already_open = self
                    .listeners
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .contains_key(&ep);
                if already_open {
                    return Ok(ep);
                }
                match ep.transport {
                    TransportKind::Tcp => self.open(sys, ListenConfig::tcp(ep.addr)),
                    TransportKind::Tls => Err(ActorError::with_message(
                        ErrorCode::InvalidArgument,
                        format!(
                            "TLS endpoint {ep} is not open; open it with ListenConfig::tls first"
                        ),
                    )),
                }
            }
            EndpointSpec::Listen(listen) => {
                if listen.bind_addr.port() != 0 {
                    let kind = match listen.transport {
                        ListenTransport::Plain => TransportKind::Tcp,
                        #[cfg(feature = "tls")]
                        ListenTransport::Tls(_) => TransportKind::Tls,
                    };
                    let candidate = AdvertisedEndpoint {
                        addr: listen.advertised_addr.unwrap_or(listen.bind_addr),
                        transport: kind,
                    };
                    let already_open = self
                        .listeners
                        .lock()
                        .unwrap_or_else(|p| p.into_inner())
                        .contains_key(&candidate);
                    if already_open {
                        return Ok(candidate);
                    }
                }
                self.open(sys, listen)
            }
        }
    }

    /// Closes a previously opened listener (`ActorSystem::close`) and unbinds
    /// any exported actors tied to `endpoint`.
    pub(crate) fn close(
        &self,
        sys: &ActorSystem,
        endpoint: AdvertisedEndpoint,
    ) -> Result<(), ActorError> {
        let removed = {
            let mut listeners = self.listeners.lock().unwrap_or_else(|p| p.into_inner());
            let entry = listeners.remove(&endpoint);
            if entry.is_some() {
                let mut order = self
                    .listener_order
                    .lock()
                    .unwrap_or_else(|p| p.into_inner());
                if let Some(pos) = order.iter().position(|e| *e == endpoint) {
                    order.remove(pos);
                }
                self.export_table.remove_endpoint_host(endpoint);
            }
            entry
        };

        match removed {
            Some(entry) => {
                entry.abort_all();
                self.export_table.on_endpoint_closed(sys, endpoint);
                Ok(())
            }
            None => Err(ActorError::with_message(
                ErrorCode::UnknownActor,
                format!("no open listener at {endpoint}"),
            )),
        }
    }

    async fn handle_inbound_stream(
        self: &Arc<Self>,
        sys: &ActorSystem,
        mut stream: TransportStream,
    ) -> Result<(), ActorError> {
        let attempt_id = self.allocate_attempt_id();
        let local_id = LocalHandshakeIdentity {
            application_id: sys.application_id(),
            node_id: sys.node_id(),
            instance_nonce: sys.instance_nonce(),
            attempt_id,
            advertised_endpoint: self.primary_routable_advertised_endpoint(),
        };

        let outcome = perform_server_handshake(
            &mut stream,
            local_id,
            sys,
            sys.config().raf_handshake_timeout,
        )
        .await?;

        match outcome {
            HandshakeOutcome::SelfConnect => Ok(()),
            HandshakeOutcome::Peer(verified) => {
                let mut endpoints = Vec::with_capacity(1);
                if let Some(peer_ep) = verified.peer_advertised {
                    endpoints.push(peer_ep);
                }
                let _ = self
                    .install_verified_connection(
                        sys,
                        verified.peer_node_id,
                        verified.peer_nonce,
                        attempt_id,
                        verified.peer_attempt_id,
                        false,
                        stream,
                        verified.decoder,
                        &endpoints,
                    )
                    .await?;
                Ok(())
            }
        }
    }

    /// Connects to a remote node (`ActorSystem::connect`) with phased TCP / TLS /
    /// RAF handshake timeouts and returns the verified peer [`NodeId`]
    /// (returning `sys.node_id()` on self-connect short-circuit).
    pub(crate) async fn connect(
        self: &Arc<Self>,
        sys: &ActorSystem,
        config: &ConnectConfig,
    ) -> Result<NodeId, ActorError> {
        self.connect_resolved(sys, config).await.map(|(nid, _)| nid)
    }

    /// Same as [`Self::connect`], additionally returning the concrete resolved
    /// [`AdvertisedEndpoint`] that succeeded (needed by `RegistryServ` and
    /// `SpawnServ` when connecting via DNS hostname).
    pub(crate) async fn connect_resolved(
        self: &Arc<Self>,
        sys: &ActorSystem,
        config: &ConnectConfig,
    ) -> Result<(NodeId, AdvertisedEndpoint), ActorError> {
        config.validate()?;
        if sys.is_shutting_down() {
            return Err(ActorError::new(ErrorCode::ActorSystemShutdown));
        }

        let overall_timeout = config.overall_timeout;
        let fut = self.connect_single_attempt(sys, config);
        match overall_timeout {
            Some(limit) => tokio::time::timeout(limit, fut).await.map_err(|_| {
                ActorError::with_message(
                    ErrorCode::ConnectionTimeout,
                    format!(
                        "connect to {} exceeded overall timeout {limit:?}",
                        config.target
                    ),
                )
            })?,
            None => fut.await,
        }
    }

    /// Connects to a remote node with bounded exponential backoff + jitter
    /// (`ActorSystem::connect_with_retry`).
    pub(crate) async fn connect_with_retry(
        self: &Arc<Self>,
        sys: &ActorSystem,
        config: &ConnectConfig,
        policy: &RetryPolicy,
    ) -> Result<NodeId, ActorError> {
        config.validate()?;
        policy.validate()?;
        if sys.is_shutting_down() {
            return Err(ActorError::new(ErrorCode::ActorSystemShutdown));
        }

        let deadline = config
            .overall_timeout
            .and_then(|d| Instant::now().checked_add(d));
        let mut backoff = policy.initial_backoff;
        let mut last_err = ActorError::new(ErrorCode::NoRouteToReceivingNode);

        for attempt in 1..=policy.max_attempts {
            if sys.is_shutting_down() {
                return Err(ActorError::new(ErrorCode::ActorSystemShutdown));
            }

            let res = if let Some(dl) = deadline {
                let remaining = dl.saturating_duration_since(Instant::now());
                if remaining.is_zero() {
                    return Err(ActorError::with_message(
                        ErrorCode::ConnectionTimeout,
                        format!(
                            "connect_with_retry to {} timed out after {attempt} attempt(s); last error: {last_err}",
                            config.target
                        ),
                    ));
                }
                match tokio::time::timeout(remaining, self.connect_single_attempt(sys, config))
                    .await
                {
                    Ok(inner) => inner,
                    Err(_) => Err(ActorError::with_message(
                        ErrorCode::ConnectionTimeout,
                        format!(
                            "connect_with_retry to {} timed out after {attempt} attempt(s); last error: {last_err}",
                            config.target
                        ),
                    )),
                }
            } else {
                self.connect_single_attempt(sys, config).await
            };

            match res {
                Ok((node_id, _)) => return Ok(node_id),
                Err(err) => {
                    // Never retry permanent configuration/identity mismatches!
                    if !is_retryable_connect_error(err.code) || attempt == policy.max_attempts {
                        return Err(ActorError::with_message(
                            err.code,
                            format!(
                                "connect_with_retry to {} failed after {attempt} attempt(s): {err}",
                                config.target
                            ),
                        ));
                    }
                    last_err = err;

                    let sleep_dur = apply_jitter(backoff, policy.jitter_percent);
                    let bounded_sleep = match deadline {
                        Some(dl) => sleep_dur.min(dl.saturating_duration_since(Instant::now())),
                        None => sleep_dur,
                    };
                    if !bounded_sleep.is_zero() {
                        tokio::time::sleep(bounded_sleep).await;
                    }
                    let next_ms =
                        (backoff.as_millis() as u64).saturating_mul(u64::from(policy.multiplier));
                    backoff = Duration::from_millis(next_ms).min(policy.max_backoff);
                }
            }
        }

        Err(last_err)
    }

    async fn connect_single_attempt(
        self: &Arc<Self>,
        sys: &ActorSystem,
        config: &ConnectConfig,
    ) -> Result<(NodeId, AdvertisedEndpoint), ActorError> {
        let transport_kind = match config.transport {
            ConnectTransport::Plain => TransportKind::Tcp,
            #[cfg(feature = "tls")]
            ConnectTransport::Tls(_) => TransportKind::Tls,
        };

        // SPEC §12.2 / §14.3: Reuse an existing live connection to this socket
        // or hostname rather than opening redundant sockets on repeated lookups.
        match &config.target {
            EndpointAddr::Socket(addr) => {
                let dialed_ep = AdvertisedEndpoint {
                    addr: *addr,
                    transport: transport_kind,
                };
                if let Some(existing_peer) = self.peer_for_endpoint(dialed_ep) {
                    return Ok((existing_peer, dialed_ep));
                }
            }
            EndpointAddr::Host { host, port } => {
                if let Some(cached) = self.peer_for_host(host, *port, transport_kind) {
                    return Ok(cached);
                }
            }
        }

        let tcp_timeout = config
            .tcp_connect_timeout
            .unwrap_or(sys.config().tcp_connect_timeout);
        let raf_timeout = config
            .raf_handshake_timeout
            .unwrap_or(sys.config().raf_handshake_timeout);

        let (tcp, connected_addr) = connect_tcp_endpoint(&config.target, tcp_timeout).await?;
        let dialed_ep = AdvertisedEndpoint {
            addr: connected_addr,
            transport: transport_kind,
        };

        #[cfg(feature = "tls")]
        let mut verified_tls_connector: Option<tokio_rustls::TlsConnector> = None;

        let mut stream = match &config.transport {
            ConnectTransport::Plain => TransportStream::Plain(tcp),
            #[cfg(feature = "tls")]
            ConnectTransport::Tls(tls_cfg) => {
                let tls_timeout = config
                    .tls_handshake_timeout
                    .unwrap_or(sys.config().tls_handshake_timeout);
                let connector = crate::remote::tls::build_tls_connector(tls_cfg)?;
                let server_name = crate::remote::tls::resolve_server_name(
                    tls_cfg.server_name(),
                    config.target.host_str(),
                    connected_addr.ip(),
                )?;
                let tls_stream =
                    crate::remote::tls::connect_tls(&connector, tcp, server_name, tls_timeout)
                        .await?;
                verified_tls_connector = Some(connector);
                tls_stream
            }
        };

        let attempt_id = self.allocate_attempt_id();
        let local_id = LocalHandshakeIdentity {
            application_id: sys.application_id(),
            node_id: sys.node_id(),
            instance_nonce: sys.instance_nonce(),
            attempt_id,
            advertised_endpoint: self.primary_routable_advertised_endpoint(),
        };

        let outcome = perform_client_handshake(&mut stream, local_id, sys, raf_timeout).await?;
        match outcome {
            HandshakeOutcome::SelfConnect => {
                #[cfg(feature = "tls")]
                if let Some(connector) = verified_tls_connector {
                    let mut guard = self
                        .default_tls_connector
                        .lock()
                        .unwrap_or_else(|p| p.into_inner());
                    // Populate fallback connector only if none is set yet, and
                    // NEVER propagate per-connection `server_name` SNI globally!
                    if guard.is_none() {
                        *guard = Some(DefaultTlsClientEntry {
                            connector,
                            default_sni: None,
                        });
                    }
                }
                Ok((sys.node_id(), dialed_ep))
            }
            HandshakeOutcome::Peer(verified) => {
                let mut endpoints = Vec::with_capacity(2);
                endpoints.push(dialed_ep);
                if let Some(peer_ep) = verified.peer_advertised {
                    endpoints.push(peer_ep);
                }
                let _ = self
                    .install_verified_connection(
                        sys,
                        verified.peer_node_id,
                        verified.peer_nonce,
                        attempt_id,
                        verified.peer_attempt_id,
                        true,
                        stream,
                        verified.decoder,
                        &endpoints,
                    )
                    .await?;
                if let EndpointAddr::Host { host, port } = &config.target {
                    self.record_host_to_peer_if_connected(
                        host,
                        *port,
                        transport_kind,
                        verified.peer_node_id,
                        dialed_ep,
                    );
                }
                #[cfg(feature = "tls")]
                if let Some(connector) = verified_tls_connector {
                    let mut guard = self
                        .default_tls_connector
                        .lock()
                        .unwrap_or_else(|p| p.into_inner());
                    // Populate fallback connector only if none is set yet, and
                    // NEVER propagate per-connection `server_name` SNI globally!
                    if guard.is_none() {
                        *guard = Some(DefaultTlsClientEntry {
                            connector,
                            default_sni: None,
                        });
                    }
                }
                Ok((verified.peer_node_id, dialed_ep))
            }
        }
    }

    /// Deterministic bidirectional connection deduplication (SPEC §12.2):
    /// - Rejects live same-`NodeId` collisions with a different `InstanceNonce`
    ///   (`NodeIdCollision`).
    /// - When a restarted peer with a new `InstanceNonce` replaces a dead or
    ///   draining previous incarnation, performs a strict 3-phase teardown
    ///   (remove old record -> drain old reader -> dispatch old-incarnation
    ///   `NodeDown` & fail old-nonce requests) strictly BEFORE installing the
    ///   new incarnation (`R2-BUG-02`).
    /// - Keeps the connection initiated by `min(local_node_id, peer_node_id)`.
    /// - Silently retires the superseded connection without firing `NodeDown`.
    #[allow(clippy::too_many_arguments)]
    async fn install_verified_connection(
        self: &Arc<Self>,
        sys: &ActorSystem,
        peer_node_id: NodeId,
        peer_nonce: InstanceNonce,
        attempt_id: u64,
        peer_attempt_id: u64,
        initiated_by_us: bool,
        stream: TransportStream,
        decoder: crate::remote::frame::FrameDecoder,
        endpoints_to_register: &[AdvertisedEndpoint],
    ) -> Result<Arc<ConnectionHandle>, ActorError> {
        let local_node_id = sys.node_id();
        // Canonical winner is the connection initiated by the smaller NodeId!
        let new_is_preferred = (local_node_id < peer_node_id) == initiated_by_us;
        let initiator_attempt_id = if initiated_by_us {
            attempt_id
        } else {
            peer_attempt_id
        };

        let mut pending_stream = Some((stream, decoder));
        let (decision, replaced_old) = loop {
            // `R3-BUG-01`: Serialize concurrent reconnects while a prior task is
            // still running Phase-2 reader draining & `NodeDown` dispatch for `peer_node_id`!
            let active_reap = self
                .reaping_peers
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .get(&peer_node_id)
                .cloned();
            if let Some(reap_notify) = active_reap {
                let notified = reap_notify.notified();
                tokio::pin!(notified);
                notified.as_mut().enable();
                let still_reaping = self
                    .reaping_peers
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .get(&peer_node_id)
                    .is_some_and(|cur| Arc::ptr_eq(cur, &reap_notify));
                if still_reaping {
                    notified.await;
                }
                continue;
            }

            // Cancel-safe Phase-2 teardown wrapper: if `install_connection` is
            // cancelled during `old_active.wait_reader_drained().await`, `Drop`
            // guarantees all snapshotted failure notifications still fire BEFORE
            // `_guard` drops and unblocks concurrent reconnects!
            struct Phase1OldReap<'a> {
                sys: ActorSystem,
                peer_node_id: NodeId,
                new_nonce: InstanceNonce,
                old_nonce: InstanceNonce,
                old_active: Arc<ConnectionHandle>,
                teardown: Option<RoutedTargetTeardown>,
                routed_teardowns: Vec<(NodeId, RoutedTargetTeardown)>,
                // Declared LAST so `Phase1OldReap::drop` dispatches teardown
                // strictly BEFORE `_guard` clears `reaping_peers`!
                _guard: PeerReapGuard<'a>,
            }
            impl Phase1OldReap<'_> {
                fn dispatch_teardown(&mut self) {
                    let Some(td) = self.teardown.take() else {
                        return;
                    };
                    let routed = std::mem::take(&mut self.routed_teardowns);
                    // Reaping can finish before the reader's own grace
                    // expires, including cancellation of the install future.
                    self.old_active.cancel_offloads();
                    let err = ActorError::with_message(
                        ErrorCode::RemoteLinkUnreachable,
                        format!(
                            "peer {} restarted with new instance nonce {}",
                            self.peer_node_id, self.new_nonce
                        ),
                    );
                    self.sys.endpoint_dir().fail_requests_for_peer_incarnation(
                        self.peer_node_id,
                        Some(self.old_nonce),
                        RequestError::RemoteLinkUnreachable,
                    );
                    LinkSessionTable::dispatch_peer_disconnected(td.link_edges);
                    ProxyRegistry::dispatch_peer_disconnected(td.proxies);
                    DelegationRelayTable::dispatch_failed(
                        td.relays,
                        RequestError::RemoteLinkUnreachable,
                    );
                    SystemServiceClient::dispatch_failed_waiters(td.service_waiters, err.clone());
                    RemoteManager::dispatch_node_down(td.monitors, self.peer_node_id, err);
                    for (target_node, rtd) in routed {
                        RemoteManager::dispatch_routed_target_unreachable(
                            Some(&self.sys),
                            target_node,
                            rtd,
                        );
                    }
                }
            }
            impl Drop for Phase1OldReap<'_> {
                fn drop(&mut self) {
                    self.dispatch_teardown();
                }
            }
            enum Phase1Action<'a> {
                Installed((InstallDecision, Option<Arc<ConnectionHandle>>)),
                WaitReap(Arc<tokio::sync::Notify>),
                ReapOld(Box<Phase1OldReap<'a>>),
            }

            let phase1 = {
                let mut peers = self.peers.write().unwrap_or_else(|p| p.into_inner());
                if sys.is_shutting_down() {
                    return Err(ActorError::new(ErrorCode::ActorSystemShutdown));
                }
                if let Some(reap_notify) = self
                    .reaping_peers
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .get(&peer_node_id)
                    .cloned()
                {
                    Phase1Action::WaitReap(reap_notify)
                } else if let Some(existing) = peers.get(&peer_node_id)
                    && existing.peer_nonce != peer_nonce
                {
                    if existing.active.is_closed()
                        || existing.active.is_writes_retired()
                        || existing.active.is_reader_draining()
                    {
                        // Phase 1 (`R2-BUG-02` + `R3-BUG-01`): install the per-peer
                        // reap barrier atomically under `self.peers.write()` BEFORE
                        // removing `old_rec`, guaranteeing no concurrent dial can
                        // install `N2` until Phase 2 finishes!
                        let reap_notify = Arc::new(tokio::sync::Notify::new());
                        self.reaping_peers
                            .lock()
                            .unwrap_or_else(|p| p.into_inner())
                            .insert(peer_node_id, Arc::clone(&reap_notify));
                        let reap_guard = PeerReapGuard {
                            reaping_peers: &self.reaping_peers,
                            peer: peer_node_id,
                            notify: reap_notify,
                        };

                        let old_rec = peers.remove(&peer_node_id).unwrap();
                        let old_nonce = old_rec.peer_nonce;
                        if !old_rec.registered_endpoints.is_empty() {
                            let mut ep_map = self
                                .endpoint_to_peer
                                .lock()
                                .unwrap_or_else(|p| p.into_inner());
                            for ep in &old_rec.registered_endpoints {
                                if ep_map.get(ep) == Some(&peer_node_id) {
                                    ep_map.remove(ep);
                                }
                            }
                        }
                        let old_hosts = old_rec
                            .registered_hosts
                            .into_inner()
                            .unwrap_or_else(|p| p.into_inner());
                        if !old_hosts.is_empty() {
                            let mut host_map =
                                self.host_to_peer.lock().unwrap_or_else(|p| p.into_inner());
                            for hk in &old_hosts {
                                if host_map
                                    .get(hk)
                                    .is_some_and(|(nid, _)| *nid == peer_node_id)
                                {
                                    host_map.remove(hk);
                                }
                            }
                        }
                        let link_edges = self.link_sessions.take_for_peer(peer_node_id);
                        let proxies = self.proxy_registry.take_for_peer(peer_node_id);
                        let relays = self
                            .delegate_relays
                            .take_for_peer_incarnation(peer_node_id, Some(old_nonce));
                        self.export_table.remove_all_watchers_for_peer(peer_node_id);
                        let service_waiters = self
                            .service_client
                            .take_all_for_peer_incarnation(peer_node_id, Some(old_nonce));
                        let monitors = self.take_node_monitors_for_peer(peer_node_id);
                        // Canonical lock order `peers -> static_routes`: also snapshot
                        // indirect targets routed exclusively via `peer_node_id` so a
                        // fast relay restart never strands routed requests/proxies/links
                        // (`G17-BUG-07`).
                        let routed_teardowns =
                            self.snapshot_routed_teardowns_locked(peer_node_id, &peers);
                        Phase1Action::ReapOld(Box::new(Phase1OldReap {
                            sys: sys.internal_view(),
                            peer_node_id,
                            new_nonce: peer_nonce,
                            old_nonce,
                            old_active: old_rec.active,
                            teardown: Some(RoutedTargetTeardown {
                                link_edges,
                                proxies,
                                relays,
                                service_waiters,
                                monitors,
                            }),
                            routed_teardowns,
                            _guard: reap_guard,
                        }))
                    } else {
                        return Err(ActorError::with_message(
                            ErrorCode::NodeIdCollision,
                            format!(
                                "NodeId collision for {peer_node_id}: active nonce={}, new nonce={peer_nonce}",
                                existing.peer_nonce
                            ),
                        ));
                    }
                } else {
                    let (stream, decoder) = pending_stream
                        .take()
                        .expect("pending_stream consumed at most once");
                    let result = if let Some(existing) = peers.get(&peer_node_id) {
                        let same_direction = existing.active.initiated_by_us() == initiated_by_us;
                        let keep_existing = if existing.active.is_closed()
                            || existing.active.is_reader_draining()
                        {
                            // Never keep an already-closed or reader-draining dying socket
                            // over a freshly verified connection (`GLM-BUG-11`).
                            false
                        } else if same_direction {
                            // Deterministic symmetric tie-breaker for concurrent same-direction
                            // dials: BOTH endpoints agree that the strictly larger
                            // `initiator_attempt_id` wins (so fresh reconnects always supersede
                            // half-open sockets and concurrent dials never split-brain!).
                            initiator_attempt_id < existing.initiator_attempt_id
                        } else {
                            // Opposing bidirectional concurrent dials: canonical winner is the
                            // connection initiated by `min(local_node_id, peer_node_id)`.
                            !new_is_preferred
                        };
                        if keep_existing {
                            // Existing wins -> keep existing!
                            // Unconditionally preserve `(stream, decoder)` regardless of
                            // `initiated_by_us` (`V02-H14`) so bounded half-close drain
                            // delivers any frames already pipelined by the peer instead of
                            // sending TCP RST.
                            let deferred_stream = Some((stream, decoder));
                            (
                                InstallDecision::UseExisting(
                                    Arc::clone(&existing.active),
                                    deferred_stream,
                                ),
                                None,
                            )
                        } else {
                            // New connection wins -> promote it with strictly higher install_seq!
                            let handle = self.spawn_connection_handle(
                                sys,
                                peer_node_id,
                                peer_nonce,
                                attempt_id,
                                initiated_by_us,
                                stream,
                                decoder,
                            );
                            handle.set_install_seq(
                                self.next_install_seq.fetch_add(1, Ordering::Relaxed),
                            );
                            let (old_active, mut reg_eps, prev_hosts) =
                                match peers.remove(&peer_node_id) {
                                    Some(prev) => (
                                        Some(prev.active),
                                        prev.registered_endpoints,
                                        prev.registered_hosts
                                            .into_inner()
                                            .unwrap_or_else(|p| p.into_inner()),
                                    ),
                                    None => (None, Vec::new(), Vec::new()),
                                };
                            for &ep in endpoints_to_register {
                                if !ep.addr.ip().is_unspecified()
                                    && ep.addr.port() != 0
                                    && !reg_eps.contains(&ep)
                                {
                                    reg_eps.push(ep);
                                }
                            }
                            peers.insert(
                                peer_node_id,
                                PeerRecord {
                                    peer_nonce,
                                    initiator_attempt_id,
                                    active: Arc::clone(&handle),
                                    registered_endpoints: reg_eps,
                                    registered_hosts: Mutex::new(prev_hosts),
                                },
                            );
                            (InstallDecision::Accepted(handle), old_active)
                        }
                    } else {
                        let handle = self.spawn_connection_handle(
                            sys,
                            peer_node_id,
                            peer_nonce,
                            attempt_id,
                            initiated_by_us,
                            stream,
                            decoder,
                        );
                        handle
                            .set_install_seq(self.next_install_seq.fetch_add(1, Ordering::Relaxed));
                        let mut reg_eps = Vec::new();
                        for &ep in endpoints_to_register {
                            if !ep.addr.ip().is_unspecified()
                                && ep.addr.port() != 0
                                && !reg_eps.contains(&ep)
                            {
                                reg_eps.push(ep);
                            }
                        }
                        peers.insert(
                            peer_node_id,
                            PeerRecord {
                                peer_nonce,
                                initiator_attempt_id,
                                active: Arc::clone(&handle),
                                registered_endpoints: reg_eps,
                                registered_hosts: Mutex::new(Vec::new()),
                            },
                        );
                        (InstallDecision::Accepted(handle), None)
                    };

                    if !endpoints_to_register.is_empty() {
                        let mut map = self
                            .endpoint_to_peer
                            .lock()
                            .unwrap_or_else(|p| p.into_inner());
                        if let Some(rec) = peers.get_mut(&peer_node_id) {
                            for &ep in endpoints_to_register {
                                // Never pollute `endpoint_to_peer` with wildcard `0.0.0.0`/`[::]` (`V02-H10`).
                                if !ep.addr.ip().is_unspecified() && ep.addr.port() != 0 {
                                    map.insert(ep, peer_node_id);
                                    if !rec.registered_endpoints.contains(&ep) {
                                        rec.registered_endpoints.push(ep);
                                    }
                                }
                            }
                        }
                    }
                    Phase1Action::Installed(result)
                }
            };

            match phase1 {
                Phase1Action::Installed(installed) => break installed,
                Phase1Action::WaitReap(reap_notify) => {
                    let notified = reap_notify.notified();
                    tokio::pin!(notified);
                    notified.as_mut().enable();
                    if self
                        .reaping_peers
                        .lock()
                        .unwrap_or_else(|p| p.into_inner())
                        .get(&peer_node_id)
                        .is_some_and(|cur| Arc::ptr_eq(cur, &reap_notify))
                    {
                        notified.await;
                    }
                }
                Phase1Action::ReapOld(mut reap_box) => {
                    // Phase 2 (`R2-BUG-02` + `R3-BUG-01`): stop & drain the old
                    // incarnation's reader and dispatch all old-incarnation failure
                    // notifications strictly outside `self.peers`. If cancelled
                    // during `wait_reader_drained.await`, `Phase1OldReap::drop`
                    // guarantees teardown still dispatches before `_guard` drops!
                    reap_box.old_active.close();
                    reap_box
                        .old_active
                        .wait_reader_drained(Duration::from_millis(500))
                        .await;
                    reap_box.dispatch_teardown();
                }
            }
        };

        match decision {
            InstallDecision::Accepted(h) => {
                // Promote existing Ready / Connecting / Routed proxies onto `h` BEFORE
                // retiring `old_handle` so concurrent senders never hit a gap!
                self.proxy_registry
                    .promote_connecting_for_peer(peer_node_id, Arc::clone(&h));
                // If `peer_node_id` previously had a static relay route, wake
                // any `WaitTarget::Routed` senders parked on that relay's write
                // space slot so they immediately switch onto the direct `Ready` hop!
                if let Some(prev_nh) = self.next_hop_for(peer_node_id)
                    && let Some(prev_relay) = self.get_connection(prev_nh)
                {
                    prev_relay.write_space_slot().notify_released(usize::MAX);
                }

                // Retire any superseded secondary connection outside the mutex (its
                // stale `attempt_id` is ignored by `on_connection_closed`):
                // - Immediately retire outbound writes so queued frames flush and send
                //   TCP FIN / TLS close_notify cleanly;
                // - Keep `run_reader_loop` draining in-flight peer `ResponseOk` frames
                //   until peer EOF (bounded by `min(2s, raf_handshake_timeout)`).
                if let Some(old_handle) = replaced_old {
                    if sys.is_shutting_down() {
                        old_handle.close();
                    } else {
                        old_handle.retire_writes();
                        let grace = Duration::from_secs(2).min(sys.config().raf_handshake_timeout);
                        sys.handle().spawn(async move {
                            old_handle.retire_writes_and_drain(grace).await;
                        });
                    }
                }
                Ok(h)
            }
            InstallDecision::UseExisting(h, deferred_stream) => {
                self.proxy_registry
                    .promote_connecting_for_peer(peer_node_id, Arc::clone(&h));
                if let Some((stream, mut decoder)) = deferred_stream {
                    let mgr_drain = Arc::clone(self);
                    let sys_drain = sys.internal_view();
                    let grace = Duration::from_secs(2).min(sys.config().raf_handshake_timeout);
                    sys.handle().spawn(async move {
                        use tokio::io::AsyncWriteExt;
                        let deadline = tokio::time::Instant::now() + grace;
                        let (mut read_half, mut write_half) = stream.into_split();
                        let _ = tokio::time::timeout(grace, write_half.shutdown()).await;
                        loop {
                            let remaining =
                                deadline.saturating_duration_since(tokio::time::Instant::now());
                            if remaining.is_zero() || sys_drain.is_shutting_down() {
                                break;
                            }
                            match tokio::time::timeout(
                                remaining,
                                decoder.read_next_frame(&mut read_half),
                            )
                            .await
                            {
                                Ok(Ok(Some(raw))) => {
                                    let mut dec = DecodeCtx::new(&sys_drain);
                                    match WireFrame::decode_raw(raw, &mut dec) {
                                        Ok(WireFrame::Ping { seq }) => {
                                            let _ = mgr_drain.send_control_frame_to_peer_nonce(
                                                peer_node_id,
                                                peer_nonce,
                                                &WireFrame::Pong { seq },
                                            );
                                        }
                                        Ok(WireFrame::Pong { .. }) => {}
                                        Ok(frame) => {
                                            if let Err(payload) = catch_unwind(AssertUnwindSafe(|| {
                                                mgr_drain.dispatch_inbound(
                                                    &sys_drain,
                                                    None,
                                                    peer_node_id,
                                                    peer_nonce,
                                                    attempt_id,
                                                    frame,
                                                );
                                            })) {
                                                let panic_err =
                                                    crate::error::PanicError::from_panic_payload(
                                                        &*payload,
                                                    );
                                                log::error!(
                                                    "panicked dispatching drained inbound frame from {peer_node_id}: {panic_err}"
                                                );
                                            }
                                        }
                                        Err(_) => break,
                                    }
                                }
                                Ok(Ok(None)) | Ok(Err(_)) | Err(_) => break,
                            }
                        }
                    });
                }
                Ok(h)
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn spawn_connection_handle(
        self: &Arc<Self>,
        sys: &ActorSystem,
        peer_node_id: NodeId,
        peer_nonce: InstanceNonce,
        attempt_id: u64,
        initiated_by_us: bool,
        stream: TransportStream,
        decoder: crate::remote::frame::FrameDecoder,
    ) -> Arc<ConnectionHandle> {
        let mgr_in = Arc::clone(self);
        let sys_in = sys.internal_view();
        let on_inbound: InboundFrameFn = Arc::new(move |conn, frame| {
            mgr_in.dispatch_inbound(
                &sys_in,
                Some(conn),
                conn.peer_node_id(),
                conn.peer_nonce(),
                conn.attempt_id(),
                frame,
            );
        });

        let mgr_close = Arc::clone(self);
        let weak_sys = sys.downgrade_inner();
        let on_closed: ConnectionClosedFn = Arc::new(move |peer, att, err| {
            let sys_opt = weak_sys.upgrade().map(ActorSystem::from_inner);
            mgr_close.on_connection_closed(sys_opt.as_ref(), peer, att, err);
        });

        ConnectionHandle::spawn(
            sys.internal_view(),
            peer_node_id,
            peer_nonce,
            attempt_id,
            initiated_by_us,
            stream,
            decoder,
            on_inbound,
            on_closed,
        )
    }

    fn on_connection_closed(
        &self,
        sys: Option<&ActorSystem>,
        peer_node_id: NodeId,
        attempt_id: u64,
        error: ActorError,
    ) {
        // Atomically verify active `attempt_id`, install a `PeerReapGuard`
        // (serializing concurrent reconnects until `NodeDown` / proxy teardown
        // completes!), AND snapshot both `peer_node_id` and any routed targets
        // exclusively using `peer_node_id` under strict canonical lock order
        // `peers -> static_routes`. All external callbacks run strictly outside locks.
        let snapshot = {
            let mut peers = self.peers.write().unwrap_or_else(|p| p.into_inner());
            if let Some(rec) = peers.get(&peer_node_id)
                && rec.active.attempt_id() == attempt_id
            {
                let reap_notify = Arc::new(tokio::sync::Notify::new());
                self.reaping_peers
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .insert(peer_node_id, Arc::clone(&reap_notify));
                let reap_guard = PeerReapGuard {
                    reaping_peers: &self.reaping_peers,
                    peer: peer_node_id,
                    notify: reap_notify,
                };

                let removed_rec = peers.remove(&peer_node_id).expect("verified present");
                let closed_nonce = removed_rec.peer_nonce;
                if !removed_rec.registered_endpoints.is_empty() {
                    let mut ep_map = self
                        .endpoint_to_peer
                        .lock()
                        .unwrap_or_else(|p| p.into_inner());
                    for ep in &removed_rec.registered_endpoints {
                        if ep_map.get(ep) == Some(&peer_node_id) {
                            ep_map.remove(ep);
                        }
                    }
                }
                let removed_hosts = removed_rec
                    .registered_hosts
                    .into_inner()
                    .unwrap_or_else(|p| p.into_inner());
                if !removed_hosts.is_empty() {
                    let mut host_map = self.host_to_peer.lock().unwrap_or_else(|p| p.into_inner());
                    for hk in &removed_hosts {
                        if host_map
                            .get(hk)
                            .is_some_and(|(nid, _)| *nid == peer_node_id)
                        {
                            host_map.remove(hk);
                        }
                    }
                }
                let link_edges = self.link_sessions.take_for_peer(peer_node_id);
                let proxies = self.proxy_registry.take_for_peer(peer_node_id);
                let relays = self
                    .delegate_relays
                    .take_for_peer_incarnation(peer_node_id, Some(closed_nonce));
                self.export_table.remove_all_watchers_for_peer(peer_node_id);
                let service_waiters = self
                    .service_client
                    .take_all_for_peer_incarnation(peer_node_id, Some(closed_nonce));
                let monitors = self.take_node_monitors_for_peer(peer_node_id);

                // Canonical lock order `peers -> static_routes`: snapshot all
                // indirect targets that lost their sole next-hop right here so
                // a concurrent reconnect/direct dial can never be clobbered!
                let routed_teardowns = self.snapshot_routed_teardowns_locked(peer_node_id, &peers);

                Some((
                    reap_guard,
                    closed_nonce,
                    link_edges,
                    proxies,
                    relays,
                    service_waiters,
                    monitors,
                    routed_teardowns,
                ))
            } else {
                // Stale / superseded ConnectionAttemptId -> NEVER disrupt active peer!
                None
            }
        };

        if let Some((
            _reap_guard,
            closed_nonce,
            link_edges,
            proxies,
            relays,
            service_waiters,
            monitors,
            routed_teardowns,
        )) = snapshot
        {
            // Invoke `fail_requests_for_peer_incarnation` strictly OUTSIDE `self.peers`
            // write lock (`V02-H09`) and scoped to `closed_nonce` (`R2-BUG-02`).
            if let Some(s) = sys {
                s.endpoint_dir().fail_requests_for_peer_incarnation(
                    peer_node_id,
                    Some(closed_nonce),
                    RequestError::RemoteLinkUnreachable,
                );
            }
            LinkSessionTable::dispatch_peer_disconnected(link_edges);
            ProxyRegistry::dispatch_peer_disconnected(proxies);
            DelegationRelayTable::dispatch_failed(relays, RequestError::RemoteLinkUnreachable);
            SystemServiceClient::dispatch_failed_waiters(service_waiters, error.clone());
            Self::dispatch_node_down(monitors, peer_node_id, error);

            for (target_node, td) in routed_teardowns {
                Self::dispatch_routed_target_unreachable(sys, target_node, td);
            }
        }
    }

    /// Snapshots all indirect targets whose static next-hop is `disconnected_peer`
    /// and that have no direct entry in `peers` (preserving canonical lock order
    /// `peers -> static_routes`, shared by `on_connection_closed` and
    /// `Phase1Action::ReapOld`, `G17-BUG-07`).
    fn snapshot_routed_teardowns_locked(
        &self,
        disconnected_peer: NodeId,
        peers: &HashMap<NodeId, PeerRecord>,
    ) -> Vec<(NodeId, RoutedTargetTeardown)> {
        let routes = self.static_routes.read().unwrap_or_else(|p| p.into_inner());
        routes
            .iter()
            .filter_map(|(&target, &next_hop)| {
                (next_hop == disconnected_peer && !peers.contains_key(&target)).then_some(target)
            })
            .map(|target| (target, self.snapshot_routed_target_locked(target)))
            .collect()
    }

    // ── Node Monitoring (All 4 Endpoints: Context / BlockingCtx / AsyncClient / ScopedActor) ─

    /// Registers a `monitor_node(target_node)` subscription.
    ///
    /// Per SPEC §12.2 / Q77:
    /// - If `target_node == local_node`: no-op (never fires remote `NodeDown`).
    /// - If `target_node` is neither `Ready` nor `Connecting` at registration
    ///   time: immediately invokes `deliver` outside locks with
    ///   `NodeDown { node_id: target_node, error: NoRouteToReceivingNode }`.
    pub(crate) fn register_node_monitor(
        &self,
        local_node: NodeId,
        id: NodeMonitorId,
        target_node: NodeId,
        deliver: NodeDownDeliveryFn,
    ) {
        if target_node == local_node {
            return;
        }

        let is_live_or_connecting = {
            let peers = self.peers.read().unwrap_or_else(|p| p.into_inner());
            let connecting = self
                .connecting_nodes
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            let routed_live = self
                .static_routes
                .read()
                .unwrap_or_else(|p| p.into_inner())
                .get(&target_node)
                .is_some_and(|nh| peers.contains_key(nh));
            let live = peers.contains_key(&target_node)
                || connecting.contains_key(&target_node)
                || routed_live;
            if live {
                let mut mons = self.node_monitors.lock().unwrap_or_else(|p| p.into_inner());
                mons.insert(id, target_node, deliver);
                return;
            }
            false
        };

        if !is_live_or_connecting {
            deliver(NodeDown {
                node_id: target_node,
                error: ActorError::new(ErrorCode::NoRouteToReceivingNode),
            });
        }
    }

    /// Cancels a previously registered node monitor.
    pub(crate) fn demonitor_node(&self, id: NodeMonitorId) {
        let mut mons = self.node_monitors.lock().unwrap_or_else(|p| p.into_inner());
        mons.remove(id);
    }

    fn take_node_monitors_for_peer(&self, node_id: NodeId) -> Vec<NodeDownDeliveryFn> {
        let mut mons = self.node_monitors.lock().unwrap_or_else(|p| p.into_inner());
        mons.take_for_peer(node_id)
    }

    fn dispatch_node_down(matching: Vec<NodeDownDeliveryFn>, node_id: NodeId, error: ActorError) {
        for cb in matching {
            cb(NodeDown {
                node_id,
                error: error.clone(),
            });
        }
    }

    pub(crate) fn notify_node_down(&self, node_id: NodeId, error: ActorError) {
        let matching = self.take_node_monitors_for_peer(node_id);
        Self::dispatch_node_down(matching, node_id, error);
    }

    /// Closes all active listening sockets and aborts all in-flight inbound
    /// handshakes immediately upon entering shutdown `Draining` (SPEC §2.8 Step 2,
    /// `V02-H13`) while leaving active peer connections open so in-flight
    /// responses finish during graceful drain.
    pub(crate) fn close_listeners(&self) {
        let listener_entries: Vec<ListenerEntry> = {
            let mut listeners = self.listeners.lock().unwrap_or_else(|p| p.into_inner());
            self.listener_order
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .clear();
            listeners.drain().map(|(_, e)| e).collect()
        };
        for entry in listener_entries {
            entry.abort_all();
        }
    }

    /// Closes all listeners and peer connections during `ActorSystem::shutdown()`.
    pub(crate) fn shutdown(&self) {
        self.close_listeners();

        let conns: Vec<(NodeId, Arc<ConnectionHandle>)> = {
            let mut peers = self.peers.write().unwrap_or_else(|p| p.into_inner());
            self.connecting_nodes
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .clear();
            peers.drain().map(|(nid, rec)| (nid, rec.active)).collect()
        };
        for (nid, conn) in conns {
            conn.cancel_offloads();
            conn.close();
            self.notify_node_down(nid, ActorError::new(ErrorCode::ActorSystemShutdown));
        }
        // Drain ALL residual node monitors (including monitors registered on
        // `Connecting` peers not yet present in `self.peers`) so no waiter hangs
        // after shutdown!
        let residual_monitors: Vec<(NodeId, NodeDownDeliveryFn)> = {
            let mut mons = self.node_monitors.lock().unwrap_or_else(|p| p.into_inner());
            mons.drain_all()
        };
        for (nid, cb) in residual_monitors {
            cb(NodeDown {
                node_id: nid,
                error: ActorError::new(ErrorCode::ActorSystemShutdown),
            });
        }
        self.static_routes
            .write()
            .unwrap_or_else(|p| p.into_inner())
            .clear();
        self.endpoint_to_peer
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clear();
        self.host_to_peer
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clear();
        self.delegate_relays.fail_all(RequestError::SystemShutdown);
        self.service_client
            .fail_all(ActorError::new(ErrorCode::ActorSystemShutdown));
        self.spawn_serv.clear_all();
        self.link_sessions.clear_all();
        self.proxy_registry.clear_all();
        self.export_table.clear_all();
    }
}

fn is_retryable_connect_error(code: ErrorCode) -> bool {
    matches!(
        code,
        ErrorCode::ConnectionTimeout
            | ErrorCode::NoRouteToReceivingNode
            | ErrorCode::RemoteLinkUnreachable
    )
}

fn apply_jitter(base: Duration, jitter_percent: u8) -> Duration {
    if jitter_percent == 0 || base.is_zero() {
        return base;
    }
    let mut raw = [0u8; 8];
    let _ = getrandom::getrandom(&mut raw);
    let rand_u64 = u64::from_le_bytes(raw);
    let base_ms = base.as_millis() as i128;
    let span = (base_ms * i128::from(jitter_percent)) / 100;
    if span == 0 {
        return base;
    }
    let offset = ((rand_u64 as i128) % (2 * span + 1)) - span;
    let jittered = (base_ms + offset).max(1) as u64;
    Duration::from_millis(jittered)
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    use bytes::Bytes;
    use tokio::io::AsyncWriteExt;
    use tokio::net::TcpListener;
    use tokio::sync::Notify;

    use crate::actor::{Actor, Context, HandlerDispatch, NodeDown};
    use crate::blocking::{BlockingActor, BlockingCtx, BlockingEvent};
    use crate::codec::{DecodeCtx, EncodeCtx};
    use crate::config::{
        ActorSystemConfig, BlockingOptions, ConnectConfig, ListenConfig, RetryPolicy,
    };
    use crate::constants::{MAX_HANDSHAKE_FRAME_SIZE, WIRE_PROTOCOL_VERSION};
    use crate::error::{ActorError, ErrorCode, RequestError, SendError};
    use crate::id::{
        ApplicationId, CodecId, DeterministicIdentityGenerator, InstanceNonce, NodeId, ProtocolId,
        ProtocolVersion,
    };
    use crate::mailbox::Priority;
    use crate::protocol::{Payload, Protocol};
    use crate::remote::frame::{FrameDecoder, HandshakeFrame, WireFrame};
    use crate::request::promise::RawReplyRoute;
    use crate::runtime::ActorSystem;

    fn sys_with_id(node_id: u64, nonce: u64, app_id: u64) -> ActorSystem {
        let cfg = ActorSystemConfig {
            application_id: ApplicationId::new(app_id),
            node_id_generator: Some(DeterministicIdentityGenerator::new(node_id, nonce).into_arc()),
            ..Default::default()
        };
        ActorSystem::new(cfg).expect("create system")
    }

    // Minimal protocol for Event & Blocking node-monitor test actors
    enum WatchProto {}

    impl Protocol for WatchProto {
        const WIRE_NAME: &'static str = "WatchProto";
        const PROTOCOL_ID: ProtocolId = ProtocolId::new(0x5210_0001);
        const PROTOCOL_VERSION: ProtocolVersion = ProtocolVersion::new(1);
        const CODEC_ID: CodecId = CodecId::WINCODE_SERDE;
        type BlockingMessage = ();

        fn into_blocking_message(_payload: Payload<Self>, _reply: Option<RawReplyRoute>) {}
    }

    struct EventNodeWatcher {
        target: NodeId,
        received: Arc<Mutex<Vec<NodeDown>>>,
        notified: Arc<Notify>,
    }

    impl Actor for EventNodeWatcher {
        type Protocol = WatchProto;

        async fn on_start(&mut self, ctx: &mut Context<Self>) -> Result<(), ActorError> {
            let _ = ctx.monitor_node(self.target);
            Ok(())
        }

        fn on_node_down(&mut self, _ctx: &mut Context<Self>, down: NodeDown) {
            self.received.lock().unwrap().push(down);
            self.notified.notify_waiters();
        }
    }

    impl HandlerDispatch for EventNodeWatcher {
        const IS_SYNC: bool = true;

        fn dispatch_sync(
            &mut self,
            _ctx: &mut Context<Self>,
            _payload: Payload<WatchProto>,
            _reply: Option<RawReplyRoute>,
        ) {
        }

        async fn dispatch_async(
            &mut self,
            _ctx: &mut Context<Self>,
            _payload: Payload<WatchProto>,
            _reply: Option<RawReplyRoute>,
        ) {
        }
    }

    struct BlockingNodeWatcher {
        target: NodeId,
        received: Arc<Mutex<Vec<NodeDown>>>,
        ready: Arc<Notify>,
        done: Arc<Notify>,
    }

    impl BlockingActor for BlockingNodeWatcher {
        type Protocol = WatchProto;

        fn on_start(&mut self, ctx: &mut BlockingCtx<Self>) -> Result<(), ActorError> {
            let _ = ctx.monitor_node(self.target);
            self.ready.notify_waiters();
            Ok(())
        }

        fn run(&mut self, ctx: &mut BlockingCtx<Self>) {
            loop {
                match ctx.receive() {
                    BlockingEvent::NodeDown(nd) => {
                        self.received.lock().unwrap().push(nd);
                        self.done.notify_waiters();
                    }
                    BlockingEvent::Stop(_) => break,
                    _ => {}
                }
            }
        }
    }

    #[tokio::test]
    async fn tcp_connect_self_connect_and_identity_mismatches() {
        let sys_a = sys_with_id(10, 1001, 42);
        let sys_b = sys_with_id(20, 2002, 42);
        let sys_wrong_app = sys_with_id(30, 3003, 999);
        let sys_colliding_id = sys_with_id(10, 9999, 42);

        let ep_a = sys_a
            .open(ListenConfig::tcp(SocketAddr::new(
                IpAddr::V4(Ipv4Addr::LOCALHOST),
                0,
            )))
            .await
            .expect("open A");
        let ep_b = sys_b
            .open(ListenConfig::tcp(SocketAddr::new(
                IpAddr::V4(Ipv4Addr::LOCALHOST),
                0,
            )))
            .await
            .expect("open B");

        // 1. Self-connect short-circuits and returns local NodeId without peer slot.
        let self_id = sys_a.connect(ep_a.addr).await.expect("self connect ok");
        assert_eq!(self_id, sys_a.node_id());
        assert_eq!(sys_a.active_connection_count(), 0);

        // 2. Normal TCP connect returns verified peer NodeId.
        let peer_id = sys_a.connect(ep_b.addr).await.expect("connect A -> B");
        assert_eq!(peer_id, sys_b.node_id());
        assert_eq!(sys_a.active_connection_count(), 1);
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert_eq!(sys_b.active_connection_count(), 1);

        // 3. ApplicationIdMismatch rejected cleanly.
        let err = sys_wrong_app
            .connect(ep_a.addr)
            .await
            .expect_err("wrong app id must fail");
        assert_eq!(err.code, ErrorCode::ApplicationIdMismatch);

        // 4. Same NodeId + different InstanceNonce -> NodeIdCollision!
        let err = sys_colliding_id
            .connect(ep_a.addr)
            .await
            .expect_err("NodeId collision must fail");
        assert_eq!(err.code, ErrorCode::NodeIdCollision);

        // 5. Close listener cleanly.
        sys_a.close(ep_a).await.expect("close A");
        assert!(sys_a.close(ep_a).await.is_err());

        sys_a.shutdown().await.unwrap();
        sys_b.shutdown().await.unwrap();
        sys_wrong_app.shutdown().await.unwrap();
        sys_colliding_id.shutdown().await.unwrap();
    }

    #[tokio::test]
    async fn bidirectional_concurrent_connect_dedup_keeps_smaller_node_id_initiator() {
        for round in 0..5u64 {
            let sys_small = sys_with_id(100 + round * 10, 1000 + round, 77);
            let sys_large = sys_with_id(200 + round * 10, 2000 + round, 77);

            let ep_small = sys_small
                .open(ListenConfig::tcp(SocketAddr::new(
                    IpAddr::V4(Ipv4Addr::LOCALHOST),
                    0,
                )))
                .await
                .unwrap();
            let ep_large = sys_large
                .open(ListenConfig::tcp(SocketAddr::new(
                    IpAddr::V4(Ipv4Addr::LOCALHOST),
                    0,
                )))
                .await
                .unwrap();

            // Simultaneous bidirectional connect!
            let (res_s, res_l) = tokio::join!(
                sys_small.connect(ep_large.addr),
                sys_large.connect(ep_small.addr)
            );
            assert_eq!(res_s.unwrap(), sys_large.node_id());
            assert_eq!(res_l.unwrap(), sys_small.node_id());

            // Give any superseded secondary socket time to settle and verify convergence.
            tokio::time::sleep(Duration::from_millis(160)).await;

            assert_eq!(sys_small.active_connection_count(), 1);
            assert_eq!(sys_large.active_connection_count(), 1);

            let conn_on_small = sys_small
                .remote_manager()
                .get_connection(sys_large.node_id())
                .expect("small has conn to large");
            let conn_on_large = sys_large
                .remote_manager()
                .get_connection(sys_small.node_id())
                .expect("large has conn to small");

            // Canonical winner MUST be initiated by `min(small, large) == sys_small`!
            assert!(
                conn_on_small.initiated_by_us(),
                "round {round}: smaller NodeId must hold outbound canonical connection"
            );
            assert!(
                !conn_on_large.initiated_by_us(),
                "round {round}: larger NodeId must hold inbound canonical connection"
            );

            // Register a node monitor AFTER convergence and verify NO spurious NodeDown fires
            // when a redundant duplicate connect happens.
            let client = sys_small.async_client();
            let nm_id = client.monitor_node(sys_large.node_id());
            let dup = sys_large.connect(ep_small.addr).await.unwrap();
            assert_eq!(dup, sys_small.node_id());
            tokio::time::sleep(Duration::from_millis(140)).await;
            assert!(
                tokio::time::timeout(Duration::from_millis(30), client.wait_node_down(nm_id))
                    .await
                    .is_err(),
                "redundant connect must NEVER trigger spurious NodeDown"
            );
            client.demonitor_node(nm_id);

            sys_small.shutdown().await.unwrap();
            sys_large.shutdown().await.unwrap();
        }
    }

    #[tokio::test]
    async fn dual_channel_write_queue_full_never_blocks_control_lane() {
        let mut cfg_a = ActorSystemConfig {
            application_id: ApplicationId::new(55),
            node_id_generator: Some(DeterministicIdentityGenerator::new(1, 11).into_arc()),
            max_frame_size: 64 * 1024,
            max_write_queue_frames: 2,
            max_write_queue_bytes: 64 * 1024,
            ..Default::default()
        };
        cfg_a.heartbeat_interval = Duration::from_secs(5);
        cfg_a.connection_timeout = Duration::from_secs(15);
        let sys_a = ActorSystem::new(cfg_a).unwrap();

        // Raw server that completes handshake but NEVER reads again (creating a real peer).
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let sys_srv_ctx = sys_with_id(2, 22, 55);
        let server_task = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut dec = FrameDecoder::new(MAX_HANDSHAKE_FRAME_SIZE);
            let _client_hs = dec.read_next_frame(&mut sock).await.unwrap().unwrap();
            let mut buf = bytes::BytesMut::new();
            let mut enc = EncodeCtx::new(&sys_srv_ctx);
            WireFrame::ServerHandshake(HandshakeFrame {
                wire_version: WIRE_PROTOCOL_VERSION,
                application_id: ApplicationId::new(55),
                node_id: NodeId::new(2),
                instance_nonce: InstanceNonce::new(22),
                attempt_id: 1,
                advertised_endpoint: None,
            })
            .encode_into(&mut buf, &mut enc)
            .unwrap();
            sock.write_all(&buf).await.unwrap();
            sock.flush().await.unwrap();
            // Keep socket open while test verifies write queue limits.
            tokio::time::sleep(Duration::from_secs(2)).await;
        });

        let peer = sys_a.connect(addr).await.expect("connect to raw peer");
        assert_eq!(peer, NodeId::new(2));

        let conn = sys_a.remote_manager().get_connection(peer).unwrap();

        // Check byte limit rejection (single 70 KiB frame > max_write_queue_bytes 64 KiB).
        let oversized_err =
            conn.try_send_business_bytes(Bytes::from(vec![0xAA; 70 * 1024]), Priority::Normal);
        assert_eq!(oversized_err, Err(SendError::WriteQueueFull));
        assert_eq!(conn.queued_business_frames(), 0);
        assert_eq!(conn.queued_business_bytes(), 0);

        // Control lane MUST remain completely unblocked even when business limit rejects!
        conn.send_control_frame(&WireFrame::Ping { seq: 999 })
            .expect("control fast lane must succeed");

        server_task.abort();
        sys_a.shutdown().await.unwrap();
    }

    #[tokio::test]
    async fn heartbeat_timeout_and_monitor_node_across_all_four_endpoints() {
        let cfg_a = ActorSystemConfig {
            application_id: ApplicationId::new(88),
            node_id_generator: Some(DeterministicIdentityGenerator::new(10, 100).into_arc()),
            heartbeat_interval: Duration::from_millis(40),
            connection_timeout: Duration::from_millis(160),
            ..Default::default()
        };
        let sys_a = ActorSystem::new(cfg_a).unwrap();

        let cfg_b = ActorSystemConfig {
            application_id: ApplicationId::new(88),
            node_id_generator: Some(DeterministicIdentityGenerator::new(20, 200).into_arc()),
            heartbeat_interval: Duration::from_millis(40),
            connection_timeout: Duration::from_millis(160),
            ..Default::default()
        };
        let sys_b = ActorSystem::new(cfg_b).unwrap();

        // 1. Healthy connection stays alive well beyond `connection_timeout` via Ping/Pong.
        let ep_b = sys_b
            .open(ListenConfig::tcp(SocketAddr::new(
                IpAddr::V4(Ipv4Addr::LOCALHOST),
                0,
            )))
            .await
            .unwrap();
        let peer_b = sys_a.connect(ep_b.addr).await.unwrap();
        assert_eq!(peer_b, sys_b.node_id());
        tokio::time::sleep(Duration::from_millis(320)).await;
        assert_eq!(
            sys_a.active_connection_count(),
            1,
            "healthy Ping/Pong peer must stay connected past connection_timeout"
        );

        // 2. Monitoring disconnected node immediately fires NodeDown(NoRouteToReceivingNode);
        //    monitoring local node is a silent no-op.
        let client_imm = sys_a.async_client();
        let missing_nm = client_imm.monitor_node(NodeId::new(9999));
        let nd_imm = client_imm
            .wait_node_down(missing_nm)
            .await
            .expect("immediate NodeDown");
        assert_eq!(nd_imm.node_id, NodeId::new(9999));
        assert_eq!(nd_imm.error.code, ErrorCode::NoRouteToReceivingNode);

        let local_nm = client_imm.monitor_node(sys_a.node_id());
        assert!(
            tokio::time::timeout(
                Duration::from_millis(30),
                client_imm.wait_node_down(local_nm),
            )
            .await
            .is_err(),
            "local node monitor must never fire"
        );
        client_imm.demonitor_node(local_nm);

        // 3. Silent raw peer (completes handshake, drops all Pings without Pong) ->
        //    triggers `ConnectionTimeout` and fans out `NodeDown` to ALL 4 endpoints!
        let silent_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let silent_addr = silent_listener.local_addr().unwrap();
        let silent_ctx = sys_with_id(30, 300, 88);
        let saw_ping = Arc::new(AtomicBool::new(false));
        let saw_ping_srv = Arc::clone(&saw_ping);
        let silent_task = tokio::spawn(async move {
            let (mut sock, _) = silent_listener.accept().await.unwrap();
            let mut dec = FrameDecoder::new(MAX_HANDSHAKE_FRAME_SIZE);
            let _ = dec.read_next_frame(&mut sock).await.unwrap().unwrap();
            let mut buf = bytes::BytesMut::new();
            let mut enc = EncodeCtx::new(&silent_ctx);
            WireFrame::ServerHandshake(HandshakeFrame {
                wire_version: WIRE_PROTOCOL_VERSION,
                application_id: ApplicationId::new(88),
                node_id: NodeId::new(30),
                instance_nonce: InstanceNonce::new(300),
                attempt_id: 1,
                advertised_endpoint: None,
            })
            .encode_into(&mut buf, &mut enc)
            .unwrap();
            sock.write_all(&buf).await.unwrap();
            sock.flush().await.unwrap();

            // Drain incoming Ping frames silently WITHOUT replying Pong!
            let mut dec_ctx = DecodeCtx::new(&silent_ctx);
            while let Ok(Some(raw)) = dec.read_next_frame(&mut sock).await {
                if let Ok(WireFrame::Ping { .. }) = WireFrame::decode_raw(raw, &mut dec_ctx) {
                    saw_ping_srv.store(true, Ordering::Release);
                }
            }
        });

        let silent_node = sys_a.connect(silent_addr).await.unwrap();
        assert_eq!(silent_node, NodeId::new(30));

        // Endpoint 1: Event Actor (`Context::monitor_node`)
        let ev_downs = Arc::new(Mutex::new(Vec::new()));
        let ev_notify = Arc::new(Notify::new());
        let _ev_ref = sys_a
            .spawn_ready(EventNodeWatcher {
                target: silent_node,
                received: Arc::clone(&ev_downs),
                notified: Arc::clone(&ev_notify),
            })
            .await
            .unwrap();

        // Endpoint 2: BlockingActor (`BlockingCtx::monitor_node`)
        let blk_downs = Arc::new(Mutex::new(Vec::new()));
        let blk_ready = Arc::new(Notify::new());
        let blk_done = Arc::new(Notify::new());
        let _blk_ref = sys_a
            .spawn_blocking_ready(
                BlockingNodeWatcher {
                    target: silent_node,
                    received: Arc::clone(&blk_downs),
                    ready: Arc::clone(&blk_ready),
                    done: Arc::clone(&blk_done),
                },
                BlockingOptions::default(),
            )
            .await
            .unwrap();

        // Endpoint 3: AsyncClient (`AsyncClient::monitor_node`)
        let async_client = sys_a.async_client();
        let ac_nm = async_client.monitor_node(silent_node);

        // Endpoint 4: ScopedActor (`ScopedActor::monitor_node` on dedicated OS thread)
        let sys_for_scoped = sys_a.clone();
        let scoped_join = std::thread::spawn(move || {
            let scoped = sys_for_scoped.scoped();
            let sid = scoped.monitor_node(silent_node);
            scoped.wait_node_down_timeout(sid, Duration::from_secs(2))
        });

        // Wait for heartbeat timeout (~160ms) to trigger NodeDown across all 4 endpoints!
        let ac_down =
            tokio::time::timeout(Duration::from_secs(2), async_client.wait_node_down(ac_nm))
                .await
                .expect("AsyncClient wait_node_down timed out")
                .expect("AsyncClient NodeDown ok");
        assert_eq!(ac_down.node_id, silent_node);
        assert_eq!(ac_down.error.code, ErrorCode::ConnectionTimeout);

        // Wait briefly for Event & Blocking actors to process control signal
        let deadline = tokio::time::Instant::now() + Duration::from_secs(1);
        while ev_downs.lock().unwrap().is_empty() && tokio::time::Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        while blk_downs.lock().unwrap().is_empty() && tokio::time::Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }

        {
            let ev_list = ev_downs.lock().unwrap();
            assert_eq!(ev_list.len(), 1);
            assert_eq!(ev_list[0].node_id, silent_node);
            assert_eq!(ev_list[0].error.code, ErrorCode::ConnectionTimeout);
        }

        {
            let blk_list = blk_downs.lock().unwrap();
            assert_eq!(blk_list.len(), 1);
            assert_eq!(blk_list[0].node_id, silent_node);
            assert_eq!(blk_list[0].error.code, ErrorCode::ConnectionTimeout);
        }

        let scoped_down = scoped_join
            .join()
            .expect("scoped thread joined")
            .expect("ScopedActor NodeDown ok");
        assert_eq!(scoped_down.node_id, silent_node);
        assert_eq!(scoped_down.error.code, ErrorCode::ConnectionTimeout);

        assert!(
            saw_ping.load(Ordering::Acquire),
            "client must have sent Ping"
        );

        // Verify demonitor_node prevents waiting after cancellation
        let b_nm = async_client.monitor_node(peer_b);
        async_client.demonitor_node(b_nm);
        assert_eq!(
            async_client.wait_node_down(b_nm).await,
            Err(RequestError::BrokenPromise)
        );

        silent_task.abort();
        sys_a.shutdown().await.unwrap();
        sys_b.shutdown().await.unwrap();
    }

    #[tokio::test]
    async fn connect_with_retry_recovers_and_short_circuits_permanent_errors() {
        let sys_client = sys_with_id(50, 500, 123);
        let sys_server = sys_with_id(60, 600, 123);
        let sys_wrong_app = sys_with_id(70, 700, 999);

        // Pick a free port, release it immediately, then open the server after 80ms!
        let probe = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = probe.local_addr().unwrap();
        drop(probe);

        let server_clone = sys_server.clone();
        let delayed_open = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(80)).await;
            server_clone.open(ListenConfig::tcp(addr)).await.unwrap()
        });

        let policy = RetryPolicy {
            max_attempts: 8,
            initial_backoff: Duration::from_millis(25),
            max_backoff: Duration::from_millis(80),
            multiplier: 2,
            jitter_percent: 20,
        };
        let connected = sys_client
            .connect_with_retry(ConnectConfig::tcp(addr), policy)
            .await
            .expect("retry should recover once server opens");
        assert_eq!(connected, sys_server.node_id());
        let _ep = delayed_open.await.unwrap();

        // Permanent ApplicationIdMismatch must NOT retry (returns quickly!).
        let start = std::time::Instant::now();
        let err = sys_wrong_app
            .connect_with_retry(
                ConnectConfig::tcp(addr),
                RetryPolicy {
                    max_attempts: 5,
                    initial_backoff: Duration::from_secs(2),
                    max_backoff: Duration::from_secs(5),
                    multiplier: 2,
                    jitter_percent: 0,
                },
            )
            .await
            .expect_err("wrong app id must fail immediately");
        assert_eq!(err.code, ErrorCode::ApplicationIdMismatch);
        assert!(
            start.elapsed() < Duration::from_millis(500),
            "non-retryable error must abort without sleeping backoff"
        );

        sys_client.shutdown().await.unwrap();
        sys_server.shutdown().await.unwrap();
        sys_wrong_app.shutdown().await.unwrap();
    }

    #[cfg(feature = "tls")]
    #[tokio::test]
    async fn tls_mtls_open_and_connect_roundtrip() {
        use std::net::IpAddr;

        use rcgen::{
            BasicConstraints, CertificateParams, DistinguishedName, IsCa, KeyPair, SanType,
        };

        use crate::config::{TlsCaBundle, TlsClientConfig, TlsIdentity, TlsServerConfig};

        let mut ca_params = CertificateParams::default();
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let mut ca_dn = DistinguishedName::new();
        ca_dn.push(rcgen::DnType::CommonName, "RAF Manager Test CA");
        ca_params.distinguished_name = ca_dn;
        let ca_key = KeyPair::generate().unwrap();
        let ca_cert = ca_params.self_signed(&ca_key).unwrap();
        let ca_pem = ca_cert.pem();

        let sign_leaf = |cn: &str| -> (String, String) {
            let mut p = CertificateParams::default();
            let mut dn = DistinguishedName::new();
            dn.push(rcgen::DnType::CommonName, cn);
            p.distinguished_name = dn;
            p.subject_alt_names = vec![SanType::IpAddress(IpAddr::V4(Ipv4Addr::LOCALHOST))];
            let kp = KeyPair::generate().unwrap();
            let cert = p.signed_by(&kp, &ca_cert, &ca_key).unwrap();
            (cert.pem(), kp.serialize_pem())
        };

        let (srv_cert, srv_key) = sign_leaf("srv");
        let (cli_cert, cli_key) = sign_leaf("cli");

        let sys_srv = sys_with_id(801, 8001, 321);
        let sys_cli = sys_with_id(802, 8002, 321);

        let srv_tls = TlsServerConfig::new(
            TlsIdentity::from_pem(srv_cert.as_bytes(), srv_key.as_bytes()).unwrap(),
        )
        .with_client_ca(TlsCaBundle::from_pem(ca_pem.as_bytes()).unwrap());
        let ep = sys_srv
            .open(ListenConfig::tls(
                SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
                srv_tls,
            ))
            .await
            .expect("open mTLS listener");
        assert_eq!(ep.transport, crate::remote::TransportKind::Tls);

        let cli_tls = TlsClientConfig::new(TlsCaBundle::from_pem(ca_pem.as_bytes()).unwrap())
            .with_identity(TlsIdentity::from_pem(cli_cert.as_bytes(), cli_key.as_bytes()).unwrap());
        let peer = sys_cli
            .connect(ConnectConfig::tls(ep.addr, cli_tls))
            .await
            .expect("mTLS connect ok");
        assert_eq!(peer, sys_srv.node_id());
        assert_eq!(sys_cli.active_connection_count(), 1);

        sys_cli.shutdown().await.unwrap();
        sys_srv.shutdown().await.unwrap();
    }

    #[tokio::test]
    async fn resolve_wire_ref_enforces_export_table_and_stale_gen_never_evicts_live_proxy() {
        use crate::codec::{RemoteProtocol, WireActorRef};
        use crate::id::{ExportGeneration, VariantId};
        use crate::remote::{AdvertisedEndpoint, TransportKind};
        use crate::request::anon_mail;

        #[derive(Clone, Debug)]
        enum IsoProto {
            Ping,
        }
        impl Protocol for IsoProto {
            const WIRE_NAME: &'static str = "raf.test.iso.v1";
            const PROTOCOL_ID: ProtocolId = crate::protocol::stable_protocol_id(Self::WIRE_NAME);
            const PROTOCOL_VERSION: ProtocolVersion = ProtocolVersion::V1;
            const CODEC_ID: CodecId = CodecId::RAF_BINARY;
            type BlockingMessage = Self;
            fn into_blocking_message(payload: Payload<Self>, _: Option<RawReplyRoute>) -> Self {
                match payload {
                    Payload::Owned(v) => v,
                    Payload::Shared(_) => Self::Ping,
                }
            }
        }
        impl crate::protocol::OneWayMessage<IsoProto> for IsoProto {
            fn into_protocol(self) -> IsoProto {
                self
            }
        }
        impl RemoteProtocol for IsoProto {
            fn encode_variant(
                _: &Self,
                _: &mut bytes::BytesMut,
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
        struct IsoActor;
        impl Actor for IsoActor {
            type Protocol = IsoProto;
        }
        impl HandlerDispatch for IsoActor {
            const IS_SYNC: bool = true;
            fn dispatch_sync(
                &mut self,
                _: &mut Context<Self>,
                _: Payload<IsoProto>,
                _: Option<RawReplyRoute>,
            ) {
            }
            async fn dispatch_async(
                &mut self,
                _: &mut Context<Self>,
                _: Payload<IsoProto>,
                _: Option<RawReplyRoute>,
            ) {
            }
        }

        let sys_a = sys_with_id(910, 9101, 444);
        let sys_b = sys_with_id(920, 9201, 444);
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
        let peer_b = sys_a.connect(ConnectConfig::tcp(ep_b.addr)).await.unwrap();
        assert_eq!(peer_b, sys_b.node_id());

        // 1. CRITICAL #3: Private unexported local actor MUST NOT be resolved by
        //    forged local WireActorRef via `resolve_wire_actor_ref`!
        let private_actor = sys_a.spawn_ready(IsoActor).await.unwrap();
        let forged_local = WireActorRef {
            addr: private_actor.addr(),
            protocol_id: IsoProto::PROTOCOL_ID,
            export_gen: ExportGeneration::INITIAL,
            endpoint: ep_a,
            advertised_host: None,
        };
        let resolved = sys_a
            .remote_manager()
            .resolve_wire_actor_ref::<IsoProto>(&sys_a, forged_local)
            .expect("returns stopped ref rather than error");
        assert_eq!(
            anon_mail(IsoProto::Ping).send(&resolved),
            Err(SendError::ActorStopped),
            "forged local WireActorRef for private actor must resolve as stopped"
        );
        // Live private actor itself is still unaffected.
        anon_mail(IsoProto::Ping).send(&private_actor).unwrap();

        // 2. CRITICAL #7: Stale WireActorRef (gen 0) must NOT evict live proxy (gen 1),
        //    and stale ProxyUnwatch (gen 0) must NOT remove a gen 1 watcher!
        let target_b = sys_b.spawn_ready(IsoActor).await.unwrap();
        sys_b.publish(target_b.clone(), ep_b).await.unwrap();
        sys_b.unpublish(&target_b).unwrap();
        // Republish bumps ExportGeneration 0 -> 1!
        sys_b.publish(target_b.clone(), ep_b).await.unwrap();

        let live_proxy = sys_a
            .remote_actor::<IsoProto>(ConnectConfig::tcp(ep_b.addr))
            .await
            .unwrap();
        let stale_wire = WireActorRef {
            addr: target_b.addr(),
            protocol_id: IsoProto::PROTOCOL_ID,
            export_gen: ExportGeneration::INITIAL, // gen 0 < live gen 1
            endpoint: AdvertisedEndpoint {
                addr: ep_b.addr,
                transport: TransportKind::Tcp,
            },
            advertised_host: None,
        };
        let stale_ref = sys_a
            .remote_manager()
            .resolve_wire_actor_ref::<IsoProto>(&sys_a, stale_wire)
            .expect("stale wire returns standalone closed ref");
        assert_eq!(
            anon_mail(IsoProto::Ping).send(&stale_ref),
            Err(SendError::ActorUnpublished),
            "stale WireActorRef must immediately behave as unpublished"
        );
        // Live gen=1 proxy in ProxyRegistry must remain intact & usable!
        anon_mail(IsoProto::Ping)
            .send(&live_proxy)
            .expect("live gen=1 proxy must not be evicted by stale gen=0 ref");

        // Stale ProxyUnwatch (gen 0) on B must NOT strip A's gen 1 watcher!
        sys_b.remote_manager().export_table().remove_proxy_watcher(
            target_b.addr().actor_id,
            ExportGeneration::INITIAL,
            sys_a.node_id(),
        );
        let ac = sys_a.async_client();
        let mid = ac.monitor(&live_proxy);
        sys_b.unpublish(&target_b).unwrap();
        let down = tokio::time::timeout(Duration::from_secs(2), ac.wait_down(mid))
            .await
            .expect("watcher must still receive ActorUnpublished after stale ProxyUnwatch(gen=0)")
            .unwrap();
        assert!(matches!(
            down.reason,
            crate::error::ExitReason::Failed(ref e) if e.code == ErrorCode::ActorUnpublished
        ));

        sys_a.shutdown().await.unwrap();
        sys_b.shutdown().await.unwrap();
    }

    #[tokio::test]
    async fn concurrent_same_direction_connect_storm_dedups_without_split_brain() {
        let sys_a = sys_with_id(930, 9301, 445);
        let sys_b = sys_with_id(940, 9401, 445);
        let ep_b = sys_b
            .open(ListenConfig::tcp(SocketAddr::new(
                IpAddr::V4(Ipv4Addr::LOCALHOST),
                0,
            )))
            .await
            .unwrap();

        let mut tasks = Vec::new();
        for _ in 0..6 {
            let sa = sys_a.clone();
            tasks.push(tokio::spawn(async move {
                sa.connect(ConnectConfig::tcp(ep_b.addr)).await
            }));
        }
        for t in tasks {
            let nid = t.await.unwrap().expect("concurrent connect must succeed");
            assert_eq!(nid, sys_b.node_id());
        }

        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(sys_a.active_connection_count(), 1);
        assert_eq!(sys_b.active_connection_count(), 1);

        sys_a.shutdown().await.unwrap();
        sys_b.shutdown().await.unwrap();
    }

    #[tokio::test]
    async fn s48_retire_writes_half_close_drains_in_flight_responses_zero_loss_on_reconnect() {
        use crate::actor::{Actor, Context};
        use crate::codec::{DecodeCtx, EncodeCtx, RemoteProtocol, WireDecode, WireEncode};
        use crate::id::{CodecId, ProtocolId, ProtocolVersion, VariantId};
        use crate::protocol::{
            Payload, Protocol, RequestMessage, stable_protocol_id, stable_variant_id,
        };
        use crate::request::promise::RawReplyRoute;
        use crate::{DispatchMode, HandlerDispatch};
        use bytes::BytesMut;
        use std::time::Instant;

        #[derive(Clone, Debug)]
        struct DelayedEcho(u32);

        #[derive(Clone, Debug)]
        enum SlowEchoProto {
            DelayedEcho(DelayedEcho),
        }

        const ECHO_VID: VariantId = stable_variant_id("raf.test.s48.slow_echo", "DelayedEcho");

        impl Protocol for SlowEchoProto {
            const WIRE_NAME: &'static str = "raf.test.s48.slow_echo";
            const PROTOCOL_ID: ProtocolId = stable_protocol_id(Self::WIRE_NAME);
            const PROTOCOL_VERSION: ProtocolVersion = ProtocolVersion::V1;
            const CODEC_ID: CodecId = CodecId::RAF_BINARY;
            type BlockingMessage = Self;
            fn into_blocking_message(
                payload: Payload<Self>,
                _reply_route: Option<RawReplyRoute>,
            ) -> Self::BlockingMessage {
                match payload {
                    Payload::Owned(v) => v,
                    Payload::Shared(a) => (*a).clone(),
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

        impl RequestMessage<SlowEchoProto> for DelayedEcho {
            type Reply = u32;
            const VARIANT_ID: VariantId = ECHO_VID;
            fn into_protocol(self) -> SlowEchoProto {
                SlowEchoProto::DelayedEcho(self)
            }
            fn decode_remote_reply(
                src: &mut &[u8],
                ctx: &mut DecodeCtx<'_>,
            ) -> Result<Self::Reply, ActorError> {
                u32::wire_decode(src, ctx)
            }
        }

        impl RemoteProtocol for SlowEchoProto {
            fn encode_variant(
                msg: &Self,
                dst: &mut BytesMut,
                ctx: &mut EncodeCtx<'_>,
            ) -> Result<VariantId, ActorError> {
                match msg {
                    Self::DelayedEcho(DelayedEcho(v)) => {
                        v.wire_encode(dst, ctx)?;
                        Ok(ECHO_VID)
                    }
                }
            }
            fn decode_variant(
                variant_id: VariantId,
                src: &mut &[u8],
                ctx: &mut DecodeCtx<'_>,
            ) -> Result<Self, ActorError> {
                if variant_id != ECHO_VID {
                    return Err(ActorError::new(ErrorCode::SerializationFailed));
                }
                Ok(Self::DelayedEcho(DelayedEcho(u32::wire_decode(src, ctx)?)))
            }
            fn encode_reply_for_variant(
                variant_id: VariantId,
                reply: &dyn std::any::Any,
                dst: &mut BytesMut,
                ctx: &mut EncodeCtx<'_>,
            ) -> Result<(), ActorError> {
                if variant_id == ECHO_VID
                    && let Some(val) = reply.downcast_ref::<u32>()
                {
                    return val.wire_encode(dst, ctx);
                }
                Err(ActorError::new(ErrorCode::SerializationFailed))
            }
        }

        struct SlowEchoActor;
        impl Actor for SlowEchoActor {
            type Protocol = SlowEchoProto;
        }
        impl HandlerDispatch for SlowEchoActor {
            const IS_SYNC: bool = false;
            const MODE: DispatchMode = DispatchMode::AllAsync;

            fn dispatch_sync(
                &mut self,
                _ctx: &mut Context<Self>,
                _payload: Payload<Self::Protocol>,
                _reply_route: Option<RawReplyRoute>,
            ) {
                unreachable!()
            }

            async fn dispatch_async(
                &mut self,
                _ctx: &mut Context<Self>,
                payload: Payload<Self::Protocol>,
                reply_route: Option<RawReplyRoute>,
            ) {
                let SlowEchoProto::DelayedEcho(DelayedEcho(v)) = payload.as_ref();
                let val = *v;
                // Deliberately hold reply in flight while socket replacement occurs!
                tokio::time::sleep(Duration::from_millis(25)).await;
                if let Some(route) = reply_route {
                    route.deliver(val);
                }
            }
        }

        let sys_a = sys_with_id(950, 9501, 480);
        let sys_b = sys_with_id(960, 9601, 480);
        let ep_b = sys_b
            .open(ListenConfig::tcp(SocketAddr::new(
                IpAddr::V4(Ipv4Addr::LOCALHOST),
                0,
            )))
            .await
            .unwrap();
        let actor_b = sys_b.spawn_ready(SlowEchoActor).await.unwrap();
        sys_b.publish(actor_b, ep_b).await.unwrap();

        let proxy = sys_a
            .remote_actor::<SlowEchoProto>(ConnectConfig::tcp(ep_b.addr))
            .await
            .unwrap();
        let old_conn = sys_a
            .remote_manager()
            .get_connection(sys_b.node_id())
            .expect("initial conn");
        let old_attempt = old_conn.attempt_id();

        let ac = sys_a.async_client();
        let node_mon = ac.monitor_node(sys_b.node_id());

        // Fire 32 concurrent in-flight requests whose responses will arrive on the
        // old/new sockets across a same-direction socket supersession!
        let mut futs = Vec::with_capacity(32);
        for i in 0..32u32 {
            let ac_c = ac.clone();
            let p_c = proxy.clone();
            futs.push(tokio::spawn(async move {
                (
                    i,
                    ac_c.mail(DelayedEcho(i))
                        .request(&p_c, Duration::from_secs(5))
                        .await,
                )
            }));
        }

        // Wait briefly so requests are on the wire / in server handler, then
        // force a genuine fresh same-direction reconnect (clearing endpoint cache
        // first so `connect` opens a brand-new TCP socket and supersedes `old_conn`!).
        tokio::time::sleep(Duration::from_millis(5)).await;
        sys_a
            .remote_manager()
            .endpoint_to_peer
            .lock()
            .unwrap()
            .clear();
        let nid = sys_a.connect(ConnectConfig::tcp(ep_b.addr)).await.unwrap();
        assert_eq!(nid, sys_b.node_id());

        let new_conn = sys_a
            .remote_manager()
            .get_connection(sys_b.node_id())
            .expect("superseding conn");
        assert_ne!(new_conn.attempt_id(), old_attempt);
        assert!(old_conn.is_writes_retired());

        // Every single one of the 32 in-flight requests MUST succeed with ZERO drops!
        for h in futs {
            let (i, res) = h.await.unwrap();
            assert_eq!(res.expect("zero lost responses on retire_writes"), i);
        }

        // Old socket drains to EOF cleanly well before the 2s grace ceiling!
        let dl = Instant::now() + Duration::from_secs(1);
        while !old_conn.is_closed() && Instant::now() < dl {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert!(
            old_conn.is_closed(),
            "old half-closed socket must reach EOF and close cleanly"
        );

        // Zero spurious NodeDown fired for superseded connection!
        assert!(
            tokio::time::timeout(Duration::from_millis(40), ac.wait_node_down(node_mon))
                .await
                .is_err(),
            "superseded connection half-close must NOT fire NodeDown"
        );

        sys_a.shutdown().await.unwrap();
        sys_b.shutdown().await.unwrap();
    }

    #[tokio::test]
    async fn s48_large_frame_decode_offload_preserves_fifo_order_and_keeps_ping_pong_under_5ms() {
        use crate::actor::{Actor, Context};
        use crate::codec::{DecodeCtx, EncodeCtx, RemoteProtocol, WireDecode, WireEncode};
        use crate::id::{CodecId, ProtocolId, ProtocolVersion, VariantId};
        use crate::protocol::{
            OneWayMessage, Payload, Protocol, RequestMessage, stable_protocol_id, stable_variant_id,
        };
        use crate::request::promise::RawReplyRoute;
        use bytes::BytesMut;

        #[derive(Clone, Debug)]
        struct HeavyChunk {
            seq: u32,
            blob: bytes::Bytes,
        }

        #[derive(Clone, Debug)]
        struct SmallMark(u32);

        #[derive(Clone, Debug)]
        struct GetSeqLog;

        #[derive(Clone, Debug)]
        enum LargeOffloadProto {
            Heavy(HeavyChunk),
            Small(SmallMark),
            GetLog(GetSeqLog),
        }

        const HEAVY_VID: VariantId = stable_variant_id("raf.test.s48.large_offload", "Heavy");
        const SMALL_VID: VariantId = stable_variant_id("raf.test.s48.large_offload", "Small");
        const LOG_VID: VariantId = stable_variant_id("raf.test.s48.large_offload", "GetLog");

        impl Protocol for LargeOffloadProto {
            const WIRE_NAME: &'static str = "raf.test.s48.large_offload";
            const PROTOCOL_ID: ProtocolId = stable_protocol_id(Self::WIRE_NAME);
            const PROTOCOL_VERSION: ProtocolVersion = ProtocolVersion::V1;
            const CODEC_ID: CodecId = CodecId::RAF_BINARY;
            type BlockingMessage = Self;
            fn into_blocking_message(
                payload: Payload<Self>,
                _reply_route: Option<RawReplyRoute>,
            ) -> Self::BlockingMessage {
                match payload {
                    Payload::Owned(v) => v,
                    Payload::Shared(a) => (*a).clone(),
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

        impl OneWayMessage<LargeOffloadProto> for HeavyChunk {
            fn into_protocol(self) -> LargeOffloadProto {
                LargeOffloadProto::Heavy(self)
            }
        }

        impl OneWayMessage<LargeOffloadProto> for SmallMark {
            fn into_protocol(self) -> LargeOffloadProto {
                LargeOffloadProto::Small(self)
            }
        }

        impl RequestMessage<LargeOffloadProto> for GetSeqLog {
            type Reply = Vec<u32>;
            const VARIANT_ID: VariantId = LOG_VID;
            fn into_protocol(self) -> LargeOffloadProto {
                LargeOffloadProto::GetLog(self)
            }
            fn decode_remote_reply(
                src: &mut &[u8],
                ctx: &mut DecodeCtx<'_>,
            ) -> Result<Self::Reply, ActorError> {
                Vec::<u32>::wire_decode(src, ctx)
            }
        }

        impl RemoteProtocol for LargeOffloadProto {
            fn encode_variant(
                msg: &Self,
                dst: &mut BytesMut,
                ctx: &mut EncodeCtx<'_>,
            ) -> Result<VariantId, ActorError> {
                match msg {
                    Self::Heavy(c) => {
                        c.seq.wire_encode(dst, ctx)?;
                        let len = u32::try_from(c.blob.len())
                            .map_err(|_| ActorError::new(ErrorCode::FrameTooLarge))?;
                        ctx.check_and_reserve(dst, 4 + c.blob.len())?;
                        dst.extend_from_slice(&len.to_le_bytes());
                        dst.extend_from_slice(&c.blob);
                        Ok(HEAVY_VID)
                    }
                    Self::Small(SmallMark(s)) => {
                        s.wire_encode(dst, ctx)?;
                        Ok(SMALL_VID)
                    }
                    Self::GetLog(_) => Ok(LOG_VID),
                }
            }

            fn decode_variant(
                variant_id: VariantId,
                src: &mut &[u8],
                ctx: &mut DecodeCtx<'_>,
            ) -> Result<Self, ActorError> {
                if variant_id == HEAVY_VID {
                    let seq = u32::wire_decode(src, ctx)?;
                    if src.len() < 4 {
                        return Err(ActorError::new(ErrorCode::SerializationFailed));
                    }
                    let len = u32::from_le_bytes([src[0], src[1], src[2], src[3]]) as usize;
                    *src = &src[4..];
                    if src.len() < len {
                        return Err(ActorError::new(ErrorCode::SerializationFailed));
                    }
                    let blob = bytes::Bytes::copy_from_slice(&src[..len]);
                    *src = &src[len..];
                    // Simulate heavy 40ms CPU decoding work on the 8 MiB payload!
                    // Without offload, this would block `run_reader_loop` and push
                    // Ping/Pong RTT to >= 40ms–120ms; WITH offload on `spawn_blocking`,
                    // Ping/Pong stays < 5ms!
                    std::thread::sleep(Duration::from_millis(40));
                    Ok(Self::Heavy(HeavyChunk { seq, blob }))
                } else if variant_id == SMALL_VID {
                    Ok(Self::Small(SmallMark(u32::wire_decode(src, ctx)?)))
                } else if variant_id == LOG_VID {
                    Ok(Self::GetLog(GetSeqLog))
                } else {
                    Err(ActorError::new(ErrorCode::SerializationFailed))
                }
            }

            fn encode_reply_for_variant(
                variant_id: VariantId,
                reply: &dyn std::any::Any,
                dst: &mut BytesMut,
                ctx: &mut EncodeCtx<'_>,
            ) -> Result<(), ActorError> {
                if variant_id == LOG_VID
                    && let Some(v) = reply.downcast_ref::<Vec<u32>>()
                {
                    return v.wire_encode(dst, ctx);
                }
                Err(ActorError::new(ErrorCode::SerializationFailed))
            }
        }

        struct OffloadReceiver {
            seqs: Vec<u32>,
        }
        impl Actor for OffloadReceiver {
            type Protocol = LargeOffloadProto;
        }
        impl crate::HandlerDispatch for OffloadReceiver {
            const IS_SYNC: bool = true;

            fn dispatch_sync(
                &mut self,
                _ctx: &mut Context<Self>,
                payload: Payload<Self::Protocol>,
                reply_route: Option<RawReplyRoute>,
            ) {
                match payload.as_ref() {
                    LargeOffloadProto::Heavy(c) => {
                        assert_eq!(c.blob.len(), 512 * 1024);
                        self.seqs.push(c.seq);
                    }
                    LargeOffloadProto::Small(SmallMark(s)) => {
                        self.seqs.push(*s);
                    }
                    LargeOffloadProto::GetLog(_) => {
                        if let Some(route) = reply_route {
                            route.deliver(self.seqs.clone());
                        }
                    }
                }
            }

            async fn dispatch_async(
                &mut self,
                _ctx: &mut Context<Self>,
                _payload: Payload<Self::Protocol>,
                _reply_route: Option<RawReplyRoute>,
            ) {
                unreachable!()
            }
        }

        let srv_cfg = ActorSystemConfig {
            application_id: ApplicationId::new(481),
            node_id_generator: Some(DeterministicIdentityGenerator::new(971, 9701).into_arc()),
            max_frame_size: 16 * 1024 * 1024,
            max_write_queue_bytes: 64 * 1024 * 1024,
            large_frame_decode_offload_bytes: Some(256 * 1024),
            ..Default::default()
        };
        let cli_cfg = ActorSystemConfig {
            application_id: ApplicationId::new(481),
            node_id_generator: Some(DeterministicIdentityGenerator::new(972, 9702).into_arc()),
            max_frame_size: 16 * 1024 * 1024,
            max_write_queue_bytes: 64 * 1024 * 1024,
            ..Default::default()
        };

        let srv = ActorSystem::new(srv_cfg).unwrap();
        let cli = ActorSystem::new(cli_cfg).unwrap();
        let ep = srv
            .open(ListenConfig::tcp(SocketAddr::new(
                IpAddr::V4(Ipv4Addr::LOCALHOST),
                0,
            )))
            .await
            .unwrap();
        let recv = srv
            .spawn_ready(OffloadReceiver { seqs: Vec::new() })
            .await
            .unwrap();
        srv.publish(recv, ep).await.unwrap();

        let proxy = cli
            .remote_actor::<LargeOffloadProto>(ConnectConfig::tcp(ep.addr))
            .await
            .unwrap();
        let ac = cli.async_client();

        let conn = cli
            .remote_manager()
            .get_connection(srv.node_id())
            .expect("live connection");
        // Warm up the Ping/Pong loopback control path once before timing (`TEST-001`).
        conn.measure_ping_rtt(Duration::from_secs(1))
            .await
            .expect("warm-up Ping/Pong ok");

        // Interleave THREE 512 KiB (`2x` the 256 KiB offload threshold, 3 * 40ms = 120ms
        // slow-decode window) heavy frames with small marker frames from the same
        // sender (`ac`) to the same receiver (`proxy`)!
        let big_blob = bytes::Bytes::from(vec![0x5Au8; 512 * 1024]);
        ac.mail(HeavyChunk {
            seq: 1,
            blob: big_blob.clone(),
        })
        .send_async(&proxy)
        .await
        .unwrap();
        ac.mail(SmallMark(2)).send(&proxy).unwrap();
        ac.mail(HeavyChunk {
            seq: 3,
            blob: big_blob.clone(),
        })
        .send_async(&proxy)
        .await
        .unwrap();
        ac.mail(SmallMark(4)).send(&proxy).unwrap();
        ac.mail(HeavyChunk {
            seq: 5,
            blob: big_blob,
        })
        .send_async(&proxy)
        .await
        .unwrap();
        ac.mail(SmallMark(6)).send(&proxy).unwrap();

        // Concurrently measure Ping/Pong wire RTT while the server is actively
        // decoding the 3× offloaded heavy frames (total 120ms of blocking CPU work)!
        let mut rtts = Vec::new();
        for _ in 0..5 {
            let rtt = conn
                .measure_ping_rtt(Duration::from_secs(1))
                .await
                .expect("Ping/Pong must succeed immediately under 8 MiB offload");
            rtts.push(rtt);
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        rtts.sort();
        let median_rtt = rtts[rtts.len() / 2];
        // Without offload, the 3× 40ms blocking decode window stalls `run_reader_loop`
        // for >= 40ms–120ms; allowing < 25ms in `cargo test` avoids false flakes
        // under saturated parallel workspace CPU runs while catching any offload regression
        // (`BUG-05`; strict sub-5ms tail-latency gates belong in isolated benchmarks).
        assert!(
            median_rtt < Duration::from_millis(25),
            "median Ping/Pong RTT under large-frame decode bombardment MUST stay well below the 40ms–120ms blocking decode window (< 25ms, got {median_rtt:?}, all={rtts:?})"
        );

        // Request barrier from the same sender MUST see ALL 6 items in STRICT FIFO order `[1,2,3,4,5,6]`!
        let observed = ac
            .mail(GetSeqLog)
            .request(&proxy, Duration::from_secs(5))
            .await
            .unwrap();
        assert_eq!(
            observed,
            vec![1, 2, 3, 4, 5, 6],
            "interleaved 8 MiB offloaded frames + small frames MUST preserve strict (src, dst) FIFO order!"
        );

        cli.shutdown().await.unwrap();
        srv.shutdown().await.unwrap();
    }

    #[tokio::test]
    async fn r4_bug05_routed_rpf_rejects_forged_link_establish_and_proxy_watch_before_decode() {
        use crate::codec::RemoteProtocol;
        use crate::id::{ActorId, VariantId};
        use crate::protocol::OneWayMessage;
        use crate::remote::connection::OutboundFrame;

        #[derive(Clone, Debug)]
        enum RpfTestProto {
            Noop,
        }
        impl Protocol for RpfTestProto {
            const WIRE_NAME: &'static str = "raf.test.r4.rpf_proto";
            const PROTOCOL_ID: ProtocolId = ProtocolId::new(0x5234_0005);
            const PROTOCOL_VERSION: ProtocolVersion = ProtocolVersion::V1;
            const CODEC_ID: CodecId = CodecId::RAF_BINARY;
            type BlockingMessage = ();
            fn into_blocking_message(_: Payload<Self>, _: Option<RawReplyRoute>) {}
        }
        impl OneWayMessage<RpfTestProto> for RpfTestProto {
            fn into_protocol(self) -> RpfTestProto {
                self
            }
        }
        impl RemoteProtocol for RpfTestProto {
            fn encode_variant(
                _: &Self,
                _: &mut bytes::BytesMut,
                _: &mut EncodeCtx<'_>,
            ) -> Result<VariantId, ActorError> {
                Ok(VariantId::new(1))
            }
            fn decode_variant(
                _: VariantId,
                _: &mut &[u8],
                _: &mut DecodeCtx<'_>,
            ) -> Result<Self, ActorError> {
                Ok(Self::Noop)
            }
        }
        struct RpfTestActor;
        impl Actor for RpfTestActor {
            type Protocol = RpfTestProto;
        }
        impl HandlerDispatch for RpfTestActor {
            const IS_SYNC: bool = true;
            fn dispatch_sync(
                &mut self,
                _: &mut Context<Self>,
                _: Payload<RpfTestProto>,
                _: Option<RawReplyRoute>,
            ) {
            }
            async fn dispatch_async(
                &mut self,
                _: &mut Context<Self>,
                _: Payload<RpfTestProto>,
                _: Option<RawReplyRoute>,
            ) {
            }
        }

        // Node B enables `allow_indirect_routing = true`, and attacker Node A connects
        // directly to B. Node B has NO route entry pointing `forged_origin_c -> node_a`.
        let srv_cfg = ActorSystemConfig {
            application_id: ApplicationId::new(485),
            node_id_generator: Some(DeterministicIdentityGenerator::new(981, 9801).into_arc()),
            allow_indirect_routing: true,
            ..Default::default()
        };
        let att_cfg = ActorSystemConfig {
            application_id: ApplicationId::new(485),
            node_id_generator: Some(DeterministicIdentityGenerator::new(982, 9802).into_arc()),
            allow_indirect_routing: true,
            ..Default::default()
        };
        let sys_b = ActorSystem::new(srv_cfg).unwrap();
        let sys_a = ActorSystem::new(att_cfg).unwrap();

        let ep_b = sys_b
            .open(ListenConfig::tcp(SocketAddr::new(
                IpAddr::V4(Ipv4Addr::LOCALHOST),
                0,
            )))
            .await
            .unwrap();
        let target = sys_b.spawn_ready(RpfTestActor).await.unwrap();
        let target_id = target.addr().actor_id;
        sys_b.publish(target.clone(), ep_b).await.unwrap();

        // Establish legitimate direct connection A -> B.
        let proxy = sys_a
            .remote_actor::<RpfTestProto>(ConnectConfig::tcp(ep_b.addr))
            .await
            .unwrap();
        let conn_ab = sys_a
            .remote_manager()
            .get_connection(sys_b.node_id())
            .expect("direct A->B connection");

        let forged_origin_c = NodeId::new(0xDEAD_BEEF_CAFE_9999);
        let (export_gen, _) = sys_b
            .remote_manager()
            .export_table
            .export_gen_and_has_watcher_for_test(target_id, forged_origin_c)
            .expect("published target");

        // Craft forged `ReservedRouted (0xFF)` envelopes claiming `origin_node = forged_origin_c`
        // carrying `LinkEstablish` and `ProxyWatch` targeting `target` on `sys_b`.
        let mut enc = EncodeCtx::new(&sys_a);
        let mut link_buf = bytes::BytesMut::new();
        WireFrame::LinkEstablish {
            local_actor: ActorId::new(777),
            target_exported: target_id,
            export_gen,
        }
        .encode_into(&mut link_buf, &mut enc)
        .unwrap();
        let raw_link = link_buf.freeze();
        let (_, _, hdr_link, body_link) = WireFrame::split_encoded_for_routed(
            forged_origin_c,
            sys_b.node_id(),
            8,
            raw_link,
            sys_a.config().max_frame_size,
        )
        .unwrap();
        conn_ab
            .try_send_relayed_control_outbound(OutboundFrame::Routed {
                header: hdr_link,
                payload: body_link,
            })
            .unwrap();

        let mut watch_buf = bytes::BytesMut::new();
        WireFrame::ProxyWatch {
            target: target_id,
            export_gen,
        }
        .encode_into(&mut watch_buf, &mut enc)
        .unwrap();
        let raw_watch = watch_buf.freeze();
        let (_, _, hdr_watch, body_watch) = WireFrame::split_encoded_for_routed(
            forged_origin_c,
            sys_b.node_id(),
            8,
            raw_watch,
            sys_a.config().max_frame_size,
        )
        .unwrap();
        conn_ab
            .try_send_relayed_control_outbound(OutboundFrame::Routed {
                header: hdr_watch,
                payload: body_watch,
            })
            .unwrap();

        // Flush with a normal direct Ping/Pong barrier so B's reader loop has processed both frames.
        conn_ab
            .measure_ping_rtt(Duration::from_secs(2))
            .await
            .unwrap();

        assert_eq!(
            sys_b.remote_manager().link_sessions().len(),
            0,
            "forged unrouted ReservedRouted LinkEstablish must be dropped by RPF with 0 LinkSessionTable entries"
        );
        let (_, has_forged_watcher) = sys_b
            .remote_manager()
            .export_table
            .export_gen_and_has_watcher_for_test(target_id, forged_origin_c)
            .expect("published target still live");
        assert!(
            !has_forged_watcher,
            "forged unrouted ReservedRouted ProxyWatch must not register forged watcher"
        );

        drop(proxy);
        drop(target);
        sys_a.shutdown().await.unwrap();
        sys_b.shutdown().await.unwrap();
    }

    #[tokio::test]
    async fn g17_bug07_phase1_reap_old_deterministically_tears_down_indirect_routed_targets() {
        use crate::codec::{DecodeCtx, EncodeCtx, RemoteProtocol};
        use crate::error::ExitReason;
        use crate::id::{CodecId, ProtocolId, ProtocolVersion, VariantId};
        use crate::protocol::{Payload, Protocol, stable_protocol_id};
        use crate::request::promise::RawReplyRoute;

        #[derive(Clone, Debug)]
        enum ReapTestProto {
            Ping,
        }
        impl Protocol for ReapTestProto {
            const WIRE_NAME: &'static str = "raf.test.g17_bug07_reap_old";
            const PROTOCOL_ID: ProtocolId = stable_protocol_id(Self::WIRE_NAME);
            const PROTOCOL_VERSION: ProtocolVersion = ProtocolVersion::V1;
            const CODEC_ID: CodecId = CodecId::RAF_BINARY;
            type BlockingMessage = Self;
            fn into_blocking_message(p: Payload<Self>, _: Option<RawReplyRoute>) -> Self {
                match p {
                    Payload::Owned(v) => v,
                    Payload::Shared(a) => (*a).clone(),
                }
            }
            fn encode_remote_variant(
                &self,
                dst: &mut bytes::BytesMut,
                ctx: &mut EncodeCtx<'_>,
            ) -> Result<VariantId, ActorError> {
                <Self as RemoteProtocol>::encode_variant(self, dst, ctx)
            }
        }
        impl RemoteProtocol for ReapTestProto {
            fn encode_variant(
                _: &Self,
                _: &mut bytes::BytesMut,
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
            fn encode_reply_for_variant(
                _: VariantId,
                _: &dyn std::any::Any,
                _: &mut bytes::BytesMut,
                _: &mut EncodeCtx<'_>,
            ) -> Result<(), ActorError> {
                Err(ActorError::new(ErrorCode::ProtocolMismatch))
            }
        }

        let mk_cfg = |name: &str, node: u64, nonce: u64| ActorSystemConfig {
            node_name: Some(name.to_owned()),
            application_id: ApplicationId::new(0x0006_1071),
            allow_indirect_routing: true,
            max_route_hops: 4,
            node_id_generator: Some(
                crate::id::DeterministicIdentityGenerator::new(node, nonce).into_arc(),
            ),
            ..Default::default()
        };
        let loop_addr = "127.0.0.1:0".parse().unwrap();
        let node_a = ActorSystem::new(mk_cfg("a", 7101, 1)).unwrap();
        let relay_b1 = ActorSystem::new(mk_cfg("b1", 7202, 1)).unwrap();
        let node_c = ActorSystem::new(mk_cfg("c", 7303, 1)).unwrap();

        let ep_a = node_a.open(ListenConfig::tcp(loop_addr)).await.unwrap();
        let ep_b1 = relay_b1.open(ListenConfig::tcp(loop_addr)).await.unwrap();
        let ep_c = node_c.open(ListenConfig::tcp(loop_addr)).await.unwrap();

        relay_b1
            .connect(ConnectConfig::tcp(ep_c.addr))
            .await
            .unwrap();
        node_a
            .connect(ConnectConfig::tcp(ep_b1.addr))
            .await
            .unwrap();
        node_a
            .add_route(node_c.node_id(), relay_b1.node_id())
            .unwrap();
        node_c
            .add_route(node_a.node_id(), relay_b1.node_id())
            .unwrap();

        let (target_c, comp_c) = node_c.spawn_companion::<ReapTestProto>(None).unwrap();
        node_c
            .publish_named("c-target", target_c.clone(), ep_c)
            .await
            .unwrap();

        let proxy_c = node_a
            .remote_lookup::<ReapTestProto>(node_c.node_id(), "c-target")
            .await
            .unwrap();
        let cli_a = node_a.async_client();
        let mon_c = cli_a.monitor(&proxy_c);
        let node_mon_c = cli_a.monitor_node(node_c.node_id());

        // Deterministically mark A's existing connection to `relay_b1` as
        // `reader_draining` WITHOUT triggering `on_connection_closed` yet, so
        // `relay_b2`'s incoming handshake is 100% guaranteed to execute
        // `Phase1Action::ReapOld`!
        let old_conn_ab = node_a
            .remote_manager()
            .get_connection(relay_b1.node_id())
            .expect("connection A -> B1 active");
        old_conn_ab.mark_reader_draining();

        let relay_b2 = ActorSystem::new(mk_cfg("b2", 7202, 2)).unwrap();
        relay_b2
            .connect(ConnectConfig::tcp(ep_a.addr))
            .await
            .unwrap();

        let down = tokio::time::timeout(Duration::from_secs(3), cli_a.wait_down(mon_c))
            .await
            .expect("G17-BUG-07: Phase1Action::ReapOld must tear down indirect routed proxy on C")
            .unwrap();
        assert_eq!(down.source, proxy_c.addr());
        assert_eq!(
            down.reason,
            ExitReason::Failed(ActorError::new(ErrorCode::NoRouteToReceivingNode))
        );

        let nd = tokio::time::timeout(Duration::from_secs(3), cli_a.wait_node_down(node_mon_c))
            .await
            .expect("G17-BUG-07: Phase1Action::ReapOld must notify indirect node monitor for C")
            .unwrap();
        assert_eq!(nd.node_id, node_c.node_id());
        assert_eq!(nd.error.code, ErrorCode::NoRouteToReceivingNode);

        comp_c.close(ExitReason::Normal);
        relay_b2.shutdown().await.unwrap();
        relay_b1.shutdown().await.unwrap();
        node_a.shutdown().await.unwrap();
        node_c.shutdown().await.unwrap();
    }
}
