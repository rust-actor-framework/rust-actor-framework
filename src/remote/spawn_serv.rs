//! `FactoryRegistry` (`Event` & `Blocking` actor factories) and reserved system
//! service `SpawnServ (ActorId = 2)` implementing the full A+ Remote Spawn
//! state machine (SPEC §15).
//!
//! Key guarantees:
//! - Static verification of `(ArgsProtocolId, ArgsVersion, ArgsCodec)` and
//!   `(ReplyProtocolId, ReplyVersion, ReplyCodec)` before invoking factories.
//! - Both `Event` (`Actor::on_start().await`) and `Blocking` (`BlockingActor::on_start()`
//!   on dedicated OS thread) execution models are first-class citizens.
//! - Request `MessageId` serves as `SpawnId`, scoped by `(PeerNodeId, SpawnId)`.
//! - Five-state A+ lifecycle: `Initializing`, `ResponsePending`, `Completed`,
//!   `Cancelled`, `Failed`.
//! - Bounded tombstone table (`5 min` TTL / `1,024` max entries): evicts oldest
//!   terminal tombstones first, NEVER evicts active `Initializing`/`ResponsePending`
//!   entries, and returns `ErrorCode::SpawnCapacityExceeded` when saturated.
//! - Effective init timeout = `min(client_timeout, remote_spawn_max_init_timeout)`.
//! - Monitors requester node during `Initializing` & `ResponsePending`; cancels
//!   and cleans up undelivered actors on `CancelSpawn`, requester node disconnect,
//!   init timeout, or `10s` response write timeout/failure.
//! - Once `ResponseOk` flushes to transport, removes requester monitor and
//!   transitions the spawned actor to independent lifecycle.

use std::any::Any;
use std::collections::HashMap;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use bytes::{Bytes, BytesMut};
use tokio::sync::{oneshot, watch};

use crate::actor::cell::spawn_event_actor;
use crate::actor::lifecycle::allocate_node_monitor_id;
use crate::actor::{Actor, ActorRef, HandlerDispatch};
use crate::blocking::BlockingActor;
use crate::blocking::runner::spawn_blocking_actor;
use crate::codec::{DecodeCtx, EncodeCtx, RemoteProtocol, WireActorRef, WireDecode, WireEncode};
use crate::config::{BlockingOptions, FactoryExecution, FactoryOptions, SpawnOptions};
use crate::error::{ActorError, ErrorCode, RequestError, SpawnFailed};
use crate::id::{
    ActorId, CodecId, ExportGeneration, InstanceNonce, NodeId, ProtocolId, ProtocolVersion,
    VariantId,
};
use crate::mailbox::Priority;
use crate::protocol::{Protocol, SpawnArgs, stable_protocol_id};
use crate::remote::frame::{RequestFrame, ResponseErrFrame, ResponseOkFrame, WireFrame};
use crate::remote::{AdvertisedEndpoint, RemoteTarget};
use crate::runtime::ActorSystem;

/// Internal protocol ID for reserved system service `SpawnServ (ActorId = 2)`.
pub(crate) const SPAWN_SERV_PROTOCOL_ID: ProtocolId = stable_protocol_id("raf.internal.spawn_serv");
pub(crate) const SPAWN_SERV_PROTOCOL_VERSION: ProtocolVersion = ProtocolVersion::V1;
pub(crate) const SPAWN_SERV_CODEC_ID: CodecId = CodecId::RAF_BINARY;

const VARIANT_REMOTE_SPAWN: VariantId = VariantId::new(1);
/// Routed-safe `CancelSpawn` carrying `(spawn_id, requester_nonce)` so
/// multi-hop cancellations preserve exact incarnation identity (`R08`).
const VARIANT_CANCEL_SPAWN: VariantId = VariantId::new(2);
/// Maximum number of duplicate in-flight waiters coalesced onto a single
/// `(peer, spawn_id)` entry before rejecting with `SpawnCapacityExceeded`.
const MAX_EXTRA_SPAWN_WAITERS: usize = 64;

// ── RemoteSpawnable Trait & Blocking Factory Wrapper ─────────────────────────

type ExportSpawnedFn = Box<
    dyn FnOnce(
            &ActorSystem,
            AdvertisedEndpoint,
            Option<AdvertisedEndpoint>,
        ) -> Result<WireActorRef, ActorError>
        + Send,
>;

/// Internal type-erased handle to a freshly launched actor awaiting `on_start`
/// readiness (sealed implementation detail of [`RemoteSpawnable`]).
#[doc(hidden)]
pub struct SpawnedInstance {
    pub(crate) actor_id: ActorId,
    pub(crate) ready_rx: oneshot::Receiver<Result<(), SpawnFailed>>,
    pub(crate) kill_fn: Arc<dyn Fn() + Send + Sync>,
    pub(crate) export_fn: ExportSpawnedFn,
    pub(crate) into_any_ref: Box<dyn FnOnce() -> Box<dyn Any + Send + Sync> + Send>,
}

/// Trait implemented by actors eligible to be spawned via `register_factory` /
/// `remote_spawn` (SPEC §15.1).
///
/// Automatically implemented for every event-based `Actor + HandlerDispatch`
/// whose `Protocol: RemoteProtocol`. For dedicated OS-thread `BlockingActor`s,
/// wrap the constructed actor in [`BlockingFactoryActor`] (or use
/// [`ActorSystem::register_blocking_factory`]).
pub trait RemoteSpawnable: Send + Sized + 'static {
    /// Remote protocol implemented by the spawned actor.
    type Protocol: RemoteProtocol;
    /// Required [`FactoryExecution`] mode (`Event` or `Blocking`).
    const EXECUTION: FactoryExecution;

    #[doc(hidden)]
    fn __spawn_for_factory(
        self,
        sys: &ActorSystem,
        opts: &FactoryOptions,
    ) -> Result<SpawnedInstance, ActorError>;
}

impl<A> RemoteSpawnable for A
where
    A: Actor + HandlerDispatch,
    A::Protocol: RemoteProtocol,
{
    type Protocol = A::Protocol;
    const EXECUTION: FactoryExecution = FactoryExecution::Event;

    fn __spawn_for_factory(
        self,
        sys: &ActorSystem,
        opts: &FactoryOptions,
    ) -> Result<SpawnedInstance, ActorError> {
        let (tx, rx) = oneshot::channel();
        let spawn_opts = SpawnOptions {
            mailbox_capacity: opts.mailbox_capacity,
            mailbox_policy: opts.mailbox_policy,
            hidden: false,
        };
        let actor_ref = spawn_event_actor(sys, self, spawn_opts, Some(tx))?;
        let actor_id = actor_ref.addr().actor_id;
        let weak_kill = actor_ref.downgrade();
        let kill_fn: Arc<dyn Fn() + Send + Sync> = Arc::new(move || {
            if let Some(strong) = weak_kill.upgrade() {
                strong.kill();
            }
        });
        let export_ref = actor_ref.clone();
        let export_fn = Box::new(
            move |s: &ActorSystem,
                  ep: AdvertisedEndpoint,
                  wire_ep_override: Option<AdvertisedEndpoint>| {
                s.remote_manager().export_table().export_remote_spawned(
                    s,
                    export_ref,
                    ep,
                    wire_ep_override,
                )
            },
        );
        let into_any_ref = Box::new(move || -> Box<dyn Any + Send + Sync> { Box::new(actor_ref) });
        Ok(SpawnedInstance {
            actor_id,
            ready_rx: rx,
            kill_fn,
            export_fn,
            into_any_ref,
        })
    }
}

/// Wrapper allowing any [`BlockingActor`] (whose `Protocol: RemoteProtocol`)
/// to be returned from [`ActorSystem::register_factory`] with
/// `FactoryOptions { execution: FactoryExecution::Blocking, .. }`.
pub struct BlockingFactoryActor<A: BlockingActor>(pub A);

impl<A> RemoteSpawnable for BlockingFactoryActor<A>
where
    A: BlockingActor,
    A::Protocol: RemoteProtocol,
{
    type Protocol = A::Protocol;
    const EXECUTION: FactoryExecution = FactoryExecution::Blocking;

    fn __spawn_for_factory(
        self,
        sys: &ActorSystem,
        opts: &FactoryOptions,
    ) -> Result<SpawnedInstance, ActorError> {
        let mut blocking_opts = BlockingOptions::default();
        if let Some(sz) = opts.stack_size {
            blocking_opts.stack_size = sz;
        }
        blocking_opts.mailbox_capacity = opts.mailbox_capacity;
        blocking_opts.mailbox_policy = opts.mailbox_policy;
        let (tx, rx) = oneshot::channel();
        let actor_ref = spawn_blocking_actor(sys, self.0, blocking_opts, Some(tx))?;
        let actor_id = actor_ref.addr().actor_id;
        let weak_kill = actor_ref.downgrade();
        let kill_fn: Arc<dyn Fn() + Send + Sync> = Arc::new(move || {
            if let Some(strong) = weak_kill.upgrade() {
                strong.kill();
            }
        });
        let export_ref = actor_ref.clone();
        let export_fn = Box::new(
            move |s: &ActorSystem,
                  ep: AdvertisedEndpoint,
                  wire_ep_override: Option<AdvertisedEndpoint>| {
                s.remote_manager().export_table().export_remote_spawned(
                    s,
                    export_ref,
                    ep,
                    wire_ep_override,
                )
            },
        );
        let into_any_ref = Box::new(move || -> Box<dyn Any + Send + Sync> { Box::new(actor_ref) });
        Ok(SpawnedInstance {
            actor_id,
            ready_rx: rx,
            kill_fn,
            export_fn,
            into_any_ref,
        })
    }
}

// ── FactoryRegistry ──────────────────────────────────────────────────────────

type ErasedFactoryFn =
    Arc<dyn Fn(&ActorSystem, &[u8]) -> Result<SpawnedInstance, ActorError> + Send + Sync + 'static>;

#[derive(Clone)]
struct RegisteredFactory {
    args_protocol_id: ProtocolId,
    args_version: ProtocolVersion,
    args_min_version: ProtocolVersion,
    args_codec: CodecId,
    reply_protocol_id: ProtocolId,
    reply_version: ProtocolVersion,
    reply_min_version: ProtocolVersion,
    reply_codec: CodecId,
    spawn_fn: ErasedFactoryFn,
}

struct FactoryRegistryState {
    closed: bool,
    factories: HashMap<String, RegisteredFactory>,
}

/// Per-node actor factory registry (separate from actor instance `NameTable`).
pub(crate) struct FactoryRegistry {
    state: Mutex<FactoryRegistryState>,
}

impl FactoryRegistry {
    pub(crate) fn new() -> Self {
        Self {
            state: Mutex::new(FactoryRegistryState {
                closed: false,
                factories: HashMap::new(),
            }),
        }
    }

    pub(crate) fn register<Args, A, F>(
        &self,
        name: String,
        factory: F,
        opts: FactoryOptions,
        allow_replace: bool,
    ) -> Result<(), ActorError>
    where
        Args: SpawnArgs,
        A: RemoteSpawnable,
        F: Fn(Args) -> Result<A, ActorError> + Send + Sync + 'static,
    {
        if name.is_empty() {
            return Err(ActorError::with_message(
                ErrorCode::InvalidArgument,
                "factory name must not be empty",
            ));
        }
        opts.validate()?;
        // Eagerly validate the merged `(Protocol::MAILBOX_POLICY, opts.mailbox_capacity)`
        // tuple so invalid `BoundedRing` overrides fail at registration time (`R2-BUG-15`).
        SpawnOptions {
            mailbox_capacity: opts.mailbox_capacity,
            mailbox_policy: Some(opts.mailbox_policy.unwrap_or(A::Protocol::MAILBOX_POLICY)),
            hidden: false,
        }
        .validate()?;
        if A::EXECUTION != opts.execution {
            return Err(ActorError::with_message(
                ErrorCode::InvalidArgument,
                format!(
                    "factory `{name}` actor execution {:?} does not match FactoryOptions::execution {:?}",
                    A::EXECUTION,
                    opts.execution
                ),
            ));
        }

        let factory = Arc::new(factory);
        let spawn_fn: ErasedFactoryFn = Arc::new(move |sys: &ActorSystem, raw_args: &[u8]| {
            let mut src = raw_args;
            let mut dec = DecodeCtx::new(sys);
            let args = Args::decode_spawn_args(&mut src, &mut dec)?;
            if !src.is_empty() {
                return Err(ActorError::with_message(
                    ErrorCode::SerializationFailed,
                    format!("trailing {} bytes in remote_spawn arguments", src.len()),
                ));
            }
            let actor = match catch_unwind(AssertUnwindSafe(|| (factory)(args))) {
                Ok(Ok(a)) => a,
                Ok(Err(err)) => return Err(err),
                Err(payload) => {
                    let panic_err = crate::error::PanicError::from_panic_payload(&*payload);
                    return Err(ActorError::with_message(
                        ErrorCode::InvalidArgument,
                        format!("actor factory panicked: {panic_err}"),
                    ));
                }
            };
            actor.__spawn_for_factory(sys, &opts)
        });

        let entry = RegisteredFactory {
            args_protocol_id: Args::ARGS_PROTOCOL_ID,
            args_version: Args::ARGS_PROTOCOL_VERSION,
            args_min_version: Args::ARGS_MIN_COMPATIBLE_VERSION,
            args_codec: Args::ARGS_CODEC_ID,
            reply_protocol_id: A::Protocol::PROTOCOL_ID,
            reply_version: A::Protocol::PROTOCOL_VERSION,
            reply_min_version: A::Protocol::MIN_COMPATIBLE_VERSION,
            reply_codec: A::Protocol::CODEC_ID,
            spawn_fn,
        };

        let mut st = self.state.lock().unwrap_or_else(|p| p.into_inner());
        if st.closed {
            return Err(ActorError::new(ErrorCode::ActorSystemShutdown));
        }
        if !allow_replace && st.factories.contains_key(&name) {
            return Err(ActorError::with_message(
                ErrorCode::AlreadyRegistered,
                format!("factory `{name}` is already registered; use replace_factory to overwrite"),
            ));
        }
        st.factories.insert(name, entry);
        Ok(())
    }

    fn lookup_and_validate(
        &self,
        name: &str,
        args_pid: ProtocolId,
        args_ver: ProtocolVersion,
        args_codec: CodecId,
        reply_pid: ProtocolId,
        reply_ver: ProtocolVersion,
        reply_codec: CodecId,
    ) -> Result<ErasedFactoryFn, ActorError> {
        let st = self.state.lock().unwrap_or_else(|p| p.into_inner());
        let Some(entry) = st.factories.get(name) else {
            return Err(ActorError::with_message(
                ErrorCode::UnknownActor,
                format!("unknown actor factory `{name}`"),
            ));
        };
        let args_ver_ok = args_ver.as_u32() >= entry.args_min_version.as_u32()
            && args_ver.as_u32() <= entry.args_version.as_u32();
        if entry.args_protocol_id != args_pid || !args_ver_ok || entry.args_codec != args_codec {
            return Err(ActorError::with_message(
                ErrorCode::ProtocolMismatch,
                format!(
                    "factory `{name}` args mismatch: expected ({}, {}..={}, {}), got ({args_pid}, {args_ver}, {args_codec})",
                    entry.args_protocol_id,
                    entry.args_min_version,
                    entry.args_version,
                    entry.args_codec
                ),
            ));
        }
        let reply_ver_ok = reply_ver.as_u32() >= entry.reply_min_version.as_u32()
            && reply_ver.as_u32() <= entry.reply_version.as_u32();
        if entry.reply_protocol_id != reply_pid || !reply_ver_ok || entry.reply_codec != reply_codec
        {
            return Err(ActorError::with_message(
                ErrorCode::ProtocolMismatch,
                format!(
                    "factory `{name}` reply protocol mismatch: expected ({}, {}..={}, {}), got ({reply_pid}, {reply_ver}, {reply_codec})",
                    entry.reply_protocol_id,
                    entry.reply_min_version,
                    entry.reply_version,
                    entry.reply_codec
                ),
            ));
        }
        Ok(Arc::clone(&entry.spawn_fn))
    }

    pub(crate) fn clear_all(&self) {
        let dropped: Vec<RegisteredFactory> = {
            let mut st = self.state.lock().unwrap_or_else(|p| p.into_inner());
            st.closed = true;
            st.factories.drain().map(|(_, v)| v).collect()
        };
        drop(dropped);
    }
}

// ── SpawnServ (ActorId = 2) A+ State Machine ─────────────────────────────────

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
struct SpawnKey {
    peer: NodeId,
    peer_nonce: Option<InstanceNonce>,
    spawn_id: u64,
}

/// Static factory & protocol signature recorded on each spawn entry so
/// duplicate/tombstone hits reject mismatched factory/protocol tuples with
/// `ErrorCode::ProtocolMismatch` (`V02-H16`).
#[derive(Clone, PartialEq, Eq, Debug)]
struct SpawnSignature {
    factory_name: Arc<str>,
    args_pid: ProtocolId,
    args_ver: ProtocolVersion,
    args_codec: CodecId,
    reply_pid: ProtocolId,
    reply_ver: ProtocolVersion,
    reply_codec: CodecId,
}

struct SpawnEntry {
    signature: Option<SpawnSignature>,
    state: SpawnEntryState,
}

type DuplicateSpawnWaiter = (Option<ActorId>, crate::request::MessageId, Priority);

enum SpawnEntryState {
    Initializing {
        cancel_tx: watch::Sender<Option<ActorError>>,
        /// Additional duplicate callers arriving with the same `(peer, spawn_id)`.
        extra_waiters: Vec<DuplicateSpawnWaiter>,
    },
    ResponsePending {
        #[allow(dead_code)]
        wire: WireActorRef,
        cancel_tx: watch::Sender<Option<ActorError>>,
        /// Duplicate callers waiting for transport flush confirmation.
        extra_waiters: Vec<DuplicateSpawnWaiter>,
    },
    Completed {
        wire: WireActorRef,
        finished_at: Instant,
    },
    Cancelled {
        error: ActorError,
        finished_at: Instant,
    },
    Failed {
        error: ActorError,
        finished_at: Instant,
    },
}

impl SpawnEntryState {
    #[inline]
    fn terminal_finished_at(&self) -> Option<Instant> {
        match self {
            Self::Completed { finished_at, .. }
            | Self::Cancelled { finished_at, .. }
            | Self::Failed { finished_at, .. } => Some(*finished_at),
            Self::Initializing { .. } | Self::ResponsePending { .. } => None,
        }
    }
}

struct ParsedSpawnRequest {
    factory_name: String,
    target_endpoint: Option<AdvertisedEndpoint>,
    args_pid: ProtocolId,
    args_ver: ProtocolVersion,
    args_codec: CodecId,
    reply_pid: ProtocolId,
    reply_ver: ProtocolVersion,
    reply_codec: CodecId,
    client_timeout: Duration,
    args_bytes: Bytes,
    requester_nonce: Option<InstanceNonce>,
}

/// Built-in reserved system service `SpawnServ (ActorId = 2)` implementing the
/// A+ Remote Spawn protocol with bounded tombstones and automatic orphan cleanup.
pub(crate) struct SpawnServ {
    factories: FactoryRegistry,
    entries: Arc<Mutex<HashMap<SpawnKey, SpawnEntry>>>,
}

impl SpawnServ {
    pub(crate) fn new() -> Self {
        Self {
            factories: FactoryRegistry::new(),
            entries: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    #[inline]
    pub(crate) fn factories(&self) -> &FactoryRegistry {
        &self.factories
    }

    /// Returns the number of entries currently stored in the A+ tombstone/active
    /// table (for unit tests and soak diagnostics).
    #[allow(dead_code)]
    pub(crate) fn entry_count(&self) -> usize {
        self.entries.lock().unwrap_or_else(|p| p.into_inner()).len()
    }

    /// Handles an inbound `WireFrame::OneWay` targeting `ActorId::SPAWN_SERV`
    /// (routed incarnation-authenticated `VARIANT_CANCEL_SPAWN`, `R08`).
    pub(crate) fn handle_inbound_one_way(
        &self,
        sys: &ActorSystem,
        peer: NodeId,
        peer_nonce: Option<InstanceNonce>,
        frame: crate::remote::frame::OneWayFrame,
    ) {
        if frame.protocol_id != SPAWN_SERV_PROTOCOL_ID
            || frame.protocol_version != SPAWN_SERV_PROTOCOL_VERSION
            || frame.codec_id != SPAWN_SERV_CODEC_ID
            || frame.variant_id != VARIANT_CANCEL_SPAWN
            || frame.payload.len() != 16
        {
            return;
        }
        let mut src = frame.payload.as_ref();
        let Ok(spawn_id) = crate::codec::wire_buf::get_u64_le(&mut src) else {
            return;
        };
        let Ok(raw_nonce) = crate::codec::wire_buf::get_u64_le(&mut src) else {
            return;
        };
        let effective_nonce = match peer_nonce {
            Some(verified) => {
                if raw_nonce != 0 && raw_nonce != verified.as_u64() {
                    return;
                }
                Some(verified)
            }
            None => {
                if raw_nonce == 0 {
                    None
                } else {
                    Some(InstanceNonce::new(raw_nonce))
                }
            }
        };
        self.handle_cancel_spawn(sys, peer, effective_nonce, spawn_id);
    }

    /// Handles an inbound `WireFrame::CancelSpawn { spawn_id }` (idempotent).
    ///
    /// Matches ONLY the exact `(peer, peer_nonce, spawn_id)` identity so a
    /// restarted incarnation reusing a numeric `spawn_id` can NEVER cancel
    /// another incarnation's in-flight routed spawn (`R08`).
    pub(crate) fn handle_cancel_spawn(
        &self,
        sys: &ActorSystem,
        peer: NodeId,
        peer_nonce: Option<InstanceNonce>,
        spawn_id: u64,
    ) {
        let key = SpawnKey {
            peer,
            peer_nonce,
            spawn_id,
        };
        let cancel_err = ActorError::with_message(
            ErrorCode::RequestTimeout,
            format!("remote spawn {spawn_id} cancelled by requester {peer}"),
        );
        let cancel_tx = {
            let mut map = self.entries.lock().unwrap_or_else(|p| p.into_inner());
            let Some(entry) = map.get_mut(&key) else {
                // Record a short Cancelled tombstone so a racing late duplicate
                // Request for the exact same `(peer, peer_nonce, spawn_id)`
                // does NOT start a fresh spawn!
                if self.sweep_and_make_room_locked(&mut map, peer, sys.config()) {
                    map.insert(
                        key,
                        SpawnEntry {
                            signature: None,
                            state: SpawnEntryState::Cancelled {
                                error: cancel_err,
                                finished_at: Instant::now(),
                            },
                        },
                    );
                }
                return;
            };
            match &mut entry.state {
                SpawnEntryState::Initializing { cancel_tx, .. }
                | SpawnEntryState::ResponsePending { cancel_tx, .. } => Some(cancel_tx.clone()),
                SpawnEntryState::Completed { .. }
                | SpawnEntryState::Cancelled { .. }
                | SpawnEntryState::Failed { .. } => None,
            }
        };

        if let Some(tx) = cancel_tx {
            tx.send_if_modified(|slot| {
                if slot.is_none() {
                    *slot = Some(cancel_err);
                    true
                } else {
                    false
                }
            });
        }
    }

    /// Handles an inbound `WireFrame::Request` targeting `ActorId::SPAWN_SERV`
    /// without blocking other concurrent spawn requests!
    pub(crate) fn handle_inbound_request(
        &self,
        sys: &ActorSystem,
        peer: NodeId,
        peer_nonce: Option<InstanceNonce>,
        req: RequestFrame,
    ) {
        let spawn_id = req.message_id.as_raw();
        let source_actor = req.source_actor;
        let priority = req.priority;

        if sys.is_shutting_down() {
            Self::send_err_now(
                sys,
                peer,
                peer_nonce,
                peer_nonce.is_none(),
                source_actor,
                req.message_id,
                priority,
                ActorError::new(ErrorCode::ActorSystemShutdown),
            );
            return;
        }

        if req.protocol_id != SPAWN_SERV_PROTOCOL_ID
            || req.protocol_version != SPAWN_SERV_PROTOCOL_VERSION
            || req.codec_id != SPAWN_SERV_CODEC_ID
            || req.variant_id != VARIANT_REMOTE_SPAWN
        {
            Self::send_err_now(
                sys,
                peer,
                peer_nonce,
                peer_nonce.is_none(),
                source_actor,
                req.message_id,
                priority,
                ActorError::with_message(
                    ErrorCode::ProtocolMismatch,
                    "invalid SpawnServ protocol metadata",
                ),
            );
            return;
        }

        // Network boundary (SPEC §15.1): node MUST have an open listening endpoint!
        let parsed = match Self::decode_spawn_request(sys, &req.payload) {
            Ok(p) => p,
            Err(err) => {
                Self::send_err_now(
                    sys,
                    peer,
                    peer_nonce,
                    peer_nonce.is_none(),
                    source_actor,
                    req.message_id,
                    priority,
                    err,
                );
                return;
            }
        };

        let (export_ep, wire_ep_override) = match parsed.target_endpoint {
            Some(ep) => {
                if let Some(bound_ep) = sys.remote_manager().resolve_open_listener(ep) {
                    let wire_override = if bound_ep.addr.ip().is_unspecified()
                        && !ep.addr.ip().is_unspecified()
                        && ep.addr.port() != 0
                    {
                        Some(ep)
                    } else {
                        None
                    };
                    (bound_ep, wire_override)
                } else {
                    Self::send_err_now(
                        sys,
                        peer,
                        peer_nonce,
                        peer_nonce.is_none(),
                        source_actor,
                        req.message_id,
                        priority,
                        ActorError::with_message(
                            ErrorCode::NoRouteToReceivingNode,
                            format!("endpoint {ep} is not open for remote_spawn"),
                        ),
                    );
                    return;
                }
            }
            None => match sys.remote_manager().primary_advertised_endpoint() {
                Some(ep) => (ep, None),
                None => {
                    Self::send_err_now(
                        sys,
                        peer,
                        peer_nonce,
                        peer_nonce.is_none(),
                        source_actor,
                        req.message_id,
                        priority,
                        ActorError::with_message(
                            ErrorCode::NoRouteToReceivingNode,
                            "node has no open listener; call open(endpoint) to accept remote_spawn",
                        ),
                    );
                    return;
                }
            },
        };

        // Resolve transport-independent requester incarnation identity (`R08`):
        // - Direct links ALWAYS use the handshake-verified `peer_nonce` and
        //   reject any conflicting payload `requester_nonce`.
        // - Routed links adopt the optional `requester_nonce` embedded in the
        //   SpawnServ payload so same-incarnation direct/routed cancellations
        //   and early tombstones share one exact `SpawnKey`, while restarted
        //   incarnations with different nonces can NEVER collide.
        let allow_routed_reply = peer_nonce.is_none();
        let effective_nonce = match peer_nonce {
            Some(verified) => {
                if let Some(claimed) = parsed.requester_nonce
                    && claimed != verified
                {
                    Self::send_err_now(
                        sys,
                        peer,
                        Some(verified),
                        false,
                        source_actor,
                        req.message_id,
                        priority,
                        ActorError::with_message(
                            ErrorCode::ProtocolMismatch,
                            "SpawnServ requester_nonce does not match verified link incarnation",
                        ),
                    );
                    return;
                }
                Some(verified)
            }
            None => parsed.requester_nonce,
        };

        let key = SpawnKey {
            peer,
            peer_nonce: effective_nonce,
            spawn_id,
        };
        let incoming_sig = SpawnSignature {
            factory_name: Arc::<str>::from(parsed.factory_name.as_str()),
            args_pid: parsed.args_pid,
            args_ver: parsed.args_ver,
            args_codec: parsed.args_codec,
            reply_pid: parsed.reply_pid,
            reply_ver: parsed.reply_ver,
            reply_codec: parsed.reply_codec,
        };

        // 1. Check idempotency & bounded tombstone capacity under lock!
        let cancel_notify = {
            let mut map = self.entries.lock().unwrap_or_else(|p| p.into_inner());
            let now = Instant::now();
            let ttl = sys.config().remote_spawn_tombstone_ttl;

            if let Some(existing) = map.get_mut(&key) {
                // If an existing terminal tombstone already expired, drop it and proceed fresh.
                let expired = existing
                    .state
                    .terminal_finished_at()
                    .is_some_and(|t| now.saturating_duration_since(t) >= ttl);
                if expired {
                    map.remove(&key);
                } else {
                    // Verify factory name & protocol tuple match when present on
                    // the existing entry (`V02-H16`).
                    if let Some(ref existing_sig) = existing.signature
                        && *existing_sig != incoming_sig
                    {
                        drop(map);
                        Self::send_err_now(
                            sys,
                            peer,
                            effective_nonce,
                            allow_routed_reply,
                            source_actor,
                            req.message_id,
                            priority,
                            ActorError::with_message(
                                ErrorCode::ProtocolMismatch,
                                format!(
                                    "duplicate spawn_id {spawn_id} reused with mismatched factory/protocol (`{}`)",
                                    parsed.factory_name
                                ),
                            ),
                        );
                        return;
                    }
                    match &mut existing.state {
                        SpawnEntryState::Completed { wire, .. } => {
                            let w = wire.clone();
                            drop(map);
                            Self::send_ok_now(
                                sys,
                                peer,
                                effective_nonce,
                                allow_routed_reply,
                                source_actor,
                                req.message_id,
                                priority,
                                w,
                            );
                            return;
                        }
                        SpawnEntryState::Cancelled { error, .. }
                        | SpawnEntryState::Failed { error, .. } => {
                            let err = error.clone();
                            drop(map);
                            Self::send_err_now(
                                sys,
                                peer,
                                effective_nonce,
                                allow_routed_reply,
                                source_actor,
                                req.message_id,
                                priority,
                                err,
                            );
                            return;
                        }
                        SpawnEntryState::Initializing { extra_waiters, .. }
                        | SpawnEntryState::ResponsePending { extra_waiters, .. } => {
                            if extra_waiters.len() >= MAX_EXTRA_SPAWN_WAITERS {
                                drop(map);
                                Self::send_err_now(
                                    sys,
                                    peer,
                                    effective_nonce,
                                    allow_routed_reply,
                                    source_actor,
                                    req.message_id,
                                    priority,
                                    ActorError::with_message(
                                        ErrorCode::SpawnCapacityExceeded,
                                        format!(
                                            "too many duplicate waiters ({MAX_EXTRA_SPAWN_WAITERS}) for spawn_id {spawn_id}"
                                        ),
                                    ),
                                );
                                return;
                            }
                            extra_waiters.push((source_actor, req.message_id, priority));
                            return;
                        }
                    }
                }
            }

            // Sweep expired tombstones & enforce per-peer + global capacity (`V02-H16`).
            if !self.sweep_and_make_room_locked(&mut map, peer, sys.config()) {
                drop(map);
                Self::send_err_now(
                    sys,
                    peer,
                    effective_nonce,
                    allow_routed_reply,
                    source_actor,
                    req.message_id,
                    priority,
                    ActorError::with_message(
                        ErrorCode::SpawnCapacityExceeded,
                        format!(
                            "SpawnServ active table saturated ({} active spawns)",
                            sys.config().remote_spawn_max_tombstones
                        ),
                    ),
                );
                return;
            }

            // Validate factory name & static arg/reply protocol tuples BEFORE inserting!
            let factory_fn = match self.factories.lookup_and_validate(
                &parsed.factory_name,
                parsed.args_pid,
                parsed.args_ver,
                parsed.args_codec,
                parsed.reply_pid,
                parsed.reply_ver,
                parsed.reply_codec,
            ) {
                Ok(f) => f,
                Err(err) => {
                    map.insert(
                        key,
                        SpawnEntry {
                            signature: Some(incoming_sig),
                            state: SpawnEntryState::Failed {
                                error: err.clone(),
                                finished_at: Instant::now(),
                            },
                        },
                    );
                    drop(map);
                    Self::send_err_now(
                        sys,
                        peer,
                        effective_nonce,
                        allow_routed_reply,
                        source_actor,
                        req.message_id,
                        priority,
                        err,
                    );
                    return;
                }
            };

            let (cancel_tx, cancel_rx) = watch::channel(None);
            map.insert(
                key,
                SpawnEntry {
                    signature: Some(incoming_sig.clone()),
                    state: SpawnEntryState::Initializing {
                        cancel_tx: cancel_tx.clone(),
                        extra_waiters: Vec::new(),
                    },
                },
            );
            (cancel_tx, cancel_rx, factory_fn)
        };

        let (cancel_tx, cancel_rx, factory_fn) = cancel_notify;
        let entries = Arc::clone(&self.entries);
        let sys_task = sys.internal_view();

        // Spawn non-blocking coordinator task so SpawnServ handles concurrent spawns!
        sys.handle().spawn(async move {
            run_spawn_coordinator(
                sys_task,
                entries,
                key,
                allow_routed_reply,
                incoming_sig,
                source_actor,
                req.message_id,
                priority,
                export_ep,
                wire_ep_override,
                parsed.client_timeout,
                parsed.args_bytes,
                factory_fn,
                cancel_tx,
                cancel_rx,
            )
            .await;
        });
    }

    /// Sweeps expired tombstones and ensures room for one new entry from `peer`
    /// while isolating per-peer tombstone quotas (`V02-H16`).
    ///
    /// Returns `true` if a slot is available, or `false` if saturated with
    /// active (`Initializing` / `ResponsePending`) spawns.
    fn sweep_and_make_room_locked(
        &self,
        map: &mut HashMap<SpawnKey, SpawnEntry>,
        peer: NodeId,
        cfg: &crate::config::ActorSystemConfig,
    ) -> bool {
        let now = Instant::now();
        let ttl = cfg.remote_spawn_tombstone_ttl;
        let max_total = cfg.remote_spawn_max_tombstones;
        let per_peer_cap = (max_total / 4).max(16).min(max_total);

        // Opportunistically expire old tombstones first.
        map.retain(|_, entry| {
            entry
                .state
                .terminal_finished_at()
                .is_none_or(|t| now.saturating_duration_since(t) < ttl)
        });

        // Enforce per-peer quota in O(n) (`GLM-PERF-13`): short-circuit when
        // total live entries are already below `per_peer_cap` (`G17-PERF-08`).
        if map.len() >= per_peer_cap {
            let mut peer_count = 0usize;
            for k in map.keys() {
                if k.peer == peer {
                    peer_count += 1;
                }
            }
            if peer_count >= per_peer_cap {
                let needed_evict = (peer_count - per_peer_cap) + 1;
                let mut peer_terminals: Vec<(SpawnKey, Instant)> = map
                    .iter()
                    .filter(|(k, _)| k.peer == peer)
                    .filter_map(|(k, entry)| entry.state.terminal_finished_at().map(|t| (*k, t)))
                    .collect();
                if peer_terminals.len() < needed_evict {
                    return false;
                }
                if needed_evict == 1 {
                    let (evict_key, _) = peer_terminals
                        .into_iter()
                        .min_by_key(|(_, t)| *t)
                        .expect("non-empty peer_terminals");
                    map.remove(&evict_key);
                } else {
                    peer_terminals.select_nth_unstable_by_key(needed_evict - 1, |(_, t)| *t);
                    for (evict_key, _) in peer_terminals.into_iter().take(needed_evict) {
                        map.remove(&evict_key);
                    }
                }
            }
        }

        // Enforce global cap in O(n): evict oldest terminal tombstones ONLY
        // (NEVER evict `Initializing` or `ResponsePending`!).
        if map.len() >= max_total {
            let needed_evict = (map.len() - max_total) + 1;
            let mut all_terminals: Vec<(SpawnKey, Instant)> = map
                .iter()
                .filter_map(|(k, entry)| entry.state.terminal_finished_at().map(|t| (*k, t)))
                .collect();
            if all_terminals.len() < needed_evict {
                return false;
            }
            if needed_evict == 1 {
                let (evict_key, _) = all_terminals
                    .into_iter()
                    .min_by_key(|(_, t)| *t)
                    .expect("non-empty all_terminals");
                map.remove(&evict_key);
            } else {
                all_terminals.select_nth_unstable_by_key(needed_evict - 1, |(_, t)| *t);
                for (evict_key, _) in all_terminals.into_iter().take(needed_evict) {
                    map.remove(&evict_key);
                }
            }
        }
        true
    }

    fn decode_spawn_request(
        sys: &ActorSystem,
        bytes: &[u8],
    ) -> Result<ParsedSpawnRequest, ActorError> {
        let mut src = bytes;
        let mut dec = DecodeCtx::new(sys);
        let factory_name = String::wire_decode(&mut src, &mut dec)?;
        let target_endpoint = Option::<AdvertisedEndpoint>::wire_decode(&mut src, &mut dec)?;
        let args_pid = ProtocolId::new(u64::wire_decode(&mut src, &mut dec)?);
        let args_ver = ProtocolVersion::new(u32::wire_decode(&mut src, &mut dec)?);
        let args_codec = CodecId::new(u16::wire_decode(&mut src, &mut dec)?);
        let reply_pid = ProtocolId::new(u64::wire_decode(&mut src, &mut dec)?);
        let reply_ver = ProtocolVersion::new(u32::wire_decode(&mut src, &mut dec)?);
        let reply_codec = CodecId::new(u16::wire_decode(&mut src, &mut dec)?);
        let timeout_ms = u64::wire_decode(&mut src, &mut dec)?;
        let args_bytes = Bytes::wire_decode(&mut src, &mut dec)?;
        let requester_nonce = if src.is_empty() {
            None
        } else if src.len() == 8 {
            let raw = u64::wire_decode(&mut src, &mut dec)?;
            if raw == 0 {
                return Err(ActorError::with_message(
                    ErrorCode::SerializationFailed,
                    "invalid zero requester_nonce in SpawnServ request",
                ));
            }
            Some(InstanceNonce::new(raw))
        } else {
            return Err(ActorError::with_message(
                ErrorCode::SerializationFailed,
                "trailing bytes in SpawnServ request",
            ));
        };
        Ok(ParsedSpawnRequest {
            factory_name,
            target_endpoint,
            args_pid,
            args_ver,
            args_codec,
            reply_pid,
            reply_ver,
            reply_codec,
            client_timeout: Duration::from_millis(timeout_ms),
            args_bytes,
            requester_nonce,
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn send_ok_now(
        sys: &ActorSystem,
        peer: NodeId,
        peer_nonce: Option<InstanceNonce>,
        allow_routed_fallback: bool,
        dest_actor: Option<ActorId>,
        message_id: crate::request::MessageId,
        priority: Priority,
        wire: WireActorRef,
    ) {
        let mut payload = BytesMut::with_capacity(48);
        wire.encode_wire(&mut payload);
        let _ = sys.remote_manager().send_control_frame_for_spawn(
            sys,
            peer,
            peer_nonce,
            allow_routed_fallback,
            &WireFrame::ResponseOk(ResponseOkFrame {
                source_actor: Some(ActorId::SPAWN_SERV),
                dest_actor: dest_actor.unwrap_or(ActorId::SPAWN_SERV),
                message_id,
                priority,
                payload: payload.freeze(),
            }),
        );
    }

    #[allow(clippy::too_many_arguments)]
    fn send_err_now(
        sys: &ActorSystem,
        peer: NodeId,
        peer_nonce: Option<InstanceNonce>,
        allow_routed_fallback: bool,
        dest_actor: Option<ActorId>,
        message_id: crate::request::MessageId,
        priority: Priority,
        error: ActorError,
    ) {
        let _ = sys.remote_manager().send_control_frame_for_spawn(
            sys,
            peer,
            peer_nonce,
            allow_routed_fallback,
            &WireFrame::ResponseErr(ResponseErrFrame {
                source_actor: Some(ActorId::SPAWN_SERV),
                dest_actor: dest_actor.unwrap_or(ActorId::SPAWN_SERV),
                message_id,
                priority,
                error: RequestError::Failed(error),
            }),
        );
    }

    /// Client-side `remote_spawn`: encodes `args`, dispatches to `SpawnServ(id=2)`
    /// (or local `FactoryRegistry` on self-node short-circuit), and atomically
    /// coordinates response reception vs timeout + best-effort `CancelSpawn`!
    pub(crate) async fn remote_spawn<Args, P>(
        sys: &ActorSystem,
        target: RemoteTarget,
        factory_name: &str,
        args: Args,
        timeout: Duration,
    ) -> Result<ActorRef<P>, ActorError>
    where
        Args: SpawnArgs,
        P: RemoteProtocol,
    {
        if timeout.is_zero() {
            return Err(ActorError::with_message(
                ErrorCode::InvalidArgument,
                "remote_spawn timeout must be > 0",
            ));
        }
        if sys.is_shutting_down() {
            return Err(ActorError::new(ErrorCode::ActorSystemShutdown));
        }

        // Encode spawn arguments upfront (rejecting private ActorRef args immediately!).
        let mut args_buf = BytesMut::with_capacity(64);
        let mut enc = EncodeCtx::new(sys);
        args.encode_spawn_args(&mut args_buf, &mut enc)?;
        let args_bytes = args_buf.freeze();

        let deadline = Instant::now().checked_add(timeout);

        // Resolve target node connection bounded by overall `timeout`!
        let connect_fut = async {
            match target {
                RemoteTarget::Node(nid) => Ok::<_, ActorError>((nid, None)),
                RemoteTarget::Connect(cfg) => {
                    let (nid, ep) = sys.remote_manager().connect_resolved(sys, &cfg).await?;
                    Ok((nid, Some(ep)))
                }
                RemoteTarget::Advertised(ep) => {
                    let nid = sys.remote_manager().connect_to_advertised(sys, ep).await?;
                    Ok((nid, Some(ep)))
                }
                RemoteTarget::Host {
                    host,
                    port,
                    transport,
                } => {
                    let (nid, ep) = sys
                        .remote_manager()
                        .connect_to_host(sys, host, port, transport)
                        .await?;
                    Ok((nid, Some(ep)))
                }
            }
        };
        let (peer_node_id, target_ep) = match deadline {
            Some(d) => {
                let remaining_for_connect = d.saturating_duration_since(Instant::now());
                tokio::time::timeout(remaining_for_connect, connect_fut)
                    .await
                    .map_err(|_| {
                        ActorError::with_message(
                            ErrorCode::RequestTimeout,
                            format!(
                                "remote_spawn(`{factory_name}`) connect timed out after {timeout:?}"
                            ),
                        )
                    })??
            }
            None => connect_fut.await?,
        };

        // Self-node short-circuit: invoke local FactoryRegistry directly!
        if peer_node_id == sys.node_id() {
            let spawn_fn = sys
                .remote_manager()
                .spawn_serv()
                .factories
                .lookup_and_validate(
                    factory_name,
                    Args::ARGS_PROTOCOL_ID,
                    Args::ARGS_PROTOCOL_VERSION,
                    Args::ARGS_CODEC_ID,
                    P::PROTOCOL_ID,
                    P::PROTOCOL_VERSION,
                    P::CODEC_ID,
                )?;
            let inst = spawn_fn(sys, &args_bytes)?;
            let mut kill_guard = Some(inst.kill_fn);
            struct SelfSpawnKillGuard(Option<Arc<dyn Fn() + Send + Sync>>);
            impl Drop for SelfSpawnKillGuard {
                fn drop(&mut self) {
                    if let Some(kill) = self.0.take() {
                        kill();
                    }
                }
            }
            let mut guard = SelfSpawnKillGuard(kill_guard.take());
            let init_limit = match deadline {
                Some(d) => d
                    .saturating_duration_since(Instant::now())
                    .min(sys.config().remote_spawn_max_init_timeout),
                None => sys.config().remote_spawn_max_init_timeout,
            };
            match tokio::time::timeout(init_limit, inst.ready_rx).await {
                Ok(Ok(Ok(()))) => {
                    // When this node has an open listener, export the self-spawned
                    // actor symmetrically so it can be forwarded over the wire or
                    // unpublished just like a cross-node `remote_spawn` result.
                    let export_ep = target_ep
                        .or_else(|| sys.remote_manager().primary_advertised_endpoint())
                        .and_then(|ep| sys.remote_manager().resolve_open_listener(ep));
                    let wire_ep_override = target_ep.filter(|ep| {
                        export_ep.is_some_and(|bound| bound.addr.ip().is_unspecified())
                            && !ep.addr.ip().is_unspecified()
                            && ep.addr.port() != 0
                    });
                    if let Some(ep) = export_ep
                        && let Err(err) = (inst.export_fn)(sys, ep, wire_ep_override)
                    {
                        drop(guard);
                        return Err(err);
                    }
                    guard.0 = None;
                    let boxed = (inst.into_any_ref)();
                    let typed = boxed
                        .downcast::<ActorRef<P>>()
                        .map_err(|_| ActorError::new(ErrorCode::ProtocolMismatch))?;
                    return Ok(*typed);
                }
                Ok(Ok(Err(failed))) => {
                    guard.0 = None;
                    return Err(spawn_failed_to_actor_error(failed));
                }
                Ok(Err(_)) => {
                    guard.0 = None;
                    return Err(ActorError::new(ErrorCode::RequestReceiverDown));
                }
                Err(_) => {
                    // `guard` drop immediately kills the timed-out local actor.
                    drop(guard);
                    return Err(ActorError::new(ErrorCode::RequestTimeout));
                }
            }
        }

        let mgr = sys.remote_manager();
        let direct_conn = mgr.get_connection(peer_node_id);
        let peer_nonce = if let Some(ref conn) = direct_conn {
            Some(conn.peer_nonce())
        } else if sys.config().allow_indirect_routing
            && mgr
                .get_routed_next_hop_connection(sys, peer_node_id)
                .is_some()
        {
            None
        } else {
            return Err(ActorError::with_message(
                ErrorCode::NoRouteToReceivingNode,
                format!("no active connection or static route to node {peer_node_id}"),
            ));
        };

        let remaining = match deadline {
            Some(d) => {
                let r = d.saturating_duration_since(Instant::now());
                if r.is_zero() {
                    return Err(ActorError::new(ErrorCode::RequestTimeout));
                }
                Some(r)
            }
            None => None,
        };

        // Encode SpawnServ request payload
        let mut req_payload = BytesMut::with_capacity(96 + factory_name.len() + args_bytes.len());
        factory_name
            .to_owned()
            .wire_encode(&mut req_payload, &mut enc)?;
        target_ep.wire_encode(&mut req_payload, &mut enc)?;
        Args::ARGS_PROTOCOL_ID
            .as_u64()
            .wire_encode(&mut req_payload, &mut enc)?;
        Args::ARGS_PROTOCOL_VERSION
            .as_u32()
            .wire_encode(&mut req_payload, &mut enc)?;
        Args::ARGS_CODEC_ID
            .as_u16()
            .wire_encode(&mut req_payload, &mut enc)?;
        P::PROTOCOL_ID
            .as_u64()
            .wire_encode(&mut req_payload, &mut enc)?;
        P::PROTOCOL_VERSION
            .as_u32()
            .wire_encode(&mut req_payload, &mut enc)?;
        P::CODEC_ID
            .as_u16()
            .wire_encode(&mut req_payload, &mut enc)?;
        let remaining_ms = match remaining {
            Some(r) => r.as_millis().max(1).min(u128::from(u64::MAX)) as u64,
            None => u64::MAX,
        };
        remaining_ms.wire_encode(&mut req_payload, &mut enc)?;
        args_bytes.wire_encode(&mut req_payload, &mut enc)?;
        // Embed requester incarnation nonce so routed spawns carry exact
        // transport-independent identity across path switches and restarts (`R08`).
        sys.instance_nonce()
            .as_u64()
            .wire_encode(&mut req_payload, &mut enc)?;

        let (msg_id, rx) = mgr.system_service_client().register_waiter(
            sys,
            peer_node_id,
            peer_nonce,
            ActorId::SPAWN_SERV,
        )?;
        let req_frame = WireFrame::Request(RequestFrame {
            source_actor: Some(ActorId::SPAWN_SERV),
            dest_actor: ActorId::SPAWN_SERV,
            export_gen: ExportGeneration::INITIAL,
            protocol_id: SPAWN_SERV_PROTOCOL_ID,
            protocol_version: SPAWN_SERV_PROTOCOL_VERSION,
            codec_id: SPAWN_SERV_CODEC_ID,
            variant_id: VARIANT_REMOTE_SPAWN,
            message_id: msg_id,
            priority: Priority::High,
            payload: req_payload.freeze(),
        });

        let sent_routed = direct_conn.is_none();
        let send_res = if let Some(ref conn) = direct_conn {
            match conn.send_control_frame(&req_frame) {
                Ok(()) => Ok(()),
                Err(_) if conn.is_writes_retired() => mgr.send_control_frame_to_peer_nonce(
                    peer_node_id,
                    peer_nonce.expect("direct nonce present"),
                    &req_frame,
                ),
                Err(err) => Err(err),
            }
        } else {
            // Preserve routed origin (`peer_nonce == None`) so `CancelSpawn`
            // targets the exact matching `SpawnKey` even if a direct link comes
            // up mid-spawn (`G17-BUG-09`).
            mgr.send_routed_control_frame_only(sys, peer_node_id, &req_frame)
        };
        if let Err(err) = send_res {
            let code = if err == crate::error::SendError::NoRouteToReceivingNode {
                ErrorCode::NoRouteToReceivingNode
            } else {
                ErrorCode::RemoteLinkUnreachable
            };
            return Err(ActorError::with_message(
                code,
                format!("failed to send remote_spawn request to {peer_node_id}: {err}"),
            ));
        }

        // ATOMIC coordination (SPEC §15.5): `biased` select guarantees receiving
        // `ResponseOk` immediately disarms the guard and NEVER sends CancelSpawn;
        // external cancellation (`Drop` while armed) cancels the local waiter AND
        // sends best-effort `CancelSpawn` so the remote actor is not leaked!
        struct SpawnWaiterGuard<'a> {
            sys: &'a ActorSystem,
            mgr: &'a crate::remote::manager::RemoteManager,
            peer_node_id: NodeId,
            peer_nonce: Option<InstanceNonce>,
            sent_routed: bool,
            fallback_conn: Option<&'a std::sync::Arc<crate::remote::connection::ConnectionHandle>>,
            msg_id: crate::request::MessageId,
            armed: bool,
        }
        impl SpawnWaiterGuard<'_> {
            fn send_cancel(&self, context: &str) {
                let spawn_id = self.msg_id.as_raw();
                let direct_frame = WireFrame::CancelSpawn { spawn_id };
                // Direct path carries handshake-verified `instance_nonce`.
                // When purely routed (no direct link), send incarnation-tagged
                // `VARIANT_CANCEL_SPAWN` over the static route so the remote
                // `SpawnServ` matches our exact `(peer, Some(nonce), spawn_id)`
                // key regardless of whether a direct link opened mid-flight (`R08`).
                let primary_res = if !self.sent_routed {
                    self.mgr.send_control_frame_or_routed(
                        self.sys,
                        self.peer_node_id,
                        self.peer_nonce,
                        &direct_frame,
                    )
                } else if self
                    .mgr
                    .send_control_frame_to_peer(self.peer_node_id, &direct_frame)
                    .is_ok()
                {
                    Ok(())
                } else {
                    let mut payload = BytesMut::with_capacity(16);
                    crate::codec::wire_buf::write_fixed_with(&mut payload, 16, |w| {
                        w.put_u64_le(spawn_id);
                        w.put_u64_le(self.sys.instance_nonce().as_u64());
                    });
                    let routed_cancel = WireFrame::OneWay(crate::remote::frame::OneWayFrame {
                        source_actor: Some(ActorId::SPAWN_SERV),
                        source_node: None,
                        broadcaster: None,
                        dest_actor: ActorId::SPAWN_SERV,
                        export_gen: ExportGeneration::INITIAL,
                        protocol_id: SPAWN_SERV_PROTOCOL_ID,
                        protocol_version: SPAWN_SERV_PROTOCOL_VERSION,
                        codec_id: SPAWN_SERV_CODEC_ID,
                        variant_id: VARIANT_CANCEL_SPAWN,
                        priority: Priority::High,
                        payload: payload.freeze(),
                    });
                    self.mgr.send_routed_control_frame_only(
                        self.sys,
                        self.peer_node_id,
                        &routed_cancel,
                    )
                };
                if primary_res.is_err()
                    && let Some(conn) = self.fallback_conn
                    && let Err(err) = conn.send_control_frame(&direct_frame)
                {
                    log::warn!(
                        "failed to send CancelSpawn(spawn_id={spawn_id}) to {}{context}: {err}",
                        self.peer_node_id
                    );
                }
            }
        }
        impl Drop for SpawnWaiterGuard<'_> {
            fn drop(&mut self) {
                if self.armed {
                    self.send_cancel("");
                }
            }
        }
        let mut waiter_guard = SpawnWaiterGuard {
            sys,
            mgr,
            peer_node_id,
            peer_nonce,
            sent_routed,
            fallback_conn: direct_conn.as_ref(),
            msg_id,
            armed: true,
        };
        let sleep_fut = async move {
            match remaining {
                Some(r) => tokio::time::sleep(r).await,
                None => std::future::pending::<()>().await,
            }
        };
        tokio::pin!(sleep_fut);
        tokio::select! {
            biased;
            res = rx => {
                waiter_guard.armed = false;
                match res {
                    Ok(bytes) => {
                        let mut rd: &[u8] = &bytes;
                        let wire = WireActorRef::decode_wire(&mut rd)?;
                        if !rd.is_empty() {
                            return Err(ActorError::new(ErrorCode::SerializationFailed));
                        }
                        if wire.addr.node_id != peer_node_id {
                            return Err(ActorError::with_message(
                                ErrorCode::ProtocolMismatch,
                                format!(
                                    "SpawnServ on {peer_node_id} returned spoofed actor address {} belonging to another node",
                                    wire.addr
                                ),
                            ));
                        }
                        mgr.resolve_wire_actor_ref::<P>(sys, wire)
                    }
                    Err(err) => Err(err),
                }
            }
            _ = &mut sleep_fut => {
                waiter_guard.armed = false;
                // Best-effort CancelSpawn preserving routed vs direct origin (`G17-BUG-09`).
                waiter_guard.send_cancel(" on timeout");
                Err(ActorError::with_message(
                    ErrorCode::RequestTimeout,
                    format!("remote_spawn(`{factory_name}`) timed out after {timeout:?}"),
                ))
            }
        }
    }

    pub(crate) fn clear_all(&self) {
        self.factories.clear_all();
        self.entries
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clear();
    }
}

/// RAII cleanup guard ensuring coordinator panic or task abort never leaks
/// active `SpawnServ` table slots, `node_mon_id`, or an exported orphan actor (`V02-M26`).
struct CoordinatorCleanupGuard {
    sys: ActorSystem,
    entries: Arc<Mutex<HashMap<SpawnKey, SpawnEntry>>>,
    key: SpawnKey,
    allow_routed_reply: bool,
    node_mon_id: crate::id::NodeMonitorId,
    spawned: Option<(ActorId, Arc<dyn Fn() + Send + Sync>)>,
    completed: bool,
}

impl CoordinatorCleanupGuard {
    #[inline]
    fn set_spawned(&mut self, actor_id: ActorId, kill_fn: Arc<dyn Fn() + Send + Sync>) {
        self.spawned = Some((actor_id, kill_fn));
    }

    #[inline]
    fn defuse(&mut self) {
        self.completed = true;
    }
}

impl Drop for CoordinatorCleanupGuard {
    fn drop(&mut self) {
        if self.completed {
            return;
        }
        self.sys.demonitor_node(self.node_mon_id);
        if let Some((actor_id, kill_fn)) = self.spawned.take() {
            let _ = self
                .sys
                .remote_manager()
                .export_table()
                .unpublish_all(&self.sys, actor_id);
            (kill_fn)();
        }
        let extra_waiters = {
            let mut map = self.entries.lock().unwrap_or_else(|p| p.into_inner());
            let should_remove = map.get(&self.key).is_some_and(|e| {
                matches!(
                    e.state,
                    SpawnEntryState::Initializing { .. } | SpawnEntryState::ResponsePending { .. }
                )
            });
            if should_remove {
                match map.remove(&self.key).map(|e| e.state) {
                    Some(
                        SpawnEntryState::Initializing { extra_waiters, .. }
                        | SpawnEntryState::ResponsePending { extra_waiters, .. },
                    ) => extra_waiters,
                    _ => Vec::new(),
                }
            } else {
                Vec::new()
            }
        };
        let err = ActorError::with_message(
            ErrorCode::RequestReceiverDown,
            "remote_spawn coordinator aborted unexpectedly",
        );
        for (extra_src, extra_mid, extra_prio) in extra_waiters {
            SpawnServ::send_err_now(
                &self.sys,
                self.key.peer,
                self.key.peer_nonce,
                self.allow_routed_reply,
                extra_src,
                extra_mid,
                extra_prio,
                err.clone(),
            );
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_spawn_coordinator(
    sys: ActorSystem,
    entries: Arc<Mutex<HashMap<SpawnKey, SpawnEntry>>>,
    key: SpawnKey,
    allow_routed_reply: bool,
    signature: SpawnSignature,
    source_actor: Option<ActorId>,
    message_id: crate::request::MessageId,
    priority: Priority,
    export_ep: AdvertisedEndpoint,
    wire_ep_override: Option<AdvertisedEndpoint>,
    client_timeout: Duration,
    args_bytes: Bytes,
    factory_fn: ErasedFactoryFn,
    cancel_tx: watch::Sender<Option<ActorError>>,
    mut cancel_rx: watch::Receiver<Option<ActorError>>,
) {
    // Monitor requester node throughout `Initializing` and `ResponsePending`!
    let node_mon_id = allocate_node_monitor_id();
    let cancel_on_disconnect = cancel_tx.clone();
    sys.register_node_monitor(
        node_mon_id,
        key.peer,
        Box::new(move |_nd| {
            let disc_err = ActorError::with_message(
                ErrorCode::RemoteLinkUnreachable,
                format!(
                    "requester node {} disconnected during remote_spawn",
                    key.peer
                ),
            );
            cancel_on_disconnect.send_if_modified(|slot| {
                if slot.is_none() {
                    *slot = Some(disc_err);
                    true
                } else {
                    false
                }
            });
        }),
    );

    let mut cleanup_guard = CoordinatorCleanupGuard {
        sys: sys.internal_view(),
        entries: Arc::clone(&entries),
        key,
        allow_routed_reply,
        node_mon_id,
        spawned: None,
        completed: false,
    };

    // Check if already cancelled before invoking factory!
    if let Some(err) = cancel_rx.borrow().clone() {
        cleanup_guard.defuse();
        finalize_terminal_err(
            &sys,
            &entries,
            key,
            allow_routed_reply,
            signature,
            source_actor,
            message_id,
            priority,
            node_mon_id,
            err,
            true,
        );
        return;
    }

    // Step 1: Synchronously invoke factory & spawn actor (waiting on `on_start`).
    let inst = match factory_fn(&sys, &args_bytes) {
        Ok(i) => i,
        Err(err) => {
            cleanup_guard.defuse();
            finalize_terminal_err(
                &sys,
                &entries,
                key,
                allow_routed_reply,
                signature,
                source_actor,
                message_id,
                priority,
                node_mon_id,
                err,
                false,
            );
            return;
        }
    };

    let actor_id = inst.actor_id;
    let kill_fn = Arc::clone(&inst.kill_fn);
    cleanup_guard.set_spawned(actor_id, Arc::clone(&kill_fn));

    // Step 2: Await `on_start` readiness bounded by `min(client_timeout, max_init_timeout)`!
    // Level-triggered `watch::Receiver::wait_for` guarantees zero lost wakeups
    // even if `CancelSpawn` or requester `NodeDown` raced with `factory_fn`!
    let effective_init_timeout = client_timeout.min(sys.config().remote_spawn_max_init_timeout);
    let init_ok = tokio::select! {
        biased;
        res = cancel_rx.wait_for(|r| r.is_some()) => {
            let err = res
                .ok()
                .and_then(|g| g.clone())
                .unwrap_or_else(|| ActorError::new(ErrorCode::RequestTimeout));
            Err((true, err))
        }
        ready = inst.ready_rx => {
            match ready {
                Ok(Ok(())) => Ok(()),
                Ok(Err(failed)) => Err((false, spawn_failed_to_actor_error(failed))),
                Err(_) => Err((
                    false,
                    ActorError::with_message(
                        ErrorCode::RequestReceiverDown,
                        "remote_spawn actor terminated before completing on_start",
                    ),
                )),
            }
        }
        _ = tokio::time::sleep(effective_init_timeout) => {
            Err((
                true,
                ActorError::with_message(
                    ErrorCode::RequestTimeout,
                    format!("remote_spawn on_start exceeded init timeout {effective_init_timeout:?}"),
                ),
            ))
        }
    };

    if let Err((is_cancel, err)) = init_ok {
        // Kill initializing actor and clean up!
        cleanup_guard.defuse();
        (kill_fn)();
        finalize_terminal_err(
            &sys,
            &entries,
            key,
            allow_routed_reply,
            signature,
            source_actor,
            message_id,
            priority,
            node_mon_id,
            err,
            is_cancel,
        );
        return;
    }

    // Re-check cancellation right after `on_start` before exporting!
    if let Some(err) = cancel_rx.borrow().clone() {
        cleanup_guard.defuse();
        (kill_fn)();
        finalize_terminal_err(
            &sys,
            &entries,
            key,
            allow_routed_reply,
            signature,
            source_actor,
            message_id,
            priority,
            node_mon_id,
            err,
            true,
        );
        return;
    }

    // Step 3: Export the ready actor on `export_ep` (without modifying default slot!).
    let wire = match (inst.export_fn)(&sys, export_ep, wire_ep_override) {
        Ok(w) => w,
        Err(err) => {
            cleanup_guard.defuse();
            (kill_fn)();
            finalize_terminal_err(
                &sys,
                &entries,
                key,
                allow_routed_reply,
                signature,
                source_actor,
                message_id,
                priority,
                node_mon_id,
                err,
                false,
            );
            return;
        }
    };

    // Step 4: Transition `Initializing -> ResponsePending` and flush `ResponseOk`
    //         within `remote_spawn_response_write_timeout` (10s)!
    {
        let mut map = entries.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(err) = cancel_rx.borrow().clone() {
            drop(map);
            cleanup_guard.defuse();
            let _ = sys
                .remote_manager()
                .export_table()
                .unpublish_all(&sys, actor_id);
            (kill_fn)();
            finalize_terminal_err(
                &sys,
                &entries,
                key,
                allow_routed_reply,
                signature,
                source_actor,
                message_id,
                priority,
                node_mon_id,
                err,
                true,
            );
            return;
        }
        let extras = match map.get_mut(&key).map(|e| &mut e.state) {
            Some(SpawnEntryState::Initializing { extra_waiters, .. }) => {
                std::mem::take(extra_waiters)
            }
            _ => Vec::new(),
        };
        map.insert(
            key,
            SpawnEntry {
                signature: Some(signature.clone()),
                state: SpawnEntryState::ResponsePending {
                    wire: wire.clone(),
                    cancel_tx: cancel_tx.clone(),
                    extra_waiters: extras,
                },
            },
        );
    }

    let mut payload = BytesMut::with_capacity(48);
    wire.encode_wire(&mut payload);
    let payload_bytes = payload.freeze();
    let resp_frame = WireFrame::ResponseOk(ResponseOkFrame {
        source_actor: Some(ActorId::SPAWN_SERV),
        dest_actor: source_actor.unwrap_or(ActorId::SPAWN_SERV),
        message_id,
        priority,
        payload: payload_bytes.clone(),
    });

    let write_timeout = sys.config().remote_spawn_response_write_timeout;
    let direct_reply_conn = match key.peer_nonce {
        Some(nonce) => sys
            .remote_manager()
            .get_connection_for_nonce(key.peer, nonce),
        None => sys
            .remote_manager()
            .get_connection(key.peer)
            .filter(|c| !c.is_closed()),
    };
    let write_outcome = if let Some(conn) = direct_reply_conn {
        let first = conn
            .send_control_frame_confirmed_until(&resp_frame, write_timeout, &mut cancel_rx)
            .await;
        if first.is_err() && conn.is_writes_retired() {
            if let Some(next_conn) = sys
                .remote_manager()
                .get_connection_for_nonce(key.peer, conn.peer_nonce())
                && next_conn.attempt_id() != conn.attempt_id()
            {
                next_conn
                    .send_control_frame_confirmed_until(&resp_frame, write_timeout, &mut cancel_rx)
                    .await
            } else {
                first
            }
        } else {
            first
        }
    } else if allow_routed_reply {
        if let Some(relay_conn) = sys
            .remote_manager()
            .get_routed_next_hop_connection(&sys, key.peer)
        {
            let routed_resp = WireFrame::Routed(crate::remote::frame::RoutedFrame {
                origin_node: sys.node_id(),
                final_node: key.peer,
                hop_ttl: sys.config().max_route_hops,
                inner_kind: crate::remote::frame::FrameKind::ResponseOk,
                inner_flags: {
                    let mut fl = crate::remote::frame::frame_flags::HAS_SENDER;
                    if priority.is_high() {
                        fl |= crate::remote::frame::frame_flags::URGENT;
                    }
                    fl
                },
                inner_payload: {
                    let mut inner = BytesMut::with_capacity(24 + payload_bytes.len());
                    crate::codec::wire_buf::write_fixed_with(&mut inner, 24, |w| {
                        w.put_u64_le(ActorId::SPAWN_SERV.as_u64());
                        w.put_u64_le(source_actor.unwrap_or(ActorId::SPAWN_SERV).as_u64());
                        w.put_u64_le(message_id.as_raw());
                    });
                    inner.extend_from_slice(&payload_bytes);
                    inner.freeze()
                },
            });
            let first = relay_conn
                .send_control_frame_confirmed_until(&routed_resp, write_timeout, &mut cancel_rx)
                .await;
            if first.is_err() && relay_conn.is_writes_retired() {
                if let Some(next_conn) = sys
                    .remote_manager()
                    .get_connection_for_nonce(relay_conn.peer_node_id(), relay_conn.peer_nonce())
                    && next_conn.attempt_id() != relay_conn.attempt_id()
                {
                    next_conn
                        .send_control_frame_confirmed_until(
                            &routed_resp,
                            write_timeout,
                            &mut cancel_rx,
                        )
                        .await
                } else {
                    first
                }
            } else {
                first
            }
        } else {
            Err(ActorError::new(ErrorCode::NoRouteToReceivingNode))
        }
    } else {
        Err(ActorError::new(ErrorCode::RemoteLinkUnreachable))
    };

    // Always remove requester ownership monitor now!
    cleanup_guard.defuse();
    sys.demonitor_node(node_mon_id);

    match write_outcome {
        Ok(()) => {
            // Transition `ResponsePending -> Completed`! Actor is now INDEPENDENT!
            let extra_waiters = {
                let mut map = entries.lock().unwrap_or_else(|p| p.into_inner());
                let extras = match map.get_mut(&key).map(|e| &mut e.state) {
                    Some(SpawnEntryState::ResponsePending { extra_waiters, .. }) => {
                        std::mem::take(extra_waiters)
                    }
                    _ => Vec::new(),
                };
                map.insert(
                    key,
                    SpawnEntry {
                        signature: Some(signature),
                        state: SpawnEntryState::Completed {
                            wire: wire.clone(),
                            finished_at: Instant::now(),
                        },
                    },
                );
                extras
            };
            // Reply to any duplicate SpawnId waiters using EACH waiter's own `MessageId`!
            for (extra_src, extra_mid, extra_prio) in extra_waiters {
                SpawnServ::send_ok_now(
                    &sys,
                    key.peer,
                    key.peer_nonce,
                    allow_routed_reply,
                    extra_src,
                    extra_mid,
                    extra_prio,
                    wire.clone(),
                );
            }
        }
        Err(err) => {
            // Response write failed, timed out, or cancelled before transport flush ->
            // unpublish + kill undelivered actor and record `Cancelled` tombstone!
            let _ = sys
                .remote_manager()
                .export_table()
                .unpublish_all(&sys, actor_id);
            (kill_fn)();
            let extra_waiters = {
                let mut map = entries.lock().unwrap_or_else(|p| p.into_inner());
                let extras = match map.get_mut(&key).map(|e| &mut e.state) {
                    Some(SpawnEntryState::ResponsePending { extra_waiters, .. }) => {
                        std::mem::take(extra_waiters)
                    }
                    _ => Vec::new(),
                };
                map.insert(
                    key,
                    SpawnEntry {
                        signature: Some(signature),
                        state: SpawnEntryState::Cancelled {
                            error: err.clone(),
                            finished_at: Instant::now(),
                        },
                    },
                );
                extras
            };
            SpawnServ::send_err_now(
                &sys,
                key.peer,
                key.peer_nonce,
                allow_routed_reply,
                source_actor,
                message_id,
                priority,
                err.clone(),
            );
            for (extra_src, extra_mid, extra_prio) in extra_waiters {
                SpawnServ::send_err_now(
                    &sys,
                    key.peer,
                    key.peer_nonce,
                    allow_routed_reply,
                    extra_src,
                    extra_mid,
                    extra_prio,
                    err.clone(),
                );
            }
        }
    }
}

fn spawn_failed_to_actor_error(failed: crate::error::SpawnFailed) -> ActorError {
    match failed.reason {
        crate::error::ExitReason::Failed(err) => err,
        crate::error::ExitReason::Kill => ActorError::with_message(
            ErrorCode::RequestReceiverDown,
            "remote_spawn actor killed during on_start",
        ),
        crate::error::ExitReason::UserShutdown => ActorError::new(ErrorCode::ActorSystemShutdown),
        other => ActorError::with_message(
            ErrorCode::InvalidArgument,
            format!("remote_spawn on_start failed: {other}"),
        ),
    }
}

#[allow(clippy::too_many_arguments)]
fn finalize_terminal_err(
    sys: &ActorSystem,
    entries: &Mutex<HashMap<SpawnKey, SpawnEntry>>,
    key: SpawnKey,
    allow_routed_reply: bool,
    signature: SpawnSignature,
    source_actor: Option<ActorId>,
    message_id: crate::request::MessageId,
    priority: Priority,
    node_mon_id: crate::id::NodeMonitorId,
    error: ActorError,
    is_cancel: bool,
) {
    sys.demonitor_node(node_mon_id);
    let extra_waiters = {
        let mut map = entries.lock().unwrap_or_else(|p| p.into_inner());
        let extras = match map.get_mut(&key).map(|e| &mut e.state) {
            Some(
                SpawnEntryState::Initializing { extra_waiters, .. }
                | SpawnEntryState::ResponsePending { extra_waiters, .. },
            ) => std::mem::take(extra_waiters),
            _ => Vec::new(),
        };
        let finished_at = Instant::now();
        let next_state = if is_cancel {
            SpawnEntryState::Cancelled {
                error: error.clone(),
                finished_at,
            }
        } else {
            SpawnEntryState::Failed {
                error: error.clone(),
                finished_at,
            }
        };
        map.insert(
            key,
            SpawnEntry {
                signature: Some(signature),
                state: next_state,
            },
        );
        extras
    };

    SpawnServ::send_err_now(
        sys,
        key.peer,
        key.peer_nonce,
        allow_routed_reply,
        source_actor,
        message_id,
        priority,
        error.clone(),
    );
    for (extra_src, extra_mid, extra_prio) in extra_waiters {
        SpawnServ::send_err_now(
            sys,
            key.peer,
            key.peer_nonce,
            allow_routed_reply,
            extra_src,
            extra_mid,
            extra_prio,
            error.clone(),
        );
    }
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;

    use bytes::BytesMut;
    use serde::{Deserialize, Serialize};
    use tokio::sync::Notify;

    use crate::actor::{Actor, Context, HandlerDispatch};
    use crate::codec::{DecodeCtx, EncodeCtx, RemoteProtocol, WireDecode, WireEncode};
    use crate::config::{ActorSystemConfig, FactoryOptions, ListenConfig};
    use crate::error::{ActorError, ErrorCode};
    use crate::id::{
        ActorId, ApplicationId, CodecId, DeterministicIdentityGenerator, ExportGeneration,
        ProtocolId, ProtocolVersion, VariantId,
    };
    use crate::mailbox::Priority;
    use crate::protocol::{Payload, Protocol, RequestMessage, SpawnArgs, stable_protocol_id};
    use crate::remote::frame::{RequestFrame, WireFrame};
    use crate::remote::spawn_serv::{
        SPAWN_SERV_CODEC_ID, SPAWN_SERV_PROTOCOL_ID, SPAWN_SERV_PROTOCOL_VERSION,
        VARIANT_REMOTE_SPAWN,
    };
    use crate::request::MessageId;
    use crate::request::promise::RawReplyRoute;
    use crate::runtime::ActorSystem;

    #[derive(Clone, Debug, Serialize, Deserialize)]
    struct CounterArgs {
        base: i64,
    }
    impl SpawnArgs for CounterArgs {
        const ARGS_PROTOCOL_ID: ProtocolId = stable_protocol_id("raf.test.s26.counter_args");
    }

    #[derive(Clone, Debug, Serialize, Deserialize)]
    struct WrongArgs(u32);
    impl SpawnArgs for WrongArgs {
        const ARGS_PROTOCOL_ID: ProtocolId = stable_protocol_id("raf.test.s26.wrong_args");
    }

    #[derive(Clone, Debug)]
    struct GetVal;

    #[derive(Clone, Debug)]
    enum CounterProto {
        Get(GetVal),
    }

    impl Protocol for CounterProto {
        const WIRE_NAME: &'static str = "raf.test.s26.counter";
        const PROTOCOL_ID: ProtocolId = stable_protocol_id(Self::WIRE_NAME);
        const PROTOCOL_VERSION: ProtocolVersion = ProtocolVersion::V1;
        const CODEC_ID: CodecId = CodecId::RAF_BINARY;
        type BlockingMessage = Self;
        fn into_blocking_message(payload: Payload<Self>, _: Option<RawReplyRoute>) -> Self {
            match payload {
                Payload::Owned(v) => v,
                Payload::Shared(_) => Self::Get(GetVal),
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

    impl RequestMessage<CounterProto> for GetVal {
        type Reply = i64;
        const VARIANT_ID: VariantId = VariantId::new(1);
        fn into_protocol(self) -> CounterProto {
            CounterProto::Get(self)
        }
        fn decode_remote_reply(
            src: &mut &[u8],
            ctx: &mut DecodeCtx<'_>,
        ) -> Result<i64, ActorError> {
            i64::wire_decode(src, ctx)
        }
    }

    impl RemoteProtocol for CounterProto {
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
            Ok(Self::Get(GetVal))
        }
        fn encode_reply_for_variant(
            _: VariantId,
            reply: &dyn std::any::Any,
            dst: &mut BytesMut,
            ctx: &mut EncodeCtx<'_>,
        ) -> Result<(), ActorError> {
            let v = reply
                .downcast_ref::<i64>()
                .ok_or_else(|| ActorError::new(ErrorCode::ProtocolMismatch))?;
            v.wire_encode(dst, ctx)
        }
    }

    struct CounterActor {
        val: i64,
        gate: Option<Arc<Notify>>,
    }

    impl Actor for CounterActor {
        type Protocol = CounterProto;
        async fn on_start(&mut self, _ctx: &mut Context<Self>) -> Result<(), ActorError> {
            if let Some(ref g) = self.gate {
                g.notified().await;
            }
            Ok(())
        }
    }

    impl HandlerDispatch for CounterActor {
        const IS_SYNC: bool = true;
        fn dispatch_sync(
            &mut self,
            _ctx: &mut Context<Self>,
            payload: Payload<CounterProto>,
            reply: Option<RawReplyRoute>,
        ) {
            if let Payload::Owned(CounterProto::Get(GetVal)) = payload
                && let Some(r) = reply
            {
                r.deliver(self.val);
            }
        }
        async fn dispatch_async(
            &mut self,
            _: &mut Context<Self>,
            _: Payload<CounterProto>,
            _: Option<RawReplyRoute>,
        ) {
        }
    }

    fn sys_node(id: u64, nonce: u64, max_tombstones: usize) -> ActorSystem {
        let cfg = ActorSystemConfig {
            application_id: ApplicationId::new(260),
            node_id_generator: Some(DeterministicIdentityGenerator::new(id, nonce).into_arc()),
            remote_spawn_max_tombstones: max_tombstones,
            remote_spawn_max_init_timeout: Duration::from_secs(2),
            ..Default::default()
        };
        ActorSystem::new(cfg).unwrap()
    }

    #[tokio::test]
    async fn factory_registration_idempotent_spawn_id_and_capacity_eviction() {
        let srv = sys_node(1, 100, 2);
        let cli = sys_node(2, 200, 16);

        let ep_srv = srv
            .open(ListenConfig::tcp(SocketAddr::new(
                IpAddr::V4(Ipv4Addr::LOCALHOST),
                0,
            )))
            .await
            .unwrap();

        let calls = Arc::new(AtomicUsize::new(0));
        let calls_f = Arc::clone(&calls);
        srv.register_factory(
            "counter",
            move |args: CounterArgs| {
                calls_f.fetch_add(1, Ordering::Relaxed);
                Ok(CounterActor {
                    val: args.base,
                    gate: None,
                })
            },
            FactoryOptions::default(),
        )
        .unwrap();

        // Duplicate register_factory -> AlreadyRegistered!
        assert_eq!(
            srv.register_factory(
                "counter",
                |args: CounterArgs| Ok(CounterActor {
                    val: args.base,
                    gate: None
                }),
                FactoryOptions::default(),
            )
            .unwrap_err()
            .code,
            ErrorCode::AlreadyRegistered
        );

        // Explicit replace_factory succeeds!
        let calls_f2 = Arc::clone(&calls);
        srv.replace_factory(
            "counter",
            move |args: CounterArgs| {
                calls_f2.fetch_add(1, Ordering::Relaxed);
                Ok(CounterActor {
                    val: args.base + 10,
                    gate: None,
                })
            },
            FactoryOptions::default(),
        )
        .unwrap();

        // Static Args mismatch -> ProtocolMismatch!
        assert_eq!(
            cli.remote_spawn::<WrongArgs, CounterProto>(
                ep_srv,
                "counter",
                WrongArgs(1),
                Duration::from_secs(2),
            )
            .await
            .unwrap_err()
            .code,
            ErrorCode::ProtocolMismatch
        );

        // Unknown factory -> UnknownActor!
        assert_eq!(
            cli.remote_spawn::<CounterArgs, CounterProto>(
                srv.node_id(),
                "no_such_factory",
                CounterArgs { base: 1 },
                Duration::from_secs(2),
            )
            .await
            .unwrap_err()
            .code,
            ErrorCode::UnknownActor
        );

        // Duplicate SpawnId idempotency test (sending exact same SpawnId=777 twice!):
        let conn = cli.remote_manager().get_connection(srv.node_id()).unwrap();
        let mut args_buf = BytesMut::new();
        let mut enc = EncodeCtx::new(&cli);
        CounterArgs { base: 32 }
            .encode_spawn_args(&mut args_buf, &mut enc)
            .unwrap();
        let mut payload = BytesMut::new();
        "counter"
            .to_owned()
            .wire_encode(&mut payload, &mut enc)
            .unwrap();
        Some(ep_srv).wire_encode(&mut payload, &mut enc).unwrap();
        CounterArgs::ARGS_PROTOCOL_ID
            .as_u64()
            .wire_encode(&mut payload, &mut enc)
            .unwrap();
        CounterArgs::ARGS_PROTOCOL_VERSION
            .as_u32()
            .wire_encode(&mut payload, &mut enc)
            .unwrap();
        CounterArgs::ARGS_CODEC_ID
            .as_u16()
            .wire_encode(&mut payload, &mut enc)
            .unwrap();
        CounterProto::PROTOCOL_ID
            .as_u64()
            .wire_encode(&mut payload, &mut enc)
            .unwrap();
        CounterProto::PROTOCOL_VERSION
            .as_u32()
            .wire_encode(&mut payload, &mut enc)
            .unwrap();
        CounterProto::CODEC_ID
            .as_u16()
            .wire_encode(&mut payload, &mut enc)
            .unwrap();
        2000u64.wire_encode(&mut payload, &mut enc).unwrap();
        args_buf
            .freeze()
            .wire_encode(&mut payload, &mut enc)
            .unwrap();
        let raw_payload = payload.freeze();

        let before = calls.load(Ordering::Relaxed);
        let dup_frame = WireFrame::Request(RequestFrame {
            source_actor: Some(ActorId::SPAWN_SERV),
            dest_actor: ActorId::SPAWN_SERV,
            export_gen: ExportGeneration::INITIAL,
            protocol_id: SPAWN_SERV_PROTOCOL_ID,
            protocol_version: SPAWN_SERV_PROTOCOL_VERSION,
            codec_id: SPAWN_SERV_CODEC_ID,
            variant_id: VARIANT_REMOTE_SPAWN,
            message_id: MessageId::from_raw(777),
            priority: Priority::High,
            payload: raw_payload.clone(),
        });
        conn.send_control_frame(&dup_frame).unwrap();
        conn.send_control_frame(&dup_frame).unwrap();
        tokio::time::sleep(Duration::from_millis(80)).await;
        assert_eq!(
            calls.load(Ordering::Relaxed) - before,
            1,
            "duplicate SpawnId MUST invoke factory at most once!"
        );

        // Capacity saturation test (`max_tombstones = 2`):
        // Register a gated slow factory, launch 2 active spawns filling both slots ->
        // 3rd spawn MUST fail immediately with `SpawnCapacityExceeded` (NEVER evicting active!)
        let gate = Arc::new(Notify::new());
        let gate_f = Arc::clone(&gate);
        srv.register_factory(
            "gated",
            move |args: CounterArgs| {
                Ok(CounterActor {
                    val: args.base,
                    gate: Some(Arc::clone(&gate_f)),
                })
            },
            FactoryOptions::default(),
        )
        .unwrap();

        let s1 = tokio::spawn({
            let c = cli.clone();
            let nid = srv.node_id();
            async move {
                c.remote_spawn::<CounterArgs, CounterProto>(
                    nid,
                    "gated",
                    CounterArgs { base: 1 },
                    Duration::from_secs(5),
                )
                .await
            }
        });
        let s2 = tokio::spawn({
            let c = cli.clone();
            let nid = srv.node_id();
            async move {
                c.remote_spawn::<CounterArgs, CounterProto>(
                    nid,
                    "gated",
                    CounterArgs { base: 2 },
                    Duration::from_secs(5),
                )
                .await
            }
        });
        tokio::time::sleep(Duration::from_millis(60)).await;

        let cap_err = cli
            .remote_spawn::<CounterArgs, CounterProto>(
                srv.node_id(),
                "gated",
                CounterArgs { base: 3 },
                Duration::from_secs(5),
            )
            .await
            .expect_err("saturated active spawns must return SpawnCapacityExceeded");
        assert_eq!(cap_err.code, ErrorCode::SpawnCapacityExceeded);

        // Release gate -> s1 and s2 succeed; then a 4th spawn evicts oldest Completed tombstone!
        gate.notify_waiters();
        let a1 = s1.await.unwrap().expect("s1 ok");
        let a2 = s2.await.unwrap().expect("s2 ok");
        let ac = cli.async_client();
        assert_eq!(
            ac.mail(GetVal)
                .request(&a1, Duration::from_secs(2))
                .await
                .unwrap(),
            1
        );
        assert_eq!(
            ac.mail(GetVal)
                .request(&a2, Duration::from_secs(2))
                .await
                .unwrap(),
            2
        );

        let a4 = cli
            .remote_spawn::<CounterArgs, CounterProto>(
                srv.node_id(),
                "counter",
                CounterArgs { base: 32 },
                Duration::from_secs(2),
            )
            .await
            .expect("evicting completed tombstone allows new spawn");
        assert_eq!(
            ac.mail(GetVal)
                .request(&a4, Duration::from_secs(2))
                .await
                .unwrap(),
            42
        );
        assert!(srv.remote_manager().spawn_serv().entry_count() <= 2);

        cli.shutdown().await.unwrap();
        srv.shutdown().await.unwrap();
    }

    #[tokio::test]
    async fn r08_spawn_serv_identity_blocks_cross_incarnation_cancel_and_seeds_service_ids() {
        use super::{
            SPAWN_SERV_CODEC_ID, SPAWN_SERV_PROTOCOL_ID, SPAWN_SERV_PROTOCOL_VERSION, SpawnEntry,
            SpawnEntryState, SpawnKey, SpawnServ, VARIANT_REMOTE_SPAWN,
        };
        use crate::id::{ActorId, ExportGeneration, InstanceNonce, NodeId};
        use crate::mailbox::Priority;
        use crate::remote::AdvertisedEndpoint;
        use crate::remote::frame::RequestFrame;
        use crate::remote::registry_serv::SystemServiceClient;
        use crate::request::pending::SlotGenSlab;
        use tokio::sync::watch;

        // 1. Independent `SystemServiceClient` instances with distinct `InstanceNonce`s
        //    allocate disjoint initial `MessageId` / `SpawnId`s (`R08`).
        let sys1 = ActorSystem::new(crate::ActorSystemConfig {
            allow_indirect_routing: true,
            node_id_generator: Some(
                crate::id::DeterministicIdentityGenerator::new(300, 100).into_arc(),
            ),
            ..Default::default()
        })
        .unwrap();
        let sys2 = ActorSystem::new(crate::ActorSystemConfig {
            allow_indirect_routing: true,
            node_id_generator: Some(
                crate::id::DeterministicIdentityGenerator::new(300, 200).into_arc(),
            ),
            ..Default::default()
        })
        .unwrap();
        let c1 = SystemServiceClient::with_nonce(sys1.instance_nonce());
        let c2 = SystemServiceClient::with_nonce(sys2.instance_nonce());
        let (id1, _r1) = c1
            .register_waiter(&sys1, NodeId::new(900), None, ActorId::SPAWN_SERV)
            .unwrap();
        let (id2, _r2) = c2
            .register_waiter(&sys2, NodeId::new(900), None, ActorId::SPAWN_SERV)
            .unwrap();
        assert_ne!(
            id1, id2,
            "R08: distinct incarnations must not start with identical service MessageId"
        );

        // 2. Exact `G17-recheck` R08 white-box proof: even if a raw numeric
        //    `spawn_id` collides, a direct cancel with `Some(nonce=200)` MUST
        //    NOT cancel an existing routed `(peer, None, id)` OR `(peer, Some(100), id)`.
        let a = SlotGenSlab::<()>::new(0).insert(()).unwrap().as_raw();
        let b = SlotGenSlab::<()>::new(0).insert(()).unwrap().as_raw();
        assert_eq!(a, b);
        let serv = SpawnServ::new();
        let peer = NodeId::new(300);

        let (tx_legacy, rx_legacy) = watch::channel(None);
        let (tx_old, rx_old) = watch::channel(None);
        {
            let mut map = serv.entries.lock().unwrap();
            map.insert(
                SpawnKey {
                    peer,
                    peer_nonce: None,
                    spawn_id: a,
                },
                SpawnEntry {
                    signature: None,
                    state: SpawnEntryState::Initializing {
                        cancel_tx: tx_legacy,
                        extra_waiters: vec![],
                    },
                },
            );
            map.insert(
                SpawnKey {
                    peer,
                    peer_nonce: Some(InstanceNonce::new(100)),
                    spawn_id: a,
                },
                SpawnEntry {
                    signature: None,
                    state: SpawnEntryState::Initializing {
                        cancel_tx: tx_old,
                        extra_waiters: vec![],
                    },
                },
            );
        }

        // Different incarnation `nonce=200` MUST NOT cancel either entry!
        serv.handle_cancel_spawn(&sys1, peer, Some(InstanceNonce::new(200)), b);
        assert!(
            rx_legacy.borrow().is_none(),
            "R08: incarnation 200 must never cancel legacy routed entry (peer_nonce=None)"
        );
        assert!(
            rx_old.borrow().is_none(),
            "R08: incarnation 200 must never cancel incarnation 100 entry"
        );

        // Same incarnation `nonce=100` DOES cancel its exact entry!
        serv.handle_cancel_spawn(&sys1, peer, Some(InstanceNonce::new(100)), b);
        assert!(
            rx_old.borrow().is_some(),
            "R08: matching incarnation 100 must cancel its exact entry"
        );
        assert!(
            rx_legacy.borrow().is_none(),
            "R08: cancelling incarnation 100 must leave legacy None entry untouched"
        );

        // 3. Early cancel tombstone for `(peer, Some(100), early_id)` blocks a
        //    late routed `remote_spawn` carrying `requester_nonce = 100` without
        //    ever invoking the factory!
        let srv_early = ActorSystem::new(crate::ActorSystemConfig {
            allow_indirect_routing: true,
            ..Default::default()
        })
        .unwrap();
        srv_early
            .open(crate::ListenConfig::tcp("127.0.0.1:0".parse().unwrap()))
            .await
            .unwrap();
        let factory_calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let fc = Arc::clone(&factory_calls);
        srv_early
            .register_factory::<CounterArgs, CounterActor, _>(
                "early_cancel_probe",
                move |args| {
                    fc.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    Ok(CounterActor {
                        val: args.base,
                        gate: None,
                    })
                },
                FactoryOptions::default(),
            )
            .unwrap();

        let early_mid = crate::request::MessageId::pack(7, 0, 99);
        let early_nonce = InstanceNonce::new(100);
        srv_early.remote_manager().spawn_serv().handle_cancel_spawn(
            &srv_early,
            peer,
            Some(early_nonce),
            early_mid.as_raw(),
        );

        // Build late routed SpawnServ request carrying trailing `requester_nonce = 100`.
        let mut args_buf = BytesMut::new();
        let mut enc = EncodeCtx::new(&srv_early);
        CounterArgs { base: 1 }
            .encode_spawn_args(&mut args_buf, &mut enc)
            .unwrap();
        let mut req_payload = BytesMut::new();
        "early_cancel_probe"
            .to_owned()
            .wire_encode(&mut req_payload, &mut enc)
            .unwrap();
        Option::<AdvertisedEndpoint>::None
            .wire_encode(&mut req_payload, &mut enc)
            .unwrap();
        CounterArgs::ARGS_PROTOCOL_ID
            .as_u64()
            .wire_encode(&mut req_payload, &mut enc)
            .unwrap();
        CounterArgs::ARGS_PROTOCOL_VERSION
            .as_u32()
            .wire_encode(&mut req_payload, &mut enc)
            .unwrap();
        CounterArgs::ARGS_CODEC_ID
            .as_u16()
            .wire_encode(&mut req_payload, &mut enc)
            .unwrap();
        CounterProto::PROTOCOL_ID
            .as_u64()
            .wire_encode(&mut req_payload, &mut enc)
            .unwrap();
        CounterProto::PROTOCOL_VERSION
            .as_u32()
            .wire_encode(&mut req_payload, &mut enc)
            .unwrap();
        CounterProto::CODEC_ID
            .as_u16()
            .wire_encode(&mut req_payload, &mut enc)
            .unwrap();
        1_000u64.wire_encode(&mut req_payload, &mut enc).unwrap();
        args_buf
            .freeze()
            .wire_encode(&mut req_payload, &mut enc)
            .unwrap();
        early_nonce
            .as_u64()
            .wire_encode(&mut req_payload, &mut enc)
            .unwrap();

        srv_early
            .remote_manager()
            .spawn_serv()
            .handle_inbound_request(
                &srv_early,
                peer,
                None, // arrived routed!
                RequestFrame {
                    source_actor: Some(ActorId::SPAWN_SERV),
                    dest_actor: ActorId::SPAWN_SERV,
                    export_gen: ExportGeneration::INITIAL,
                    protocol_id: SPAWN_SERV_PROTOCOL_ID,
                    protocol_version: SPAWN_SERV_PROTOCOL_VERSION,
                    codec_id: SPAWN_SERV_CODEC_ID,
                    variant_id: VARIANT_REMOTE_SPAWN,
                    message_id: early_mid,
                    priority: Priority::High,
                    payload: req_payload.freeze(),
                },
            );
        tokio::task::yield_now().await;
        assert_eq!(
            factory_calls.load(std::sync::atomic::Ordering::SeqCst),
            0,
            "R08: early direct CancelSpawn tombstone must prevent late routed SpawnServ request from running factory"
        );

        drop(_r1);
        drop(_r2);
        srv_early.shutdown().await.unwrap();
        sys1.shutdown().await.unwrap();
        sys2.shutdown().await.unwrap();
    }

    #[test]
    fn r3_factory_registry_clear_all_seals_against_late_registration() {
        let reg = super::FactoryRegistry::new();
        reg.clear_all();
        let err = reg
            .register::<CounterArgs, CounterActor, _>(
                "late_factory".to_owned(),
                |args| {
                    Ok(CounterActor {
                        val: args.base,
                        gate: None,
                    })
                },
                crate::config::FactoryOptions::default(),
                false,
            )
            .unwrap_err();
        assert_eq!(err.code, ErrorCode::ActorSystemShutdown);
    }
}
