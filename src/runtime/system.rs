//! Context-aware dual-mode (Attached / Owned) [`ActorSystem`] facade and
//! idempotent graceful shutdown coordination.

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::future::Future;
use std::sync::atomic::{AtomicU8, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, RwLock, Weak};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use tokio::runtime::{Builder as TokioRuntimeBuilder, Handle, Runtime};
use tokio::sync::{Notify, oneshot, watch};
#[cfg(feature = "io")]
use tokio::task::AbortHandle;

use crate::actor::cell::{spawn_event_actor, spawn_event_actor_with};
use crate::actor::{Actor, ActorRef, Context, HandlerDispatch, NodeDown};
use crate::blocking::BlockingActor;
use crate::blocking::runner::spawn_blocking_actor;
#[cfg(feature = "remote")]
use crate::codec::RemoteProtocol;
use crate::config::{ActorSystemConfig, BlockingOptions, MailboxPolicy, SpawnOptions};
#[cfg(feature = "remote")]
use crate::config::{ConnectConfig, FactoryExecution, FactoryOptions, ListenConfig, RetryPolicy};
use crate::error::{ActorError, ErrorCode, ExitReason, ShutdownError, SpawnFailed};
use crate::external::{AsyncClient, ScopedActor};
use crate::id::{
    ActorAddr, ActorId, ApplicationId, InstanceNonce, NodeId, NodeIdGenerator, NodeMonitorId,
    OsRandomIdentityGenerator, ProtocolId,
};
use crate::mailbox::ControlSignal;
use crate::mailbox::waker::BlockingParker;
use crate::protocol::Protocol;
#[cfg(feature = "remote")]
use crate::protocol::SpawnArgs;
use crate::registry::{EndpointDirectory, NameTable};
#[cfg(feature = "remote")]
use crate::remote::manager::RemoteManager;
#[cfg(feature = "remote")]
use crate::remote::registry_serv::RegistryServ;
#[cfg(feature = "remote")]
use crate::remote::spawn_serv::SpawnServ;
#[cfg(feature = "remote")]
use crate::remote::{
    AdvertisedEndpoint, BlockingFactoryActor, EndpointSpec, RemoteSpawnable, RemoteTarget,
};
use crate::request::pending::SystemPendingQuota;
use crate::runtime::clock::Clock;
use crate::runtime::control_block::LocalWeakHeader;
use crate::runtime::detached::{DetachedHandle, DetachedRegistry};
#[cfg(feature = "remote")]
use crate::runtime::introspection::PeerSnapshot;
use crate::runtime::introspection::SystemSnapshot;
use crate::runtime::timing_wheel::ShardedWheelClock;

const SYS_RUNNING: u8 = 0;
const SYS_DRAINING: u8 = 1;
pub(crate) const SYS_SHUTDOWN: u8 = 2;

static NEXT_SYSTEM_UID: AtomicU64 = AtomicU64::new(1);

#[inline]
fn next_system_uid() -> u64 {
    NEXT_SYSTEM_UID.fetch_add(1, Ordering::Relaxed)
}

thread_local! {
    /// Lock-free 8-slot thread-local ring cache of verified `(system_uid, TypeId)`
    /// entries avoiding global `protocol_registry` `RwLock` contention on repeated
    /// `find::<P>` / `lookup::<P>` / `spawn` calls (`P1`).
    static VERIFIED_PROTOCOLS: std::cell::RefCell<([(u64, std::any::TypeId); 8], usize)> =
        const { std::cell::RefCell::new(([(0, std::any::TypeId::of::<()>()); 8], 0)) };
}
/// High bit in `ActorSystemInner::external_owners` set atomically when the
/// last external owner drops (`1 -> SEALED_BIT`), permanently preventing
/// `ctx.system().clone()` from resurrecting external ownership (`0 -> 1`).
const EXTERNAL_OWNERS_SEALED_BIT: usize = 1usize << (usize::BITS - 1);

/// Internal classification of tracked local actors for runtime introspection
/// ([`SystemSnapshot`]) and telemetry labels (`raf.system.active_actors`).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum ActorKind {
    Event,
    Blocking,
    Companion,
}

impl ActorKind {
    #[inline]
    pub(crate) const fn as_label(self) -> &'static str {
        match self {
            Self::Event => "event",
            Self::Blocking => "blocking",
            Self::Companion => "companion",
        }
    }
}

/// Shutdown delivery target stored inline inside [`ActiveActorEntry`] with
/// zero heap allocation in production builds.
pub(crate) enum ActiveActorTarget {
    Local(LocalWeakHeader),
    #[cfg(test)]
    Mock {
        send_user_shutdown: Box<dyn Fn() + Send + Sync>,
        send_kill: Box<dyn Fn() + Send + Sync>,
    },
}

impl ActiveActorTarget {
    #[inline]
    fn send_user_shutdown(&self) {
        match self {
            Self::Local(hdr) => {
                hdr.mark_system_shutting_down();
                hdr.push_control(ControlSignal::UserShutdown);
            }
            #[cfg(test)]
            Self::Mock {
                send_user_shutdown, ..
            } => send_user_shutdown(),
        }
    }

    #[inline]
    fn send_kill(&self) {
        match self {
            Self::Local(hdr) => hdr.kill(),
            #[cfg(test)]
            Self::Mock { send_kill, .. } => send_kill(),
        }
    }
}

/// Internal lifecycle hooks registered for every active local actor (event,
/// blocking, or companion) so `ActorSystem::shutdown` can drive
/// `Draining -> Kill -> Join`.
pub(crate) struct ActiveActorEntry {
    pub(crate) target: ActiveActorTarget,
    pub(crate) kind: ActorKind,
    pub(crate) is_hidden: bool,
}

impl ActiveActorEntry {
    #[inline]
    pub(crate) fn local(weak_header: LocalWeakHeader, kind: ActorKind, is_hidden: bool) -> Self {
        Self {
            target: ActiveActorTarget::Local(weak_header),
            kind,
            is_hidden,
        }
    }
}

#[derive(Default)]
struct ActiveActorsTable {
    entries: HashMap<ActorAddr, ActiveActorEntry>,
    user_count: usize,
    hidden_count: usize,
    snapshot_user_count: usize,
    snapshot_hidden_count: usize,
    snapshot_blocking_count: usize,
}

enum RuntimeMode {
    /// Attached to a caller-managed Tokio runtime (`shutdown` never touches it).
    Attached,
    /// Owned multi-threaded Tokio runtime created by `ActorSystem::new` from sync context.
    /// Dropped on a dedicated non-Tokio reaper thread if shut down from inside an async context.
    Owned(Mutex<Option<Runtime>>),
}

/// `O(1)` slab registry tracking active [`ScopedActor`] [`BlockingParker`]s
/// without `O(S)` linear scans on creation (`R4-PERF-05`).
#[derive(Default)]
struct ScopedParkerRegistry {
    slots: Vec<Option<Weak<BlockingParker>>>,
    free: Vec<usize>,
}

impl ScopedParkerRegistry {
    #[inline]
    fn insert(&mut self, parker: Weak<BlockingParker>) -> usize {
        if let Some(idx) = self.free.pop() {
            self.slots[idx] = Some(parker);
            idx
        } else {
            let idx = self.slots.len();
            self.slots.push(Some(parker));
            idx
        }
    }

    #[inline]
    fn remove(&mut self, idx: usize) {
        if let Some(slot) = self.slots.get_mut(idx)
            && slot.take().is_some()
        {
            self.free.push(idx);
        }
    }
}

#[derive(Default)]
struct BlockingThreadRegistry {
    /// Active `BlockingActor` OS thread join handles keyed by actor address.
    active: HashMap<ActorAddr, JoinHandle<()>>,
    /// Addresses of blocking threads that completed exit before their spawner
    /// inserted the `JoinHandle` (eliminates startup-vs-exit leak race).
    exited_before_register: HashSet<ActorAddr>,
    /// Handles whose blocking actor has finished exit and is ready for OS `.join()`.
    reapable: Vec<JoinHandle<()>>,
}

#[cfg(feature = "io")]
#[derive(Default)]
struct IoTasksRegistry {
    tasks: HashMap<u64, Option<AbortHandle>>,
    closed: bool,
}

pub(crate) struct ActorSystemInner {
    node_id: NodeId,
    instance_nonce: InstanceNonce,
    created_at: Instant,
    config: ActorSystemConfig,
    handle: Handle,
    runtime_mode: RuntimeMode,
    clock: Arc<dyn Clock>,
    default_clock: Option<Arc<ShardedWheelClock>>,
    next_actor_id: AtomicU64,
    /// Number of live external user-owned [`ActorSystem`] handles.
    /// When this drops from `1 -> 0`, `ActorSystem::drop` triggers non-blocking shutdown.
    external_owners: AtomicUsize,
    shutdown_state: Arc<AtomicU8>,
    shutdown_watch: watch::Sender<bool>,
    shutdown_done: Notify,
    active_actors: Mutex<ActiveActorsTable>,
    active_user_count: AtomicUsize,
    active_hidden_count: AtomicUsize,
    snapshot_user_count: AtomicUsize,
    snapshot_hidden_count: AtomicUsize,
    snapshot_blocking_count: AtomicUsize,
    user_actors_empty_notify: Notify,
    hidden_actors_empty_notify: Notify,
    actors_empty_notify: Notify,
    actor_unregistered_notify: Notify,
    #[cfg(feature = "io")]
    io_tasks: Mutex<IoTasksRegistry>,
    #[cfg(feature = "io")]
    io_tasks_empty_notify: Notify,
    #[cfg(feature = "io")]
    next_io_task_id: AtomicU64,
    /// Monotonic process-unique ID (never reused across drop/realloc) used as
    /// the ABA-free key for the thread-local verified-protocol cache (`P1`).
    system_uid: u64,
    blocking_threads: Mutex<BlockingThreadRegistry>,
    active_scoped_parkers: Mutex<ScopedParkerRegistry>,
    detached: DetachedRegistry,
    pending_quota: Arc<SystemPendingQuota>,
    name_table: NameTable,
    endpoint_dir: EndpointDirectory,
    /// Node-wide `ProtocolId -> (WIRE_NAME, optional generic discriminator)` collision detection table (`M3`).
    protocol_registry: RwLock<HashMap<ProtocolId, (&'static str, Option<&'static str>)>>,
    #[cfg(feature = "remote")]
    remote: Arc<RemoteManager>,
}

impl ActorSystemInner {
    fn is_owned(&self) -> bool {
        matches!(self.runtime_mode, RuntimeMode::Owned(_))
    }

    fn has_owned_runtime(&self) -> bool {
        match &self.runtime_mode {
            RuntimeMode::Attached => false,
            RuntimeMode::Owned(slot) => slot
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .is_some(),
        }
    }

    fn take_owned_runtime(&self) -> Option<Runtime> {
        match &self.runtime_mode {
            RuntimeMode::Attached => None,
            RuntimeMode::Owned(slot) => slot
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .take(),
        }
    }

    fn retire_owned_runtime(&self) {
        if let Some(rt) = self.take_owned_runtime() {
            retire_runtime_safely(rt);
        }
    }

    /// Non-blocking synchronous Step 5 fallback invoked if the spawned
    /// `run_shutdown_driver` task is dropped/cancelled before reaching Step 5
    /// (e.g. Attached mode when the host Tokio runtime shuts down concurrently).
    fn finalize_shutdown_sync(&self) {
        {
            // Ensure active BlockingActors / Companions always receive shutdown
            // + Kill signals even when an attached Tokio runtime drops the
            // shutdown driver mid-flight (`R2-BUG-09`).
            let table = self
                .active_actors
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            for entry in table.entries.values() {
                entry.target.send_user_shutdown();
                entry.target.send_kill();
            }
        }
        #[cfg(feature = "remote")]
        self.remote.shutdown();
        if let Some(ref clk) = self.default_clock {
            clk.stop();
        }
        #[cfg(feature = "io")]
        self.abort_all_io_tasks();
        let _ = self.detached.close_and_abort_all();
        self.shutdown_state.store(SYS_SHUTDOWN, Ordering::SeqCst);
        self.endpoint_dir
            .fail_all_pending(crate::error::RequestError::SystemShutdown);
        self.wake_all_scoped_parkers();
        self.name_table.clear_all();
        self.actor_unregistered_notify.notify_waiters();
        self.shutdown_done.notify_waiters();
    }

    #[cfg(feature = "io")]
    fn abort_all_io_tasks(&self) {
        let handles: Vec<AbortHandle> = {
            let mut reg = self.io_tasks.lock().unwrap_or_else(|p| p.into_inner());
            reg.closed = true;
            reg.tasks.values().filter_map(Option::clone).collect()
        };
        for h in handles {
            h.abort();
        }
    }

    fn wake_all_scoped_parkers(&self) {
        let live: Vec<Arc<BlockingParker>> = {
            let mut reg = self
                .active_scoped_parkers
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            let mut upgraded = Vec::new();
            let slots_len = reg.slots.len();
            for idx in 0..slots_len {
                if let Some(ref weak) = reg.slots[idx] {
                    if let Some(arc) = weak.upgrade() {
                        upgraded.push(arc);
                    } else {
                        reg.slots[idx] = None;
                        reg.free.push(idx);
                    }
                }
            }
            upgraded
        };
        for parker in live {
            parker.wake();
        }
    }
}

impl Drop for ActorSystemInner {
    fn drop(&mut self) {
        self.shutdown_state.store(SYS_SHUTDOWN, Ordering::SeqCst);
        let _ = self.shutdown_watch.send_replace(true);
        self.wake_all_scoped_parkers();
        #[cfg(feature = "remote")]
        self.remote.shutdown();
        #[cfg(feature = "io")]
        self.abort_all_io_tasks();
        let _ = self.detached.close_and_abort_all();
        if let Some(ref clk) = self.default_clock {
            clk.stop();
        }
        // Drop must never block implicitly waiting for actors, and must never
        // drop an Owned Tokio Runtime directly on a Tokio worker thread.
        self.retire_owned_runtime();
    }
}

#[cold]
fn protocol_collision_error(id: ProtocolId, existing: &str, incoming: &str) -> ActorError {
    let msg = format!(
        "ProtocolId {id} collision: `{incoming}` collides with already-registered protocol `{existing}`"
    );
    log::error!("{msg}");
    ActorError::with_message(ErrorCode::AlreadyRegistered, msg)
}

/// Safely disposes an Owned Tokio `Runtime` without panicking if currently
/// executing on a Tokio runtime thread.
fn retire_runtime_safely(rt: Runtime) {
    if Handle::try_current().is_ok() {
        // Hand off to a dedicated non-Tokio reaper OS thread so dropping the
        // runtime never panics with "Cannot drop a runtime in a context where
        // blocking is not allowed".
        let slot = Arc::new(Mutex::new(Some(rt)));
        let slot_for_reaper = Arc::clone(&slot);
        let spawned = std::thread::Builder::new()
            .name("raf-rt-reaper".to_owned())
            .spawn(move || {
                if let Some(owned) = slot_for_reaper
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner())
                    .take()
                {
                    owned.shutdown_timeout(Duration::from_secs(5));
                }
            });
        if let Err(err) = spawned {
            log::error!(
                "failed to spawn raf-rt-reaper thread: {err}; falling back to shutdown_background"
            );
            if let Some(owned) = slot
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .take()
            {
                owned.shutdown_background();
            }
        }
    } else {
        rt.shutdown_timeout(Duration::from_secs(5));
    }
}

/// Cloneable async shutdown subscription handle returned by
/// [`ActorSystem::shutdown_signal`].
#[derive(Clone, Debug)]
pub struct ShutdownSignal {
    state: Arc<AtomicU8>,
    rx: watch::Receiver<bool>,
}

impl ShutdownSignal {
    /// Returns `true` once the owning [`ActorSystem`] has begun shutting down
    /// (`Draining` or `Shutdown`).
    ///
    /// Lock-free single `Acquire` load (never touches `tokio::sync::watch`
    /// internal `RwLock` on hot IO/actor loops).
    #[inline]
    pub fn is_triggered(&self) -> bool {
        self.state.load(Ordering::Acquire) != SYS_RUNNING
    }

    /// Asynchronously waits until the owning [`ActorSystem`] enters shutdown.
    ///
    /// Returns immediately if shutdown has already started.
    pub async fn wait(&mut self) {
        if self.is_triggered() {
            return;
        }
        let _ = self.rx.wait_for(|&triggered| triggered).await;
    }
}

/// Top-level RAF actor runtime instance.
///
/// Cheaply `Clone`able handle (`Arc`-backed) providing:
/// - Context-aware dual-mode startup ([`ActorSystem::new`]): attaches to the
///   current Tokio runtime if called in an async context, or creates an Owned
///   multi-threaded Tokio runtime when called from synchronous code.
/// - Explicit runtime attachment ([`ActorSystem::with_handle`]).
/// - System-wide [`Clock`], `DetachedRegistry`, actor spawning, and bounded
///   30-second idempotent graceful shutdown.
/// - Non-blocking automatic graceful shutdown when the last external
///   `ActorSystem` handle is dropped (internal actor/connection views never
///   prevent shutdown on drop).
pub struct ActorSystem {
    pub(crate) inner: Arc<ActorSystemInner>,
    /// `true` for internal framework views (`Context`, `BlockingCtx`,
    /// `AsyncClient`, `ScopedActor`, remote connections/proxies, `Probe`).
    /// Internal views do not own external lifetime; `.clone()` promotes any
    /// handle (including `ctx.system().clone()`) into an external owner handle.
    is_internal_view: bool,
}

impl Clone for ActorSystem {
    #[inline]
    fn clone(&self) -> Self {
        let mut cur = self.inner.external_owners.load(Ordering::Acquire);
        let promoted = loop {
            if (cur & EXTERNAL_OWNERS_SEALED_BIT) != 0 {
                break false;
            }
            let Some(next) = cur.checked_add(1) else {
                std::process::abort();
            };
            if (next & EXTERNAL_OWNERS_SEALED_BIT) != 0 {
                std::process::abort();
            }
            match self.inner.external_owners.compare_exchange_weak(
                cur,
                next,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => break true,
                Err(actual) => cur = actual,
            }
        };
        Self {
            inner: Arc::clone(&self.inner),
            is_internal_view: !promoted,
        }
    }
}

/// RAII fallback guard ensuring `SYS_SHUTDOWN` + `shutdown_done.notify_waiters()`
/// and synchronous resource teardown always execute even if the host Tokio
/// runtime shuts down and drops the spawned `run_shutdown_driver` future before
/// it can run to Step 5.
struct ShutdownCompletionGuard {
    inner: Arc<ActorSystemInner>,
    retire_owned_on_drop: bool,
    completed: bool,
}

impl ShutdownCompletionGuard {
    #[inline]
    fn defuse(&mut self) {
        self.completed = true;
    }
}

impl Drop for ShutdownCompletionGuard {
    fn drop(&mut self) {
        if !self.completed {
            self.inner.finalize_shutdown_sync();
            if self.retire_owned_on_drop {
                self.inner.retire_owned_runtime();
            }
        }
    }
}

impl Drop for ActorSystem {
    fn drop(&mut self) {
        if self.is_internal_view {
            return;
        }
        let mut cur = self.inner.external_owners.load(Ordering::Acquire);
        let sealed_now = loop {
            debug_assert!(cur >= 1 && (cur & EXTERNAL_OWNERS_SEALED_BIT) == 0);
            let next = if cur == 1 {
                EXTERNAL_OWNERS_SEALED_BIT
            } else {
                cur - 1
            };
            match self.inner.external_owners.compare_exchange_weak(
                cur,
                next,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => break cur == 1,
                Err(actual) => cur = actual,
            }
        };
        if sealed_now && self.begin_draining() {
            let driver_sys = self.internal_view();
            if self.inner.is_owned() {
                // Owned runtime: drive graceful shutdown and retire the Tokio
                // Runtime on a dedicated non-Tokio reaper OS thread so `Drop`
                // never blocks and never panics if invoked on a Tokio worker.
                let spawned = std::thread::Builder::new()
                    .name("raf-drop-reaper".to_owned())
                    .spawn(move || {
                        driver_sys
                            .inner
                            .handle
                            .block_on(driver_sys.run_shutdown_driver());
                        driver_sys.inner.retire_owned_runtime();
                    });
                if let Err(err) = spawned {
                    log::error!(
                        "failed to spawn raf-drop-reaper thread: {err}; falling back to handle.spawn"
                    );
                    let fallback_sys = self.internal_view();
                    let mut guard = ShutdownCompletionGuard {
                        inner: Arc::clone(&fallback_sys.inner),
                        retire_owned_on_drop: true,
                        completed: false,
                    };
                    self.inner.handle.spawn(async move {
                        fallback_sys.run_shutdown_driver().await;
                        guard.defuse();
                        fallback_sys.inner.retire_owned_runtime();
                    });
                }
            } else {
                // Attached runtime: non-blocking background shutdown driver.
                // Guard constructed OUTSIDE `async move` and defused via `&mut self`
                // method call so Edition 2024 captures the entire guard into the future
                // and immediate future drop on a shut-down runtime still runs teardown.
                let mut guard = ShutdownCompletionGuard {
                    inner: Arc::clone(&driver_sys.inner),
                    retire_owned_on_drop: false,
                    completed: false,
                };
                self.inner.handle.spawn(async move {
                    driver_sys.run_shutdown_driver().await;
                    guard.defuse();
                });
            }
        } else if sealed_now && self.inner.has_owned_runtime() {
            // Shutdown was already initiated earlier (e.g. a cancelled
            // `tokio::time::timeout(..., sys.shutdown())`) and the final external
            // handle is now dropping: retire the Owned Tokio runtime once
            // `SYS_SHUTDOWN` completes so it cannot leak (`R2-BUG-09`).
            let driver_sys = self.internal_view();
            let spawned = std::thread::Builder::new()
                .name("raf-drop-reaper".to_owned())
                .spawn(move || {
                    driver_sys.inner.handle.block_on(async {
                        while driver_sys.inner.shutdown_state.load(Ordering::Acquire)
                            != SYS_SHUTDOWN
                        {
                            let notified = driver_sys.inner.shutdown_done.notified();
                            tokio::pin!(notified);
                            notified.as_mut().enable();
                            if driver_sys.inner.shutdown_state.load(Ordering::Acquire)
                                == SYS_SHUTDOWN
                            {
                                break;
                            }
                            notified.await;
                        }
                    });
                    driver_sys.inner.retire_owned_runtime();
                });
            if let Err(err) = spawned {
                log::error!("failed to spawn raf-drop-reaper thread for cancelled shutdown: {err}");
                let fallback_sys = self.internal_view();
                self.inner.handle.spawn(async move {
                    while fallback_sys.inner.shutdown_state.load(Ordering::Acquire) != SYS_SHUTDOWN
                    {
                        let notified = fallback_sys.inner.shutdown_done.notified();
                        tokio::pin!(notified);
                        notified.as_mut().enable();
                        if fallback_sys.inner.shutdown_state.load(Ordering::Acquire) == SYS_SHUTDOWN
                        {
                            break;
                        }
                        notified.await;
                    }
                    fallback_sys.inner.retire_owned_runtime();
                });
            }
        }
    }
}

impl ActorSystem {
    /// Creates a new `ActorSystem`.
    ///
    /// - When called inside an active Tokio runtime (`Handle::try_current().is_ok()`),
    ///   attaches to that runtime without spawning a second thread pool (`Attached` mode).
    /// - Otherwise, creates and owns a multi-threaded Tokio runtime configured by
    ///   `config.worker_threads` (`Owned` mode).
    pub fn new(config: ActorSystemConfig) -> Result<Self, ActorError> {
        config.validate()?;
        if let Ok(handle) = Handle::try_current() {
            Self::build(handle, RuntimeMode::Attached, config)
        } else {
            let mut builder = TokioRuntimeBuilder::new_multi_thread();
            builder.enable_all().thread_name("raf-worker");
            if let Some(workers) = config.worker_threads {
                builder.worker_threads(workers);
            }
            let rt = builder.build().map_err(|e| {
                ActorError::with_message(
                    ErrorCode::InvalidArgument,
                    format!("failed to build Tokio runtime: {e}"),
                )
            })?;
            let handle = rt.handle().clone();
            Self::build(handle, RuntimeMode::Owned(Mutex::new(Some(rt))), config)
        }
    }

    /// Creates a new `ActorSystem` explicitly attached to `handle` (`Attached` mode).
    ///
    /// Shutting down this `ActorSystem` stops all RAF actors, timers, and tasks
    /// without shutting down the caller's external Tokio runtime.
    pub fn with_handle(handle: Handle, config: ActorSystemConfig) -> Result<Self, ActorError> {
        config.validate()?;
        Self::build(handle, RuntimeMode::Attached, config)
    }

    fn build(
        handle: Handle,
        runtime_mode: RuntimeMode,
        config: ActorSystemConfig,
    ) -> Result<Self, ActorError> {
        let (node_id, instance_nonce) = match &config.node_id_generator {
            Some(gen_ref) => (gen_ref.next_node_id(), gen_ref.next_instance_nonce()),
            None => {
                let os = OsRandomIdentityGenerator;
                (os.next_node_id(), os.next_instance_nonce())
            }
        };
        if node_id == NodeId::INVALID || instance_nonce.as_u64() == 0 {
            return Err(ActorError::with_message(
                ErrorCode::InvalidArgument,
                format!(
                    "NodeIdGenerator returned reserved zero identity (node_id={node_id}, instance_nonce={instance_nonce}); both must be >= 1"
                ),
            ));
        }

        let (clock, default_clock): (Arc<dyn Clock>, Option<Arc<ShardedWheelClock>>) =
            match &config.clock {
                Some(injected) => (Arc::clone(injected), None),
                None => {
                    let default = ShardedWheelClock::start(&handle);
                    let trait_obj: Arc<dyn Clock> = default.clone();
                    (trait_obj, Some(default))
                }
            };

        let max_system_pending = config.max_system_pending_requests;
        let (shutdown_watch, _rx) = watch::channel(false);

        Ok(Self {
            inner: Arc::new(ActorSystemInner {
                node_id,
                instance_nonce,
                created_at: Instant::now(),
                config,
                handle,
                runtime_mode,
                clock,
                default_clock,
                next_actor_id: AtomicU64::new(ActorId::FIRST_USER_ID),
                external_owners: AtomicUsize::new(1),
                shutdown_state: Arc::new(AtomicU8::new(SYS_RUNNING)),
                shutdown_watch,
                shutdown_done: Notify::new(),
                active_actors: Mutex::new(ActiveActorsTable::default()),
                active_user_count: AtomicUsize::new(0),
                active_hidden_count: AtomicUsize::new(0),
                snapshot_user_count: AtomicUsize::new(0),
                snapshot_hidden_count: AtomicUsize::new(0),
                snapshot_blocking_count: AtomicUsize::new(0),
                user_actors_empty_notify: Notify::new(),
                hidden_actors_empty_notify: Notify::new(),
                actors_empty_notify: Notify::new(),
                actor_unregistered_notify: Notify::new(),
                #[cfg(feature = "io")]
                io_tasks: Mutex::new(IoTasksRegistry::default()),
                #[cfg(feature = "io")]
                io_tasks_empty_notify: Notify::new(),
                #[cfg(feature = "io")]
                next_io_task_id: AtomicU64::new(1),
                system_uid: next_system_uid(),
                blocking_threads: Mutex::new(BlockingThreadRegistry::default()),
                active_scoped_parkers: Mutex::new(ScopedParkerRegistry::default()),
                detached: DetachedRegistry::new(),
                pending_quota: Arc::new(SystemPendingQuota::new(max_system_pending)),
                name_table: NameTable::new(),
                endpoint_dir: EndpointDirectory::new(),
                protocol_registry: RwLock::new(HashMap::new()),
                #[cfg(feature = "remote")]
                remote: RemoteManager::new(node_id, instance_nonce),
            }),
            is_internal_view: false,
        })
    }

    /// Returns this runtime instance's unique [`NodeId`].
    #[inline]
    pub fn node_id(&self) -> NodeId {
        self.inner.node_id
    }

    /// Returns this runtime instance's handshake [`InstanceNonce`].
    #[inline]
    pub fn instance_nonce(&self) -> InstanceNonce {
        self.inner.instance_nonce
    }

    /// Returns the optional human-readable node name configured in [`ActorSystemConfig`].
    #[inline]
    pub fn node_name(&self) -> Option<&str> {
        self.inner.config.node_name.as_deref()
    }

    /// Returns the cluster [`ApplicationId`] configured for this system.
    #[inline]
    pub fn application_id(&self) -> ApplicationId {
        self.inner.config.application_id
    }

    /// Returns a reference to the validated [`ActorSystemConfig`].
    #[inline]
    pub fn config(&self) -> &ActorSystemConfig {
        &self.inner.config
    }

    /// Returns a clone of the Tokio [`Handle`] backing this `ActorSystem`.
    #[inline]
    pub fn handle(&self) -> Handle {
        self.inner.handle.clone()
    }

    /// Returns a reference to the system [`Clock`].
    #[inline]
    pub fn clock(&self) -> &Arc<dyn Clock> {
        &self.inner.clock
    }

    /// Returns a unique process-local pointer identity for this `ActorSystem`
    /// instance (used to isolate caches even when tests share deterministic `NodeId`s).
    #[inline]
    #[allow(dead_code)]
    pub(crate) fn identity_key(&self) -> usize {
        Arc::as_ptr(&self.inner) as usize
    }

    /// Returns `true` when this system uses a caller-injected custom [`Clock`]
    /// (such as [`crate::test_util::MockClock`]) rather than the built-in
    /// real-time wall-clock driver.
    #[inline]
    pub(crate) fn uses_custom_clock(&self) -> bool {
        self.inner.default_clock.is_none()
    }

    /// Validates and records `P::PROTOCOL_ID -> P::WIRE_NAME` in the node-wide
    /// `ProtocolRegistry`, rejecting 64-bit `ProtocolId` hash collisions across
    /// distinct protocol wire names with [`ErrorCode::AlreadyRegistered`].
    ///
    /// Uses an 8-slot lock-free thread-local cache keyed by `(system_uid, TypeId)`
    /// so repeated `find::<P>` / `lookup::<P>` / `spawn` calls never contend on
    /// the global `protocol_registry` `RwLock` (`P1`).
    pub(crate) fn register_protocol<P: Protocol>(&self) -> Result<(), ActorError> {
        let cache_key = (self.inner.system_uid, std::any::TypeId::of::<P>());
        if VERIFIED_PROTOCOLS.with(|cell| cell.borrow().0.contains(&cache_key)) {
            return Ok(());
        }
        let id = P::PROTOCOL_ID;
        let name = P::WIRE_NAME;
        // Generic wrapper protocols such as `BroadcastMessage<P>` share a static
        // outer `WIRE_NAME` across all `P`; discriminate by `P::INNER_WIRE_NAME`
        // (`P_inner::WIRE_NAME`) so rolling-upgrade versions of the same inner
        // protocol coexist cleanly while colliding distinct inner protocols are
        // rejected (`G3`).
        let extra = P::INNER_WIRE_NAME;
        let same_entry = |existing: (&'static str, Option<&'static str>)| {
            ((existing.0.as_ptr() == name.as_ptr() && existing.0.len() == name.len())
                || existing.0 == name)
                && existing.1 == extra
        };
        let record_cached = || {
            VERIFIED_PROTOCOLS.with(|cell| {
                let mut cache = cell.borrow_mut();
                let slot = cache.1 & 7;
                cache.0[slot] = cache_key;
                cache.1 = cache.1.wrapping_add(1);
            });
        };
        {
            let read = self
                .inner
                .protocol_registry
                .read()
                .unwrap_or_else(|p| p.into_inner());
            if let Some(&existing) = read.get(&id) {
                if same_entry(existing) {
                    drop(read);
                    record_cached();
                    return Ok(());
                }
                return Err(protocol_collision_error(
                    id,
                    existing.1.unwrap_or(existing.0),
                    extra.unwrap_or(name),
                ));
            }
        }
        let mut write = self
            .inner
            .protocol_registry
            .write()
            .unwrap_or_else(|p| p.into_inner());
        match write.entry(id) {
            std::collections::hash_map::Entry::Occupied(entry) => {
                let existing = *entry.get();
                if same_entry(existing) {
                    drop(write);
                    record_cached();
                    Ok(())
                } else {
                    Err(protocol_collision_error(
                        id,
                        existing.1.unwrap_or(existing.0),
                        extra.unwrap_or(name),
                    ))
                }
            }
            std::collections::hash_map::Entry::Vacant(slot) => {
                slot.insert((name, extra));
                drop(write);
                record_cached();
                Ok(())
            }
        }
    }

    /// Returns `true` if this `ActorSystem` owns an internal Tokio runtime
    /// (`Owned` mode), or `false` if attached to an external runtime (`Attached` mode).
    #[inline]
    pub fn is_owned_runtime(&self) -> bool {
        self.inner.is_owned()
    }

    /// Returns `true` once shutdown has started (`Draining` or `Shutdown`).
    #[inline]
    pub fn is_shutting_down(&self) -> bool {
        self.inner.shutdown_state.load(Ordering::Acquire) != SYS_RUNNING
    }

    /// Returns `true` once the full shutdown sequence has reached `SYS_SHUTDOWN`.
    #[inline]
    pub(crate) fn is_fully_shutdown(&self) -> bool {
        self.inner.shutdown_state.load(Ordering::Acquire) == SYS_SHUTDOWN
    }

    /// Returns a cloneable [`ShutdownSignal`] that triggers as soon as this
    /// `ActorSystem` begins graceful shutdown (`Draining` or `Shutdown`).
    #[inline]
    pub fn shutdown_signal(&self) -> ShutdownSignal {
        ShutdownSignal {
            state: Arc::clone(&self.inner.shutdown_state),
            rx: self.inner.shutdown_watch.subscribe(),
        }
    }

    /// Asynchronously waits until this `ActorSystem` begins shutting down.
    pub async fn wait_shutdown(&self) {
        let mut sig = self.shutdown_signal();
        sig.wait().await;
    }

    /// Runs `future` to completion on the system's Tokio runtime.
    ///
    /// Intended for synchronous entrypoints (especially `Owned` mode). Must not
    /// be called from inside an already-running Tokio runtime worker thread.
    pub fn block_on<F: Future>(&self, future: F) -> F::Output {
        self.inner.handle.block_on(future)
    }

    /// Spawns a fire-and-forget detached Tokio task tracked by this system's
    /// `DetachedRegistry` (aborted automatically during shutdown step 4).
    ///
    /// If the system has already shut down, drops `fut` immediately and returns
    /// an already-finished [`DetachedHandle`].
    pub fn spawn_detached<Fut>(&self, fut: Fut) -> DetachedHandle
    where
        Fut: Future<Output = ()> + Send + 'static,
    {
        if self.is_fully_shutdown() {
            drop(fut);
            return DetachedHandle::already_finished();
        }
        self.inner.detached.spawn_detached(&self.inner.handle, fut)
    }

    /// Returns a zero-allocation stack [`Spawner`] builder for configuring and
    /// spawning event-based actors on this system.
    ///
    /// Use [`Spawner`] to combine [`SpawnOptions`] (bounded capacity,
    /// [`MailboxPolicy`]) with either eager construction (`spawn` /
    /// `spawn_ready`) or two-phase async construction (`spawn_with` /
    /// `spawn_ready_with`).
    #[inline]
    pub const fn spawner(&self) -> Spawner<'_> {
        Spawner {
            system: self,
            opts: SpawnOptions::new(),
        }
    }

    /// Spawns an event-based actor asynchronously and returns its [`ActorRef`]
    /// immediately (before `on_start` finishes).
    ///
    /// Messages may be enqueued immediately during `on_start` and are processed
    /// in order once `on_start` returns `Ok(())`.
    pub fn spawn<A>(&self, actor: A) -> Result<ActorRef<A::Protocol>, ActorError>
    where
        A: Actor + HandlerDispatch,
    {
        spawn_event_actor(self, actor, SpawnOptions::default(), None)
    }

    /// Spawns an event-based actor constructed asynchronously inside its own
    /// `ActorTask` via `init`, returning its [`ActorRef`] immediately before
    /// `init` finishes.
    ///
    /// `init` replaces [`Actor::on_start`] for this actor and receives an owned
    /// [`Context<A>`] bound to the new actor's live address, requester table,
    /// and monitor/link hooks. This lets actors initialize async resources
    /// (such as database pools or network connections) directly into typed
    /// fields without `Option<T>` boilerplate, while keeping the single merged
    /// control-block heap allocation via inline `MaybeUninit<A>`.
    ///
    /// Messages enqueued before `init` completes are buffered in the mailbox
    /// and delivered in order once `init` returns `Ok(actor)`. If `init`
    /// returns `Err(err)`, panics, or is preempted by `Kill`, [`Actor::on_exit`]
    /// is skipped (because `A` was never constructed), queued requests bounce
    /// with `RequestError::ReceiverDown`, and watchers/links still receive
    /// termination notifications.
    pub fn spawn_with<A, F, Fut>(&self, init: F) -> Result<ActorRef<A::Protocol>, ActorError>
    where
        A: Actor + HandlerDispatch,
        F: FnOnce(Context<A>) -> Fut + Send + 'static,
        Fut: Future<Output = Result<A, ActorError>> + Send + 'static,
    {
        spawn_event_actor_with(self, init, SpawnOptions::default(), None)
    }

    /// Spawns an event-based actor with an explicit bounded mailbox capacity.
    pub fn spawn_with_capacity<A>(
        &self,
        actor: A,
        capacity: Option<usize>,
    ) -> Result<ActorRef<A::Protocol>, ActorError>
    where
        A: Actor + HandlerDispatch,
    {
        spawn_event_actor(
            self,
            actor,
            SpawnOptions {
                mailbox_capacity: capacity,
                mailbox_policy: None,
                hidden: false,
            },
            None,
        )
    }

    /// Spawns an event-based actor with explicit [`SpawnOptions`] (bounded
    /// capacity and/or [`crate::MailboxPolicy`] backend override).
    pub fn spawn_with_options<A>(
        &self,
        actor: A,
        opts: SpawnOptions,
    ) -> Result<ActorRef<A::Protocol>, ActorError>
    where
        A: Actor + HandlerDispatch,
    {
        spawn_event_actor(self, actor, opts, None)
    }

    /// Spawns an external event-loop gateway [`crate::ActorCompanion<P>`]
    /// paired with its first-class [`ActorRef<P>`].
    ///
    /// Suitable for GUI main threads, game frame loops, FFI hosts, Tokio
    /// `LocalSet` `!Send` tasks, or custom `tokio::select!` services that want
    /// to receive RAF messages, requests, `BroadcastActor` publications, or
    /// remote RPCs without spawning a background actor task.
    pub fn spawn_companion<P: Protocol>(
        &self,
        capacity: Option<usize>,
    ) -> Result<(ActorRef<P>, crate::actor::ActorCompanion<P>), ActorError> {
        crate::actor::ActorCompanion::spawn(self, capacity)
    }

    /// Spawns an event-based actor and awaits successful completion of its
    /// [`Actor::on_start`] hook before returning its [`ActorRef`].
    ///
    /// If `on_start` returns `Err(err)`, calls `ctx.quit(reason)`, panics, or is
    /// killed, `on_exit(reason)` still executes once and this call returns
    /// `Err(SpawnFailed { reason })`.
    pub async fn spawn_ready<A>(&self, actor: A) -> Result<ActorRef<A::Protocol>, SpawnFailed>
    where
        A: Actor + HandlerDispatch,
    {
        self.spawn_ready_with_options(actor, SpawnOptions::default())
            .await
    }

    /// Spawns an event-based actor constructed asynchronously via `init` and
    /// awaits completion of `init` before returning its [`ActorRef`].
    ///
    /// `init` replaces [`Actor::on_start`] for this actor. If `init` returns
    /// `Err(err)`, panics, or is killed before returning `Ok(actor)`,
    /// [`Actor::on_exit`] is skipped and this call returns
    /// `Err(SpawnFailed { reason })`. If `ctx.quit(reason)` was called during
    /// `init` and `init` still returns `Ok(actor)`, `A` is initialized in place,
    /// `on_exit(reason)` executes once, `A` is dropped in place, and this call
    /// returns `Err(SpawnFailed { reason })`.
    pub async fn spawn_ready_with<A, F, Fut>(
        &self,
        init: F,
    ) -> Result<ActorRef<A::Protocol>, SpawnFailed>
    where
        A: Actor + HandlerDispatch,
        F: FnOnce(Context<A>) -> Fut + Send + 'static,
        Fut: Future<Output = Result<A, ActorError>> + Send + 'static,
    {
        self.spawner().spawn_ready_with(init).await
    }

    /// Same as [`Self::spawn_ready`] with an explicit bounded mailbox capacity.
    pub async fn spawn_ready_with_capacity<A>(
        &self,
        actor: A,
        capacity: Option<usize>,
    ) -> Result<ActorRef<A::Protocol>, SpawnFailed>
    where
        A: Actor + HandlerDispatch,
    {
        self.spawn_ready_with_options(
            actor,
            SpawnOptions {
                mailbox_capacity: capacity,
                mailbox_policy: None,
                hidden: false,
            },
        )
        .await
    }

    /// Same as [`Self::spawn_ready`] with explicit [`SpawnOptions`] (bounded
    /// capacity and/or [`crate::MailboxPolicy`] backend override).
    pub async fn spawn_ready_with_options<A>(
        &self,
        actor: A,
        opts: SpawnOptions,
    ) -> Result<ActorRef<A::Protocol>, SpawnFailed>
    where
        A: Actor + HandlerDispatch,
    {
        let (tx, rx) = oneshot::channel();
        let actor_ref = spawn_event_actor(self, actor, opts, Some(tx))
            .map_err(|err| SpawnFailed::new(ExitReason::Failed(err)))?;
        match rx.await {
            Ok(Ok(())) => Ok(actor_ref),
            Ok(Err(failed)) => Err(failed),
            Err(_) => Err(SpawnFailed::new(ExitReason::Unknown)),
        }
    }

    /// Spawns a dedicated OS-thread [`BlockingActor`] immediately (before its
    /// synchronous `on_start` completes).
    pub fn spawn_blocking<A>(
        &self,
        actor: A,
        opts: BlockingOptions,
    ) -> Result<ActorRef<A::Protocol>, ActorError>
    where
        A: BlockingActor,
    {
        spawn_blocking_actor(self, actor, opts, None)
    }

    /// Spawns a dedicated OS-thread [`BlockingActor`] and awaits successful
    /// completion of its synchronous [`BlockingActor::on_start`] hook before
    /// returning its [`ActorRef`].
    pub async fn spawn_blocking_ready<A>(
        &self,
        actor: A,
        opts: BlockingOptions,
    ) -> Result<ActorRef<A::Protocol>, SpawnFailed>
    where
        A: BlockingActor,
    {
        let (tx, rx) = oneshot::channel();
        let actor_ref = spawn_blocking_actor(self, actor, opts, Some(tx))
            .map_err(|err| SpawnFailed::new(ExitReason::Failed(err)))?;
        match rx.await {
            Ok(Ok(())) => Ok(actor_ref),
            Ok(Err(failed)) => Err(failed),
            Err(_) => Err(SpawnFailed::new(ExitReason::Unknown)),
        }
    }

    /// Creates an internal framework view of this [`ActorSystem`] that does NOT
    /// count toward `external_owners` (so holding it inside actors, connections,
    /// or external endpoints never prevents `ActorSystem::drop` from triggering
    /// non-blocking graceful shutdown).
    #[inline]
    pub(crate) fn internal_view(&self) -> Self {
        Self {
            inner: Arc::clone(&self.inner),
            is_internal_view: true,
        }
    }

    #[inline]
    pub(crate) fn from_inner(inner: Arc<ActorSystemInner>) -> Self {
        Self {
            inner,
            is_internal_view: true,
        }
    }

    #[inline]
    pub(crate) fn downgrade_inner(&self) -> Weak<ActorSystemInner> {
        Arc::downgrade(&self.inner)
    }

    /// Creates a new sharded, `Clone + Send + Sync` [`AsyncClient`] clone group
    /// backed by a single lightweight `response-router` Tokio task.
    #[inline]
    pub fn async_client(&self) -> AsyncClient {
        AsyncClient::new(self.internal_view())
    }

    /// Creates a zero-thread external synchronous [`ScopedActor`] borrowing the
    /// caller's current OS thread.
    #[inline]
    pub fn scoped(&self) -> ScopedActor {
        ScopedActor::new(self.internal_view())
    }

    // ── Remote Transport, Handshake & Connection Management (feature = "remote") ─

    /// Opens a plain TCP or TLS listening socket for incoming RAF peer connections
    /// and returns its [`AdvertisedEndpoint`].
    #[cfg(feature = "remote")]
    pub async fn open(&self, listen: ListenConfig) -> Result<AdvertisedEndpoint, ActorError> {
        self.inner.remote.open(self, listen)
    }

    /// Closes a previously opened listening socket at `endpoint` and unbinds
    /// any exported actors tied exclusively to it.
    #[cfg(feature = "remote")]
    pub async fn close(&self, endpoint: AdvertisedEndpoint) -> Result<(), ActorError> {
        self.inner.remote.close(self, endpoint)
    }

    /// Returns `true` iff `actor` is a local actor handle owned by this exact
    /// [`ActorSystem`] instance (rejecting both remote proxies and handles
    /// spawned by a different [`ActorSystem`] instance that happens to share
    /// the same [`NodeId`], `BUG-04`).
    #[inline]
    #[cfg(feature = "remote")]
    pub(crate) fn is_owned_local_actor<P: Protocol>(&self, actor: &ActorRef<P>) -> bool {
        actor.try_local_weak_header().is_some()
            && actor.addr().node_id == self.node_id()
            && actor
                .owner_system()
                .is_some_and(|owner| owner.identity_key() == self.identity_key())
    }

    /// Exports `actor` as the default published actor on `listen` (auto-opening
    /// the listener if not already open; does not occupy the name table).
    #[cfg(feature = "remote")]
    pub async fn publish<P: RemoteProtocol>(
        &self,
        actor: ActorRef<P>,
        listen: impl Into<EndpointSpec>,
    ) -> Result<AdvertisedEndpoint, ActorError> {
        if self.is_shutting_down() {
            return Err(ActorError::new(ErrorCode::ActorSystemShutdown));
        }
        self.register_protocol::<P>()?;
        // Validate instance ownership and liveness strictly BEFORE `ensure_open`
        // so foreign/remote/stopped actors never auto-open a listener (`BUG-04`).
        self.inner
            .remote
            .export_table()
            .validate_local_exportable(self, &actor)?;
        let endpoint = self.inner.remote.ensure_open(self, listen.into())?;
        self.inner
            .remote
            .export_table()
            .publish_default(self, actor, endpoint)
    }

    /// Exports `actor` under `name` bound to `listen` in the node's single
    /// `NameTable` (`exported = true`; does not modify the default slot).
    #[cfg(feature = "remote")]
    pub async fn publish_named<P: RemoteProtocol>(
        &self,
        name: impl Into<String>,
        actor: ActorRef<P>,
        listen: impl Into<EndpointSpec>,
    ) -> Result<AdvertisedEndpoint, ActorError> {
        if self.is_shutting_down() {
            return Err(ActorError::new(ErrorCode::ActorSystemShutdown));
        }
        self.register_protocol::<P>()?;
        // Validate instance ownership and liveness strictly BEFORE `ensure_open`
        // so foreign/remote/stopped actors never auto-open a listener (`BUG-04`).
        self.inner
            .remote
            .export_table()
            .validate_local_exportable(self, &actor)?;
        let endpoint = self.inner.remote.ensure_open(self, listen.into())?;
        self.inner
            .remote
            .export_table()
            .publish_named(self, name.into(), actor, endpoint)
    }

    /// Removes ALL remote export bindings for `actor` (default slots, named
    /// aliases, and `remote_spawn` exports), incrementing `ExportGeneration`
    /// and notifying remote watchers without stopping `actor`.
    #[cfg(feature = "remote")]
    pub fn unpublish<P: Protocol>(&self, actor: &ActorRef<P>) -> Result<(), ActorError> {
        if !self.is_owned_local_actor(actor) {
            return Err(ActorError::new(ErrorCode::ActorNotExported));
        }
        self.inner
            .remote
            .export_table()
            .unpublish_all(self, actor.addr().actor_id)
    }

    /// Removes ONLY `actor`'s remote export bindings tied to `endpoint`.
    ///
    /// Increments `ExportGeneration` and emits `ActorUnpublished` **only** if
    /// `actor`'s remaining active remote binding count drops to `0`.
    #[cfg(feature = "remote")]
    pub fn unpublish_at<P: Protocol>(
        &self,
        actor: &ActorRef<P>,
        endpoint: AdvertisedEndpoint,
    ) -> Result<(), ActorError> {
        if !self.is_owned_local_actor(actor) {
            return Err(ActorError::new(ErrorCode::ActorNotExported));
        }
        self.inner
            .remote
            .export_table()
            .unpublish_at(self, actor.addr().actor_id, endpoint)
    }

    /// Removes a single remotely exported alias `name` (`exported = true`).
    ///
    /// Rejects locally registered (`exported = false`) names with
    /// [`ErrorCode::ActorNotExported`]. Increments `ExportGeneration` **only**
    /// if this was the actor's last active remote binding.
    #[cfg(feature = "remote")]
    pub fn unpublish_named(&self, name: &str) -> Result<(), ActorError> {
        self.inner.remote.export_table().unpublish_named(self, name)
    }

    /// Looks up the default published actor at `config` via `RegistryServ(id=1)`,
    /// validating `(ProtocolId, ProtocolVersion, CodecId)`.
    #[cfg(feature = "remote")]
    pub async fn remote_actor<P: RemoteProtocol>(
        &self,
        config: impl Into<ConnectConfig>,
    ) -> Result<ActorRef<P>, ActorError> {
        self.register_protocol::<P>()?;
        let wire = RegistryServ::query_default::<P>(self, config.into()).await?;
        self.inner.remote.resolve_wire_actor_ref::<P>(self, wire)
    }

    /// Looks up a named exported actor on `target` (`ConnectConfig`,
    /// `AdvertisedEndpoint`, `SocketAddr`, or connected `NodeId`) via
    /// `RegistryServ(id=1)`, validating `(ProtocolId, ProtocolVersion, CodecId)`.
    #[cfg(feature = "remote")]
    pub async fn remote_lookup<P: RemoteProtocol>(
        &self,
        target: impl Into<RemoteTarget>,
        name: &str,
    ) -> Result<ActorRef<P>, ActorError> {
        self.register_protocol::<P>()?;
        let wire = RegistryServ::query_named::<P>(self, target.into(), name).await?;
        self.inner.remote.resolve_wire_actor_ref::<P>(self, wire)
    }

    // ── Remote Actor Factory Registry & A+ Remote Spawn (SPEC §15) ───────────

    /// Registers a named actor factory on this node for [`ActorSystem::remote_spawn`].
    ///
    /// Works directly for event-based `Actor + HandlerDispatch` types
    /// (`FactoryExecution::Event`), and for [`BlockingActor`]s wrapped in
    /// [`BlockingFactoryActor`] (`FactoryExecution::Blocking`; see also
    /// [`ActorSystem::register_blocking_factory`]).
    ///
    /// Fails with [`ErrorCode::AlreadyRegistered`] if `name` is already occupied
    /// (use [`ActorSystem::replace_factory`] to replace an existing factory).
    #[cfg(feature = "remote")]
    pub fn register_factory<Args, A, F>(
        &self,
        name: impl Into<String>,
        factory: F,
        opts: FactoryOptions,
    ) -> Result<(), ActorError>
    where
        Args: SpawnArgs,
        A: RemoteSpawnable,
        F: Fn(Args) -> Result<A, ActorError> + Send + Sync + 'static,
    {
        if self.is_shutting_down() {
            return Err(ActorError::new(ErrorCode::ActorSystemShutdown));
        }
        self.register_protocol::<A::Protocol>()?;
        self.inner
            .remote
            .spawn_serv()
            .factories()
            .register::<Args, A, F>(name.into(), factory, opts, false)
    }

    /// Replaces (or inserts) a named actor factory on this node.
    #[cfg(feature = "remote")]
    pub fn replace_factory<Args, A, F>(
        &self,
        name: impl Into<String>,
        factory: F,
        opts: FactoryOptions,
    ) -> Result<(), ActorError>
    where
        Args: SpawnArgs,
        A: RemoteSpawnable,
        F: Fn(Args) -> Result<A, ActorError> + Send + Sync + 'static,
    {
        if self.is_shutting_down() {
            return Err(ActorError::new(ErrorCode::ActorSystemShutdown));
        }
        self.register_protocol::<A::Protocol>()?;
        self.inner
            .remote
            .spawn_serv()
            .factories()
            .register::<Args, A, F>(name.into(), factory, opts, true)
    }

    /// Convenience wrapper around [`ActorSystem::register_factory`] for a
    /// dedicated OS-thread [`BlockingActor`] (`opts.execution` must be
    /// [`FactoryExecution::Blocking`]).
    #[cfg(feature = "remote")]
    pub fn register_blocking_factory<Args, A, F>(
        &self,
        name: impl Into<String>,
        factory: F,
        opts: FactoryOptions,
    ) -> Result<(), ActorError>
    where
        Args: SpawnArgs,
        A: BlockingActor,
        A::Protocol: RemoteProtocol,
        F: Fn(Args) -> Result<A, ActorError> + Send + Sync + 'static,
    {
        if opts.execution != FactoryExecution::Blocking {
            return Err(ActorError::with_message(
                ErrorCode::InvalidArgument,
                "register_blocking_factory requires FactoryOptions { execution: FactoryExecution::Blocking, .. }",
            ));
        }
        self.register_factory::<Args, BlockingFactoryActor<A>, _>(
            name,
            move |args| factory(args).map(BlockingFactoryActor),
            opts,
        )
    }

    /// Convenience wrapper around [`ActorSystem::replace_factory`] for a
    /// dedicated OS-thread [`BlockingActor`].
    #[cfg(feature = "remote")]
    pub fn replace_blocking_factory<Args, A, F>(
        &self,
        name: impl Into<String>,
        factory: F,
        opts: FactoryOptions,
    ) -> Result<(), ActorError>
    where
        Args: SpawnArgs,
        A: BlockingActor,
        A::Protocol: RemoteProtocol,
        F: Fn(Args) -> Result<A, ActorError> + Send + Sync + 'static,
    {
        if opts.execution != FactoryExecution::Blocking {
            return Err(ActorError::with_message(
                ErrorCode::InvalidArgument,
                "replace_blocking_factory requires FactoryOptions { execution: FactoryExecution::Blocking, .. }",
            ));
        }
        self.replace_factory::<Args, BlockingFactoryActor<A>, _>(
            name,
            move |args| factory(args).map(BlockingFactoryActor),
            opts,
        )
    }

    /// Remotely spawns an actor via `SpawnServ(id=2)` on `target` using the
    /// registered factory `factory_name` and strongly-typed `args`, awaiting
    /// remote `on_start` readiness under the A+ Remote Spawn protocol (SPEC §15).
    ///
    /// - Validates `(ArgsProtocolId, ArgsVersion, ArgsCodec)` and
    ///   `(P::PROTOCOL_ID, P::PROTOCOL_VERSION, P::CODEC_ID)` before invoking
    ///   the remote factory.
    /// - Automatically exports the spawned actor without altering any default
    ///   published actor slot or `NameTable` entry.
    /// - On client timeout, atomically coordinates response vs timeout and emits
    ///   a best-effort `CancelSpawn` so undelivered remote actors are cleaned up.
    #[cfg(feature = "remote")]
    pub async fn remote_spawn<Args, P>(
        &self,
        target: impl Into<RemoteTarget>,
        factory_name: &str,
        args: Args,
        timeout: Duration,
    ) -> Result<ActorRef<P>, ActorError>
    where
        Args: SpawnArgs,
        P: RemoteProtocol,
    {
        self.register_protocol::<P>()?;
        SpawnServ::remote_spawn::<Args, P>(self, target.into(), factory_name, args, timeout).await
    }

    /// Returns the number of active + tombstone entries currently tracked by
    /// `SpawnServ` (useful for diagnostics and soak tests).
    #[cfg(feature = "remote")]
    #[inline]
    pub fn spawn_serv_entry_count(&self) -> usize {
        self.inner.remote.spawn_serv().entry_count()
    }

    /// Establishes (or reuses) a verified RAF peer connection and returns the
    /// peer's [`NodeId`] (or `self.node_id()` on self-connect short-circuit).
    #[cfg(feature = "remote")]
    pub async fn connect(&self, config: impl Into<ConnectConfig>) -> Result<NodeId, ActorError> {
        let cfg = config.into();
        self.inner.remote.connect(self, &cfg).await
    }

    /// Connects to a remote node with bounded exponential backoff + jitter
    /// governed by `policy`, immediately aborting on non-retryable identity or
    /// protocol errors.
    #[cfg(feature = "remote")]
    pub async fn connect_with_retry(
        &self,
        config: impl Into<ConnectConfig>,
        policy: RetryPolicy,
    ) -> Result<NodeId, ActorError> {
        let cfg = config.into();
        self.inner
            .remote
            .connect_with_retry(self, &cfg, &policy)
            .await
    }

    /// Returns the number of currently active remote peer connections.
    #[cfg(feature = "remote")]
    #[inline]
    pub fn active_connection_count(&self) -> usize {
        self.inner.remote.active_connection_count()
    }

    /// Installs or updates an Opt-In explicit multi-hop static route
    /// (`target_node -> next_hop_peer`) using `FrameKind::ReservedRouted (0xFF)` (`S59`).
    ///
    /// Requires [`ActorSystemConfig::allow_indirect_routing`] to be `true`.
    #[cfg(feature = "remote")]
    pub fn add_route(&self, target_node: NodeId, next_hop_peer: NodeId) -> Result<(), ActorError> {
        self.inner
            .remote
            .add_route(self, target_node, next_hop_peer)
    }

    /// Removes a previously installed static route for `target_node`, returning
    /// `true` if a route existed (`S59`).
    #[cfg(feature = "remote")]
    pub fn remove_route(&self, target_node: NodeId) -> bool {
        self.inner.remote.remove_route(self, target_node)
    }

    /// Configures the default verified [`crate::TlsClientConfig`] used for
    /// third-node lazy direct connects when deserializing remote TLS
    /// [`ActorRef`]s.
    #[cfg(feature = "tls")]
    pub fn set_default_tls_client_config(
        &self,
        config: &crate::config::TlsClientConfig,
    ) -> Result<(), ActorError> {
        self.inner.remote.set_default_tls_client_config(config)
    }

    #[cfg(feature = "remote")]
    #[allow(dead_code)]
    #[inline]
    pub(crate) fn remote_manager(&self) -> &Arc<RemoteManager> {
        &self.inner.remote
    }

    /// Registers a `monitor_node(target_node)` subscription across any of the 4
    /// endpoint kinds (`Context`, `BlockingCtx`, `AsyncClient`, `ScopedActor`).
    ///
    /// - Local `target_node == self.node_id()`: no-op.
    /// - Remote feature disabled or target neither `Ready` nor `Connecting`:
    ///   immediately delivers `NodeDown(NoRouteToReceivingNode)`.
    pub(crate) fn register_node_monitor(
        &self,
        id: NodeMonitorId,
        target_node: NodeId,
        deliver: Box<dyn FnOnce(NodeDown) + Send + 'static>,
    ) {
        #[cfg(feature = "remote")]
        {
            self.inner
                .remote
                .register_node_monitor(self.node_id(), id, target_node, deliver);
        }
        #[cfg(not(feature = "remote"))]
        {
            let _ = id;
            if target_node != self.node_id() {
                deliver(NodeDown {
                    node_id: target_node,
                    error: ActorError::new(ErrorCode::NoRouteToReceivingNode),
                });
            }
        }
    }

    /// Cancels a previously registered node monitor subscription.
    pub(crate) fn demonitor_node(&self, id: NodeMonitorId) {
        #[cfg(feature = "remote")]
        self.inner.remote.demonitor_node(id);
        #[cfg(not(feature = "remote"))]
        let _ = id;
    }

    // ── Two-Tier Local Registry (Strong NameTable + Weak EndpointDirectory) ──

    /// Registers a local private name (`exported = false`) for `actor` in the
    /// node's single-namespace name table.
    ///
    /// - Holds a strong `ActorRef<P>` until unregistered or `actor` terminates.
    /// - Fails with [`ErrorCode::AlreadyRegistered`] if `name` is occupied by
    ///   another actor.
    /// - The same actor may hold multiple aliases; all aliases are cleaned up
    ///   automatically when `actor` exits.
    pub fn register<P: Protocol>(
        &self,
        name: impl Into<String>,
        actor: ActorRef<P>,
    ) -> Result<(), ActorError> {
        if self.is_shutting_down() {
            return Err(ActorError::new(ErrorCode::ActorSystemShutdown));
        }
        self.register_protocol::<P>()?;
        if actor
            .owner_system()
            .is_none_or(|owner| owner.identity_key() != self.identity_key())
        {
            return Err(ActorError::with_message(
                ErrorCode::InvalidArgument,
                format!(
                    "cannot register actor {} owned by a different ActorSystem",
                    actor.addr()
                ),
            ));
        }
        self.inner.name_table.register(name.into(), actor)
    }

    /// Removes a local private (`exported = false`) name from the name table.
    ///
    /// Rejects remotely exported names (`exported = true`) with an error to
    /// prevent accidental remote service unpublishing (use `unpublish_named`).
    pub fn unregister(&self, name: &str) -> Result<(), ActorError> {
        self.inner.name_table.unregister(name)
    }

    /// Looks up a named actor in the node's single-namespace name table (sees
    /// both local and exported entries) and validates `P::PROTOCOL_ID`.
    pub fn lookup<P: Protocol>(&self, name: &str) -> Result<Option<ActorRef<P>>, ActorError> {
        self.register_protocol::<P>()?;
        self.inner.name_table.lookup::<P>(name)
    }

    /// Looks up a live actor handle by its 16-byte global [`ActorAddr`].
    ///
    /// For local addresses (`addr.node_id == self.node_id()`), queries the
    /// weak-referenced `EndpointDirectory` (never prevents `Unreachable` GC,
    /// verifies `P::PROTOCOL_ID`, and never matches protocol-less external
    /// endpoints such as `AsyncClient` or `ScopedActor`).
    pub fn find<P: Protocol>(&self, addr: ActorAddr) -> Option<ActorRef<P>> {
        if self.register_protocol::<P>().is_err() {
            return None;
        }
        if addr.node_id == self.inner.node_id {
            self.inner.endpoint_dir.find::<P>(addr.actor_id)
        } else {
            #[cfg(feature = "remote")]
            {
                self.inner.remote.proxy_registry().find::<P>(addr)
            }
            #[cfg(not(feature = "remote"))]
            {
                None
            }
        }
    }

    /// Returns the number of currently registered live weak endpoints in this
    /// system's `EndpointDirectory` (useful for diagnostics and soak tests).
    #[inline]
    pub fn endpoint_directory_len(&self) -> usize {
        self.inner.endpoint_dir.len()
    }

    #[allow(dead_code)]
    #[inline]
    pub(crate) fn name_table(&self) -> &NameTable {
        &self.inner.name_table
    }

    #[inline]
    pub(crate) fn endpoint_dir(&self) -> &EndpointDirectory {
        &self.inner.endpoint_dir
    }

    #[inline]
    pub(crate) fn shutdown_flag(&self) -> Arc<AtomicU8> {
        Arc::clone(&self.inner.shutdown_state)
    }

    #[inline]
    pub(crate) fn pending_quota(&self) -> &Arc<SystemPendingQuota> {
        &self.inner.pending_quota
    }

    /// Returns the total number of in-flight pending requests currently
    /// accounted across all endpoints in this `ActorSystem`.
    #[inline]
    pub fn active_pending_requests(&self) -> usize {
        self.inner.pending_quota.active_total()
    }

    /// Allocates the next unique local [`ActorAddr`] on this node.
    #[allow(dead_code)]
    #[inline]
    pub(crate) fn allocate_actor_addr(&self) -> ActorAddr {
        let id = self.inner.next_actor_id.fetch_add(1, Ordering::Relaxed);
        ActorAddr::new(self.inner.node_id, ActorId::new(id))
    }

    /// Registers an active local actor for graceful shutdown tracking.
    #[allow(dead_code)]
    pub(crate) fn register_active_actor(
        &self,
        addr: ActorAddr,
        entry: ActiveActorEntry,
    ) -> Result<(), ActorError> {
        if self.is_shutting_down() {
            return Err(ActorError::new(ErrorCode::ActorSystemShutdown));
        }
        let mut table = self
            .inner
            .active_actors
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if self.inner.shutdown_state.load(Ordering::SeqCst) != SYS_RUNNING {
            return Err(ActorError::new(ErrorCode::ActorSystemShutdown));
        }
        let kind = entry.kind;
        let hidden = entry.is_hidden;
        if let Some(prev) = table.entries.insert(addr, entry) {
            if prev.is_hidden {
                table.hidden_count -= 1;
            } else {
                table.user_count -= 1;
            }
            if prev.kind == ActorKind::Blocking {
                table.snapshot_blocking_count -= 1;
            } else if prev.is_hidden {
                table.snapshot_hidden_count -= 1;
            } else {
                table.snapshot_user_count -= 1;
            }
        }
        if hidden {
            table.hidden_count += 1;
            self.inner
                .active_hidden_count
                .store(table.hidden_count, Ordering::Release);
        } else {
            table.user_count += 1;
            self.inner
                .active_user_count
                .store(table.user_count, Ordering::Release);
        }
        if kind == ActorKind::Blocking {
            table.snapshot_blocking_count += 1;
            self.inner
                .snapshot_blocking_count
                .store(table.snapshot_blocking_count, Ordering::Release);
        } else if hidden {
            table.snapshot_hidden_count += 1;
            self.inner
                .snapshot_hidden_count
                .store(table.snapshot_hidden_count, Ordering::Release);
        } else {
            table.snapshot_user_count += 1;
            self.inner
                .snapshot_user_count
                .store(table.snapshot_user_count, Ordering::Release);
        }
        drop(table);
        crate::telemetry::actor_spawned(kind.as_label(), hidden);
        Ok(())
    }

    /// Unregisters a terminated local actor in strictly O(1) time and wakes
    /// shutdown waiters ONLY on exact `1 -> 0` transitions.
    #[allow(dead_code)]
    pub(crate) fn unregister_active_actor(&self, addr: ActorAddr) {
        self.inner.endpoint_dir.remove(addr.actor_id);
        let (removed, user_hit_zero, hidden_hit_zero, all_hit_zero) = {
            let mut table = self
                .inner
                .active_actors
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let removed = table.entries.remove(&addr);
            if let Some(ref entry) = removed {
                let (user_zero, hidden_zero) = if entry.is_hidden {
                    table.hidden_count -= 1;
                    self.inner
                        .active_hidden_count
                        .store(table.hidden_count, Ordering::Release);
                    (false, table.hidden_count == 0)
                } else {
                    table.user_count -= 1;
                    self.inner
                        .active_user_count
                        .store(table.user_count, Ordering::Release);
                    (table.user_count == 0, false)
                };
                if entry.kind == ActorKind::Blocking {
                    table.snapshot_blocking_count -= 1;
                    self.inner
                        .snapshot_blocking_count
                        .store(table.snapshot_blocking_count, Ordering::Release);
                } else if entry.is_hidden {
                    table.snapshot_hidden_count -= 1;
                    self.inner
                        .snapshot_hidden_count
                        .store(table.snapshot_hidden_count, Ordering::Release);
                } else {
                    table.snapshot_user_count -= 1;
                    self.inner
                        .snapshot_user_count
                        .store(table.snapshot_user_count, Ordering::Release);
                }
                let all_zero = table.entries.is_empty();
                (removed, user_zero, hidden_zero, all_zero)
            } else {
                (None, false, false, false)
            }
        };
        if let Some(entry) = removed {
            crate::telemetry::actor_stopped(entry.kind.as_label(), entry.is_hidden);
            self.inner.actor_unregistered_notify.notify_waiters();
        }
        if user_hit_zero {
            self.inner.user_actors_empty_notify.notify_waiters();
        }
        if hidden_hit_zero {
            self.inner.hidden_actors_empty_notify.notify_waiters();
        }
        if all_hit_zero {
            self.inner.actors_empty_notify.notify_waiters();
        }
    }

    /// Captures a read-only point-in-time diagnostic [`SystemSnapshot`] of this
    /// runtime instance (always available regardless of `feature = "metrics"`).
    ///
    /// Executes strictly in O(1) lock-free reads for local actor counters (`< 5µs`).
    pub fn snapshot(&self) -> SystemSnapshot {
        let active_user_actors = self.inner.snapshot_user_count.load(Ordering::Acquire);
        let active_hidden_actors = self.inner.snapshot_hidden_count.load(Ordering::Acquire);
        let active_blocking_actors = self.inner.snapshot_blocking_count.load(Ordering::Acquire);

        #[cfg(feature = "remote")]
        let (open_listeners, connected_peers, exported_actors, active_remote_proxies): (
            Vec<AdvertisedEndpoint>,
            Vec<PeerSnapshot>,
            usize,
            usize,
        ) = self.inner.remote.snapshot_remote();

        SystemSnapshot {
            node_id: self.inner.node_id,
            instance_nonce: self.inner.instance_nonce,
            application_id: self.inner.config.application_id,
            uptime: self.inner.created_at.elapsed(),
            is_shutting_down: self.is_shutting_down(),
            active_user_actors,
            active_hidden_actors,
            active_blocking_actors,
            active_detached_tasks: self.inner.detached.active_count(),
            in_flight_user_requests: self.inner.pending_quota.active_user(),
            in_flight_internal_requests: self.inner.pending_quota.active_internal(),
            registered_names: self.inner.name_table.len(),
            endpoint_directory_entries: self.inner.endpoint_dir.len(),
            #[cfg(feature = "remote")]
            open_listeners,
            #[cfg(feature = "remote")]
            connected_peers,
            #[cfg(feature = "remote")]
            exported_actors,
            #[cfg(feature = "remote")]
            active_remote_proxies,
        }
    }

    /// Returns `true` if `addr` currently refers to a live local tracked actor
    /// (not yet unregistered after `on_exit` / `Drop`) or, when `feature = "remote"`
    /// is enabled, an active non-closed remote proxy on this node (`S62`).
    ///
    /// Protocol-erased counterpart to [`Self::find`], enabling heterogeneous
    /// supervision and drain barriers (`raf_supervise::await_all_actors_done`).
    pub fn is_actor_alive(&self, addr: ActorAddr) -> bool {
        if addr.is_invalid() || self.is_fully_shutdown() {
            return false;
        }
        if addr.node_id == self.inner.node_id {
            self.inner
                .active_actors
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .entries
                .contains_key(&addr)
        } else {
            #[cfg(feature = "remote")]
            {
                self.inner.remote.proxy_registry().is_proxy_alive(addr)
            }
            #[cfg(not(feature = "remote"))]
            {
                false
            }
        }
    }

    /// Asynchronously waits until the actor (or tracked remote proxy) at `addr`
    /// has completely terminated and unregistered from this `ActorSystem` (`S62`).
    ///
    /// Returns immediately if `addr` is invalid, unknown, or already terminated,
    /// or when this `ActorSystem` completes shutdown. Zero busy-polling.
    pub async fn wait_actor_done(&self, addr: ActorAddr) {
        if addr.is_invalid() {
            return;
        }
        if addr.node_id == self.inner.node_id {
            loop {
                let notified = self.inner.actor_unregistered_notify.notified();
                tokio::pin!(notified);
                notified.as_mut().enable();
                if !self.is_actor_alive(addr) {
                    return;
                }
                notified.await;
            }
        } else {
            #[cfg(feature = "remote")]
            {
                self.inner
                    .remote
                    .proxy_registry()
                    .wait_proxy_done(addr)
                    .await;
            }
        }
    }

    /// Returns the number of currently active tracked actors (user + hidden) in O(1).
    #[inline]
    pub fn active_actor_count(&self) -> usize {
        self.inner.active_user_count.load(Ordering::Acquire)
            + self.inner.active_hidden_count.load(Ordering::Acquire)
    }

    /// Returns the number of currently active non-hidden user actors in O(1).
    #[inline]
    pub fn active_user_actor_count(&self) -> usize {
        self.inner.active_user_count.load(Ordering::Acquire)
    }

    /// Returns the number of currently active `hidden` daemon actors in O(1).
    #[inline]
    pub fn active_hidden_actor_count(&self) -> usize {
        self.inner.active_hidden_count.load(Ordering::Acquire)
    }

    /// Returns the number of currently active detached tasks.
    pub fn active_detached_count(&self) -> usize {
        self.inner.detached.active_count()
    }

    /// Registers a `BlockingActor` OS thread `JoinHandle` and opportunistically
    /// joins any already-finished handles without blocking.
    pub(crate) fn register_blocking_join(&self, addr: ActorAddr, handle: JoinHandle<()>) {
        let ready_to_join: Vec<JoinHandle<()>> = {
            let mut reg = self
                .inner
                .blocking_threads
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            let mut finished = Vec::new();
            let mut i = 0;
            while i < reg.reapable.len() {
                if reg.reapable[i].is_finished() {
                    finished.push(reg.reapable.swap_remove(i));
                } else {
                    i += 1;
                }
            }
            if reg.exited_before_register.remove(&addr) {
                reg.reapable.push(handle);
            } else {
                reg.active.insert(addr, handle);
            }
            finished
        };
        for h in ready_to_join {
            let _ = h.join();
        }
    }

    /// Moves a finishing `BlockingActor`'s `JoinHandle` into the reapable queue
    /// right before its OS thread exits.
    pub(crate) fn mark_blocking_thread_exiting(&self, addr: ActorAddr) {
        let mut reg = self
            .inner
            .blocking_threads
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        if let Some(handle) = reg.active.remove(&addr) {
            reg.reapable.push(handle);
        } else {
            reg.exited_before_register.insert(addr);
        }
    }

    /// Joins all finished/exiting `BlockingActor` OS threads during shutdown
    /// without hanging on any genuinely wedged (`is_finished() == false`) thread.
    async fn reap_blocking_joins_on_shutdown(&self) {
        let to_join: Vec<JoinHandle<()>> = {
            let mut reg = self
                .inner
                .blocking_threads
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            let mut out = std::mem::take(&mut reg.reapable);
            let finished_addrs: Vec<ActorAddr> = reg
                .active
                .iter()
                .filter_map(|(&addr, h)| h.is_finished().then_some(addr))
                .collect();
            for addr in finished_addrs {
                if let Some(h) = reg.active.remove(&addr) {
                    out.push(h);
                }
            }
            out
        };
        if to_join.is_empty() {
            return;
        }
        let join_task = self.inner.handle.spawn_blocking(move || {
            for h in to_join {
                let _ = h.join();
            }
        });
        let _ = join_task.await;
    }

    /// Registers a weak reference to a [`ScopedActor`]'s [`BlockingParker`] so
    /// system shutdown immediately wakes blocking `wait_down` / `wait_node_down`
    /// callers without polling.
    #[inline]
    pub(crate) fn register_scoped_parker(&self, parker: Weak<BlockingParker>) -> usize {
        self.inner
            .active_scoped_parkers
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .insert(parker)
    }

    #[inline]
    pub(crate) fn unregister_scoped_parker(&self, slot_idx: usize) {
        self.inner
            .active_scoped_parkers
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .remove(slot_idx);
    }

    /// Atomically transitions `SYS_RUNNING -> SYS_DRAINING`, triggers
    /// `shutdown_watch`, wakes any local-node `ScopedActor` parkers, and returns
    /// `true` iff this call won the transition.
    fn begin_draining(&self) -> bool {
        if self
            .inner
            .shutdown_state
            .compare_exchange(
                SYS_RUNNING,
                SYS_DRAINING,
                Ordering::SeqCst,
                Ordering::Acquire,
            )
            .is_ok()
        {
            let _ = self.inner.shutdown_watch.send_replace(true);
            self.inner.wake_all_scoped_parkers();
            true
        } else {
            false
        }
    }

    /// Idempotent, cancellation-safe asynchronous graceful shutdown
    /// (`Draining -> Kill -> Join`).
    ///
    /// Bounded by `config.shutdown_timeout` (default 30s). The shutdown driver
    /// runs on a dedicated runtime task so dropping or timing out an awaiting
    /// caller future can never stall shutdown or deadlock subsequent callers.
    /// In `Owned` mode, hands the owned Tokio `Runtime` off to a dedicated
    /// reaper thread after logical shutdown completes so awaiting
    /// `shutdown().await` on the runtime never panics.
    pub async fn shutdown(&self) -> Result<(), ShutdownError> {
        if self.begin_draining() {
            // Spawn the non-cancellable shutdown driver onto the Tokio runtime
            // so even if this caller's future is dropped/cancelled mid-shutdown,
            // shutdown completes and wakes every subsequent waiter.
            // Construct `ShutdownCompletionGuard` outside `async move` so even
            // if the attached host Tokio runtime is already shutting down and
            // drops the spawned future synchronously, `SYS_SHUTDOWN` and
            // `shutdown_done.notify_waiters()` still fire cleanly.
            let driver_sys = self.internal_view();
            let mut guard = ShutdownCompletionGuard {
                inner: Arc::clone(&driver_sys.inner),
                retire_owned_on_drop: driver_sys.inner.is_owned(),
                completed: false,
            };
            self.inner.handle.spawn(async move {
                driver_sys.run_shutdown_driver().await;
                guard.defuse();
            });
        }

        // Wait for completion (pin & enable `notified` BEFORE checking state
        // so `notify_waiters()` can never be missed between load and await).
        while self.inner.shutdown_state.load(Ordering::Acquire) != SYS_SHUTDOWN {
            let notified = self.inner.shutdown_done.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if self.inner.shutdown_state.load(Ordering::Acquire) == SYS_SHUTDOWN {
                break;
            }
            notified.await;
        }

        let result = self.check_remaining_actors();
        // Hand off Owned runtime safely (uses dedicated reaper OS thread if on Tokio worker).
        self.inner.retire_owned_runtime();
        result
    }

    async fn run_shutdown_driver(&self) {
        // Step 1–3 (Phase A — User Actors Drain): Immediately mark all non-hidden
        // user actors with `SYSTEM_SHUTDOWN_BIT` and push `UserShutdown` before
        // closing remote listeners, while keeping `hidden` daemon actors alive
        // so draining user actors can finish flushing to them.
        self.broadcast_user_shutdown_filtered(false);

        let total_timeout = self.inner.config.shutdown_timeout;
        let now = Instant::now();
        let deadline = now.checked_add(total_timeout);

        // Step 2 (SPEC §2.8): Stop accepting new inbound remote connections
        // immediately upon entering `Draining`, while keeping existing peer
        // connections open for in-flight responses during graceful actor drain.
        #[cfg(feature = "remote")]
        self.inner.remote.close_listeners();

        // Wait for non-hidden user actors to drain while reserving a bounded tail
        // window (up to min(500ms, total_timeout / 4)) for hidden teardown + Kill.
        let kill_grace = (total_timeout / 4).min(Duration::from_millis(500));
        let soft_deadline = deadline.map(|dl| dl.checked_sub(kill_grace).unwrap_or(dl).max(now));
        self.wait_user_actors_empty_until(soft_deadline).await;

        // Phase B (Hidden Actors Drain -> Kill): Once all non-hidden user actors
        // exit (or soft_deadline elapses), immediately signal `hidden` daemon
        // actors with `UserShutdown`, grant them a bounded graceful drain window
        // (up to 500ms, clamped to remaining deadline minus a final `Kill` tail),
        // and then `Kill` any remaining actors (user or hidden) & abort detached tasks.
        if self.active_hidden_actor_count() > 0 {
            self.broadcast_user_shutdown_filtered(true);
            let now_hidden = Instant::now();
            let hidden_soft = deadline.map(|dl| {
                let rem = dl.saturating_duration_since(now_hidden);
                let final_kill_tail = (rem / 5).min(Duration::from_millis(250));
                let hidden_grace = rem
                    .saturating_sub(final_kill_tail)
                    .min(Duration::from_millis(500));
                now_hidden.checked_add(hidden_grace).unwrap_or(dl).min(dl)
            });
            self.wait_hidden_actors_empty_until(hidden_soft).await;
        }

        // Step 4: Kill remaining actors & abort all detached / tracked IO tasks.
        if self.active_actor_count() > 0 {
            self.broadcast_kill();
        }
        let _ = self.inner.detached.close_and_abort_all();

        // Wait through final hard deadline for killed actors to finish `on_exit`.
        self.wait_actors_empty_until(deadline).await;

        // Wait briefly for `raf::io` listener/connection/UDP tasks (which react
        // to `ShutdownSignal`) to finish dropping sockets, then abort any stragglers
        // and wait for completion so `shutdown().await` never returns with leaked FDs.
        #[cfg(feature = "io")]
        self.drain_io_tasks_until(deadline).await;

        // Step 4.5: Join all completed/exiting BlockingActor OS threads before
        // signaling full shutdown (without hanging on any deadlocked thread).
        self.reap_blocking_joins_on_shutdown().await;

        // Step 5: Tear down remote listeners/connections, stop default clock,
        // transition to `SYS_SHUTDOWN`, fail any residual in-flight pending
        // requests & monitor waits across all endpoints, wake all `ScopedActor`
        // parkers, and clear residual strong name entries.
        #[cfg(feature = "remote")]
        self.inner.remote.shutdown();
        if let Some(ref clk) = self.inner.default_clock {
            clk.stop();
        }
        self.inner
            .shutdown_state
            .store(SYS_SHUTDOWN, Ordering::SeqCst);
        self.inner
            .endpoint_dir
            .fail_all_pending(crate::error::RequestError::SystemShutdown);
        self.inner.wake_all_scoped_parkers();
        self.inner.name_table.clear_all();

        self.inner.actor_unregistered_notify.notify_waiters();
        self.inner.shutdown_done.notify_waiters();
    }

    /// Idempotent synchronous graceful shutdown for non-async callers.
    ///
    /// # Panics
    ///
    /// Panics if invoked from inside an active Tokio runtime worker thread
    /// (use `system.shutdown().await` in async contexts).
    pub fn shutdown_blocking(&self) -> Result<(), ShutdownError> {
        if self.inner.shutdown_state.load(Ordering::Acquire) == SYS_SHUTDOWN {
            self.inner.retire_owned_runtime();
            return self.check_remaining_actors();
        }
        // Take the Owned runtime AFTER `block_on(self.shutdown())` finishes so
        // `handle` remains live while `shutdown()` executes, and if `shutdown()`
        // ran inside `block_on` (a Tokio context), `retire_owned_runtime` safely
        // hands it off; if still present here on the sync thread, drop it directly.
        let res = self.inner.handle.block_on(self.shutdown());
        self.inner.retire_owned_runtime();
        res
    }

    fn broadcast_user_shutdown_filtered(&self, hidden_only: bool) {
        let table = self
            .inner
            .active_actors
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        for entry in table.entries.values() {
            if entry.is_hidden == hidden_only {
                entry.target.send_user_shutdown();
            }
        }
    }

    fn broadcast_kill(&self) {
        let table = self
            .inner
            .active_actors
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        for entry in table.entries.values() {
            entry.target.send_kill();
        }
    }

    async fn wait_user_actors_empty_until(&self, deadline: Option<Instant>) {
        loop {
            let notified = self.inner.user_actors_empty_notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if self.active_user_actor_count() == 0 {
                return;
            }
            match deadline {
                Some(dl) => {
                    let now = Instant::now();
                    if now >= dl {
                        return;
                    }
                    let remaining = dl.saturating_duration_since(now);
                    tokio::select! {
                        biased;
                        _ = notified => {}
                        _ = tokio::time::sleep(remaining) => return,
                    }
                }
                None => {
                    notified.await;
                }
            }
        }
    }

    async fn wait_hidden_actors_empty_until(&self, deadline: Option<Instant>) {
        loop {
            let notified = self.inner.hidden_actors_empty_notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if self.active_hidden_actor_count() == 0 {
                return;
            }
            match deadline {
                Some(dl) => {
                    let now = Instant::now();
                    if now >= dl {
                        return;
                    }
                    let remaining = dl.saturating_duration_since(now);
                    tokio::select! {
                        biased;
                        _ = notified => {}
                        _ = tokio::time::sleep(remaining) => return,
                    }
                }
                None => {
                    notified.await;
                }
            }
        }
    }

    async fn wait_actors_empty_until(&self, deadline: Option<Instant>) {
        loop {
            let notified = self.inner.actors_empty_notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if self.active_actor_count() == 0 {
                return;
            }
            match deadline {
                Some(dl) => {
                    let now = Instant::now();
                    if now >= dl {
                        return;
                    }
                    let remaining = dl.saturating_duration_since(now);
                    tokio::select! {
                        biased;
                        _ = notified => {}
                        _ = tokio::time::sleep(remaining) => return,
                    }
                }
                None => {
                    notified.await;
                }
            }
        }
    }

    fn check_remaining_actors(&self) -> Result<(), ShutdownError> {
        let table = self
            .inner
            .active_actors
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if table.entries.is_empty() {
            Ok(())
        } else {
            let mut remaining: Vec<ActorAddr> = table.entries.keys().copied().collect();
            remaining.sort_unstable();
            Err(ShutdownError::Timeout {
                remaining_actors: remaining,
            })
        }
    }

    /// Spawns a tracked background I/O task (`raf::io`) that participates in
    /// graceful shutdown and is automatically aborted if it outlives the
    /// shutdown grace window (`R2-BUG-03`, `G17-BUG-04`).
    ///
    /// Returns `true` if the task was accepted and registered in `io_tasks`, or
    /// `false` if the system is already shutting down / closed and the future
    /// was dropped without spawning (`R05`).
    #[cfg(feature = "io")]
    pub(crate) fn spawn_io_task<F>(&self, fut: F) -> bool
    where
        F: Future<Output = ()> + Send + 'static,
    {
        struct IoTaskGuard {
            inner: Arc<ActorSystemInner>,
            id: u64,
        }
        impl Drop for IoTaskGuard {
            fn drop(&mut self) {
                let empty = {
                    let mut reg = self
                        .inner
                        .io_tasks
                        .lock()
                        .unwrap_or_else(|p| p.into_inner());
                    reg.tasks.remove(&self.id);
                    reg.tasks.is_empty()
                };
                if empty {
                    self.inner.io_tasks_empty_notify.notify_waiters();
                }
            }
        }

        let id = self.inner.next_io_task_id.fetch_add(1, Ordering::Relaxed);
        // Pre-register placeholder BEFORE `spawn` and construct `IoTaskGuard`
        // OUTSIDE `async move` so neither rapid completion nor pre-first-poll
        // `abort()` can ever leak an entry in `io_tasks` (`G17-BUG-04`).
        {
            let mut reg = self
                .inner
                .io_tasks
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            if reg.closed || self.inner.shutdown_state.load(Ordering::Acquire) != SYS_RUNNING {
                drop(reg);
                drop(fut);
                return false;
            }
            reg.tasks.insert(id, None);
        }

        let inner = Arc::clone(&self.inner);
        let guard = IoTaskGuard {
            inner: Arc::clone(&self.inner),
            id,
        };
        let join = self.inner.handle.spawn(async move {
            let _guard = guard;
            tokio::pin!(fut);
            if let Err(panic_err) = crate::runtime::detached::CatchUnwindFuture::new(fut).await {
                log::error!("raf::io background task {id} panicked: {panic_err}");
            }
        });
        let abort = join.abort_handle();
        let should_abort = {
            let mut reg = inner.io_tasks.lock().unwrap_or_else(|p| p.into_inner());
            let closed = reg.closed;
            if let Some(slot) = reg.tasks.get_mut(&id) {
                if closed || inner.shutdown_state.load(Ordering::Acquire) == SYS_SHUTDOWN {
                    true
                } else {
                    *slot = Some(abort.clone());
                    false
                }
            } else {
                // `IoTaskGuard::drop` already ran and removed `id`.
                false
            }
        };
        if should_abort {
            abort.abort();
            return false;
        }
        true
    }

    #[cfg(feature = "io")]
    async fn drain_io_tasks_until(&self, deadline: Option<Instant>) {
        // Reserve the post-abort settle window STRICTLY inside the caller's
        // total `shutdown_timeout` budget so an uncooperative I/O task can
        // never push `shutdown()` past `shutdown_timeout` (`R06`), while still
        // giving cancellable aborted futures a bounded settle slice to drop
        // their `IoTaskGuard`s and release OS sockets (`G17-BUG-04`).
        const MAX_GRACE: Duration = Duration::from_millis(2_200);
        const MAX_POST_ABORT_SETTLE: Duration = Duration::from_millis(250);
        const MIN_POST_ABORT_SETTLE: Duration = Duration::from_millis(10);

        let now = Instant::now();
        let grace_deadline = match deadline {
            Some(dl) => {
                let remaining = dl.saturating_duration_since(now);
                let settle_reserve = (remaining / 4)
                    .max(remaining.min(MIN_POST_ABORT_SETTLE))
                    .min(MAX_POST_ABORT_SETTLE)
                    .min(remaining);
                let grace_budget = remaining.saturating_sub(settle_reserve).min(MAX_GRACE);
                Some(now.checked_add(grace_budget).unwrap_or(dl).min(dl))
            }
            None => now.checked_add(MAX_GRACE),
        };
        self.wait_io_tasks_empty_until(grace_deadline).await;
        self.inner.abort_all_io_tasks();

        let post_abort_now = Instant::now();
        let settle_deadline = match deadline {
            Some(dl) => Some(
                post_abort_now
                    .checked_add(MAX_POST_ABORT_SETTLE)
                    .map_or(dl, |cap| cap.min(dl)),
            ),
            None => post_abort_now.checked_add(MAX_POST_ABORT_SETTLE),
        };
        self.wait_io_tasks_empty_until(settle_deadline).await;

        let remaining_tasks = self
            .inner
            .io_tasks
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .tasks
            .len();
        if remaining_tasks > 0 {
            log::warn!(
                "raf::io shutdown deadline reached with {remaining_tasks} uncooperative background task(s) still unwinding"
            );
        }
    }

    #[cfg(feature = "io")]
    async fn wait_io_tasks_empty_until(&self, deadline: Option<Instant>) {
        loop {
            let notified = self.inner.io_tasks_empty_notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if self
                .inner
                .io_tasks
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .tasks
                .is_empty()
            {
                return;
            }
            match deadline {
                Some(dl) => {
                    let now = Instant::now();
                    if now >= dl {
                        return;
                    }
                    let remaining = dl.saturating_duration_since(now);
                    tokio::select! {
                        biased;
                        _ = notified => {}
                        _ = tokio::time::sleep(remaining) => return,
                    }
                }
                None => {
                    notified.await;
                }
            }
        }
    }

    #[allow(dead_code)]
    pub(crate) fn detached_registry(&self) -> &DetachedRegistry {
        &self.inner.detached
    }
}

impl fmt::Debug for ActorSystem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ActorSystem")
            .field("node_id", &self.node_id())
            .field("node_name", &self.node_name())
            .field("owned_runtime", &self.is_owned_runtime())
            .field("shutting_down", &self.is_shutting_down())
            .finish()
    }
}

/// Zero-allocation stack builder for configuring and spawning event-based
/// actors on an [`ActorSystem`].
///
/// Created via [`ActorSystem::spawner`], [`Context::spawner`], or
/// [`crate::BlockingCtx::spawner`]. Combines [`SpawnOptions`] overrides with
/// both eager construction ([`Self::spawn`] / [`Self::spawn_ready`]) and
/// two-phase async construction ([`Self::spawn_with`] /
/// [`Self::spawn_ready_with`]).
#[must_use = "a Spawner does nothing until a terminal spawn method is called"]
pub struct Spawner<'a> {
    system: &'a ActorSystem,
    opts: SpawnOptions,
}

impl<'a> Spawner<'a> {
    /// Replaces all spawn options with `opts`.
    #[inline]
    pub const fn options(mut self, opts: SpawnOptions) -> Self {
        self.opts = opts;
        self
    }

    /// Sets an explicit bounded mailbox capacity (`>= 1`) for the spawned actor.
    #[inline]
    pub const fn mailbox_capacity(mut self, capacity: usize) -> Self {
        self.opts.mailbox_capacity = Some(capacity);
        self
    }

    /// Overrides the [`MailboxPolicy`] queue backend for the spawned actor.
    #[inline]
    pub const fn mailbox_policy(mut self, policy: MailboxPolicy) -> Self {
        self.opts.mailbox_policy = Some(policy);
        self
    }

    /// Marks the spawned actor as `hidden` (excluded from the initial user-actor
    /// drain phase during `ActorSystem::shutdown()`, staying alive until all
    /// non-hidden user actors exit).
    #[inline]
    pub const fn hidden(mut self, hidden: bool) -> Self {
        self.opts.hidden = hidden;
        self
    }

    /// Spawns `actor` asynchronously and returns its [`ActorRef`] immediately
    /// (before [`Actor::on_start`] completes).
    #[inline]
    pub fn spawn<A>(self, actor: A) -> Result<ActorRef<A::Protocol>, ActorError>
    where
        A: Actor + HandlerDispatch,
    {
        spawn_event_actor(self.system, actor, self.opts, None)
    }

    /// Spawns `actor` and awaits successful completion of [`Actor::on_start`]
    /// before returning its [`ActorRef`].
    #[inline]
    pub async fn spawn_ready<A>(self, actor: A) -> Result<ActorRef<A::Protocol>, SpawnFailed>
    where
        A: Actor + HandlerDispatch,
    {
        self.system.spawn_ready_with_options(actor, self.opts).await
    }

    /// Spawns an actor constructed asynchronously inside its own `ActorTask`
    /// via `init`, returning its [`ActorRef`] immediately before `init` completes.
    ///
    /// `init` replaces [`Actor::on_start`] for the spawned actor.
    #[inline]
    pub fn spawn_with<A, F, Fut>(self, init: F) -> Result<ActorRef<A::Protocol>, ActorError>
    where
        A: Actor + HandlerDispatch,
        F: FnOnce(Context<A>) -> Fut + Send + 'static,
        Fut: Future<Output = Result<A, ActorError>> + Send + 'static,
    {
        spawn_event_actor_with(self.system, init, self.opts, None)
    }

    /// Spawns an actor constructed asynchronously via `init` and awaits
    /// completion of `init` before returning its [`ActorRef`].
    ///
    /// `init` replaces [`Actor::on_start`] for the spawned actor.
    #[inline]
    pub async fn spawn_ready_with<A, F, Fut>(
        self,
        init: F,
    ) -> Result<ActorRef<A::Protocol>, SpawnFailed>
    where
        A: Actor + HandlerDispatch,
        F: FnOnce(Context<A>) -> Fut + Send + 'static,
        Fut: Future<Output = Result<A, ActorError>> + Send + 'static,
    {
        let (tx, rx) = oneshot::channel();
        let actor_ref = spawn_event_actor_with(self.system, init, self.opts, Some(tx))
            .map_err(|err| SpawnFailed::new(ExitReason::Failed(err)))?;
        match rx.await {
            Ok(Ok(())) => Ok(actor_ref),
            Ok(Err(failed)) => Err(failed),
            Err(_) => Err(SpawnFailed::new(ExitReason::Unknown)),
        }
    }
}

impl fmt::Debug for Spawner<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Spawner")
            .field("node_id", &self.system.node_id())
            .field("opts", &self.opts)
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::AtomicBool;
    use std::time::Duration;

    use super::*;
    use crate::id::DeterministicIdentityGenerator;

    #[tokio::test]
    async fn new_inside_tokio_runtime_attaches_and_does_not_shutdown_host() {
        let cfg = ActorSystemConfig {
            node_name: Some("attached-node".to_owned()),
            node_id_generator: Some(DeterministicIdentityGenerator::new(10, 20).into_arc()),
            ..Default::default()
        };
        let sys = ActorSystem::new(cfg).expect("create attached ActorSystem");
        assert!(!sys.is_owned_runtime());
        assert_eq!(sys.node_id(), NodeId(10));
        assert_eq!(sys.instance_nonce(), InstanceNonce(20));
        assert_eq!(sys.node_name(), Some("attached-node"));

        // Spawn a detached task and verify idempotent shutdown aborts it cleanly
        let h = sys.spawn_detached(async {
            tokio::time::sleep(Duration::from_secs(60)).await;
        });
        assert_eq!(sys.active_detached_count(), 1);

        sys.shutdown().await.expect("first shutdown ok");
        sys.shutdown().await.expect("second shutdown idempotent ok");
        while !h.is_finished() {
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
        assert!(sys.is_shutting_down());

        // Host Tokio runtime is STILL completely alive after attached ActorSystem shutdown!
        let host_ok = tokio::spawn(async { 42u32 }).await.unwrap();
        assert_eq!(host_ok, 42);
    }

    #[test]
    fn new_outside_tokio_runtime_owns_runtime_and_shuts_down_safely() {
        let cfg = ActorSystemConfig {
            worker_threads: Some(2),
            ..Default::default()
        };
        let sys = ActorSystem::new(cfg).expect("create owned ActorSystem");
        assert!(sys.is_owned_runtime());

        // block_on works cleanly in Owned mode
        let sum = sys.block_on(async { 20 + 22 });
        assert_eq!(sum, 42);

        // Calling shutdown().await inside block_on (from a Tokio runtime context!)
        // must NOT panic when disposing the Owned runtime (reaper handoff).
        let sys_clone = sys.clone();
        sys.block_on(async move {
            sys_clone
                .shutdown()
                .await
                .expect("async shutdown in owned mode");
        });

        // Repeated shutdown_blocking is idempotent
        sys.shutdown_blocking()
            .expect("idempotent shutdown_blocking");
    }

    #[test]
    fn with_handle_attaches_explicitly_and_shutdown_reports_stuck_actor_timeout() {
        let external_rt = TokioRuntimeBuilder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let cfg = ActorSystemConfig {
            shutdown_timeout: Duration::from_millis(80),
            ..Default::default()
        };
        let sys = ActorSystem::with_handle(external_rt.handle().clone(), cfg)
            .expect("with_handle ActorSystem");
        assert!(!sys.is_owned_runtime());

        // Register a mock stuck actor that ignores UserShutdown and Kill
        let stuck_addr = sys.allocate_actor_addr();
        let saw_drain = Arc::new(AtomicBool::new(false));
        let saw_kill = Arc::new(AtomicBool::new(false));
        let sd = Arc::clone(&saw_drain);
        let sk = Arc::clone(&saw_kill);
        sys.register_active_actor(
            stuck_addr,
            ActiveActorEntry {
                target: ActiveActorTarget::Mock {
                    send_user_shutdown: Box::new(move || sd.store(true, Ordering::SeqCst)),
                    send_kill: Box::new(move || sk.store(true, Ordering::SeqCst)),
                },
                kind: ActorKind::Blocking,
                is_hidden: false,
            },
        )
        .unwrap();

        let err = external_rt
            .block_on(sys.shutdown())
            .expect_err("stuck actor must produce ShutdownError::Timeout");
        assert!(saw_drain.load(Ordering::SeqCst));
        assert!(saw_kill.load(Ordering::SeqCst));
        assert_eq!(
            err,
            ShutdownError::Timeout {
                remaining_actors: vec![stuck_addr]
            }
        );

        // Unregister cleans up and external runtime is still usable
        sys.unregister_active_actor(stuck_addr);
        assert_eq!(external_rt.block_on(async { 7u8 }), 7);

        // Also verify shutdown_blocking() works cleanly against a multi-thread external runtime
        let mt_rt = TokioRuntimeBuilder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap();
        let mt_sys = ActorSystem::with_handle(mt_rt.handle().clone(), ActorSystemConfig::default())
            .expect("with_handle multi-thread");
        mt_sys.shutdown_blocking().expect("mt shutdown_blocking ok");
        assert_eq!(mt_rt.block_on(async { 9u8 }), 9);
    }

    #[tokio::test]
    async fn drop_last_external_handle_triggers_nonblocking_shutdown_and_signals_waiters() {
        let sys = ActorSystem::new(ActorSystemConfig::default()).unwrap();
        let mut sig = sys.shutdown_signal();
        assert!(!sig.is_triggered());

        // Holding internal views (including clones of internal views via internal_view())
        // MUST NOT keep `external_owners > 0`.
        let internal = sys.internal_view();
        let sys2 = sys.clone();

        let h = sys.spawn_detached(async {
            tokio::time::sleep(Duration::from_secs(60)).await;
        });

        let wait_sys = sys.internal_view();
        let waiter = tokio::spawn(async move {
            wait_sys.wait_shutdown().await;
            true
        });

        // Dropping 1 of 2 external handles must NOT trigger shutdown.
        drop(sys2);
        tokio::task::yield_now().await;
        assert!(!sig.is_triggered());
        assert!(!internal.is_shutting_down());

        // Dropping the last external handle must trigger non-blocking shutdown immediately,
        // even while `internal` and the detached task are still alive!
        let t0 = Instant::now();
        drop(sys);
        assert!(t0.elapsed() < Duration::from_millis(50));

        assert!(sig.is_triggered());
        sig.wait().await;
        assert!(waiter.await.unwrap());

        let deadline = Instant::now() + Duration::from_secs(2);
        while (!internal.is_fully_shutdown() || !h.is_finished()) && Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
        assert!(internal.is_fully_shutdown());
        assert!(h.is_finished());
        drop(internal);
    }

    #[test]
    fn drop_owned_system_triggers_nonblocking_reaper_without_blocking_caller() {
        let sys = ActorSystem::new(ActorSystemConfig {
            worker_threads: Some(2),
            ..Default::default()
        })
        .unwrap();
        assert!(sys.is_owned_runtime());
        let sig = sys.shutdown_signal();
        let internal = sys.internal_view();

        let h = sys.spawn_detached(async {
            tokio::time::sleep(Duration::from_secs(60)).await;
        });

        // Dropping `sys` directly without calling `shutdown_blocking()` must NOT block!
        let t0 = Instant::now();
        drop(sys);
        assert!(
            t0.elapsed() < Duration::from_millis(100),
            "ActorSystem::drop in Owned mode must be non-blocking"
        );
        assert!(sig.is_triggered());

        let deadline = Instant::now() + Duration::from_secs(3);
        while (!internal.is_fully_shutdown() || !h.is_finished()) && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(5));
        }
        assert!(internal.is_fully_shutdown());
        assert!(h.is_finished());
        drop(internal);
    }

    #[cfg(feature = "io")]
    #[tokio::test]
    async fn g17_bug04_spawn_io_task_pre_poll_abort_and_shutdown_cleans_registry() {
        // 1. Fast-completing tasks + shutdown-aware tasks MUST NOT leak `io_tasks`
        //    entries (regression for pre-insert completion race), so `shutdown()`
        //    returns immediately without waiting `shutdown_timeout`.
        let sys_fast = ActorSystem::new(ActorSystemConfig {
            shutdown_timeout: Duration::from_secs(5),
            ..Default::default()
        })
        .unwrap();
        let fast_internal = sys_fast.internal_view();
        for _ in 0..64 {
            sys_fast.spawn_io_task(async {});
            let mut sig = sys_fast.shutdown_signal();
            sys_fast.spawn_io_task(async move {
                sig.wait().await;
            });
        }
        let t0 = Instant::now();
        sys_fast.shutdown().await.unwrap();
        assert!(
            t0.elapsed() < Duration::from_secs(1),
            "shutdown must not wait shutdown_timeout due to leaked fast-completing io_tasks"
        );
        {
            let reg = fast_internal
                .inner
                .io_tasks
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            assert!(reg.closed);
            assert!(reg.tasks.is_empty());
        }

        // 2. Non-cooperative pre-poll pending IO tasks MUST be aborted cleanly
        //    without leaking entries in `io_tasks`, and post-shutdown spawns
        //    must abort immediately without inserting.
        let sys = ActorSystem::new(ActorSystemConfig {
            shutdown_timeout: Duration::from_millis(50),
            ..Default::default()
        })
        .unwrap();
        let internal = sys.internal_view();
        for _ in 0..64 {
            sys.spawn_io_task(std::future::pending::<()>());
        }
        sys.shutdown().await.unwrap();
        {
            let reg = internal
                .inner
                .io_tasks
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            assert!(reg.closed, "io_tasks registry must be marked closed");
            assert!(
                reg.tasks.is_empty(),
                "all pre-poll aborted io_tasks must be cleaned up, remaining={}",
                reg.tasks.len()
            );
        }

        let post_ran = Arc::new(AtomicBool::new(false));
        let post_ran_c = Arc::clone(&post_ran);
        internal.spawn_io_task(async move {
            post_ran_c.store(true, Ordering::Release);
        });
        tokio::task::yield_now().await;
        assert!(!post_ran.load(Ordering::Acquire));
        let reg2 = internal
            .inner
            .io_tasks
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        assert!(reg2.tasks.is_empty());
    }

    #[cfg(all(feature = "io", feature = "macros"))]
    #[tokio::test]
    async fn r05_udp_aborted_before_first_poll_and_shutdown_reject_release_port() {
        #[derive(raf_macros::Protocol)]
        enum Sink {
            Ack(crate::io::UdpEvent),
        }

        let sys = ActorSystem::new(ActorSystemConfig {
            shutdown_timeout: Duration::from_millis(100),
            ..Default::default()
        })
        .unwrap();
        let (target, c) = sys.spawn_companion::<Sink>(Some(1)).unwrap();
        let h = crate::io::UdpEndpoint::bind(
            &sys,
            "127.0.0.1:0".parse().unwrap(),
            Default::default(),
            target,
            |e| e,
        )
        .await
        .unwrap();
        let bound_addr = h.local_addr();
        // Abort IO tasks BEFORE first poll on the current-thread runtime (`R05`).
        sys.inner.abort_all_io_tasks();
        drop(c);
        sys.shutdown().await.unwrap();

        assert!(
            h.is_closed(),
            "R05: pre-poll aborted UDP handle must report closed after shutdown"
        );
        assert!(
            h.set_ttl(9).is_err(),
            "R05: pre-poll aborted UDP handle must have dropped its underlying socket"
        );
        let rebound = std::net::UdpSocket::bind(bound_addr);
        assert!(
            rebound.is_ok(),
            "R05: OS UDP port {bound_addr} must be immediately rebindable even while old UdpHandle is alive: {rebound:?}"
        );
        drop(rebound);
        drop(h);

        // `spawn_io_task` after shutdown must explicitly report `false` (`R05`).
        assert!(!sys.spawn_io_task(async {}));
    }

    #[cfg(feature = "io")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 3)]
    async fn r06_uncooperative_io_task_respects_short_shutdown_timeout() {
        let timeout = Duration::from_millis(40);
        let sys = ActorSystem::new(ActorSystemConfig {
            shutdown_timeout: timeout,
            ..Default::default()
        })
        .unwrap();
        let barrier = Arc::new(tokio::sync::Notify::new());
        let b = Arc::clone(&barrier);
        let (tx, rx) = std::sync::mpsc::channel::<()>();
        assert!(sys.spawn_io_task(async move {
            b.notify_one();
            let _ = rx.recv_timeout(Duration::from_secs(2));
        }));
        barrier.notified().await;

        let t0 = Instant::now();
        let _res = sys.shutdown().await;
        let elapsed = t0.elapsed();
        let _ = tx.send(());
        assert!(
            elapsed < timeout * 3,
            "R06: shutdown with timeout={timeout:?} took {elapsed:?} (must stay within total shutdown budget)"
        );
    }

    #[tokio::test]
    async fn p1_register_protocol_tls_cache_isolates_systems_and_detects_collisions() {
        use crate::id::{CodecId, ProtocolId, ProtocolVersion};
        use crate::protocol::{Payload, Protocol, stable_protocol_id};
        use crate::request::promise::RawReplyRoute;

        const SHARED_ID: ProtocolId = stable_protocol_id("raf.test.p1.shared_id_A");

        struct ProtoA;
        impl Protocol for ProtoA {
            const WIRE_NAME: &'static str = "raf.test.p1.shared_id_A";
            const PROTOCOL_ID: ProtocolId = SHARED_ID;
            const PROTOCOL_VERSION: ProtocolVersion = ProtocolVersion::V1;
            const CODEC_ID: CodecId = CodecId::RAF_BINARY;
            type BlockingMessage = Self;
            fn into_blocking_message(payload: Payload<Self>, _: Option<RawReplyRoute>) -> Self {
                match payload {
                    Payload::Owned(v) => v,
                    Payload::Shared(_) => Self,
                }
            }
        }

        struct ProtoACollision;
        impl Protocol for ProtoACollision {
            const WIRE_NAME: &'static str = "raf.test.p1.colliding_different_name";
            const PROTOCOL_ID: ProtocolId = SHARED_ID;
            const PROTOCOL_VERSION: ProtocolVersion = ProtocolVersion::V1;
            const CODEC_ID: CodecId = CodecId::RAF_BINARY;
            type BlockingMessage = Self;
            fn into_blocking_message(payload: Payload<Self>, _: Option<RawReplyRoute>) -> Self {
                match payload {
                    Payload::Owned(v) => v,
                    Payload::Shared(_) => Self,
                }
            }
        }

        let sys1 = ActorSystem::new(ActorSystemConfig::default()).unwrap();
        let sys2 = ActorSystem::new(ActorSystemConfig::default()).unwrap();

        // First call populates both `protocol_registry` and TLS cache; second hits TLS cache.
        sys1.register_protocol::<ProtoA>().unwrap();
        sys1.register_protocol::<ProtoA>().unwrap();

        // Collision on `sys1` MUST always fail (never bypassed by TLS cache).
        assert_eq!(
            sys1.register_protocol::<ProtoACollision>()
                .unwrap_err()
                .code,
            ErrorCode::AlreadyRegistered
        );

        // Distinct `ActorSystem` (`sys2`) has a distinct `system_uid`, so it can register
        // `ProtoACollision` cleanly while rejecting `ProtoA` afterwards!
        sys2.register_protocol::<ProtoACollision>().unwrap();
        sys2.register_protocol::<ProtoACollision>().unwrap();
        assert_eq!(
            sys2.register_protocol::<ProtoA>().unwrap_err().code,
            ErrorCode::AlreadyRegistered
        );

        // `sys1` still resolves `ProtoA` via cache and rejects `ProtoACollision`.
        sys1.register_protocol::<ProtoA>().unwrap();
        assert_eq!(
            sys1.register_protocol::<ProtoACollision>()
                .unwrap_err()
                .code,
            ErrorCode::AlreadyRegistered
        );

        sys1.shutdown().await.unwrap();
        sys2.shutdown().await.unwrap();
    }

    #[tokio::test]
    async fn r3_register_rejects_foreign_system_actor_and_p3_tracks_only_active_requesters() {
        use crate::actor::{Actor, Context, HandlerDispatch};
        use crate::id::{CodecId, ProtocolId, ProtocolVersion, VariantId};
        use crate::protocol::{Payload, Protocol, RequestMessage, stable_protocol_id};
        use crate::request::promise::{RawReplyRoute, ResponsePromise};

        #[derive(Debug)]
        struct PingReq(u32);

        #[derive(Debug)]
        enum MiniProto {
            Ping(PingReq),
            RunReq(ActorRef<MiniProto>),
        }

        impl Protocol for MiniProto {
            const WIRE_NAME: &'static str = "raf.test.r3_p3.mini";
            const PROTOCOL_ID: ProtocolId = stable_protocol_id(Self::WIRE_NAME);
            const PROTOCOL_VERSION: ProtocolVersion = ProtocolVersion::V1;
            const CODEC_ID: CodecId = CodecId::RAF_BINARY;
            type BlockingMessage = Self;
            fn into_blocking_message(payload: Payload<Self>, _: Option<RawReplyRoute>) -> Self {
                match payload {
                    Payload::Owned(v) => v,
                    Payload::Shared(_) => Self::Ping(PingReq(0)),
                }
            }
        }

        impl RequestMessage<MiniProto> for PingReq {
            type Reply = u32;
            const VARIANT_ID: VariantId = VariantId::new(1);
            fn into_protocol(self) -> MiniProto {
                MiniProto::Ping(self)
            }
        }

        impl crate::protocol::OneWayMessage<MiniProto> for ActorRef<MiniProto> {
            fn into_protocol(self) -> MiniProto {
                MiniProto::RunReq(self)
            }
        }

        struct MiniActor {
            done: Option<Arc<tokio::sync::Notify>>,
        }

        impl Actor for MiniActor {
            type Protocol = MiniProto;
        }

        impl HandlerDispatch for MiniActor {
            const IS_SYNC: bool = false;
            fn dispatch_sync(
                &mut self,
                _ctx: &mut Context<Self>,
                _payload: Payload<MiniProto>,
                _reply_route: Option<RawReplyRoute>,
            ) {
            }
            async fn dispatch_async(
                &mut self,
                ctx: &mut Context<Self>,
                payload: Payload<MiniProto>,
                reply_route: Option<RawReplyRoute>,
            ) {
                if let Payload::Owned(msg) = payload {
                    match msg {
                        MiniProto::Ping(PingReq(v)) => {
                            let p: ResponsePromise<u32> =
                                ResponsePromise::from_raw_route(reply_route);
                            p.deliver(v + 1);
                        }
                        MiniProto::RunReq(target) => {
                            let val = ctx
                                .mail(PingReq(41))
                                .request(&target, Duration::from_secs(5))
                                .await
                                .unwrap();
                            assert_eq!(val, 42);
                            if let Some(n) = self.done.take() {
                                n.notify_one();
                            }
                        }
                    }
                }
            }
        }

        let sys1 = ActorSystem::new(ActorSystemConfig::default()).unwrap();
        let sys2 = ActorSystem::new(ActorSystemConfig::default()).unwrap();

        // Spawn 20 passive actors that never initiate requests (`P3`).
        let mut passive = Vec::new();
        for _ in 0..20 {
            passive.push(sys1.spawn_ready(MiniActor { done: None }).await.unwrap());
        }
        assert_eq!(
            sys1.endpoint_dir().active_requester_len(),
            0,
            "P3: passive actors that never send requests must not enter active_requesters"
        );

        // R3: `sys2.register` MUST reject an actor owned by `sys1` with `InvalidArgument`.
        assert_eq!(
            sys2.register("foreign", passive[0].clone())
                .unwrap_err()
                .code,
            ErrorCode::InvalidArgument
        );

        // Creating an AsyncClient registers 1 external active requester.
        let client = sys1.async_client();
        assert_eq!(sys1.endpoint_dir().active_requester_len(), 1);
        let reply = client
            .mail(PingReq(9))
            .request(&passive[0], Duration::from_secs(5))
            .await
            .unwrap();
        assert_eq!(reply, 10);

        // One actor sending a request lazily enters `active_requesters` (count == 2, not 21!).
        let done = Arc::new(tokio::sync::Notify::new());
        let requester_actor = sys1
            .spawn_ready(MiniActor {
                done: Some(Arc::clone(&done)),
            })
            .await
            .unwrap();
        assert_eq!(sys1.endpoint_dir().active_requester_len(), 1);
        client
            .mail(passive[0].clone())
            .send(&requester_actor)
            .unwrap();
        done.notified().await;
        assert_eq!(sys1.endpoint_dir().active_requester_len(), 2);

        // Dropping client closes its background response-router task; once it
        // runs on the runtime it removes the client from `endpoint_dir`.
        drop(client);
        for _ in 0..64 {
            if sys1.endpoint_dir().active_requester_len() == 1 {
                break;
            }
            tokio::task::yield_now().await;
        }
        assert_eq!(sys1.endpoint_dir().active_requester_len(), 1);
        let (tx, rx) = tokio::sync::oneshot::channel();
        let _ = requester_actor.attach_on_terminate(move |_| {
            let _ = tx.send(());
        });
        requester_actor.kill();
        rx.await.unwrap();
        // `unregister_actor` runs right after `notify_terminated` and signals `actor_unregistered_notify`.
        loop {
            let notified = sys1.inner.actor_unregistered_notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if sys1.endpoint_dir().active_requester_len() == 0 {
                break;
            }
            notified.await;
        }
        assert_eq!(sys1.endpoint_dir().active_requester_len(), 0);

        drop(passive);
        sys1.shutdown().await.unwrap();
        sys2.shutdown().await.unwrap();
    }

    #[tokio::test]
    async fn g3_broadcast_message_allows_rolling_upgrade_versions_and_catches_inner_collisions() {
        use crate::id::{CodecId, ProtocolId, ProtocolVersion};
        use crate::multicast::BroadcastMessage;
        use crate::protocol::{Payload, Protocol, stable_protocol_id};
        use crate::request::promise::RawReplyRoute;

        const ROLL_ID: ProtocolId = stable_protocol_id("raf.test.g3.rolling_feed");

        struct FeedV1;
        impl Protocol for FeedV1 {
            const WIRE_NAME: &'static str = "raf.test.g3.rolling_feed";
            const PROTOCOL_ID: ProtocolId = ROLL_ID;
            const PROTOCOL_VERSION: ProtocolVersion = ProtocolVersion::V1;
            const CODEC_ID: CodecId = CodecId::RAF_BINARY;
            type BlockingMessage = Self;
            fn into_blocking_message(payload: Payload<Self>, _: Option<RawReplyRoute>) -> Self {
                match payload {
                    Payload::Owned(v) => v,
                    Payload::Shared(_) => Self,
                }
            }
        }

        struct FeedV2;
        impl Protocol for FeedV2 {
            const WIRE_NAME: &'static str = "raf.test.g3.rolling_feed";
            const PROTOCOL_ID: ProtocolId = ROLL_ID;
            const PROTOCOL_VERSION: ProtocolVersion = ProtocolVersion::new(2);
            const MIN_COMPATIBLE_VERSION: ProtocolVersion = ProtocolVersion::V1;
            const CODEC_ID: CodecId = CodecId::RAF_BINARY;
            type BlockingMessage = Self;
            fn into_blocking_message(payload: Payload<Self>, _: Option<RawReplyRoute>) -> Self {
                match payload {
                    Payload::Owned(v) => v,
                    Payload::Shared(_) => Self,
                }
            }
        }

        struct FeedCollision;
        impl Protocol for FeedCollision {
            const WIRE_NAME: &'static str = "raf.test.g3.unrelated_collision";
            const PROTOCOL_ID: ProtocolId = ROLL_ID;
            const PROTOCOL_VERSION: ProtocolVersion = ProtocolVersion::V1;
            const CODEC_ID: CodecId = CodecId::RAF_BINARY;
            type BlockingMessage = Self;
            fn into_blocking_message(payload: Payload<Self>, _: Option<RawReplyRoute>) -> Self {
                match payload {
                    Payload::Owned(v) => v,
                    Payload::Shared(_) => Self,
                }
            }
        }

        let sys = ActorSystem::new(ActorSystemConfig::default()).unwrap();
        // Rolling-upgrade versions of the same inner wire name MUST coexist in one ActorSystem (`G3`).
        sys.register_protocol::<BroadcastMessage<FeedV1>>().unwrap();
        sys.register_protocol::<BroadcastMessage<FeedV2>>().unwrap();
        // Distinct inner wire name colliding on `PROTOCOL_ID` MUST still be rejected.
        assert_eq!(
            sys.register_protocol::<BroadcastMessage<FeedCollision>>()
                .unwrap_err()
                .code,
            ErrorCode::AlreadyRegistered
        );
        sys.shutdown().await.unwrap();
    }
}
