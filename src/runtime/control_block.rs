#![allow(unsafe_code, dead_code)]
//! Audited unsafe hot-path: single-allocation intrusive [`ActorControlBlock`]
//! and lock-free `Unreachable` strong/weak reference state machine.
//!
//! # Memory Layout
//!
//! ```text
//! #[repr(C)]
//! ActorControlBlock<P, A>
//! ├── prefix: ProtocolControlBlockPrefix<P>   (offset 0)
//! │   ├── header: ControlBlockHeader          (offset 0, type-erased hot/cold fields)
//! │   └── mailbox: ActorMailbox<P>            (protocol-typed, A-independent offset)
//! └── actor: UnsafeCell<MaybeUninit<A>>       (host-exclusive, never touched cross-thread)
//! ```
//!
//! # Single-Word Atomic Keepalive State Machine (`state_and_refs`)
//!
//! - Bit 0 (`ACTIVE_BIT = 1`): host task is awake or unread work exists.
//! - Bit 1 (`CLOSED_BIT = 2`): actor has entered termination; `WeakActorRef::upgrade()`
//!   permanently returns `None` and new business pushes fail with `SendError::ActorStopped`
//!   (or `SendError::SystemShutdown` when `SYSTEM_SHUTDOWN_BIT` is set).
//! - Bit 2 (`SYSTEM_SHUTDOWN_BIT = 4`): owning `ActorSystem` entered `Draining`/`Shutdown`;
//!   new business pushes immediately fail with `SendError::SystemShutdown`.
//! - Bits 3.. (`REF_UNIT = 8`, `REF_SHIFT = 3`): count of external strong keepalive
//!   references (`ActorRef`, `NameTable`, `ExportTable`, in-flight `PendingRequest`s).
//!
//! All `unsafe` pointer management stays strictly inside this module; upper
//! modules (`src/actor/handle.rs`, `src/registry/*`, etc.) only interact with
//! safe RAII wrappers ([`LocalStrongRef<P>`], [`LocalWeakRef<P>`], [`HostAnchor<P, A>`]).

use std::any::TypeId;
use std::cell::UnsafeCell;
use std::collections::{HashMap, HashSet};
use std::hash::{BuildHasherDefault, Hasher};
use std::marker::PhantomData;
use std::mem::{ManuallyDrop, MaybeUninit};
use std::ptr::NonNull;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock, Weak};

use crate::actor::context::LocalRequesterCell;
use crate::actor::{Down, Exit};
use crate::error::{ExitReason, SendError};
use crate::id::{ActorAddr, ExportGeneration, MonitorId, ProtocolId};
use crate::mailbox::{
    ActorMailbox, ControlSignal, Envelope, Priority, PushOutcome, ResponseEnvelope, WakeSlot,
};
use crate::protocol::Protocol;
#[cfg(feature = "remote")]
use crate::remote::proxy::ProxyControlBlock;
use crate::runtime::ActorSystem;
use crate::runtime::system::ActorSystemInner;

// ── Single-Word Refcount / Lifecycle Bit Layout ──────────────────────────────

/// Bit 0: host task is active / processing or unread work was pushed.
pub(crate) const ACTIVE_BIT: usize = 1 << 0;
/// Bit 1: actor is closed/exiting; permanently seals `WeakActorRef::upgrade()`.
pub(crate) const CLOSED_BIT: usize = 1 << 1;
/// Bit 2: owning `ActorSystem` entered `Draining`/`Shutdown`; business sends fail with `SystemShutdown`.
pub(crate) const SYSTEM_SHUTDOWN_BIT: usize = 1 << 2;
/// Bit shift for the external strong keepalive refcount stored in `state_and_refs`.
pub(crate) const REF_SHIFT: u32 = 3;
/// Bits 3..: one external strong keepalive reference (`ActorRef`, registry, pending).
pub(crate) const REF_UNIT: usize = 1 << REF_SHIFT;

/// Coarse actor lifecycle phase (for diagnostics & state inspection).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u32)]
pub(crate) enum ActorPhase {
    Initializing = 0,
    Running = 1,
    Exiting = 2,
    Terminated = 3,
}

/// Decision returned to the host task/thread when attempting to go idle.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ParkDecision {
    /// Work arrived or remains in one of the four channels; keep running.
    Continue,
    /// All four channels are empty and external strong refs exist; park on `WakeSlot`.
    Park,
    /// Last keepalive vanished with empty mailbox; `CLOSED_BIT` set, enter `on_exit(Unreachable)`.
    Unreachable,
    /// `CLOSED_BIT` was already set (e.g. by `Kill`, `UserShutdown`, or external `Unreachable`).
    AlreadyClosed,
}

/// Outcome of decrementing a strong keepalive reference.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum DecStrongOutcome {
    /// At least one strong reference still remains (`refs >= 1`); `weak_count` untouched.
    Normal,
    /// `refs` transitioned `1 -> 0` while active or already closed; caller MUST
    /// release the collective strong-group weak reference (`dec_weak`).
    ReleaseWeak,
    /// `refs` transitioned `1 -> 0` while idle (`REF_UNIT -> CLOSED_BIT`); caller
    /// MUST invoke `trigger_unreachable` and THEN release the collective strong-group
    /// weak reference (`dec_weak`).
    TriggeredUnreachableAndReleaseWeak,
}

// ── Loom-Verifiable Atomic RefCount Core ─────────────────────────────────────

#[cfg(loom)]
mod sync_atomic {
    pub(crate) use loom::sync::atomic::{AtomicUsize, Ordering, fence};
}

#[cfg(not(loom))]
mod sync_atomic {
    pub(crate) use std::sync::atomic::{AtomicUsize, Ordering, fence};
}

/// Core strong/weak + `ACTIVE_BIT`/`CLOSED_BIT` atomic state machine shared by
/// production [`ControlBlockHeader`] and `loom` exhaustive concurrency checks.
///
#[cfg(not(loom))]
const HOT_CACHE_LINE_PAD: usize = 64 - std::mem::size_of::<usize>();

/// Pads `state_and_refs` onto its own 64-byte cache line (`S3P-02`) so frequent
/// `WeakActorRef` / `Monitor` / `LocalReplySink` `weak_count` RMW traffic never
/// invalidates the hot `state_and_refs` cache line read on every `send()`.
#[repr(C)]
pub struct RefCountCore {
    state_and_refs: sync_atomic::AtomicUsize,
    #[cfg(not(loom))]
    _hot_cache_line_pad: [u8; HOT_CACHE_LINE_PAD],
    weak_count: sync_atomic::AtomicUsize,
}

impl RefCountCore {
    /// Initializes with 1 external strong ref (`REF_UNIT`), `ACTIVE_BIT = 1`,
    /// `CLOSED_BIT = 0`, and `weak_count = 2` (`1` for the host memory anchor +
    /// `1` collective weak ref owned by the `refs > 0` strong-reference group).
    pub fn new() -> Self {
        Self {
            state_and_refs: sync_atomic::AtomicUsize::new(REF_UNIT | ACTIVE_BIT),
            #[cfg(not(loom))]
            _hot_cache_line_pad: [0u8; HOT_CACHE_LINE_PAD],
            weak_count: sync_atomic::AtomicUsize::new(2),
        }
    }

    #[inline]
    pub fn is_closed(&self) -> bool {
        (self.state_and_refs.load(sync_atomic::Ordering::Acquire) & CLOSED_BIT) != 0
    }

    /// Single-load hot-path rejection check for business `push_envelope`.
    ///
    /// Preserves `SystemShutdown` precedence over `ActorStopped`.
    #[inline]
    pub fn push_reject_reason(&self) -> Option<SendError> {
        let cur = self.state_and_refs.load(sync_atomic::Ordering::Acquire);
        if (cur & SYSTEM_SHUTDOWN_BIT) != 0 {
            Some(SendError::SystemShutdown)
        } else if (cur & CLOSED_BIT) != 0 {
            Some(SendError::ActorStopped)
        } else {
            None
        }
    }

    /// Atomically sets `SYSTEM_SHUTDOWN_BIT = 1`. Returns `true` iff this call set it first.
    #[inline]
    pub fn mark_system_shutting_down(&self) -> bool {
        let prev = self
            .state_and_refs
            .fetch_or(SYSTEM_SHUTDOWN_BIT, sync_atomic::Ordering::SeqCst);
        (prev & SYSTEM_SHUTDOWN_BIT) == 0
    }

    #[inline]
    pub fn is_system_shutting_down(&self) -> bool {
        (self.state_and_refs.load(sync_atomic::Ordering::Acquire) & SYSTEM_SHUTDOWN_BIT) != 0
    }

    #[inline]
    pub fn strong_ref_count(&self) -> usize {
        self.state_and_refs.load(sync_atomic::Ordering::Acquire) >> REF_SHIFT
    }

    #[inline]
    pub fn weak_ref_count(&self) -> usize {
        self.weak_count.load(sync_atomic::Ordering::Acquire)
    }

    #[inline]
    pub fn inc_strong(&self) {
        const MAX_STRONG_RAW: usize = (isize::MAX as usize) & !(REF_UNIT - 1);
        let prev = self
            .state_and_refs
            .fetch_add(REF_UNIT, sync_atomic::Ordering::Relaxed);
        if prev > MAX_STRONG_RAW {
            // Mirror `std::sync::Arc::clone`: abort in all build profiles so
            // refcount wraparound can never trigger a Safe-Rust use-after-free.
            std::process::abort();
        }
    }

    /// Permanently returns `false` once `CLOSED_BIT` is set or `strong_keepalive`
    /// reaches `0` (`(cur >> REF_SHIFT) == 0`).
    ///
    /// Disallowing `0 -> 1` external resurrection eliminates the ABA window in
    /// [`Self::try_park_or_unreachable`] Case 1 where a weak upgrade + send +
    /// drop could otherwise race between `has_any_work()` and sealing
    /// `CLOSED_BIT`. Since `refs >= 1` already owns the collective strong-group
    /// weak reference, no speculative `weak_count` touch is needed.
    #[inline]
    pub fn try_upgrade_strong(&self) -> bool {
        const MAX_STRONG_RAW: usize = (isize::MAX as usize) & !(REF_UNIT - 1);
        let mut cur = self.state_and_refs.load(sync_atomic::Ordering::Relaxed);
        loop {
            if (cur & CLOSED_BIT) != 0 || (cur >> REF_SHIFT) == 0 {
                return false;
            }
            if cur > MAX_STRONG_RAW {
                std::process::abort();
            }
            match self.state_and_refs.compare_exchange_weak(
                cur,
                cur + REF_UNIT,
                sync_atomic::Ordering::Acquire,
                sync_atomic::Ordering::Relaxed,
            ) {
                Ok(_) => return true,
                Err(actual) => cur = actual,
            }
        }
    }

    /// Host-only strong increment (`Context::self_ref()`), permitted even after
    /// `CLOSED_BIT` is set (e.g. inside `on_exit`) without clearing `CLOSED_BIT`.
    ///
    /// Preserves the collective strong-group weak ref invariant on `0 -> 1`.
    #[inline]
    pub fn inc_strong_from_host(&self) {
        const MAX_STRONG_RAW: usize = (isize::MAX as usize) & !(REF_UNIT - 1);
        let mut cur = self.state_and_refs.load(sync_atomic::Ordering::Relaxed);
        loop {
            if cur > MAX_STRONG_RAW {
                std::process::abort();
            }
            let crosses_zero_to_one = (cur >> REF_SHIFT) == 0;
            if crosses_zero_to_one {
                self.inc_weak();
            }
            match self.state_and_refs.compare_exchange_weak(
                cur,
                cur + REF_UNIT,
                sync_atomic::Ordering::Acquire,
                sync_atomic::Ordering::Relaxed,
            ) {
                Ok(_) => return,
                Err(actual) => {
                    if crosses_zero_to_one {
                        let dealloc = self.dec_weak();
                        debug_assert!(
                            !dealloc,
                            "speculative weak ref cannot be last while host anchor is live"
                        );
                    }
                    cur = actual;
                }
            }
        }
    }

    #[inline]
    pub fn inc_weak(&self) {
        let prev = self.weak_count.fetch_add(1, sync_atomic::Ordering::Relaxed);
        if prev == 0 || prev > (isize::MAX as usize) {
            std::process::abort();
        }
    }

    /// Returns `true` iff `weak_count` just reached `0` and caller must deallocate.
    #[inline]
    pub fn dec_weak(&self) -> bool {
        if self.weak_count.fetch_sub(1, sync_atomic::Ordering::Release) == 1 {
            sync_atomic::fence(sync_atomic::Ordering::Acquire);
            true
        } else {
            false
        }
    }

    /// Marks `ACTIVE_BIT = 1`. Returns `true` iff `ACTIVE_BIT` flipped `0 -> 1`
    /// while not closed (meaning caller must wake the host).
    ///
    /// Uses a `SeqCst` fence + `Acquire` read-first fast path so sustained
    /// multi-producer traffic keeps the `state_and_refs` cache line in Shared
    /// (S) MESI state instead of bouncing it into Exclusive (M) on every send,
    /// while preserving full Dekker Store-Load visibility with
    /// [`Self::try_park_or_unreachable`].
    #[inline]
    pub fn mark_active(&self) -> bool {
        sync_atomic::fence(sync_atomic::Ordering::SeqCst);
        let cur = self.state_and_refs.load(sync_atomic::Ordering::Acquire);
        if (cur & (ACTIVE_BIT | CLOSED_BIT)) != 0 {
            return false;
        }
        let prev = self
            .state_and_refs
            .fetch_or(ACTIVE_BIT, sync_atomic::Ordering::SeqCst);
        (prev & CLOSED_BIT) == 0 && (prev & ACTIVE_BIT) == 0
    }

    /// Host-only fast restoration of `ACTIVE_BIT` upon returning from `Park`.
    ///
    /// Unlike external senders (`mark_active`), the host did not push a message
    /// before reading `state_and_refs` and therefore requires NO `SeqCst` fence;
    /// on normal wakeups `ACTIVE_BIT` is already `1`, reducing this to a single
    /// shared `Acquire` load.
    #[inline]
    pub fn ensure_active_on_wake(&self) {
        let cur = self.state_and_refs.load(sync_atomic::Ordering::Acquire);
        if (cur & (ACTIVE_BIT | CLOSED_BIT)) == 0 {
            let _ = self
                .state_and_refs
                .fetch_or(ACTIVE_BIT, sync_atomic::Ordering::AcqRel);
        }
    }

    /// Atomically sets `CLOSED_BIT = 1`. Returns `true` iff this call set it first.
    #[inline]
    pub fn mark_closed(&self) -> bool {
        let prev = self
            .state_and_refs
            .fetch_or(CLOSED_BIT, sync_atomic::Ordering::SeqCst);
        (prev & CLOSED_BIT) == 0
    }

    /// Atomically decrements one strong reference (`-REF_UNIT`).
    ///
    /// Whenever `refs` transitions `1 -> 0`, the caller inherits ownership of the
    /// collective strong-group weak reference and MUST release it via `dec_weak()`
    /// (after invoking `trigger_unreachable` if `TriggeredUnreachableAndReleaseWeak`).
    pub fn dec_strong(&self) -> DecStrongOutcome {
        let mut cur = self.state_and_refs.load(sync_atomic::Ordering::Acquire);
        loop {
            debug_assert!(
                (cur >> REF_SHIFT) > 0,
                "dec_strong called with zero strong references (state_and_refs={cur})"
            );
            let next_without_ref = cur - REF_UNIT;
            let crosses_one_to_zero = (next_without_ref >> REF_SHIFT) == 0;
            let become_unreachable =
                crosses_one_to_zero && (next_without_ref & (ACTIVE_BIT | CLOSED_BIT)) == 0;
            let next = if become_unreachable {
                next_without_ref | CLOSED_BIT
            } else {
                next_without_ref
            };

            match self.state_and_refs.compare_exchange_weak(
                cur,
                next,
                sync_atomic::Ordering::AcqRel,
                sync_atomic::Ordering::Acquire,
            ) {
                Ok(_) => {
                    return if become_unreachable {
                        DecStrongOutcome::TriggeredUnreachableAndReleaseWeak
                    } else if crosses_one_to_zero {
                        DecStrongOutcome::ReleaseWeak
                    } else {
                        DecStrongOutcome::Normal
                    };
                }
                Err(actual) => cur = actual,
            }
        }
    }

    /// Host-only idle/unreachable transition checked against a `has_any_work`
    /// predicate over all four mailbox channels.
    #[inline]
    pub fn try_park_or_unreachable(&self, has_any_work: impl Fn() -> bool) -> ParkDecision {
        self.try_park_inner(false, has_any_work)
    }

    /// Host-only idle/unreachable transition invoked immediately after the
    /// consumer's drain loop observed all channels empty, skipping the
    /// redundant pre-CAS `has_any_work()` scan on the first iteration while
    /// preserving exact Dekker double-checking and Case 1 `Unreachable` safety.
    #[inline]
    pub fn try_park_or_unreachable_after_drain(
        &self,
        has_any_work: impl Fn() -> bool,
    ) -> ParkDecision {
        self.try_park_inner(true, has_any_work)
    }

    #[inline(always)]
    fn try_park_inner(
        &self,
        skip_initial_check: bool,
        has_any_work: impl Fn() -> bool,
    ) -> ParkDecision {
        let mut first = skip_initial_check;
        loop {
            if !first && has_any_work() {
                return ParkDecision::Continue;
            }
            first = false;

            // `Acquire` load synchronizes-with `dec_strong`'s `AcqRel` drop of
            // the last strong ref in Case 1 and feeds the `SeqCst` CAS in Case 2.
            let cur = self.state_and_refs.load(sync_atomic::Ordering::Acquire);
            if (cur & CLOSED_BIT) != 0 {
                return ParkDecision::AlreadyClosed;
            }

            // Case 1: Zero external strong refs remain (`(cur & !SYSTEM_SHUTDOWN_BIT) == ACTIVE_BIT`).
            // `Acquire` load above synchronized-with the `AcqRel` drop of the
            // last strong ref, guaranteeing visibility of every message pushed
            // before that drop.
            if (cur & !SYSTEM_SHUTDOWN_BIT) == ACTIVE_BIT {
                if has_any_work() {
                    return ParkDecision::Continue;
                }
                match self.state_and_refs.compare_exchange(
                    cur,
                    (cur & !ACTIVE_BIT) | CLOSED_BIT,
                    sync_atomic::Ordering::SeqCst,
                    sync_atomic::Ordering::Acquire,
                ) {
                    Ok(_) => return ParkDecision::Unreachable,
                    Err(_) => continue,
                }
            }

            // Case 2: External strong refs exist (`cur >= REF_UNIT`).
            // Clear ACTIVE_BIT with SeqCst, then Dekker double-check all queues.
            let cleared = cur & !ACTIVE_BIT;
            let did_cas = cur != cleared;
            if did_cas
                && self
                    .state_and_refs
                    .compare_exchange(
                        cur,
                        cleared,
                        sync_atomic::Ordering::SeqCst,
                        sync_atomic::Ordering::Acquire,
                    )
                    .is_err()
            {
                continue;
            }

            // Formal Dekker Store-Load barrier between clearing `ACTIVE_BIT`
            // and reading non-SeqCst queue emptiness in `has_any_work()`.
            // On x86_64 hardware (outside Miri/Loom abstract machine models),
            // a executed `lock cmpxchg` (`SeqCst` CAS) is already a full
            // hardware StoreLoad barrier identical to `mfence`, so only emit an
            // explicit `fence(SeqCst)` when `ACTIVE_BIT` was already clear.
            #[cfg(all(not(loom), not(miri), target_arch = "x86_64"))]
            if did_cas {
                std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
            } else {
                sync_atomic::fence(sync_atomic::Ordering::SeqCst);
            }
            #[cfg(not(all(not(loom), not(miri), target_arch = "x86_64")))]
            sync_atomic::fence(sync_atomic::Ordering::SeqCst);

            if has_any_work() {
                let prev = self
                    .state_and_refs
                    .fetch_or(ACTIVE_BIT, sync_atomic::Ordering::SeqCst);
                if (prev & CLOSED_BIT) != 0 {
                    return ParkDecision::AlreadyClosed;
                }
                return ParkDecision::Continue;
            }

            if (self.state_and_refs.load(sync_atomic::Ordering::Acquire) & CLOSED_BIT) != 0 {
                return ParkDecision::AlreadyClosed;
            }

            return ParkDecision::Park;
        }
    }
}

impl Default for RefCountCore {
    fn default() -> Self {
        Self::new()
    }
}

// ── Control Block Header & Merged Layout ─────────────────────────────────────

/// Cache-line-aligned wrapper for hot atomic fields.
#[repr(align(64))]
struct CachePadded<T>(T);

/// Type-erased function pointer table stored inside [`ControlBlockHeader`].
pub(crate) struct ControlBlockVTable {
    pub(crate) kill: unsafe fn(NonNull<ControlBlockHeader>),
    pub(crate) push_control: unsafe fn(NonNull<ControlBlockHeader>, ControlSignal),
    pub(crate) push_ordered_down: unsafe fn(NonNull<ControlBlockHeader>, Down, Priority),
    pub(crate) push_response: unsafe fn(NonNull<ControlBlockHeader>, ResponseEnvelope),
    pub(crate) trigger_unreachable: unsafe fn(NonNull<ControlBlockHeader>),
    #[allow(dead_code)]
    pub(crate) close_inbox: unsafe fn(NonNull<ControlBlockHeader>),
    pub(crate) wake_space_waiters: unsafe fn(NonNull<ControlBlockHeader>),
    pub(crate) dealloc: unsafe fn(NonNull<ControlBlockHeader>),
}

static NEXT_ATTACHMENT_ID: AtomicU64 = AtomicU64::new(1);

/// Opaque token identifying a single `attach_on_terminate` callback, allowing
/// callers to revoke the callback via `detach_on_terminate` for zero-residue
/// cleanup on long-lived actors.
///
/// [`AttachmentId::NONE`] (`0`) is returned when the target has already
/// terminated and the callback executed synchronously.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub(crate) struct AttachmentId(u64);

impl AttachmentId {
    pub(crate) const NONE: Self = Self(0);

    #[inline]
    pub(crate) fn next() -> Self {
        let id = NEXT_ATTACHMENT_ID.fetch_add(1, Ordering::Relaxed);
        debug_assert_ne!(id, 0, "AttachmentId wrapped around u64::MAX");
        Self(id)
    }

    #[inline]
    pub(crate) const fn is_none(self) -> bool {
        self.0 == 0
    }
}

/// Callback invoked once when the actor terminates (CAF `attach_functor` equivalent).
pub(crate) type TerminateCallback = Box<dyn FnOnce(&ExitReason) + Send + 'static>;

/// Callback delivering an ordered `Down` notification to a monitoring endpoint.
pub(crate) type DownDeliveryFn = Box<dyn FnOnce(Down, Priority) + Send + 'static>;

/// Fast deterministic hasher for locally-allocated monotonic `u64` IDs
/// (`MonitorId`, `AttachmentId`). Never exposed to untrusted remote keys.
#[derive(Default)]
pub(crate) struct LocalIdHasher(u64);

impl Hasher for LocalIdHasher {
    #[inline]
    fn finish(&self) -> u64 {
        self.0
    }

    #[inline]
    fn write(&mut self, bytes: &[u8]) {
        for &b in bytes {
            self.0 = self.0.wrapping_mul(0x9E37_79B9_7F4A_7C15) ^ u64::from(b);
        }
    }

    #[inline]
    fn write_u64(&mut self, i: u64) {
        let x = i.wrapping_mul(0x9E37_79B9_7F4A_7C15);
        self.0 = x ^ (x >> 32);
    }
}

type LocalIdMap<K, V> = HashMap<K, V, BuildHasherDefault<LocalIdHasher>>;
type LocalIdSet<K> = HashSet<K, BuildHasherDefault<LocalIdHasher>>;

/// Inline linear-storage threshold before `MonitorStorage` / `TerminateStorage`
/// automatically upgrade to an `O(1)` hash table (`WL-P1`).
const SMALL_ATTACHMENT_INLINE_LIMIT: usize = 8;

/// Delivery destination for a local `monitor` subscription (`WL-P3`):
/// stores actor-to-actor watchers inline without boxing a closure.
pub(crate) enum MonitorSink {
    Actor(LocalWeakHeader),
    Callback(DownDeliveryFn),
}

/// Single `monitor` subscription stored on the observed target actor.
pub(crate) struct MonitorEntry {
    pub(crate) monitor_id: MonitorId,
    pub(crate) priority: Priority,
    pub(crate) sink: MonitorSink,
}

/// Hybrid `Small(Vec)` / `Large(Box<HashMap>)` storage for incoming monitors:
/// zero hash overhead for typical 1..=8 watchers, strict `O(1)` removal at high
/// fan-out (`WL-P1`).
pub(crate) enum MonitorStorage {
    Small(Vec<MonitorEntry>),
    Large(Box<LocalIdMap<MonitorId, (Priority, MonitorSink)>>),
}

impl MonitorStorage {
    #[inline]
    const fn new() -> Self {
        Self::Small(Vec::new())
    }

    #[inline]
    fn insert(&mut self, entry: MonitorEntry) {
        match self {
            Self::Small(vec) => {
                if vec.len() < SMALL_ATTACHMENT_INLINE_LIMIT {
                    vec.push(entry);
                } else {
                    let mut map = LocalIdMap::with_capacity_and_hasher(
                        vec.len() + 1,
                        BuildHasherDefault::<LocalIdHasher>::default(),
                    );
                    for existing in vec.drain(..) {
                        map.insert(existing.monitor_id, (existing.priority, existing.sink));
                    }
                    map.insert(entry.monitor_id, (entry.priority, entry.sink));
                    *self = Self::Large(Box::new(map));
                }
            }
            Self::Large(map) => {
                map.insert(entry.monitor_id, (entry.priority, entry.sink));
            }
        }
    }

    #[inline]
    fn remove(&mut self, monitor_id: MonitorId) -> Option<MonitorEntry> {
        match self {
            Self::Small(vec) => vec
                .iter()
                .position(|m| m.monitor_id == monitor_id)
                .map(|pos| vec.swap_remove(pos)),
            Self::Large(map) => map
                .remove(&monitor_id)
                .map(|(priority, sink)| MonitorEntry {
                    monitor_id,
                    priority,
                    sink,
                }),
        }
    }
}

/// Hybrid `Small(Vec)` / `Large(Box<HashMap>)` storage for `attach_on_terminate`
/// callbacks (`WL-P1`).
pub(crate) enum TerminateStorage {
    Small(Vec<(AttachmentId, TerminateCallback)>),
    Large(Box<LocalIdMap<AttachmentId, TerminateCallback>>),
}

impl TerminateStorage {
    #[inline]
    const fn new() -> Self {
        Self::Small(Vec::new())
    }

    #[inline]
    fn insert(&mut self, id: AttachmentId, cb: TerminateCallback) {
        match self {
            Self::Small(vec) => {
                if vec.len() < SMALL_ATTACHMENT_INLINE_LIMIT {
                    vec.push((id, cb));
                } else {
                    let mut map = LocalIdMap::with_capacity_and_hasher(
                        vec.len() + 1,
                        BuildHasherDefault::<LocalIdHasher>::default(),
                    );
                    for (existing_id, existing_cb) in vec.drain(..) {
                        map.insert(existing_id, existing_cb);
                    }
                    map.insert(id, cb);
                    *self = Self::Large(Box::new(map));
                }
            }
            Self::Large(map) => {
                map.insert(id, cb);
            }
        }
    }

    #[inline]
    fn remove(&mut self, id: AttachmentId) -> Option<TerminateCallback> {
        match self {
            Self::Small(vec) => vec
                .iter()
                .position(|(existing, _)| *existing == id)
                .map(|pos| vec.swap_remove(pos).1),
            Self::Large(map) => map.remove(&id),
        }
    }

    #[cfg(test)]
    #[inline]
    fn len(&self) -> usize {
        match self {
            Self::Small(vec) => vec.len(),
            Self::Large(map) => map.len(),
        }
    }
}

/// Rarely-used race/suppression tables lazily allocated only when immediate
/// `Down`s, `demonitor` races, or `LinkedExit`/`unlink` suppression occur (`WL-P4`).
#[derive(Default)]
pub(crate) struct LifecycleRareState {
    /// Monitors on already-terminated targets whose immediate `Down` envelope
    /// is queued in this watcher's mailbox and not yet popped.
    pub(crate) pending_immediate_downs: LocalIdSet<MonitorId>,
    /// Monitors explicitly cancelled via `demonitor` AFTER the target already
    /// queued a `Down` envelope into this watcher's mailbox (CAF `disposable::dispose`
    /// parity: suppresses delivery when popped).
    pub(crate) suppressed_downs: LocalIdSet<MonitorId>,
    /// Count of queued `ControlSignal::LinkedExit` signals per peer still in
    /// this actor's control channel and not yet popped (`R2-BUG-05`).
    pub(crate) pending_linked_exits: HashMap<ActorAddr, usize>,
    /// Count of queued `ControlSignal::LinkedExit` signals per peer suppressed
    /// by `unlink` after enqueue (`R2-BUG-05`).
    pub(crate) suppressed_linked_exits: HashMap<ActorAddr, usize>,
}

/// Cold lifecycle attachment collections lazily heap-allocated on first
/// `monitor`, `link`, or `attach_on_terminate` call (`WL-P4`: compact ~96 B
/// inline footprint with zero upfront `RandomState` initialization).
pub(crate) struct LifecycleAttachments {
    pub(crate) on_terminate: TerminateStorage,
    /// Incoming watchers observing THIS actor (notified when we terminate).
    pub(crate) monitors: MonitorStorage,
    /// Outgoing monitors THIS actor installed on local targets (`MonitorId -> Weak(target)`),
    /// matching CAF `incoming_edges_` for O(1) `demonitor` and automatic exit cleanup.
    pub(crate) outgoing_monitors: Option<Box<LocalIdMap<MonitorId, LocalWeakHeader>>>,
    /// Outgoing monitors THIS actor installed on remote proxies (`MonitorId -> Weak(pcb)`),
    /// eliminating per-monitor `Arc<AtomicBool>` + boxed cancel closure allocations (`WL-P2`).
    #[cfg(feature = "remote")]
    pub(crate) outgoing_remote_monitors:
        Option<Box<LocalIdMap<MonitorId, Weak<ProxyControlBlock>>>>,
    /// Symmetric weak links (`peer_addr -> Weak(peer)`).
    /// Intentionally boxed behind `Option` so non-linked actors pay 8 B instead
    /// of 48 B + `RandomState::new()` inside `LifecycleAttachments`.
    #[allow(clippy::box_collection)]
    pub(crate) links: Option<Box<HashMap<ActorAddr, LocalWeakHeader>>>,
    /// Cold suppression / in-flight race counters allocated only when needed (`WL-P4`).
    pub(crate) rare: Option<Box<LifecycleRareState>>,
}

impl LifecycleAttachments {
    #[inline]
    const fn new() -> Self {
        Self {
            on_terminate: TerminateStorage::new(),
            monitors: MonitorStorage::new(),
            outgoing_monitors: None,
            #[cfg(feature = "remote")]
            outgoing_remote_monitors: None,
            links: None,
            rare: None,
        }
    }

    #[inline]
    fn outgoing_monitors_mut(&mut self) -> &mut LocalIdMap<MonitorId, LocalWeakHeader> {
        self.outgoing_monitors
            .get_or_insert_with(|| Box::new(LocalIdMap::default()))
    }

    #[cfg(feature = "remote")]
    #[inline]
    fn outgoing_remote_monitors_mut(
        &mut self,
    ) -> &mut LocalIdMap<MonitorId, Weak<ProxyControlBlock>> {
        self.outgoing_remote_monitors
            .get_or_insert_with(|| Box::new(LocalIdMap::default()))
    }

    #[inline]
    fn links_mut(&mut self) -> &mut HashMap<ActorAddr, LocalWeakHeader> {
        self.links.get_or_insert_with(|| Box::new(HashMap::new()))
    }

    #[inline]
    fn rare_mut(&mut self) -> &mut LifecycleRareState {
        self.rare
            .get_or_insert_with(|| Box::new(LifecycleRareState::default()))
    }
}

/// Compact lifecycle state stored inline in [`ControlBlockHeader::lifecycle_mu`].
pub(crate) struct LifecycleState {
    pub(crate) terminated_reason: Option<ExitReason>,
    pub(crate) attachments: Option<Box<LifecycleAttachments>>,
}

impl LifecycleState {
    #[inline]
    const fn new() -> Self {
        Self {
            terminated_reason: None,
            attachments: None,
        }
    }

    #[inline]
    fn attachments_mut(&mut self) -> &mut LifecycleAttachments {
        self.attachments
            .get_or_insert_with(|| Box::new(LifecycleAttachments::new()))
    }
}

#[repr(C)]
struct HotFields {
    refcount: RefCountCore,
    phase: AtomicU32,
    export_gen: AtomicU32,
}

#[repr(C)]
struct HotFieldsSlot(HotFields);

/// Type-erased header placed at offset 0 of every [`ActorControlBlock<P, A>`].
///
/// Cache-line layout (`#[repr(C, align(64))]`, `S3P-02`):
/// - Offset `0..64` (Cache Line 0): `refcount.state_and_refs` exclusively.
/// - Offset `64..192` (Cache Lines 1–2): `refcount.weak_count`, `phase`,
///   `export_gen`, immutable identity/vtable metadata, and cold lifecycle state
///   (reclaiming the former 40B `CachePadded` slack so total header size stays
///   identical with **+0 bytes** per actor).
#[repr(C, align(64))]
pub(crate) struct ControlBlockHeader {
    hot: HotFieldsSlot,
    pub(crate) addr: ActorAddr,
    pub(crate) protocol_id: ProtocolId,
    /// Concrete Rust [`TypeId`] of `P`, enabling sound zero-allocation typed
    /// upgrade directly from [`LocalWeakHeader`] inside `EndpointDirectory::find`.
    pub(crate) protocol_type_id: TypeId,
    pub(crate) vtable: &'static ControlBlockVTable,
    /// Non-owning weak back-reference to the owning [`ActorSystem`] (used by 3-arg `sync_request`
    /// and cold pre-shutdown stopped-actor fallback checks).
    pub(crate) system_weak: Option<Weak<ActorSystemInner>>,
    /// Lazily initialized zero-oneshot request table shared by `Context`,
    /// `BlockingCtx`, `poll_with_3way_dispatch`, and `EndpointDirectory`
    /// disconnect fail-fast (zero heap allocation for actors that never `.request()`).
    pub(crate) requester: OnceLock<Arc<LocalRequesterCell>>,
    /// Whether this endpoint drains its `responses` channel (`true` for Event
    /// and Blocking actors; `false` for `ActorCompanion` and `Probe` so
    /// unexpected/spoofed responses are dropped before enqueueing and can never
    /// livelock their idle park loop, `G17-BUG-03`).
    accepts_responses: std::sync::atomic::AtomicBool,
    pub(crate) lifecycle_mu: Mutex<LifecycleState>,
}

/// Protocol-typed prefix at offset 0 of [`ActorControlBlock<P, A>`].
///
/// Because `header` and `mailbox` precede `actor`, any [`LocalStrongRef<P>`]
/// holding `NonNull<ControlBlockHeader>` accesses `ActorMailbox<P>` directly at
/// an `A`-independent compile-time offset with zero vtable dispatch.
#[repr(C)]
pub(crate) struct ProtocolControlBlockPrefix<P: Protocol> {
    pub(crate) header: ControlBlockHeader,
    pub(crate) mailbox: ActorMailbox<P>,
}

/// Single-allocation merged control block + mailbox + host-exclusive actor state.
#[repr(C)]
pub(crate) struct ActorControlBlock<P: Protocol, A> {
    pub(crate) prefix: ProtocolControlBlockPrefix<P>,
    actor: UnsafeCell<MaybeUninit<A>>,
}

// SAFETY: Concurrent access is strictly partitioned:
// - `prefix.header` fields are atomic or mutex-protected.
// - `prefix.mailbox` is `Send + Sync`.
// - `actor` is accessed exclusively by the single owning `HostAnchor<P, A>`
//   (`Send + !Sync`) and dropped strictly before `weak_count` can reach `0`.
unsafe impl<P: Protocol, A: Send> Send for ActorControlBlock<P, A> {}
// SAFETY: Concurrent access is strictly partitioned (`prefix` is synchronized; `actor` is host-exclusive).
unsafe impl<P: Protocol, A: Send> Sync for ActorControlBlock<P, A> {}

impl ControlBlockHeader {
    #[inline]
    pub(crate) const fn addr(&self) -> ActorAddr {
        self.addr
    }

    /// Marks this control block as unable to consume response envelopes
    /// (used by [`crate::ActorCompanion`] and [`crate::test_util::Probe`],
    /// `G17-BUG-03`).
    #[inline]
    pub(crate) fn disable_responses(&self) {
        self.accepts_responses.store(false, Ordering::Release);
    }

    #[inline]
    pub(crate) fn accepts_responses(&self) -> bool {
        self.accepts_responses.load(Ordering::Acquire)
    }

    #[allow(dead_code)]
    #[inline]
    pub(crate) const fn protocol_id(&self) -> ProtocolId {
        self.protocol_id
    }

    #[allow(dead_code)]
    #[inline]
    pub(crate) fn export_generation(&self) -> ExportGeneration {
        ExportGeneration::new(self.hot.0.export_gen.load(Ordering::Acquire))
    }

    #[allow(dead_code)]
    #[inline]
    pub(crate) fn bump_export_generation(&self) -> ExportGeneration {
        let mut cur = self.hot.0.export_gen.load(Ordering::Acquire);
        loop {
            if cur == u32::MAX {
                return ExportGeneration::new(u32::MAX);
            }
            let next = cur + 1;
            match self.hot.0.export_gen.compare_exchange_weak(
                cur,
                next,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return ExportGeneration::new(next),
                Err(actual) => cur = actual,
            }
        }
    }

    #[allow(dead_code)]
    #[inline]
    pub(crate) fn phase(&self) -> ActorPhase {
        match self.hot.0.phase.load(Ordering::Acquire) {
            0 => ActorPhase::Initializing,
            1 => ActorPhase::Running,
            2 => ActorPhase::Exiting,
            _ => ActorPhase::Terminated,
        }
    }

    #[inline]
    pub(crate) fn set_phase(&self, phase: ActorPhase) {
        self.hot.0.phase.store(phase as u32, Ordering::Release);
    }

    #[inline]
    pub(crate) fn is_closed(&self) -> bool {
        self.hot.0.refcount.is_closed()
    }

    #[cold]
    #[inline(never)]
    fn is_system_shutting_down_via_weak(&self) -> bool {
        self.system_weak.as_ref().is_some_and(|weak| {
            weak.upgrade()
                .is_none_or(|inner| ActorSystem::from_inner(inner).is_shutting_down())
        })
    }

    #[cold]
    #[inline(never)]
    fn is_system_fully_shutdown_via_weak(&self) -> bool {
        self.system_weak.as_ref().is_some_and(|weak| {
            weak.upgrade()
                .is_none_or(|inner| ActorSystem::from_inner(inner).is_fully_shutdown())
        })
    }

    #[inline]
    pub(crate) fn is_system_shutting_down(&self) -> bool {
        self.hot.0.refcount.is_system_shutting_down() || self.is_system_shutting_down_via_weak()
    }

    /// Returns `true` only once the owning [`ActorSystem`] has reached
    /// `SYS_SHUTDOWN` (Phase B complete) or been dropped, allowing Phase A
    /// (`SYS_DRAINING`) in-flight request delegation/replies to finish (`R2-BUG-09`).
    #[inline]
    pub(crate) fn is_system_fully_shutdown(&self) -> bool {
        self.is_system_fully_shutdown_via_weak()
    }

    #[allow(dead_code)]
    #[inline]
    pub(crate) fn mark_system_shutting_down(&self) -> bool {
        self.hot.0.refcount.mark_system_shutting_down()
    }

    #[allow(dead_code)]
    #[inline]
    pub(crate) fn strong_ref_count(&self) -> usize {
        self.hot.0.refcount.strong_ref_count()
    }

    #[allow(dead_code)]
    #[inline]
    pub(crate) fn weak_ref_count(&self) -> usize {
        self.hot.0.refcount.weak_ref_count()
    }

    #[inline]
    pub(crate) fn mark_active(&self) -> bool {
        self.hot.0.refcount.mark_active()
    }

    #[inline]
    pub(crate) fn ensure_active_on_wake(&self) {
        self.hot.0.refcount.ensure_active_on_wake();
    }

    #[inline]
    pub(crate) fn mark_closed(&self) -> bool {
        self.hot.0.refcount.mark_closed()
    }

    /// Returns a reference to this actor's lazily initialized [`LocalRequesterCell`],
    /// if the actor has ever sent a request.
    #[inline]
    pub(crate) fn requester(&self) -> Option<&LocalRequesterCell> {
        self.requester.get().map(Arc::as_ref)
    }

    /// Clones this actor's [`Arc<LocalRequesterCell>`] if initialized.
    #[inline]
    pub(crate) fn requester_arc(&self) -> Option<Arc<LocalRequesterCell>> {
        self.requester.get().cloned()
    }

    /// Cancels all pending requests if a requester cell was ever initialized.
    #[inline]
    pub(crate) fn cancel_all_pending(&self) {
        if let Some(req) = self.requester.get() {
            req.cancel_all_pending();
        }
    }

    /// Attaches a one-shot termination callback (fires immediately outside lock
    /// and returns [`AttachmentId::NONE`] if the actor has already terminated).
    pub(crate) fn attach_on_terminate<F>(&self, callback: F) -> AttachmentId
    where
        F: FnOnce(&ExitReason) + Send + 'static,
    {
        let already_reason = {
            let mut guard = self
                .lifecycle_mu
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if let Some(ref reason) = guard.terminated_reason {
                Some(reason.clone())
            } else {
                let id = AttachmentId::next();
                guard
                    .attachments_mut()
                    .on_terminate
                    .insert(id, Box::new(callback));
                return id;
            }
        };
        if let Some(reason) = already_reason {
            callback(&reason);
        }
        AttachmentId::NONE
    }

    /// Revokes a previously attached termination callback by [`AttachmentId`],
    /// dropping the detached closure strictly outside `lifecycle_mu`.
    ///
    /// Returns `true` if the callback was still registered and removed.
    pub(crate) fn detach_on_terminate(&self, id: AttachmentId) -> bool {
        if id.is_none() {
            return false;
        }
        let removed = {
            let mut guard = self
                .lifecycle_mu
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            guard
                .attachments
                .as_mut()
                .and_then(|att| att.on_terminate.remove(id))
        };
        if let Some(cb) = removed {
            drop(cb);
            true
        } else {
            false
        }
    }

    /// Returns the number of live `on_terminate` callbacks currently attached
    /// (for zero-residue tests and diagnostics).
    #[cfg(test)]
    pub(crate) fn on_terminate_len(&self) -> usize {
        self.lifecycle_mu
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .attachments
            .as_ref()
            .map_or(0, |att| att.on_terminate.len())
    }

    #[cfg(test)]
    pub(crate) fn pending_linked_exit_count(&self) -> usize {
        self.lifecycle_mu
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .attachments
            .as_ref()
            .and_then(|att| att.rare.as_ref())
            .map_or(0, |r| r.pending_linked_exits.values().sum())
    }

    #[cfg(test)]
    pub(crate) fn suppressed_linked_exit_count(&self) -> usize {
        self.lifecycle_mu
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .attachments
            .as_ref()
            .and_then(|att| att.rare.as_ref())
            .map_or(0, |r| r.suppressed_linked_exits.values().sum())
    }

    /// Records the final `ExitReason`, removes stale outgoing monitor/link edges
    /// on peers, and fans out `Exit`, ordered `Down`, and `attach_on_terminate`
    /// notifications strictly outside `lifecycle_mu` to prevent re-entrancy deadlocks.
    pub(crate) fn notify_terminated(&self, reason: &ExitReason) {
        let attachments = {
            let mut guard = self
                .lifecycle_mu
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if guard.terminated_reason.is_some() {
                return;
            }
            guard.terminated_reason = Some(reason.clone());
            self.set_phase(ActorPhase::Terminated);
            guard.attachments.take()
        };

        let Some(att) = attachments else {
            return;
        };

        // 1. Remove our stale monitor entries from targets we were watching (CAF incoming_edges_).
        if let Some(outgoing) = att.outgoing_monitors {
            for (monitor_id, target) in *outgoing {
                target.remove_monitor_entry(monitor_id);
            }
        }
        #[cfg(feature = "remote")]
        if let Some(outgoing_remote) = att.outgoing_remote_monitors {
            for (monitor_id, weak_pcb) in *outgoing_remote {
                if let Some(pcb) = weak_pcb.upgrade()
                    && std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                        let _ = pcb.remove_monitor_entry(monitor_id);
                    }))
                    .is_err()
                {
                    log::error!(
                        "remote monitor cleanup panicked during exit of {}",
                        self.addr
                    );
                }
            }
        }

        // 2. Remove symmetric backlinks on linked peers and deliver `Exit` to each peer.
        if let Some(links) = att.links {
            for (_peer_addr, peer) in *links {
                peer.remove_link_entry(self.addr);
                peer.push_control(ControlSignal::LinkedExit(Exit {
                    source: self.addr,
                    reason: reason.clone(),
                }));
            }
        }

        // 3. Deliver ordered `Down` (via each watcher's mailbox termination barrier) to all watchers.
        let deliver_monitor = |monitor_id: MonitorId, priority: Priority, sink: MonitorSink| {
            let down = Down {
                source: self.addr,
                reason: reason.clone(),
                monitor_id,
            };
            match sink {
                MonitorSink::Actor(watcher) => {
                    watcher.push_ordered_down(down, priority);
                }
                MonitorSink::Callback(cb) => {
                    if std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                        cb(down, priority);
                    }))
                    .is_err()
                    {
                        log::error!(
                            "monitor Down callback panicked during exit of {}",
                            self.addr
                        );
                    }
                }
            }
        };
        match att.monitors {
            MonitorStorage::Small(entries) => {
                for entry in entries {
                    deliver_monitor(entry.monitor_id, entry.priority, entry.sink);
                }
            }
            MonitorStorage::Large(entries) => {
                for (monitor_id, (priority, sink)) in *entries {
                    deliver_monitor(monitor_id, priority, sink);
                }
            }
        }

        // 4. Fire lightweight one-shot termination callbacks (`Multicaster`, registries, etc.).
        let invoke_cb = |cb: TerminateCallback| {
            if std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| cb(reason))).is_err() {
                log::error!(
                    "on_terminate callback panicked during exit of {}",
                    self.addr
                );
            }
        };
        match att.on_terminate {
            TerminateStorage::Small(cbs) => {
                for (_id, cb) in cbs {
                    invoke_cb(cb);
                }
            }
            TerminateStorage::Large(cbs) => {
                for (_id, cb) in *cbs {
                    invoke_cb(cb);
                }
            }
        }
    }

    /// Removes outgoing monitor bookkeeping for a `monitor_id` whose `Down`
    /// notification is about to be delivered, releasing the weak reference to
    /// the terminated target strictly outside `lifecycle_mu`.
    ///
    /// Returns `true` if the `Down` notification should be delivered to the
    /// watcher, or `false` if this `monitor_id` was already cancelled via
    /// `demonitor` before the queued `Down` was popped (CAF `disposable::dispose`
    /// parity).
    pub(crate) fn clear_fired_monitor(&self, monitor_id: MonitorId) -> bool {
        #[cfg(feature = "remote")]
        let (maybe_target, maybe_remote_target, suppressed) = {
            let mut guard = self
                .lifecycle_mu
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if let Some(att) = guard.attachments.as_mut() {
                let suppressed = if let Some(rare) = att.rare.as_mut() {
                    rare.pending_immediate_downs.remove(&monitor_id);
                    rare.suppressed_downs.remove(&monitor_id)
                } else {
                    false
                };
                (
                    att.outgoing_monitors
                        .as_mut()
                        .and_then(|m| m.remove(&monitor_id)),
                    att.outgoing_remote_monitors
                        .as_mut()
                        .and_then(|m| m.remove(&monitor_id)),
                    suppressed,
                )
            } else {
                (None, None, false)
            }
        };
        #[cfg(not(feature = "remote"))]
        let (maybe_target, suppressed) = {
            let mut guard = self
                .lifecycle_mu
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if let Some(att) = guard.attachments.as_mut() {
                let suppressed = if let Some(rare) = att.rare.as_mut() {
                    rare.pending_immediate_downs.remove(&monitor_id);
                    rare.suppressed_downs.remove(&monitor_id)
                } else {
                    false
                };
                (
                    att.outgoing_monitors
                        .as_mut()
                        .and_then(|m| m.remove(&monitor_id)),
                    suppressed,
                )
            } else {
                (None, false)
            }
        };
        drop(maybe_target);
        #[cfg(feature = "remote")]
        drop(maybe_remote_target);
        !suppressed
    }

    /// Checks whether a popped `ControlSignal::LinkedExit` from `source` should
    /// be delivered (`true`) or suppressed because `unlink` already ran after the
    /// exit signal was queued (`false`).
    pub(crate) fn accept_linked_exit(&self, source: ActorAddr) -> bool {
        let mut guard = self
            .lifecycle_mu
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let Some(att) = guard.attachments.as_mut() else {
            return true;
        };
        let Some(rare) = att.rare.as_mut() else {
            return true;
        };
        if let std::collections::hash_map::Entry::Occupied(mut e) =
            rare.suppressed_linked_exits.entry(source)
        {
            if *e.get() > 1 {
                *e.get_mut() -= 1;
            } else {
                e.remove();
            }
            return false;
        }
        if let std::collections::hash_map::Entry::Occupied(mut e) =
            rare.pending_linked_exits.entry(source)
        {
            if *e.get() > 1 {
                *e.get_mut() -= 1;
            } else {
                e.remove();
            }
        }
        true
    }

    /// Marks any already-queued `ControlSignal::LinkedExit` signals from `source`
    /// as suppressed (used by remote `unlink` cleanup). Moves exact pending count
    /// into `suppressed_linked_exits` so neither future re-links nor repeated
    /// `link -> unlink` sequences can drift (`R2-BUG-05`).
    #[cfg(feature = "remote")]
    pub(crate) fn suppress_queued_linked_exit(&self, source: ActorAddr) {
        let mut guard = self
            .lifecycle_mu
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if guard.terminated_reason.is_none()
            && let Some(att) = guard.attachments.as_mut()
            && let Some(rare) = att.rare.as_mut()
            && let Some(pending_count) = rare.pending_linked_exits.remove(&source)
            && pending_count > 0
        {
            *rare.suppressed_linked_exits.entry(source).or_insert(0) += pending_count;
        }
    }

    /// Records a newly queued `ControlSignal::LinkedExit` from `source` so a
    /// subsequent `unlink` before the actor pops it can suppress it cleanly.
    #[cfg(feature = "remote")]
    pub(crate) fn record_queued_linked_exit(&self, source: ActorAddr) {
        let mut guard = self
            .lifecycle_mu
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if guard.terminated_reason.is_none() {
            let rare = guard.attachments_mut().rare_mut();
            *rare.pending_linked_exits.entry(source).or_insert(0) += 1;
        }
    }
}

// ── Type-Erased Safe Weak & Strong Keepalive Handles ─────────────────────────

/// Protocol-erased weak reference to a local [`ControlBlockHeader`].
///
/// Used by `Monitor`, address-ordered dual-lock `Link`, and `EndpointDirectory`
/// without requiring any `unsafe` outside this module.
pub(crate) struct LocalWeakHeader {
    ptr: NonNull<ControlBlockHeader>,
}

// SAFETY: `LocalWeakHeader` holds `weak_count >= 1` keeping the header live and
// only invokes thread-safe header/vtable operations.
unsafe impl Send for LocalWeakHeader {}
// SAFETY: `LocalWeakHeader` only invokes thread-safe atomic/mutex header operations.
unsafe impl Sync for LocalWeakHeader {}

impl LocalWeakHeader {
    #[inline]
    fn header(&self) -> &ControlBlockHeader {
        // SAFETY: Holding a weak ref keeps `ControlBlockHeader` allocated.
        unsafe { self.ptr.as_ref() }
    }

    #[inline]
    pub(crate) fn addr(&self) -> ActorAddr {
        self.header().addr()
    }

    /// Attempts a type-checked, zero-allocation upgrade directly to
    /// [`LocalStrongRef<P>`], validating both `P::PROTOCOL_ID` and the exact
    /// concrete Rust `TypeId::of::<P>()` stored in the immutable header.
    #[inline]
    pub(crate) fn try_upgrade_typed<P: Protocol>(&self) -> Option<LocalStrongRef<P>> {
        let header = self.header();
        if header.protocol_id != P::PROTOCOL_ID || header.protocol_type_id != TypeId::of::<P>() {
            return None;
        }
        if header.hot.0.refcount.try_upgrade_strong() {
            Some(LocalStrongRef {
                ptr: self.ptr,
                _protocol: PhantomData,
            })
        } else {
            None
        }
    }

    /// Returns this actor's lazily initialized [`LocalRequesterCell`], if any.
    #[inline]
    pub(crate) fn requester(&self) -> Option<&LocalRequesterCell> {
        self.header().requester()
    }

    /// Clones this actor's [`Arc<LocalRequesterCell>`] if initialized.
    #[inline]
    pub(crate) fn requester_arc(&self) -> Option<Arc<LocalRequesterCell>> {
        self.header().requester_arc()
    }

    /// Lazily initializes and returns this actor's [`LocalRequesterCell`],
    /// recording the actor in `EndpointDirectory::active_requesters` on first
    /// initialization (`P3`).
    #[inline]
    pub(crate) fn get_or_init_requester(&self, system: &ActorSystem) -> &LocalRequesterCell {
        let header = self.header();
        if let Some(existing) = header.requester.get() {
            return existing.as_ref();
        }
        let mut initialized = false;
        let arc = header.requester.get_or_init(|| {
            initialized = true;
            Arc::new(LocalRequesterCell::new(
                system.node_id(),
                system.config().max_user_pending_requests_per_endpoint,
                Arc::clone(system.pending_quota()),
            ))
        });
        if initialized {
            system.endpoint_dir().register_active_requester(
                header.addr.actor_id,
                self.clone(),
                Arc::clone(arc),
            );
        }
        arc.as_ref()
    }

    /// Raw control-block memory address used to enforce strict total lock order
    /// when acquiring two `lifecycle_mu` mutexes simultaneously in `link`/`unlink`.
    #[inline]
    pub(crate) fn ptr_addr(&self) -> usize {
        self.ptr.as_ptr() as usize
    }

    /// Pushes a preemptive `ControlSignal::Kill` into this actor without
    /// requiring a strong reference upgrade.
    #[inline]
    pub(crate) fn kill(&self) {
        let vtable = self.header().vtable;
        // SAFETY: `self.ptr` is live while `self` holds `weak_count >= 1`.
        unsafe { (vtable.kill)(self.ptr) };
    }

    /// Returns `true` if the owning `ActorSystem` has entered shutdown.
    #[inline]
    pub(crate) fn is_system_shutting_down(&self) -> bool {
        self.header().is_system_shutting_down()
    }

    /// Returns `true` only once the owning `ActorSystem` has reached `SYS_SHUTDOWN`.
    #[inline]
    pub(crate) fn is_system_fully_shutdown(&self) -> bool {
        self.header().is_system_fully_shutdown()
    }

    /// Marks `SYSTEM_SHUTDOWN_BIT = 1` on this actor's hot `RefCountCore`.
    #[inline]
    pub(crate) fn mark_system_shutting_down(&self) -> bool {
        let first = self.header().hot.0.refcount.mark_system_shutting_down();
        let vtable = self.header().vtable;
        // SAFETY: `self.ptr` originates from `ActorControlBlock<P, A>` and
        // has `weak_count >= 1` while `self` is alive.
        unsafe { (vtable.wake_space_waiters)(self.ptr) };
        first
    }

    /// Lazily resolves the owning `ActorSystem`'s [`crate::runtime::Clock`]
    /// (used only by cold `ResponsePromise::delegate_delayed` paths, avoiding
    /// per-request global `Arc` cloning on the hot `.request()` path).
    #[inline]
    pub(crate) fn system_clock(&self) -> Option<Arc<dyn crate::runtime::Clock>> {
        let weak = self.header().system_weak.as_ref()?;
        let inner = weak.upgrade()?;
        Some(Arc::clone(ActorSystem::from_inner(inner).clock()))
    }

    /// Pushes a control signal (e.g. `ControlSignal::LinkedExit`) into this actor.
    #[inline]
    pub(crate) fn push_control(&self, signal: ControlSignal) {
        let vtable = self.header().vtable;
        // SAFETY: `self.ptr` is live while `self` holds `weak_count >= 1`.
        unsafe { (vtable.push_control)(self.ptr, signal) };
    }

    /// Pushes an ordered `Down` termination-barrier envelope into this actor's
    /// business mailbox (`Normal` for `monitor`, `High` for `monitor_urgent`).
    #[inline]
    pub(crate) fn push_ordered_down(&self, down: Down, priority: Priority) {
        let vtable = self.header().vtable;
        // SAFETY: `self.ptr` is live while `self` holds `weak_count >= 1`.
        unsafe { (vtable.push_ordered_down)(self.ptr, down, priority) };
    }

    /// Returns `true` if this actor has closed its inbox (entered its exit
    /// sequence).
    #[inline]
    pub(crate) fn is_closed(&self) -> bool {
        self.header().is_closed()
    }

    /// Pushes a [`ResponseEnvelope`] into this actor's unbounded response channel
    /// if the actor has not yet closed its inbox.
    ///
    /// Returns `true` if enqueued, or `false` if the target already closed
    /// (allowing late responses to be dropped in O(1) without waking a dead actor).
    #[inline]
    pub(crate) fn push_response_if_open(&self, response: ResponseEnvelope) -> bool {
        let header = self.header();
        if header.is_closed() || !header.accepts_responses() {
            return false;
        }
        let vtable = header.vtable;
        // SAFETY: `self.ptr` is live while `self` holds `weak_count >= 1`, and
        // `ActorMailbox::push_response` is thread-safe and valid until `dealloc`.
        unsafe { (vtable.push_response)(self.ptr, response) };
        true
    }

    #[cfg(feature = "remote")]
    #[inline]
    pub(crate) fn push_linked_exit(&self, exit: Exit) {
        self.header().record_queued_linked_exit(exit.source);
        self.push_control(ControlSignal::LinkedExit(exit));
    }

    #[cfg(feature = "remote")]
    #[inline]
    pub(crate) fn suppress_queued_linked_exit(&self, source: ActorAddr) {
        self.header().suppress_queued_linked_exit(source);
    }

    /// Attaches a one-shot termination callback via a weak header (fires
    /// immediately outside lock and returns [`AttachmentId::NONE`] if the actor
    /// has already terminated).
    #[allow(dead_code)]
    #[inline]
    pub(crate) fn attach_on_terminate<F>(&self, callback: F) -> AttachmentId
    where
        F: FnOnce(&ExitReason) + Send + 'static,
    {
        self.header().attach_on_terminate(callback)
    }

    /// Revokes a previously attached termination callback by [`AttachmentId`].
    #[inline]
    pub(crate) fn detach_on_terminate(&self, id: AttachmentId) -> bool {
        self.header().detach_on_terminate(id)
    }

    /// Returns the number of live `on_terminate` callbacks currently attached.
    #[cfg(test)]
    #[inline]
    pub(crate) fn on_terminate_len(&self) -> usize {
        self.header().on_terminate_len()
    }

    /// Acquires a protocol-erased strong keepalive guard (e.g. for default strong
    /// sender retention on delayed messages).
    #[inline]
    pub(crate) fn acquire_host_strong_keepalive(&self) -> LocalStrongKeepalive {
        self.header().hot.0.refcount.inc_strong_from_host();
        LocalStrongKeepalive { ptr: self.ptr }
    }

    /// Fast lock-free check returning `true` once `notify_terminated` has
    /// committed `terminated_reason` and transitioned phase to `Terminated`.
    #[cfg(feature = "remote")]
    #[inline]
    pub(crate) fn is_terminated(&self) -> bool {
        self.header().phase() == ActorPhase::Terminated
    }

    /// Returns the actor's final [`ExitReason`] if it has already completed
    /// `notify_terminated`, or `None` while still live.
    #[cfg(feature = "remote")]
    #[inline]
    pub(crate) fn terminated_reason(&self) -> Option<ExitReason> {
        if !self.is_terminated() {
            return None;
        }
        self.header()
            .lifecycle_mu
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .terminated_reason
            .clone()
    }

    /// Removes a specific `MonitorId` entry from `self.monitors`, dropping the
    /// removed entry (and its `MonitorSink`) strictly outside `lifecycle_mu`
    /// (CAF #2169 deadlock immunity).
    ///
    /// Returns `true` if the monitor entry was still pending and removed before
    /// termination, or `false` if this target had already fired/drained it.
    pub(crate) fn remove_monitor_entry(&self, monitor_id: MonitorId) -> bool {
        let removed = {
            let mut guard = self
                .header()
                .lifecycle_mu
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            guard
                .attachments
                .as_mut()
                .and_then(|att| att.monitors.remove(monitor_id))
        };
        let found = removed.is_some();
        drop(removed);
        found
    }

    /// Removes a specific `peer_addr` backlink from `self.links` during peer
    /// termination, recording `pending_linked_exits` so a subsequent `unlink`
    /// can suppress the queued `ControlSignal::LinkedExit`.
    pub(crate) fn remove_link_entry(&self, peer_addr: ActorAddr) {
        let removed = {
            let mut guard = self
                .header()
                .lifecycle_mu
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let alive = guard.terminated_reason.is_none();
            guard.attachments.as_mut().and_then(|att| {
                let r = att
                    .links
                    .as_mut()
                    .and_then(|links| links.remove(&peer_addr));
                if r.is_some() && alive {
                    *att.rare_mut()
                        .pending_linked_exits
                        .entry(peer_addr)
                        .or_insert(0) += 1;
                }
                r
            })
        };
        drop(removed);
    }

    /// Installs a one-way `monitor` from `watcher` onto `target` (`self`).
    ///
    /// Pre-registers `(monitor_id, target_weak)` on `watcher` BEFORE inserting
    /// `MonitorEntry` on `target` so concurrent `clear_fired_monitor` on
    /// `watcher` can never race ahead and leave a stale weak target entry behind.
    /// If `target` has already terminated, immediately delivers `Down` to
    /// `watcher` outside all locks.
    pub(crate) fn install_monitor_from_actor(
        &self,
        watcher: &LocalWeakHeader,
        monitor_id: MonitorId,
        priority: Priority,
    ) {
        let target_addr = self.addr();

        // Step 1: Pre-register on watcher while verifying watcher is still alive.
        let watcher_alive = {
            let mut w_guard = watcher
                .header()
                .lifecycle_mu
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if w_guard.terminated_reason.is_some() {
                false
            } else {
                w_guard
                    .attachments_mut()
                    .outgoing_monitors_mut()
                    .insert(monitor_id, self.clone());
                true
            }
        };
        if !watcher_alive {
            return;
        }

        // Step 2: Register inline `MonitorSink::Actor` on target (zero closure
        // heap allocation, `WL-P3`) or observe target already terminated.
        let already_terminated = {
            let mut target_guard = self
                .header()
                .lifecycle_mu
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if let Some(ref reason) = target_guard.terminated_reason {
                Some(reason.clone())
            } else {
                target_guard
                    .attachments_mut()
                    .monitors
                    .insert(MonitorEntry {
                        monitor_id,
                        priority,
                        sink: MonitorSink::Actor(watcher.clone()),
                    });
                None
            }
        };

        if let Some(reason) = already_terminated {
            let (should_deliver, removed_target) = {
                let mut w_guard = watcher
                    .header()
                    .lifecycle_mu
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                let removed = w_guard.attachments.as_mut().and_then(|att| {
                    att.outgoing_monitors
                        .as_mut()
                        .and_then(|m| m.remove(&monitor_id))
                });
                if w_guard.terminated_reason.is_none() && removed.is_some() {
                    w_guard
                        .attachments_mut()
                        .rare_mut()
                        .pending_immediate_downs
                        .insert(monitor_id);
                    (true, removed)
                } else {
                    (false, removed)
                }
            };
            drop(removed_target);
            if should_deliver {
                watcher.push_ordered_down(
                    Down {
                        source: target_addr,
                        reason,
                        monitor_id,
                    },
                    priority,
                );
            }
            return;
        }

        // Step 3: Verify watcher neither terminated nor demonitored between
        // Step 1 and Step 2. (If target already terminated & watcher already
        // popped `Down` + cleared `outgoing_monitors`, `remove_monitor_entry`
        // is an idempotent no-op on the terminated target.)
        let still_registered = {
            let w_guard = watcher
                .header()
                .lifecycle_mu
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            w_guard.terminated_reason.is_none()
                && w_guard.attachments.as_ref().is_some_and(|att| {
                    att.outgoing_monitors
                        .as_ref()
                        .is_some_and(|m| m.contains_key(&monitor_id))
                })
        };
        if !still_registered {
            self.remove_monitor_entry(monitor_id);
        }
    }

    /// Installs a custom `monitor` callback (used by `AsyncClient` / `ScopedActor`
    /// in S16). Fires immediately outside lock if target already terminated.
    #[allow(dead_code)]
    pub(crate) fn install_monitor_callback(
        &self,
        monitor_id: MonitorId,
        priority: Priority,
        deliver_down: DownDeliveryFn,
    ) {
        let target_addr = self.addr();
        let already_terminated = {
            let mut guard = self
                .header()
                .lifecycle_mu
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if let Some(ref reason) = guard.terminated_reason {
                Some(reason.clone())
            } else {
                guard.attachments_mut().monitors.insert(MonitorEntry {
                    monitor_id,
                    priority,
                    sink: MonitorSink::Callback(deliver_down),
                });
                return;
            }
        };
        if let Some(reason) = already_terminated {
            deliver_down(
                Down {
                    source: target_addr,
                    reason,
                    monitor_id,
                },
                priority,
            );
        }
    }

    /// Registers a weak remote proxy handle for an outgoing monitor so
    /// `demonitor` and watcher exit automatically trigger `ProxyUnwatch`
    /// without allocating an `Arc<AtomicBool>` or boxed cancel closure (`WL-P2`).
    ///
    /// Returns `true` if registered while the watcher is still alive, or `false`
    /// if the watcher has already terminated (`V02-H15`).
    #[cfg(feature = "remote")]
    pub(crate) fn try_register_remote_monitor(
        &self,
        monitor_id: MonitorId,
        proxy: Weak<ProxyControlBlock>,
    ) -> bool {
        let mut guard = self
            .header()
            .lifecycle_mu
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if guard.terminated_reason.is_some() {
            drop(guard);
            drop(proxy);
            return false;
        }
        let replaced = guard
            .attachments_mut()
            .outgoing_remote_monitors_mut()
            .insert(monitor_id, proxy);
        drop(guard);
        drop(replaced);
        true
    }

    /// Returns `true` if `monitor_id` is still registered in
    /// `outgoing_remote_monitors` on a live watcher (Step 3 re-check for `WL-P2`).
    #[cfg(feature = "remote")]
    pub(crate) fn is_remote_monitor_registered(&self, monitor_id: MonitorId) -> bool {
        let guard = self
            .header()
            .lifecycle_mu
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.terminated_reason.is_none()
            && guard.attachments.as_ref().is_some_and(|att| {
                att.outgoing_remote_monitors
                    .as_ref()
                    .is_some_and(|m| m.contains_key(&monitor_id))
            })
    }

    /// Removes a previously registered remote proxy monitor handle without
    /// calling `remove_monitor_entry` on the proxy. Returns `true` if the
    /// entry was still present (i.e. neither `demonitor` nor watcher
    /// termination had claimed it yet), recording `pending_immediate_downs` so
    /// a subsequent `demonitor` suppresses the immediate `Down` queued by a
    /// closed remote proxy (`R2-BUG-05`).
    #[cfg(feature = "remote")]
    pub(crate) fn unregister_remote_monitor(&self, monitor_id: MonitorId) -> bool {
        let removed = {
            let mut guard = self
                .header()
                .lifecycle_mu
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let alive = guard.terminated_reason.is_none();
            guard.attachments.as_mut().and_then(|att| {
                let r = att
                    .outgoing_remote_monitors
                    .as_mut()
                    .and_then(|m| m.remove(&monitor_id));
                if r.is_some() && alive {
                    att.rare_mut().pending_immediate_downs.insert(monitor_id);
                }
                r
            })
        };
        let found = removed.is_some();
        drop(removed);
        found
    }

    /// Cancels a single `monitor` subscription owned by `self` (the watcher).
    pub(crate) fn demonitor_from_watcher(&self, monitor_id: MonitorId) {
        #[cfg(feature = "remote")]
        let (maybe_target, maybe_remote_target) = {
            let mut guard = self
                .header()
                .lifecycle_mu
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if let Some(att) = guard.attachments.as_mut() {
                if let Some(rare) = att.rare.as_mut()
                    && rare.pending_immediate_downs.remove(&monitor_id)
                {
                    rare.suppressed_downs.insert(monitor_id);
                }
                (
                    att.outgoing_monitors
                        .as_mut()
                        .and_then(|m| m.remove(&monitor_id)),
                    att.outgoing_remote_monitors
                        .as_mut()
                        .and_then(|m| m.remove(&monitor_id)),
                )
            } else {
                (None, None)
            }
        };
        #[cfg(not(feature = "remote"))]
        let maybe_target = {
            let mut guard = self
                .header()
                .lifecycle_mu
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if let Some(att) = guard.attachments.as_mut() {
                if let Some(rare) = att.rare.as_mut()
                    && rare.pending_immediate_downs.remove(&monitor_id)
                {
                    rare.suppressed_downs.insert(monitor_id);
                }
                att.outgoing_monitors
                    .as_mut()
                    .and_then(|m| m.remove(&monitor_id))
            } else {
                None
            }
        };
        if let Some(target) = maybe_target
            && !target.remove_monitor_entry(monitor_id)
        {
            // Target already terminated and pushed (or is pushing) `Down`
            // into our mailbox: suppress delivery when popped!
            let mut guard = self
                .header()
                .lifecycle_mu
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if guard.terminated_reason.is_none() {
                guard
                    .attachments_mut()
                    .rare_mut()
                    .suppressed_downs
                    .insert(monitor_id);
            }
        }
        #[cfg(feature = "remote")]
        if let Some(weak_pcb) = maybe_remote_target {
            let removed_before_close = weak_pcb
                .upgrade()
                .is_some_and(|pcb| pcb.remove_monitor_entry(monitor_id));
            if !removed_before_close {
                // Proxy already terminated and pushed (or is pushing) `Down` into
                // our mailbox: suppress delivery when popped. When `remove_monitor_entry`
                // returns `true`, the monitor was cleanly removed before closure
                // and no `Down` can ever arrive, avoiding unbounded `suppressed_downs`
                // growth on long-lived watchers (`R2-BUG-05`).
                let mut guard = self
                    .header()
                    .lifecycle_mu
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                if guard.terminated_reason.is_none() {
                    guard
                        .attachments_mut()
                        .rare_mut()
                        .suppressed_downs
                        .insert(monitor_id);
                }
            }
        }
    }

    /// Removes outgoing monitor bookkeeping for a `monitor_id` whose `Down`
    /// notification is about to be delivered, releasing the weak reference to
    /// the terminated target strictly outside `lifecycle_mu` without invoking
    /// any remote cancel callback (prevents `ActorControlBlock` leaks on
    /// long-lived watchers).
    #[allow(dead_code)]
    pub(crate) fn clear_fired_monitor(&self, monitor_id: MonitorId) -> bool {
        self.header().clear_fired_monitor(monitor_id)
    }

    /// Establishes a symmetric, idempotent bidirectional `link` between `a` and `b`
    /// using strict control-block address-ordered dual locking (matching CAF
    /// `joined_exclusive_critical_section`, completely immune to AB-BA deadlock).
    ///
    /// If one side has already terminated while the other is alive, immediately
    /// delivers `Exit` to the live side outside both locks.
    pub(crate) fn link_pair(a: &LocalWeakHeader, b: &LocalWeakHeader) {
        if a.ptr_addr() == b.ptr_addr() {
            return;
        }
        let (first, second) = if a.ptr_addr() < b.ptr_addr() {
            (a, b)
        } else {
            (b, a)
        };

        let immediate_exit: Option<(&LocalWeakHeader, Exit)> = {
            let mut g1 = first
                .header()
                .lifecycle_mu
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let mut g2 = second
                .header()
                .lifecycle_mu
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());

            match (&g1.terminated_reason, &g2.terminated_reason) {
                (Some(r1), None) => {
                    let rare2 = g2.attachments_mut().rare_mut();
                    *rare2.pending_linked_exits.entry(first.addr()).or_insert(0) += 1;
                    Some((
                        second,
                        Exit {
                            source: first.addr(),
                            reason: r1.clone(),
                        },
                    ))
                }
                (None, Some(r2)) => {
                    let rare1 = g1.attachments_mut().rare_mut();
                    *rare1.pending_linked_exits.entry(second.addr()).or_insert(0) += 1;
                    Some((
                        first,
                        Exit {
                            source: second.addr(),
                            reason: r2.clone(),
                        },
                    ))
                }
                (Some(_), Some(_)) => None,
                (None, None) => {
                    g1.attachments_mut()
                        .links_mut()
                        .entry(second.addr())
                        .or_insert_with(|| second.clone());
                    g2.attachments_mut()
                        .links_mut()
                        .entry(first.addr())
                        .or_insert_with(|| first.clone());
                    None
                }
            }
        };

        if let Some((recipient, exit)) = immediate_exit {
            recipient.push_control(ControlSignal::LinkedExit(exit));
        }
    }

    /// Symmetrically removes any active `link` between `a` and `b` using strict
    /// address-ordered dual locking. Leaves all `monitor` subscriptions untouched
    /// and suppresses any already-queued/in-flight `ControlSignal::LinkedExit`.
    pub(crate) fn unlink_pair(a: &LocalWeakHeader, b: &LocalWeakHeader) {
        if a.ptr_addr() == b.ptr_addr() {
            return;
        }
        let (first, second) = if a.ptr_addr() < b.ptr_addr() {
            (a, b)
        } else {
            (b, a)
        };
        let (r1, r2) = {
            let mut g1 = first
                .header()
                .lifecycle_mu
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let mut g2 = second
                .header()
                .lifecycle_mu
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let first_dead = g1.terminated_reason.is_some();
            let second_dead = g2.terminated_reason.is_some();
            let r1 = g1.attachments.as_mut().and_then(|att| {
                let removed = att
                    .links
                    .as_mut()
                    .and_then(|links| links.remove(&second.addr()));
                let queued_pending = att
                    .rare
                    .as_mut()
                    .and_then(|rare| rare.pending_linked_exits.remove(&second.addr()))
                    .unwrap_or(0);
                let pending = queued_pending + usize::from(removed.is_some() && second_dead);
                if !first_dead && pending > 0 {
                    *att.rare_mut()
                        .suppressed_linked_exits
                        .entry(second.addr())
                        .or_insert(0) += pending;
                }
                removed
            });
            let r2 = g2.attachments.as_mut().and_then(|att| {
                let removed = att
                    .links
                    .as_mut()
                    .and_then(|links| links.remove(&first.addr()));
                let queued_pending = att
                    .rare
                    .as_mut()
                    .and_then(|rare| rare.pending_linked_exits.remove(&first.addr()))
                    .unwrap_or(0);
                let pending = queued_pending + usize::from(removed.is_some() && first_dead);
                if !second_dead && pending > 0 {
                    *att.rare_mut()
                        .suppressed_linked_exits
                        .entry(first.addr())
                        .or_insert(0) += pending;
                }
                removed
            });
            (r1, r2)
        };
        drop(r1);
        drop(r2);
    }
}

impl Clone for LocalWeakHeader {
    #[inline]
    fn clone(&self) -> Self {
        self.header().hot.0.refcount.inc_weak();
        Self { ptr: self.ptr }
    }
}

impl Drop for LocalWeakHeader {
    #[inline]
    fn drop(&mut self) {
        // SAFETY: `self` owns one weak reference to `self.ptr`.
        unsafe { dec_weak_raw(self.ptr) };
    }
}

/// Protocol-erased strong keepalive guard (used by default strong sender
/// retention on delayed messages and in-flight pending requests).
#[derive(Debug)]
pub(crate) struct LocalStrongKeepalive {
    ptr: NonNull<ControlBlockHeader>,
}

// SAFETY: Same strong-reference ownership invariants as `LocalStrongRef<P>`.
unsafe impl Send for LocalStrongKeepalive {}
// SAFETY: `LocalStrongKeepalive` only invokes thread-safe atomic/mutex header operations.
unsafe impl Sync for LocalStrongKeepalive {}

impl Drop for LocalStrongKeepalive {
    #[inline]
    fn drop(&mut self) {
        // SAFETY: Holding a strong keepalive keeps `self.ptr` live via the collective weak ref.
        let header = unsafe { self.ptr.as_ref() };
        let vtable = header.vtable;
        match header.hot.0.refcount.dec_strong() {
            DecStrongOutcome::Normal => {}
            DecStrongOutcome::ReleaseWeak => {
                // SAFETY: `dec_strong` transferred the collective strong-group weak ref to us.
                unsafe { dec_weak_raw(self.ptr) };
            }
            DecStrongOutcome::TriggeredUnreachableAndReleaseWeak => {
                // SAFETY: `self.ptr` is still pinned by the collective weak ref until `dec_weak_raw`.
                unsafe {
                    (vtable.trigger_unreachable)(self.ptr);
                    dec_weak_raw(self.ptr);
                }
            }
        }
    }
}

// ── Safe RAII Handles Exposed to Upper Modules (Zero Unsafe Outside Here) ────

/// Safe RAII strong keepalive handle to a local `ActorControlBlock<P, A>`.
pub(crate) struct LocalStrongRef<P: Protocol> {
    ptr: NonNull<ControlBlockHeader>,
    _protocol: PhantomData<fn(P)>,
}

// SAFETY: `LocalStrongRef<P>` points to a live thread-safe `ControlBlockHeader`
// and never accesses `actor` (`UnsafeCell<MaybeUninit<A>>`).
unsafe impl<P: Protocol> Send for LocalStrongRef<P> {}
// SAFETY: `LocalStrongRef<P>` only accesses thread-safe header/mailbox fields.
unsafe impl<P: Protocol> Sync for LocalStrongRef<P> {}

impl<P: Protocol> LocalStrongRef<P> {
    #[inline]
    fn header(&self) -> &ControlBlockHeader {
        // SAFETY: Holding a strong ref guarantees the control block allocation is live
        // (and `weak_count >= 1` via the host anchor or our own reference).
        unsafe { self.ptr.as_ref() }
    }

    #[inline]
    pub(crate) fn addr(&self) -> ActorAddr {
        self.header().addr()
    }

    #[inline]
    pub(crate) fn is_closed(&self) -> bool {
        self.header().is_closed()
    }

    #[inline]
    pub(crate) fn downgrade(&self) -> LocalWeakRef<P> {
        self.header().hot.0.refcount.inc_weak();
        LocalWeakRef {
            ptr: self.ptr,
            _protocol: PhantomData,
        }
    }

    #[inline]
    pub(crate) fn weak_header(&self) -> LocalWeakHeader {
        self.header().hot.0.refcount.inc_weak();
        LocalWeakHeader { ptr: self.ptr }
    }

    #[inline]
    pub(crate) fn kill(&self) {
        let vtable = self.header().vtable;
        // SAFETY: `self.ptr` is live while `self` holds a strong ref.
        unsafe { (vtable.kill)(self.ptr) };
    }

    #[inline]
    pub(crate) fn push_envelope(
        &self,
        envelope: Envelope<P>,
    ) -> Result<PushOutcome, (SendError, Envelope<P>)> {
        self.push_envelope_with_metric(envelope, true)
    }

    /// Synchronous enqueue attempt that suppresses the `raf_mailbox_full_total`
    /// counter on `SendError::MailboxFull`, used as the fast path of async
    /// backpressured sends (`Recipient::send_async`, `pipe_to_self` abort
    /// fallback) so a wait-and-succeed send never false-counts a drop (`ACT-B7`).
    #[inline]
    pub(crate) fn push_envelope_no_metric(
        &self,
        envelope: Envelope<P>,
    ) -> Result<PushOutcome, (SendError, Envelope<P>)> {
        self.push_envelope_with_metric(envelope, false)
    }

    #[inline]
    fn push_envelope_with_metric(
        &self,
        envelope: Envelope<P>,
        record_full_metric: bool,
    ) -> Result<PushOutcome, (SendError, Envelope<P>)> {
        // SAFETY: `self.ptr` was constructed from `ActorControlBlock<P, A>` whose
        // `#[repr(C)]` offset-0 prefix is `ProtocolControlBlockPrefix<P>`, and
        // `self` holds a strong ref preventing `Unreachable` during enqueue.
        let prefix = unsafe { self.ptr.cast::<ProtocolControlBlockPrefix<P>>().as_ref() };

        if let Some(err) = prefix.header.hot.0.refcount.push_reject_reason() {
            if err == SendError::ActorStopped && prefix.header.is_system_shutting_down_via_weak() {
                return Err((SendError::SystemShutdown, envelope));
            }
            return Err((err, envelope));
        }
        if let Err((err, env)) = prefix
            .mailbox
            .push_envelope_for_control_block(envelope, record_full_metric)
        {
            if err == SendError::ActorStopped && prefix.header.is_system_shutting_down() {
                return Err((SendError::SystemShutdown, env));
            }
            return Err((err, env));
        }
        if prefix.header.mark_active() {
            prefix.mailbox.wake_slot().wake();
            return Ok(PushOutcome::WokeIdle);
        }
        Ok(PushOutcome::Enqueued)
    }

    /// Explicit asynchronous backpressured send for bounded local mailboxes.
    ///
    /// Fast path: attempts one synchronous lock-free `push_envelope_no_metric`;
    /// only when `SendError::MailboxFull` is observed does it register on the
    /// mailbox's lazy `SpaceWaiterSlot` and await capacity release,
    /// close/shutdown, or optional `timeout`.
    pub(crate) async fn send_envelope_async(
        &self,
        envelope: Envelope<P>,
        system: Option<&ActorSystem>,
        timeout: Option<std::time::Duration>,
    ) -> Result<(), SendError> {
        if system.is_some_and(ActorSystem::is_fully_shutdown) {
            return Err(SendError::SystemShutdown);
        }
        let returned_env = match self.push_envelope_with_metric(envelope, false) {
            Ok(_) => return Ok(()),
            Err((SendError::MailboxFull, env)) => env,
            Err((err, _)) => return Err(err),
        };
        self.send_envelope_async_after_full(returned_env, system, timeout)
            .await
    }

    /// Slow-path half of [`Self::send_envelope_async`] for callers that already
    /// observed `SendError::MailboxFull` from [`Self::push_envelope_no_metric`]
    /// (`ACT-B7`), avoiding a redundant second synchronous push attempt.
    pub(crate) async fn send_envelope_async_after_full(
        &self,
        returned_env: Envelope<P>,
        system: Option<&ActorSystem>,
        timeout: Option<std::time::Duration>,
    ) -> Result<(), SendError> {
        if system.is_some_and(ActorSystem::is_fully_shutdown) {
            return Err(SendError::SystemShutdown);
        }
        if timeout == Some(std::time::Duration::ZERO) {
            crate::telemetry::record_mailbox_full(P::WIRE_NAME);
            return Err(SendError::MailboxFull);
        }

        // Resolve a Clock for `send_timeout` (preferring caller's ActorSystem,
        // falling back to target's owning ActorSystem for `anon_mail`).
        let fallback_sys = if system.is_none() && timeout.is_some() {
            self.owner_system()
        } else {
            None
        };
        let eff_sys = system.or(fallback_sys.as_ref());
        // `R4-PERF-01`: Pass `Some(clock)` ONLY when running under a custom virtual
        // clock (`MockClock`), unlocking the zero-allocation stack `sleep_until`
        // fast path on production wall-clock systems.
        let clock = eff_sys
            .filter(|s| s.uses_custom_clock())
            .map(ActorSystem::clock);

        // SAFETY: `self.ptr` originates from `ActorControlBlock<P, A>` and `&self`
        // holds a strong ref keeping the control block alive across all `.await`s.
        let prefix = unsafe { self.ptr.cast::<ProtocolControlBlockPrefix<P>>().as_ref() };
        let mut pending = Some(returned_env);
        let res = prefix
            .mailbox
            .space_waiter_slot()
            .wait_and_retry_async(
                &mut pending,
                SendError::MailboxFull,
                timeout,
                clock,
                |env| {
                    if eff_sys.is_some_and(ActorSystem::is_fully_shutdown) {
                        return Err((SendError::SystemShutdown, env));
                    }
                    self.push_envelope_with_metric(env, false).map(|_| ())
                },
            )
            .await;
        if res == Err(SendError::MailboxFull) {
            crate::telemetry::record_mailbox_full(P::WIRE_NAME);
        }
        res
    }

    /// Explicit blocking backpressured send for bounded local mailboxes
    /// (`BlockingMailBuilder::send_blocking_timeout`), supporting both
    /// real-time clocks and deterministic `MockClock`.
    pub(crate) fn send_envelope_blocking_timeout(
        &self,
        envelope: Envelope<P>,
        system: &ActorSystem,
        timeout: std::time::Duration,
    ) -> Result<(), SendError> {
        if system.is_fully_shutdown() {
            return Err(SendError::SystemShutdown);
        }
        let returned_env = match self.push_envelope_with_metric(envelope, false) {
            Ok(_) => return Ok(()),
            Err((SendError::MailboxFull, env)) => env,
            Err((err, _)) => return Err(err),
        };
        if timeout.is_zero() {
            crate::telemetry::record_mailbox_full(P::WIRE_NAME);
            return Err(SendError::MailboxFull);
        }

        let clock = system.clock();
        let uses_custom_clock = system.uses_custom_clock();
        // SAFETY: `self.ptr` originates from `ActorControlBlock<P, A>` and `&self`
        // holds a strong ref keeping the control block alive for the call duration.
        let prefix = unsafe { self.ptr.cast::<ProtocolControlBlockPrefix<P>>().as_ref() };
        let mut pending = Some(returned_env);
        let res = prefix.mailbox.space_waiter_slot().wait_and_retry_blocking(
            &mut pending,
            SendError::MailboxFull,
            timeout,
            clock,
            uses_custom_clock,
            |env| {
                if system.is_fully_shutdown() {
                    return Err((SendError::SystemShutdown, env));
                }
                self.push_envelope_with_metric(env, false).map(|_| ())
            },
        );
        if res == Err(SendError::MailboxFull) {
            crate::telemetry::record_mailbox_full(P::WIRE_NAME);
        }
        res
    }

    /// Enqueues a system-internal envelope (such as `run_delayed` action or
    /// ordered `Down` barrier) that bypasses the `Draining` rejection of new
    /// user sends while still respecting a closed mailbox.
    #[inline]
    pub(crate) fn push_system_envelope(
        &self,
        envelope: Envelope<P>,
    ) -> Result<PushOutcome, (SendError, Envelope<P>)> {
        // SAFETY: Same layout and lifetime invariants as `push_envelope`.
        let prefix = unsafe { self.ptr.cast::<ProtocolControlBlockPrefix<P>>().as_ref() };

        if prefix.header.is_closed() {
            return Err((SendError::ActorStopped, envelope));
        }
        prefix.mailbox.push_system_for_control_block(envelope)?;
        if prefix.header.mark_active() {
            prefix.mailbox.wake_slot().wake();
            return Ok(PushOutcome::WokeIdle);
        }
        Ok(PushOutcome::Enqueued)
    }

    #[allow(dead_code)]
    #[inline]
    pub(crate) fn push_control(&self, signal: ControlSignal) {
        let vtable = self.header().vtable;
        // SAFETY: `self.ptr` is live while `self` holds a strong ref.
        unsafe { (vtable.push_control)(self.ptr, signal) };
    }

    #[allow(dead_code)]
    #[inline]
    pub(crate) fn push_response(&self, response: ResponseEnvelope) {
        let vtable = self.header().vtable;
        // SAFETY: `self.ptr` is live while `self` holds a strong ref.
        unsafe { (vtable.push_response)(self.ptr, response) };
    }

    #[allow(dead_code)]
    pub(crate) fn attach_on_terminate<F>(&self, callback: F) -> AttachmentId
    where
        F: FnOnce(&ExitReason) + Send + 'static,
    {
        self.header().attach_on_terminate(callback)
    }

    #[inline]
    pub(crate) fn detach_on_terminate(&self, id: AttachmentId) -> bool {
        self.header().detach_on_terminate(id)
    }

    #[allow(dead_code)]
    #[inline]
    pub(crate) fn header_ptr_addr(&self) -> usize {
        self.ptr.as_ptr() as usize
    }

    /// Upgrades the non-owning back-reference to the owning [`ActorSystem`], if still live.
    #[inline]
    pub(crate) fn owner_system(&self) -> Option<ActorSystem> {
        self.header()
            .system_weak
            .as_ref()
            .and_then(Weak::upgrade)
            .map(ActorSystem::from_inner)
    }

    /// Creates a zero-allocation protocol-erased strong handle sharing this
    /// actor's inline `ActorControlBlock` reference count (used by `Recipient<M>`
    /// and `RequestRecipient<Req, Reply>`).
    #[inline]
    pub(crate) fn to_erased(&self) -> LocalStrongErased {
        self.header().hot.0.refcount.inc_strong();
        LocalStrongErased { ptr: self.ptr }
    }
}

/// Drops one strong reference on a live `ControlBlockHeader`, running the exact
/// `1 -> 0` `Unreachable` and weak-release transition.
///
/// # Safety
/// Caller transfers ownership of one strong reference to `ptr`.
#[inline]
unsafe fn drop_local_strong_ptr(ptr: NonNull<ControlBlockHeader>) {
    // SAFETY: Caller owns one live strong ref keeping `ptr` valid.
    let header = unsafe { ptr.as_ref() };
    let vtable = header.vtable;
    match header.hot.0.refcount.dec_strong() {
        DecStrongOutcome::Normal => {}
        DecStrongOutcome::ReleaseWeak => {
            // SAFETY: `refs` transitioned `1 -> 0`; release the collective strong-group weak ref.
            unsafe { dec_weak_raw(ptr) };
        }
        DecStrongOutcome::TriggeredUnreachableAndReleaseWeak => {
            // SAFETY: The collective strong-group weak ref keeps `ptr` pinned
            // throughout `trigger_unreachable`, then we release it via `dec_weak_raw`.
            unsafe {
                (vtable.trigger_unreachable)(ptr);
                dec_weak_raw(ptr);
            }
        }
    }
}

impl<P: Protocol> Clone for LocalStrongRef<P> {
    #[inline]
    fn clone(&self) -> Self {
        self.header().hot.0.refcount.inc_strong();
        Self {
            ptr: self.ptr,
            _protocol: PhantomData,
        }
    }
}

impl<P: Protocol> Drop for LocalStrongRef<P> {
    #[inline]
    fn drop(&mut self) {
        // SAFETY: `self` owns one strong reference to `self.ptr`.
        unsafe { drop_local_strong_ptr(self.ptr) };
    }
}

/// Zero-allocation protocol-erased strong handle sharing an existing
/// `ActorControlBlock`'s inline strong/weak reference counts (`8 bytes`).
pub(crate) struct LocalStrongErased {
    ptr: NonNull<ControlBlockHeader>,
}

// SAFETY: `LocalStrongErased` holds a strong ref keeping `ControlBlockHeader`
// and `ActorMailbox<P>` live and never accesses the host-exclusive `actor` cell.
unsafe impl Send for LocalStrongErased {}
// SAFETY: Same thread-safety invariant as `LocalStrongRef<P>`.
unsafe impl Sync for LocalStrongErased {}

impl LocalStrongErased {
    #[inline]
    fn header(&self) -> &ControlBlockHeader {
        // SAFETY: Holding a strong ref guarantees the control block is live.
        unsafe { self.ptr.as_ref() }
    }

    #[inline]
    pub(crate) fn addr(&self) -> ActorAddr {
        self.header().addr()
    }

    #[inline]
    pub(crate) fn downgrade(&self) -> LocalWeakErased {
        self.header().hot.0.refcount.inc_weak();
        LocalWeakErased { ptr: self.ptr }
    }

    #[inline]
    pub(crate) fn owner_system(&self) -> Option<ActorSystem> {
        self.header()
            .system_weak
            .as_ref()
            .and_then(Weak::upgrade)
            .map(ActorSystem::from_inner)
    }

    /// Borrows this erased strong handle as a typed `ManuallyDrop<LocalStrongRef<P>>`
    /// with zero atomic reference count traffic.
    ///
    /// # Safety
    /// `P` MUST be the exact [`Protocol`] of the `ActorControlBlock<P, A>` that
    /// produced this [`LocalStrongErased`].
    #[inline]
    pub(crate) unsafe fn borrow_typed<P: Protocol>(&self) -> ManuallyDrop<LocalStrongRef<P>> {
        debug_assert_eq!(self.header().protocol_id(), P::PROTOCOL_ID);
        ManuallyDrop::new(LocalStrongRef {
            ptr: self.ptr,
            _protocol: PhantomData,
        })
    }

    /// Clones this erased strong handle into an owned [`LocalStrongRef<P>`].
    ///
    /// # Safety
    /// `P` MUST be the exact [`Protocol`] of the `ActorControlBlock<P, A>` that
    /// produced this [`LocalStrongErased`].
    #[inline]
    pub(crate) unsafe fn clone_typed<P: Protocol>(&self) -> LocalStrongRef<P> {
        debug_assert_eq!(self.header().protocol_id(), P::PROTOCOL_ID);
        self.header().hot.0.refcount.inc_strong();
        LocalStrongRef {
            ptr: self.ptr,
            _protocol: PhantomData,
        }
    }
}

impl Clone for LocalStrongErased {
    #[inline]
    fn clone(&self) -> Self {
        self.header().hot.0.refcount.inc_strong();
        Self { ptr: self.ptr }
    }
}

impl Drop for LocalStrongErased {
    #[inline]
    fn drop(&mut self) {
        // SAFETY: `self` owns one strong reference to `self.ptr`.
        unsafe { drop_local_strong_ptr(self.ptr) };
    }
}

/// Zero-allocation protocol-erased weak handle sharing an existing
/// `ActorControlBlock`'s inline weak count (`8 bytes`).
pub(crate) struct LocalWeakErased {
    ptr: NonNull<ControlBlockHeader>,
}

// SAFETY: `LocalWeakErased` holds a weak ref keeping `ControlBlockHeader` live
// and only performs thread-safe atomic header operations.
unsafe impl Send for LocalWeakErased {}
// SAFETY: Same thread-safety invariant as `LocalWeakRef<P>`.
unsafe impl Sync for LocalWeakErased {}

impl LocalWeakErased {
    #[inline]
    fn header(&self) -> &ControlBlockHeader {
        // SAFETY: Holding a weak ref guarantees `weak_count >= 1`.
        unsafe { self.ptr.as_ref() }
    }

    #[inline]
    pub(crate) fn addr(&self) -> ActorAddr {
        self.header().addr()
    }

    #[allow(dead_code)]
    #[inline]
    pub(crate) fn weak_header(&self) -> LocalWeakHeader {
        self.header().hot.0.refcount.inc_weak();
        LocalWeakHeader { ptr: self.ptr }
    }

    #[inline]
    pub(crate) fn upgrade(&self) -> Option<LocalStrongErased> {
        if self.header().hot.0.refcount.try_upgrade_strong() {
            Some(LocalStrongErased { ptr: self.ptr })
        } else {
            None
        }
    }
}

impl Clone for LocalWeakErased {
    #[inline]
    fn clone(&self) -> Self {
        self.header().hot.0.refcount.inc_weak();
        Self { ptr: self.ptr }
    }
}

impl Drop for LocalWeakErased {
    #[inline]
    fn drop(&mut self) {
        // SAFETY: `self` owns one weak reference to `self.ptr`.
        unsafe { dec_weak_raw(self.ptr) };
    }
}

/// Safe RAII weak handle to a local `ActorControlBlock<P, A>`.
pub(crate) struct LocalWeakRef<P: Protocol> {
    ptr: NonNull<ControlBlockHeader>,
    _protocol: PhantomData<fn(P)>,
}

// SAFETY: `LocalWeakRef<P>` holds a weak count keeping the control block header
// allocation live and only invokes thread-safe header operations.
unsafe impl<P: Protocol> Send for LocalWeakRef<P> {}
// SAFETY: `LocalWeakRef<P>` only invokes thread-safe atomic/mutex header operations.
unsafe impl<P: Protocol> Sync for LocalWeakRef<P> {}

impl<P: Protocol> LocalWeakRef<P> {
    #[inline]
    fn header(&self) -> &ControlBlockHeader {
        // SAFETY: Holding a weak ref guarantees `weak_count >= 1`, keeping the allocation live.
        unsafe { self.ptr.as_ref() }
    }

    #[inline]
    pub(crate) fn addr(&self) -> ActorAddr {
        self.header().addr()
    }

    #[inline]
    pub(crate) fn upgrade(&self) -> Option<LocalStrongRef<P>> {
        if self.header().hot.0.refcount.try_upgrade_strong() {
            Some(LocalStrongRef {
                ptr: self.ptr,
                _protocol: PhantomData,
            })
        } else {
            None
        }
    }

    /// Creates a `LocalStrongRef<P>` from the owning actor's `Context::self_ref()`.
    ///
    /// Unlike [`Self::upgrade`], this succeeds even inside `on_exit` (after
    /// `CLOSED_BIT` is set) without clearing `CLOSED_BIT` or resurrecting
    /// `WeakActorRef::upgrade()`.
    #[inline]
    pub(crate) fn self_ref_from_host(&self) -> LocalStrongRef<P> {
        self.header().hot.0.refcount.inc_strong_from_host();
        LocalStrongRef {
            ptr: self.ptr,
            _protocol: PhantomData,
        }
    }

    #[inline]
    pub(crate) fn weak_header(&self) -> LocalWeakHeader {
        self.header().hot.0.refcount.inc_weak();
        LocalWeakHeader { ptr: self.ptr }
    }

    #[inline]
    pub(crate) fn to_erased(&self) -> LocalWeakErased {
        self.header().hot.0.refcount.inc_weak();
        LocalWeakErased { ptr: self.ptr }
    }

    #[allow(dead_code)]
    pub(crate) fn attach_on_terminate<F>(&self, callback: F) -> AttachmentId
    where
        F: FnOnce(&ExitReason) + Send + 'static,
    {
        self.header().attach_on_terminate(callback)
    }

    #[allow(dead_code)]
    #[inline]
    pub(crate) fn detach_on_terminate(&self, id: AttachmentId) -> bool {
        self.header().detach_on_terminate(id)
    }

    #[allow(dead_code)]
    #[inline]
    pub(crate) fn push_response(&self, response: ResponseEnvelope) {
        let vtable = self.header().vtable;
        // SAFETY: `self.ptr` is live while `self` holds `weak_count >= 1`.
        unsafe { (vtable.push_response)(self.ptr, response) };
    }
}

impl<P: Protocol> Clone for LocalWeakRef<P> {
    #[inline]
    fn clone(&self) -> Self {
        self.header().hot.0.refcount.inc_weak();
        Self {
            ptr: self.ptr,
            _protocol: PhantomData,
        }
    }
}

impl<P: Protocol> Drop for LocalWeakRef<P> {
    #[inline]
    fn drop(&mut self) {
        // SAFETY: `self` owns one weak reference to `self.ptr`.
        unsafe { dec_weak_raw(self.ptr) };
    }
}

// ── Host-Exclusive Anchor Handle ─────────────────────────────────────────────

/// Exclusive host-side handle owned by a single Tokio `ActorTask` or dedicated
/// `BlockingActor` OS thread.
pub(crate) struct HostAnchor<P: Protocol, A: Send + 'static> {
    ptr: NonNull<ActorControlBlock<P, A>>,
    actor_live: bool,
    _not_sync: PhantomData<UnsafeCell<()>>,
}

// SAFETY: `HostAnchor<P, A>` uniquely owns the host side of `ActorControlBlock<P, A>`
// and `A: Send`.
unsafe impl<P: Protocol, A: Send + 'static> Send for HostAnchor<P, A> {}

impl<P: Protocol, A: Send + 'static> HostAnchor<P, A> {
    /// Allocates a single merged [`ActorControlBlock<P, A>`] on the heap and
    /// returns `(initial_local_strong_ref, HostAnchor)`.
    pub(crate) fn allocate(
        addr: ActorAddr,
        capacity: Option<usize>,
        wake: WakeSlot,
        actor: A,
    ) -> (LocalStrongRef<P>, Self) {
        Self::allocate_internal(
            addr,
            capacity,
            P::MAILBOX_POLICY,
            wake,
            MaybeUninit::new(actor),
            true,
            None,
        )
    }

    #[cfg(test)]
    pub(crate) fn allocate_uninit(
        addr: ActorAddr,
        capacity: Option<usize>,
        wake: WakeSlot,
    ) -> (LocalStrongRef<P>, Self) {
        Self::allocate_internal(
            addr,
            capacity,
            P::MAILBOX_POLICY,
            wake,
            MaybeUninit::uninit(),
            false,
            None,
        )
    }

    /// Allocates a merged [`ActorControlBlock<P, A>`] bound to `system` (linking
    /// the weak `ActorSystem` back-reference) using `P::MAILBOX_POLICY`.
    pub(crate) fn allocate_for_system(
        addr: ActorAddr,
        capacity: Option<usize>,
        wake: WakeSlot,
        actor: A,
        system: &ActorSystem,
    ) -> (LocalStrongRef<P>, Self) {
        Self::allocate_for_system_with_policy(
            addr,
            capacity,
            P::MAILBOX_POLICY,
            wake,
            actor,
            system,
        )
    }

    /// Allocates a merged [`ActorControlBlock<P, A>`] bound to `system` with
    /// an explicit [`crate::config::MailboxPolicy`].
    pub(crate) fn allocate_for_system_with_policy(
        addr: ActorAddr,
        capacity: Option<usize>,
        policy: crate::config::MailboxPolicy,
        wake: WakeSlot,
        actor: A,
        system: &ActorSystem,
    ) -> (LocalStrongRef<P>, Self) {
        Self::allocate_internal(
            addr,
            capacity,
            policy,
            wake,
            MaybeUninit::new(actor),
            true,
            Some(system.downgrade_inner()),
        )
    }

    /// Allocates a merged [`ActorControlBlock<P, A>`] with an uninitialized
    /// inline `MaybeUninit<A>` slot for two-phase async construction
    /// (`spawn_with` / `spawn_ready_with`), maintaining the exact single heap
    /// allocation invariant without wrapping `A` in `Option`.
    pub(crate) fn allocate_uninit_for_system_with_policy(
        addr: ActorAddr,
        capacity: Option<usize>,
        policy: crate::config::MailboxPolicy,
        wake: WakeSlot,
        system: &ActorSystem,
    ) -> (LocalStrongRef<P>, Self) {
        Self::allocate_internal(
            addr,
            capacity,
            policy,
            wake,
            MaybeUninit::uninit(),
            false,
            Some(system.downgrade_inner()),
        )
    }

    fn allocate_internal(
        addr: ActorAddr,
        capacity: Option<usize>,
        policy: crate::config::MailboxPolicy,
        wake: WakeSlot,
        actor: MaybeUninit<A>,
        actor_live: bool,
        system_weak: Option<Weak<ActorSystemInner>>,
    ) -> (LocalStrongRef<P>, Self) {
        let vtable = vtable_for::<P, A>();
        let block = Box::new(ActorControlBlock::<P, A> {
            prefix: ProtocolControlBlockPrefix {
                header: ControlBlockHeader {
                    hot: HotFieldsSlot(HotFields {
                        refcount: RefCountCore::new(),
                        phase: AtomicU32::new(ActorPhase::Initializing as u32),
                        export_gen: AtomicU32::new(ExportGeneration::INITIAL.as_u32()),
                    }),
                    addr,
                    protocol_id: P::PROTOCOL_ID,
                    protocol_type_id: TypeId::of::<P>(),
                    vtable,
                    system_weak,
                    requester: OnceLock::new(),
                    accepts_responses: std::sync::atomic::AtomicBool::new(true),
                    lifecycle_mu: Mutex::new(LifecycleState::new()),
                },
                mailbox: ActorMailbox::with_policy(addr, capacity, policy, wake),
            },
            actor: UnsafeCell::new(actor),
        });

        let raw = Box::into_raw(block);
        // SAFETY: `Box::into_raw` is guaranteed non-null.
        let block_ptr = unsafe { NonNull::new_unchecked(raw) };
        // SAFETY: `#[repr(C)]` places `prefix.header` at offset 0 of `ActorControlBlock<P, A>`.
        let header_ptr = block_ptr.cast::<ControlBlockHeader>();

        let strong = LocalStrongRef {
            ptr: header_ptr,
            _protocol: PhantomData,
        };
        let anchor = Self {
            ptr: block_ptr,
            actor_live,
            _not_sync: PhantomData,
        };
        (strong, anchor)
    }

    #[inline]
    pub(crate) fn header_ptr(&self) -> NonNull<ControlBlockHeader> {
        self.ptr.cast::<ControlBlockHeader>()
    }

    #[inline]
    pub(crate) fn header(&self) -> &ControlBlockHeader {
        // SAFETY: `HostAnchor` holds `weak_count >= 1`, keeping the allocation live.
        unsafe { &self.ptr.as_ref().prefix.header }
    }

    #[inline]
    pub(crate) fn mailbox(&self) -> &ActorMailbox<P> {
        // SAFETY: `HostAnchor` holds `weak_count >= 1`, keeping the allocation live.
        unsafe { &self.ptr.as_ref().prefix.mailbox }
    }

    /// Creates a `LocalWeakRef<P>` pointing to this actor (e.g., for `ctx.self_weak()`).
    #[allow(dead_code)]
    #[inline]
    pub(crate) fn weak_ref(&self) -> LocalWeakRef<P> {
        self.header().hot.0.refcount.inc_weak();
        LocalWeakRef {
            ptr: self.header_ptr(),
            _protocol: PhantomData,
        }
    }

    /// Creates a `LocalStrongRef<P>` pointing to this actor (e.g., for `ctx.self_ref()`).
    ///
    /// Note: if `CLOSED_BIT` is already set (e.g. inside `on_exit`), returns a
    /// handle whose `push_envelope` immediately returns `SendError::ActorStopped`
    /// without resurrecting `upgrade()`.
    #[allow(dead_code)]
    #[inline]
    pub(crate) fn strong_ref(&self) -> LocalStrongRef<P> {
        self.header().hot.0.refcount.inc_strong_from_host();
        LocalStrongRef {
            ptr: self.header_ptr(),
            _protocol: PhantomData,
        }
    }

    /// Returns `true` if the inline `A` slot is currently initialized and live.
    #[inline]
    pub(crate) const fn is_actor_live(&self) -> bool {
        self.actor_live
    }

    /// Initializes the uninitialized inline `MaybeUninit<A>` slot in place
    /// (called once upon successful completion of a `spawn_with` closure).
    #[inline]
    pub(crate) fn init_actor(&mut self, actor: A) {
        assert!(!self.actor_live, "actor slot already initialized");
        // SAFETY: `HostAnchor` is `!Sync` and uniquely owns `actor`; `&mut self`
        // guarantees exclusive write access, and `!self.actor_live` proves no
        // live `A` is being overwritten without drop.
        unsafe {
            (*self.ptr.as_ref().actor.get()).write(actor);
        }
        self.actor_live = true;
    }

    /// Returns shared read-only access to the hosted actor instance `A`.
    #[cfg(feature = "test-util")]
    #[inline]
    pub(crate) fn actor(&self) -> &A {
        assert!(self.actor_live, "actor not initialized or already dropped");
        // SAFETY: `HostAnchor` is `!Sync` and uniquely owns `actor`; `&self`
        // guarantees no mutable borrow exists and `self.actor_live` proves
        // the `MaybeUninit<A>` slot is currently initialized.
        unsafe { (*self.ptr.as_ref().actor.get()).assume_init_ref() }
    }

    /// Returns exclusive mutable access to the hosted actor instance `A`.
    #[inline]
    pub(crate) fn actor_mut(&mut self) -> &mut A {
        assert!(self.actor_live, "actor not initialized or already dropped");
        // SAFETY: `HostAnchor` is `!Sync` and uniquely owns `actor`; `&mut self`
        // guarantees no overlapping borrows exist and `self.actor_live` proves
        // the `MaybeUninit<A>` slot is currently initialized.
        unsafe { (*self.ptr.as_ref().actor.get()).assume_init_mut() }
    }

    /// Splits exclusive mutable access to `A` and shared access to `ControlBlockHeader`
    /// and `ActorMailbox<P>` simultaneously (disjoint fields inside `ActorControlBlock<P, A>`).
    #[inline]
    pub(crate) fn split_actor_header_and_mailbox_mut(
        &mut self,
    ) -> (&mut A, &ControlBlockHeader, &ActorMailbox<P>) {
        assert!(self.actor_live, "actor not initialized or already dropped");
        // SAFETY: `prefix.header`, `prefix.mailbox`, and `actor` are disjoint fields of
        // the merged `ActorControlBlock<P, A>` kept alive by `HostAnchor`'s weak count;
        // `&mut self` guarantees exclusive host access to `actor` and `self.actor_live`
        // proves the `MaybeUninit<A>` slot is initialized.
        unsafe {
            let block = self.ptr.as_ref();
            (
                (*block.actor.get()).assume_init_mut(),
                &block.prefix.header,
                &block.prefix.mailbox,
            )
        }
    }

    /// Drops `A` in place on the host task/thread if currently live (idempotent).
    pub(crate) fn drop_actor_in_place(&mut self) {
        if self.actor_live {
            self.actor_live = false;
            // SAFETY: `HostAnchor` uniquely owns `actor` and `self.actor_live`
            // guarantees `MaybeUninit<A>` is initialized and dropped at most once.
            unsafe {
                (*self.ptr.as_ref().actor.get()).assume_init_drop();
            }
        }
    }

    /// Host-only idle/unreachable check over all four mailbox channels.
    #[inline]
    pub(crate) fn try_park_or_unreachable(&self) -> ParkDecision {
        let mailbox = self.mailbox();
        let decision = self
            .header()
            .hot
            .0
            .refcount
            .try_park_or_unreachable(|| mailbox.has_any_work());
        if decision == ParkDecision::Unreachable {
            mailbox.close_inbox();
        }
        decision
    }

    /// Host-only idle/unreachable check invoked immediately after draining
    /// all queues empty (skips the redundant pre-CAS `has_any_work()` scan).
    #[inline]
    pub(crate) fn try_park_or_unreachable_after_drain(&self) -> ParkDecision {
        let mailbox = self.mailbox();
        let decision = self
            .header()
            .hot
            .0
            .refcount
            .try_park_or_unreachable_after_drain(|| mailbox.has_any_work());
        if decision == ParkDecision::Unreachable {
            mailbox.close_inbox();
        }
        decision
    }
}

/// Creates a `LocalStrongRef<P>` pointing to this actor from a raw `ControlBlockHeader`
/// pointer (used inside `Context<A>::self_ref()`).
///
/// # Safety
///
/// `ptr` must point to a live `ActorControlBlock<P, A>` pinned by a live `HostAnchor`.
#[inline]
pub(crate) unsafe fn strong_ref_from_host_ptr<P: Protocol>(
    ptr: NonNull<ControlBlockHeader>,
) -> LocalStrongRef<P> {
    // SAFETY: Host anchor keeps the control block allocation live.
    unsafe { ptr.as_ref() }
        .hot
        .0
        .refcount
        .inc_strong_from_host();
    LocalStrongRef {
        ptr,
        _protocol: PhantomData,
    }
}

/// Creates a `LocalWeakRef<P>` pointing to this actor from a raw `ControlBlockHeader`
/// pointer (used inside `Context<A>::self_weak()`).
///
/// # Safety
///
/// `ptr` must point to a live `ActorControlBlock<P, A>` pinned by a live `HostAnchor`.
#[inline]
pub(crate) unsafe fn weak_ref_from_host_ptr<P: Protocol>(
    ptr: NonNull<ControlBlockHeader>,
) -> LocalWeakRef<P> {
    // SAFETY: Host anchor keeps the control block allocation live.
    unsafe { ptr.as_ref() }.hot.0.refcount.inc_weak();
    LocalWeakRef {
        ptr,
        _protocol: PhantomData,
    }
}

impl<P: Protocol, A: Send + 'static> Drop for HostAnchor<P, A> {
    fn drop(&mut self) {
        struct WeakAnchorGuard(NonNull<ControlBlockHeader>);
        impl Drop for WeakAnchorGuard {
            fn drop(&mut self) {
                // SAFETY: `HostAnchor` owns the initial `weak_count = 1` anchor reference.
                unsafe { dec_weak_raw(self.0) };
            }
        }
        let _weak_guard = WeakAnchorGuard(self.header_ptr());
        self.header().mark_closed();
        if std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            self.mailbox().close_and_drain();
        }))
        .is_err()
        {
            log::error!(
                "mailbox close_and_drain panicked during HostAnchor teardown for {}",
                self.header().addr()
            );
        }
        if std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            self.drop_actor_in_place();
        }))
        .is_err()
        {
            log::error!(
                "actor {} panicked inside Drop during HostAnchor teardown",
                self.header().addr()
            );
        }
        self.header().notify_terminated(&ExitReason::Unknown);
    }
}

/// Internal weak decrement helper.
///
/// # Safety
///
/// Caller transfers ownership of one live weak reference to `ptr`.
#[inline]
unsafe fn dec_weak_raw(ptr: NonNull<ControlBlockHeader>) {
    // SAFETY: Caller transfers one live weak reference to `ptr`.
    let header = unsafe { ptr.as_ref() };
    let vtable = header.vtable;
    if header.hot.0.refcount.dec_weak() {
        // SAFETY: `weak_count` reached 0 after `HostAnchor::drop` dropped `A`.
        unsafe { (vtable.dealloc)(ptr) };
    }
}

// ── Static Monomorphized VTable Functions ────────────────────────────────────

fn vtable_for<P: Protocol, A: Send + 'static>() -> &'static ControlBlockVTable {
    &ControlBlockVTable {
        kill: vtable_kill::<P>,
        push_control: vtable_push_control::<P>,
        push_ordered_down: vtable_push_ordered_down::<P>,
        push_response: vtable_push_response::<P>,
        trigger_unreachable: vtable_trigger_unreachable::<P>,
        close_inbox: vtable_close_inbox::<P>,
        wake_space_waiters: vtable_wake_space_waiters::<P>,
        dealloc: vtable_dealloc::<P, A>,
    }
}

// SAFETY: Caller must pass a live `ActorControlBlock<P, A>` header pointer with `weak_count >= 1`.
unsafe fn vtable_kill<P: Protocol>(ptr: NonNull<ControlBlockHeader>) {
    // SAFETY: `ptr` originates from `ActorControlBlock<P, A>` and has `weak_count >= 1`.
    let prefix = unsafe { ptr.cast::<ProtocolControlBlockPrefix<P>>().as_ref() };
    prefix
        .mailbox
        .push_control_for_control_block(ControlSignal::Kill);
    let _ = prefix.header.mark_active();
    prefix.mailbox.wake_slot().wake();
}

// SAFETY: Caller must pass a live `ActorControlBlock<P, A>` header pointer with `weak_count >= 1`.
unsafe fn vtable_push_control<P: Protocol>(
    ptr: NonNull<ControlBlockHeader>,
    signal: ControlSignal,
) {
    // SAFETY: `ptr` originates from `ActorControlBlock<P, A>` and has `weak_count >= 1`.
    let prefix = unsafe { ptr.cast::<ProtocolControlBlockPrefix<P>>().as_ref() };
    prefix.mailbox.push_control_for_control_block(signal);
    let _ = prefix.header.mark_active();
    prefix.mailbox.wake_slot().wake();
}

// SAFETY: Caller must pass a live `ActorControlBlock<P, A>` header pointer with `weak_count >= 1`.
unsafe fn vtable_push_ordered_down<P: Protocol>(
    ptr: NonNull<ControlBlockHeader>,
    down: Down,
    priority: Priority,
) {
    // SAFETY: `ptr` originates from `ActorControlBlock<P, A>` and has `weak_count >= 1`.
    let prefix = unsafe { ptr.cast::<ProtocolControlBlockPrefix<P>>().as_ref() };
    if prefix.header.is_closed() {
        return;
    }
    let env = Envelope::<P>::ordered_down(down, priority);
    if prefix.mailbox.push_system_for_control_block(env).is_ok() && prefix.header.mark_active() {
        prefix.mailbox.wake_slot().wake();
    }
}

// SAFETY: Caller must pass a live `ActorControlBlock<P, A>` header pointer with `weak_count >= 1`.
unsafe fn vtable_push_response<P: Protocol>(
    ptr: NonNull<ControlBlockHeader>,
    response: ResponseEnvelope,
) {
    // SAFETY: `ptr` originates from `ActorControlBlock<P, A>` and has `weak_count >= 1`.
    let prefix = unsafe { ptr.cast::<ProtocolControlBlockPrefix<P>>().as_ref() };
    prefix.mailbox.push_response_for_control_block(response);
    let _ = prefix.header.mark_active();
    prefix.mailbox.wake_slot().wake();
}

// SAFETY: Caller must pass a live `ActorControlBlock<P, A>` header pointer with `weak_count >= 1`.
unsafe fn vtable_trigger_unreachable<P: Protocol>(ptr: NonNull<ControlBlockHeader>) {
    // SAFETY: `ptr` is pinned by a live weak ref. Never touches `actor`!
    let prefix = unsafe { ptr.cast::<ProtocolControlBlockPrefix<P>>().as_ref() };
    prefix.mailbox.close_inbox();
    prefix
        .mailbox
        .push_control_for_control_block(ControlSignal::Unreachable);
    prefix.mailbox.wake_slot().wake();
}

// SAFETY: Caller must pass a live `ActorControlBlock<P, A>` header pointer with `weak_count >= 1`.
unsafe fn vtable_close_inbox<P: Protocol>(ptr: NonNull<ControlBlockHeader>) {
    // SAFETY: `ptr` originates from `ActorControlBlock<P, A>` and has `weak_count >= 1`.
    let prefix = unsafe { ptr.cast::<ProtocolControlBlockPrefix<P>>().as_ref() };
    prefix.mailbox.close_inbox();
}

// SAFETY: Caller must pass a live `ActorControlBlock<P, A>` header pointer with `weak_count >= 1`.
unsafe fn vtable_wake_space_waiters<P: Protocol>(ptr: NonNull<ControlBlockHeader>) {
    // SAFETY: `ptr` originates from `ActorControlBlock<P, A>` and has `weak_count >= 1`.
    let prefix = unsafe { ptr.cast::<ProtocolControlBlockPrefix<P>>().as_ref() };
    prefix.mailbox.wake_space_waiters_closed();
}

// SAFETY: Caller must invoke strictly once after `weak_count` reached `0` and `HostAnchor::drop` ran.
unsafe fn vtable_dealloc<P: Protocol, A: Send + 'static>(ptr: NonNull<ControlBlockHeader>) {
    let block_ptr = ptr.cast::<ActorControlBlock<P, A>>().as_ptr();
    // SAFETY: Called exclusively when `weak_count` reached `0` (after `HostAnchor::drop`
    // has already dropped any initialized `MaybeUninit<A>` and after all `WeakActorRef`s dropped).
    unsafe {
        drop(Box::from_raw(block_ptr));
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::thread;

    use super::*;
    use crate::actor::handle::ActorRef;
    use crate::id::{ActorId, CodecId, NodeId, ProtocolVersion};
    use crate::mailbox::{EnvelopeBody, MessageOrigin, Priority};
    use crate::protocol::{Payload, stable_protocol_id};
    use crate::request::promise::RawReplyRoute;

    #[derive(Debug, PartialEq, Eq)]
    enum CbProto {
        Ping(u32),
    }

    impl Protocol for CbProto {
        const WIRE_NAME: &'static str = "raf.test.cb_proto";
        const PROTOCOL_ID: ProtocolId = stable_protocol_id(Self::WIRE_NAME);
        const PROTOCOL_VERSION: ProtocolVersion = ProtocolVersion::V1;
        const CODEC_ID: CodecId = CodecId::WINCODE_SERDE;
        type BlockingMessage = Self;

        fn into_blocking_message(
            payload: Payload<Self>,
            _reply_route: Option<RawReplyRoute>,
        ) -> Self::BlockingMessage {
            match payload {
                Payload::Owned(v) => v,
                Payload::Shared(_) => unreachable!(),
            }
        }
    }

    struct DropTrackActor {
        dropped: Arc<AtomicBool>,
        drop_thread: Arc<Mutex<Option<thread::ThreadId>>>,
        counter: u32,
    }

    impl Drop for DropTrackActor {
        fn drop(&mut self) {
            self.dropped.store(true, Ordering::SeqCst);
            *self.drop_thread.lock().unwrap() = Some(thread::current().id());
        }
    }

    fn make_addr(id: u64) -> ActorAddr {
        ActorAddr::new(NodeId(1), ActorId(id))
    }

    #[test]
    fn merged_control_block_unreachable_seals_upgrade_and_drops_actor_on_host_thread() {
        let dropped = Arc::new(AtomicBool::new(false));
        let drop_thread = Arc::new(Mutex::new(None));
        let host_tid = thread::current().id();

        let (strong, mut anchor) = HostAnchor::<CbProto, DropTrackActor>::allocate(
            make_addr(16),
            None,
            WakeSlot::new_blocking(),
            DropTrackActor {
                dropped: Arc::clone(&dropped),
                drop_thread: Arc::clone(&drop_thread),
                counter: 0,
            },
        );
        let actor_ref = ActorRef::from_local(strong);
        let weak_ref = actor_ref.downgrade();

        // Eq / Hash / addr contract on ActorRef & WeakActorRef
        let mut set = HashSet::new();
        set.insert(actor_ref.clone());
        assert_eq!(set.len(), 1);
        assert_eq!(actor_ref.addr(), make_addr(16));
        assert_eq!(weak_ref.addr(), make_addr(16));
        drop(set);

        assert_eq!(anchor.header().strong_ref_count(), 1);
        assert_eq!(anchor.header().weak_ref_count(), 3); // host anchor + strong-group + weak_ref
        assert!(weak_ref.upgrade().is_some());

        // Host transitions Active -> Park while external ActorRef exists.
        assert_eq!(anchor.try_park_or_unreachable(), ParkDecision::Park);

        // Register an attach_on_terminate callback
        let term_seen = Arc::new(AtomicBool::new(false));
        let term_seen_cb = Arc::clone(&term_seen);
        anchor.header().attach_on_terminate(move |reason| {
            assert_eq!(*reason, ExitReason::Unreachable);
            term_seen_cb.store(true, Ordering::SeqCst);
        });

        // Drop the LAST ActorRef from a DIFFERENT thread!
        let external_drop = thread::spawn(move || {
            drop(actor_ref);
        });
        external_drop.join().unwrap();

        // 1. WeakActorRef::upgrade() MUST be permanently sealed immediately!
        assert!(weak_ref.upgrade().is_none());
        assert!(anchor.header().is_closed());
        // 2. External thread MUST NOT have touched/dropped `A`!
        assert!(!dropped.load(Ordering::SeqCst));
        // 3. Host received `ControlSignal::Unreachable`!
        assert!(matches!(
            anchor.mailbox().pop_control(),
            Some(ControlSignal::Unreachable)
        ));

        // 4. Host executes exit cleanup + drops `A` on its own thread.
        anchor.actor_mut().counter += 1;
        anchor.drop_actor_in_place();
        anchor.header().notify_terminated(&ExitReason::Unreachable);
        assert!(dropped.load(Ordering::SeqCst));
        assert_eq!(*drop_thread.lock().unwrap(), Some(host_tid));
        assert!(term_seen.load(Ordering::SeqCst));

        // 5. Attaching a callback AFTER termination fires immediately!
        let late_seen = Arc::new(AtomicBool::new(false));
        let late_cb = Arc::clone(&late_seen);
        anchor.header().attach_on_terminate(move |reason| {
            assert_eq!(*reason, ExitReason::Unreachable);
            late_cb.store(true, Ordering::SeqCst);
        });
        assert!(late_seen.load(Ordering::SeqCst));

        // 6. Drop host anchor while weak_ref still holds weak_count == 1
        drop(anchor);
        assert!(weak_ref.upgrade().is_none());
        // 7. Dropping final weak_ref deallocates the merged block
        drop(weak_ref);
    }

    #[test]
    fn message_pushed_before_last_actor_ref_drop_is_processed_before_unreachable() {
        let dropped = Arc::new(AtomicBool::new(false));
        let drop_thread = Arc::new(Mutex::new(None));

        let (strong, mut anchor) = HostAnchor::<CbProto, DropTrackActor>::allocate(
            make_addr(17),
            None,
            WakeSlot::new_blocking(),
            DropTrackActor {
                dropped,
                drop_thread,
                counter: 0,
            },
        );
        let actor_ref = ActorRef::from_local(strong);
        let weak_ref = actor_ref.downgrade();

        assert_eq!(anchor.try_park_or_unreachable(), ParkDecision::Park);

        actor_ref
            .push_envelope(Envelope::one_way(
                None,
                Priority::Normal,
                MessageOrigin::Direct,
                Payload::Owned(CbProto::Ping(42)),
            ))
            .unwrap();
        drop(actor_ref);

        assert!(!anchor.header().is_closed());
        assert_eq!(anchor.try_park_or_unreachable(), ParkDecision::Continue);

        let env = anchor.mailbox().pop_envelope().expect("queued message");
        assert!(matches!(
            env.body,
            EnvelopeBody::Message(Payload::Owned(CbProto::Ping(42)))
        ));
        anchor.actor_mut().counter = 42;

        assert_eq!(anchor.try_park_or_unreachable(), ParkDecision::Unreachable);
        assert!(weak_ref.upgrade().is_none());
        assert!(anchor.header().is_closed());
        drop(anchor);
        drop(weak_ref);
    }

    #[test]
    fn kill_on_actor_ref_pushes_control_signal_and_wakes_host() {
        let dropped = Arc::new(AtomicBool::new(false));
        let drop_thread = Arc::new(Mutex::new(None));
        let (strong, anchor) = HostAnchor::<CbProto, DropTrackActor>::allocate(
            make_addr(19),
            None,
            WakeSlot::new_blocking(),
            DropTrackActor {
                dropped,
                drop_thread,
                counter: 0,
            },
        );
        let actor_ref = ActorRef::from_local(strong);
        actor_ref.kill();
        assert!(matches!(
            anchor.mailbox().pop_control(),
            Some(ControlSignal::Kill)
        ));
        drop(actor_ref);
        drop(anchor);
    }

    #[test]
    fn concurrent_upgrade_and_drop_stress_has_zero_resurrection_or_leaks() {
        for _ in 0..200 {
            let dropped = Arc::new(AtomicBool::new(false));
            let drop_thread = Arc::new(Mutex::new(None));
            let (strong, anchor) = HostAnchor::<CbProto, DropTrackActor>::allocate(
                make_addr(18),
                None,
                WakeSlot::new_blocking(),
                DropTrackActor {
                    dropped: Arc::clone(&dropped),
                    drop_thread,
                    counter: 0,
                },
            );
            let actor_ref = ActorRef::from_local(strong);
            let weak1 = actor_ref.downgrade();
            let weak2 = actor_ref.downgrade();

            assert_eq!(anchor.try_park_or_unreachable(), ParkDecision::Park);

            let upgrades = Arc::new(AtomicUsize::new(0));
            let u1 = Arc::clone(&upgrades);
            let t1 = thread::spawn(move || {
                for _ in 0..32 {
                    if let Some(strong) = weak1.upgrade() {
                        u1.fetch_add(1, Ordering::Relaxed);
                        drop(strong);
                    }
                }
            });
            let t2 = thread::spawn(move || {
                drop(actor_ref);
            });
            t1.join().unwrap();
            t2.join().unwrap();

            assert!(weak2.upgrade().is_none());
            assert!(anchor.header().is_closed());
            drop(anchor);
            assert!(dropped.load(Ordering::SeqCst));
            drop(weak2);
        }
    }

    #[test]
    fn control_block_key_layout_size_align_and_cache_line_separation() {
        use std::mem::{align_of, offset_of, size_of};

        // SPEC §6.1 & §5.2: Compact fixed-size global address & MessageId
        assert_eq!(size_of::<ActorAddr>(), 16);
        assert_eq!(size_of::<crate::request::MessageId>(), 8);

        // SPEC §6.3: Empirically justified (+122% false-sharing win in S27)
        // cache-line separation between hot atomic RefCountCore and cold metadata
        // without hard-coding a brittle exact struct size.
        assert!(
            align_of::<ControlBlockHeader>() >= 64,
            "ControlBlockHeader must be cache-line aligned"
        );
        assert!(
            offset_of!(ControlBlockHeader, addr) >= 64,
            "cold metadata (`addr`) must sit on a separate cache line from hot `RefCountCore`"
        );
        assert_eq!(
            offset_of!(ControlBlockHeader, hot),
            0,
            "hot atomic fields sit at offset 0 of ControlBlockHeader"
        );
        assert_eq!(
            offset_of!(ProtocolControlBlockPrefix<CbProto>, header),
            0,
            "ControlBlockHeader must sit at offset 0 of ProtocolControlBlockPrefix for type-erased pointer casts"
        );
        assert_eq!(
            offset_of!(ActorControlBlock<CbProto, DropTrackActor>, prefix),
            0,
            "ProtocolControlBlockPrefix must sit at offset 0 of ActorControlBlock"
        );
        // Sanity upper bound to catch accidental field bloat on the header itself.
        assert!(
            size_of::<ControlBlockHeader>() <= 512,
            "unexpected ControlBlockHeader bloat: {} bytes",
            size_of::<ControlBlockHeader>()
        );
    }

    #[test]
    fn refcount_core_inc_strong_and_ensure_active_on_wake_invariants() {
        let core = RefCountCore::new();
        assert_eq!(core.strong_ref_count(), 1);
        core.inc_strong();
        assert_eq!(core.strong_ref_count(), 2);
        core.inc_strong_from_host();
        assert_eq!(core.strong_ref_count(), 3);

        // Transition ACTIVE -> IDLE, then verify ensure_active_on_wake restores ACTIVE_BIT
        assert_eq!(core.try_park_or_unreachable(|| false), ParkDecision::Park);
        assert_eq!(
            core.state_and_refs.load(sync_atomic::Ordering::Acquire) & ACTIVE_BIT,
            0
        );
        core.ensure_active_on_wake();
        assert_ne!(
            core.state_and_refs.load(sync_atomic::Ordering::Acquire) & ACTIVE_BIT,
            0
        );
        // Calling again when already active is a fence-free no-op
        core.ensure_active_on_wake();
        assert_ne!(
            core.state_and_refs.load(sync_atomic::Ordering::Acquire) & ACTIVE_BIT,
            0
        );
    }

    #[test]
    fn refcount_core_system_shutdown_bit_packing_and_reject_precedence() {
        const {
            assert!(ACTIVE_BIT == 1 << 0);
            assert!(CLOSED_BIT == 1 << 1);
            assert!(SYSTEM_SHUTDOWN_BIT == 1 << 2);
            assert!(REF_SHIFT == 3);
            assert!(REF_UNIT == 1 << 3);
            assert!((ACTIVE_BIT & CLOSED_BIT) == 0);
            assert!((ACTIVE_BIT & SYSTEM_SHUTDOWN_BIT) == 0);
            assert!((CLOSED_BIT & SYSTEM_SHUTDOWN_BIT) == 0);
            assert!((ACTIVE_BIT + CLOSED_BIT + SYSTEM_SHUTDOWN_BIT) < REF_UNIT);
        }

        // Case A: CLOSED_BIT set before SYSTEM_SHUTDOWN_BIT -> SystemShutdown still takes precedence.
        let core_a = RefCountCore::new();
        assert_eq!(core_a.strong_ref_count(), 1);
        assert!(!core_a.is_closed());
        assert!(!core_a.is_system_shutting_down());
        assert_eq!(core_a.push_reject_reason(), None);

        assert!(core_a.mark_closed());
        assert!(!core_a.mark_closed());
        assert!(core_a.is_closed());
        assert!(!core_a.is_system_shutting_down());
        assert_eq!(core_a.push_reject_reason(), Some(SendError::ActorStopped));

        assert!(core_a.mark_system_shutting_down());
        assert!(!core_a.mark_system_shutting_down());
        assert!(core_a.is_system_shutting_down());
        assert!(core_a.is_closed());
        assert_eq!(core_a.strong_ref_count(), 1);
        assert_eq!(
            core_a.push_reject_reason(),
            Some(SendError::SystemShutdown),
            "SystemShutdown must take precedence over ActorStopped"
        );

        // Case B: SYSTEM_SHUTDOWN_BIT set before CLOSED_BIT.
        let core_b = RefCountCore::new();
        assert!(core_b.mark_system_shutting_down());
        assert!(!core_b.mark_system_shutting_down());
        assert!(core_b.is_system_shutting_down());
        assert!(!core_b.is_closed());
        assert_eq!(core_b.push_reject_reason(), Some(SendError::SystemShutdown));

        assert!(core_b.mark_closed());
        assert!(core_b.is_closed());
        assert!(core_b.is_system_shutting_down());
        assert_eq!(core_b.strong_ref_count(), 1);
        assert_eq!(core_b.push_reject_reason(), Some(SendError::SystemShutdown));
    }

    #[test]
    fn refcount_core_preserves_system_shutdown_bit_across_all_transitions() {
        // 1. Keepalive refcount, upgrade, active/park, and idle 1->0 unreachable transition.
        let core = RefCountCore::new();
        assert!(core.mark_system_shutting_down());

        core.inc_strong();
        assert_eq!(core.strong_ref_count(), 2);
        assert!(core.is_system_shutting_down());

        core.inc_strong_from_host();
        assert_eq!(core.strong_ref_count(), 3);
        assert!(core.is_system_shutting_down());

        // Weak upgrade remains permitted while SYSTEM_SHUTDOWN_BIT == 1 and CLOSED_BIT == 0.
        assert!(core.try_upgrade_strong());
        assert_eq!(core.strong_ref_count(), 4);
        assert!(core.is_system_shutting_down());
        assert_eq!(core.push_reject_reason(), Some(SendError::SystemShutdown));

        // Park transitions preserve SYSTEM_SHUTDOWN_BIT.
        assert_eq!(
            core.try_park_or_unreachable(|| true),
            ParkDecision::Continue
        );
        assert!(core.is_system_shutting_down());
        assert_eq!(core.try_park_or_unreachable(|| false), ParkDecision::Park);
        assert!(core.is_system_shutting_down());
        assert_eq!(core.strong_ref_count(), 4);

        // ensure_active_on_wake & try_park_or_unreachable_after_drain preserve SYSTEM_SHUTDOWN_BIT.
        core.ensure_active_on_wake();
        assert!(core.is_system_shutting_down());
        assert_eq!(
            core.try_park_or_unreachable_after_drain(|| false),
            ParkDecision::Park
        );
        assert!(core.is_system_shutting_down());

        // mark_active flips ACTIVE_BIT 0 -> 1 while preserving SYSTEM_SHUTDOWN_BIT.
        assert!(core.mark_active());
        assert!(!core.mark_active());
        assert!(core.is_system_shutting_down());

        // Decrement back down to 1 strong ref while active.
        assert_eq!(core.dec_strong(), DecStrongOutcome::Normal);
        assert_eq!(core.dec_strong(), DecStrongOutcome::Normal);
        assert_eq!(core.dec_strong(), DecStrongOutcome::Normal);
        assert_eq!(core.strong_ref_count(), 1);
        assert!(core.is_system_shutting_down());

        // Park, then drop last strong ref -> TriggeredUnreachableAndReleaseWeak preserves SYSTEM_SHUTDOWN_BIT.
        assert_eq!(core.try_park_or_unreachable(|| false), ParkDecision::Park);
        assert_eq!(
            core.dec_strong(),
            DecStrongOutcome::TriggeredUnreachableAndReleaseWeak
        );
        assert!(core.is_closed());
        assert!(core.is_system_shutting_down());
        assert_eq!(core.push_reject_reason(), Some(SendError::SystemShutdown));
        assert!(!core.try_upgrade_strong());
        assert!(!core.dec_weak()); // strong-group weak ref
        assert!(core.dec_weak()); // host anchor weak ref

        // 2. Active 1->0 drop followed by Case-1 try_park_or_unreachable preserves SYSTEM_SHUTDOWN_BIT.
        let core2 = RefCountCore::new();
        assert!(core2.mark_system_shutting_down());
        assert_eq!(core2.dec_strong(), DecStrongOutcome::ReleaseWeak);
        assert!(!core2.dec_weak());
        assert!(!core2.try_upgrade_strong());
        assert!(core2.is_system_shutting_down());
        assert!(!core2.is_closed());

        assert_eq!(
            core2.try_park_or_unreachable(|| false),
            ParkDecision::Unreachable
        );
        assert!(core2.is_closed());
        assert!(core2.is_system_shutting_down());
        assert_eq!(core2.push_reject_reason(), Some(SendError::SystemShutdown));

        // Host 0->1 strong ref even after CLOSED_BIT | SYSTEM_SHUTDOWN_BIT preserves both bits.
        core2.inc_strong_from_host();
        assert_eq!(core2.strong_ref_count(), 1);
        assert!(core2.is_closed());
        assert!(core2.is_system_shutting_down());
        assert_eq!(core2.dec_strong(), DecStrongOutcome::ReleaseWeak);
        assert!(!core2.dec_weak());
        assert!(core2.dec_weak());

        // 3. mark_closed preserves SYSTEM_SHUTDOWN_BIT and seals try_upgrade_strong.
        let core3 = RefCountCore::new();
        assert!(core3.mark_system_shutting_down());
        assert!(core3.mark_closed());
        assert!(core3.is_closed());
        assert!(core3.is_system_shutting_down());
        assert!(!core3.try_upgrade_strong());
        assert_eq!(
            core3.try_park_or_unreachable(|| false),
            ParkDecision::AlreadyClosed
        );
        assert_eq!(core3.push_reject_reason(), Some(SendError::SystemShutdown));
        assert_eq!(core3.dec_strong(), DecStrongOutcome::ReleaseWeak);
        assert!(!core3.dec_weak());
        assert!(core3.dec_weak());
    }

    #[test]
    fn local_strong_ref_push_envelope_and_weak_header_system_shutdown_parity() {
        let dropped1 = Arc::new(AtomicBool::new(false));
        let (strong1, anchor1) = HostAnchor::<CbProto, DropTrackActor>::allocate(
            make_addr(20),
            None,
            WakeSlot::new_blocking(),
            DropTrackActor {
                dropped: Arc::clone(&dropped1),
                drop_thread: Arc::new(Mutex::new(None)),
                counter: 0,
            },
        );
        let weak_hdr1 = strong1.weak_header();
        let weak_ref1 = strong1.downgrade();

        assert!(!weak_hdr1.is_system_shutting_down());
        assert!(!anchor1.header().is_system_shutting_down());
        assert!(
            strong1
                .push_envelope(Envelope::one_way(
                    None,
                    Priority::Normal,
                    MessageOrigin::Direct,
                    Payload::Owned(CbProto::Ping(1)),
                ))
                .is_ok()
        );

        // Marking SYSTEM_SHUTDOWN_BIT rejects business push_envelope with SystemShutdown,
        // keeps weak upgrade open, and allows push_system_envelope while !CLOSED_BIT.
        assert!(weak_hdr1.mark_system_shutting_down());
        assert!(!weak_hdr1.mark_system_shutting_down());
        assert!(weak_hdr1.is_system_shutting_down());
        assert!(anchor1.header().is_system_shutting_down());

        let err = strong1
            .push_envelope(Envelope::one_way(
                None,
                Priority::Normal,
                MessageOrigin::Direct,
                Payload::Owned(CbProto::Ping(2)),
            ))
            .unwrap_err()
            .0;
        assert_eq!(err, SendError::SystemShutdown);
        assert!(weak_ref1.upgrade().is_some());
        assert!(
            strong1
                .push_system_envelope(Envelope::one_way(
                    None,
                    Priority::High,
                    MessageOrigin::Direct,
                    Payload::Owned(CbProto::Ping(3)),
                ))
                .is_ok()
        );

        // Closing the control block seals weak upgrade and push_system_envelope,
        // while push_envelope continues returning SystemShutdown.
        assert!(anchor1.header().mark_closed());
        assert!(weak_ref1.upgrade().is_none());
        assert_eq!(
            strong1
                .push_system_envelope(Envelope::one_way(
                    None,
                    Priority::High,
                    MessageOrigin::Direct,
                    Payload::Owned(CbProto::Ping(4)),
                ))
                .unwrap_err()
                .0,
            SendError::ActorStopped
        );
        assert_eq!(
            strong1
                .push_envelope(Envelope::one_way(
                    None,
                    Priority::Normal,
                    MessageOrigin::Direct,
                    Payload::Owned(CbProto::Ping(5)),
                ))
                .unwrap_err()
                .0,
            SendError::SystemShutdown
        );

        drop(weak_ref1);
        drop(weak_hdr1);
        drop(strong1);
        drop(anchor1);
        assert!(dropped1.load(Ordering::SeqCst));

        // Pre-shutdown closed control block: ActorStopped before shutdown bit, SystemShutdown after.
        let dropped2 = Arc::new(AtomicBool::new(false));
        let (strong2, anchor2) = HostAnchor::<CbProto, DropTrackActor>::allocate(
            make_addr(21),
            None,
            WakeSlot::new_blocking(),
            DropTrackActor {
                dropped: Arc::clone(&dropped2),
                drop_thread: Arc::new(Mutex::new(None)),
                counter: 0,
            },
        );
        let weak_hdr2 = strong2.weak_header();
        assert!(anchor2.header().mark_closed());
        assert_eq!(
            strong2
                .push_envelope(Envelope::one_way(
                    None,
                    Priority::Normal,
                    MessageOrigin::Direct,
                    Payload::Owned(CbProto::Ping(6)),
                ))
                .unwrap_err()
                .0,
            SendError::ActorStopped
        );

        assert!(weak_hdr2.mark_system_shutting_down());
        assert!(weak_hdr2.is_system_shutting_down());
        assert_eq!(
            strong2
                .push_envelope(Envelope::one_way(
                    None,
                    Priority::Normal,
                    MessageOrigin::Direct,
                    Payload::Owned(CbProto::Ping(7)),
                ))
                .unwrap_err()
                .0,
            SendError::SystemShutdown
        );

        drop(weak_hdr2);
        drop(strong2);
        drop(anchor2);
        assert!(dropped2.load(Ordering::SeqCst));
    }

    #[test]
    fn host_anchor_uninit_slot_init_and_abort_drop_miri_check() {
        // Case A: Uninitialized `MaybeUninit<A>` slot dropped without ever calling `init_actor`
        // (simulates `spawn_with` returning Err / panicking / killed before constructing `A`).
        let (strong_a, mut anchor_a) = HostAnchor::<CbProto, DropTrackActor>::allocate_uninit(
            make_addr(30),
            Some(4),
            WakeSlot::new_blocking(),
        );
        assert!(!anchor_a.is_actor_live());
        // Idempotent no-op when uninitialized.
        anchor_a.drop_actor_in_place();
        assert!(!anchor_a.is_actor_live());
        drop(strong_a);
        drop(anchor_a);

        // Case B: Uninitialized slot initialized via `init_actor`, mutated via `actor_mut`
        // and `split_actor_and_mailbox_mut`, then dropped in place exactly once.
        let drop_count = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        struct CountDropActor {
            drops: Arc<std::sync::atomic::AtomicUsize>,
            value: u64,
        }
        impl Drop for CountDropActor {
            fn drop(&mut self) {
                self.drops.fetch_add(1, Ordering::SeqCst);
            }
        }

        let (strong_b, mut anchor_b) = HostAnchor::<CbProto, CountDropActor>::allocate_uninit(
            make_addr(31),
            Some(4),
            WakeSlot::new_blocking(),
        );
        assert!(!anchor_b.is_actor_live());
        anchor_b.init_actor(CountDropActor {
            drops: Arc::clone(&drop_count),
            value: 1,
        });
        assert!(anchor_b.is_actor_live());

        anchor_b.actor_mut().value += 40;
        {
            let (actor, _header, mailbox) = anchor_b.split_actor_header_and_mailbox_mut();
            actor.value += 1;
            assert!(!mailbox.has_any_work());
        }
        assert_eq!(anchor_b.actor_mut().value, 42);
        assert_eq!(drop_count.load(Ordering::SeqCst), 0);

        anchor_b.drop_actor_in_place();
        assert!(!anchor_b.is_actor_live());
        assert_eq!(drop_count.load(Ordering::SeqCst), 1);

        // Second `drop_actor_in_place` + `HostAnchor::drop` must never double-drop.
        anchor_b.drop_actor_in_place();
        drop(strong_b);
        drop(anchor_b);
        assert_eq!(drop_count.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn attachment_id_attach_detach_zero_residue_miri_check() {
        let (strong, anchor) =
            HostAnchor::<CbProto, ()>::allocate(make_addr(32), None, WakeSlot::new_blocking(), ());
        let hdr = strong.weak_header();
        assert_eq!(hdr.on_terminate_len(), 0);

        let fired_a = Arc::new(AtomicBool::new(false));
        let fired_b = Arc::new(AtomicBool::new(false));
        let dropped_a = Arc::new(AtomicBool::new(false));

        struct DropSentinel(Arc<AtomicBool>);
        impl Drop for DropSentinel {
            fn drop(&mut self) {
                self.0.store(true, Ordering::SeqCst);
            }
        }

        let sentinel = DropSentinel(Arc::clone(&dropped_a));
        let fa = Arc::clone(&fired_a);
        let id_a = hdr.attach_on_terminate(move |_| {
            let _keep = &sentinel;
            fa.store(true, Ordering::SeqCst);
        });
        assert!(!id_a.is_none());

        let fb = Arc::clone(&fired_b);
        let id_b = hdr.attach_on_terminate(move |_| {
            fb.store(true, Ordering::SeqCst);
        });
        assert!(!id_b.is_none());
        assert_ne!(id_a, id_b);
        assert_eq!(hdr.on_terminate_len(), 2);

        // Detach `id_a`: must remove & drop closure immediately without firing it.
        assert!(hdr.detach_on_terminate(id_a));
        assert!(!hdr.detach_on_terminate(id_a));
        assert!(!hdr.detach_on_terminate(AttachmentId::NONE));
        assert!(dropped_a.load(Ordering::SeqCst));
        assert!(!fired_a.load(Ordering::SeqCst));
        assert_eq!(hdr.on_terminate_len(), 1);

        // Terminate: only `id_b` fires; subsequent attach fires immediately & returns NONE.
        anchor.header().notify_terminated(&ExitReason::Normal);
        assert!(!fired_a.load(Ordering::SeqCst));
        assert!(fired_b.load(Ordering::SeqCst));
        assert_eq!(hdr.on_terminate_len(), 0);
        assert!(!hdr.detach_on_terminate(id_b));

        let fired_late = Arc::new(AtomicBool::new(false));
        let fl = Arc::clone(&fired_late);
        let id_late = hdr.attach_on_terminate(move |_| {
            fl.store(true, Ordering::SeqCst);
        });
        assert!(id_late.is_none());
        assert!(fired_late.load(Ordering::SeqCst));

        drop(hdr);
        drop(strong);
        drop(anchor);
    }

    #[test]
    fn wl_p1_monitor_and_terminate_storage_upgrade_small_to_large_and_fanout() {
        let (strong, anchor) = HostAnchor::<CbProto, ()>::allocate(
            make_addr(9001),
            None,
            WakeSlot::new_blocking(),
            (),
        );
        let hdr = strong.weak_header();

        // Exceed `SMALL_ATTACHMENT_INLINE_LIMIT` (8) for both monitors and
        // `on_terminate` callbacks so both storages upgrade Small -> Large.
        let mut mon_ids = Vec::new();
        let fired_mons = Arc::new(Mutex::new(Vec::<MonitorId>::new()));
        for i in 1..=24u64 {
            let mid = MonitorId::new(i);
            let out = Arc::clone(&fired_mons);
            hdr.install_monitor_callback(
                mid,
                Priority::Normal,
                Box::new(move |down, _| out.lock().unwrap().push(down.monitor_id)),
            );
            mon_ids.push(mid);
        }
        // Remove half across early, middle, and late indices.
        for &mid in mon_ids.iter().step_by(2) {
            assert!(hdr.remove_monitor_entry(mid));
            assert!(!hdr.remove_monitor_entry(mid));
        }

        let mut att_ids = Vec::new();
        let fired_atts = Arc::new(Mutex::new(Vec::<usize>::new()));
        for i in 0..24usize {
            let out = Arc::clone(&fired_atts);
            let aid = hdr.attach_on_terminate(move |_| out.lock().unwrap().push(i));
            assert!(!aid.is_none());
            att_ids.push(aid);
        }
        assert_eq!(hdr.on_terminate_len(), 24);
        for &aid in att_ids.iter().step_by(2) {
            assert!(hdr.detach_on_terminate(aid));
            assert!(!hdr.detach_on_terminate(aid));
        }
        assert_eq!(hdr.on_terminate_len(), 12);

        anchor.header().notify_terminated(&ExitReason::Normal);
        assert_eq!(hdr.on_terminate_len(), 0);

        let mut got_mons = fired_mons.lock().unwrap().clone();
        got_mons.sort_by_key(|m| m.as_u64());
        let expected_mons: Vec<MonitorId> = (1..=24u64)
            .filter(|i| i % 2 == 0)
            .map(MonitorId::new)
            .collect();
        assert_eq!(got_mons, expected_mons);

        let mut got_atts = fired_atts.lock().unwrap().clone();
        got_atts.sort_unstable();
        let expected_atts: Vec<usize> = (0..24usize).filter(|i| i % 2 == 1).collect();
        assert_eq!(got_atts, expected_atts);

        drop(hdr);
        drop(strong);
        drop(anchor);
    }
}
