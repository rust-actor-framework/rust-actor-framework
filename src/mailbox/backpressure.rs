//! Zero-overhead-when-idle backpressure waiter coordination (`SpaceWaiterSlot`)
//! shared by bounded local mailboxes ([`crate::mailbox::PriorityQueueBackend`])
//! and bounded remote / IO write queues (`crate::remote::connection::ConnectionHandle`,
//! `crate::io`).
//!
//! # Fast-Path Invariant
//!
//! - When `waiters == 0` (the 99.99% non-backpressured common case), the
//!   [`OnceLock`] backing [`SpaceSignal`] is never allocated and
//!   [`SpaceWaiterSlot::notify_released`] / [`SpaceWaiterSlot::notify_closed`]
//!   execute a single `SeqCst` load and return immediately.
//! - Zero `unsafe` code (100% Miri Stacked + Tree Borrows clean).

use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, OnceLock};
use std::time::{Duration, Instant};

use tokio::sync::Notify;

use crate::error::SendError;
use crate::runtime::Scheduled;
use crate::runtime::clock::Clock;

const SLOT_REMOVED: usize = usize::MAX;

/// Consolidated single-`Arc` state for a byte-budget-aware async waiter (`PERF-03`).
///
/// Tracks exact `credited_bytes` (`0` = parked/uncredited; `> 0` = woken with
/// byte credit, including any unallocated frame-limited remainder from
/// `notify_bytes_released_slow`), plus `credit_gen` / `last_failed_gen` so
/// failed retries never ping-pong stale credit between peers (`R02`) and
/// `AsyncSpaceGuard::drop` transfers **only** real unconsumed byte capacity
/// without thundering-herd wakeups or `woken` state pollution (`BUG-04`).
struct ByteWaiterState {
    needed_bytes: usize,
    notify: Notify,
    credited_bytes: AtomicUsize,
    credit_gen: AtomicU64,
    last_failed_gen: AtomicU64,
}

struct ByteWaiterNode {
    state: Arc<ByteWaiterState>,
    prev: Option<usize>,
    next: Option<usize>,
}

/// Safe `O(1)` insert / `O(1)` remove doubly-linked slot arena for async byte
/// waiters (`PERF-03`), recycling slot indices via `free_slots` without steady-state
/// `Vec` allocations or `O(W)` `Vec::remove` shifts.
struct ByteWaiterArena {
    nodes: Vec<Option<ByteWaiterNode>>,
    free_slots: Vec<usize>,
    head: Option<usize>,
    tail: Option<usize>,
    len: usize,
}

impl ByteWaiterArena {
    const fn new() -> Self {
        Self {
            nodes: Vec::new(),
            free_slots: Vec::new(),
            head: None,
            tail: None,
            len: 0,
        }
    }

    #[inline]
    const fn is_empty(&self) -> bool {
        self.len == 0
    }

    #[inline]
    const fn len(&self) -> usize {
        self.len
    }

    fn insert(&mut self, state: Arc<ByteWaiterState>) -> usize {
        let prev = self.tail;
        let node = ByteWaiterNode {
            state,
            prev,
            next: None,
        };
        let idx = if let Some(recycled) = self.free_slots.pop() {
            self.nodes[recycled] = Some(node);
            recycled
        } else {
            let fresh = self.nodes.len();
            self.nodes.push(Some(node));
            fresh
        };
        if let Some(tail_idx) = prev {
            if let Some(ref mut tail_node) = self.nodes[tail_idx] {
                tail_node.next = Some(idx);
            }
        } else {
            self.head = Some(idx);
        }
        self.tail = Some(idx);
        self.len += 1;
        idx
    }

    fn remove(&mut self, idx: usize) {
        let Some(removed) = self.nodes.get_mut(idx).and_then(Option::take) else {
            return;
        };
        match removed.prev {
            Some(p) => {
                if let Some(ref mut prev_node) = self.nodes[p] {
                    prev_node.next = removed.next;
                }
            }
            None => self.head = removed.next,
        }
        match removed.next {
            Some(n) => {
                if let Some(ref mut next_node) = self.nodes[n] {
                    next_node.prev = removed.prev;
                }
            }
            None => self.tail = removed.prev,
        }
        self.len -= 1;
        self.free_slots.push(idx);
    }

    /// Walks active waiters in strict FIFO arrival order; stops early if `f` returns `false`.
    #[inline]
    fn for_each(&self, mut f: impl FnMut(&Arc<ByteWaiterState>) -> bool) {
        let mut cur = self.head;
        while let Some(idx) = cur {
            let Some(ref node) = self.nodes[idx] else {
                break;
            };
            cur = node.next;
            if !f(&node.state) {
                break;
            }
        }
    }
}

struct BlockingByteWaiterNode {
    needed_bytes: usize,
    prev: Option<usize>,
    next: Option<usize>,
}

/// Safe `O(1)` insert / `O(1)` remove doubly-linked slot arena for blocking OS-thread
/// byte waiters (`PERF-03`).
struct BlockingByteWaiterArena {
    nodes: Vec<Option<BlockingByteWaiterNode>>,
    free_slots: Vec<usize>,
    head: Option<usize>,
    tail: Option<usize>,
    len: usize,
}

impl BlockingByteWaiterArena {
    const fn new() -> Self {
        Self {
            nodes: Vec::new(),
            free_slots: Vec::new(),
            head: None,
            tail: None,
            len: 0,
        }
    }

    #[inline]
    const fn is_empty(&self) -> bool {
        self.len == 0
    }

    #[inline]
    const fn len(&self) -> usize {
        self.len
    }

    fn insert(&mut self, needed_bytes: usize) -> usize {
        let prev = self.tail;
        let node = BlockingByteWaiterNode {
            needed_bytes,
            prev,
            next: None,
        };
        let idx = if let Some(recycled) = self.free_slots.pop() {
            self.nodes[recycled] = Some(node);
            recycled
        } else {
            let fresh = self.nodes.len();
            self.nodes.push(Some(node));
            fresh
        };
        if let Some(tail_idx) = prev {
            if let Some(ref mut tail_node) = self.nodes[tail_idx] {
                tail_node.next = Some(idx);
            }
        } else {
            self.head = Some(idx);
        }
        self.tail = Some(idx);
        self.len += 1;
        idx
    }

    fn remove(&mut self, idx: usize) {
        let Some(removed) = self.nodes.get_mut(idx).and_then(Option::take) else {
            return;
        };
        match removed.prev {
            Some(p) => {
                if let Some(ref mut prev_node) = self.nodes[p] {
                    prev_node.next = removed.next;
                }
            }
            None => self.head = removed.next,
        }
        match removed.next {
            Some(n) => {
                if let Some(ref mut next_node) = self.nodes[n] {
                    next_node.prev = removed.prev;
                }
            }
            None => self.tail = removed.prev,
        }
        self.len -= 1;
        self.free_slots.push(idx);
    }

    #[inline]
    fn for_each(&self, mut f: impl FnMut(usize) -> bool) {
        let mut cur = self.head;
        while let Some(idx) = cur {
            let Some(ref node) = self.nodes[idx] else {
                break;
            };
            cur = node.next;
            if !f(node.needed_bytes) {
                break;
            }
        }
    }
}

pub(crate) struct SpaceSignal {
    async_waiters: AtomicUsize,
    async_notify: Notify,
    blocking_waiters: AtomicUsize,
    blocking_mu: Mutex<u64>,
    blocking_cv: Condvar,
    async_byte_waiters: Mutex<ByteWaiterArena>,
    blocking_byte_waiters: Mutex<BlockingByteWaiterArena>,
    release_gen: AtomicU64,
}

impl SpaceSignal {
    fn new() -> Self {
        Self {
            async_waiters: AtomicUsize::new(0),
            async_notify: Notify::new(),
            blocking_waiters: AtomicUsize::new(0),
            blocking_mu: Mutex::new(0),
            blocking_cv: Condvar::new(),
            async_byte_waiters: Mutex::new(ByteWaiterArena::new()),
            blocking_byte_waiters: Mutex::new(BlockingByteWaiterArena::new()),
            release_gen: AtomicU64::new(0),
        }
    }

    #[inline]
    pub(crate) fn wake_blocking_all(&self) {
        let mut generation = self
            .blocking_mu
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        *generation = generation.wrapping_add(1);
        self.blocking_cv.notify_all();
    }

    /// Wakes up to `freed` blocking waiters (`S3P-04`) to prevent OS-thread
    /// thundering-herd contention when a small number of mailbox slots free up,
    /// escalating to `notify_all()` on bulk releases (`>= 8`) or `usize::MAX`.
    #[inline]
    pub(crate) fn wake_blocking_counted(&self, freed: usize, blocking_w: usize) {
        if freed == 0 || blocking_w == 0 {
            return;
        }
        let mut generation = self
            .blocking_mu
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        *generation = generation.wrapping_add(1);
        if freed == usize::MAX || freed >= blocking_w || freed >= 8 {
            self.blocking_cv.notify_all();
        } else {
            for _ in 0..freed {
                self.blocking_cv.notify_one();
            }
        }
    }
}

/// RAII cancellation guard for a [`Scheduled`] clock timer.
pub(crate) struct CancelOnDrop(Option<Scheduled>);

impl CancelOnDrop {
    #[inline]
    pub(crate) fn new(sched: Option<Scheduled>) -> Self {
        Self(sched)
    }
}

impl Drop for CancelOnDrop {
    #[inline]
    fn drop(&mut self) {
        if let Some(sched) = self.0.take() {
            sched.cancel();
        }
    }
}

/// Lazy, zero-upfront-heap-allocation deadline state (`PERF-01`) driven by an
/// abstract [`Clock`] (supporting `ShardedWheelClock`, `TokioClock`, and
/// deterministic `MockClock`) or a stack-pinned wall-clock `tokio::time::Sleep`.
///
/// - Construction (`AsyncDeadline::new`) performs **0 heap allocations** and
///   **0 timing-wheel lock acquisitions**.
/// - Wall-clock suspension pins `tokio::time::Sleep` directly on `wait_or_space`'s
///   future stack frame (`0` `Box::pin` allocations).
/// - Custom [`Clock`] timers are registered lazily on the first actual `.await`
///   suspension and reused across subsequent retry wakeups.
pub(crate) struct AsyncDeadline {
    deadline: Option<Instant>,
    clock: Option<Arc<dyn Clock>>,
    clock_waiter: Option<(Arc<ClockDeadlineState>, CancelOnDrop)>,
}

struct ClockDeadlineState {
    fired: AtomicBool,
    notify: Notify,
}

impl AsyncDeadline {
    #[inline]
    pub(crate) fn new(timeout: Duration, clock: Option<&Arc<dyn Clock>>) -> Self {
        if let Some(clk) = clock {
            let deadline = clk.now().checked_add(timeout);
            Self {
                deadline,
                clock: deadline.map(|_| Arc::clone(clk)),
                clock_waiter: None,
            }
        } else {
            Self {
                deadline: Instant::now().checked_add(timeout),
                clock: None,
                clock_waiter: None,
            }
        }
    }

    #[inline]
    pub(crate) fn is_expired(&self) -> bool {
        if let Some((ref state, _)) = self.clock_waiter
            && state.fired.load(Ordering::Acquire)
        {
            return true;
        }
        let Some(deadline) = self.deadline else {
            return false;
        };
        if let Some(ref clk) = self.clock {
            clk.now() >= deadline
        } else {
            Instant::now() >= deadline
        }
    }

    /// Waits until either `space_notified` resolves OR this deadline expires.
    ///
    /// Returns `true` if `space_notified` fired first, or `false` if the
    /// deadline elapsed.
    pub(crate) async fn wait_or_space(
        &mut self,
        space_notified: std::pin::Pin<&mut tokio::sync::futures::Notified<'_>>,
    ) -> bool {
        let Some(deadline) = self.deadline else {
            space_notified.await;
            return true;
        };

        if let Some(ref clk) = self.clock {
            if self
                .clock_waiter
                .as_ref()
                .is_some_and(|(s, _)| s.fired.load(Ordering::Acquire))
                || clk.now() >= deadline
            {
                return false;
            }
            if self.clock_waiter.is_none() {
                let state = Arc::new(ClockDeadlineState {
                    fired: AtomicBool::new(false),
                    notify: Notify::new(),
                });
                let state_cb = Arc::clone(&state);
                let sched = clk.schedule(
                    deadline,
                    Box::new(move || {
                        state_cb.fired.store(true, Ordering::Release);
                        state_cb.notify.notify_waiters();
                    }),
                );
                self.clock_waiter = Some((state, CancelOnDrop::new(Some(sched))));
            }
            let (state, _) = self
                .clock_waiter
                .as_ref()
                .expect("clock_waiter initialized above");
            if state.fired.load(Ordering::Acquire) || clk.now() >= deadline {
                return false;
            }
            let timer_notified = state.notify.notified();
            tokio::pin!(timer_notified);
            timer_notified.as_mut().enable();
            if state.fired.load(Ordering::Acquire) || clk.now() >= deadline {
                return false;
            }
            tokio::select! {
                biased;
                _ = space_notified => true,
                _ = timer_notified => false,
            }
        } else {
            if Instant::now() >= deadline {
                return false;
            }
            let sleep = tokio::time::sleep_until(tokio::time::Instant::from_std(deadline));
            tokio::pin!(sleep);
            tokio::select! {
                biased;
                _ = space_notified => true,
                _ = &mut sleep => false,
            }
        }
    }
}

/// RAII registration guard keeping `waiters` and `async_waiters` strictly
/// balanced across normal returns, timeouts, and future cancellation / `Kill`.
pub(crate) struct AsyncSpaceGuard<'a> {
    slot: &'a SpaceWaiterSlot,
    sig: &'a Arc<SpaceSignal>,
    byte_waiter: Option<(AtomicUsize, Arc<ByteWaiterState>)>,
    succeeded: AtomicBool,
}

impl<'a> AsyncSpaceGuard<'a> {
    /// Atomically retires this waiter upon a successful push, immediately
    /// removing it from `async_byte_waiters` so subsequent releases can never
    /// credit a waiter that has already succeeded (`R01`).
    #[inline]
    pub(crate) fn mark_succeeded(&self) {
        self.succeeded.store(true, Ordering::Release);
        if let Some((ref slot_atom, ref state)) = self.byte_waiter {
            let removed = {
                let mut arena = self
                    .sig
                    .async_byte_waiters
                    .lock()
                    .unwrap_or_else(|p| p.into_inner());
                let idx = slot_atom.swap(SLOT_REMOVED, Ordering::AcqRel);
                if idx != SLOT_REMOVED {
                    arena.remove(idx);
                    state.credited_bytes.store(0, Ordering::Release);
                    true
                } else {
                    false
                }
            };
            if removed {
                self.sig.async_waiters.fetch_sub(1, Ordering::AcqRel);
                self.slot.waiters.fetch_sub(1, Ordering::AcqRel);
            }
        }
    }

    /// Atomically retires this waiter upon a successful push AND performs a
    /// Dekker `SeqCst` re-check of live available queue capacity (`avail_space`)
    /// if other waiters remain, closing the race window where a release arrived
    /// between `try_push -> Ok(())` and `mark_succeeded` (`R01`).
    #[inline]
    pub(crate) fn mark_succeeded_with_space(&self, avail_space: impl FnOnce() -> (usize, usize)) {
        self.mark_succeeded();
        if self.slot.waiters.load(Ordering::Acquire) > 0 {
            std::sync::atomic::fence(Ordering::SeqCst);
            let (avail_frames, avail_bytes) = avail_space();
            if avail_frames > 0 {
                self.slot.notify_bytes_released(avail_frames, avail_bytes);
            }
        }
    }

    #[inline]
    pub(crate) fn notified(&self) -> tokio::sync::futures::Notified<'_> {
        // `R4-BUG-01`: NEVER wipe `credited_bytes` here before `try_push` runs!
        // Preserving `credited_bytes` until `mark_succeeded*()` (consumed),
        // `forward_unused_credit*()` (before re-parking after a failed `try_push`),
        // or `Drop` (cancelled/timed-out/route-switched) prevents lost wakeups.
        if let Some((_, ref state)) = self.byte_waiter {
            state.notify.notified()
        } else {
            self.sig.async_notify.notified()
        }
    }

    /// Transfers any byte/frame credit currently held by this waiter that could
    /// not be consumed right before re-parking (`R4-BUG-01`), bounded by
    /// `release_gen` so failed retries never ping-pong stale credit (`R02`).
    pub(crate) fn forward_unused_credit(&self) {
        self.forward_unused_credit_inner(None);
    }

    /// Live-capacity-aware variant of [`Self::forward_unused_credit`] (`R02`):
    /// checks current `(avail_frames, avail_bytes)` before forwarding so a full
    /// queue drops stale credit immediately with zero wakeups, and partial space
    /// only wakes peers that genuinely fit within `avail_bytes`.
    pub(crate) fn forward_unused_credit_with_space(&self, avail_frames: usize, avail_bytes: usize) {
        self.forward_unused_credit_inner(Some((avail_frames, avail_bytes)));
    }

    fn forward_unused_credit_inner(&self, live_avail: Option<(usize, usize)>) {
        let Some((_, ref state)) = self.byte_waiter else {
            return;
        };
        if state.credited_bytes.load(Ordering::Acquire) == 0 {
            return;
        }
        let mut rem_budget;
        let remaining_other_arena_len;
        {
            let arena = self
                .sig
                .async_byte_waiters
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            // Swap `credited_bytes` while holding `async_byte_waiters` so a
            // concurrent `notify_bytes_released_slow` cannot attach new credit
            // in between draining and transferring (`G17-BUG-02`).
            rem_budget = state.credited_bytes.swap(0, Ordering::AcqRel);
            if rem_budget == 0 {
                return;
            }
            let credit_gen = state.credit_gen.load(Ordering::Acquire);
            if credit_gen != 0 {
                state.last_failed_gen.store(credit_gen, Ordering::Release);
            }
            let (max_frames, allow_smallest_wake) = match live_avail {
                Some((0, _)) => {
                    // Queue has no free frame slots; stale credit cannot satisfy
                    // any waiter (even 0-byte UDP datagrams) — drop it (`R02`).
                    return;
                }
                Some((avail_frames, avail_bytes)) => {
                    rem_budget = rem_budget.min(avail_bytes);
                    (avail_frames, false)
                }
                None => (usize::MAX, true),
            };
            remaining_other_arena_len = arena.len().saturating_sub(1);
            self.transfer_credit_in_arena(
                &arena,
                Some(state),
                &mut rem_budget,
                credit_gen,
                Some(credit_gen).filter(|&g| g != 0),
                max_frames,
                allow_smallest_wake,
            );
        }
        if rem_budget > 0 && live_avail.is_none_or(|(f, b)| f > 0 && b > 0) {
            let remaining_other_async = self
                .sig
                .async_waiters
                .load(Ordering::Acquire)
                .saturating_sub(1);
            self.notify_non_byte_and_blocking(
                rem_budget,
                remaining_other_arena_len,
                remaining_other_async,
            );
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn transfer_credit_in_arena(
        &self,
        arena: &ByteWaiterArena,
        skip_self: Option<&Arc<ByteWaiterState>>,
        rem_budget: &mut usize,
        credit_gen: u64,
        filter_failed_gen: Option<u64>,
        max_frames: usize,
        allow_smallest_wake: bool,
    ) {
        let mut rem_frames = max_frames;
        let mut last_credited: Option<Arc<ByteWaiterState>> = None;
        let mut fallback_credited: Option<Arc<ByteWaiterState>> = None;
        let mut smallest_uncredited: Option<(usize, Arc<ByteWaiterState>)> = None;
        let mut skipped_larger_peer = false;
        arena.for_each(|peer| {
            if skip_self.is_some_and(|me| Arc::ptr_eq(peer, me)) {
                return true;
            }
            let cur_credit = peer.credited_bytes.load(Ordering::Acquire);
            if cur_credit != 0 {
                fallback_credited = Some(Arc::clone(peer));
                return true;
            }
            if let Some(failed_gen) = filter_failed_gen
                && peer.last_failed_gen.load(Ordering::Acquire) == failed_gen
            {
                // This peer already failed `try_push` within the exact same
                // release generation; never bounce stale credit back (`R02`).
                return true;
            }
            if rem_frames == 0 {
                skipped_larger_peer = true;
                return false;
            }
            if peer.needed_bytes <= *rem_budget {
                let credit_for_peer = peer.needed_bytes.max(1);
                if peer
                    .credited_bytes
                    .compare_exchange(0, credit_for_peer, Ordering::AcqRel, Ordering::Relaxed)
                    .is_ok()
                {
                    peer.credit_gen.store(credit_gen, Ordering::Release);
                    rem_frames = rem_frames.saturating_sub(1);
                    *rem_budget = rem_budget.saturating_sub(peer.needed_bytes);
                    last_credited = Some(Arc::clone(peer));
                    peer.notify.notify_one();
                } else {
                    fallback_credited = Some(Arc::clone(peer));
                }
            } else {
                skipped_larger_peer = true;
                if smallest_uncredited
                    .as_ref()
                    .is_none_or(|(best, _)| peer.needed_bytes < *best)
                {
                    smallest_uncredited = Some((peer.needed_bytes, Arc::clone(peer)));
                }
            }
            true
        });

        // Conserve any unallocated remainder onto a surviving credited peer
        // (either newly credited in this pass or an already-credited peer such
        // as `[A1(600), A2(1000), A3(600)]` where `A1` cancels before `A3`),
        // so chained or fragmented cancellations never evaporate credit owed
        // to a larger parked waiter behind them (`G17-BUG-02`).
        if *rem_budget > 0 && skipped_larger_peer {
            if let Some(holder) = last_credited.or(fallback_credited) {
                holder
                    .credited_bytes
                    .fetch_add(*rem_budget, Ordering::AcqRel);
                holder.credit_gen.fetch_max(credit_gen, Ordering::AcqRel);
                *rem_budget = 0;
            } else if allow_smallest_wake && let Some((_, peer)) = smallest_uncredited {
                // No credited peer survives to carry the remainder; trigger one
                // live space re-check on the smallest skipped waiter so an
                // already-empty queue cannot hang forever.
                peer.notify.notify_one();
            }
        }
    }

    fn notify_non_byte_and_blocking(
        &self,
        rem_budget: usize,
        remaining_arena_len: usize,
        remaining_async: usize,
    ) {
        if remaining_arena_len < remaining_async {
            self.sig.async_notify.notify_one();
        }
        let bw = self.sig.blocking_waiters.load(Ordering::Acquire);
        if bw > 0 {
            let should_wake_blocking = {
                let b_arena = self
                    .sig
                    .blocking_byte_waiters
                    .lock()
                    .unwrap_or_else(|p| p.into_inner());
                if b_arena.is_empty() || b_arena.len() < bw {
                    true
                } else {
                    let mut fits = false;
                    b_arena.for_each(|needed| {
                        if needed <= rem_budget {
                            fits = true;
                            return false;
                        }
                        true
                    });
                    fits
                }
            };
            if should_wake_blocking {
                self.sig.wake_blocking_all();
            }
        }
    }
}

impl Drop for AsyncSpaceGuard<'_> {
    fn drop(&mut self) {
        let succeeded = self.succeeded.load(Ordering::Acquire);
        if let Some((slot_atom, state)) = self.byte_waiter.take() {
            let mut rem_budget = 0usize;
            let mut remaining_arena_len = 0usize;
            let removed = {
                let mut arena = self
                    .sig
                    .async_byte_waiters
                    .lock()
                    .unwrap_or_else(|p| p.into_inner());
                let slot_idx = slot_atom.swap(SLOT_REMOVED, Ordering::AcqRel);
                if slot_idx == SLOT_REMOVED {
                    false
                } else {
                    // Remove from arena and atomically harvest `credited_bytes`
                    // under the same `async_byte_waiters` mutex so a racing
                    // `notify_bytes_released_slow` can never attach new credit
                    // to a waiter that is already mid-drop (`G17-BUG-02`).
                    arena.remove(slot_idx);
                    rem_budget = state.credited_bytes.swap(0, Ordering::AcqRel);
                    let credit_gen = state.credit_gen.load(Ordering::Acquire);
                    remaining_arena_len = arena.len();

                    if !succeeded && rem_budget > 0 {
                        self.transfer_credit_in_arena(
                            &arena,
                            None,
                            &mut rem_budget,
                            credit_gen,
                            None,
                            usize::MAX,
                            true,
                        );
                    }
                    true
                }
            };
            if !removed {
                return;
            }
            let prev_async = self.sig.async_waiters.fetch_sub(1, Ordering::AcqRel);
            self.slot.waiters.fetch_sub(1, Ordering::AcqRel);

            if !succeeded && rem_budget > 0 {
                let remaining_async = prev_async.saturating_sub(1);
                self.notify_non_byte_and_blocking(rem_budget, remaining_arena_len, remaining_async);
            }
        } else {
            let prev_async = self.sig.async_waiters.fetch_sub(1, Ordering::AcqRel);
            self.slot.waiters.fetch_sub(1, Ordering::AcqRel);
            if !succeeded {
                if prev_async > 1 {
                    self.sig.async_notify.notify_one();
                }
                let bw = self.sig.blocking_waiters.load(Ordering::Acquire);
                if bw > 0 {
                    self.sig.wake_blocking_counted(1, bw);
                }
            }
        }
    }
}

/// RAII registration guard keeping `waiters` and `blocking_waiters` strictly
/// balanced across normal returns, timeouts, and panics.
pub(crate) struct BlockingSpaceGuard<'a> {
    slot: &'a SpaceWaiterSlot,
    sig: &'a Arc<SpaceSignal>,
    byte_waiter_slot: Option<usize>,
    succeeded: bool,
}

impl<'a> BlockingSpaceGuard<'a> {
    #[inline]
    pub(crate) fn mark_succeeded(&mut self) {
        self.succeeded = true;
    }

    #[inline]
    pub(crate) fn weak_signal(&self) -> std::sync::Weak<SpaceSignal> {
        Arc::downgrade(self.sig)
    }

    #[inline]
    pub(crate) fn snapshot_gen(&self) -> u64 {
        *self
            .sig
            .blocking_mu
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// Parks the calling OS thread until `blocking_gen != observed_gen` or
    /// `timeout` elapses (or unconditionally until woken if `timeout` is `None`).
    pub(crate) fn wait_changed(&self, observed_gen: u64, timeout: Option<Duration>) -> bool {
        let guard = self
            .sig
            .blocking_mu
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if *guard != observed_gen {
            return true;
        }
        match timeout {
            None => {
                drop(
                    self.sig
                        .blocking_cv
                        .wait(guard)
                        .unwrap_or_else(|poisoned| poisoned.into_inner()),
                );
                true
            }
            Some(rem) => {
                if rem.is_zero() {
                    return false;
                }
                let (_g, res) = self
                    .sig
                    .blocking_cv
                    .wait_timeout(guard, rem)
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                !res.timed_out()
            }
        }
    }
}

impl Drop for BlockingSpaceGuard<'_> {
    fn drop(&mut self) {
        let was_byte_waiter = self.byte_waiter_slot.is_some();
        let mut remaining_blocking_bytes = false;
        if let Some(slot_idx) = self.byte_waiter_slot.take() {
            let mut arena = self
                .sig
                .blocking_byte_waiters
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            arena.remove(slot_idx);
            remaining_blocking_bytes = !arena.is_empty();
        }
        let prev_blocking = self.sig.blocking_waiters.fetch_sub(1, Ordering::AcqRel);
        self.slot.waiters.fetch_sub(1, Ordering::AcqRel);
        if !self.succeeded {
            if !was_byte_waiter && self.sig.async_waiters.load(Ordering::Acquire) > 0 {
                self.sig.async_notify.notify_one();
            }
            if prev_blocking > 1 {
                if remaining_blocking_bytes
                    || !self
                        .sig
                        .blocking_byte_waiters
                        .lock()
                        .unwrap_or_else(|p| p.into_inner())
                        .is_empty()
                {
                    self.sig.wake_blocking_all();
                } else {
                    self.sig.wake_blocking_counted(1, prev_blocking - 1);
                }
            }
        }
    }
}

/// Compact, zero-allocation-when-idle backpressure waiter slot.
pub(crate) struct SpaceWaiterSlot {
    waiters: AtomicUsize,
    signal: OnceLock<Arc<SpaceSignal>>,
}

impl SpaceWaiterSlot {
    #[inline]
    pub(crate) const fn new() -> Self {
        Self {
            waiters: AtomicUsize::new(0),
            signal: OnceLock::new(),
        }
    }

    #[cfg(test)]
    #[inline]
    pub(crate) fn waiter_count(&self) -> usize {
        self.waiters.load(Ordering::Acquire)
    }

    #[cfg(test)]
    #[inline]
    pub(crate) fn is_signal_allocated(&self) -> bool {
        self.signal.get().is_some()
    }

    #[inline]
    fn get_or_init_signal(&self) -> &Arc<SpaceSignal> {
        self.signal.get_or_init(|| Arc::new(SpaceSignal::new()))
    }

    /// Registers an async waiter. Initializes `signal` and increments
    /// `sig.async_waiters` (`Relaxed`, `PERF-02`) strictly BEFORE the `SeqCst`
    /// increment of `self.waiters`, pairing with `self.waiters.load(SeqCst)` on
    /// the release side.
    pub(crate) fn enter_async(&self) -> AsyncSpaceGuard<'_> {
        let sig = self.get_or_init_signal();
        sig.async_waiters.fetch_add(1, Ordering::Relaxed);
        self.waiters.fetch_add(1, Ordering::SeqCst);
        AsyncSpaceGuard {
            slot: self,
            sig,
            byte_waiter: None,
            succeeded: AtomicBool::new(false),
        }
    }

    /// Registers a byte-budget-aware async waiter (`S3P-13`, `PERF-02`, `PERF-03`)
    /// with a single `Arc<ByteWaiterState>` and `O(1)` slot arena insertion.
    pub(crate) fn enter_async_bytes(&self, needed_bytes: usize) -> AsyncSpaceGuard<'_> {
        let sig = self.get_or_init_signal();
        let state = Arc::new(ByteWaiterState {
            needed_bytes,
            notify: Notify::new(),
            credited_bytes: AtomicUsize::new(0),
            credit_gen: AtomicU64::new(0),
            last_failed_gen: AtomicU64::new(0),
        });
        let slot_idx = {
            let mut arena = sig
                .async_byte_waiters
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            arena.insert(Arc::clone(&state))
        };
        sig.async_waiters.fetch_add(1, Ordering::Relaxed);
        self.waiters.fetch_add(1, Ordering::SeqCst);
        AsyncSpaceGuard {
            slot: self,
            sig,
            byte_waiter: Some((AtomicUsize::new(slot_idx), state)),
            succeeded: AtomicBool::new(false),
        }
    }

    /// Registers a blocking OS-thread waiter (`PERF-02`).
    pub(crate) fn enter_blocking(&self) -> BlockingSpaceGuard<'_> {
        let sig = self.get_or_init_signal();
        sig.blocking_waiters.fetch_add(1, Ordering::Relaxed);
        self.waiters.fetch_add(1, Ordering::SeqCst);
        BlockingSpaceGuard {
            slot: self,
            sig,
            byte_waiter_slot: None,
            succeeded: false,
        }
    }

    /// Registers a byte-budget-aware blocking OS-thread waiter (`S3P-13`, `PERF-02`, `PERF-03`).
    pub(crate) fn enter_blocking_bytes(&self, needed_bytes: usize) -> BlockingSpaceGuard<'_> {
        let sig = self.get_or_init_signal();
        let slot_idx = {
            let mut arena = sig
                .blocking_byte_waiters
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            arena.insert(needed_bytes)
        };
        sig.blocking_waiters.fetch_add(1, Ordering::Relaxed);
        self.waiters.fetch_add(1, Ordering::SeqCst);
        BlockingSpaceGuard {
            slot: self,
            sig,
            byte_waiter_slot: Some(slot_idx),
            succeeded: false,
        }
    }

    /// Wakes waiters after `freed` capacity slots were released.
    ///
    /// Pass `usize::MAX` to wake all async waiters.
    #[inline]
    pub(crate) fn notify_released(&self, freed: usize) {
        if self.waiters.load(Ordering::SeqCst) != 0 {
            self.notify_released_slow(freed);
        }
    }

    #[cold]
    #[inline(never)]
    fn notify_released_slow(&self, freed: usize) {
        let Some(sig) = self.signal.get() else {
            return;
        };
        let async_w = sig.async_waiters.load(Ordering::Acquire);
        if async_w > 0 {
            if freed == usize::MAX || freed >= async_w || freed >= 8 {
                sig.async_notify.notify_waiters();
            } else {
                for _ in 0..freed {
                    sig.async_notify.notify_one();
                }
            }
        }
        let blocking_w = sig.blocking_waiters.load(Ordering::Acquire);
        if blocking_w > 0 {
            sig.wake_blocking_counted(freed, blocking_w);
        }
    }

    /// Wakes ALL waiting producers immediately on close / shutdown / promotion.
    #[inline]
    pub(crate) fn notify_closed(&self) {
        if self.waiters.load(Ordering::SeqCst) != 0 {
            self.notify_closed_slow();
        }
    }

    /// Wakes only byte-budget waiters whose `needed_bytes` fit within the
    /// currently available `(avail_frames, avail_bytes)` (`S3P-13`).
    #[inline]
    pub(crate) fn notify_bytes_released(&self, avail_frames: usize, avail_bytes: usize) {
        if self.waiters.load(Ordering::SeqCst) != 0 {
            self.notify_bytes_released_slow(avail_frames, avail_bytes);
        }
    }

    #[cold]
    #[inline(never)]
    fn notify_bytes_released_slow(&self, avail_frames: usize, avail_bytes: usize) {
        if avail_frames == 0 {
            return;
        }
        let Some(sig) = self.signal.get() else {
            return;
        };
        let mut rem_frames = avail_frames;
        let mut rem_bytes = avail_bytes;

        if sig.async_waiters.load(Ordering::Acquire) > 0 {
            let arena = sig
                .async_byte_waiters
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            let release_gen = sig
                .release_gen
                .fetch_add(1, Ordering::Relaxed)
                .wrapping_add(1);
            let release_gen = if release_gen == 0 {
                sig.release_gen
                    .fetch_add(1, Ordering::Relaxed)
                    .wrapping_add(1)
            } else {
                release_gen
            };
            if arena.is_empty() {
                sig.async_notify.notify_waiters();
            } else {
                let mut last_newly_credited: Option<Arc<ByteWaiterState>> = None;
                let mut fallback_credited: Option<Arc<ByteWaiterState>> = None;
                let mut skipped_larger_waiter = false;
                arena.for_each(|w| {
                    if rem_frames == 0 {
                        if w.credited_bytes.load(Ordering::Relaxed) == 0 {
                            skipped_larger_waiter = true;
                        }
                        return false;
                    }
                    if w.needed_bytes <= rem_bytes {
                        let base_credit = w.needed_bytes.max(1);
                        let newly_credited = w
                            .credited_bytes
                            .compare_exchange(0, base_credit, Ordering::AcqRel, Ordering::Acquire)
                            .is_ok();
                        w.credit_gen.store(release_gen, Ordering::Release);
                        // Always wake the matching waiter even when `newly_credited == false`:
                        // per `R4-BUG-01`, an already-credited waiter preserves `credited_bytes > 0`
                        // across a failed `try_push` until `forward_unused_credit()` runs. If space
                        // is released during `[try_push Err, forward_unused_credit)`, skipping
                        // `notify_one()` would lose the Dekker wakeup and hang the waiter forever
                        // on an empty queue. (`Notify::notify_one()` merely stores 1 binary permit.)
                        w.notify.notify_one();
                        if newly_credited {
                            rem_frames -= 1;
                            rem_bytes -= w.needed_bytes;
                            last_newly_credited = Some(Arc::clone(w));
                        } else {
                            fallback_credited = Some(Arc::clone(w));
                        }
                    } else {
                        if w.credited_bytes.load(Ordering::Relaxed) == 0 {
                            skipped_larger_waiter = true;
                        } else {
                            fallback_credited = Some(Arc::clone(w));
                        }
                    }
                    true
                });

                // Whenever unallocated `rem_bytes > 0` remains AND a larger
                // uncredited waiter sits behind smaller credited waiters (even
                // when `rem_frames > 0`, e.g. `avail_frames = 16, avail_bytes = 1500`
                // with `[A1(600), A2(1000)]`), conserve the byte remainder onto
                // a credited waiter so its cancellation or failed retry forwards
                // the full budget to `A2` (`G17-BUG-02`).
                if rem_bytes > 0 && skipped_larger_waiter {
                    if let Some(last) = last_newly_credited {
                        last.credited_bytes.fetch_add(rem_bytes, Ordering::AcqRel);
                        last.credit_gen.store(release_gen, Ordering::Release);
                    } else if let Some(holder) = fallback_credited {
                        holder
                            .credited_bytes
                            .fetch_max(avail_bytes, Ordering::AcqRel);
                        holder.credit_gen.store(release_gen, Ordering::Release);
                    }
                }

                // Also notify any non-byte slot waiters sharing this slot.
                if arena.len() < sig.async_waiters.load(Ordering::Relaxed) {
                    sig.async_notify.notify_waiters();
                }
            }
        }

        let blocking_w = sig.blocking_waiters.load(Ordering::Acquire);
        if blocking_w > 0 && rem_frames > 0 {
            let wake_blocking = {
                let arena = sig
                    .blocking_byte_waiters
                    .lock()
                    .unwrap_or_else(|p| p.into_inner());
                if arena.is_empty() || arena.len() < blocking_w {
                    true
                } else {
                    let mut count = 0usize;
                    let mut rf = rem_frames;
                    let mut rb = rem_bytes;
                    arena.for_each(|needed| {
                        if rf == 0 {
                            return false;
                        }
                        if needed <= rb {
                            count += 1;
                            rf -= 1;
                            rb -= needed;
                        }
                        true
                    });
                    count > 0
                }
            };
            if wake_blocking {
                sig.wake_blocking_all();
            }
        }
    }

    #[cold]
    #[inline(never)]
    fn notify_closed_slow(&self) {
        let Some(sig) = self.signal.get() else {
            return;
        };
        if sig.async_waiters.load(Ordering::Acquire) > 0 {
            sig.async_notify.notify_waiters();
            let arena = sig
                .async_byte_waiters
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            arena.for_each(|w| {
                w.notify.notify_one();
                true
            });
        }
        if sig.blocking_waiters.load(Ordering::Acquire) > 0 {
            sig.wake_blocking_all();
        }
    }

    /// Async backpressure retry loop for a single bounded target (`PERF-01`).
    pub(crate) async fn wait_and_retry_async<Item, F>(
        &self,
        item: &mut Option<Item>,
        full_err: SendError,
        timeout: Option<Duration>,
        clock: Option<&Arc<dyn Clock>>,
        mut try_push: F,
    ) -> Result<(), SendError>
    where
        F: FnMut(Item) -> Result<(), (SendError, Item)>,
    {
        // `PERF-01`: Optimistic zero-allocation attempt before initializing
        // `SpaceSignal`, incrementing `waiters`, or constructing `AsyncDeadline`.
        let first = item
            .take()
            .expect("wait_and_retry_async item must be present");
        match try_push(first) {
            Ok(()) => return Ok(()),
            Err((err, returned)) if err == full_err => {
                if timeout == Some(Duration::ZERO) {
                    return Err(full_err);
                }
                *item = Some(returned);
            }
            Err((err, _)) => return Err(err),
        }

        let mut deadline = timeout.map(|dur| AsyncDeadline::new(dur, clock));
        let guard = self.enter_async();

        loop {
            let space_notified = guard.notified();
            tokio::pin!(space_notified);
            space_notified.as_mut().enable();
            std::sync::atomic::fence(Ordering::SeqCst);

            let current = item
                .take()
                .expect("wait_and_retry_async item must be present before retry");
            match try_push(current) {
                Ok(()) => {
                    guard.mark_succeeded();
                    return Ok(());
                }
                Err((err, returned)) if err == full_err => {
                    *item = Some(returned);
                }
                Err((err, _)) => return Err(err),
            }

            if let Some(ref mut dl) = deadline {
                if dl.is_expired() {
                    return Err(full_err);
                }
                let got_space = dl.wait_or_space(space_notified).await;
                if !got_space {
                    // One last attempt in case space was released concurrently with timeout.
                    let current = item
                        .take()
                        .expect("wait_and_retry_async item must be present on final retry");
                    return match try_push(current) {
                        Ok(()) => {
                            guard.mark_succeeded();
                            Ok(())
                        }
                        Err((err, _)) => Err(err),
                    };
                }
            } else {
                space_notified.await;
            }
        }
    }

    /// Blocking OS-thread backpressure retry loop for a single bounded target,
    /// supporting both real-time clocks (zero extra alloc) and custom virtual
    /// clocks such as `MockClock` (zero real sleep, zero polling).
    pub(crate) fn wait_and_retry_blocking<Item, F>(
        &self,
        item: &mut Option<Item>,
        full_err: SendError,
        timeout: Duration,
        clock: &Arc<dyn Clock>,
        uses_custom_clock: bool,
        mut try_push: F,
    ) -> Result<(), SendError>
    where
        F: FnMut(Item) -> Result<(), (SendError, Item)>,
    {
        let now = clock.now();
        let deadline = now.checked_add(timeout);
        let mut guard = self.enter_blocking();

        let expired = if uses_custom_clock && let Some(dl) = deadline {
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
            Some((flag, CancelOnDrop::new(Some(sched))))
        } else {
            None
        };

        loop {
            let observed_gen = guard.snapshot_gen();
            std::sync::atomic::fence(Ordering::SeqCst);

            let current = item
                .take()
                .expect("wait_and_retry_blocking item must be present before retry");
            match try_push(current) {
                Ok(()) => {
                    guard.mark_succeeded();
                    return Ok(());
                }
                Err((err, returned)) if err == full_err => {
                    *item = Some(returned);
                }
                Err((err, _)) => return Err(err),
            }

            if let Some((ref flag, _)) = expired {
                if flag.load(Ordering::Acquire) || deadline.is_some_and(|dl| clock.now() >= dl) {
                    // `try_push` at the top of this loop iteration already ran after
                    // the preceding wait woke up, so returning `full_err` here matches
                    // wall-clock deadline semantics without executing a duplicate retry.
                    return Err(full_err);
                }
                // Bounded 50ms periodic wake-up re-checks `try_push` / shutdown
                // without ever expiring the virtual deadline (`R2-BUG-07`).
                let _ = guard.wait_changed(observed_gen, Some(Duration::from_millis(50)));
            } else if let Some(dl) = deadline {
                let cur_now = clock.now();
                if cur_now >= dl {
                    return Err(full_err);
                }
                let rem = dl.saturating_duration_since(cur_now);
                if !guard.wait_changed(observed_gen, Some(rem)) {
                    let current = item
                        .take()
                        .expect("wait_and_retry_blocking item must be present on final retry");
                    return match try_push(current) {
                        Ok(()) => {
                            guard.mark_succeeded();
                            Ok(())
                        }
                        Err((err, _)) => Err(err),
                    };
                }
            } else {
                // `Duration::MAX` overflow -> wait with periodic re-check until
                // space opens, target closes, or system shuts down (`R2-BUG-07`).
                let _ = guard.wait_changed(observed_gen, Some(Duration::from_millis(50)));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::future::Future;
    use std::pin::pin;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::task::{Context, Poll, Wake, Waker};
    use std::thread;
    use std::time::Duration;

    use crate::config::MailboxPolicy;
    use crate::error::SendError;
    use crate::mailbox::{Priority, PriorityQueueBackend, StackBatch};
    use crate::runtime::clock::Clock;

    struct FlagWaker(AtomicBool);
    impl Wake for FlagWaker {
        fn wake(self: Arc<Self>) {
            self.0.store(true, Ordering::Release);
        }
        fn wake_by_ref(self: &Arc<Self>) {
            self.0.store(true, Ordering::Release);
        }
    }

    fn test_waker() -> (Arc<FlagWaker>, Waker) {
        let f = Arc::new(FlagWaker(AtomicBool::new(false)));
        let w = Waker::from(Arc::clone(&f));
        (f, w)
    }

    #[test]
    fn zero_overhead_fast_path_leaves_space_signal_unallocated() {
        for policy in [
            MailboxPolicy::StrictFifo,
            MailboxPolicy::BoundedRing(4),
            MailboxPolicy::UnorderedSharded,
        ] {
            let q = PriorityQueueBackend::<u32>::with_policy(Some(4), policy);
            for i in 0..32u32 {
                assert!(q.push_for_control_block(i, Priority::Normal).is_ok());
                assert_eq!(q.pop(), Some(i));
            }
            assert!(!q.space_waiter_slot().is_signal_allocated());
            assert_eq!(q.space_waiter_slot().waiter_count(), 0);
        }
    }

    #[test]
    fn bounded_async_backpressure_wakes_on_pop_batch_pop_close_and_cancel_miri_safe() {
        // 1. Single pop wakes parked async waiter on BoundedRing
        let q = PriorityQueueBackend::<u32>::with_policy(Some(2), MailboxPolicy::BoundedRing(2));
        assert!(q.push_for_control_block(1, Priority::Normal).is_ok());
        assert!(q.push_for_control_block(2, Priority::Normal).is_ok());
        assert_eq!(
            q.push_for_control_block(3, Priority::Normal).unwrap_err().0,
            SendError::MailboxFull
        );

        let (flag, waker) = test_waker();
        let mut cx = Context::from_waker(&waker);
        let mut pending = Some(3u32);
        {
            let mut fut = pin!(q.space_waiter_slot().wait_and_retry_async(
                &mut pending,
                SendError::MailboxFull,
                None,
                None,
                |v| q.push_for_control_block(v, Priority::Normal),
            ));
            assert_eq!(fut.as_mut().poll(&mut cx), Poll::Pending);
            assert_eq!(q.space_waiter_slot().waiter_count(), 1);
            assert!(!flag.0.load(Ordering::Acquire));

            // Consumer pops 1 item -> wakes waiter immediately!
            assert_eq!(q.pop(), Some(1));
            assert!(flag.0.load(Ordering::Acquire));
            assert_eq!(fut.as_mut().poll(&mut cx), Poll::Ready(Ok(())));
        }
        assert_eq!(q.space_waiter_slot().waiter_count(), 0);
        assert_eq!(q.pop(), Some(2));
        assert_eq!(q.pop(), Some(3));

        // 2. fill_normal_batch wakes multiple parked waiters and drop-cancel cleans waiter_count
        assert!(q.push_for_control_block(10, Priority::Normal).is_ok());
        assert!(q.push_for_control_block(20, Priority::Normal).is_ok());
        let (f1, w1) = test_waker();
        let (f2, w2) = test_waker();
        let mut cx1 = Context::from_waker(&w1);
        let mut cx2 = Context::from_waker(&w2);
        let mut p1 = Some(30u32);
        let mut p2 = Some(40u32);
        {
            let mut fut1 = pin!(q.space_waiter_slot().wait_and_retry_async(
                &mut p1,
                SendError::MailboxFull,
                None,
                None,
                |v| q.push_for_control_block(v, Priority::Normal),
            ));
            let mut fut2 = pin!(q.space_waiter_slot().wait_and_retry_async(
                &mut p2,
                SendError::MailboxFull,
                None,
                None,
                |v| q.push_for_control_block(v, Priority::Normal),
            ));
            assert_eq!(fut1.as_mut().poll(&mut cx1), Poll::Pending);
            assert_eq!(fut2.as_mut().poll(&mut cx2), Poll::Pending);
            assert_eq!(q.space_waiter_slot().waiter_count(), 2);

            let mut batch = StackBatch::<u32, 4>::new();
            assert_eq!(q.fill_normal_batch(&mut batch, 4, |_| true), 2);
            assert_eq!(batch.pop_front(), Some(10));
            assert_eq!(batch.pop_front(), Some(20));
            assert!(f1.0.load(Ordering::Acquire));
            assert!(f2.0.load(Ordering::Acquire));
            assert_eq!(fut1.as_mut().poll(&mut cx1), Poll::Ready(Ok(())));
            // Drop fut2 without polling -> waiter_count must return to 0!
        }
        assert_eq!(q.space_waiter_slot().waiter_count(), 0);
        assert_eq!(q.pop(), Some(30));

        // 3. close() immediately wakes parked async waiter with ActorStopped
        assert!(q.push_for_control_block(50, Priority::Normal).is_ok());
        assert!(q.push_for_control_block(60, Priority::Normal).is_ok());
        let (fc, wc) = test_waker();
        let mut cxc = Context::from_waker(&wc);
        let mut pc = Some(70u32);
        {
            let mut fut = pin!(q.space_waiter_slot().wait_and_retry_async(
                &mut pc,
                SendError::MailboxFull,
                None,
                None,
                |v| q.push_for_control_block(v, Priority::Normal),
            ));
            assert_eq!(fut.as_mut().poll(&mut cxc), Poll::Pending);
            q.close();
            assert!(fc.0.load(Ordering::Acquire));
            assert_eq!(
                fut.as_mut().poll(&mut cxc),
                Poll::Ready(Err(SendError::ActorStopped))
            );
        }
        assert_eq!(q.space_waiter_slot().waiter_count(), 0);
    }

    #[derive(Debug)]
    struct StdRealClock;
    impl Clock for StdRealClock {
        fn now(&self) -> std::time::Instant {
            std::time::Instant::now()
        }
        fn schedule(
            &self,
            _deadline: std::time::Instant,
            _task: Box<dyn FnOnce() + Send + 'static>,
        ) -> crate::runtime::Scheduled {
            unreachable!("real-time blocking wait does not schedule timers")
        }
    }

    #[test]
    fn bounded_blocking_backpressure_wakes_on_pop_and_close_miri_safe() {
        let q = Arc::new(PriorityQueueBackend::<u32>::with_policy(
            Some(1),
            MailboxPolicy::StrictFifo,
        ));
        assert!(q.push_for_control_block(1, Priority::Normal).is_ok());

        let q_prod = Arc::clone(&q);
        let clock: Arc<dyn Clock> = Arc::new(StdRealClock);
        let clk_prod = Arc::clone(&clock);
        let prod = thread::spawn(move || {
            let mut item = Some(2u32);
            q_prod.space_waiter_slot().wait_and_retry_blocking(
                &mut item,
                SendError::MailboxFull,
                Duration::from_secs(5),
                &clk_prod,
                false,
                |v| q_prod.push_for_control_block(v, Priority::Normal),
            )
        });

        while q.space_waiter_slot().waiter_count() == 0 {
            thread::yield_now();
        }
        assert_eq!(q.pop(), Some(1));
        assert_eq!(prod.join().unwrap(), Ok(()));
        assert_eq!(q.pop(), Some(2));
        assert_eq!(q.space_waiter_slot().waiter_count(), 0);

        // Close wakes blocking waiter with ActorStopped
        assert!(q.push_for_control_block(3, Priority::Normal).is_ok());
        let q_prod2 = Arc::clone(&q);
        let clk_prod2 = Arc::clone(&clock);
        let prod2 = thread::spawn(move || {
            let mut item = Some(4u32);
            q_prod2.space_waiter_slot().wait_and_retry_blocking(
                &mut item,
                SendError::MailboxFull,
                Duration::from_secs(5),
                &clk_prod2,
                false,
                |v| q_prod2.push_for_control_block(v, Priority::Normal),
            )
        });
        while q.space_waiter_slot().waiter_count() == 0 {
            thread::yield_now();
        }
        q.close();
        assert_eq!(prod2.join().unwrap(), Err(SendError::ActorStopped));
        assert_eq!(q.space_waiter_slot().waiter_count(), 0);
    }

    #[test]
    fn byte_waiter_cancellation_and_already_woken_do_not_starve_peers_miri_safe() {
        let slot = super::SpaceWaiterSlot::new();
        let (f1, w1) = test_waker();
        let (f2, w2) = test_waker();
        let mut cx1 = Context::from_waker(&w1);
        let mut cx2 = Context::from_waker(&w2);

        // 1. Register two async byte waiters (100B each).
        {
            let g1 = slot.enter_async_bytes(100);
            let g2 = slot.enter_async_bytes(100);
            let mut n1 = pin!(g1.notified());
            let mut n2 = pin!(g2.notified());
            assert_eq!(n1.as_mut().poll(&mut cx1), Poll::Pending);
            assert_eq!(n2.as_mut().poll(&mut cx2), Poll::Pending);

            // Release 100B -> wakes waiter 1 (`g1`), leaves waiter 2 (`g2`) parked.
            slot.notify_bytes_released(1, 100);
            assert!(f1.0.load(Ordering::Acquire));
            assert!(!f2.0.load(Ordering::Acquire));

            // Second 100B release while `g1` has NOT yet dropped / re-parked:
            // `g1` is already credited, so it MUST NOT steal the second 100B
            // budget — waiter 2 (`g2`) MUST be woken immediately!
            slot.notify_bytes_released(1, 100);
            assert!(
                f2.0.load(Ordering::Acquire),
                "already-woken waiter must not steal byte budget from parked peer"
            );
        }
        assert_eq!(slot.waiter_count(), 0);

        // 2. Drop-forwarding: if woken waiter 1 (`g5`) is cancelled before consuming space,
        //    dropping `g5` MUST forward its 100B wakeup to parked waiter 2 (`g6`)!
        let (f5, w5) = test_waker();
        let (f6, w6) = test_waker();
        let mut cx5 = Context::from_waker(&w5);
        let mut cx6 = Context::from_waker(&w6);
        {
            let g5 = slot.enter_async_bytes(100);
            let g6 = slot.enter_async_bytes(100);
            let mut n5 = Box::pin(g5.notified());
            let mut n6 = Box::pin(g6.notified());
            assert_eq!(n5.as_mut().poll(&mut cx5), Poll::Pending);
            assert_eq!(n6.as_mut().poll(&mut cx6), Poll::Pending);

            slot.notify_bytes_released(1, 100);
            assert!(f5.0.load(Ordering::Acquire));
            assert!(!f6.0.load(Ordering::Acquire));

            // Cancel waiter 1 (`g5`) without calling `mark_succeeded()`.
            drop(n5);
            drop(g5);
            assert!(
                f6.0.load(Ordering::Acquire),
                "dropping cancelled byte waiter must forward wakeup to fitting peer"
            );
            drop(n6);
            drop(g6);
        }
        assert_eq!(slot.waiter_count(), 0);
    }

    #[test]
    fn bug04_small_cancelled_byte_waiter_never_poisons_or_wakes_large_peers() {
        let slot = super::SpaceWaiterSlot::new();
        let (_f_small1, w_small1) = test_waker();
        let (f_big, w_big) = test_waker();
        let (f_small2, w_small2) = test_waker();
        let (f_small3, w_small3) = test_waker();
        let mut cx_s1 = Context::from_waker(&w_small1);
        let mut cx_big = Context::from_waker(&w_big);
        let mut cx_s2 = Context::from_waker(&w_small2);
        let mut cx_s3 = Context::from_waker(&w_small3);

        // Case A: Uncredited small waiter times out (`released_credit == 0`).
        // Zero peers (neither 1 MiB nor 64 B) may be woken or have `credited_bytes` polluted!
        {
            let g_s1 = slot.enter_async_bytes(64);
            let g_big = slot.enter_async_bytes(1024 * 1024);
            let g_s2 = slot.enter_async_bytes(64);
            let g_s3 = slot.enter_async_bytes(64);

            let mut n_s1 = Box::pin(g_s1.notified());
            let mut n_big = Box::pin(g_big.notified());
            let mut n_s2 = Box::pin(g_s2.notified());
            let mut n_s3 = Box::pin(g_s3.notified());
            assert_eq!(n_s1.as_mut().poll(&mut cx_s1), Poll::Pending);
            assert_eq!(n_big.as_mut().poll(&mut cx_big), Poll::Pending);
            assert_eq!(n_s2.as_mut().poll(&mut cx_s2), Poll::Pending);
            assert_eq!(n_s3.as_mut().poll(&mut cx_s3), Poll::Pending);

            // Cancel `g_s1` with 0 bytes released so far.
            drop(n_s1);
            drop(g_s1);
            assert!(
                !f_big.0.load(Ordering::Acquire),
                "1 MiB waiter must stay parked"
            );
            assert!(
                !f_small2.0.load(Ordering::Acquire),
                "peer 2 must stay parked"
            );
            assert!(
                !f_small3.0.load(Ordering::Acquire),
                "peer 3 must stay parked"
            );

            // Now release exactly (1 frame, 64B): ONLY `g_s2` must wake (`g_s3` must NOT wake,
            // proving `g_s2`'s `credited_bytes` was NOT polluted to non-zero by `g_s1::drop`!).
            slot.notify_bytes_released(1, 64);
            assert!(!f_big.0.load(Ordering::Acquire));
            assert!(
                f_small2.0.load(Ordering::Acquire),
                "exact 64B release must wake g_s2"
            );
            assert!(
                !f_small3.0.load(Ordering::Acquire),
                "g_s2 must deduct 64B cleanly so g_s3 is not woken"
            );

            // Now cancel `g_s2` (which holds 64B credit): it MUST forward its 64B credit
            // to `g_s3` (64B <= 64B) while STILL leaving `g_big` (1 MiB) asleep!
            drop(n_s2);
            drop(g_s2);
            assert!(
                !f_big.0.load(Ordering::Acquire),
                "64B credit transfer must not spuriously wake 1 MiB waiter"
            );
            assert!(
                f_small3.0.load(Ordering::Acquire),
                "64B credit transfer must wake fitting 64B peer g_s3"
            );
        }
        assert_eq!(slot.waiter_count(), 0);

        // Case B: `(1 frame, 1 MiB)` freed when a 64B waiter sits ahead of a 1 MiB waiter.
        // If the 64B waiter cancels without consuming the frame, the full 1 MiB remainder
        // MUST transfer to the 1 MiB waiter so it never starves!
        let (fa, wa) = test_waker();
        let (fb, wb) = test_waker();
        let mut cxa = Context::from_waker(&wa);
        let mut cxb = Context::from_waker(&wb);
        {
            let ga = slot.enter_async_bytes(64);
            let gb = slot.enter_async_bytes(1024 * 1024);
            let mut na = Box::pin(ga.notified());
            let mut nb = Box::pin(gb.notified());
            assert_eq!(na.as_mut().poll(&mut cxa), Poll::Pending);
            assert_eq!(nb.as_mut().poll(&mut cxb), Poll::Pending);

            slot.notify_bytes_released(1, 1024 * 1024);
            assert!(fa.0.load(Ordering::Acquire));
            assert!(!fb.0.load(Ordering::Acquire));

            drop(na);
            drop(ga);
            assert!(
                fb.0.load(Ordering::Acquire),
                "1-frame 1 MiB release conserved across cancelled 64B head waiter must wake 1 MiB peer"
            );
        }
        assert_eq!(slot.waiter_count(), 0);
    }

    type ScheduledCb = (std::time::Instant, Box<dyn FnOnce() + Send + 'static>);

    struct CountingClock {
        base: std::time::Instant,
        offset_ms: AtomicUsize,
        schedules: AtomicUsize,
        callbacks: std::sync::Mutex<Vec<ScheduledCb>>,
    }

    impl std::fmt::Debug for CountingClock {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.debug_struct("CountingClock").finish()
        }
    }

    impl CountingClock {
        fn new() -> Arc<Self> {
            Arc::new(Self {
                base: std::time::Instant::now(),
                offset_ms: AtomicUsize::new(0),
                schedules: AtomicUsize::new(0),
                callbacks: std::sync::Mutex::new(Vec::new()),
            })
        }

        fn advance(&self, dur: Duration) {
            self.offset_ms
                .fetch_add(dur.as_millis() as usize, Ordering::AcqRel);
            let now = self.now();
            let mut due = Vec::new();
            {
                let mut guard = self.callbacks.lock().unwrap();
                let mut i = 0;
                while i < guard.len() {
                    if guard[i].0 <= now {
                        due.push(guard.remove(i).1);
                    } else {
                        i += 1;
                    }
                }
            }
            for cb in due {
                cb();
            }
        }
    }

    impl Clock for CountingClock {
        fn now(&self) -> std::time::Instant {
            self.base + Duration::from_millis(self.offset_ms.load(Ordering::Acquire) as u64)
        }
        fn schedule(
            &self,
            deadline: std::time::Instant,
            task: Box<dyn FnOnce() + Send + 'static>,
        ) -> crate::runtime::Scheduled {
            self.schedules.fetch_add(1, Ordering::Relaxed);
            self.callbacks.lock().unwrap().push((deadline, task));
            crate::runtime::Scheduled::cancelled()
        }
    }

    #[test]
    fn perf01_lazy_async_deadline_skips_timer_registration_on_immediate_push() {
        let q = PriorityQueueBackend::<u32>::with_policy(Some(2), MailboxPolicy::BoundedRing(2));
        let counting = CountingClock::new();
        let clk_dyn: Arc<dyn Clock> = Arc::clone(&counting) as Arc<dyn Clock>;

        // 1. Fast path when space is available: 0 schedule calls AND SpaceSignal stays unallocated!
        let (_f0, w0) = test_waker();
        let mut cx0 = Context::from_waker(&w0);
        let mut p0 = Some(1u32);
        {
            let mut fut = pin!(q.space_waiter_slot().wait_and_retry_async(
                &mut p0,
                SendError::MailboxFull,
                Some(Duration::from_secs(5)),
                Some(&clk_dyn),
                |v| q.push_for_control_block(v, Priority::Normal),
            ));
            assert_eq!(fut.as_mut().poll(&mut cx0), Poll::Ready(Ok(())));
        }
        assert_eq!(counting.schedules.load(Ordering::Relaxed), 0);
        assert!(!q.space_waiter_slot().is_signal_allocated());

        // Fill remaining slot so queue is now full (2/2).
        assert!(q.push_for_control_block(2, Priority::Normal).is_ok());

        // 2. Suspended wait registers exactly 1 timer and expires cleanly on MockClock::advance.
        let (f1, w1) = test_waker();
        let mut cx1 = Context::from_waker(&w1);
        let mut p1 = Some(3u32);
        {
            let mut fut = pin!(q.space_waiter_slot().wait_and_retry_async(
                &mut p1,
                SendError::MailboxFull,
                Some(Duration::from_secs(5)),
                Some(&clk_dyn),
                |v| q.push_for_control_block(v, Priority::Normal),
            ));
            assert_eq!(fut.as_mut().poll(&mut cx1), Poll::Pending);
            assert_eq!(counting.schedules.load(Ordering::Relaxed), 1);

            counting.advance(Duration::from_secs(5));
            assert!(f1.0.load(Ordering::Acquire));
            assert_eq!(
                fut.as_mut().poll(&mut cx1),
                Poll::Ready(Err(SendError::MailboxFull))
            );
            assert_eq!(counting.schedules.load(Ordering::Relaxed), 1);
        }
    }

    #[test]
    fn audit_byte_waiter_remainder_preserved_across_second_release_and_chained_cancel() {
        let slot = super::SpaceWaiterSlot::new();

        // 1. A subsequent smaller release MUST NOT overwrite/shrink the conserved
        //    1 MiB remainder already attached to an unpolled small head waiter!
        let (fa, wa) = test_waker();
        let (fb, wb) = test_waker();
        let mut cxa = Context::from_waker(&wa);
        let mut cxb = Context::from_waker(&wb);
        {
            let ga = slot.enter_async_bytes(64);
            let gb = slot.enter_async_bytes(1024 * 1024);
            let mut na = Box::pin(ga.notified());
            let mut nb = Box::pin(gb.notified());
            assert_eq!(na.as_mut().poll(&mut cxa), Poll::Pending);
            assert_eq!(nb.as_mut().poll(&mut cxb), Poll::Pending);

            // Release 1 frame + 1 MiB -> `ga` gets 64B + conserved remainder (total 1 MiB).
            slot.notify_bytes_released(1, 1024 * 1024);
            assert!(fa.0.load(Ordering::Acquire));
            assert!(!fb.0.load(Ordering::Acquire));

            // Before `ga` runs or cancels, another tiny 64B release fires.
            // It MUST NOT shrink `ga.credited_bytes` from 1 MiB down to 64B!
            slot.notify_bytes_released(1, 64);
            assert!(!fb.0.load(Ordering::Acquire));

            // Now `ga` cancels -> full 1 MiB budget forwards to `gb`!
            drop(na);
            drop(ga);
            assert!(
                fb.0.load(Ordering::Acquire),
                "second small release must not clobber attached 1 MiB remainder"
            );
        }
        assert_eq!(slot.waiter_count(), 0);

        // 2. Chained cancellations (`ga(64B) -> gb(64B) -> gc(1 MiB)`) MUST conserve
        //    the 1 MiB budget all the way to `gc`!
        let (f1, w1) = test_waker();
        let (f2, w2) = test_waker();
        let (f3, w3) = test_waker();
        let mut cx1 = Context::from_waker(&w1);
        let mut cx2 = Context::from_waker(&w2);
        let mut cx3 = Context::from_waker(&w3);
        {
            let g1 = slot.enter_async_bytes(64);
            let g2 = slot.enter_async_bytes(64);
            let g3 = slot.enter_async_bytes(1024 * 1024);
            let mut n1 = Box::pin(g1.notified());
            let mut n2 = Box::pin(g2.notified());
            let mut n3 = Box::pin(g3.notified());
            assert_eq!(n1.as_mut().poll(&mut cx1), Poll::Pending);
            assert_eq!(n2.as_mut().poll(&mut cx2), Poll::Pending);
            assert_eq!(n3.as_mut().poll(&mut cx3), Poll::Pending);

            slot.notify_bytes_released(1, 1024 * 1024);
            assert!(f1.0.load(Ordering::Acquire));
            assert!(!f2.0.load(Ordering::Acquire));
            assert!(!f3.0.load(Ordering::Acquire));

            // `g1` cancels -> forwards 64B + conserved remainder to `g2`, leaves `g3` parked.
            drop(n1);
            drop(g1);
            assert!(f2.0.load(Ordering::Acquire));
            assert!(!f3.0.load(Ordering::Acquire));

            // `g2` ALSO cancels -> full 1 MiB conserved remainder wakes `g3`!
            drop(n2);
            drop(g2);
            assert!(
                f3.0.load(Ordering::Acquire),
                "chained cancellation must conserve 1 MiB budget to trailing large waiter"
            );
        }
        assert_eq!(slot.waiter_count(), 0);
    }

    #[test]
    fn r4_bug01_repark_forwards_remaining_byte_credit_when_head_waiter_fails_retry() {
        let slot = super::SpaceWaiterSlot::new();
        let (fa, wa) = test_waker();
        let (fb, wb) = test_waker();
        let mut cxa = Context::from_waker(&wa);
        let mut cxb = Context::from_waker(&wb);

        let ga = slot.enter_async_bytes(500);
        let gb = slot.enter_async_bytes(200);
        {
            let mut nb = Box::pin(gb.notified());
            {
                let mut na = Box::pin(ga.notified());
                assert_eq!(na.as_mut().poll(&mut cxa), Poll::Pending);
                assert_eq!(nb.as_mut().poll(&mut cxb), Poll::Pending);

                // Free 2 frame slots and 600 bytes: credits `ga` (500B), leaving 100B < 200B,
                // so `gb` stays parked with 0 credit.
                slot.notify_bytes_released(2, 600);
                assert!(fa.0.load(Ordering::Acquire));
                assert!(!fb.0.load(Ordering::Acquire));

                // `ga.notified()` completes (`Poll::Ready(())`) WITHOUT wiping `credited_bytes`
                // before `ga` gets a chance to attempt `try_push` (`R4-BUG-01`).
                assert_eq!(na.as_mut().poll(&mut cxa), Poll::Ready(()));
            }

            // Simulate an unparked concurrent producer stealing 250B of the 600B space:
            // 350B remains (< 500B needed by `ga`, so `ga`'s `try_push` fails, while
            // 350B >= 200B CAN satisfy `gb`!). Before re-parking, `ga` forwards its
            // unused credit while `nb` is still parked on `gb`.
            ga.forward_unused_credit();
            assert!(
                fb.0.load(Ordering::Acquire),
                "re-parking head waiter must forward remaining credit to 200B peer without deadlock"
            );
            assert_eq!(nb.as_mut().poll(&mut cxb), Poll::Ready(()));
        }
        gb.mark_succeeded();
        drop(gb);
        drop(ga);
        assert_eq!(slot.waiter_count(), 0);
    }

    #[test]
    fn audit_k_perf01_credited_waiter_receives_wakeup_before_forward_unused_credit() {
        let slot = super::SpaceWaiterSlot::new();
        let (fa, wa) = test_waker();
        let mut cxa = Context::from_waker(&wa);

        let ga = slot.enter_async_bytes(500);
        {
            let mut na1 = Box::pin(ga.notified());
            assert_eq!(na1.as_mut().poll(&mut cxa), Poll::Pending);

            // Consumer frees 500B -> credits `ga` (`credited_bytes = 500`) and wakes `na1`.
            slot.notify_bytes_released(1, 500);
            assert!(fa.0.swap(false, Ordering::AcqRel));
            assert_eq!(na1.as_mut().poll(&mut cxa), Poll::Ready(()));
        }

        // Next loop iteration: `ga` enables a fresh `notified()` BEFORE `try_push`,
        // fails `try_push` (e.g. another producer stole the 500B), and BEFORE `ga`
        // reaches `forward_unused_credit()`, the consumer frees 500B leaving the
        // queue completely empty while `ga.credited_bytes` is still `500`!
        {
            let mut na2 = Box::pin(ga.notified());
            na2.as_mut().enable();
            slot.notify_bytes_released(1, 500);
            ga.forward_unused_credit();
            // `na2` MUST be immediately Ready — skipping `notify_one()` on
            // `newly_credited == false` would hang `na2` forever on an empty queue!
            assert_eq!(na2.as_mut().poll(&mut cxa), Poll::Ready(()));
        }

        ga.mark_succeeded();
        drop(ga);
        assert_eq!(slot.waiter_count(), 0);
    }

    #[test]
    fn g17_bug02_partial_release_and_chained_cancel_conserve_budget_on_empty_queue() {
        // Case 1 (GPT Probe A): `[A1(600), A2(1000)]` with `notify_bytes_released(16, 1500)`.
        // `A1` takes 600B leaving `rem_frames = 15, rem_bytes = 900 < 1000`.
        // When `A1` cancels, the conserved full 1500B MUST wake `A2`!
        let slot = super::SpaceWaiterSlot::new();
        let (f1, w1) = test_waker();
        let (f2, w2) = test_waker();
        let mut cx1 = Context::from_waker(&w1);
        let mut cx2 = Context::from_waker(&w2);
        {
            let g1 = slot.enter_async_bytes(600);
            let g2 = slot.enter_async_bytes(1000);
            let mut n1 = Box::pin(g1.notified());
            let mut n2 = Box::pin(g2.notified());
            assert_eq!(n1.as_mut().poll(&mut cx1), Poll::Pending);
            assert_eq!(n2.as_mut().poll(&mut cx2), Poll::Pending);

            slot.notify_bytes_released(16, 1500);
            assert!(f1.0.load(Ordering::Acquire));
            assert!(!f2.0.load(Ordering::Acquire));

            drop(n1);
            drop(g1);
            assert!(
                f2.0.load(Ordering::Acquire),
                "G17-BUG-02 Case 1: cancelling A1(600) must forward full 1500B credit to A2(1000)"
            );
            assert_eq!(n2.as_mut().poll(&mut cx2), Poll::Ready(()));
        }
        assert_eq!(slot.waiter_count(), 0);

        // Case 2 (GPT Probe B): `[A1(600), A2(1000), A3(600)]` with `notify_bytes_released(16, 1200)`.
        // Both `A1` and `A3` wake with 600B each, skipping `A2(1000)`.
        // When `A1` cancels (attaching 600B onto surviving credited `A3`) and then `A3` cancels
        // (forwarding 1200B), `A2(1000)` MUST wake!
        let (fa, wa) = test_waker();
        let (fb, wb) = test_waker();
        let (fc, wc) = test_waker();
        let mut cxa = Context::from_waker(&wa);
        let mut cxb = Context::from_waker(&wb);
        let mut cxc = Context::from_waker(&wc);
        {
            let ga = slot.enter_async_bytes(600);
            let gb = slot.enter_async_bytes(1000);
            let gc = slot.enter_async_bytes(600);
            let mut na = Box::pin(ga.notified());
            let mut nb = Box::pin(gb.notified());
            let mut nc = Box::pin(gc.notified());
            assert_eq!(na.as_mut().poll(&mut cxa), Poll::Pending);
            assert_eq!(nb.as_mut().poll(&mut cxb), Poll::Pending);
            assert_eq!(nc.as_mut().poll(&mut cxc), Poll::Pending);

            slot.notify_bytes_released(16, 1200);
            assert!(fa.0.load(Ordering::Acquire));
            assert!(!fb.0.load(Ordering::Acquire));
            assert!(fc.0.load(Ordering::Acquire));

            drop(na);
            drop(ga);
            assert!(
                !fb.0.load(Ordering::Acquire),
                "600B alone must not spuriously wake 1000B waiter while A3 still holds the other 600B"
            );

            drop(nc);
            drop(gc);
            assert!(
                fb.0.load(Ordering::Acquire),
                "G17-BUG-02 Case 2: cancelling A1 then A3 must conserve 600+600=1200B and wake A2(1000)"
            );
            assert_eq!(nb.as_mut().poll(&mut cxb), Poll::Ready(()));
        }
        assert_eq!(slot.waiter_count(), 0);

        // Case 3: `forward_unused_credit()` on failed retry under partial release `[A1(600), A2(1000)]`.
        let (fr1, wr1) = test_waker();
        let (fr2, wr2) = test_waker();
        let mut cxr1 = Context::from_waker(&wr1);
        let mut cxr2 = Context::from_waker(&wr2);
        {
            let g1 = slot.enter_async_bytes(600);
            let g2 = slot.enter_async_bytes(1000);
            let mut n2 = Box::pin(g2.notified());
            {
                let mut n1 = Box::pin(g1.notified());
                assert_eq!(n1.as_mut().poll(&mut cxr1), Poll::Pending);
                assert_eq!(n2.as_mut().poll(&mut cxr2), Poll::Pending);

                slot.notify_bytes_released(16, 1500);
                assert!(fr1.0.load(Ordering::Acquire));
                assert!(!fr2.0.load(Ordering::Acquire));
                assert_eq!(n1.as_mut().poll(&mut cxr1), Poll::Ready(()));
            }
            g1.forward_unused_credit();
            assert!(
                fr2.0.load(Ordering::Acquire),
                "G17-BUG-02 Case 3: forward_unused_credit must conserve full 1500B to A2(1000)"
            );
            assert_eq!(n2.as_mut().poll(&mut cxr2), Poll::Ready(()));
        }
        assert_eq!(slot.waiter_count(), 0);
    }
}
