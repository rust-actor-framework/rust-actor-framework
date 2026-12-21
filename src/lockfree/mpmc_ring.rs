#![allow(unsafe_code)]
//! Lock-free bounded multi-producer multi-consumer (MPMC) ring buffer with
//! strict global linearizable FIFO ordering (Dmitry Vyukov turn-sequence
//! algorithm).
//!
//! Performs **zero heap allocations** after construction and preserves strict
//! FIFO ordering across arbitrary producer/consumer threads and Tokio worker
//! migrations.

use std::cell::UnsafeCell;
use std::mem::MaybeUninit;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use crate::lockfree::{CachePadded, PushError};

const TAIL_CLOSED_BIT: usize = 1;
const TAIL_STEP: usize = 2;
const IDX_MASK: usize = usize::MAX >> 1;

/// Maximum supported capacity for [`BoundedMpmcRing`].
///
/// Capped at `2^26` (67,108,864 slots) so `min_capacity.max(2).next_power_of_two()`
/// can never wrap to `0` on 32-bit or 64-bit targets, stays strictly within
/// `BoundedMpmcRing`'s 63-bit (`usize::BITS - 1`) turn-sequence domain, and
/// prevents accidental multi-gigabyte pre-allocation.
pub const MAX_MPMC_RING_CAPACITY: usize = 1usize << 26;

struct Slot<T> {
    sequence: AtomicUsize,
    value: UnsafeCell<MaybeUninit<T>>,
}

/// Bounded lock-free MPMC ring buffer with strict global FIFO ordering.
pub struct BoundedMpmcRing<T> {
    mask: usize,
    capacity: usize,
    buffer: Box<[Slot<T>]>,
    /// Encodes `(index << 1) | closed_bit` so `close()` atomically seals the
    /// enqueue side against all concurrent `try_push` calls with zero extra
    /// hot-path atomic instructions.
    tail: CachePadded<AtomicUsize>,
    head: CachePadded<AtomicUsize>,
    closed: CachePadded<AtomicBool>,
}

// SAFETY: Slots are exclusively transferred between producers and consumers via
// Acquire/Release edges on per-slot `sequence` stamps.
unsafe impl<T: Send> Send for BoundedMpmcRing<T> {}
// SAFETY: Concurrent `try_push` / `try_pop` coordinate safely via CAS on `tail`/`head`
// and per-slot `sequence` state transitions.
unsafe impl<T: Send> Sync for BoundedMpmcRing<T> {}

impl<T> BoundedMpmcRing<T> {
    /// Creates a new bounded MPMC ring buffer with capacity rounded up to the
    /// next power of two (minimum `2`, maximum [`MAX_MPMC_RING_CAPACITY`]).
    ///
    /// # Panics
    ///
    /// Panics if `min_capacity > MAX_MPMC_RING_CAPACITY`.
    pub fn with_capacity(min_capacity: usize) -> Self {
        assert!(
            min_capacity <= MAX_MPMC_RING_CAPACITY,
            "BoundedMpmcRing capacity {min_capacity} exceeds MAX_MPMC_RING_CAPACITY ({MAX_MPMC_RING_CAPACITY})"
        );
        let capacity = min_capacity.max(2).next_power_of_two();
        let mut slots = Vec::with_capacity(capacity);
        for i in 0..capacity {
            slots.push(Slot {
                sequence: AtomicUsize::new(i),
                value: UnsafeCell::new(MaybeUninit::uninit()),
            });
        }
        Self {
            mask: capacity - 1,
            capacity,
            buffer: slots.into_boxed_slice(),
            tail: CachePadded::new(AtomicUsize::new(0)),
            head: CachePadded::new(AtomicUsize::new(0)),
            closed: CachePadded::new(AtomicBool::new(false)),
        }
    }

    /// Returns the fixed maximum capacity of this ring buffer.
    #[inline]
    pub const fn capacity(&self) -> usize {
        self.capacity
    }

    /// Returns the exact per-slot byte size (`size_of::<Slot<T>>()`) allocated by
    /// [`Self::with_capacity`].
    #[inline]
    pub const fn slot_size() -> usize {
        std::mem::size_of::<Slot<T>>()
    }

    /// Returns the approximate number of queued items.
    #[inline]
    pub fn len(&self) -> usize {
        // Load `head` BEFORE `tail` so concurrent push/pop progress cannot
        // observe `head > tail` and wrap around on an empty ring.
        let head = self.head.load(Ordering::Acquire);
        let tail = self.tail.load(Ordering::Acquire) >> 1;
        (tail.wrapping_sub(head) & IDX_MASK).min(self.capacity)
    }

    /// Returns `true` if the ring appears empty.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Returns `true` iff the slot at the current consumer `head` has already
    /// been published by its producer (`slot.sequence == (head + 1) & IDX_MASK`),
    /// distinguishing immediately consumable items from slots merely reserved by
    /// an in-flight producer between `tail` CAS and `sequence.store(Release)` (`BUG-06`).
    #[inline]
    pub fn has_ready_item(&self) -> bool {
        let mut pos = self.head.load(Ordering::Acquire);
        loop {
            let slot = &self.buffer[pos & self.mask];
            let seq = slot.sequence.load(Ordering::Acquire);
            let expected = pos.wrapping_add(1) & IDX_MASK;
            let diff = (seq.wrapping_sub(expected) << 1) as isize;
            if diff == 0 {
                return true;
            } else if diff < 0 {
                return false;
            } else {
                pos = self.head.load(Ordering::Acquire);
            }
        }
    }

    /// Closes the ring buffer so future pushes return [`PushError::Closed`].
    #[inline]
    pub fn close(&self) {
        self.tail.fetch_or(TAIL_CLOSED_BIT, Ordering::SeqCst);
        self.closed.store(true, Ordering::SeqCst);
    }

    /// Returns `true` if [`Self::close`] has been called.
    #[inline]
    pub fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Acquire)
    }

    /// Attempts to enqueue `item` in strict global FIFO order without blocking.
    ///
    /// Returns `Err(PushError::Closed(item))` if closed or
    /// `Err(PushError::Full(item))` if the ring is full.
    #[inline]
    pub fn try_push(&self, item: T) -> Result<(), PushError<T>> {
        self.try_push_impl(item, || {})
    }

    /// Test-only helper injecting a deterministic pause strictly AFTER winning
    /// the `tail` CAS and BEFORE writing/publishing `slot.sequence` (`BUG-06`).
    #[cfg(test)]
    pub(crate) fn try_push_with_after_reserve_hook(
        &self,
        item: T,
        after_reserve: impl FnOnce(),
    ) -> Result<(), PushError<T>> {
        self.try_push_impl(item, after_reserve)
    }

    #[inline]
    fn try_push_impl(&self, item: T, after_reserve: impl FnOnce()) -> Result<(), PushError<T>> {
        let mut raw_tail = self.tail.load(Ordering::Acquire);
        loop {
            if (raw_tail & TAIL_CLOSED_BIT) != 0 {
                return Err(PushError::Closed(item));
            }
            let pos = raw_tail >> 1;
            let slot = &self.buffer[pos & self.mask];
            let seq = slot.sequence.load(Ordering::Acquire);
            let diff = (seq.wrapping_sub(pos) << 1) as isize;
            if diff == 0 {
                match self.tail.compare_exchange_weak(
                    raw_tail,
                    raw_tail.wrapping_add(TAIL_STEP),
                    Ordering::AcqRel,
                    Ordering::Acquire,
                ) {
                    Ok(_) => {
                        after_reserve();
                        // SAFETY: Winning the `tail` CAS when `seq == pos` grants
                        // exclusive write ownership of `slot.value` until we publish
                        // `(pos + 1) & IDX_MASK` with Release.
                        unsafe {
                            slot.value.get().write(MaybeUninit::new(item));
                        }
                        slot.sequence
                            .store(pos.wrapping_add(1) & IDX_MASK, Ordering::Release);
                        return Ok(());
                    }
                    Err(actual) => raw_tail = actual,
                }
            } else if diff < 0 {
                return Err(PushError::Full(item));
            } else {
                raw_tail = self.tail.load(Ordering::Acquire);
            }
        }
    }

    /// Attempts to dequeue the oldest item in strict global FIFO order.
    #[inline]
    pub fn try_pop(&self) -> Option<T> {
        let mut pos = self.head.load(Ordering::Relaxed);
        loop {
            let slot = &self.buffer[pos & self.mask];
            let seq = slot.sequence.load(Ordering::Acquire);
            let expected = pos.wrapping_add(1) & IDX_MASK;
            let diff = (seq.wrapping_sub(expected) << 1) as isize;
            if diff == 0 {
                match self.head.compare_exchange_weak(
                    pos,
                    expected,
                    Ordering::Relaxed,
                    Ordering::Relaxed,
                ) {
                    Ok(_) => {
                        // SAFETY: Winning the `head` CAS when `seq == expected`
                        // (Acquire-loaded) guarantees the producer's write to
                        // `slot.value` happened-before this read, and no other
                        // thread accesses this slot until we store
                        // `(pos + capacity) & IDX_MASK`.
                        let val = unsafe { slot.value.get().read().assume_init() };
                        slot.sequence.store(
                            pos.wrapping_add(self.capacity) & IDX_MASK,
                            Ordering::Release,
                        );
                        return Some(val);
                    }
                    Err(actual) => pos = actual,
                }
            } else if diff < 0 {
                return None;
            } else {
                pos = self.head.load(Ordering::Relaxed);
            }
        }
    }

    /// Single-consumer fast-path dequeue eliminating the `head` CAS
    /// (`LOCK CMPXCHG`) when the caller guarantees exclusive consumer access.
    ///
    /// # Safety
    /// Caller must ensure at most one thread calls `pop_single_consumer`,
    /// `pop_batch_single_consumer`, `try_pop`, or `close_and_drain_with`
    /// concurrently on this ring.
    #[inline]
    pub unsafe fn pop_single_consumer(&self) -> Option<T> {
        let pos = self.head.load(Ordering::Relaxed);
        let slot = &self.buffer[pos & self.mask];
        let seq = slot.sequence.load(Ordering::Acquire);
        let expected = pos.wrapping_add(1) & IDX_MASK;
        if seq != expected {
            return None;
        }
        // SAFETY: Single-consumer contract guarantees no concurrent consumer
        // accesses `pos`; `seq == expected` (Acquire-loaded) guarantees the
        // producer completed writing `slot.value` before publishing `expected`.
        let val = unsafe { slot.value.get().read().assume_init() };
        slot.sequence.store(
            pos.wrapping_add(self.capacity) & IDX_MASK,
            Ordering::Release,
        );
        self.head.store(expected, Ordering::Release);
        Some(val)
    }

    /// Single-consumer batched dequeue into an uninitialized slice, amortizing
    /// `head` updates across the whole batch and eliminating per-item `head` CAS.
    ///
    /// Returns the exact count `n <= out.len()` of elements initialized in
    /// `out[0..n]` in strict global FIFO order.
    ///
    /// # Safety
    /// Caller must ensure at most one thread calls `pop_single_consumer`,
    /// `pop_batch_single_consumer`, `try_pop`, or `close_and_drain_with`
    /// concurrently on this ring.
    #[inline]
    pub unsafe fn pop_batch_single_consumer(&self, out: &mut [MaybeUninit<T>]) -> usize {
        let max = out.len().min(self.capacity);
        if max == 0 {
            return 0;
        }
        let mut pos = self.head.load(Ordering::Relaxed);
        let mut popped = 0usize;
        let mask = self.mask;
        let cap = self.capacity;

        while popped < max {
            let slot = &self.buffer[pos & mask];
            let seq = slot.sequence.load(Ordering::Acquire);
            let expected = pos.wrapping_add(1) & IDX_MASK;
            if seq != expected {
                break;
            }
            // SAFETY: Single-consumer contract guarantees exclusive consumer
            // ownership of `pos`; `seq == expected` (Acquire-loaded) guarantees
            // `slot.value` is fully initialized by the producer.
            let val = unsafe { slot.value.get().read() };
            slot.sequence
                .store(pos.wrapping_add(cap) & IDX_MASK, Ordering::Release);
            out[popped] = val;
            popped += 1;
            pos = expected;
        }

        if popped > 0 {
            self.head.store(pos, Ordering::Release);
        }
        popped
    }

    /// Single-consumer conditional prefix dequeue into an uninitialized slice
    /// (`PERF-05`), inspecting each ready `&T` in strict FIFO order and stopping
    /// BEFORE consuming the first element for which `take(&item)` returns `false`.
    ///
    /// # Safety
    /// Caller must ensure at most one thread calls `pop_single_consumer`,
    /// `pop_batch_single_consumer`, `pop_while_single_consumer`, `try_pop`, or
    /// `close_and_drain_with` concurrently on this ring.
    #[inline]
    pub unsafe fn pop_while_single_consumer(
        &self,
        out: &mut [MaybeUninit<T>],
        mut take: impl FnMut(&T) -> bool,
    ) -> usize {
        let max = out.len().min(self.capacity);
        if max == 0 {
            return 0;
        }
        struct HeadCommitGuard<'a, T> {
            head: &'a AtomicUsize,
            out: &'a mut [MaybeUninit<T>],
            pos: usize,
            popped: usize,
            unwinding: bool,
        }
        impl<T> Drop for HeadCommitGuard<'_, T> {
            #[inline]
            fn drop(&mut self) {
                if self.popped > 0 {
                    self.head.store(self.pos, Ordering::Release);
                    if self.unwinding {
                        for slot in &mut self.out[..self.popped] {
                            // SAFETY: `0..self.popped` were moved out of the ring and
                            // `self.head` has advanced past them, avoiding both
                            // double-drop UB and memory leaks on predicate panic.
                            unsafe { slot.assume_init_drop() };
                        }
                    }
                }
            }
        }

        let mut guard = HeadCommitGuard {
            head: &self.head,
            out,
            pos: self.head.load(Ordering::Relaxed),
            popped: 0,
            unwinding: true,
        };
        let mask = self.mask;
        let cap = self.capacity;

        while guard.popped < max {
            let slot = &self.buffer[guard.pos & mask];
            let seq = slot.sequence.load(Ordering::Acquire);
            let expected = guard.pos.wrapping_add(1) & IDX_MASK;
            if seq != expected {
                break;
            }
            // SAFETY: Single-consumer contract guarantees exclusive consumer
            // access to `guard.pos`; `seq == expected` (Acquire-loaded) proves
            // `slot.value` is initialized and immutable until `slot.sequence` updates.
            let should_take = take(unsafe { (*slot.value.get()).assume_init_ref() });
            if !should_take {
                break;
            }
            // SAFETY: Exclusive consumer ownership of `guard.pos`; reading transfers
            // ownership into `guard.out[guard.popped]` before releasing `slot.sequence`.
            let val = unsafe { slot.value.get().read() };
            slot.sequence
                .store(guard.pos.wrapping_add(cap) & IDX_MASK, Ordering::Release);
            guard.out[guard.popped] = val;
            guard.popped += 1;
            guard.pos = expected;
        }

        guard.unwinding = false;
        guard.popped
    }

    /// Attempts to pop up to `max` items into `out` in strict FIFO order.
    #[inline]
    pub fn try_pop_bulk(&self, out: &mut Vec<T>, max: usize) -> usize {
        let mut popped = 0;
        while popped < max {
            match self.try_pop() {
                Some(v) => {
                    out.push(v);
                    popped += 1;
                }
                None => break,
            }
        }
        popped
    }

    /// Atomically seals the ring and drains every claimed item (including any
    /// producer that won `tail` CAS just prior to sealing) through `on_drop`.
    pub fn close_and_drain_with(&self, mut on_drop: impl FnMut(T)) -> usize {
        let closed_tail = self.tail.fetch_or(TAIL_CLOSED_BIT, Ordering::SeqCst) >> 1;
        self.closed.store(true, Ordering::SeqCst);
        let mut count = 0;
        loop {
            if let Some(v) = self.try_pop() {
                on_drop(v);
                count += 1;
                continue;
            }
            if self.head.load(Ordering::Acquire) == closed_tail {
                break;
            }
            // A pre-close producer won `tail` CAS and is nanoseconds away from
            // storing `slot.sequence`; yield briefly until it publishes so zero
            // envelopes can ever be stranded in a closed ring.
            std::hint::spin_loop();
            std::thread::yield_now();
        }
        count
    }

    /// Closes the ring and drains all currently available items, returning the
    /// number of drained items.
    pub fn close_and_drain(&self) -> usize {
        self.close_and_drain_with(|_| {})
    }
}

impl<T> Drop for BoundedMpmcRing<T> {
    fn drop(&mut self) {
        let mut pos = *self.head.get_mut();
        let tail = *self.tail.get_mut() >> 1;
        while pos != tail {
            let slot = &mut self.buffer[pos & self.mask];
            let seq = *slot.sequence.get_mut();
            if seq == (pos.wrapping_add(1) & IDX_MASK) {
                // SAFETY: Unique `&mut self` guarantees no concurrent access;
                // `seq == (pos + 1) & IDX_MASK` proves this slot holds an initialized `T`.
                unsafe {
                    slot.value.get().read().assume_init_drop();
                }
            }
            pos = pos.wrapping_add(1) & IDX_MASK;
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::*;

    struct DropItem {
        seq: usize,
        drops: Arc<AtomicUsize>,
    }

    impl Drop for DropItem {
        fn drop(&mut self) {
            self.drops.fetch_add(1, Ordering::Relaxed);
        }
    }

    #[test]
    fn single_consumer_pop_and_batch_wraparound_miri_check() {
        let drops = Arc::new(AtomicUsize::new(0));
        let ring = BoundedMpmcRing::<DropItem>::with_capacity(16);
        for seq in 0..10usize {
            ring.try_push(DropItem {
                seq,
                drops: Arc::clone(&drops),
            })
            .unwrap();
        }
        // SAFETY: Single-threaded test holds exclusive consumer access.
        let first = unsafe { ring.pop_single_consumer() }.unwrap();
        assert_eq!(first.seq, 0);
        drop(first);
        assert_eq!(drops.load(Ordering::Relaxed), 1);

        let mut buf: [MaybeUninit<DropItem>; 8] = [const { MaybeUninit::uninit() }; 8];
        // SAFETY: Exclusive single consumer.
        let n1 = unsafe { ring.pop_batch_single_consumer(&mut buf) };
        assert_eq!(n1, 8);
        for (i, slot) in buf.iter_mut().take(n1).enumerate() {
            // SAFETY: `pop_batch_single_consumer` initialized `0..n1`.
            let item = unsafe { slot.assume_init_read() };
            assert_eq!(item.seq, i + 1);
        }
        assert_eq!(drops.load(Ordering::Relaxed), 9);

        // Push 15 more to force wrap-around across ring boundary (`cap = 16`).
        for seq in 10..25usize {
            ring.try_push(DropItem {
                seq,
                drops: Arc::clone(&drops),
            })
            .unwrap();
        }
        let mut big_buf: [MaybeUninit<DropItem>; 32] = [const { MaybeUninit::uninit() }; 32];
        // Clamped to ring.capacity() == 16, drains exact remaining 16 items (seq 9..25).
        // SAFETY: Exclusive single consumer.
        let n2 = unsafe { ring.pop_batch_single_consumer(&mut big_buf) };
        assert_eq!(n2, 16);
        for (i, slot) in big_buf.iter_mut().take(n2).enumerate() {
            // SAFETY: `pop_batch_single_consumer` initialized `0..n2`.
            let item = unsafe { slot.assume_init_read() };
            assert_eq!(item.seq, i + 9);
        }
        assert!(ring.is_empty());
        // SAFETY: Exclusive single consumer.
        assert!(unsafe { ring.pop_single_consumer() }.is_none());
        assert_eq!(drops.load(Ordering::Relaxed), 25);
    }

    #[test]
    fn bug06_has_ready_item_distinguishes_reserved_slot_from_published_item() {
        use std::sync::{Arc, mpsc};

        let ring = Arc::new(BoundedMpmcRing::<u64>::with_capacity(8));
        assert!(ring.is_empty());
        assert!(!ring.has_ready_item());

        let (entered_tx, entered_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel();
        let prod_ring = Arc::clone(&ring);
        let prod = std::thread::spawn(move || {
            prod_ring
                .try_push_with_after_reserve_hook(99, || {
                    entered_tx.send(()).unwrap();
                    release_rx.recv().unwrap();
                })
                .unwrap();
        });

        // Producer won `tail` CAS (`len() == 1`, `!is_empty()`) but has NOT yet
        // stored `slot.sequence(Release)`: `try_pop()` is `None` AND `has_ready_item()` is `false`!
        entered_rx.recv().unwrap();
        assert!(!ring.is_empty());
        assert!(!ring.has_ready_item());
        assert_eq!(ring.try_pop(), None);

        release_tx.send(()).unwrap();
        prod.join().unwrap();

        assert!(!ring.is_empty());
        assert!(ring.has_ready_item());
        assert_eq!(ring.try_pop(), Some(99));
        assert!(!ring.has_ready_item());
        assert!(ring.is_empty());
    }
}
