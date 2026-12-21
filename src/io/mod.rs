//! Optional high-performance TCP/UDP IO Broker (`feature = "io"`, 100% Safe Rust).
//!
//! Inspired by C++ CAF's `libcaf_io::broker` while leveraging Tokio and RAF's
//! static protocol primitives to eliminate broker inheritance hierarchies and
//! single-thread bottlenecks:
//! - Any normal RAF [`crate::Actor`] or [`crate::ActorCompanion`] can serve as
//!   the event receiver via [`crate::OneWayTarget`] + a zero-overhead mapping
//!   closure.
//! - End-to-end strict backpressure on both sides: read side combines explicit
//!   [`ReadControlHandle`] (`halt`/`trigger`/`trigger_n`/`configure_read`) with
//!   bounded-mailbox `.send_async()` suspension; write side uses a lock-free
//!   bounded [`crate::lockfree::BoundedMpmcRing`] + `SpaceWaiterSlot`.
//! - Clean integration with [`crate::ActorSystem::wait_shutdown`] and optional
//!   verified TLS (`feature = "tls"`).

pub mod tcp;
pub mod udp;

use std::fmt;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use bytes::{Buf, Bytes, BytesMut};
use concurrent_queue::ConcurrentQueue;
use tokio::net::TcpStream;
use tokio::sync::Notify;

use crate::actor::handle::TerminateAttachment;
use crate::error::{ActorError, ErrorCode, SendError};
use crate::lockfree::{BoundedMpmcRing, PushError as LockfreePushError};
use crate::mailbox::backpressure::SpaceWaiterSlot;
use crate::runtime::ActorSystem;

pub use tcp::{
    TcpClient, TcpConnConfig, TcpConnEvent, TcpConnHandle, TcpServer, TcpServerConfig,
    TcpServerEvent, TcpServerHandle, TcpWriterHandle,
};
pub use udp::{MAX_UDP_DATAGRAM_SIZE, UdpConfig, UdpEndpoint, UdpEvent, UdpHandle};

/// Hard upper bound for a single framed IO read (`256 MiB`) preventing
/// arithmetic overflow or accidental multi-gigabyte allocations.
pub(crate) const HARD_MAX_IO_FRAME_LEN: usize = 256 * 1024 * 1024;

/// Maximum bounded outbound queue capacity using pre-allocated zero-malloc
/// [`BoundedMpmcRing`]; larger custom limits transparently fall back to a
/// chunked [`ConcurrentQueue`].
const MAX_RING_IO_WRITE_QUEUE_ITEMS: usize = 65_536;

/// Maximum RFC 1123 DNS hostname length in bytes.
const MAX_HOSTNAME_LEN: usize = 253;

/// RFC 8305 Happy-Eyeballs connection attempt stagger interval (`250ms`).
const HAPPY_EYEBALLS_STAGGER: Duration = Duration::from_millis(250);

static NEXT_CONN_ID: AtomicU64 = AtomicU64::new(1);
static NEXT_ACCEPT_ID: AtomicU64 = AtomicU64::new(1);
static NEXT_DATAGRAM_ID: AtomicU64 = AtomicU64::new(1);

#[inline]
pub(crate) fn allocate_conn_id() -> ConnId {
    ConnId(NEXT_CONN_ID.fetch_add(1, Ordering::Relaxed))
}

#[allow(dead_code)]
#[inline]
pub(crate) fn allocate_accept_id() -> AcceptId {
    AcceptId(NEXT_ACCEPT_ID.fetch_add(1, Ordering::Relaxed))
}

#[allow(dead_code)]
#[inline]
pub(crate) fn allocate_datagram_id() -> DatagramId {
    DatagramId(NEXT_DATAGRAM_ID.fetch_add(1, Ordering::Relaxed))
}

/// Monotonic unique identifier for an active TCP/TLS connection managed by `raf::io`.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Debug)]
pub struct ConnId(pub u64);

impl ConnId {
    /// Returns the raw numeric connection identifier.
    #[inline]
    pub const fn as_u64(self) -> u64 {
        self.0
    }
}

impl fmt::Display for ConnId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "conn#{}", self.0)
    }
}

/// Monotonic unique identifier for an active TCP server listener (`TcpServer`).
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Debug)]
pub struct AcceptId(pub u64);

impl AcceptId {
    /// Returns the raw numeric listener identifier.
    #[inline]
    pub const fn as_u64(self) -> u64 {
        self.0
    }
}

impl fmt::Display for AcceptId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "accept#{}", self.0)
    }
}

/// Monotonic unique identifier for an active UDP endpoint (`UdpEndpoint`).
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Debug)]
pub struct DatagramId(pub u64);

impl DatagramId {
    /// Returns the raw numeric UDP endpoint identifier.
    #[inline]
    pub const fn as_u64(self) -> u64 {
        self.0
    }
}

impl fmt::Display for DatagramId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "udp#{}", self.0)
    }
}

/// Byte order for [`ReadPolicy::LengthPrefixed`] length headers.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum LengthEndian {
    /// Network byte order (most-significant byte first).
    Big,
    /// Least-significant byte first.
    Little,
}

/// TCP stream framing / chunking strategy (counterpart to CAF `receive_policy` + `lp`).
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum ReadPolicy {
    /// Delivers up to `n` bytes immediately as soon as any non-empty data arrives.
    AtMost(usize),
    /// Buffers until **strictly `n`** bytes are available before emitting one `Data` event.
    Exactly(usize),
    /// Buffers until **at least `n`** bytes are available, then delivers all buffered bytes.
    AtLeast(usize),
    /// Native length-prefixed binary frame decoder (`header_bytes` in `{2, 4, 8}`).
    ///
    /// Rejects any declared length exceeding `max_frame_len` immediately with
    /// [`IoCloseReason::FrameTooLarge`] **before** buffering the body.
    LengthPrefixed {
        /// Unsigned length prefix width in bytes (`2`, `4`, or `8`).
        header_bytes: u8,
        /// Maximum permitted frame payload length in bytes (`>= 1`).
        max_frame_len: usize,
        /// Endianness of the length prefix field.
        endian: LengthEndian,
        /// Whether emitted [`Bytes`] retain the leading length header bytes.
        include_header: bool,
    },
}

impl ReadPolicy {
    /// Validates that this policy has non-zero bounds and valid header width.
    pub fn validate(&self) -> Result<(), ActorError> {
        match *self {
            Self::AtMost(n) | Self::Exactly(n) | Self::AtLeast(n) => {
                if n == 0 || n > HARD_MAX_IO_FRAME_LEN {
                    return Err(ActorError::with_message(
                        ErrorCode::InvalidArgument,
                        format!(
                            "ReadPolicy byte bound {n} must be within 1..={HARD_MAX_IO_FRAME_LEN}"
                        ),
                    ));
                }
                Ok(())
            }
            Self::LengthPrefixed {
                header_bytes,
                max_frame_len,
                ..
            } => {
                if !matches!(header_bytes, 2 | 4 | 8) {
                    return Err(ActorError::with_message(
                        ErrorCode::InvalidArgument,
                        format!(
                            "ReadPolicy::LengthPrefixed header_bytes must be 2, 4, or 8 (got {header_bytes})"
                        ),
                    ));
                }
                if max_frame_len == 0 || max_frame_len > HARD_MAX_IO_FRAME_LEN {
                    return Err(ActorError::with_message(
                        ErrorCode::InvalidArgument,
                        format!(
                            "ReadPolicy::LengthPrefixed max_frame_len {max_frame_len} must be within 1..={HARD_MAX_IO_FRAME_LEN}"
                        ),
                    ));
                }
                Ok(())
            }
        }
    }
}

/// Terminal reason explaining why a `raf::io` connection, acceptor, or UDP endpoint closed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum IoCloseReason {
    /// Remote peer performed an orderly TCP EOF / half-close.
    Eof,
    /// Closed explicitly via handle `.close()` or because the target actor terminated.
    LocalClosed,
    /// Closed gracefully because the owning [`ActorSystem`] began shutting down.
    SystemShutdown,
    /// Inbound [`ReadPolicy::LengthPrefixed`] frame header declared a payload
    /// larger than `max_frame_len`.
    FrameTooLarge {
        /// Declared payload byte length decoded from the wire header.
        declared: usize,
        /// Configured `max_frame_len` upper bound.
        max: usize,
    },
    /// Underlying OS socket or TLS error.
    IoError(String),
}

impl fmt::Display for IoCloseReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Eof => f.write_str("peer EOF"),
            Self::LocalClosed => f.write_str("closed locally"),
            Self::SystemShutdown => f.write_str("actor system shutdown"),
            Self::FrameTooLarge { declared, max } => {
                write!(f, "frame length {declared} exceeds max {max}")
            }
            Self::IoError(msg) => write!(f, "io error: {msg}"),
        }
    }
}

/// Pure, zero-IO framing extractor implementing all 4 [`ReadPolicy`] modes
/// over a reusable [`BytesMut`] read buffer.
///
/// Always validates [`ReadPolicy::LengthPrefixed`] length headers **before**
/// waiting for or allocating the frame body.
pub(crate) fn extract_frame(
    buf: &mut BytesMut,
    policy: ReadPolicy,
) -> Result<Option<Bytes>, IoCloseReason> {
    match policy {
        ReadPolicy::AtMost(n) => {
            if buf.is_empty() {
                return Ok(None);
            }
            let take = buf.len().min(n.max(1));
            Ok(Some(buf.split_to(take).freeze()))
        }
        ReadPolicy::Exactly(n) => {
            let need = n.max(1);
            if buf.len() < need {
                return Ok(None);
            }
            Ok(Some(buf.split_to(need).freeze()))
        }
        ReadPolicy::AtLeast(n) => {
            let need = n.max(1);
            if buf.len() < need {
                return Ok(None);
            }
            Ok(Some(buf.split().freeze()))
        }
        ReadPolicy::LengthPrefixed {
            header_bytes,
            max_frame_len,
            endian,
            include_header,
        } => {
            let hdr = usize::from(header_bytes);
            if !matches!(header_bytes, 2 | 4 | 8) {
                return Err(IoCloseReason::IoError(format!(
                    "invalid LengthPrefixed header_bytes: {header_bytes}"
                )));
            }
            if buf.len() < hdr {
                return Ok(None);
            }
            let declared_u64: u64 = match (header_bytes, endian) {
                (2, LengthEndian::Big) => u64::from(u16::from_be_bytes([buf[0], buf[1]])),
                (2, LengthEndian::Little) => u64::from(u16::from_le_bytes([buf[0], buf[1]])),
                (4, LengthEndian::Big) => {
                    u64::from(u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]))
                }
                (4, LengthEndian::Little) => {
                    u64::from(u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]))
                }
                (8, LengthEndian::Big) => u64::from_be_bytes([
                    buf[0], buf[1], buf[2], buf[3], buf[4], buf[5], buf[6], buf[7],
                ]),
                (8, LengthEndian::Little) => u64::from_le_bytes([
                    buf[0], buf[1], buf[2], buf[3], buf[4], buf[5], buf[6], buf[7],
                ]),
                _ => unreachable!("header_bytes validated above"),
            };

            if declared_u64 > max_frame_len as u64 {
                return Err(IoCloseReason::FrameTooLarge {
                    declared: usize::try_from(declared_u64).unwrap_or(usize::MAX),
                    max: max_frame_len,
                });
            }
            let body_len = declared_u64 as usize;
            let Some(total_needed) = hdr.checked_add(body_len) else {
                return Err(IoCloseReason::FrameTooLarge {
                    declared: body_len,
                    max: max_frame_len,
                });
            };
            if buf.len() < total_needed {
                return Ok(None);
            }
            if include_header {
                Ok(Some(buf.split_to(total_needed).freeze()))
            } else {
                buf.advance(hdr);
                Ok(Some(buf.split_to(body_len).freeze()))
            }
        }
    }
}

/// Internal fuzz-target entry point exercising [`extract_frame`] directly (`S54`).
#[doc(hidden)]
#[inline]
pub fn extract_frame_for_fuzz(
    buf: &mut BytesMut,
    policy: ReadPolicy,
) -> Result<Option<Bytes>, IoCloseReason> {
    extract_frame(buf, policy)
}

// ── Read Flow Control (`ReadControlHandle`) ──────────────────────────────────

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum ReadMode {
    Continuous,
    Halted,
    Budget(usize),
}

struct ReadControlState {
    mode: ReadMode,
    policy: ReadPolicy,
    gen_id: u64,
    closed: bool,
}

struct ReadControlInner {
    halted_fast: AtomicBool,
    /// `true` iff mode is currently `ReadMode::Budget(_)` (lets `consume_one_event`
    /// stay 100% lock-free in the default `Continuous` mode).
    has_budget_fast: AtomicBool,
    /// Monotonically incremented on every mode, policy, or close transition so
    /// reader loops cache `(closed, halted, policy)` locally and avoid locking
    /// `state` per frame/datagram in `Continuous` mode.
    state_ver: std::sync::atomic::AtomicU64,
    state: Mutex<ReadControlState>,
    wake: Notify,
}

/// Non-blocking read flow-control handle (counterpart to CAF `halt` / `trigger` /
/// `trigger_n` / `configure_read`).
///
/// Cheaply `Clone`able (`Arc`-backed) and safe to call from any actor handler
/// without blocking or awaiting.
#[derive(Clone)]
pub struct ReadControlHandle {
    inner: Arc<ReadControlInner>,
}

impl fmt::Debug for ReadControlHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ReadControlHandle")
            .field("halted", &self.is_halted())
            .finish()
    }
}

impl ReadControlHandle {
    pub(crate) fn new(initial_policy: ReadPolicy, start_halted: bool) -> Self {
        let mode = if start_halted {
            ReadMode::Halted
        } else {
            ReadMode::Continuous
        };
        Self {
            inner: Arc::new(ReadControlInner {
                halted_fast: AtomicBool::new(start_halted),
                has_budget_fast: AtomicBool::new(false),
                state_ver: std::sync::atomic::AtomicU64::new(1),
                state: Mutex::new(ReadControlState {
                    mode,
                    policy: initial_policy,
                    gen_id: 1,
                    closed: false,
                }),
                wake: Notify::new(),
            }),
        }
    }

    /// Pauses inbound socket reading immediately (backpressuring the peer via
    /// the OS kernel receive window until [`Self::trigger`] or [`Self::trigger_n`]
    /// is called).
    pub fn halt(&self) {
        let mut st = self.inner.state.lock().unwrap_or_else(|p| p.into_inner());
        st.mode = ReadMode::Halted;
        st.gen_id = st.gen_id.wrapping_add(1);
        let ver = st.gen_id;
        self.inner.has_budget_fast.store(false, Ordering::Release);
        self.inner.halted_fast.store(true, Ordering::Release);
        self.inner.state_ver.store(ver, Ordering::Release);
        drop(st);
        std::sync::atomic::fence(Ordering::SeqCst);
        self.inner.wake.notify_waiters();
    }

    /// Resumes continuous inbound reading (clears any finite [`Self::trigger_n`] budget).
    pub fn trigger(&self) {
        let mut st = self.inner.state.lock().unwrap_or_else(|p| p.into_inner());
        st.mode = ReadMode::Continuous;
        st.gen_id = st.gen_id.wrapping_add(1);
        let ver = st.gen_id;
        self.inner.has_budget_fast.store(false, Ordering::Release);
        self.inner.halted_fast.store(false, Ordering::Release);
        self.inner.state_ver.store(ver, Ordering::Release);
        drop(st);
        std::sync::atomic::fence(Ordering::SeqCst);
        self.inner.wake.notify_waiters();
    }

    /// Grants an exact credit of `events` inbound read events, after which the
    /// reader automatically halts and emits a `Passivated` event (1:1 CAF
    /// `trigger(hdl, n)` + `connection_passivated_msg` semantics).
    ///
    /// Calling `trigger_n(0)` is equivalent to [`Self::halt`].
    pub fn trigger_n(&self, events: usize) {
        if events == 0 {
            self.halt();
            return;
        }
        let mut st = self.inner.state.lock().unwrap_or_else(|p| p.into_inner());
        st.mode = match st.mode {
            ReadMode::Budget(rem) => ReadMode::Budget(rem.saturating_add(events)),
            ReadMode::Halted | ReadMode::Continuous => ReadMode::Budget(events),
        };
        st.gen_id = st.gen_id.wrapping_add(1);
        let ver = st.gen_id;
        self.inner.has_budget_fast.store(true, Ordering::Release);
        self.inner.halted_fast.store(false, Ordering::Release);
        self.inner.state_ver.store(ver, Ordering::Release);
        drop(st);
        std::sync::atomic::fence(Ordering::SeqCst);
        self.inner.wake.notify_waiters();
    }

    /// Dynamically updates the active TCP [`ReadPolicy`] (e.g., switching from
    /// `ReadPolicy::Exactly(4)` header mode to `ReadPolicy::Exactly(body_len)`),
    /// returning an error if `policy.validate()` fails (`V02-M29`).
    ///
    /// Takes effect immediately on any bytes already buffered in the reader.
    pub fn try_configure_read(&self, policy: ReadPolicy) -> Result<(), ActorError> {
        policy.validate()?;
        let mut st = self.inner.state.lock().unwrap_or_else(|p| p.into_inner());
        st.policy = policy;
        st.gen_id = st.gen_id.wrapping_add(1);
        let ver = st.gen_id;
        self.inner.state_ver.store(ver, Ordering::Release);
        drop(st);
        std::sync::atomic::fence(Ordering::SeqCst);
        self.inner.wake.notify_waiters();
        Ok(())
    }

    /// Dynamically updates the active TCP [`ReadPolicy`] (e.g., switching from
    /// `ReadPolicy::Exactly(4)` header mode to `ReadPolicy::Exactly(body_len)`).
    ///
    /// Takes effect immediately on any bytes already buffered in the reader.
    /// Invalid policies (zero length or unsupported `LengthPrefixed` header
    /// width) are rejected with a warning log without panicking. Use
    /// [`Self::try_configure_read`] if you want a fallible `Result`.
    pub fn configure_read(&self, policy: ReadPolicy) {
        if let Err(err) = self.try_configure_read(policy) {
            log::warn!("ignoring invalid ReadControlHandle::configure_read policy: {err}");
        }
    }

    /// Returns `true` if inbound reading is currently halted/passivated.
    #[inline]
    pub fn is_halted(&self) -> bool {
        self.inner.halted_fast.load(Ordering::Acquire)
    }

    /// Lock-free state version read so reader loops skip `snapshot()` mutex
    /// acquisition whenever mode/policy/close state is unchanged.
    #[inline]
    pub(crate) fn version(&self) -> u64 {
        self.inner.state_ver.load(Ordering::Acquire)
    }

    pub(crate) fn mark_closed(&self) {
        let mut st = self.inner.state.lock().unwrap_or_else(|p| p.into_inner());
        st.closed = true;
        st.gen_id = st.gen_id.wrapping_add(1);
        let ver = st.gen_id;
        self.inner.state_ver.store(ver, Ordering::Release);
        drop(st);
        std::sync::atomic::fence(Ordering::SeqCst);
        self.inner.wake.notify_waiters();
    }

    /// Returns `(is_closed, is_halted, policy, gen_id)`.
    #[inline]
    pub(crate) fn snapshot(&self) -> (bool, bool, ReadPolicy, u64) {
        let st = self.inner.state.lock().unwrap_or_else(|p| p.into_inner());
        (
            st.closed,
            matches!(st.mode, ReadMode::Halted),
            st.policy,
            st.gen_id,
        )
    }

    /// Returns a `Notified` future triggered whenever mode, policy, or close state changes.
    #[inline]
    pub(crate) fn notified(&self) -> tokio::sync::futures::Notified<'_> {
        self.inner.wake.notified()
    }

    /// Consumes 1 delivered inbound event against an active [`Self::trigger_n`]
    /// budget. Returns `true` if the budget just reached `0` and transitioned
    /// to halted (signalling that the caller must emit a `Passivated` event).
    #[inline]
    pub(crate) fn consume_one_event(&self) -> bool {
        // Zero-mutex fast path for default `Continuous` (and `Halted`) modes.
        if !self.inner.has_budget_fast.load(Ordering::Acquire) {
            return false;
        }
        self.consume_one_event_slow()
    }

    #[cold]
    fn consume_one_event_slow(&self) -> bool {
        let mut st = self.inner.state.lock().unwrap_or_else(|p| p.into_inner());
        match st.mode {
            ReadMode::Budget(0) => {
                st.mode = ReadMode::Halted;
                st.gen_id = st.gen_id.wrapping_add(1);
                let ver = st.gen_id;
                self.inner.has_budget_fast.store(false, Ordering::Release);
                self.inner.halted_fast.store(true, Ordering::Release);
                self.inner.state_ver.store(ver, Ordering::Release);
                false
            }
            ReadMode::Budget(1) => {
                st.mode = ReadMode::Halted;
                st.gen_id = st.gen_id.wrapping_add(1);
                let ver = st.gen_id;
                self.inner.has_budget_fast.store(false, Ordering::Release);
                self.inner.halted_fast.store(true, Ordering::Release);
                self.inner.state_ver.store(ver, Ordering::Release);
                true
            }
            ReadMode::Budget(rem) => {
                st.mode = ReadMode::Budget(rem - 1);
                false
            }
            ReadMode::Continuous | ReadMode::Halted => false,
        }
    }
}

// ── RAII Target Termination Detach Guard ─────────────────────────────────────

/// Automatically revokes a [`TerminateAttachment`] when an IO connection or
/// UDP endpoint exits before its target actor, preventing callback accumulation
/// on long-lived centralized broker actors.
pub(crate) struct DetachOnDrop(Option<TerminateAttachment>);

impl DetachOnDrop {
    #[inline]
    pub(crate) const fn new(att: TerminateAttachment) -> Self {
        Self(Some(att))
    }

    #[inline]
    pub(crate) const fn empty() -> Self {
        Self(None)
    }
}

impl Drop for DetachOnDrop {
    #[inline]
    fn drop(&mut self) {
        if let Some(att) = self.0.take() {
            att.detach();
        }
    }
}

// ── Shared Lock-Free Bounded Outbound IO Queue (TCP & UDP) ───────────────────

#[allow(clippy::large_enum_variant)]
enum BoundedQueueStorage<T> {
    Ring(BoundedMpmcRing<T>),
    Unbounded(Box<ConcurrentQueue<T>>),
}

impl<T> BoundedQueueStorage<T> {
    fn new(max_items: usize) -> Self {
        if max_items <= MAX_RING_IO_WRITE_QUEUE_ITEMS {
            Self::Ring(BoundedMpmcRing::with_capacity(max_items))
        } else {
            Self::Unbounded(Box::new(ConcurrentQueue::unbounded()))
        }
    }

    #[inline]
    fn try_push(&self, item: T) -> Result<(), (SendError, T)> {
        match self {
            Self::Ring(ring) => match ring.try_push(item) {
                Ok(()) => Ok(()),
                Err(LockfreePushError::Closed(v)) => Err((SendError::ProxyUnreachable, v)),
                Err(LockfreePushError::Full(v)) => Err((SendError::WriteQueueFull, v)),
            },
            Self::Unbounded(q) => q
                .push(item)
                .map_err(|e| (SendError::ProxyUnreachable, e.into_inner())),
        }
    }

    #[cfg(test)]
    fn try_push_with_after_ring_reserve_hook(
        &self,
        item: T,
        after_reserve: impl FnOnce(),
    ) -> Result<(), (SendError, T)> {
        match self {
            Self::Ring(ring) => match ring.try_push_with_after_reserve_hook(item, after_reserve) {
                Ok(()) => Ok(()),
                Err(LockfreePushError::Closed(v)) => Err((SendError::ProxyUnreachable, v)),
                Err(LockfreePushError::Full(v)) => Err((SendError::WriteQueueFull, v)),
            },
            Self::Unbounded(q) => {
                after_reserve();
                q.push(item)
                    .map_err(|e| (SendError::ProxyUnreachable, e.into_inner()))
            }
        }
    }

    #[inline]
    fn try_pop(&self) -> Option<T> {
        match self {
            Self::Ring(ring) => ring.try_pop(),
            Self::Unbounded(q) => q.pop().ok(),
        }
    }

    #[inline]
    fn is_empty(&self) -> bool {
        match self {
            Self::Ring(ring) => ring.is_empty(),
            Self::Unbounded(q) => q.is_empty(),
        }
    }

    #[inline]
    fn has_ready_item(&self) -> bool {
        match self {
            Self::Ring(ring) => ring.has_ready_item(),
            Self::Unbounded(q) => !q.is_empty(),
        }
    }

    #[inline]
    fn close(&self) {
        match self {
            Self::Ring(ring) => ring.close(),
            Self::Unbounded(q) => {
                q.close();
            }
        }
    }
}

/// Lazily initialized queue storage (`IO-P5`): allocates 0 bytes on idle or
/// read-only connections and constructs the backing [`BoundedMpmcRing`] (or
/// chunked `ConcurrentQueue`) on the first outbound write.
struct LazyBoundedQueue<T> {
    max_items: usize,
    storage: OnceLock<BoundedQueueStorage<T>>,
}

impl<T> LazyBoundedQueue<T> {
    #[inline]
    fn new(max_items: usize) -> Self {
        Self {
            max_items,
            storage: OnceLock::new(),
        }
    }

    #[inline]
    fn get_or_init_checked(&self, is_closed: impl Fn() -> bool) -> Option<&BoundedQueueStorage<T>> {
        if let Some(s) = self.storage.get() {
            return Some(s);
        }
        self.init_cold(is_closed)
    }

    #[cold]
    fn init_cold(&self, is_closed: impl Fn() -> bool) -> Option<&BoundedQueueStorage<T>> {
        if is_closed() {
            return None;
        }
        let s = self
            .storage
            .get_or_init(|| BoundedQueueStorage::new(self.max_items));
        // Pairs with `BoundedIoWriteQueue::close()`'s `IO_CLOSED_BIT` + `SeqCst`
        // fence before `close_if_initialized()` so a ring initialized concurrently
        // with `close()` is always sealed immediately.
        std::sync::atomic::fence(Ordering::SeqCst);
        if is_closed() {
            s.close();
            return None;
        }
        Some(s)
    }

    #[inline]
    fn try_pop(&self) -> Option<T> {
        self.storage.get()?.try_pop()
    }

    #[inline]
    fn is_empty(&self) -> bool {
        self.storage.get().is_none_or(BoundedQueueStorage::is_empty)
    }

    #[inline]
    fn has_ready_item(&self) -> bool {
        self.storage
            .get()
            .is_some_and(BoundedQueueStorage::has_ready_item)
    }

    #[inline]
    fn close_if_initialized(&self) {
        if let Some(s) = self.storage.get() {
            s.close();
        }
    }
}

const IO_RETIRED_BIT: usize = 1usize << (usize::BITS - 1);
const IO_CLOSED_BIT: usize = 1usize << (usize::BITS - 2);
/// Set by the sole writer task ONLY while armed to sleep on `writer_wake` (`IO-P3`),
/// allowing `IoEnqueueGuard::drop` to skip `writer_wake.notify_one()` on hot
/// pipelined writes with zero extra atomic RMWs and strict `AcqRel` linearizability.
const IO_WRITER_SLEEPING_BIT: usize = 1usize << (usize::BITS - 3);
const IO_ENQUEUERS_MASK: usize = !(IO_RETIRED_BIT | IO_CLOSED_BIT | IO_WRITER_SLEEPING_BIT);

#[repr(align(64))]
pub(crate) struct CachePadded<T>(pub(crate) T);

/// Lock-free bounded outbound queue enforcing both item count (`max_items`)
/// and total byte budget (`max_bytes`) with zero-overhead backpressure wakeup
/// via [`SpaceWaiterSlot`]. Reused by both `TcpWriterHandle` and `UdpHandle`.
///
/// Packs `IO_RETIRED_BIT`, `IO_CLOSED_BIT`, `IO_WRITER_SLEEPING_BIT`, and
/// `active_enqueuers` into a single cache-line-padded atomic word so
/// `try_push_or_return` linearizes atomically against `retire_writes()`,
/// `close()`, and writer sleep arming with zero Dekker gap and zero `SeqCst`
/// fences on the enqueue hot path.
pub(crate) struct BoundedIoWriteQueue<T> {
    max_items: usize,
    max_bytes: usize,
    /// Single atomic word packing `IO_RETIRED_BIT | IO_CLOSED_BIT | IO_WRITER_SLEEPING_BIT | active_enqueuers`.
    lifecycle_and_enq: CachePadded<AtomicUsize>,
    queued_items: CachePadded<AtomicUsize>,
    queued_bytes: CachePadded<AtomicUsize>,
    queue: LazyBoundedQueue<T>,
    writer_wake: Notify,
    retire_wake: Notify,
    space_waiters: SpaceWaiterSlot,
}

/// RAII sleep-arming guard for the sole writer loop (`IO-P3`).
///
/// While alive, `IO_WRITER_SLEEPING_BIT` is set in `lifecycle_and_enq`; dropping
/// the guard clears the bit before the writer resumes popping.
pub(crate) struct WriterSleepGuard<'a, T>(&'a BoundedIoWriteQueue<T>);

impl<T> Drop for WriterSleepGuard<'_, T> {
    #[inline]
    fn drop(&mut self) {
        self.0
            .lifecycle_and_enq
            .0
            .fetch_and(!IO_WRITER_SLEEPING_BIT, Ordering::Release);
    }
}

struct IoEnqueueGuard<'a, T> {
    queue: &'a BoundedIoWriteQueue<T>,
    pushed: bool,
}

impl<'a, T> IoEnqueueGuard<'a, T> {
    /// Atomically enters an enqueue section ONLY if neither `IO_RETIRED_BIT`
    /// nor `IO_CLOSED_BIT` is set (single `AcqRel` CAS, zero Dekker window).
    #[inline]
    fn try_enter(q: &'a BoundedIoWriteQueue<T>) -> Option<Self> {
        let mut cur = q.lifecycle_and_enq.0.load(Ordering::Acquire);
        loop {
            if (cur & (IO_RETIRED_BIT | IO_CLOSED_BIT)) != 0 {
                return None;
            }
            match q.lifecycle_and_enq.0.compare_exchange_weak(
                cur,
                cur + 1,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => {
                    return Some(Self {
                        queue: q,
                        pushed: false,
                    });
                }
                Err(actual) => cur = actual,
            }
        }
    }

    #[inline]
    fn mark_pushed(&mut self) {
        self.pushed = true;
    }
}

impl<T> Drop for IoEnqueueGuard<'_, T> {
    #[inline]
    fn drop(&mut self) {
        let prev = self
            .queue
            .lifecycle_and_enq
            .0
            .fetch_sub(1, Ordering::AcqRel);
        let last_retired = (prev & IO_ENQUEUERS_MASK) == 1 && (prev & IO_RETIRED_BIT) != 0;
        if (self.pushed || last_retired) && (prev & IO_WRITER_SLEEPING_BIT) != 0 {
            self.queue.writer_wake.notify_one();
        }
    }
}

impl<T> BoundedIoWriteQueue<T> {
    pub(crate) fn new(max_items: usize, max_bytes: usize) -> Self {
        Self {
            max_items,
            max_bytes,
            lifecycle_and_enq: CachePadded(AtomicUsize::new(0)),
            queued_items: CachePadded(AtomicUsize::new(0)),
            queued_bytes: CachePadded(AtomicUsize::new(0)),
            queue: LazyBoundedQueue::new(max_items),
            writer_wake: Notify::new(),
            retire_wake: Notify::new(),
            space_waiters: SpaceWaiterSlot::new(),
        }
    }

    #[cfg(test)]
    #[inline]
    pub(crate) fn is_storage_allocated(&self) -> bool {
        self.queue.storage.get().is_some()
    }

    #[allow(dead_code)]
    #[inline]
    pub(crate) const fn max_bytes(&self) -> usize {
        self.max_bytes
    }

    #[inline]
    pub(crate) fn queued_bytes(&self) -> usize {
        self.queued_bytes.0.load(Ordering::Acquire)
    }

    #[inline]
    pub(crate) fn is_closed(&self) -> bool {
        (self.lifecycle_and_enq.0.load(Ordering::Acquire) & IO_CLOSED_BIT) != 0
    }

    #[inline]
    pub(crate) fn is_writes_retired(&self) -> bool {
        (self.lifecycle_and_enq.0.load(Ordering::Acquire) & IO_RETIRED_BIT) != 0
    }

    #[cfg(test)]
    #[inline]
    pub(crate) fn is_empty(&self) -> bool {
        self.queue.is_empty()
    }

    /// Returns `true` iff the underlying queue has an already-published head
    /// item ready for immediate consumption (avoiding busy-spin when a producer
    /// is preempted between `BoundedMpmcRing` `tail` CAS and `sequence.store`,
    /// `BUG-06`).
    #[inline]
    pub(crate) fn has_ready_item(&self) -> bool {
        self.queue.has_ready_item()
    }

    #[cfg(test)]
    #[inline]
    pub(crate) fn has_active_enqueuers(&self) -> bool {
        (self.lifecycle_and_enq.0.load(Ordering::Acquire) & IO_ENQUEUERS_MASK) != 0
    }

    /// Returns `true` iff outbound writes are retired, zero producers remain
    /// mid-enqueue, AND the underlying queue is empty (`BUG-01`).
    ///
    /// Checking `retired && enqueuers == 0` with `Acquire` STRICTLY BEFORE
    /// `self.queue.is_empty()` establishes happens-before with every completed
    /// producer's `IoEnqueueGuard::drop` (`AcqRel`) and guarantees no new
    /// producer can enter afterward, eliminating tail-packet loss on graceful
    /// TCP/UDP shutdown.
    #[inline]
    pub(crate) fn is_retired_and_drained(&self) -> bool {
        let state = self.lifecycle_and_enq.0.load(Ordering::Acquire);
        (state & IO_RETIRED_BIT) != 0 && (state & IO_ENQUEUERS_MASK) == 0 && self.queue.is_empty()
    }

    #[inline]
    pub(crate) fn wake_writer(&self) {
        self.writer_wake.notify_one();
    }

    #[inline]
    pub(crate) fn writer_notified(&self) -> tokio::sync::futures::Notified<'_> {
        self.writer_wake.notified()
    }

    /// Marks the writer task as armed to sleep on `writer_wake` (`IO-P3`) after
    /// `notified.enable()` has already run, returning an RAII guard that clears
    /// `IO_WRITER_SLEEPING_BIT` on drop.
    #[inline]
    pub(crate) fn mark_writer_sleeping(&self) -> WriterSleepGuard<'_, T> {
        self.lifecycle_and_enq
            .0
            .fetch_or(IO_WRITER_SLEEPING_BIT, Ordering::AcqRel);
        WriterSleepGuard(self)
    }

    #[cfg(test)]
    #[inline]
    pub(crate) fn is_writer_sleeping(&self) -> bool {
        (self.lifecycle_and_enq.0.load(Ordering::Acquire) & IO_WRITER_SLEEPING_BIT) != 0
    }

    #[inline]
    pub(crate) fn retire_notified(&self) -> tokio::sync::futures::Notified<'_> {
        self.retire_wake.notified()
    }

    #[inline]
    pub(crate) fn space_slot(&self) -> &SpaceWaiterSlot {
        &self.space_waiters
    }

    pub(crate) fn try_push_or_return(
        &self,
        item: T,
        byte_len: usize,
    ) -> Result<(), (SendError, T)> {
        #[cfg(test)]
        {
            self.try_push_or_return_impl(item, byte_len, || {}, None)
        }
        #[cfg(not(test))]
        {
            self.try_push_or_return_impl(item, byte_len, || {})
        }
    }

    #[cfg(test)]
    pub(crate) fn try_push_or_return_with_before_push_hook(
        &self,
        item: T,
        byte_len: usize,
        before_push: impl FnOnce(),
    ) -> Result<(), (SendError, T)> {
        self.try_push_or_return_impl(item, byte_len, before_push, None)
    }

    #[cfg(test)]
    pub(crate) fn try_push_or_return_with_after_ring_reserve_hook(
        &self,
        item: T,
        byte_len: usize,
        after_reserve: impl FnOnce() + 'static,
    ) -> Result<(), (SendError, T)> {
        self.try_push_or_return_impl(item, byte_len, || {}, Some(Box::new(after_reserve)))
    }

    #[inline]
    fn try_push_or_return_impl(
        &self,
        item: T,
        byte_len: usize,
        before_push: impl FnOnce(),
        #[cfg(test)] after_ring_reserve: Option<Box<dyn FnOnce()>>,
    ) -> Result<(), (SendError, T)> {
        let Some(mut enq) = IoEnqueueGuard::try_enter(self) else {
            return Err((SendError::ProxyUnreachable, item));
        };
        // Pre-check single-item oversize AND current byte pressure BEFORE reserving
        // `queued_items` so oversized or byte-blocked writes never transiently
        // saturate item slots for smaller concurrent producers (`V02-C02`, `R2-BUG-07`).
        if byte_len > self.max_bytes
            || self
                .queued_bytes
                .0
                .load(Ordering::Acquire)
                .saturating_add(byte_len)
                > self.max_bytes
        {
            return Err((SendError::WriteQueueFull, item));
        }

        let mut cur_items = self.queued_items.0.load(Ordering::Relaxed);
        loop {
            if cur_items >= self.max_items {
                return Err((SendError::WriteQueueFull, item));
            }
            match self.queued_items.0.compare_exchange_weak(
                cur_items,
                cur_items + 1,
                Ordering::AcqRel,
                Ordering::Relaxed,
            ) {
                Ok(_) => break,
                Err(actual) => cur_items = actual,
            }
        }

        let mut cur_bytes = self.queued_bytes.0.load(Ordering::Relaxed);
        loop {
            if cur_bytes.saturating_add(byte_len) > self.max_bytes {
                let prev_items = self.queued_items.0.fetch_sub(1, Ordering::Release);
                if prev_items == self.max_items {
                    std::sync::atomic::fence(Ordering::SeqCst);
                    self.notify_current_space();
                }
                return Err((SendError::WriteQueueFull, item));
            }
            match self.queued_bytes.0.compare_exchange_weak(
                cur_bytes,
                cur_bytes + byte_len,
                Ordering::AcqRel,
                Ordering::Relaxed,
            ) {
                Ok(_) => break,
                Err(actual) => cur_bytes = actual,
            }
        }

        let Some(storage) = self.queue.get_or_init_checked(|| self.is_closed()) else {
            self.queued_items.0.fetch_sub(1, Ordering::Release);
            self.queued_bytes.0.fetch_sub(byte_len, Ordering::Release);
            std::sync::atomic::fence(Ordering::SeqCst);
            self.space_waiters.notify_closed();
            return Err((SendError::ProxyUnreachable, item));
        };

        if self.is_closed() {
            self.queued_items.0.fetch_sub(1, Ordering::Release);
            self.queued_bytes.0.fetch_sub(byte_len, Ordering::Release);
            std::sync::atomic::fence(Ordering::SeqCst);
            self.space_waiters.notify_closed();
            return Err((SendError::ProxyUnreachable, item));
        }

        before_push();

        #[cfg(test)]
        let push_res = if let Some(hook) = after_ring_reserve {
            storage.try_push_with_after_ring_reserve_hook(item, hook)
        } else {
            storage.try_push(item)
        };
        #[cfg(not(test))]
        let push_res = storage.try_push(item);

        if let Err((err, returned)) = push_res {
            self.queued_items.0.fetch_sub(1, Ordering::Release);
            self.queued_bytes.0.fetch_sub(byte_len, Ordering::Release);
            std::sync::atomic::fence(Ordering::SeqCst);
            self.notify_current_space();
            return Err((err, returned));
        }
        enq.mark_pushed();
        Ok(())
    }

    /// Asynchronously pushes `item` of size `byte_len`, waiting on
    /// [`SpaceWaiterSlot`] while full (bounded by optional `timeout` on
    /// `system.clock()`).
    ///
    /// Holds [`AsyncSpaceGuard`] outside the retry loop and guards any clock
    /// timer with [`crate::mailbox::backpressure::CancelOnDrop`] so multi-writer
    /// wakeups stay linear and dropped futures never leak scheduled timers.
    pub(crate) async fn push_async(
        &self,
        system: &ActorSystem,
        mut item: T,
        byte_len: usize,
        timeout: Option<Duration>,
    ) -> Result<(), SendError> {
        if system.is_shutting_down() {
            return Err(SendError::SystemShutdown);
        }
        if byte_len > self.max_bytes {
            return Err(SendError::WriteQueueFull);
        }

        // Fast path: single synchronous try before allocating timers or registering waiters.
        item = match self.try_push_or_return(item, byte_len) {
            Ok(()) => return Ok(()),
            Err((SendError::WriteQueueFull, returned)) => returned,
            Err((err, _)) => return Err(err),
        };
        if timeout == Some(Duration::ZERO) {
            return Err(SendError::WriteQueueFull);
        }

        // `PERF-01` + `R4-PERF-01`: Only bind a dynamic `Clock` when `system` uses
        // a custom virtual clock (`MockClock`); production wall-clock timeouts pin
        // `tokio::time::Sleep` directly on the future stack with 0 heap allocations.
        let custom_clock = system.uses_custom_clock().then(|| system.clock());
        let mut deadline =
            timeout.map(|d| crate::mailbox::backpressure::AsyncDeadline::new(d, custom_clock));
        let mut shutdown_sig = system.shutdown_signal();
        let space_guard = self.space_slot().enter_async_bytes(byte_len);

        loop {
            if system.is_shutting_down() {
                return Err(SendError::SystemShutdown);
            }
            if deadline
                .as_ref()
                .is_some_and(crate::mailbox::backpressure::AsyncDeadline::is_expired)
            {
                return Err(SendError::WriteQueueFull);
            }

            let wait_fut = space_guard.notified();
            tokio::pin!(wait_fut);
            wait_fut.as_mut().enable();
            std::sync::atomic::fence(Ordering::SeqCst);

            match self.try_push_or_return(item, byte_len) {
                Ok(()) => {
                    space_guard.mark_succeeded_with_space(|| self.available_budget());
                    return Ok(());
                }
                Err((SendError::WriteQueueFull, returned)) => {
                    item = returned;
                    let (avail_items, avail_bytes) = self.available_budget();
                    space_guard.forward_unused_credit_with_space(avail_items, avail_bytes);
                }
                Err((err, _)) => return Err(err),
            }

            if let Some(ref mut dl) = deadline {
                if dl.is_expired() {
                    return Err(SendError::WriteQueueFull);
                }
                tokio::select! {
                    biased;
                    _ = shutdown_sig.wait() => return Err(SendError::SystemShutdown),
                    got_space = dl.wait_or_space(wait_fut) => {
                        if !got_space {
                            return match self.try_push_or_return(item, byte_len) {
                                Ok(()) => {
                                    space_guard.mark_succeeded_with_space(|| self.available_budget());
                                    Ok(())
                                }
                                Err((err, _)) => Err(err),
                            };
                        }
                    }
                }
            } else {
                tokio::select! {
                    biased;
                    _ = shutdown_sig.wait() => return Err(SendError::SystemShutdown),
                    _ = &mut wait_fut => {}
                }
            }
        }
    }

    #[inline]
    pub(crate) fn pop(&self) -> Option<T> {
        self.queue.try_pop()
    }

    /// Releases `items` and `bytes` back to the outbound budget after flushing
    /// onto the socket and wakes blocked async writers.
    #[inline]
    pub(crate) fn available_budget(&self) -> (usize, usize) {
        let used_items = self.queued_items.0.load(Ordering::Acquire);
        let used_bytes = self.queued_bytes.0.load(Ordering::Acquire);
        (
            self.max_items.saturating_sub(used_items),
            self.max_bytes.saturating_sub(used_bytes),
        )
    }

    #[inline]
    fn notify_current_space(&self) {
        let (avail_items, avail_bytes) = self.available_budget();
        self.space_waiters
            .notify_bytes_released(avail_items, avail_bytes);
    }

    #[inline]
    pub(crate) fn release_budget(&self, items: usize, bytes: usize) {
        if items > 0 {
            self.queued_items.0.fetch_sub(items, Ordering::Release);
        }
        if bytes > 0 {
            self.queued_bytes.0.fetch_sub(bytes, Ordering::Release);
        }
        if items > 0 || bytes > 0 {
            std::sync::atomic::fence(Ordering::SeqCst);
            self.notify_current_space();
        }
    }

    pub(crate) fn retire_writes(&self) {
        let prev = self
            .lifecycle_and_enq
            .0
            .fetch_or(IO_RETIRED_BIT, Ordering::AcqRel);
        if (prev & IO_RETIRED_BIT) == 0 {
            std::sync::atomic::fence(Ordering::SeqCst);
            self.space_waiters.notify_closed();
            self.retire_wake.notify_waiters();
            self.writer_wake.notify_waiters();
        }
    }

    pub(crate) fn close(&self) {
        let prev = self
            .lifecycle_and_enq
            .0
            .fetch_or(IO_RETIRED_BIT | IO_CLOSED_BIT, Ordering::AcqRel);
        if (prev & IO_CLOSED_BIT) == 0 {
            std::sync::atomic::fence(Ordering::SeqCst);
            self.queue.close_if_initialized();
            self.space_waiters.notify_closed();
            self.retire_wake.notify_waiters();
            self.writer_wake.notify_waiters();
        }
    }
}

// ── RFC 1123 Hostname Validation & Happy-Eyeballs TCP Dialer (Zero `remote` Dep) ─

/// Validates an RFC 1123 DNS hostname (`1..=253` ASCII bytes) or IP literal.
pub(crate) fn validate_io_host(host: &str) -> Result<(), ActorError> {
    if host.is_empty() || host.len() > MAX_HOSTNAME_LEN {
        return Err(ActorError::with_message(
            ErrorCode::InvalidArgument,
            format!(
                "hostname length {} must be within 1..={MAX_HOSTNAME_LEN}",
                host.len()
            ),
        ));
    }
    if host.parse::<IpAddr>().is_ok() {
        return Ok(());
    }
    let trimmed = host.strip_suffix('.').unwrap_or(host);
    if trimmed.is_empty() {
        return Err(ActorError::with_message(
            ErrorCode::InvalidArgument,
            "hostname cannot be empty",
        ));
    }
    for label in trimmed.split('.') {
        if label.is_empty() || label.len() > 63 {
            return Err(ActorError::with_message(
                ErrorCode::InvalidArgument,
                format!("invalid DNS label length in hostname `{host}`"),
            ));
        }
        let bytes = label.as_bytes();
        if bytes[0] == b'-' || bytes[bytes.len() - 1] == b'-' {
            return Err(ActorError::with_message(
                ErrorCode::InvalidArgument,
                format!("DNS label in `{host}` cannot begin or end with '-'"),
            ));
        }
        if !bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || *b == b'-')
        {
            return Err(ActorError::with_message(
                ErrorCode::InvalidArgument,
                format!("hostname `{host}` contains invalid non-RFC1123 characters"),
            ));
        }
    }
    Ok(())
}

/// Resolves `(host, port)` asynchronously and connects using RFC 8305 Happy
/// Eyeballs staggered IPv6/IPv4 attempts bounded by `timeout`.
pub(crate) async fn connect_tcp_host_happy_eyeballs(
    host: &str,
    port: u16,
    timeout: Duration,
) -> Result<(TcpStream, SocketAddr), ActorError> {
    validate_io_host(host)?;
    let deadline = Instant::now().checked_add(timeout);

    if let Ok(ip) = host.parse::<IpAddr>() {
        let addr = SocketAddr::new(ip, port);
        let stream = tokio::time::timeout(timeout, TcpStream::connect(addr))
            .await
            .map_err(|_| {
                ActorError::with_message(
                    ErrorCode::ConnectionTimeout,
                    format!("TCP connect to {addr} timed out after {timeout:?}"),
                )
            })?
            .map_err(|err| {
                ActorError::with_message(
                    ErrorCode::RemoteLinkUnreachable,
                    format!("TCP connect to {addr} failed: {err}"),
                )
            })?;
        return Ok((stream, addr));
    }

    let resolved_iter = tokio::time::timeout(timeout, tokio::net::lookup_host((host, port)))
        .await
        .map_err(|_| {
            ActorError::with_message(
                ErrorCode::ConnectionTimeout,
                format!("DNS lookup for `{host}:{port}` timed out after {timeout:?}"),
            )
        })?
        .map_err(|err| {
            ActorError::with_message(
                ErrorCode::RemoteLinkUnreachable,
                format!("DNS lookup for `{host}:{port}` failed: {err}"),
            )
        })?;

    // `R4-PERF-08`: Honor the address family preferred by the OS resolver's first
    // result while interleaving IPv6/IPv4 per RFC 8305 and deduplicating repeats.
    let mut primary = Vec::new();
    let mut secondary = Vec::new();
    let mut first_is_v6: Option<bool> = None;
    for addr in resolved_iter {
        let is_v6 = addr.is_ipv6();
        let first_v6 = *first_is_v6.get_or_insert(is_v6);
        let bucket = if is_v6 == first_v6 {
            &mut primary
        } else {
            &mut secondary
        };
        if !bucket.contains(&addr) {
            bucket.push(addr);
        }
    }

    let mut candidates = Vec::with_capacity(primary.len() + secondary.len());
    let mut p_iter = primary.into_iter();
    let mut s_iter = secondary.into_iter();
    loop {
        let a = p_iter.next();
        let b = s_iter.next();
        if a.is_none() && b.is_none() {
            break;
        }
        if let Some(addr) = a {
            candidates.push(addr);
        }
        if let Some(addr) = b {
            candidates.push(addr);
        }
    }

    if candidates.is_empty() {
        return Err(ActorError::with_message(
            ErrorCode::RemoteLinkUnreachable,
            format!("DNS lookup for `{host}:{port}` returned no addresses"),
        ));
    }

    let mut join_set = tokio::task::JoinSet::new();
    let mut idx = 0usize;
    let mut last_err: Option<String> = None;

    loop {
        if idx < candidates.len() && join_set.is_empty() {
            let addr = candidates[idx];
            idx += 1;
            join_set.spawn(async move {
                TcpStream::connect(addr)
                    .await
                    .map(|stream| (stream, addr))
                    .map_err(|e| (addr, e))
            });
        }

        let remaining = if let Some(dl) = deadline {
            let now = Instant::now();
            if now >= dl {
                join_set.abort_all();
                return Err(ActorError::with_message(
                    ErrorCode::ConnectionTimeout,
                    format!("TCP connect to `{host}:{port}` timed out after {timeout:?}"),
                ));
            }
            Some(dl - now)
        } else {
            None
        };

        if idx < candidates.len() {
            let stagger =
                remaining.map_or(HAPPY_EYEBALLS_STAGGER, |r| HAPPY_EYEBALLS_STAGGER.min(r));
            match tokio::time::timeout(stagger, join_set.join_next()).await {
                Ok(Some(Ok(Ok((stream, addr))))) => {
                    join_set.abort_all();
                    return Ok((stream, addr));
                }
                Ok(Some(Ok(Err((addr, err))))) => {
                    last_err = Some(format!("{addr}: {err}"));
                    // Launch next candidate immediately on fast failure (e.g. ECONNREFUSED).
                    let next_addr = candidates[idx];
                    idx += 1;
                    join_set.spawn(async move {
                        TcpStream::connect(next_addr)
                            .await
                            .map(|stream| (stream, next_addr))
                            .map_err(|e| (next_addr, e))
                    });
                }
                Ok(Some(Err(join_err))) => {
                    last_err = Some(format!("dial task failed: {join_err}"));
                }
                Ok(None) => {}
                Err(_) => {
                    // Stagger interval elapsed -> start next interleaved candidate in parallel.
                    let next_addr = candidates[idx];
                    idx += 1;
                    join_set.spawn(async move {
                        TcpStream::connect(next_addr)
                            .await
                            .map(|stream| (stream, next_addr))
                            .map_err(|e| (next_addr, e))
                    });
                }
            }
        } else {
            let join_res = if let Some(rem) = remaining {
                match tokio::time::timeout(rem, join_set.join_next()).await {
                    Ok(opt) => Ok(opt),
                    Err(_) => Err(()),
                }
            } else {
                Ok(join_set.join_next().await)
            };
            match join_res {
                Ok(Some(Ok(Ok((stream, addr))))) => {
                    join_set.abort_all();
                    return Ok((stream, addr));
                }
                Ok(Some(Ok(Err((addr, err))))) => {
                    last_err = Some(format!("{addr}: {err}"));
                }
                Ok(Some(Err(join_err))) => {
                    last_err = Some(format!("dial task failed: {join_err}"));
                }
                Ok(None) => {
                    let detail = last_err.unwrap_or_else(|| "all dial attempts failed".to_owned());
                    return Err(ActorError::with_message(
                        ErrorCode::RemoteLinkUnreachable,
                        format!("TCP connect to `{host}:{port}` failed ({detail})"),
                    ));
                }
                Err(()) => {
                    join_set.abort_all();
                    return Err(ActorError::with_message(
                        ErrorCode::ConnectionTimeout,
                        format!("TCP connect to `{host}:{port}` timed out after {timeout:?}"),
                    ));
                }
            }
        }
    }
}

#[cfg(test)]
mod r01_r02_backpressure_tests {
    use super::*;
    use std::future::Future;
    use std::pin::pin;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::task::{Context, Poll, Wake, Waker};

    #[test]
    fn r01_post_success_releases_across_all_three_windows_wake_peer() {
        // Window 1 (release between `try_push_or_return` and `mark_succeeded_with_space`):
        {
            let q = BoundedIoWriteQueue::new(1, 10);
            {
                let a = q.space_slot().enter_async_bytes(10);
                let b = q.space_slot().enter_async_bytes(10);
                let mut cx = Context::from_waker(Waker::noop());
                let mut b_notified = pin!(b.notified());
                assert!(b_notified.as_mut().poll(&mut cx).is_pending());

                // `a` wins its optimistic first `try_push` (with `credited_bytes == 0`),
                // then consumer pops item 1 and calls `release_budget(1, 10)` BEFORE
                // `a` reaches `mark_succeeded_with_space`: `release_budget` credits `a`
                // and skips `b`. `mark_succeeded_with_space` must remove `a` and
                // Dekker-recheck live space to wake `b` with zero extra releases!
                q.try_push_or_return(1u8, 10).unwrap();
                assert_eq!(q.pop(), Some(1));
                q.release_budget(1, 10);
                assert!(
                    b_notified.as_mut().poll(&mut cx).is_pending(),
                    "precondition: release while `a` is still in arena credited `a`, not `b`"
                );
                a.mark_succeeded_with_space(|| q.available_budget());
                assert!(
                    b_notified.as_mut().poll(&mut cx).is_ready(),
                    "R01 Window 1: release between try_push and mark_succeeded_with_space must wake B"
                );
            }
            assert_eq!(q.space_slot().waiter_count(), 0);
        }

        // Window 2 (exact G17-recheck R01: release between `mark_succeeded()` and `drop(a)`):
        {
            let q = BoundedIoWriteQueue::new(1, 10);
            q.try_push_or_return(0u8, 10).unwrap();
            {
                let a = q.space_slot().enter_async_bytes(10);
                let b = q.space_slot().enter_async_bytes(10);
                let mut cx = Context::from_waker(Waker::noop());
                let mut pending = pin!(b.notified());
                assert!(pending.as_mut().poll(&mut cx).is_pending());
                assert_eq!(q.pop(), Some(0));
                q.release_budget(1, 10);
                assert!(pin!(a.notified()).as_mut().poll(&mut cx).is_ready());
                q.try_push_or_return(1, 10).unwrap();
                a.mark_succeeded();
                assert_eq!(q.pop(), Some(1));
                q.release_budget(1, 10);
                drop(a);
                assert!(
                    pending.as_mut().poll(&mut cx).is_ready(),
                    "R01 Window 2: release after mark_succeeded() before drop(a) must wake B"
                );
                assert!(q.is_empty());
                assert_eq!(q.queued_bytes(), 0);
            }
            assert_eq!(q.space_slot().waiter_count(), 0);
        }

        // Window 3 (release after `drop(a)`):
        {
            let q = BoundedIoWriteQueue::new(1, 10);
            q.try_push_or_return(0u8, 10).unwrap();
            {
                let a = q.space_slot().enter_async_bytes(10);
                let b = q.space_slot().enter_async_bytes(10);
                let mut cx = Context::from_waker(Waker::noop());
                let mut pending = pin!(b.notified());
                assert!(pending.as_mut().poll(&mut cx).is_pending());
                assert_eq!(q.pop(), Some(0));
                q.release_budget(1, 10);
                assert!(pin!(a.notified()).as_mut().poll(&mut cx).is_ready());
                q.try_push_or_return(1, 10).unwrap();
                a.mark_succeeded();
                drop(a);
                assert_eq!(q.pop(), Some(1));
                q.release_budget(1, 10);
                assert!(
                    pending.as_mut().poll(&mut cx).is_ready(),
                    "R01 Window 3: release after drop(a) must wake B"
                );
            }
            assert_eq!(q.space_slot().waiter_count(), 0);
        }
    }

    #[tokio::test]
    async fn r02_full_queue_two_waiters_stop_waking_and_progress_on_next_release() {
        struct CountWaker(AtomicUsize);
        impl Wake for CountWaker {
            fn wake(self: Arc<Self>) {
                self.0.fetch_add(1, Ordering::Relaxed);
            }
            fn wake_by_ref(self: &Arc<Self>) {
                self.0.fetch_add(1, Ordering::Relaxed);
            }
        }

        let sys = ActorSystem::new(Default::default()).unwrap();
        let q = BoundedIoWriteQueue::new(1, 10);
        q.try_push_or_return(0u8, 10).unwrap();

        let w = Arc::new(CountWaker(AtomicUsize::new(0)));
        let wake = Waker::from(Arc::clone(&w));
        let mut cx = Context::from_waker(&wake);

        let mut a = Box::pin(q.push_async(&sys, 1, 10, None));
        let mut b = Box::pin(q.push_async(&sys, 2, 10, None));
        assert!(a.as_mut().poll(&mut cx).is_pending());
        assert!(b.as_mut().poll(&mut cx).is_pending());

        // Single release stolen by a 3rd synchronous writer -> queue is FULL again.
        assert_eq!(q.pop(), Some(0));
        q.release_budget(1, 10);
        q.try_push_or_return(3, 10).unwrap();

        for _ in 0..100 {
            let before = w.0.load(Ordering::Relaxed);
            assert!(a.as_mut().poll(&mut cx).is_pending());
            assert!(b.as_mut().poll(&mut cx).is_pending());
            if w.0.load(Ordering::Relaxed) == before {
                break;
            }
        }
        let wakes = w.0.load(Ordering::Relaxed);
        assert!(
            wakes <= 2,
            "R02: full queue after single stolen release must stop waking immediately, saw wakes={wakes}"
        );

        // Next genuine release MUST advance and let at least one waiter succeed.
        assert_eq!(q.pop(), Some(3));
        q.release_budget(1, 10);
        let a_res = a.as_mut().poll(&mut cx);
        let b_res = b.as_mut().poll(&mut cx);
        assert!(
            matches!(a_res, Poll::Ready(Ok(()))) || matches!(b_res, Poll::Ready(Ok(()))),
            "R02: subsequent release must allow a parked waiter to make progress: a={a_res:?} b={b_res:?}"
        );

        drop(a);
        drop(b);
        sys.shutdown().await.unwrap();
    }

    #[test]
    fn io_p5_lazy_write_queue_defers_storage_until_first_write_and_seals_without_alloc_on_close() {
        let idle = BoundedIoWriteQueue::<Bytes>::new(1_024, 4 * 1024 * 1024);
        assert!(
            !idle.is_storage_allocated(),
            "IO-P5: newly constructed queue must not eagerly allocate BoundedMpmcRing"
        );
        assert!(idle.is_empty());
        assert!(idle.pop().is_none());
        idle.close();
        assert!(
            !idle.is_storage_allocated(),
            "IO-P5: closing an idle queue must not allocate ring storage"
        );
        assert_eq!(
            idle.try_push_or_return(Bytes::from_static(b"late"), 4)
                .unwrap_err()
                .0,
            SendError::ProxyUnreachable
        );
        assert!(
            !idle.is_storage_allocated(),
            "IO-P5: pushing to an already-closed queue must not allocate ring storage"
        );

        let active = BoundedIoWriteQueue::<Bytes>::new(1_024, 4 * 1024 * 1024);
        assert!(!active.is_storage_allocated());
        active
            .try_push_or_return(Bytes::from_static(b"hello"), 5)
            .unwrap();
        assert!(
            active.is_storage_allocated(),
            "IO-P5: first write must allocate backing storage lazily"
        );
        assert_eq!(active.pop(), Some(Bytes::from_static(b"hello")));
        active.release_budget(1, 5);
        assert!(active.is_empty());
    }

    #[tokio::test]
    async fn io_b4_zero_byte_waiter_wakes_when_avail_frames_nonzero_and_avail_bytes_zero() {
        let sys = ActorSystem::new(Default::default()).unwrap();

        // Case 1: Queue has 2 frame slots and 1024 byte budget.
        // Slot 1 holds 1024 bytes, Slot 2 holds 0 bytes -> (avail_frames=0, avail_bytes=0).
        // Releasing Slot 2 frees 1 frame slot with 0 bytes -> (avail_frames=1, avail_bytes=0).
        // A parked 0-byte UDP waiter MUST wake and succeed immediately!
        let q = BoundedIoWriteQueue::<Bytes>::new(2, 1024);
        q.try_push_or_return(Bytes::from(vec![1u8; 1024]), 1024)
            .unwrap();
        q.try_push_or_return(Bytes::new(), 0).unwrap();

        let waker = Waker::noop();
        let mut cx = Context::from_waker(waker);
        let mut zero_fut = Box::pin(q.push_async(&sys, Bytes::new(), 0, None));
        assert!(zero_fut.as_mut().poll(&mut cx).is_pending());

        // Drain the 0-byte slot while the 1024-byte slot still occupies 100% of byte budget.
        assert_eq!(q.pop().map(|b| b.len()), Some(1024));
        // Re-push 1024-byte item? Instead, drain the second (0-byte) item by popping both
        // and keeping 1024 bytes accounted as in-flight:
        assert_eq!(q.pop().map(|b| b.len()), Some(0));
        // Release ONLY the 0-byte slot's permit -> avail_items = 1, avail_bytes = 0!
        q.release_budget(1, 0);
        assert_eq!(q.available_budget(), (1, 0));

        assert!(
            matches!(zero_fut.as_mut().poll(&mut cx), Poll::Ready(Ok(()))),
            "IO-B4: 0-byte waiter must wake when avail_frames > 0 even if avail_bytes == 0"
        );
        drop(zero_fut);

        // Case 2: [Waiter1(1024B), Waiter2(0B)] parked behind full queue (2 slots, 1024 bytes).
        // Releasing (2, 1024) must wake BOTH Waiter1 and Waiter2 (rem_bytes hitting 0 must
        // not short-circuit before visiting Waiter2).
        let q2 = BoundedIoWriteQueue::<Bytes>::new(2, 1024);
        q2.try_push_or_return(Bytes::from(vec![2u8; 1024]), 1024)
            .unwrap();
        q2.try_push_or_return(Bytes::new(), 0).unwrap();

        let mut w1 = Box::pin(q2.push_async(&sys, Bytes::from(vec![3u8; 1024]), 1024, None));
        let mut w2 = Box::pin(q2.push_async(&sys, Bytes::new(), 0, None));
        assert!(w1.as_mut().poll(&mut cx).is_pending());
        assert!(w2.as_mut().poll(&mut cx).is_pending());

        assert!(q2.pop().is_some());
        assert!(q2.pop().is_some());
        q2.release_budget(2, 1024);

        assert!(
            matches!(w1.as_mut().poll(&mut cx), Poll::Ready(Ok(()))),
            "IO-B4: 1024B waiter must succeed"
        );
        assert!(
            matches!(w2.as_mut().poll(&mut cx), Poll::Ready(Ok(()))),
            "IO-B4: trailing 0-byte waiter must also wake and succeed after rem_bytes hits 0"
        );

        drop(w1);
        drop(w2);
        sys.shutdown().await.unwrap();
    }

    #[tokio::test]
    async fn io_p3_writer_sleeping_bit_gates_wakeup_without_lost_notifications() {
        let q = Arc::new(BoundedIoWriteQueue::<u64>::new(64, 64 * 8));

        // While writer is awake (not armed), push must NOT leave a spurious wakeup permit.
        q.try_push_or_return(1, 8).unwrap();
        assert_eq!(q.pop(), Some(1));
        q.release_budget(1, 8);

        let notified = q.writer_notified();
        tokio::pin!(notified);
        assert!(
            !notified.as_mut().enable(),
            "IO-P3: push while writer awake must not store redundant Notify permit"
        );

        // Once writer arms `mark_writer_sleeping()`, the very next push MUST wake `notified`.
        let sleep_guard = q.mark_writer_sleeping();
        q.try_push_or_return(2, 8).unwrap();
        tokio::time::timeout(Duration::from_secs(1), &mut notified)
            .await
            .expect("IO-P3: push while writer sleeping must wake writer_notified");
        drop(sleep_guard);
        assert_eq!(q.pop(), Some(2));
        q.release_budget(1, 8);

        // Multi-threaded producer/consumer stress verifying zero lost wakeups.
        let total = 20_000u64;
        let q_prod = Arc::clone(&q);
        let prod = std::thread::spawn(move || {
            for i in 0..total {
                loop {
                    match q_prod.try_push_or_return(i, 8) {
                        Ok(()) => break,
                        Err((SendError::WriteQueueFull, _)) => std::thread::yield_now(),
                        Err((e, _)) => panic!("unexpected error: {e:?}"),
                    }
                }
            }
            q_prod.retire_writes();
        });

        let mut expected = 0u64;
        while expected < total {
            let mut drained = 0usize;
            while let Some(v) = q.pop() {
                assert_eq!(v, expected);
                expected += 1;
                drained += 1;
            }
            if drained > 0 {
                q.release_budget(drained, drained * 8);
                continue;
            }
            let n = q.writer_notified();
            tokio::pin!(n);
            n.as_mut().enable();
            let _guard = q.mark_writer_sleeping();
            if q.has_ready_item() || q.is_retired_and_drained() {
                continue;
            }
            tokio::time::timeout(Duration::from_secs(5), &mut n)
                .await
                .expect("IO-P3: writer must never miss a wakeup under concurrent stress");
        }
        prod.join().unwrap();
        assert_eq!(expected, total);
    }

    #[test]
    fn bug01_is_retired_and_drained_requires_zero_enqueuers_before_empty_check() {
        use std::sync::mpsc;

        let q = Arc::new(BoundedIoWriteQueue::<u64>::new(8, 1024));
        let (entered_tx, entered_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel();

        let q_prod = Arc::clone(&q);
        let prod = std::thread::spawn(move || {
            q_prod
                .try_push_or_return_with_before_push_hook(42, 8, || {
                    entered_tx.send(()).unwrap();
                    release_rx.recv().unwrap();
                })
                .unwrap();
        });

        // Producer acquired `IoEnqueueGuard` before `retire_writes()`, queue still empty.
        entered_rx.recv().unwrap();
        q.retire_writes();
        assert!(q.is_writes_retired());
        assert!(q.has_active_enqueuers());
        assert!(q.is_empty());
        assert!(
            !q.is_retired_and_drained(),
            "BUG-01: retired queue with an active in-flight enqueuer is NOT drained"
        );

        // Release producer: it pushes `42` and drops `IoEnqueueGuard` (enqueuers -> 0).
        release_tx.send(()).unwrap();
        prod.join().unwrap();

        assert!(!q.has_active_enqueuers());
        assert!(
            !q.is_retired_and_drained(),
            "BUG-01: retired queue with 0 enqueuers MUST still report not drained while item 42 is queued"
        );
        assert_eq!(q.pop(), Some(42));
        q.release_budget(1, 8);
        assert!(
            q.is_retired_and_drained(),
            "BUG-01: only after popping the tail item with retired=true && enqueuers=0 is queue drained"
        );
    }
}
