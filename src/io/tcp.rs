//! High-performance TCP/TLS client and connection engine (`raf::io::tcp`).
//!
//! 100% Safe Rust. Combines:
//! - Configurable [`crate::io::ReadPolicy`] framing (`AtMost`, `Exactly`, `AtLeast`,
//!   `LengthPrefixed`) with progressive `BytesMut` buffer reuse and high-water
//!   shrinking;
//! - CAF-style [`ReadControlHandle`] (`halt`/`trigger`/`trigger_n`/`configure_read`)
//!   layered over bounded-mailbox `.send_async()` backpressure;
//! - Lock-free bounded [`TcpWriterHandle`] backed by `BoundedMpmcRing` +
//!   `SpaceWaiterSlot` + 64 KiB write coalescing + TCP half-close (`shutdown_write`);
//! - Optional verified TLS (`feature = "tls"`) reusing [`crate::TlsClientConfig`].

use std::collections::VecDeque;
use std::fmt;
use std::io;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::{Bytes, BytesMut};
use socket2::{Domain, Protocol as SocketProtocol, SockAddr, SockRef, Socket, Type};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Notify, OwnedSemaphorePermit, Semaphore, watch};

use crate::actor::OneWayTarget;
use crate::error::{ActorError, ErrorCode, SendError};
use crate::io::{
    AcceptId, BoundedIoWriteQueue, CachePadded, ConnId, DetachOnDrop, IoCloseReason,
    ReadControlHandle, ReadPolicy, allocate_accept_id, allocate_conn_id,
    connect_tcp_host_happy_eyeballs, extract_frame,
};
use crate::request::anon_mail;
use crate::runtime::ActorSystem;

/// Maximum outbound frames drained per writer flush batch.
const WRITER_FLUSH_BATCH: usize = 64;
/// Coalescing threshold (`64 KiB`) combining small frames into a single syscall / TLS record.
const WRITER_COALESCE_MAX_BYTES: usize = 64 * 1024;
/// Maximum progressive read chunk per `read_buf` syscall (`64 KiB`).
const PROGRESSIVE_READ_CHUNK: usize = 64 * 1024;
/// Maximum `WriteAck` events drained per reader loop turn so saturated outbound
/// writers with `ack_writes == true` cannot starve inbound socket reads (`IO-B7`).
const MAX_ACK_DRAIN_BATCH: usize = 64;

// ── Static-Dispatch Plain / TLS Stream Halves ────────────────────────────────

pub(crate) enum IoStream {
    Plain(TcpStream),
    #[cfg(feature = "tls")]
    Tls(Box<tokio_rustls::TlsStream<TcpStream>>),
}

pub(crate) enum IoReadHalf {
    Plain(OwnedReadHalf),
    #[cfg(feature = "tls")]
    Tls(tokio::io::ReadHalf<tokio_rustls::TlsStream<TcpStream>>),
}

pub(crate) enum IoWriteHalf {
    Plain(OwnedWriteHalf),
    #[cfg(feature = "tls")]
    Tls(tokio::io::WriteHalf<tokio_rustls::TlsStream<TcpStream>>),
}

impl IoStream {
    pub(crate) fn into_split(self) -> (IoReadHalf, IoWriteHalf) {
        match self {
            Self::Plain(tcp) => {
                let (r, w) = tcp.into_split();
                (IoReadHalf::Plain(r), IoWriteHalf::Plain(w))
            }
            #[cfg(feature = "tls")]
            Self::Tls(tls) => {
                let (r, w) = tokio::io::split(*tls);
                (IoReadHalf::Tls(r), IoWriteHalf::Tls(w))
            }
        }
    }
}

impl IoReadHalf {
    /// Returns `true` for plain TCP so an idle connection can defer allocating
    /// its initial `BytesMut` read buffer until the kernel signals readability (`IO-P5`).
    #[inline]
    fn can_defer_read_alloc(&self) -> bool {
        matches!(self, Self::Plain(_))
    }

    async fn wait_readable(&self) -> io::Result<()> {
        match self {
            Self::Plain(r) => r.readable().await,
            #[cfg(feature = "tls")]
            Self::Tls(_) => Ok(()),
        }
    }

    async fn read_buf(&mut self, buf: &mut BytesMut) -> io::Result<usize> {
        match self {
            Self::Plain(r) => r.read_buf(buf).await,
            #[cfg(feature = "tls")]
            Self::Tls(r) => r.read_buf(buf).await,
        }
    }
}

impl IoWriteHalf {
    #[inline]
    fn needs_flush(&self) -> bool {
        match self {
            Self::Plain(_) => false,
            #[cfg(feature = "tls")]
            Self::Tls(_) => true,
        }
    }

    /// Zero-copy vectored write across `batch` on plain TCP sockets (`S3P-14`),
    /// bumping `progress` on every non-zero syscall so `peer_eof` stall timers
    /// distinguish active slow drains from true zero-window stalls (`GLM-BUG-22`).
    async fn write_plain_vectored_all(
        &mut self,
        batch: &[Bytes],
        progress: &std::sync::atomic::AtomicU64,
    ) -> Option<io::Result<()>> {
        let w = match self {
            Self::Plain(w) => w,
            #[cfg(feature = "tls")]
            Self::Tls(_) => return None,
        };
        let mut frame_idx = 0usize;
        let mut frame_offset = 0usize;
        while frame_idx < batch.len() {
            while frame_idx < batch.len() && frame_offset >= batch[frame_idx].len() {
                frame_idx += 1;
                frame_offset = 0;
            }
            if frame_idx >= batch.len() {
                break;
            }
            let mut slices = [io::IoSlice::new(&[]); WRITER_FLUSH_BATCH];
            let count = (batch.len() - frame_idx).min(WRITER_FLUSH_BATCH);
            slices[0] = io::IoSlice::new(&batch[frame_idx][frame_offset..]);
            for (slot, b) in slices[1..count]
                .iter_mut()
                .zip(&batch[frame_idx + 1..frame_idx + count])
            {
                *slot = io::IoSlice::new(b);
            }
            let n = match w.write_vectored(&slices[..count]).await {
                Ok(0) => {
                    return Some(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "failed to write vectored TCP batch",
                    )));
                }
                Ok(n) => {
                    progress.fetch_add(1, Ordering::Release);
                    n
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Some(Err(e)),
            };
            let mut rem = n;
            while rem > 0 && frame_idx < batch.len() {
                let avail = batch[frame_idx].len() - frame_offset;
                if rem >= avail {
                    rem -= avail;
                    frame_idx += 1;
                    frame_offset = 0;
                } else {
                    frame_offset += rem;
                    rem = 0;
                }
            }
        }
        Some(Ok(()))
    }

    async fn write_all(
        &mut self,
        mut src: &[u8],
        progress: &std::sync::atomic::AtomicU64,
    ) -> io::Result<()> {
        while !src.is_empty() {
            let n = match self {
                Self::Plain(w) => w.write(src).await,
                #[cfg(feature = "tls")]
                Self::Tls(w) => w.write(src).await,
            };
            match n {
                Ok(0) => {
                    return Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "failed to write whole TCP buffer",
                    ));
                }
                Ok(written) => {
                    progress.fetch_add(1, Ordering::Release);
                    src = &src[written..];
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e),
            }
        }
        Ok(())
    }

    async fn flush(&mut self) -> io::Result<()> {
        match self {
            Self::Plain(w) => w.flush().await,
            #[cfg(feature = "tls")]
            Self::Tls(w) => w.flush().await,
        }
    }

    async fn shutdown(&mut self) -> io::Result<()> {
        match self {
            Self::Plain(w) => w.shutdown().await,
            #[cfg(feature = "tls")]
            Self::Tls(w) => w.shutdown().await,
        }
    }
}

pub(crate) fn configure_tcp_stream(stream: &TcpStream, nodelay: bool) -> Result<(), ActorError> {
    let sock = SockRef::from(stream);
    sock.set_nodelay(nodelay).map_err(|err| {
        ActorError::with_message(
            ErrorCode::InvalidArgument,
            format!("failed to set TCP_NODELAY={nodelay}: {err}"),
        )
    })?;
    Ok(())
}

// ── Public Configuration & Event Types ───────────────────────────────────────

/// Per-connection configuration for [`TcpClient`] (and accepted `TcpServer` connections).
#[derive(Debug)]
pub struct TcpConnConfig {
    /// Initial stream framing / chunking strategy (default: `ReadPolicy::AtMost(64 KiB)`).
    pub read_policy: crate::io::ReadPolicy,
    /// Initial reusable `BytesMut` read buffer capacity in bytes (default: `64 KiB`).
    pub read_buffer_capacity: usize,
    /// Maximum queued outbound write frames before backpressure (`WriteQueueFull`, default: `1,024`).
    pub max_write_queue_frames: usize,
    /// Maximum queued outbound write bytes before backpressure (`WriteQueueFull`, default: `4 MiB`).
    pub max_write_queue_bytes: usize,
    /// Enables `TCP_NODELAY` on the underlying socket (default: `true`).
    pub tcp_nodelay: bool,
    /// Emits [`TcpConnEvent::WriteAck`] after outbound write flushes (default: `false`).
    pub ack_writes: bool,
    /// Starts the connection in halted state so the actor can initialize and
    /// call `read_control.trigger()` / `trigger_n(k)` before the first read (default: `false`).
    pub start_halted: bool,
    /// Timeout for TCP dial and optional TLS handshake (default: `10s`).
    pub connect_timeout: Duration,
    /// Optional verified TLS client configuration (`feature = "tls"`).
    #[cfg(feature = "tls")]
    pub tls: Option<crate::TlsClientConfig>,
}

impl Default for TcpConnConfig {
    fn default() -> Self {
        Self {
            read_policy: crate::io::ReadPolicy::AtMost(64 * 1024),
            read_buffer_capacity: 64 * 1024,
            max_write_queue_frames: 1_024,
            max_write_queue_bytes: 4 * 1024 * 1024,
            tcp_nodelay: true,
            ack_writes: false,
            start_halted: false,
            connect_timeout: Duration::from_secs(10),
            #[cfg(feature = "tls")]
            tls: None,
        }
    }
}

/// Hard upper bound for `TcpConnConfig::max_write_queue_frames` to prevent
/// absurd / overflowing queue limits (`R13`).
const MAX_TCP_WRITE_QUEUE_FRAMES: usize = 16 * 1024 * 1024;
/// Maximum retained entries in [`TcpAckQueue`] before chronologically-ordered
/// overflow coalescing engages (`R04`, `R13`).
const MAX_TCP_ACK_QUEUE_ENTRIES: usize = 4_096;

impl TcpConnConfig {
    /// Validates all configuration bounds before establishing a connection.
    pub fn validate(&self) -> Result<(), ActorError> {
        self.read_policy.validate()?;
        if self.read_buffer_capacity == 0 || self.read_buffer_capacity > isize::MAX as usize {
            return Err(ActorError::with_message(
                ErrorCode::InvalidArgument,
                "TcpConnConfig::read_buffer_capacity must be within 1..=isize::MAX",
            ));
        }
        if self.max_write_queue_frames == 0
            || self.max_write_queue_frames > MAX_TCP_WRITE_QUEUE_FRAMES
        {
            return Err(ActorError::with_message(
                ErrorCode::InvalidArgument,
                format!(
                    "TcpConnConfig::max_write_queue_frames {} must be within 1..={MAX_TCP_WRITE_QUEUE_FRAMES}",
                    self.max_write_queue_frames
                ),
            ));
        }
        if self.max_write_queue_bytes == 0 || self.max_write_queue_bytes > isize::MAX as usize {
            return Err(ActorError::with_message(
                ErrorCode::InvalidArgument,
                "TcpConnConfig::max_write_queue_bytes must be within 1..=isize::MAX",
            ));
        }
        if self.connect_timeout.is_zero() {
            return Err(ActorError::with_message(
                ErrorCode::InvalidArgument,
                "TcpConnConfig::connect_timeout must be > 0",
            ));
        }
        Ok(())
    }
}

/// Events emitted by a single TCP/TLS connection ([`TcpClient`] or per-connection `TcpServer`).
#[derive(Clone, Debug)]
pub enum TcpConnEvent {
    /// Next framed/chunked payload extracted according to the active [`crate::io::ReadPolicy`].
    Data {
        /// Owning connection identifier.
        conn_id: ConnId,
        /// Zero-copy read-only payload slice.
        data: Bytes,
    },
    /// Optional outbound write flush acknowledgement (emitted when `ack_writes == true`).
    WriteAck {
        /// Owning connection identifier.
        conn_id: ConnId,
        /// Number of bytes just written onto the socket in this flush batch.
        written: u64,
        /// Remaining queued outbound bytes still pending in the writer queue.
        remaining: u64,
    },
    /// Emitted when a finite [`ReadControlHandle::trigger_n`] credit budget
    /// reaches `0` and the reader automatically pauses.
    Passivated {
        /// Owning connection identifier.
        conn_id: ConnId,
    },
    /// Terminal connection closure notification (guaranteed delivered at most once).
    Closed {
        /// Owning connection identifier.
        conn_id: ConnId,
        /// Exact closure reason.
        reason: IoCloseReason,
    },
}

// ── Shared Per-Connection Core State & `TcpWriterHandle` ─────────────────────

/// Lazily allocated, strictly FIFO-ordered, bounded TCP write-acknowledgement
/// queue (`R04`, `R13`).
///
/// - Allocates **0 bytes** on idle connections or when `ack_writes == false`.
/// - Preserves strict chronological ordering and distinct explicit `flush()`
///   (`written == 0`) boundaries even under overflow coalescing, guaranteeing
///   total `written` byte conservation and monotonic tail `remaining` snapshots.
struct TcpAckQueue {
    entries: VecDeque<(u64, u64)>,
    cap: usize,
    #[cfg_attr(not(test), allow(dead_code))]
    coalesced_count: u64,
}

impl TcpAckQueue {
    #[inline]
    fn new(cap: usize) -> Self {
        Self {
            entries: VecDeque::new(),
            cap: cap.clamp(64, MAX_TCP_ACK_QUEUE_ENTRIES),
            coalesced_count: 0,
        }
    }

    fn push(&mut self, written: u64, remaining: u64) {
        if self.entries.len() < self.cap {
            self.entries.push_back((written, remaining));
            return;
        }
        self.coalesced_count = self.coalesced_count.saturating_add(1);
        // Fast tail merge for adjacent entries of the same kind (data+data or
        // explicit-flush+explicit-flush), preserving strict chronological order.
        if let Some(back) = self.entries.back_mut() {
            if written > 0 && back.0 > 0 {
                back.0 = back.0.saturating_add(written);
                back.1 = remaining;
                return;
            }
            if written == 0 && back.0 == 0 {
                back.1 = remaining;
                return;
            }
        }
        // Tail has opposite kind (data after flush or flush after data):
        // coalesce the newest adjacent same-kind pair to preserve the distinct
        // trailing flush boundary while keeping `entries.len() <= cap`.
        let mut merged_idx = None;
        for idx in (1..self.entries.len()).rev() {
            let prev_is_data = self.entries[idx - 1].0 > 0;
            let cur_is_data = self.entries[idx].0 > 0;
            if prev_is_data == cur_is_data {
                merged_idx = Some(idx);
                break;
            }
        }
        if let Some(idx) = merged_idx {
            let (w_cur, r_cur) = self.entries.remove(idx).expect("valid index");
            let prev = &mut self.entries[idx - 1];
            prev.0 = prev.0.saturating_add(w_cur);
            prev.1 = r_cur;
        } else if self.entries.len() >= 2 {
            // Pathological strict alternation (data, flush, data, flush...):
            // fold oldest two entries (`(w0, r0)` + `(w1, r1)` -> `(w0+w1, r1)`)
            // preserving total written bytes and chronological ordering.
            let (w0, _) = self.entries.pop_front().expect("len >= 2");
            let front = self.entries.front_mut().expect("len >= 1");
            front.0 = front.0.saturating_add(w0);
        } else {
            self.entries.clear();
        }
        self.entries.push_back((written, remaining));
    }

    #[inline]
    fn pop(&mut self) -> Option<(u64, u64)> {
        self.entries.pop_front()
    }
}

/// Writer-task hot atomics grouped on their own cache line to prevent false
/// sharing with reader/handle lifecycle flags (`IO-P6`).
struct WriterHotState {
    flush_requested: AtomicBool,
    has_pending_acks: AtomicBool,
    /// Monotonic counter bumped on every non-zero outbound socket write syscall
    /// so `peer_eof` stall deadlines reset on forward progress (`GLM-BUG-22`).
    write_progress_seq: std::sync::atomic::AtomicU64,
}

/// Reader/handle lifecycle atomics isolated on their own cache line (`IO-P6`).
struct LifecycleHotState {
    /// Number of live user-held [`TcpWriterHandle`]s (including inside
    /// [`TcpConnHandle`]). Keeps the outbound half open after peer TCP `FIN`
    /// until the user finishes writing and drops all writer handles or calls
    /// `shutdown_write()` (`R2-BUG-03`).
    writer_handles: AtomicUsize,
    /// Set once the inbound reader observes a clean peer TCP `FIN` (`Eof`).
    peer_eof: AtomicBool,
    /// Set once `run_tcp_writer_loop` exits (in `WriterExitCleanup::drop`) so
    /// `on_peer_eof` never closes `write_queue` while the writer is still
    /// flushing popped bytes or sending TCP FIN (`R2-BUG-03`).
    writer_exited: AtomicBool,
    /// Set by `retire_writes_on_local_exit` so `run_tcp_reader_loop` preserves
    /// the retired `write_queue` while `run_tcp_writer_loop` flushes final
    /// response bytes and sends TCP FIN (`GLM-BUG-21`).
    local_exit_draining: AtomicBool,
}

pub(crate) struct TcpConnInner {
    conn_id: ConnId,
    local_addr: SocketAddr,
    peer_addr: SocketAddr,
    ack_writes: bool,
    write_queue: BoundedIoWriteQueue<Bytes>,
    writer_hot: CachePadded<WriterHotState>,
    lifecycle: CachePadded<LifecycleHotState>,
    ack_queue: Mutex<TcpAckQueue>,
    ack_wake: Notify,
    read_control: ReadControlHandle,
    /// Wakes `run_tcp_writer_loop` if `peer_eof` arrives while a write batch is
    /// stalled on a zero-window socket so a 2s stall deadline arms (`R3-BUG-03`).
    peer_eof_wake: Notify,
    /// Target actor termination hook owned by the connection rather than the
    /// reader task stack so writer half-close / zero-window stalls still close
    /// immediately if the target actor exits (`R2-BUG-03`).
    target_detach: Mutex<Option<DetachOnDrop>>,
    close_reason: Mutex<Option<IoCloseReason>>,
    close_wake: Notify,
    system: ActorSystem,
}

impl TcpConnInner {
    #[inline]
    pub(crate) fn set_target_detach(&self, guard: DetachOnDrop) {
        let prev = {
            let mut slot = self.target_detach.lock().unwrap_or_else(|p| p.into_inner());
            slot.replace(guard)
        };
        drop(prev);
    }

    #[inline]
    pub(crate) fn detach_target_terminate(&self) {
        let prev = {
            let mut slot = self.target_detach.lock().unwrap_or_else(|p| p.into_inner());
            slot.take()
        };
        drop(prev);
    }

    pub(crate) fn close_with_reason(&self, reason: IoCloseReason) {
        {
            let mut slot = self.close_reason.lock().unwrap_or_else(|p| p.into_inner());
            if slot.is_none() {
                *slot = Some(reason);
            }
        }
        self.write_queue.close();
        self.read_control.mark_closed();
        self.close_wake.notify_waiters();
        self.detach_target_terminate();
    }

    /// Graceful Phase A `SystemShutdown` transition from the reader loop:
    /// closes inbound reads and retires outbound writes WITHOUT firing
    /// `close_wake`, allowing `drain_tcp_writes_on_shutdown` to flush
    /// already-queued bytes within its bounded grace period (`R2-BUG-03`).
    pub(crate) fn retire_writes_on_system_shutdown(&self) {
        {
            let mut slot = self.close_reason.lock().unwrap_or_else(|p| p.into_inner());
            if slot.is_none() {
                *slot = Some(IoCloseReason::SystemShutdown);
            }
        }
        self.read_control.mark_closed();
        self.write_queue.retire_writes();
    }

    /// Graceful target-actor `Normal`/`Unreachable` exit transition (`R3-BUG-04`):
    /// stops inbound reads and retires outbound writes WITHOUT immediately
    /// closing `write_queue`, allowing `run_tcp_writer_loop` to flush any final
    /// response bytes queued right before `ctx.stop()` within `IO_SHUTDOWN_DRAIN_GRACE`.
    pub(crate) fn retire_writes_on_local_exit(&self) {
        self.lifecycle
            .0
            .local_exit_draining
            .store(true, Ordering::Release);
        {
            let mut slot = self.close_reason.lock().unwrap_or_else(|p| p.into_inner());
            if slot.is_none() {
                *slot = Some(IoCloseReason::LocalClosed);
            }
        }
        self.read_control.mark_closed();
        self.write_queue.retire_writes();
        std::sync::atomic::fence(Ordering::SeqCst);
        if self.lifecycle.0.writer_exited.load(Ordering::Acquire) {
            self.write_queue.close();
            self.detach_target_terminate();
        }
    }

    #[inline]
    fn push_write_ack(&self, written: u64, remaining: u64) {
        {
            let mut q = self.ack_queue.lock().unwrap_or_else(|p| p.into_inner());
            q.push(written, remaining);
            self.writer_hot
                .0
                .has_pending_acks
                .store(true, Ordering::Release);
        }
        self.ack_wake.notify_one();
    }

    #[inline]
    fn has_pending_acks(&self) -> bool {
        self.writer_hot.0.has_pending_acks.load(Ordering::Acquire)
    }

    #[inline]
    fn pop_write_ack(&self) -> Option<(u64, u64)> {
        if !self.writer_hot.0.has_pending_acks.load(Ordering::Acquire) {
            return None;
        }
        let mut q = self.ack_queue.lock().unwrap_or_else(|p| p.into_inner());
        let item = q.pop();
        if q.entries.is_empty() {
            self.writer_hot
                .0
                .has_pending_acks
                .store(false, Ordering::Release);
        }
        item
    }

    fn retire_writes_if_peer_eof(&self) {
        self.write_queue.retire_writes();
        // Only mark `write_queue` fully closed once `run_tcp_writer_loop` has
        // actually finished flushing and sending TCP FIN (`writer_exited`).
        std::sync::atomic::fence(Ordering::SeqCst);
        if self.lifecycle.0.writer_exited.load(Ordering::Acquire) {
            self.write_queue.close();
            self.detach_target_terminate();
        }
    }

    /// Graceful peer half-close (`IoCloseReason::Eof`): closes inbound reads
    /// while preserving outbound writes as long as the user still holds at
    /// least one [`TcpWriterHandle`] so async actors can finish writing a
    /// response after `[Request][FIN]` (`R2-BUG-03`). Automatically retires
    /// outbound writes as soon as `writer_handles == 0` or `shutdown_write()`
    /// was already called.
    pub(crate) fn on_peer_eof(&self) {
        {
            let mut slot = self.close_reason.lock().unwrap_or_else(|p| p.into_inner());
            if slot.is_none() {
                *slot = Some(IoCloseReason::Eof);
            }
        }
        self.read_control.mark_closed();
        self.lifecycle.0.peer_eof.store(true, Ordering::Release);
        // `IO-B1`: Dekker `SeqCst` fence MUST precede `notify_waiters()` (which
        // only reads `Notify::state` when empty) so `run_tcp_writer_loop` cannot
        // observe `peer_eof == false` after `eof_notified.enable()` while
        // `notify_waiters()` misses the registered waiter.
        std::sync::atomic::fence(Ordering::SeqCst);
        self.peer_eof_wake.notify_waiters();
        if self.lifecycle.0.writer_handles.load(Ordering::Acquire) == 0
            || self.write_queue.is_writes_retired()
        {
            self.retire_writes_if_peer_eof();
        }
    }

    pub(crate) fn take_close_reason_or(&self, fallback: IoCloseReason) -> IoCloseReason {
        let mut slot = self.close_reason.lock().unwrap_or_else(|p| p.into_inner());
        slot.get_or_insert(fallback).clone()
    }
}

/// Lock-free bounded outbound writer handle for a single TCP/TLS connection.
///
/// Cheaply `Clone`able (`Arc`-backed), `Send + Sync`, and safe to share across
/// multiple actors or tasks.
pub struct TcpWriterHandle {
    inner: Arc<TcpConnInner>,
}

impl Clone for TcpWriterHandle {
    #[inline]
    fn clone(&self) -> Self {
        self.inner
            .lifecycle
            .0
            .writer_handles
            .fetch_add(1, Ordering::Relaxed);
        Self {
            inner: Arc::clone(&self.inner),
        }
    }
}

impl Drop for TcpWriterHandle {
    #[inline]
    fn drop(&mut self) {
        if self
            .inner
            .lifecycle
            .0
            .writer_handles
            .fetch_sub(1, Ordering::AcqRel)
            == 1
        {
            std::sync::atomic::fence(Ordering::SeqCst);
            if self.inner.lifecycle.0.peer_eof.load(Ordering::Acquire) {
                self.inner.retire_writes_if_peer_eof();
            }
        }
    }
}

impl fmt::Debug for TcpWriterHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TcpWriterHandle")
            .field("conn_id", &self.inner.conn_id)
            .field("peer_addr", &self.inner.peer_addr)
            .field("closed", &self.is_closed())
            .finish()
    }
}

impl TcpWriterHandle {
    /// Returns this connection's unique [`ConnId`].
    #[inline]
    pub fn conn_id(&self) -> ConnId {
        self.inner.conn_id
    }

    /// Returns the local socket address bound for this connection.
    #[inline]
    pub fn local_addr(&self) -> SocketAddr {
        self.inner.local_addr
    }

    /// Returns the remote peer socket address for this connection.
    #[inline]
    pub fn peer_addr(&self) -> SocketAddr {
        self.inner.peer_addr
    }

    /// Synchronously enqueues `data` into the lock-free bounded outbound write
    /// queue without blocking or awaiting.
    ///
    /// Returns [`SendError::WriteQueueFull`] immediately if either
    /// `max_write_queue_frames` or `max_write_queue_bytes` would be exceeded,
    /// [`SendError::SystemShutdown`] if the owning system is shutting down, or
    /// [`SendError::ProxyUnreachable`] if the connection is closed or write-retired.
    pub fn try_write(&self, data: Bytes) -> Result<(), SendError> {
        if self.inner.system.is_shutting_down() {
            return Err(SendError::SystemShutdown);
        }
        if data.is_empty() {
            if self.inner.write_queue.is_closed() || self.inner.write_queue.is_writes_retired() {
                return Err(SendError::ProxyUnreachable);
            }
            return Ok(());
        }
        let len = data.len();
        self.inner
            .write_queue
            .try_push_or_return(data, len)
            .map_err(|(err, _)| err)
    }

    /// Asynchronously enqueues `data`, suspending under backpressure while the
    /// bounded outbound write queue is full until capacity frees, the connection
    /// closes, or the owning [`ActorSystem`] shuts down.
    pub async fn write_async(&self, data: Bytes) -> Result<(), SendError> {
        if data.is_empty() {
            return self.try_write(data);
        }
        let len = data.len();
        self.inner
            .write_queue
            .push_async(&self.inner.system, data, len, None)
            .await
    }

    /// Asynchronously enqueues `data` bounded by `timeout` (tracked on
    /// `system.clock()` for deterministic [`crate::test_util::MockClock`] support).
    ///
    /// Returns [`SendError::WriteQueueFull`] if `timeout` elapses before space opens.
    pub async fn write_timeout(&self, data: Bytes, timeout: Duration) -> Result<(), SendError> {
        if data.is_empty() {
            return self.try_write(data);
        }
        let len = data.len();
        self.inner
            .write_queue
            .push_async(&self.inner.system, data, len, Some(timeout))
            .await
    }

    /// Requests an explicit socket flush of all currently queued outbound data
    /// without consuming an outbound queue slot.
    pub fn flush(&self) -> Result<(), SendError> {
        if self.inner.system.is_shutting_down() {
            return Err(SendError::SystemShutdown);
        }
        if self.inner.write_queue.is_closed() || self.inner.write_queue.is_writes_retired() {
            return Err(SendError::ProxyUnreachable);
        }
        self.inner
            .writer_hot
            .0
            .flush_requested
            .store(true, Ordering::Release);
        self.inner.write_queue.wake_writer();
        Ok(())
    }

    /// Initiates TCP half-close on the write side: rejects new outbound writes,
    /// flushes all previously queued bytes, and sends TCP FIN / TLS `close_notify`
    /// while keeping the inbound reader open to drain peer responses until EOF.
    pub fn shutdown_write(&self) {
        self.inner.write_queue.retire_writes();
    }

    /// Immediately closes both read and write halves of this connection and
    /// releases all associated socket resources.
    pub fn close(&self) {
        self.inner.close_with_reason(IoCloseReason::LocalClosed);
    }

    /// Returns `true` if this connection has been closed.
    #[inline]
    pub fn is_closed(&self) -> bool {
        self.inner.write_queue.is_closed()
    }
}

/// Handle to an active outbound or accepted TCP/TLS connection returned by [`TcpClient`].
#[derive(Clone, Debug)]
pub struct TcpConnHandle {
    writer: TcpWriterHandle,
    read_control: ReadControlHandle,
}

impl TcpConnHandle {
    /// Returns this connection's unique [`ConnId`].
    #[inline]
    pub fn conn_id(&self) -> ConnId {
        self.writer.conn_id()
    }

    /// Returns the local socket address bound for this connection.
    #[inline]
    pub fn local_addr(&self) -> SocketAddr {
        self.writer.local_addr()
    }

    /// Returns the remote peer socket address for this connection.
    #[inline]
    pub fn peer_addr(&self) -> SocketAddr {
        self.writer.peer_addr()
    }

    /// Returns a reference to this connection's lock-free bounded [`TcpWriterHandle`].
    #[inline]
    pub fn writer(&self) -> &TcpWriterHandle {
        &self.writer
    }

    /// Returns a reference to this connection's non-blocking [`ReadControlHandle`].
    #[inline]
    pub fn read_control(&self) -> &ReadControlHandle {
        &self.read_control
    }

    /// Immediately closes this connection.
    #[inline]
    pub fn close(&self) {
        self.writer.close();
    }
}

// ── Event Sink Abstraction (Shared by TcpClient & S51 TcpServer) ─────────────

pub(crate) trait TcpEventSink: Send + 'static {
    fn send_event(
        &mut self,
        event: TcpConnEvent,
    ) -> impl std::future::Future<Output = Result<(), SendError>> + Send;

    fn try_send_terminal(&mut self, event: TcpConnEvent);

    fn attach_target_terminate(
        &self,
        on_terminate: Box<dyn FnOnce(&crate::error::ExitReason) + Send + 'static>,
    ) -> DetachOnDrop;
}

struct DirectTargetSink<T, M, F> {
    target: T,
    map_event: F,
    _marker: std::marker::PhantomData<fn(M)>,
}

impl<T, M, F> TcpEventSink for DirectTargetSink<T, M, F>
where
    M: Send + 'static,
    T: OneWayTarget<M>,
    F: FnMut(TcpConnEvent) -> M + Send + 'static,
{
    async fn send_event(&mut self, event: TcpConnEvent) -> Result<(), SendError> {
        let msg = (self.map_event)(event);
        anon_mail(msg).send_async(&self.target).await
    }

    fn try_send_terminal(&mut self, event: TcpConnEvent) {
        let msg = (self.map_event)(event);
        let _ = anon_mail(msg).send(&self.target);
    }

    fn attach_target_terminate(
        &self,
        on_terminate: Box<dyn FnOnce(&crate::error::ExitReason) + Send + 'static>,
    ) -> DetachOnDrop {
        let weak = self.target.downgrade_one_way();
        DetachOnDrop::new(weak.attach_on_terminate_revocable(on_terminate))
    }
}

// ── Connection Pump Spawner (Shared by TcpClient & TcpServer) ────────────────

/// Lightweight runtime connection parameters cloned once per accepted connection
/// (excluding TLS client config so `TcpConnConfig` never needs to clone private keys).
#[derive(Clone, Copy, Debug)]
struct AcceptedConnParams {
    read_policy: ReadPolicy,
    read_buffer_capacity: usize,
    max_write_queue_frames: usize,
    max_write_queue_bytes: usize,
    tcp_nodelay: bool,
    ack_writes: bool,
    start_halted: bool,
}

impl AcceptedConnParams {
    #[inline]
    const fn from_config(cfg: &TcpConnConfig) -> Self {
        Self {
            read_policy: cfg.read_policy,
            read_buffer_capacity: cfg.read_buffer_capacity,
            max_write_queue_frames: cfg.max_write_queue_frames,
            max_write_queue_bytes: cfg.max_write_queue_bytes,
            tcp_nodelay: cfg.tcp_nodelay,
            ack_writes: cfg.ack_writes,
            start_halted: cfg.start_halted,
        }
    }
}

fn create_tcp_conn_parts(
    system: &ActorSystem,
    conn_id: ConnId,
    local_addr: SocketAddr,
    peer_addr: SocketAddr,
    params: AcceptedConnParams,
) -> (Arc<TcpConnInner>, TcpWriterHandle, ReadControlHandle) {
    let read_control = ReadControlHandle::new(params.read_policy, params.start_halted);
    let inner = Arc::new(TcpConnInner {
        conn_id,
        local_addr,
        peer_addr,
        ack_writes: params.ack_writes,
        write_queue: BoundedIoWriteQueue::new(
            params.max_write_queue_frames,
            params.max_write_queue_bytes,
        ),
        writer_hot: CachePadded(WriterHotState {
            flush_requested: AtomicBool::new(false),
            has_pending_acks: AtomicBool::new(false),
            write_progress_seq: std::sync::atomic::AtomicU64::new(0),
        }),
        lifecycle: CachePadded(LifecycleHotState {
            writer_handles: AtomicUsize::new(1),
            peer_eof: AtomicBool::new(false),
            writer_exited: AtomicBool::new(false),
            local_exit_draining: AtomicBool::new(false),
        }),
        ack_queue: Mutex::new(TcpAckQueue::new(params.max_write_queue_frames)),
        ack_wake: Notify::new(),
        read_control: read_control.clone(),
        peer_eof_wake: Notify::new(),
        target_detach: Mutex::new(None),
        close_reason: Mutex::new(None),
        close_wake: Notify::new(),
        system: system.internal_view(),
    });
    let writer = TcpWriterHandle {
        inner: Arc::clone(&inner),
    };
    (inner, writer, read_control)
}

fn attach_and_spawn_tcp_writer<S: TcpEventSink>(
    system: &ActorSystem,
    inner: &Arc<TcpConnInner>,
    stream: IoStream,
    sink: &S,
    server_close: Option<ServerCloseSignal>,
    permit_guard: Option<Arc<ConnectionGuard>>,
) -> Option<IoReadHalf> {
    // Auto-close this connection immediately if the target actor terminates
    // while either reader or writer is active (including during half-close /
    // zero-window stalls, `R2-BUG-03`), and detach cleanly on terminal close.
    let weak_inner = Arc::downgrade(inner);
    let detach_guard = sink.attach_target_terminate(Box::new(move |reason| {
        if let Some(conn) = weak_inner.upgrade() {
            // This hook belongs to a per-connection target. An explicit
            // UserShutdown outside system shutdown closes its own connection.
            // A shared broker instead retires its listener and drains children.
            if matches!(reason, crate::error::ExitReason::UserShutdown)
                && conn.system.is_shutting_down()
            {
                conn.retire_writes_on_system_shutdown();
            } else if matches!(
                reason,
                crate::error::ExitReason::Normal | crate::error::ExitReason::Unreachable
            ) {
                if !conn.lifecycle.0.peer_eof.load(Ordering::Acquire) {
                    conn.retire_writes_on_local_exit();
                }
            } else {
                conn.close_with_reason(IoCloseReason::LocalClosed);
            }
        }
    }));
    inner.set_target_detach(detach_guard);

    let (read_half, write_half) = stream.into_split();
    let writer_ok = system.spawn_io_task(run_tcp_writer_loop(
        Arc::clone(inner),
        write_half,
        server_close,
        permit_guard,
    ));
    if !writer_ok {
        inner.close_with_reason(IoCloseReason::SystemShutdown);
        return None;
    }
    Some(read_half)
}

fn start_tcp_conn_pumps<S: TcpEventSink>(
    system: &ActorSystem,
    inner: Arc<TcpConnInner>,
    stream: IoStream,
    read_buf_cap: usize,
    sink: S,
    server_close: Option<ServerCloseSignal>,
    permit_guard: Option<Arc<ConnectionGuard>>,
) -> bool {
    let Some(read_half) = attach_and_spawn_tcp_writer(
        system,
        &inner,
        stream,
        &sink,
        server_close.clone(),
        permit_guard.clone(),
    ) else {
        return false;
    };
    let reader_ok = system.spawn_io_task(run_tcp_reader_loop(
        Arc::clone(&inner),
        read_half,
        read_buf_cap,
        sink,
        server_close,
        permit_guard,
    ));
    if !reader_ok {
        inner.close_with_reason(IoCloseReason::SystemShutdown);
        return false;
    }
    true
}

/// Spawns the writer pump and runs the reader loop directly inside the current
/// `io_tasks`-tracked accepted-connection task (`IO-P2`), eliminating one Tokio
/// task allocation and 3 global `io_tasks` mutex acquisitions per connection.
async fn run_tcp_conn_pumps_inline<S: TcpEventSink>(
    system: &ActorSystem,
    inner: Arc<TcpConnInner>,
    stream: IoStream,
    read_buf_cap: usize,
    sink: S,
    server_close: Option<ServerCloseSignal>,
    permit_guard: Option<Arc<ConnectionGuard>>,
) {
    let Some(read_half) = attach_and_spawn_tcp_writer(
        system,
        &inner,
        stream,
        &sink,
        server_close.clone(),
        permit_guard.clone(),
    ) else {
        return;
    };
    run_tcp_reader_loop(
        inner,
        read_half,
        read_buf_cap,
        sink,
        server_close,
        permit_guard,
    )
    .await;
}

pub(crate) fn spawn_tcp_connection_with_sink<S: TcpEventSink>(
    system: &ActorSystem,
    conn_id: ConnId,
    local_addr: SocketAddr,
    peer_addr: SocketAddr,
    stream: IoStream,
    config: &TcpConnConfig,
    sink: S,
    permit_guard: Option<Arc<ConnectionGuard>>,
) -> Result<TcpConnHandle, ActorError> {
    let params = AcceptedConnParams::from_config(config);
    let (inner, writer, read_control) =
        create_tcp_conn_parts(system, conn_id, local_addr, peer_addr, params);
    if !start_tcp_conn_pumps(
        system,
        inner,
        stream,
        params.read_buffer_capacity,
        sink,
        None,
        permit_guard,
    ) {
        return Err(ActorError::new(ErrorCode::ActorSystemShutdown));
    }
    Ok(TcpConnHandle {
        writer,
        read_control,
    })
}

/// Gracefully shuts down the write half on explicit half-close (`shutdown_write`),
/// strictly bounded by `close_notified`, `server_close_wait`, `shutdown_wait`,
/// and a 2-second grace timeout so a stalled zero-window peer can never pin the
/// writer task or socket FD.
async fn bounded_graceful_shutdown_write(
    inner: &TcpConnInner,
    write_half: &mut IoWriteHalf,
    shutdown_check: &crate::ShutdownSignal,
    shutdown_fired: &mut bool,
    shutdown_wait: &mut std::pin::Pin<&mut impl std::future::Future<Output = ()>>,
    server_close_wait: &mut std::pin::Pin<&mut impl std::future::Future<Output = ()>>,
    close_notified: &mut std::pin::Pin<&mut tokio::sync::futures::Notified<'_>>,
) {
    if inner.write_queue.is_closed() || *shutdown_fired || shutdown_check.is_triggered() {
        return;
    }
    tokio::select! {
        biased;
        _ = shutdown_wait.as_mut() => {
            *shutdown_fired = true;
        }
        _ = server_close_wait.as_mut() => {}
        _ = close_notified.as_mut() => {}
        _ = tokio::time::timeout(Duration::from_secs(2), write_half.shutdown()) => {}
    }
}

/// Writes `batch` onto `write_half`, always coalescing consecutive small frames
/// into chunks of up to `WRITER_COALESCE_MAX_BYTES` (`64 KiB`) even when the
/// last popped frame pushes `batch_bytes` slightly above `64 KiB`.
async fn write_coalesced_batch(
    write_half: &mut IoWriteHalf,
    batch: &[Bytes],
    coalesce_buf: &mut Vec<u8>,
    force_flush: bool,
    progress: &std::sync::atomic::AtomicU64,
) -> io::Result<()> {
    if batch.len() == 1 {
        write_half.write_all(&batch[0], progress).await?;
    } else if let Some(res) = write_half.write_plain_vectored_all(batch, progress).await {
        res?;
    } else {
        coalesce_buf.clear();
        for frame in batch {
            if frame.len() >= WRITER_COALESCE_MAX_BYTES {
                if !coalesce_buf.is_empty() {
                    write_half.write_all(coalesce_buf, progress).await?;
                    coalesce_buf.clear();
                }
                write_half.write_all(frame, progress).await?;
            } else {
                if !coalesce_buf.is_empty()
                    && coalesce_buf.len() + frame.len() > WRITER_COALESCE_MAX_BYTES
                {
                    write_half.write_all(coalesce_buf, progress).await?;
                    coalesce_buf.clear();
                }
                coalesce_buf.extend_from_slice(frame);
            }
        }
        if !coalesce_buf.is_empty() {
            write_half.write_all(coalesce_buf, progress).await?;
        }
    }
    if force_flush || write_half.needs_flush() {
        write_half.flush().await?;
        progress.fetch_add(1, Ordering::Release);
    }
    Ok(())
}

/// Maximum grace window for flushing already-queued outbound bytes when
/// `ActorSystem` enters Phase A shutdown (`V02-H20`).
const IO_SHUTDOWN_DRAIN_GRACE: Duration = Duration::from_secs(2);

/// Drains any already-queued TCP batches during Phase A `ShutdownSignal` within
/// a bounded grace period before sending TCP FIN (`V02-H20`).
async fn drain_tcp_writes_on_shutdown(
    inner: &TcpConnInner,
    write_half: &mut IoWriteHalf,
    batch: &mut Vec<Bytes>,
    coalesce_buf: &mut Vec<u8>,
    deadline: tokio::time::Instant,
    server_close_wait: &mut std::pin::Pin<&mut impl std::future::Future<Output = ()>>,
    close_notified: &mut std::pin::Pin<&mut tokio::sync::futures::Notified<'_>>,
) {
    inner.write_queue.retire_writes();
    loop {
        if inner.write_queue.is_closed() {
            return;
        }
        batch.clear();
        let mut batch_bytes = 0usize;
        while batch.len() < WRITER_FLUSH_BATCH {
            let Some(chunk) = inner.write_queue.pop() else {
                break;
            };
            batch_bytes += chunk.len();
            batch.push(chunk);
            if batch_bytes >= WRITER_COALESCE_MAX_BYTES {
                break;
            }
        }
        if batch.is_empty() {
            // `BUG-01`: Check `retired && enqueuers == 0` BEFORE re-checking
            // queue readiness so a tail packet pushed right after our empty
            // `pop()` is never lost.
            if inner.write_queue.is_retired_and_drained() {
                break;
            }
            // `BUG-06`: Enforce shutdown `deadline` BEFORE any retry branch and
            // check `has_ready_item()` (published head slot) instead of `!is_empty()`
            // so a producer preempted after `BoundedMpmcRing` `tail` CAS never
            // triggers a busy-spin that bypasses `deadline`.
            if tokio::time::Instant::now() >= deadline {
                return;
            }
            if inner.write_queue.has_ready_item() {
                continue;
            }
            let notified = inner.write_queue.writer_notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            let _sleep_guard = inner.write_queue.mark_writer_sleeping();
            if inner.write_queue.is_closed() {
                return;
            }
            if inner.write_queue.has_ready_item() || inner.write_queue.is_retired_and_drained() {
                continue;
            }
            tokio::select! {
                biased;
                _ = server_close_wait.as_mut() => return,
                _ = close_notified.as_mut() => return,
                _ = tokio::time::sleep_until(deadline) => return,
                _ = &mut notified => continue,
            }
        }
        let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
        if rem.is_zero() {
            let count = batch.len();
            batch.clear();
            inner.write_queue.release_budget(count, batch_bytes);
            return;
        }
        let io_fut = tokio::time::timeout(
            rem,
            write_coalesced_batch(
                write_half,
                batch,
                coalesce_buf,
                true,
                &inner.writer_hot.0.write_progress_seq,
            ),
        );
        let outcome = tokio::select! {
            biased;
            _ = server_close_wait.as_mut() => None,
            _ = close_notified.as_mut() => None,
            res = io_fut => Some(res),
        };
        let count = batch.len();
        batch.clear();
        inner.write_queue.release_budget(count, batch_bytes);
        match outcome {
            Some(Ok(Ok(()))) => {}
            _ => return,
        }
    }
    let fin_budget = deadline
        .saturating_duration_since(tokio::time::Instant::now())
        .min(Duration::from_millis(250));
    if !fin_budget.is_zero() && !inner.write_queue.is_closed() {
        tokio::select! {
            biased;
            _ = server_close_wait.as_mut() => {}
            _ = close_notified.as_mut() => {}
            _ = tokio::time::timeout(fin_budget, write_half.shutdown()) => {}
        }
    }
}

struct WriterExitCleanup {
    inner: Arc<TcpConnInner>,
}

impl Drop for WriterExitCleanup {
    fn drop(&mut self) {
        self.inner
            .lifecycle
            .0
            .writer_exited
            .store(true, Ordering::Release);
        std::sync::atomic::fence(Ordering::SeqCst);
        if self.inner.lifecycle.0.peer_eof.load(Ordering::Acquire)
            || self
                .inner
                .lifecycle
                .0
                .local_exit_draining
                .load(Ordering::Acquire)
            || self.inner.write_queue.is_closed()
        {
            self.inner.write_queue.close();
            self.inner.detach_target_terminate();
        }
    }
}

/// Polls an outbound TCP/TLS write or flush future with a zero-`Notify`,
/// zero-`SeqCst`, zero-`select!` single-poll fast path (`IO-P1`), falling back
/// to full shutdown / server-close / graceful-retire / sliding stall-deadline
/// preemption (`GLM-BUG-22`, `IO-B3`) only when the socket returns `Pending`.
#[allow(clippy::too_many_arguments)]
async fn poll_writer_io_with_guards<F>(
    inner: &TcpConnInner,
    io_fut: F,
    shutdown_wait: &mut std::pin::Pin<&mut impl std::future::Future<Output = ()>>,
    shutdown_fired: &mut bool,
    hard_shutdown_deadline: &mut Option<tokio::time::Instant>,
    graceful_retire_fast: &Option<Arc<AtomicBool>>,
    graceful_retire_wait: &mut std::pin::Pin<&mut impl std::future::Future<Output = ()>>,
    graceful_retire_fired: &mut bool,
    server_close_wait: &mut std::pin::Pin<&mut impl std::future::Future<Output = ()>>,
    close_notified: &mut std::pin::Pin<&mut tokio::sync::futures::Notified<'_>>,
) -> Option<io::Result<()>>
where
    F: std::future::Future<Output = io::Result<()>>,
{
    tokio::pin!(io_fut);
    let fast_res = std::future::poll_fn(|cx| match io_fut.as_mut().poll(cx) {
        std::task::Poll::Ready(res) => std::task::Poll::Ready(Some(res)),
        std::task::Poll::Pending => std::task::Poll::Ready(None),
    })
    .await;
    if let Some(res) = fast_res {
        return Some(res);
    }

    let mut last_progress_seq = inner
        .writer_hot
        .0
        .write_progress_seq
        .load(Ordering::Acquire);
    // Sliding stall deadline for graceful drain (`peer_eof`, `shutdown_write()`,
    // `drop(TcpWriterHandle)`, or `local_exit_draining`): slides forward whenever
    // `write_progress_seq` advances (`GLM-BUG-22`), while `hard_shutdown_deadline`
    // strictly bounds `ActorSystem::shutdown()`.
    let mut stall_deadline: Option<tokio::time::Instant> =
        (inner.lifecycle.0.peer_eof.load(Ordering::Acquire)
            || inner.write_queue.is_writes_retired())
        .then(|| tokio::time::Instant::now() + IO_SHUTDOWN_DRAIN_GRACE);

    loop {
        let active_dl = match (*hard_shutdown_deadline, stall_deadline) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (Some(a), None) => Some(a),
            (None, Some(b)) => Some(b),
            (None, None) => None,
        };
        if let Some(dl) = active_dl {
            tokio::select! {
                biased;
                _ = shutdown_wait.as_mut(), if !*shutdown_fired => {
                    *shutdown_fired = true;
                    inner.write_queue.retire_writes();
                    let shut_dl = tokio::time::Instant::now() + IO_SHUTDOWN_DRAIN_GRACE;
                    *hard_shutdown_deadline =
                        Some(hard_shutdown_deadline.map_or(shut_dl, |d| d.min(shut_dl)));
                }
                _ = graceful_retire_wait.as_mut(), if !*graceful_retire_fired => {
                    *graceful_retire_fired = true;
                    inner.retire_writes_on_local_exit();
                    if stall_deadline.is_none() {
                        last_progress_seq =
                            inner.writer_hot.0.write_progress_seq.load(Ordering::Acquire);
                        stall_deadline =
                            Some(tokio::time::Instant::now() + IO_SHUTDOWN_DRAIN_GRACE);
                    }
                }
                _ = server_close_wait.as_mut() => {
                    inner.write_queue.close();
                    return None;
                }
                _ = close_notified.as_mut() => return None,
                _ = tokio::time::sleep_until(dl) => {
                    if hard_shutdown_deadline.is_some_and(|sd| dl == sd) {
                        inner.write_queue.close();
                        return None;
                    }
                    // `GLM-BUG-22`: If outbound socket writes made forward
                    // progress during the last 2s window after peer EOF or
                    // graceful write retirement, slide the stall timer forward
                    // instead of killing a healthy slow drain!
                    let cur_seq = inner.writer_hot.0.write_progress_seq.load(Ordering::Acquire);
                    if cur_seq != last_progress_seq {
                        last_progress_seq = cur_seq;
                        stall_deadline =
                            Some(tokio::time::Instant::now() + IO_SHUTDOWN_DRAIN_GRACE);
                        continue;
                    }
                    inner.close_with_reason(IoCloseReason::IoError(
                        "outbound write stalled after peer EOF or write retirement"
                            .to_owned(),
                    ));
                    return None;
                }
                res = &mut io_fut => return Some(res),
            }
        } else {
            let retire_notified = inner.write_queue.retire_notified();
            let eof_notified = inner.peer_eof_wake.notified();
            tokio::pin!(retire_notified);
            tokio::pin!(eof_notified);
            retire_notified.as_mut().enable();
            eof_notified.as_mut().enable();
            std::sync::atomic::fence(Ordering::SeqCst);
            if !*graceful_retire_fired && is_opt_server_closed(graceful_retire_fast) {
                *graceful_retire_fired = true;
                inner.retire_writes_on_local_exit();
            }
            if inner.write_queue.is_writes_retired()
                || inner.lifecycle.0.peer_eof.load(Ordering::Acquire)
            {
                last_progress_seq = inner
                    .writer_hot
                    .0
                    .write_progress_seq
                    .load(Ordering::Acquire);
                stall_deadline = Some(tokio::time::Instant::now() + IO_SHUTDOWN_DRAIN_GRACE);
                continue;
            }
            tokio::select! {
                biased;
                _ = shutdown_wait.as_mut(), if !*shutdown_fired => {
                    *shutdown_fired = true;
                    inner.write_queue.retire_writes();
                    *hard_shutdown_deadline =
                        Some(tokio::time::Instant::now() + IO_SHUTDOWN_DRAIN_GRACE);
                }
                _ = graceful_retire_wait.as_mut(), if !*graceful_retire_fired => {
                    *graceful_retire_fired = true;
                    inner.retire_writes_on_local_exit();
                    last_progress_seq =
                        inner.writer_hot.0.write_progress_seq.load(Ordering::Acquire);
                    stall_deadline =
                        Some(tokio::time::Instant::now() + IO_SHUTDOWN_DRAIN_GRACE);
                }
                _ = server_close_wait.as_mut() => {
                    inner.write_queue.close();
                    return None;
                }
                _ = close_notified.as_mut() => return None,
                _ = &mut retire_notified => {
                    last_progress_seq =
                        inner.writer_hot.0.write_progress_seq.load(Ordering::Acquire);
                    stall_deadline =
                        Some(tokio::time::Instant::now() + IO_SHUTDOWN_DRAIN_GRACE);
                }
                _ = &mut eof_notified => {
                    last_progress_seq =
                        inner.writer_hot.0.write_progress_seq.load(Ordering::Acquire);
                    stall_deadline =
                        Some(tokio::time::Instant::now() + IO_SHUTDOWN_DRAIN_GRACE);
                }
                res = &mut io_fut => return Some(res),
            }
        }
    }
}

async fn run_tcp_writer_loop(
    inner: Arc<TcpConnInner>,
    mut write_half: IoWriteHalf,
    mut server_close: Option<ServerCloseSignal>,
    _permit_guard: Option<Arc<ConnectionGuard>>,
) {
    let _exit_cleanup = WriterExitCleanup {
        inner: Arc::clone(&inner),
    };
    // Lazy batch vector (`IO-P5`): allocates 0 bytes on idle / read-only connections
    // and reserves `WRITER_FLUSH_BATCH` slots on the first popped outbound frame.
    let mut batch: Vec<Bytes> = Vec::new();
    let mut coalesce_buf: Vec<u8> = Vec::new();
    let shutdown_check = inner.system.shutdown_signal();
    let mut shutdown_sig = inner.system.shutdown_signal();
    let mut shutdown_wait = std::pin::pin!(shutdown_sig.wait());
    let mut shutdown_fired = false;
    let server_closed_fast = server_close.as_ref().map(|s| Arc::clone(&s.closed_fast));
    let graceful_retire_fast = server_close
        .as_ref()
        .and_then(|s| s.graceful_retire_fast.as_ref().map(Arc::clone));
    let mut graceful_retire_rx = server_close
        .as_mut()
        .and_then(|s| s.graceful_retire_rx.take());
    let mut graceful_retire_fired = false;
    let mut server_close_wait = std::pin::pin!(wait_opt_server_closed(server_close.as_mut()));
    let mut graceful_retire_wait = std::pin::pin!(wait_opt_watch_true(graceful_retire_rx.as_mut()));
    let mut close_notified = std::pin::pin!(inner.close_wake.notified());
    close_notified.as_mut().enable();
    let mut hard_shutdown_deadline: Option<tokio::time::Instant> = None;

    loop {
        if inner.write_queue.is_closed() || is_opt_server_closed(&server_closed_fast) {
            inner.write_queue.close();
            return;
        }
        if !graceful_retire_fired && is_opt_server_closed(&graceful_retire_fast) {
            graceful_retire_fired = true;
            inner.retire_writes_on_local_exit();
        }
        if shutdown_fired || shutdown_check.is_triggered() {
            let dl = hard_shutdown_deadline
                .unwrap_or_else(|| tokio::time::Instant::now() + IO_SHUTDOWN_DRAIN_GRACE);
            drain_tcp_writes_on_shutdown(
                &inner,
                &mut write_half,
                &mut batch,
                &mut coalesce_buf,
                dl,
                &mut server_close_wait,
                &mut close_notified,
            )
            .await;
            inner.write_queue.close();
            return;
        }

        batch.clear();
        let mut batch_bytes = 0usize;
        if let Some(first) = inner.write_queue.pop() {
            if batch.capacity() < WRITER_FLUSH_BATCH {
                batch.reserve(WRITER_FLUSH_BATCH);
            }
            batch_bytes += first.len();
            batch.push(first);
            while batch.len() < WRITER_FLUSH_BATCH && batch_bytes < WRITER_COALESCE_MAX_BYTES {
                let Some(chunk) = inner.write_queue.pop() else {
                    break;
                };
                batch_bytes += chunk.len();
                batch.push(chunk);
            }
        }

        let explicit_flush = inner
            .writer_hot
            .0
            .flush_requested
            .swap(false, Ordering::AcqRel);

        if !batch.is_empty() {
            if inner.write_queue.is_closed() || is_opt_server_closed(&server_closed_fast) {
                inner.write_queue.release_budget(batch.len(), batch_bytes);
                inner.write_queue.close();
                return;
            }

            let write_outcome = poll_writer_io_with_guards(
                &inner,
                write_coalesced_batch(
                    &mut write_half,
                    &batch,
                    &mut coalesce_buf,
                    explicit_flush,
                    &inner.writer_hot.0.write_progress_seq,
                ),
                &mut shutdown_wait,
                &mut shutdown_fired,
                &mut hard_shutdown_deadline,
                &graceful_retire_fast,
                &mut graceful_retire_wait,
                &mut graceful_retire_fired,
                &mut server_close_wait,
                &mut close_notified,
            )
            .await;

            let item_count = batch.len();
            batch.clear();
            inner.write_queue.release_budget(item_count, batch_bytes);

            match write_outcome {
                None => return,
                Some(Err(err)) => {
                    inner.close_with_reason(IoCloseReason::IoError(err.to_string()));
                    return;
                }
                Some(Ok(())) => {}
            }

            if inner.ack_writes {
                let remaining = inner.write_queue.queued_bytes() as u64;
                inner.push_write_ack(batch_bytes as u64, remaining);
            }

            if coalesce_buf.capacity() > WRITER_COALESCE_MAX_BYTES * 2 {
                coalesce_buf = Vec::new();
            }

            if inner.write_queue.has_ready_item() && !inner.write_queue.is_closed() {
                if item_count >= WRITER_FLUSH_BATCH || batch_bytes >= WRITER_COALESCE_MAX_BYTES {
                    tokio::task::yield_now().await;
                }
                continue;
            }
        } else if explicit_flush {
            if inner.write_queue.is_closed() || is_opt_server_closed(&server_closed_fast) {
                inner.write_queue.close();
                return;
            }
            let flush_outcome = if write_half.needs_flush() {
                poll_writer_io_with_guards(
                    &inner,
                    write_half.flush(),
                    &mut shutdown_wait,
                    &mut shutdown_fired,
                    &mut hard_shutdown_deadline,
                    &graceful_retire_fast,
                    &mut graceful_retire_wait,
                    &mut graceful_retire_fired,
                    &mut server_close_wait,
                    &mut close_notified,
                )
                .await
            } else {
                Some(Ok(()))
            };
            match flush_outcome {
                None => return,
                Some(Err(err)) => {
                    inner.close_with_reason(IoCloseReason::IoError(err.to_string()));
                    return;
                }
                Some(Ok(())) => {}
            }
            if inner.ack_writes {
                let remaining = inner.write_queue.queued_bytes() as u64;
                inner.push_write_ack(0, remaining);
            }
        }

        if inner.write_queue.is_closed() || is_opt_server_closed(&server_closed_fast) {
            inner.write_queue.close();
            return;
        }
        if shutdown_fired || shutdown_check.is_triggered() {
            let dl = hard_shutdown_deadline
                .unwrap_or_else(|| tokio::time::Instant::now() + IO_SHUTDOWN_DRAIN_GRACE);
            drain_tcp_writes_on_shutdown(
                &inner,
                &mut write_half,
                &mut batch,
                &mut coalesce_buf,
                dl,
                &mut server_close_wait,
                &mut close_notified,
            )
            .await;
            inner.write_queue.close();
            return;
        }
        if inner.write_queue.is_retired_and_drained() {
            // Half-close write retirement: all queued and in-flight enqueuing
            // bytes have been flushed -> emit bounded TCP FIN / TLS close_notify.
            bounded_graceful_shutdown_write(
                &inner,
                &mut write_half,
                &shutdown_check,
                &mut shutdown_fired,
                &mut shutdown_wait,
                &mut server_close_wait,
                &mut close_notified,
            )
            .await;
            // Only mark the connection fully closed when the read half has
            // already closed (e.g. peer EOF) OR `SystemShutdown` interrupted
            // graceful write shutdown (`IO-B6`); a local half-close
            // (`shutdown_write`) MUST leave the reader open!
            if shutdown_fired
                || shutdown_check.is_triggered()
                || inner
                    .close_reason
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .is_some()
            {
                inner.write_queue.close();
            }
            return;
        }

        let notified = inner.write_queue.writer_notified();
        tokio::pin!(notified);
        notified.as_mut().enable();
        let _sleep_guard = inner.write_queue.mark_writer_sleeping();
        std::sync::atomic::fence(Ordering::SeqCst);

        if inner.write_queue.is_closed()
            || is_opt_server_closed(&server_closed_fast)
            || (!graceful_retire_fired && is_opt_server_closed(&graceful_retire_fast))
            || inner.writer_hot.0.flush_requested.load(Ordering::Acquire)
            || shutdown_fired
            || shutdown_check.is_triggered()
        {
            continue;
        }
        if inner.write_queue.has_ready_item() {
            continue;
        }
        if inner.write_queue.is_retired_and_drained() {
            continue;
        }

        tokio::select! {
            biased;
            _ = shutdown_wait.as_mut(), if !shutdown_fired => {
                let dl = hard_shutdown_deadline
                    .unwrap_or_else(|| tokio::time::Instant::now() + IO_SHUTDOWN_DRAIN_GRACE);
                drain_tcp_writes_on_shutdown(
                    &inner,
                    &mut write_half,
                    &mut batch,
                    &mut coalesce_buf,
                    dl,
                    &mut server_close_wait,
                    &mut close_notified,
                )
                .await;
                inner.write_queue.close();
                return;
            }
            _ = graceful_retire_wait.as_mut(), if !graceful_retire_fired => {
                graceful_retire_fired = true;
                inner.retire_writes_on_local_exit();
            }
            _ = server_close_wait.as_mut() => {
                inner.write_queue.close();
                return;
            }
            _ = close_notified.as_mut() => return,
            _ = &mut notified => {}
        }
    }
}

/// Lock-free + async close notification shared between a [`TcpServer`] and its
/// accepted connections.
#[derive(Clone)]
struct ServerCloseSignal {
    closed_fast: Arc<AtomicBool>,
    rx: watch::Receiver<bool>,
    graceful_retire_fast: Option<Arc<AtomicBool>>,
    graceful_retire_rx: Option<watch::Receiver<bool>>,
}

impl ServerCloseSignal {
    #[inline]
    fn is_closed(&self) -> bool {
        self.closed_fast.load(Ordering::Acquire)
    }

    async fn wait(&mut self) {
        if self.is_closed() {
            return;
        }
        if self.rx.wait_for(|&c| c).await.is_err() && !self.is_closed() {
            // Sender dropped without signaling hard close (e.g. accept loop exited
            // on `SystemShutdown`): stay pending so child connections finish bounded
            // shutdown write drain cleanly (`G17-BUG-05`).
            std::future::pending::<()>().await;
        }
    }
}

async fn wait_opt_server_closed(sig: Option<&mut ServerCloseSignal>) {
    match sig {
        Some(s) => s.wait().await,
        None => std::future::pending::<()>().await,
    }
}

async fn wait_opt_watch_true(rx: Option<&mut watch::Receiver<bool>>) {
    match rx {
        Some(r) => {
            if *r.borrow() {
                return;
            }
            if r.wait_for(|&c| c).await.is_err() && !*r.borrow() {
                std::future::pending::<()>().await;
            }
        }
        None => std::future::pending::<()>().await,
    }
}

#[inline]
fn is_opt_server_closed(flag: &Option<Arc<AtomicBool>>) -> bool {
    flag.as_ref().is_some_and(|f| f.load(Ordering::Acquire))
}

/// Sends an in-loop TCP event to `sink` with a **zero-lock, zero-`select!`
/// single-poll fast path** when the target mailbox has space, falling back to
/// hoisted shutdown/server/close preemption only on `MailboxFull` backpressure.
#[allow(clippy::too_many_arguments)]
async fn send_tcp_event_fast<S: TcpEventSink>(
    inner: &TcpConnInner,
    sink: &mut S,
    event: TcpConnEvent,
    shutdown_check: &crate::ShutdownSignal,
    server_closed_fast: &Option<Arc<AtomicBool>>,
    shutdown_wait: &mut std::pin::Pin<&mut impl std::future::Future<Output = ()>>,
    server_close_wait: &mut std::pin::Pin<&mut impl std::future::Future<Output = ()>>,
    close_notified: &mut std::pin::Pin<&mut tokio::sync::futures::Notified<'_>>,
) -> Result<(), IoCloseReason> {
    if shutdown_check.is_triggered() {
        return Err(IoCloseReason::SystemShutdown);
    }
    if is_opt_server_closed(server_closed_fast) {
        return Err(IoCloseReason::LocalClosed);
    }
    if inner.write_queue.is_closed() {
        return Err(inner.take_close_reason_or(IoCloseReason::LocalClosed));
    }

    let mut send_fut = std::pin::pin!(sink.send_event(event));
    let fast_res = std::future::poll_fn(|cx| match send_fut.as_mut().poll(cx) {
        std::task::Poll::Ready(res) => std::task::Poll::Ready(Some(res)),
        std::task::Poll::Pending => std::task::Poll::Ready(None),
    })
    .await;

    let send_res = match fast_res {
        Some(res) => res,
        None => {
            tokio::select! {
                biased;
                _ = shutdown_wait.as_mut() => return Err(IoCloseReason::SystemShutdown),
                _ = server_close_wait.as_mut() => return Err(IoCloseReason::LocalClosed),
                _ = close_notified.as_mut() => {
                    return Err(inner.take_close_reason_or(IoCloseReason::LocalClosed));
                }
                res = &mut send_fut => res,
            }
        }
    };
    send_res.map_err(|err| {
        if err == SendError::SystemShutdown {
            IoCloseReason::SystemShutdown
        } else {
            // `GLM-BUG-21` TOCTOU: a target actor exiting gracefully closes its
            // mailbox microseconds before `on_terminate` calls `retire_writes_on_local_exit()`.
            // Transitioning to graceful write retirement here preserves queued
            // final responses without blocking abnormal-exit `close_with_reason`.
            if err == SendError::ActorStopped && !inner.write_queue.is_closed() {
                inner.retire_writes_on_local_exit();
            }
            IoCloseReason::LocalClosed
        }
    })
}

#[allow(clippy::too_many_arguments)]
async fn drain_write_acks<S: TcpEventSink>(
    inner: &TcpConnInner,
    sink: &mut S,
    shutdown_check: &crate::ShutdownSignal,
    server_closed_fast: &Option<Arc<AtomicBool>>,
    shutdown_wait: &mut std::pin::Pin<&mut impl std::future::Future<Output = ()>>,
    server_close_wait: &mut std::pin::Pin<&mut impl std::future::Future<Output = ()>>,
    close_notified: &mut std::pin::Pin<&mut tokio::sync::futures::Notified<'_>>,
) -> Result<(), IoCloseReason> {
    if !inner.ack_writes || !inner.has_pending_acks() {
        return Ok(());
    }
    let mut drained = 0usize;
    while drained < MAX_ACK_DRAIN_BATCH
        && let Some((written, remaining)) = inner.pop_write_ack()
    {
        drained += 1;
        let ev = TcpConnEvent::WriteAck {
            conn_id: inner.conn_id,
            written,
            remaining,
        };
        send_tcp_event_fast(
            inner,
            sink,
            ev,
            shutdown_check,
            server_closed_fast,
            shutdown_wait,
            server_close_wait,
            close_notified,
        )
        .await?;
    }
    Ok(())
}

async fn run_tcp_reader_loop<S: TcpEventSink>(
    inner: Arc<TcpConnInner>,
    mut read_half: IoReadHalf,
    read_buf_cap: usize,
    mut sink: S,
    mut server_close: Option<ServerCloseSignal>,
    permit_guard: Option<Arc<ConnectionGuard>>,
) {
    let conn_id = inner.conn_id;
    let shrink_threshold = read_buf_cap.saturating_mul(4).max(256 * 1024);
    // Lazy read buffer (`IO-P5`): allocates 0 bytes on idle or halted plain-TCP
    // connections until the kernel first signals readability.
    let mut buf = BytesMut::new();
    let shutdown_check = inner.system.shutdown_signal();
    let mut shutdown_sig = inner.system.shutdown_signal();
    let mut shutdown_wait = std::pin::pin!(shutdown_sig.wait());
    let server_closed_fast = server_close.as_ref().map(|s| Arc::clone(&s.closed_fast));
    let graceful_retire_fast = server_close
        .as_ref()
        .and_then(|s| s.graceful_retire_fast.as_ref().map(Arc::clone));
    let mut graceful_retire_rx = server_close
        .as_mut()
        .and_then(|s| s.graceful_retire_rx.take());
    let mut server_close_wait = std::pin::pin!(wait_opt_server_closed(server_close.as_mut()));
    let mut graceful_retire_wait = std::pin::pin!(wait_opt_watch_true(graceful_retire_rx.as_mut()));
    let mut close_notified = std::pin::pin!(inner.close_wake.notified());
    close_notified.as_mut().enable();
    let mut consecutive_frames = 0usize;
    let mut consecutive_reads = 0usize;

    // Local cached ReadControlHandle snapshot refreshed ONLY when `state_ver`
    // changes (0 mutex acquisitions per frame in default `Continuous` mode!).
    let (mut ctrl_closed, mut ctrl_halted, mut ctrl_policy, mut ctrl_ver) =
        inner.read_control.snapshot();

    let terminal_reason: IoCloseReason = 'io: loop {
        // 1. Always deliver pending WriteAcks promptly even while halted.
        if let Err(reason) = drain_write_acks(
            &inner,
            &mut sink,
            &shutdown_check,
            &server_closed_fast,
            &mut shutdown_wait,
            &mut server_close_wait,
            &mut close_notified,
        )
        .await
        {
            break 'io reason;
        }

        if shutdown_check.is_triggered() {
            break 'io IoCloseReason::SystemShutdown;
        }
        if is_opt_server_closed(&server_closed_fast) {
            break 'io IoCloseReason::LocalClosed;
        }
        if is_opt_server_closed(&graceful_retire_fast) {
            inner.retire_writes_on_local_exit();
            break 'io IoCloseReason::LocalClosed;
        }

        if inner.read_control.version() != ctrl_ver {
            (ctrl_closed, ctrl_halted, ctrl_policy, ctrl_ver) = inner.read_control.snapshot();
        }
        if ctrl_closed || inner.write_queue.is_closed() {
            break 'io inner.take_close_reason_or(IoCloseReason::LocalClosed);
        }

        // 2. If halted/passivated, wait without reading from the OS kernel socket.
        if ctrl_halted {
            consecutive_frames = 0;
            let ctrl_notified = inner.read_control.notified();
            let ack_notified = inner.ack_wake.notified();
            tokio::pin!(ctrl_notified);
            tokio::pin!(ack_notified);
            ctrl_notified.as_mut().enable();
            if inner.ack_writes {
                ack_notified.as_mut().enable();
            }
            std::sync::atomic::fence(Ordering::SeqCst);

            if inner.read_control.version() != ctrl_ver {
                (ctrl_closed, ctrl_halted, ctrl_policy, ctrl_ver) = inner.read_control.snapshot();
            }
            if ctrl_closed
                || inner.write_queue.is_closed()
                || is_opt_server_closed(&server_closed_fast)
            {
                break 'io inner.take_close_reason_or(IoCloseReason::LocalClosed);
            }
            if is_opt_server_closed(&graceful_retire_fast) {
                inner.retire_writes_on_local_exit();
                break 'io IoCloseReason::LocalClosed;
            }
            if !ctrl_halted || (inner.ack_writes && inner.has_pending_acks()) {
                continue 'io;
            }

            tokio::select! {
                biased;
                _ = shutdown_wait.as_mut() => break 'io IoCloseReason::SystemShutdown,
                _ = server_close_wait.as_mut() => break 'io IoCloseReason::LocalClosed,
                _ = graceful_retire_wait.as_mut() => {
                    inner.retire_writes_on_local_exit();
                    break 'io IoCloseReason::LocalClosed;
                }
                _ = close_notified.as_mut() => {
                    break 'io inner.take_close_reason_or(IoCloseReason::LocalClosed);
                }
                _ = &mut ack_notified, if inner.ack_writes => continue 'io,
                _ = &mut ctrl_notified => continue 'io,
            }
        }

        // 3. First extract any complete frames already sitting in `buf`
        //    (critical for sticky packets and dynamic `configure_read` switches!).
        match extract_frame(&mut buf, ctrl_policy) {
            Ok(Some(data)) => {
                // Mirror `FrameDecoder::maybe_shrink_buffer` (`V02-P02`, `R2-PERF-04`):
                // shrink both when empty AND when a small pipelined prefix (<= 1 KiB)
                // remains after a multi-MiB frame so pipelining never pins huge slabs!
                const PIPELINED_SHRINK_COPY_MAX: usize = 1024;
                let extracted_len = data.len();
                if buf.len() <= PIPELINED_SHRINK_COPY_MAX
                    && (buf.capacity() > shrink_threshold || extracted_len > shrink_threshold)
                {
                    let mut fresh = BytesMut::with_capacity(read_buf_cap.max(buf.len()));
                    fresh.extend_from_slice(&buf);
                    buf = fresh;
                }
                // Consume finite `trigger_n` credit strictly BEFORE delivering
                // `Data` so a handler that calls `trigger_n(k)` inside `Data`
                // NEVER has its newly granted credit stolen!
                let should_passivate = inner.read_control.consume_one_event();
                let ev = TcpConnEvent::Data { conn_id, data };
                if let Err(reason) = send_tcp_event_fast(
                    &inner,
                    &mut sink,
                    ev,
                    &shutdown_check,
                    &server_closed_fast,
                    &mut shutdown_wait,
                    &mut server_close_wait,
                    &mut close_notified,
                )
                .await
                {
                    break 'io reason;
                }
                // Suppress spurious `Passivated` if the actor already called
                // `trigger()` / `trigger_n()` while `send_tcp_event_fast` waited
                // on bounded mailbox backpressure (`V02-L25`).
                if should_passivate && inner.read_control.is_halted() {
                    let pass_ev = TcpConnEvent::Passivated { conn_id };
                    if let Err(reason) = send_tcp_event_fast(
                        &inner,
                        &mut sink,
                        pass_ev,
                        &shutdown_check,
                        &server_closed_fast,
                        &mut shutdown_wait,
                        &mut server_close_wait,
                        &mut close_notified,
                    )
                    .await
                    {
                        break 'io reason;
                    }
                }
                consecutive_frames += 1;
                if consecutive_frames >= 64 {
                    consecutive_frames = 0;
                    tokio::task::yield_now().await;
                }
                continue 'io;
            }
            Ok(None) => {}
            Err(reason) => {
                break 'io reason;
            }
        }

        // 4. Need more bytes from the socket. Defer initial `BytesMut` allocation
        //    on idle plain-TCP connections until readability (`IO-P5`), then
        //    attempt a zero-`Notify`, zero-`SeqCst`, zero-`select!` single-poll
        //    read fast path (`IO-P1`) before registering wakeup guards.
        consecutive_frames = 0;
        if buf.capacity() == 0 && read_half.can_defer_read_alloc() {
            let mut ready_fut = std::pin::pin!(read_half.wait_readable());
            let fast_ready = std::future::poll_fn(|cx| match ready_fut.as_mut().poll(cx) {
                std::task::Poll::Ready(res) => std::task::Poll::Ready(Some(res)),
                std::task::Poll::Pending => std::task::Poll::Ready(None),
            })
            .await;
            let ready_res = match fast_ready {
                Some(res) => res,
                None => {
                    consecutive_reads = 0;
                    let ctrl_notified = inner.read_control.notified();
                    let ack_notified = inner.ack_wake.notified();
                    tokio::pin!(ctrl_notified);
                    tokio::pin!(ack_notified);
                    ctrl_notified.as_mut().enable();
                    if inner.ack_writes {
                        ack_notified.as_mut().enable();
                    }
                    std::sync::atomic::fence(Ordering::SeqCst);

                    if inner.read_control.version() != ctrl_ver {
                        (ctrl_closed, ctrl_halted, ctrl_policy, ctrl_ver) =
                            inner.read_control.snapshot();
                        if ctrl_closed || inner.write_queue.is_closed() {
                            break 'io inner.take_close_reason_or(IoCloseReason::LocalClosed);
                        }
                        continue 'io;
                    }
                    if inner.write_queue.is_closed() || is_opt_server_closed(&server_closed_fast) {
                        break 'io inner.take_close_reason_or(IoCloseReason::LocalClosed);
                    }
                    if is_opt_server_closed(&graceful_retire_fast) {
                        inner.retire_writes_on_local_exit();
                        break 'io IoCloseReason::LocalClosed;
                    }
                    if inner.ack_writes && inner.has_pending_acks() {
                        continue 'io;
                    }

                    tokio::select! {
                        biased;
                        _ = shutdown_wait.as_mut() => break 'io IoCloseReason::SystemShutdown,
                        _ = server_close_wait.as_mut() => break 'io IoCloseReason::LocalClosed,
                        _ = graceful_retire_wait.as_mut() => {
                            inner.retire_writes_on_local_exit();
                            break 'io IoCloseReason::LocalClosed;
                        }
                        _ = close_notified.as_mut() => {
                            break 'io inner.take_close_reason_or(IoCloseReason::LocalClosed);
                        }
                        _ = &mut ack_notified, if inner.ack_writes => continue 'io,
                        _ = &mut ctrl_notified => continue 'io,
                        res = &mut ready_fut => res,
                    }
                }
            };
            if let Err(err) = ready_res {
                break 'io IoCloseReason::IoError(err.to_string());
            }
            buf.reserve(read_buf_cap);
        }

        let chunk = read_buf_cap.clamp(1, PROGRESSIVE_READ_CHUNK);
        if buf.len() <= 1024 && buf.capacity() > shrink_threshold {
            let mut fresh = BytesMut::with_capacity(read_buf_cap.max(buf.len()));
            fresh.extend_from_slice(&buf);
            buf = fresh;
        }
        let spare = buf.capacity().saturating_sub(buf.len());
        if spare < chunk.min(4096) {
            buf.reserve(chunk);
        }

        let read_res = {
            let mut read_fut = std::pin::pin!(read_half.read_buf(&mut buf));
            let fast_read = std::future::poll_fn(|cx| match read_fut.as_mut().poll(cx) {
                std::task::Poll::Ready(res) => std::task::Poll::Ready(Some(res)),
                std::task::Poll::Pending => std::task::Poll::Ready(None),
            })
            .await;

            match fast_read {
                Some(res) => {
                    consecutive_reads += 1;
                    res
                }
                None => {
                    consecutive_reads = 0;
                    let ctrl_notified = inner.read_control.notified();
                    let ack_notified = inner.ack_wake.notified();
                    tokio::pin!(ctrl_notified);
                    tokio::pin!(ack_notified);
                    ctrl_notified.as_mut().enable();
                    if inner.ack_writes {
                        ack_notified.as_mut().enable();
                    }
                    std::sync::atomic::fence(Ordering::SeqCst);

                    if inner.read_control.version() != ctrl_ver {
                        (ctrl_closed, ctrl_halted, ctrl_policy, ctrl_ver) =
                            inner.read_control.snapshot();
                        if ctrl_closed || inner.write_queue.is_closed() {
                            break 'io inner.take_close_reason_or(IoCloseReason::LocalClosed);
                        }
                        continue 'io;
                    }
                    if inner.write_queue.is_closed() || is_opt_server_closed(&server_closed_fast) {
                        break 'io inner.take_close_reason_or(IoCloseReason::LocalClosed);
                    }
                    if is_opt_server_closed(&graceful_retire_fast) {
                        inner.retire_writes_on_local_exit();
                        break 'io IoCloseReason::LocalClosed;
                    }
                    if inner.ack_writes && inner.has_pending_acks() {
                        continue 'io;
                    }

                    tokio::select! {
                        biased;
                        _ = shutdown_wait.as_mut() => break 'io IoCloseReason::SystemShutdown,
                        _ = server_close_wait.as_mut() => break 'io IoCloseReason::LocalClosed,
                        _ = graceful_retire_wait.as_mut() => {
                            inner.retire_writes_on_local_exit();
                            break 'io IoCloseReason::LocalClosed;
                        }
                        _ = close_notified.as_mut() => {
                            break 'io inner.take_close_reason_or(IoCloseReason::LocalClosed);
                        }
                        _ = &mut ack_notified, if inner.ack_writes => continue 'io,
                        _ = &mut ctrl_notified => continue 'io,
                        res = &mut read_fut => res,
                    }
                }
            }
        };

        match read_res {
            Ok(0) => {
                // A peer EOF with partial buffered bytes under a framed
                // ReadPolicy (`Exactly`/`AtLeast`/`LengthPrefixed`) is a
                // truncated frame error, NOT a clean EOF (`V02-M28`).
                if !buf.is_empty()
                    && matches!(
                        ctrl_policy,
                        ReadPolicy::Exactly(_)
                            | ReadPolicy::AtLeast(_)
                            | ReadPolicy::LengthPrefixed { .. }
                    )
                {
                    break 'io IoCloseReason::IoError(format!(
                        "unexpected EOF with {} trailing incomplete byte(s) under {ctrl_policy:?}",
                        buf.len()
                    ));
                }
                break 'io IoCloseReason::Eof;
            }
            Ok(_) => {
                if consecutive_reads >= 64 {
                    consecutive_reads = 0;
                    tokio::task::yield_now().await;
                }
            }
            Err(err) => break 'io IoCloseReason::IoError(err.to_string()),
        }
    };

    // Handle terminal close transitions (`R2-BUG-03`):
    // - Clean peer EOF: preserve outbound half while user holds `TcpWriterHandle`s.
    // - SystemShutdown: retire writes WITHOUT firing `close_wake` so
    //   `drain_tcp_writes_on_shutdown` can flush queued writes within its grace window.
    // - All other errors/local close: immediately close both halves.
    match terminal_reason {
        IoCloseReason::Eof => inner.on_peer_eof(),
        IoCloseReason::SystemShutdown => inner.retire_writes_on_system_shutdown(),
        IoCloseReason::LocalClosed
            if inner
                .lifecycle
                .0
                .local_exit_draining
                .load(Ordering::Acquire) =>
        {
            inner.retire_writes_on_local_exit();
        }
        ref other => inner.close_with_reason(other.clone()),
    }
    // Release read half and reader's ref to `ConnectionGuard` BEFORE awaiting
    // terminal event delivery on a potentially full bounded mailbox!
    drop(read_half);
    drop(permit_guard);

    if terminal_reason == IoCloseReason::SystemShutdown || shutdown_check.is_triggered() {
        if inner.ack_writes {
            while let Some((written, remaining)) = inner.pop_write_ack() {
                sink.try_send_terminal(TcpConnEvent::WriteAck {
                    conn_id,
                    written,
                    remaining,
                });
            }
        }
        sink.try_send_terminal(TcpConnEvent::Closed {
            conn_id,
            reason: terminal_reason,
        });
    } else {
        let mut shutdown_fired = false;
        if inner.ack_writes {
            while let Some((written, remaining)) = inner.pop_write_ack() {
                let ev = TcpConnEvent::WriteAck {
                    conn_id,
                    written,
                    remaining,
                };
                let ok = tokio::select! {
                    biased;
                    _ = shutdown_wait.as_mut() => {
                        shutdown_fired = true;
                        false
                    }
                    res = sink.send_event(ev) => res.is_ok(),
                };
                if !ok {
                    break;
                }
            }
        }
        // Delivery tradeoff (`V02-L26`): `read_half` and `ConnectionGuard` are
        // already dropped above so sockets/permits are freed immediately, while
        // awaiting `sink.send_event(Closed)` guarantees reliable delivery into a
        // full bounded mailbox (interrupted promptly by `shutdown_wait` without
        // double-polling if `shutdown_wait` already fired above, `R2-BUG-03`).
        let closed_ev = TcpConnEvent::Closed {
            conn_id,
            reason: terminal_reason,
        };
        if shutdown_fired || shutdown_check.is_triggered() {
            sink.try_send_terminal(closed_ev);
        } else {
            tokio::select! {
                biased;
                _ = shutdown_wait.as_mut() => {}
                _ = sink.send_event(closed_ev) => {}
            }
        }
    }
}

// ── Public `TcpClient` Entry Point ───────────────────────────────────────────

/// High-performance asynchronous TCP/TLS client connector delivering framed
/// [`TcpConnEvent`]s into any RAF [`OneWayTarget`] (`ActorRef<P>` or `Recipient<M>`).
pub struct TcpClient;

impl TcpClient {
    /// Connects to a concrete remote [`SocketAddr`] (plain TCP or verified TLS
    /// when `config.tls` is `Some` under `feature = "tls"`).
    pub async fn connect<T, M, F>(
        system: &ActorSystem,
        addr: SocketAddr,
        config: TcpConnConfig,
        target: T,
        map_event: F,
    ) -> Result<TcpConnHandle, ActorError>
    where
        M: Send + 'static,
        T: OneWayTarget<M>,
        F: FnMut(TcpConnEvent) -> M + Send + 'static,
    {
        if system.is_shutting_down() {
            return Err(ActorError::new(ErrorCode::ActorSystemShutdown));
        }
        config.validate()?;
        let deadline = std::time::Instant::now().checked_add(config.connect_timeout);

        let mut shutdown_sig = system.shutdown_signal();
        let tcp_stream = tokio::select! {
            biased;
            _ = shutdown_sig.wait() => {
                return Err(ActorError::new(ErrorCode::ActorSystemShutdown));
            }
            res = tokio::time::timeout(config.connect_timeout, TcpStream::connect(addr)) => {
                res.map_err(|_| {
                    ActorError::with_message(
                        ErrorCode::ConnectionTimeout,
                        format!(
                            "TCP connect to {addr} timed out after {:?}",
                            config.connect_timeout
                        ),
                    )
                })?
                .map_err(|err| {
                    ActorError::with_message(
                        ErrorCode::RemoteLinkUnreachable,
                        format!("TCP connect to {addr} failed: {err}"),
                    )
                })?
            }
        };

        Self::finish_connect(
            system, tcp_stream, None, deadline, config, target, map_event,
        )
        .await
    }

    /// Resolves `(host, port)` asynchronously via RFC 8305 Happy Eyeballs
    /// (IPv6/IPv4 staggered dial) and establishes a TCP or verified TLS
    /// connection (automatically using `host` for TLS DNS SNI / SAN verification
    /// unless overridden by `TlsClientConfig::with_server_name`).
    pub async fn connect_host<T, M, F>(
        system: &ActorSystem,
        host: &str,
        port: u16,
        config: TcpConnConfig,
        target: T,
        map_event: F,
    ) -> Result<TcpConnHandle, ActorError>
    where
        M: Send + 'static,
        T: OneWayTarget<M>,
        F: FnMut(TcpConnEvent) -> M + Send + 'static,
    {
        if system.is_shutting_down() {
            return Err(ActorError::new(ErrorCode::ActorSystemShutdown));
        }
        config.validate()?;
        let deadline = std::time::Instant::now().checked_add(config.connect_timeout);

        let mut shutdown_sig = system.shutdown_signal();
        let (tcp_stream, _resolved_addr) = tokio::select! {
            biased;
            _ = shutdown_sig.wait() => {
                return Err(ActorError::new(ErrorCode::ActorSystemShutdown));
            }
            res = connect_tcp_host_happy_eyeballs(host, port, config.connect_timeout) => res?,
        };

        Self::finish_connect(
            system,
            tcp_stream,
            Some(host),
            deadline,
            config,
            target,
            map_event,
        )
        .await
    }

    async fn finish_connect<T, M, F>(
        system: &ActorSystem,
        tcp_stream: TcpStream,
        target_host: Option<&str>,
        deadline: Option<std::time::Instant>,
        config: TcpConnConfig,
        target: T,
        map_event: F,
    ) -> Result<TcpConnHandle, ActorError>
    where
        M: Send + 'static,
        T: OneWayTarget<M>,
        F: FnMut(TcpConnEvent) -> M + Send + 'static,
    {
        configure_tcp_stream(&tcp_stream, config.tcp_nodelay)?;
        let local_addr = tcp_stream.local_addr().map_err(|err| {
            ActorError::with_message(
                ErrorCode::RemoteLinkUnreachable,
                format!("failed to query TCP local_addr: {err}"),
            )
        })?;
        let peer_addr = tcp_stream.peer_addr().map_err(|err| {
            ActorError::with_message(
                ErrorCode::RemoteLinkUnreachable,
                format!("failed to query TCP peer_addr: {err}"),
            )
        })?;

        #[cfg(feature = "tls")]
        let io_stream = if let Some(ref tls_cfg) = config.tls {
            let connector = crate::remote::tls::build_tls_connector(tls_cfg)?;
            let server_name = crate::remote::tls::resolve_server_name(
                tls_cfg.server_name(),
                target_host,
                peer_addr.ip(),
            )?;
            let mut shutdown_sig = system.shutdown_signal();
            let tls_stream = if let Some(dl) = deadline {
                let remaining = dl.saturating_duration_since(std::time::Instant::now());
                if remaining.is_zero() {
                    return Err(ActorError::with_message(
                        ErrorCode::ConnectionTimeout,
                        format!(
                            "TLS handshake to {peer_addr} timed out after {:?}",
                            config.connect_timeout
                        ),
                    ));
                }
                tokio::select! {
                    biased;
                    _ = shutdown_sig.wait() => {
                        return Err(ActorError::new(ErrorCode::ActorSystemShutdown));
                    }
                    res = tokio::time::timeout(remaining, connector.connect(server_name, tcp_stream)) => {
                        res.map_err(|_| {
                            ActorError::with_message(
                                ErrorCode::ConnectionTimeout,
                                format!(
                                    "TLS handshake to {peer_addr} timed out after {:?}",
                                    config.connect_timeout
                                ),
                            )
                        })?
                        .map_err(|err| {
                            ActorError::with_message(
                                ErrorCode::RemoteLinkUnreachable,
                                format!("TLS handshake to {peer_addr} failed: {err}"),
                            )
                        })?
                    }
                }
            } else {
                tokio::select! {
                    biased;
                    _ = shutdown_sig.wait() => {
                        return Err(ActorError::new(ErrorCode::ActorSystemShutdown));
                    }
                    res = connector.connect(server_name, tcp_stream) => {
                        res.map_err(|err| {
                            ActorError::with_message(
                                ErrorCode::RemoteLinkUnreachable,
                                format!("TLS handshake to {peer_addr} failed: {err}"),
                            )
                        })?
                    }
                }
            };
            IoStream::Tls(Box::new(tokio_rustls::TlsStream::Client(tls_stream)))
        } else {
            let _ = (target_host, deadline);
            IoStream::Plain(tcp_stream)
        };

        #[cfg(not(feature = "tls"))]
        let io_stream = {
            let _ = (target_host, deadline);
            IoStream::Plain(tcp_stream)
        };

        let conn_id = allocate_conn_id();
        let sink = DirectTargetSink {
            target,
            map_event,
            _marker: std::marker::PhantomData,
        };
        spawn_tcp_connection_with_sink(
            system, conn_id, local_addr, peer_addr, io_stream, &config, sink, None,
        )
    }
}

// ── Public `TcpServer` (Centralized Broker & Multi-Core Per-Connection Modes) ─

/// Configuration for [`TcpServer::bind_broker`] and [`TcpServer::bind_per_connection`].
#[derive(Debug)]
pub struct TcpServerConfig {
    /// Local socket address to bind (e.g., `0.0.0.0:8080` or `127.0.0.1:0`).
    pub bind_addr: SocketAddr,
    /// TCP listen backlog passed to `socket2::Socket::listen` (default: `1,024`).
    pub backlog: u32,
    /// Enables `SO_REUSEADDR` on the listening socket (default: `true`).
    pub reuse_address: bool,
    /// Optional concurrency ceiling enforced via RAII `OwnedSemaphorePermit`
    /// bound to each connection's full lifetime (including parallel TLS handshakes).
    pub max_connections: Option<usize>,
    /// Per-connection framing, buffer, backpressure, and `TCP_NODELAY` settings.
    pub conn: TcpConnConfig,
    /// Optional verified server TLS / mTLS configuration (`feature = "tls"`).
    #[cfg(feature = "tls")]
    pub tls: Option<crate::TlsServerConfig>,
    /// Maximum duration allowed for an accepted peer's parallel TLS handshake (default: `10s`).
    #[cfg(feature = "tls")]
    pub tls_handshake_timeout: Duration,
}

impl Default for TcpServerConfig {
    fn default() -> Self {
        Self {
            bind_addr: SocketAddr::from(([127, 0, 0, 1], 0)),
            backlog: 1_024,
            reuse_address: true,
            max_connections: None,
            conn: TcpConnConfig::default(),
            #[cfg(feature = "tls")]
            tls: None,
            #[cfg(feature = "tls")]
            tls_handshake_timeout: Duration::from_secs(10),
        }
    }
}

impl TcpServerConfig {
    /// Validates listener and per-connection configuration bounds.
    pub fn validate(&self) -> Result<(), ActorError> {
        self.conn.validate()?;
        if self.backlog == 0 {
            return Err(ActorError::with_message(
                ErrorCode::InvalidArgument,
                "TcpServerConfig::backlog must be >= 1",
            ));
        }
        if let Some(0) = self.max_connections {
            return Err(ActorError::with_message(
                ErrorCode::InvalidArgument,
                "TcpServerConfig::max_connections must be >= 1 when specified",
            ));
        }
        #[cfg(feature = "tls")]
        if self.tls_handshake_timeout.is_zero() {
            return Err(ActorError::with_message(
                ErrorCode::InvalidArgument,
                "TcpServerConfig::tls_handshake_timeout must be > 0",
            ));
        }
        Ok(())
    }
}

/// Events emitted by a centralized CAF-style [`TcpServer::bind_broker`].
#[derive(Clone, Debug)]
pub enum TcpServerEvent {
    /// Newly accepted connection (guaranteed delivered strictly BEFORE its first [`Self::Data`]).
    NewConnection {
        /// Listening server identifier.
        accept_id: AcceptId,
        /// Unique identifier for this accepted connection.
        conn_id: ConnId,
        /// Local socket address of the accepted connection.
        local_addr: SocketAddr,
        /// Remote client peer address.
        peer_addr: SocketAddr,
        /// Lock-free bounded outbound writer handle for this connection.
        writer: TcpWriterHandle,
        /// Non-blocking read flow-control handle for this connection.
        read_control: ReadControlHandle,
    },
    /// Next framed/chunked payload from `conn_id`.
    Data {
        /// Owning connection identifier.
        conn_id: ConnId,
        /// Zero-copy read-only payload slice.
        data: Bytes,
    },
    /// Optional outbound write flush acknowledgement (`conn.ack_writes == true`).
    WriteAck {
        /// Owning connection identifier.
        conn_id: ConnId,
        /// Bytes written onto the socket in this batch.
        written: u64,
        /// Remaining queued outbound bytes.
        remaining: u64,
    },
    /// Emitted when `conn_id`'s [`ReadControlHandle::trigger_n`] credit hits `0`.
    Passivated {
        /// Owning connection identifier.
        conn_id: ConnId,
    },
    /// Terminal notification for an accepted connection.
    Closed {
        /// Closed connection identifier.
        conn_id: ConnId,
        /// Exact closure reason.
        reason: IoCloseReason,
    },
    /// Terminal notification emitted once when the listening socket itself closes.
    AcceptorClosed {
        /// Closed listener identifier.
        accept_id: AcceptId,
        /// Exact closure reason.
        reason: IoCloseReason,
    },
}

struct TcpServerInner {
    accept_id: AcceptId,
    local_addr: SocketAddr,
    active_connections: Arc<AtomicUsize>,
    closed_fast: Arc<AtomicBool>,
    close_tx: watch::Sender<bool>,
}

/// Handle to an active [`TcpServer`] listener; closes cleanly on [`Self::close`]
/// or [`ActorSystem::shutdown`].
#[derive(Clone)]
pub struct TcpServerHandle {
    inner: Arc<TcpServerInner>,
}

impl fmt::Debug for TcpServerHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TcpServerHandle")
            .field("accept_id", &self.inner.accept_id)
            .field("local_addr", &self.inner.local_addr)
            .field("active_connections", &self.active_connections())
            .finish()
    }
}

impl TcpServerHandle {
    /// Returns this server listener's unique [`AcceptId`].
    #[inline]
    pub fn accept_id(&self) -> AcceptId {
        self.inner.accept_id
    }

    /// Returns the concrete local [`SocketAddr`] bound by this listener
    /// (useful when binding ephemeral port `0`).
    #[inline]
    pub fn local_addr(&self) -> SocketAddr {
        self.inner.local_addr
    }

    /// Returns the number of currently active accepted connections (including
    /// connections currently executing parallel TLS handshakes).
    #[inline]
    pub fn active_connections(&self) -> usize {
        self.inner.active_connections.load(Ordering::Acquire)
    }

    /// Stops accepting new connections, closes the listening socket, and
    /// gracefully shuts down all currently active connections accepted by this server.
    pub fn close(&self) {
        self.inner.closed_fast.store(true, Ordering::Release);
        let _ = self.inner.close_tx.send_replace(true);
    }
}

/// RAII guard tying `active_connections` and the optional `max_connections`
/// `OwnedSemaphorePermit` to a connection's entire lifecycle (handshake through close).
pub(crate) struct ConnectionGuard {
    active_connections: Arc<AtomicUsize>,
    _permit: Option<OwnedSemaphorePermit>,
}

impl ConnectionGuard {
    fn acquire(
        active_connections: &Arc<AtomicUsize>,
        semaphore: &Option<Arc<Semaphore>>,
    ) -> Option<Self> {
        let permit = match semaphore {
            Some(sem) => match Arc::clone(sem).try_acquire_owned() {
                Ok(p) => Some(p),
                Err(_) => return None,
            },
            None => None,
        };
        active_connections.fetch_add(1, Ordering::AcqRel);
        Some(Self {
            active_connections: Arc::clone(active_connections),
            _permit: permit,
        })
    }
}

impl Drop for ConnectionGuard {
    fn drop(&mut self) {
        self.active_connections.fetch_sub(1, Ordering::AcqRel);
    }
}

fn bind_tcp_listener_socket2(
    tokio_handle: &tokio::runtime::Handle,
    addr: SocketAddr,
    backlog: u32,
    reuse_address: bool,
) -> Result<(TcpListener, SocketAddr), ActorError> {
    let domain = Domain::for_address(addr);
    let sock = Socket::new(domain, Type::STREAM, Some(SocketProtocol::TCP)).map_err(|err| {
        ActorError::with_message(
            ErrorCode::RemoteLinkUnreachable,
            format!("failed to create TCP listener socket for {addr}: {err}"),
        )
    })?;
    sock.set_reuse_address(reuse_address).map_err(|err| {
        ActorError::with_message(
            ErrorCode::InvalidArgument,
            format!("failed to set SO_REUSEADDR={reuse_address} on {addr}: {err}"),
        )
    })?;
    sock.set_nonblocking(true).map_err(|err| {
        ActorError::with_message(
            ErrorCode::RemoteLinkUnreachable,
            format!("failed to set non-blocking listener socket for {addr}: {err}"),
        )
    })?;
    sock.bind(&SockAddr::from(addr)).map_err(|err| {
        ActorError::with_message(
            ErrorCode::RemoteLinkUnreachable,
            format!("failed to bind TCP listener on {addr}: {err}"),
        )
    })?;
    let backlog_i32 = i32::try_from(backlog).unwrap_or(i32::MAX);
    sock.listen(backlog_i32).map_err(|err| {
        ActorError::with_message(
            ErrorCode::RemoteLinkUnreachable,
            format!("failed to listen on {addr} (backlog={backlog}): {err}"),
        )
    })?;
    let std_listener: std::net::TcpListener = sock.into();
    let _enter = tokio_handle.enter();
    let listener = TcpListener::from_std(std_listener).map_err(|err| {
        ActorError::with_message(
            ErrorCode::RemoteLinkUnreachable,
            format!("failed to register TCP listener with Tokio for {addr}: {err}"),
        )
    })?;
    let local_addr = listener.local_addr().map_err(|err| {
        ActorError::with_message(
            ErrorCode::RemoteLinkUnreachable,
            format!("failed to query TCP listener local_addr: {err}"),
        )
    })?;
    Ok((listener, local_addr))
}

struct BrokerTargetSink<T, M, F> {
    broker: Arc<T>,
    map_event: Arc<F>,
    _marker: std::marker::PhantomData<fn(M)>,
}

impl<T, M, F> BrokerTargetSink<T, M, F> {
    fn map_conn_event(ev: TcpConnEvent) -> TcpServerEvent {
        match ev {
            TcpConnEvent::Data { conn_id, data } => TcpServerEvent::Data { conn_id, data },
            TcpConnEvent::WriteAck {
                conn_id,
                written,
                remaining,
            } => TcpServerEvent::WriteAck {
                conn_id,
                written,
                remaining,
            },
            TcpConnEvent::Passivated { conn_id } => TcpServerEvent::Passivated { conn_id },
            TcpConnEvent::Closed { conn_id, reason } => TcpServerEvent::Closed { conn_id, reason },
        }
    }
}

impl<T, M, F> TcpEventSink for BrokerTargetSink<T, M, F>
where
    M: Send + 'static,
    T: OneWayTarget<M>,
    F: Fn(TcpServerEvent) -> M + Send + Sync + 'static,
{
    async fn send_event(&mut self, event: TcpConnEvent) -> Result<(), SendError> {
        let msg = (self.map_event)(Self::map_conn_event(event));
        anon_mail(msg).send_async(&*self.broker).await
    }

    fn try_send_terminal(&mut self, event: TcpConnEvent) {
        let msg = (self.map_event)(Self::map_conn_event(event));
        let _ = anon_mail(msg).send(&*self.broker);
    }

    fn attach_target_terminate(
        &self,
        _on_terminate: Box<dyn FnOnce(&crate::error::ExitReason) + Send + 'static>,
    ) -> DetachOnDrop {
        // Broker actor termination is tracked once at the `TcpServer` accept loop
        // level (O(1) attachment slot instead of O(N) per connection!).
        DetachOnDrop::empty()
    }
}

#[cfg(feature = "tls")]
async fn finish_accepted_stream(
    tcp: TcpStream,
    tls_acceptor: Option<tokio_rustls::TlsAcceptor>,
    tls_timeout: Duration,
    server_close_rx: &mut watch::Receiver<bool>,
    graceful_retire_rx: Option<&mut watch::Receiver<bool>>,
    shutdown_sig: &mut crate::ShutdownSignal,
) -> Option<IoStream> {
    let Some(acceptor) = tls_acceptor else {
        return Some(IoStream::Plain(tcp));
    };
    let res = tokio::select! {
        biased;
        _ = shutdown_sig.wait() => return None,
        _ = server_close_rx.wait_for(|&c| c) => return None,
        _ = wait_opt_watch_true(graceful_retire_rx) => return None,
        hs = tokio::time::timeout(tls_timeout, acceptor.accept(tcp)) => hs,
    };
    match res {
        Ok(Ok(tls_stream)) => Some(IoStream::Tls(Box::new(tokio_rustls::TlsStream::Server(
            tls_stream,
        )))),
        Ok(Err(err)) => {
            log::debug!("TcpServer rejected peer during TLS handshake: {err}");
            None
        }
        Err(_) => {
            log::debug!("TcpServer TLS handshake timed out after {tls_timeout:?}");
            None
        }
    }
}

#[cfg(not(feature = "tls"))]
async fn finish_accepted_stream(tcp: TcpStream) -> Option<IoStream> {
    Some(IoStream::Plain(tcp))
}

/// High-performance TCP/TLS server supporting both CAF-style centralized broker
/// mode ([`Self::bind_broker`]) and multi-core per-connection actor spawning
/// ([`Self::bind_per_connection`]).
pub struct TcpServer;

impl TcpServer {
    /// Binds a TCP/TLS listening socket in **CAF-style centralized broker mode**,
    /// delivering all [`TcpServerEvent`]s into `broker`.
    ///
    /// Strictly guarantees that [`TcpServerEvent::NewConnection`] is enqueued
    /// into `broker`'s mailbox **before** that connection's first
    /// [`TcpServerEvent::Data`] can ever be read or emitted.
    pub async fn bind_broker<T, M, F>(
        system: &ActorSystem,
        config: TcpServerConfig,
        broker: T,
        map_event: F,
    ) -> Result<TcpServerHandle, ActorError>
    where
        M: Send + 'static,
        T: OneWayTarget<M>,
        F: Fn(TcpServerEvent) -> M + Send + Sync + 'static,
    {
        if system.is_shutting_down() {
            return Err(ActorError::new(ErrorCode::ActorSystemShutdown));
        }
        config.validate()?;

        #[cfg(feature = "tls")]
        let tls_acceptor = match config.tls {
            Some(ref tls_cfg) => Some(crate::remote::tls::build_tls_acceptor(tls_cfg)?),
            None => None,
        };
        #[cfg(feature = "tls")]
        let tls_timeout = config.tls_handshake_timeout;

        let rt_handle = system.handle();
        let (listener, local_addr) = bind_tcp_listener_socket2(
            &rt_handle,
            config.bind_addr,
            config.backlog,
            config.reuse_address,
        )?;
        let accept_id = allocate_accept_id();
        let active_connections = Arc::new(AtomicUsize::new(0));
        let semaphore = config
            .max_connections
            .map(|limit| Arc::new(Semaphore::new(limit)));
        let closed_fast = Arc::new(AtomicBool::new(false));
        let (close_tx, mut close_rx) = watch::channel(false);
        let conn_params = AcceptedConnParams::from_config(&config.conn);

        let server_inner = Arc::new(TcpServerInner {
            accept_id,
            local_addr,
            active_connections: Arc::clone(&active_connections),
            closed_fast: Arc::clone(&closed_fast),
            close_tx: close_tx.clone(),
        });

        let broker = Arc::new(broker);
        let map_event = Arc::new(map_event);
        let sys_view = system.internal_view();
        let acceptor_stop_fast = Arc::new(AtomicBool::new(false));
        let (acceptor_stop_tx, mut acceptor_stop_rx) = watch::channel(false);
        let acceptor_stop_fast_cb = Arc::clone(&acceptor_stop_fast);
        let acceptor_stop_tx_cb = acceptor_stop_tx.clone();
        let close_tx_on_broker_exit = close_tx.clone();
        let closed_fast_on_broker_exit = Arc::clone(&closed_fast);
        let broker_detach =
            DetachOnDrop::new(broker.downgrade_one_way().attach_on_terminate_revocable(
                move |reason| {
                    // Always stop accepting new connections when the broker exits;
                    // only trigger immediate hard `server_close` on abnormal kills/panics
                    // so graceful `Normal`/`Unreachable`/`UserShutdown` broker exits can
                    // flush already-queued final bytes via `retire_writes_on_local_exit` (`GLM-BUG-21`).
                    acceptor_stop_fast_cb.store(true, Ordering::Release);
                    let _ = acceptor_stop_tx_cb.send_replace(true);
                    if !matches!(
                        reason,
                        crate::error::ExitReason::Normal
                            | crate::error::ExitReason::Unreachable
                            | crate::error::ExitReason::UserShutdown
                    ) {
                        closed_fast_on_broker_exit.store(true, Ordering::Release);
                        let _ = close_tx_on_broker_exit.send_replace(true);
                    }
                },
            ));

        if !system.spawn_io_task(async move {
            let _broker_detach = broker_detach;
            let mut shutdown_sig = sys_view.shutdown_signal();

            let close_reason = loop {
                if shutdown_sig.is_triggered() {
                    break IoCloseReason::SystemShutdown;
                }
                if closed_fast.load(Ordering::Acquire) || acceptor_stop_fast.load(Ordering::Acquire)
                {
                    break IoCloseReason::LocalClosed;
                }

                let accepted = tokio::select! {
                    biased;
                    _ = shutdown_sig.wait() => break IoCloseReason::SystemShutdown,
                    _ = close_rx.wait_for(|&c| c) => break IoCloseReason::LocalClosed,
                    _ = acceptor_stop_rx.wait_for(|&c| c) => break IoCloseReason::LocalClosed,
                    res = listener.accept() => res,
                };

                let (tcp_stream, peer_addr) = match accepted {
                    Ok(pair) => pair,
                    Err(err) => {
                        log::warn!("TcpServer accept error on {local_addr}: {err}");
                        tokio::time::sleep(Duration::from_millis(5)).await;
                        continue;
                    }
                };

                let Some(guard) = ConnectionGuard::acquire(&active_connections, &semaphore) else {
                    // Reject immediately at `max_connections` ceiling; drops socket cleanly (no FD leak!).
                    drop(tcp_stream);
                    continue;
                };

                if let Err(err) = configure_tcp_stream(&tcp_stream, conn_params.tcp_nodelay) {
                    log::debug!("TcpServer failed to configure accepted socket {peer_addr}: {err}");
                    drop(tcp_stream);
                    drop(guard);
                    continue;
                }
                let conn_local_addr = tcp_stream.local_addr().unwrap_or(local_addr);
                let conn_id = allocate_conn_id();

                let sys_conn = sys_view.internal_view();
                let broker_conn = Arc::clone(&broker);
                let map_conn = Arc::clone(&map_event);
                let mut conn_close_rx = close_tx.subscribe();
                let conn_closed_fast = Arc::clone(&closed_fast);
                let mut conn_graceful_retire_rx = acceptor_stop_tx.subscribe();
                let conn_graceful_retire_fast = Arc::clone(&acceptor_stop_fast);
                #[cfg(feature = "tls")]
                let acceptor_conn = tls_acceptor.clone();

                sys_view.spawn_io_task(async move {
                    let guard_arc = Arc::new(guard);
                    #[cfg(feature = "tls")]
                    let mut conn_shutdown = sys_conn.shutdown_signal();

                    #[cfg(feature = "tls")]
                    let Some(io_stream) = finish_accepted_stream(
                        tcp_stream,
                        acceptor_conn,
                        tls_timeout,
                        &mut conn_close_rx,
                        Some(&mut conn_graceful_retire_rx),
                        &mut conn_shutdown,
                    )
                    .await
                    else {
                        return;
                    };

                    #[cfg(not(feature = "tls"))]
                    let Some(io_stream) = finish_accepted_stream(tcp_stream).await else {
                        return;
                    };

                    if conn_closed_fast.load(Ordering::Acquire)
                        || conn_graceful_retire_fast.load(Ordering::Acquire)
                        || sys_conn.is_shutting_down()
                    {
                        return;
                    }

                    let (conn_inner, writer, read_control) = create_tcp_conn_parts(
                        &sys_conn,
                        conn_id,
                        conn_local_addr,
                        peer_addr,
                        conn_params,
                    );

                    // Deliver `NewConnection` strictly BEFORE starting the reader pump!
                    let new_conn_msg = (map_conn)(TcpServerEvent::NewConnection {
                        accept_id,
                        conn_id,
                        local_addr: conn_local_addr,
                        peer_addr,
                        writer,
                        read_control,
                    });
                    let mut conn_sd = sys_conn.shutdown_signal();
                    let delivered = tokio::select! {
                        biased;
                        _ = conn_sd.wait() => false,
                        _ = conn_close_rx.wait_for(|&c| c) => false,
                        _ = wait_opt_watch_true(Some(&mut conn_graceful_retire_rx)) => false,
                        res = anon_mail(new_conn_msg).send_async(&*broker_conn) => res.is_ok(),
                    };
                    if !delivered {
                        conn_inner.close_with_reason(IoCloseReason::LocalClosed);
                        return;
                    }

                    let sink = BrokerTargetSink {
                        broker: broker_conn,
                        map_event: map_conn,
                        _marker: std::marker::PhantomData,
                    };
                    run_tcp_conn_pumps_inline(
                        &sys_conn,
                        conn_inner,
                        io_stream,
                        conn_params.read_buffer_capacity,
                        sink,
                        Some(ServerCloseSignal {
                            closed_fast: conn_closed_fast,
                            rx: conn_close_rx,
                            graceful_retire_fast: Some(conn_graceful_retire_fast),
                            graceful_retire_rx: Some(conn_graceful_retire_rx),
                        }),
                        Some(guard_arc),
                    )
                    .await;
                });
            };

            drop(listener);
            // Only hard-close child connections on explicit `TcpServerHandle::close()`
            // or abnormal broker exit; on `SystemShutdown`, child connections watch
            // `sys.shutdown_signal()` directly and run bounded `drain_tcp_writes_on_shutdown()`
            // (`G17-BUG-05`), while graceful broker exits use `acceptor_stop_fast` (`GLM-BUG-21`).
            if !acceptor_stop_fast.load(Ordering::Acquire)
                && close_reason != IoCloseReason::SystemShutdown
                && !shutdown_sig.is_triggered()
            {
                closed_fast.store(true, Ordering::Release);
                let _ = close_tx.send_replace(true);
            }
            let closed_msg = (map_event)(TcpServerEvent::AcceptorClosed {
                accept_id,
                reason: close_reason.clone(),
            });
            if close_reason == IoCloseReason::SystemShutdown || shutdown_sig.is_triggered() {
                let _ = anon_mail(closed_msg).send(&*broker);
            } else {
                tokio::select! {
                    biased;
                    _ = shutdown_sig.wait() => {}
                    _ = anon_mail(closed_msg).send_async(&*broker) => {}
                }
            }
        }) {
            server_inner.closed_fast.store(true, Ordering::Release);
            let _ = server_inner.close_tx.send_replace(true);
            return Err(ActorError::new(ErrorCode::ActorSystemShutdown));
        }

        Ok(TcpServerHandle {
            inner: server_inner,
        })
    }

    /// Binds a TCP/TLS listening socket in **multi-core per-connection actor mode**.
    ///
    /// For every accepted (and, if configured, TLS-handshaked) connection,
    /// invokes `on_accept(conn_id, peer_addr, writer, read_control)` to spawn or
    /// bind an isolated connection actor `(target, map_event)`.
    pub async fn bind_per_connection<OnAccept, T, M, MapFn>(
        system: &ActorSystem,
        config: TcpServerConfig,
        on_accept: OnAccept,
    ) -> Result<TcpServerHandle, ActorError>
    where
        M: Send + 'static,
        T: OneWayTarget<M>,
        MapFn: FnMut(TcpConnEvent) -> M + Send + 'static,
        OnAccept: Fn(
                ConnId,
                SocketAddr,
                TcpWriterHandle,
                ReadControlHandle,
            ) -> Result<(T, MapFn), ActorError>
            + Send
            + Sync
            + 'static,
    {
        if system.is_shutting_down() {
            return Err(ActorError::new(ErrorCode::ActorSystemShutdown));
        }
        config.validate()?;

        #[cfg(feature = "tls")]
        let tls_acceptor = match config.tls {
            Some(ref tls_cfg) => Some(crate::remote::tls::build_tls_acceptor(tls_cfg)?),
            None => None,
        };
        #[cfg(feature = "tls")]
        let tls_timeout = config.tls_handshake_timeout;

        let rt_handle = system.handle();
        let (listener, local_addr) = bind_tcp_listener_socket2(
            &rt_handle,
            config.bind_addr,
            config.backlog,
            config.reuse_address,
        )?;
        let accept_id = allocate_accept_id();
        let active_connections = Arc::new(AtomicUsize::new(0));
        let semaphore = config
            .max_connections
            .map(|limit| Arc::new(Semaphore::new(limit)));
        let closed_fast = Arc::new(AtomicBool::new(false));
        let (close_tx, mut close_rx) = watch::channel(false);
        let conn_params = AcceptedConnParams::from_config(&config.conn);

        let server_inner = Arc::new(TcpServerInner {
            accept_id,
            local_addr,
            active_connections: Arc::clone(&active_connections),
            closed_fast: Arc::clone(&closed_fast),
            close_tx: close_tx.clone(),
        });

        let on_accept = Arc::new(on_accept);
        let sys_view = system.internal_view();

        if !system.spawn_io_task(async move {
            let mut shutdown_sig = sys_view.shutdown_signal();

            loop {
                if shutdown_sig.is_triggered() || closed_fast.load(Ordering::Acquire) {
                    break;
                }

                let accepted = tokio::select! {
                    biased;
                    _ = shutdown_sig.wait() => break,
                    _ = close_rx.wait_for(|&c| c) => break,
                    res = listener.accept() => res,
                };

                let (tcp_stream, peer_addr) = match accepted {
                    Ok(pair) => pair,
                    Err(err) => {
                        log::warn!("TcpServer accept error on {local_addr}: {err}");
                        tokio::time::sleep(Duration::from_millis(5)).await;
                        continue;
                    }
                };

                let Some(guard) = ConnectionGuard::acquire(&active_connections, &semaphore) else {
                    drop(tcp_stream);
                    continue;
                };

                if let Err(err) = configure_tcp_stream(&tcp_stream, conn_params.tcp_nodelay) {
                    log::debug!("TcpServer failed to configure accepted socket {peer_addr}: {err}");
                    drop(tcp_stream);
                    drop(guard);
                    continue;
                }
                let conn_local_addr = tcp_stream.local_addr().unwrap_or(local_addr);
                let conn_id = allocate_conn_id();

                let sys_conn = sys_view.internal_view();
                let on_accept_conn = Arc::clone(&on_accept);
                #[allow(unused_mut)]
                let mut conn_close_rx = close_tx.subscribe();
                let conn_closed_fast = Arc::clone(&closed_fast);
                #[cfg(feature = "tls")]
                let acceptor_conn = tls_acceptor.clone();

                sys_view.spawn_io_task(async move {
                    let guard_arc = Arc::new(guard);
                    #[cfg(feature = "tls")]
                    let mut conn_shutdown = sys_conn.shutdown_signal();

                    #[cfg(feature = "tls")]
                    let Some(io_stream) = finish_accepted_stream(
                        tcp_stream,
                        acceptor_conn,
                        tls_timeout,
                        &mut conn_close_rx,
                        None,
                        &mut conn_shutdown,
                    )
                    .await
                    else {
                        return;
                    };

                    #[cfg(not(feature = "tls"))]
                    let Some(io_stream) = finish_accepted_stream(tcp_stream).await else {
                        return;
                    };

                    if conn_closed_fast.load(Ordering::Acquire) || sys_conn.is_shutting_down() {
                        return;
                    }

                    let (conn_inner, writer, read_control) = create_tcp_conn_parts(
                        &sys_conn,
                        conn_id,
                        conn_local_addr,
                        peer_addr,
                        conn_params,
                    );

                    let (target, map_event) =
                        match (on_accept_conn)(conn_id, peer_addr, writer, read_control) {
                            Ok(pair) => pair,
                            Err(err) => {
                                log::debug!(
                                    "TcpServer on_accept rejected connection {conn_id} ({peer_addr}): {err}"
                                );
                                conn_inner.close_with_reason(IoCloseReason::LocalClosed);
                                return;
                            }
                        };

                    let sink = DirectTargetSink {
                        target,
                        map_event,
                        _marker: std::marker::PhantomData,
                    };
                    run_tcp_conn_pumps_inline(
                        &sys_conn,
                        conn_inner,
                        io_stream,
                        conn_params.read_buffer_capacity,
                        sink,
                        Some(ServerCloseSignal {
                            closed_fast: conn_closed_fast,
                            rx: conn_close_rx,
                            graceful_retire_fast: None,
                            graceful_retire_rx: None,
                        }),
                        Some(guard_arc),
                    )
                    .await;
                });
            }

            drop(listener);
            // Do NOT hard-close accepted connections when exiting on `SystemShutdown`;
            // each child connection task directly observes `sys.shutdown_signal()` and
            // drains queued outbound writes within `IO_SHUTDOWN_DRAIN_GRACE` (`G17-BUG-05`).
            if !shutdown_sig.is_triggered() {
                closed_fast.store(true, Ordering::Release);
                let _ = close_tx.send_replace(true);
            }
        }) {
            server_inner.closed_fast.store(true, Ordering::Release);
            let _ = server_inner.close_tx.send_replace(true);
            return Err(ActorError::new(ErrorCode::ActorSystemShutdown));
        }

        Ok(TcpServerHandle {
            inner: server_inner,
        })
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;

    use bytes::{Bytes, BytesMut};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;
    use tokio::sync::Notify;

    use crate::actor::{Actor, Context, HandlerDispatch};
    use crate::config::ActorSystemConfig;
    use crate::error::SendError;
    use crate::id::{CodecId, ProtocolId, ProtocolVersion};
    use crate::io::{
        IoCloseReason, LengthEndian, ReadPolicy, TcpClient, TcpConnConfig, TcpConnEvent,
        extract_frame,
    };
    use crate::protocol::{OneWayMessage, Payload, Protocol, stable_protocol_id};
    use crate::request::promise::RawReplyRoute;
    use crate::runtime::ActorSystem;

    #[derive(Clone, Debug)]
    struct IoMsg(TcpConnEvent);

    #[derive(Clone, Debug)]
    enum IoTestProto {
        Io(IoMsg),
    }

    impl Protocol for IoTestProto {
        const WIRE_NAME: &'static str = "raf.test.s50.io_tcp";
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
                Payload::Shared(a) => (*a).clone(),
            }
        }
    }

    impl OneWayMessage<IoTestProto> for IoMsg {
        fn into_protocol(self) -> IoTestProto {
            IoTestProto::Io(self)
        }
    }

    struct CollectorActor {
        events: Arc<std::sync::Mutex<Vec<TcpConnEvent>>>,
        notify: Arc<Notify>,
        slow_delay: Option<Duration>,
        dynamic_read: Option<crate::io::ReadControlHandle>,
        expecting_header: bool,
    }

    impl Actor for CollectorActor {
        type Protocol = IoTestProto;
    }

    impl HandlerDispatch for CollectorActor {
        const IS_SYNC: bool = false;
        const MODE: crate::actor::DispatchMode = crate::actor::DispatchMode::AllAsync;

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
            _reply_route: Option<RawReplyRoute>,
        ) {
            if let Some(delay) = self.slow_delay {
                tokio::time::sleep(delay).await;
            }
            let IoTestProto::Io(IoMsg(ev)) = match payload {
                Payload::Owned(v) => v,
                Payload::Shared(a) => (*a).clone(),
            };
            if let Some(ref rc) = self.dynamic_read
                && let TcpConnEvent::Data { ref data, .. } = ev
            {
                if self.expecting_header && data.len() == 4 {
                    let body_len =
                        u32::from_be_bytes([data[0], data[1], data[2], data[3]]) as usize;
                    self.expecting_header = false;
                    rc.configure_read(ReadPolicy::Exactly(body_len));
                    rc.trigger_n(1);
                } else {
                    self.expecting_header = true;
                    rc.configure_read(ReadPolicy::Exactly(4));
                    rc.trigger_n(1);
                }
            }
            self.events.lock().unwrap().push(ev);
            self.notify.notify_waiters();
        }
    }

    #[test]
    fn s50_extract_frame_covers_all_read_policies_and_frame_too_large() {
        // 1. AtMost
        let mut buf = BytesMut::from(&b"abcdef"[..]);
        assert_eq!(
            extract_frame(&mut buf, ReadPolicy::AtMost(4)),
            Ok(Some(Bytes::from_static(b"abcd")))
        );
        assert_eq!(
            extract_frame(&mut buf, ReadPolicy::AtMost(4)),
            Ok(Some(Bytes::from_static(b"ef")))
        );
        assert_eq!(extract_frame(&mut buf, ReadPolicy::AtMost(4)), Ok(None));

        // 2. Exactly
        let mut buf = BytesMut::from(&b"123"[..]);
        assert_eq!(extract_frame(&mut buf, ReadPolicy::Exactly(4)), Ok(None));
        buf.extend_from_slice(b"456");
        assert_eq!(
            extract_frame(&mut buf, ReadPolicy::Exactly(4)),
            Ok(Some(Bytes::from_static(b"1234")))
        );
        assert_eq!(buf.as_ref(), b"56");

        // 3. AtLeast
        let mut buf = BytesMut::from(&b"hi"[..]);
        assert_eq!(extract_frame(&mut buf, ReadPolicy::AtLeast(3)), Ok(None));
        buf.extend_from_slice(b" there");
        assert_eq!(
            extract_frame(&mut buf, ReadPolicy::AtLeast(3)),
            Ok(Some(Bytes::from_static(b"hi there")))
        );

        // 4. LengthPrefixed (u16 LE, u32 BE, u64 LE, include_header true/false)
        let mut buf = BytesMut::new();
        buf.extend_from_slice(&5u16.to_le_bytes());
        buf.extend_from_slice(b"hello");
        buf.extend_from_slice(&3u16.to_le_bytes());
        buf.extend_from_slice(b"raf");
        let pol_u16 = ReadPolicy::LengthPrefixed {
            header_bytes: 2,
            max_frame_len: 16,
            endian: LengthEndian::Little,
            include_header: false,
        };
        assert_eq!(
            extract_frame(&mut buf, pol_u16),
            Ok(Some(Bytes::from_static(b"hello")))
        );
        assert_eq!(
            extract_frame(&mut buf, pol_u16),
            Ok(Some(Bytes::from_static(b"raf")))
        );

        let mut buf = BytesMut::new();
        buf.extend_from_slice(&4u32.to_be_bytes());
        buf.extend_from_slice(b"ABCD");
        let pol_inc = ReadPolicy::LengthPrefixed {
            header_bytes: 4,
            max_frame_len: 16,
            endian: LengthEndian::Big,
            include_header: true,
        };
        assert_eq!(
            extract_frame(&mut buf, pol_inc),
            Ok(Some(Bytes::from_static(b"\x00\x00\x00\x04ABCD")))
        );

        // 5. FrameTooLarge rejected BEFORE buffering body
        let mut hostile = BytesMut::from(&u32::MAX.to_be_bytes()[..]);
        let err = extract_frame(&mut hostile, pol_inc).unwrap_err();
        assert_eq!(
            err,
            IoCloseReason::FrameTooLarge {
                declared: u32::MAX as usize,
                max: 16,
            }
        );
    }

    #[tokio::test]
    async fn s50_tcp_client_length_prefixed_sticky_partial_frame_too_large_and_half_close() {
        let sys = ActorSystem::new(ActorSystemConfig::default()).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let server_task = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            // Send 2 frames: first split byte-by-byte, second coalesced immediately,
            // then wait for client half-close FIN and send a 3rd final reply before EOF!
            let mut f1 = Vec::new();
            f1.extend_from_slice(&5u32.to_be_bytes());
            f1.extend_from_slice(b"hello");
            for b in f1 {
                sock.write_all(&[b]).await.unwrap();
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
            let mut f2 = Vec::new();
            f2.extend_from_slice(&5u32.to_be_bytes());
            f2.extend_from_slice(b"world");
            sock.write_all(&f2).await.unwrap();

            // Read client payload until client calls `shutdown_write()` (FIN).
            let mut client_data = Vec::new();
            sock.read_to_end(&mut client_data).await.unwrap();
            assert_eq!(client_data, b"ping-from-client");

            // After observing client FIN, send final framed reply and close cleanly.
            let mut f3 = Vec::new();
            f3.extend_from_slice(&4u32.to_be_bytes());
            f3.extend_from_slice(b"done");
            sock.write_all(&f3).await.unwrap();
            sock.shutdown().await.unwrap();
        });

        let events = Arc::new(std::sync::Mutex::new(Vec::new()));
        let notify = Arc::new(Notify::new());
        let actor = sys
            .spawn_ready(CollectorActor {
                events: Arc::clone(&events),
                notify: Arc::clone(&notify),
                slow_delay: None,
                dynamic_read: None,
                expecting_header: false,
            })
            .await
            .unwrap();

        let cfg = TcpConnConfig {
            read_policy: ReadPolicy::LengthPrefixed {
                header_bytes: 4,
                max_frame_len: 1024,
                endian: LengthEndian::Big,
                include_header: false,
            },
            ack_writes: true,
            ..TcpConnConfig::default()
        };

        let conn = TcpClient::connect_host(&sys, "localhost", addr.port(), cfg, actor, IoMsg)
            .await
            .unwrap();

        conn.writer()
            .write_async(Bytes::from_static(b"ping-from-client"))
            .await
            .unwrap();
        conn.writer().flush().unwrap();
        conn.writer().shutdown_write();
        assert_eq!(
            conn.writer().try_write(Bytes::from_static(b"after-fin")),
            Err(SendError::ProxyUnreachable)
        );

        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        loop {
            {
                let guard = events.lock().unwrap();
                if guard
                    .iter()
                    .any(|e| matches!(e, TcpConnEvent::Closed { .. }))
                {
                    break;
                }
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "timed out waiting for Closed event"
            );
            let _ = tokio::time::timeout(Duration::from_millis(50), notify.notified()).await;
        }

        server_task.await.unwrap();
        {
            let guard = events.lock().unwrap();
            let payloads: Vec<Bytes> = guard
                .iter()
                .filter_map(|e| match e {
                    TcpConnEvent::Data { data, .. } => Some(data.clone()),
                    _ => None,
                })
                .collect();
            assert_eq!(
                payloads,
                vec![
                    Bytes::from_static(b"hello"),
                    Bytes::from_static(b"world"),
                    Bytes::from_static(b"done"),
                ]
            );
            assert!(
                guard
                    .iter()
                    .any(|e| matches!(e, TcpConnEvent::WriteAck { written: 16, .. }))
            );
            assert!(guard.iter().any(|e| matches!(
                e,
                TcpConnEvent::Closed {
                    reason: IoCloseReason::Eof,
                    ..
                }
            )));
        }

        // Now verify FrameTooLarge disconnect on an oversized header!
        let listener2 = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr2 = listener2.local_addr().unwrap();
        let srv2 = tokio::spawn(async move {
            let (mut sock, _) = listener2.accept().await.unwrap();
            sock.write_all(&9999u32.to_be_bytes()).await.unwrap();
            tokio::time::sleep(Duration::from_millis(100)).await;
        });

        let events2 = Arc::new(std::sync::Mutex::new(Vec::new()));
        let notify2 = Arc::new(Notify::new());
        let actor2 = sys
            .spawn_ready(CollectorActor {
                events: Arc::clone(&events2),
                notify: Arc::clone(&notify2),
                slow_delay: None,
                dynamic_read: None,
                expecting_header: false,
            })
            .await
            .unwrap();
        let cfg2 = TcpConnConfig {
            read_policy: ReadPolicy::LengthPrefixed {
                header_bytes: 4,
                max_frame_len: 64,
                endian: LengthEndian::Big,
                include_header: false,
            },
            ..TcpConnConfig::default()
        };
        let _conn2 = TcpClient::connect(&sys, addr2, cfg2, actor2, IoMsg)
            .await
            .unwrap();
        let deadline2 = tokio::time::Instant::now() + Duration::from_secs(5);
        loop {
            if events2
                .lock()
                .unwrap()
                .iter()
                .any(|e| matches!(e, TcpConnEvent::Closed { .. }))
            {
                break;
            }
            assert!(tokio::time::Instant::now() < deadline2);
            let _ = tokio::time::timeout(Duration::from_millis(50), notify2.notified()).await;
        }
        srv2.await.unwrap();
        assert!(events2.lock().unwrap().iter().any(|e| matches!(
            e,
            TcpConnEvent::Closed {
                reason: IoCloseReason::FrameTooLarge {
                    declared: 9999,
                    max: 64
                },
                ..
            }
        )));

        sys.shutdown().await.unwrap();
    }

    #[tokio::test]
    async fn s50_read_control_start_halted_trigger_n_passivated_and_bounded_backpressure() {
        let sys = ActorSystem::new(ActorSystemConfig::default()).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let srv = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            // Write 6 fixed 4-byte frames immediately.
            for i in 0..6u32 {
                sock.write_all(&i.to_be_bytes()).await.unwrap();
            }
            tokio::time::sleep(Duration::from_secs(5)).await;
        });

        let events = Arc::new(std::sync::Mutex::new(Vec::new()));
        let notify = Arc::new(Notify::new());
        // Bounded mailbox of capacity 2 + small handler delay exercises `.send_async()` backpressure!
        let actor = sys
            .spawner()
            .mailbox_capacity(2)
            .spawn_ready(CollectorActor {
                events: Arc::clone(&events),
                notify: Arc::clone(&notify),
                slow_delay: Some(Duration::from_millis(5)),
                dynamic_read: None,
                expecting_header: false,
            })
            .await
            .unwrap();

        let cfg = TcpConnConfig {
            read_policy: ReadPolicy::Exactly(4),
            start_halted: true,
            ..TcpConnConfig::default()
        };
        let conn = TcpClient::connect(&sys, addr, cfg, actor, IoMsg)
            .await
            .unwrap();
        assert!(conn.read_control().is_halted());

        // While halted, zero Data events should arrive!
        tokio::time::sleep(Duration::from_millis(40)).await;
        assert!(events.lock().unwrap().is_empty());

        // Grant exact budget of 2 events -> expect strictly 2 Data + 1 Passivated!
        conn.read_control().trigger_n(2);
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        loop {
            if events
                .lock()
                .unwrap()
                .iter()
                .any(|e| matches!(e, TcpConnEvent::Passivated { .. }))
            {
                break;
            }
            assert!(tokio::time::Instant::now() < deadline);
            let _ = tokio::time::timeout(Duration::from_millis(30), notify.notified()).await;
        }
        tokio::time::sleep(Duration::from_millis(30)).await;
        assert!(conn.read_control().is_halted());
        let data_count = events
            .lock()
            .unwrap()
            .iter()
            .filter(|e| matches!(e, TcpConnEvent::Data { .. }))
            .count();
        assert_eq!(data_count, 2);

        // Resume continuously (`trigger()`) -> remaining 4 frames arrive in exact order under backpressure.
        conn.read_control().trigger();
        let deadline2 = tokio::time::Instant::now() + Duration::from_secs(5);
        loop {
            let count = events
                .lock()
                .unwrap()
                .iter()
                .filter(|e| matches!(e, TcpConnEvent::Data { .. }))
                .count();
            if count == 6 {
                break;
            }
            assert!(tokio::time::Instant::now() < deadline2);
            let _ = tokio::time::timeout(Duration::from_millis(30), notify.notified()).await;
        }

        let vals: Vec<u32> = events
            .lock()
            .unwrap()
            .iter()
            .filter_map(|e| match e {
                TcpConnEvent::Data { data, .. } => {
                    Some(u32::from_be_bytes([data[0], data[1], data[2], data[3]]))
                }
                _ => None,
            })
            .collect();
        assert_eq!(vals, vec![0, 1, 2, 3, 4, 5]);

        // System shutdown must close connection cleanly with zero hang!
        sys.shutdown().await.unwrap();
        assert!(conn.writer().is_closed());
        srv.abort();
    }

    #[tokio::test]
    async fn s50_dynamic_configure_read_header_then_body_and_actor_quit_auto_closes() {
        let sys = ActorSystem::new(ActorSystemConfig::default()).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let srv = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            // Send two framed payloads coalesced into a SINGLE write:
            // [len=5]["hello"][len=3]["raf"]
            let mut combined = Vec::new();
            combined.extend_from_slice(&5u32.to_be_bytes());
            combined.extend_from_slice(b"hello");
            combined.extend_from_slice(&3u32.to_be_bytes());
            combined.extend_from_slice(b"raf");
            sock.write_all(&combined).await.unwrap();
            // Keep socket open until client actor quits and auto-closes it -> observe EOF!
            let mut drain = [0u8; 16];
            let n = tokio::time::timeout(Duration::from_secs(5), sock.read(&mut drain))
                .await
                .expect("server must observe EOF once target actor stops")
                .unwrap();
            assert_eq!(n, 0);
        });

        let events = Arc::new(std::sync::Mutex::new(Vec::new()));
        let notify = Arc::new(Notify::new());
        let rc_slot: Arc<std::sync::Mutex<Option<crate::io::ReadControlHandle>>> =
            Arc::new(std::sync::Mutex::new(None));

        // Start halted with `Exactly(4)` so we can pass `read_control` to the actor
        // via a simple wrapper or verify dynamic switching via a 2nd step.
        let actor = sys
            .spawn_ready(CollectorActor {
                events: Arc::clone(&events),
                notify: Arc::clone(&notify),
                slow_delay: None,
                dynamic_read: None,
                expecting_header: false,
            })
            .await
            .unwrap();
        let cfg = TcpConnConfig {
            read_policy: ReadPolicy::Exactly(4),
            start_halted: true,
            ..TcpConnConfig::default()
        };
        let conn = TcpClient::connect(&sys, addr, cfg, actor.clone(), IoMsg)
            .await
            .unwrap();
        *rc_slot.lock().unwrap() = Some(conn.read_control().clone());

        // Step 1: read 4-byte header (5)
        conn.read_control().trigger_n(1);
        let wait_data_len = |target_count: usize| {
            let events = Arc::clone(&events);
            let notify = Arc::clone(&notify);
            async move {
                let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
                loop {
                    let count = events
                        .lock()
                        .unwrap()
                        .iter()
                        .filter(|e| matches!(e, TcpConnEvent::Data { .. }))
                        .count();
                    if count >= target_count {
                        return;
                    }
                    assert!(tokio::time::Instant::now() < deadline);
                    let _ =
                        tokio::time::timeout(Duration::from_millis(30), notify.notified()).await;
                }
            }
        };

        wait_data_len(1).await;
        // Dynamically switch to Exactly(5) while remaining bytes are ALREADY buffered!
        conn.read_control().configure_read(ReadPolicy::Exactly(5));
        conn.read_control().trigger_n(1);
        wait_data_len(2).await;

        // Dynamically switch back to Exactly(4), then Exactly(3)!
        conn.read_control().configure_read(ReadPolicy::Exactly(4));
        conn.read_control().trigger_n(1);
        wait_data_len(3).await;

        conn.read_control().configure_read(ReadPolicy::Exactly(3));
        conn.read_control().trigger_n(1);
        wait_data_len(4).await;

        let chunks: Vec<Bytes> = events
            .lock()
            .unwrap()
            .iter()
            .filter_map(|e| match e {
                TcpConnEvent::Data { data, .. } => Some(data.clone()),
                _ => None,
            })
            .collect();
        assert_eq!(chunks[0].as_ref(), &5u32.to_be_bytes());
        assert_eq!(chunks[1].as_ref(), b"hello");
        assert_eq!(chunks[2].as_ref(), &3u32.to_be_bytes());
        assert_eq!(chunks[3].as_ref(), b"raf");

        // Kill target actor while socket is idle & halted -> connection must auto-close and send EOF to server!
        actor.kill();
        srv.await.unwrap();
        assert!(conn.writer().is_closed());
        sys.shutdown().await.unwrap();
    }

    #[tokio::test]
    async fn s50_writer_bounded_queue_backpressure_and_timeout() {
        let sys = ActorSystem::new(ActorSystemConfig::default()).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let peer_ready = Arc::new(Notify::new());
        let peer_ready_srv = Arc::clone(&peer_ready);
        let received_bytes = Arc::new(AtomicUsize::new(0));
        let received_srv = Arc::clone(&received_bytes);

        let srv = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            // Pause reading briefly so client's tiny write queue fills if flooded,
            // then drain all data once signaled.
            peer_ready_srv.notified().await;
            let mut buf = [0u8; 4096];
            loop {
                match sock.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        received_srv.fetch_add(n, Ordering::Relaxed);
                    }
                }
            }
        });

        let events = Arc::new(std::sync::Mutex::new(Vec::new()));
        let notify = Arc::new(Notify::new());
        let actor = sys
            .spawn_ready(CollectorActor {
                events: Arc::clone(&events),
                notify: Arc::clone(&notify),
                slow_delay: None,
                dynamic_read: None,
                expecting_header: false,
            })
            .await
            .unwrap();

        let cfg = TcpConnConfig {
            max_write_queue_frames: 2,
            max_write_queue_bytes: 128,
            ..TcpConnConfig::default()
        };
        let conn = TcpClient::connect(&sys, addr, cfg, actor, IoMsg)
            .await
            .unwrap();

        // Single chunk > max_write_queue_bytes immediately returns WriteQueueFull!
        assert_eq!(
            conn.writer().try_write(Bytes::from(vec![0u8; 256])),
            Err(SendError::WriteQueueFull)
        );
        assert_eq!(
            conn.writer()
                .write_timeout(Bytes::from(vec![0u8; 256]), Duration::from_millis(20))
                .await,
            Err(SendError::WriteQueueFull)
        );

        peer_ready.notify_one();
        for _ in 0..16 {
            conn.writer()
                .write_timeout(Bytes::from(vec![7u8; 64]), Duration::from_secs(2))
                .await
                .unwrap();
        }
        conn.writer().shutdown_write();
        srv.await.unwrap();
        assert_eq!(received_bytes.load(Ordering::Relaxed), 16 * 64);

        sys.shutdown().await.unwrap();
    }

    #[cfg(feature = "tls")]
    #[tokio::test]
    async fn s50_tcp_client_verified_tls_dns_sni_roundtrip() {
        use crate::config::{TlsCaBundle, TlsClientConfig, TlsIdentity, TlsServerConfig};

        let ca_params = rcgen::CertificateParams::new(vec!["raf-io-ca".to_owned()]).unwrap();
        let mut ca_params = ca_params;
        ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        let ca_key = rcgen::KeyPair::generate().unwrap();
        let ca_cert = ca_params.self_signed(&ca_key).unwrap();

        let srv_params = rcgen::CertificateParams::new(vec!["localhost".to_owned()]).unwrap();
        let srv_key = rcgen::KeyPair::generate().unwrap();
        let srv_cert = srv_params.signed_by(&srv_key, &ca_cert, &ca_key).unwrap();

        let srv_tls = TlsServerConfig::new(
            TlsIdentity::from_pem(
                srv_cert.pem().as_bytes(),
                srv_key.serialize_pem().as_bytes(),
            )
            .unwrap(),
        )
        .with_alpn_protocols(vec![]);
        let acceptor = crate::remote::tls::build_tls_acceptor(&srv_tls).unwrap();

        let cli_tls =
            TlsClientConfig::new(TlsCaBundle::from_pem(ca_cert.pem().as_bytes()).unwrap())
                .with_alpn_protocols(vec![]);

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let srv_task = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let mut tls = acceptor.accept(tcp).await.unwrap();
            let mut buf = [0u8; 11];
            tls.read_exact(&mut buf).await.unwrap();
            assert_eq!(&buf, b"hello-tls!!");
            tls.write_all(b"world-tls!!").await.unwrap();
            tls.shutdown().await.unwrap();
        });

        let sys = ActorSystem::new(ActorSystemConfig::default()).unwrap();
        let events = Arc::new(std::sync::Mutex::new(Vec::new()));
        let notify = Arc::new(Notify::new());
        let actor = sys
            .spawn_ready(CollectorActor {
                events: Arc::clone(&events),
                notify: Arc::clone(&notify),
                slow_delay: None,
                dynamic_read: None,
                expecting_header: false,
            })
            .await
            .unwrap();

        let cfg = TcpConnConfig {
            read_policy: ReadPolicy::Exactly(11),
            tls: Some(cli_tls),
            ..TcpConnConfig::default()
        };
        let conn = TcpClient::connect_host(&sys, "localhost", addr.port(), cfg, actor, IoMsg)
            .await
            .unwrap();
        conn.writer()
            .write_async(Bytes::from_static(b"hello-tls!!"))
            .await
            .unwrap();

        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        loop {
            if events
                .lock()
                .unwrap()
                .iter()
                .any(|e| matches!(e, TcpConnEvent::Data { .. }))
            {
                break;
            }
            assert!(tokio::time::Instant::now() < deadline);
            let _ = tokio::time::timeout(Duration::from_millis(50), notify.notified()).await;
        }
        srv_task.await.unwrap();
        assert!(events.lock().unwrap().iter().any(|e| matches!(
            e,
            TcpConnEvent::Data { data, .. } if data.as_ref() == b"world-tls!!"
        )));

        sys.shutdown().await.unwrap();
    }

    #[tokio::test]
    async fn r04_tcp_ack_queue_preserves_monotonic_order_explicit_flush_and_zero_idle_alloc() {
        use super::{AcceptedConnParams, allocate_conn_id, create_tcp_conn_parts};
        use std::net::SocketAddr;

        let sys = ActorSystem::new(Default::default()).unwrap();
        let addr: SocketAddr = "127.0.0.1:9000".parse().unwrap();

        // 1. Idle connection with huge valid `max_write_queue_frames` allocates 0 ack bytes (`R13`).
        let (idle_conn, _w_idle, _rc_idle) = create_tcp_conn_parts(
            &sys,
            allocate_conn_id(),
            addr,
            addr,
            AcceptedConnParams::from_config(&TcpConnConfig {
                ack_writes: true,
                max_write_queue_frames: 1_000_000,
                ..Default::default()
            }),
        );
        assert_eq!(
            idle_conn.ack_queue.lock().unwrap().entries.capacity(),
            0,
            "R13: idle TcpAckQueue must not preallocate slots"
        );

        // 2. Exact `R04` ordering repro: fill 64 entries, overflow `(1, 1)`, pop 1,
        //    push `(1, 0)` -> tail must end monotonically at `(1, 0)` with 100% byte conservation!
        let (s, _writer, _rc) = create_tcp_conn_parts(
            &sys,
            allocate_conn_id(),
            addr,
            addr,
            AcceptedConnParams::from_config(&TcpConnConfig {
                ack_writes: true,
                max_write_queue_frames: 64,
                ..Default::default()
            }),
        );
        for i in (1..=65).rev() {
            s.push_write_ack(1, i);
        }
        assert!(
            s.ack_queue.lock().unwrap().coalesced_count >= 1,
            "R04 test must genuinely exercise overflow coalescing"
        );
        assert_eq!(s.pop_write_ack(), Some((1, 65)));
        s.push_write_ack(1, 0);
        let drained: Vec<(u64, u64)> = std::iter::from_fn(|| s.pop_write_ack()).collect();
        let total_written: u64 = 1 + drained.iter().map(|(w, _)| *w).sum::<u64>();
        assert_eq!(
            total_written, 66,
            "R04: total written bytes must be conserved"
        );
        assert_eq!(
            drained.last(),
            Some(&(1, 0)),
            "R04: final snapshot must be (1, 0), tail={:?}",
            &drained[drained.len().saturating_sub(3)..]
        );
        for win in drained.windows(2) {
            assert!(
                win[0].1 >= win[1].1,
                "R04: remaining bytes must stay monotonic non-increasing across overflow: {win:?}"
            );
        }

        // 3. Explicit 0-byte flush boundary `(0, rem)` after saturated data writes stays
        //    distinct and ordered after the coalesced data entries.
        for i in (1..=70).rev() {
            s.push_write_ack(2, i * 2);
        }
        s.push_write_ack(0, 0); // explicit flush!
        let drained_flush: Vec<(u64, u64)> = std::iter::from_fn(|| s.pop_write_ack()).collect();
        assert_eq!(
            drained_flush.iter().map(|(w, _)| *w).sum::<u64>(),
            140,
            "R04: flush boundary must preserve 100% of written bytes"
        );
        assert_eq!(
            drained_flush.last(),
            Some(&(0, 0)),
            "R04: explicit 0-byte flush ack must remain distinct and last"
        );

        sys.shutdown().await.unwrap();
    }

    #[tokio::test]
    async fn bug01_tcp_graceful_close_flushes_in_flight_tail_packet_under_enqueue_race() {
        use std::sync::mpsc;
        use tokio::io::AsyncReadExt;

        // Exercise BOTH graceful close paths on real TCP loopback:
        // (1) half-close `shutdown_write()` (`run_tcp_writer_loop` exit), and
        // (2) `ActorSystem::shutdown()` (`drain_tcp_writes_on_shutdown`).
        for use_system_shutdown in [false, true] {
            let sys = ActorSystem::new(Default::default()).unwrap();
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let server_addr = listener.local_addr().unwrap();

            let peer_task = tokio::spawn(async move {
                let (mut stream, _) = listener.accept().await.unwrap();
                let mut buf = Vec::new();
                stream.read_to_end(&mut buf).await.unwrap();
                buf
            });

            let events = Arc::new(std::sync::Mutex::new(Vec::new()));
            let notify = Arc::new(Notify::new());
            let sink = sys
                .spawn_ready(CollectorActor {
                    events,
                    notify,
                    slow_delay: None,
                    dynamic_read: None,
                    expecting_header: false,
                })
                .await
                .unwrap();
            let handle = TcpClient::connect(
                &sys,
                server_addr,
                TcpConnConfig::default(),
                sink.recipient::<IoMsg>(),
                IoMsg,
            )
            .await
            .unwrap();

            let payload = Bytes::from_static(b"bug01-tcp-tail-payload");
            let (entered_tx, entered_rx) = mpsc::channel();
            let (release_tx, release_rx) = mpsc::channel();
            let inner_prod = Arc::clone(&handle.writer.inner);
            let payload_prod = payload.clone();
            let prod = std::thread::spawn(move || {
                inner_prod
                    .write_queue
                    .try_push_or_return_with_before_push_hook(
                        payload_prod.clone(),
                        payload_prod.len(),
                        || {
                            entered_tx.send(()).unwrap();
                            release_rx.recv().unwrap();
                        },
                    )
                    .unwrap();
            });

            // Deterministic synchronization: wait until the producer holds
            // `IoEnqueueGuard` while the queue is still empty.
            entered_rx.recv().unwrap();
            assert!(handle.writer.inner.write_queue.has_active_enqueuers());
            assert!(handle.writer.inner.write_queue.is_empty());

            // Initiate graceful close while the producer is paused mid-enqueue.
            let shutdown_task = if use_system_shutdown {
                let sys_sd = sys.clone();
                Some(tokio::spawn(async move {
                    sys_sd.shutdown().await.unwrap();
                }))
            } else {
                handle.writer.shutdown_write();
                None
            };

            // Deterministically confirm the TCP writer retired writes, observed
            // an empty queue + active enqueuer, did NOT exit early, and armed sleep.
            let dl = tokio::time::Instant::now() + Duration::from_secs(3);
            while !(handle.writer.inner.write_queue.is_writes_retired()
                && handle.writer.inner.write_queue.is_writer_sleeping())
            {
                assert!(
                    tokio::time::Instant::now() < dl,
                    "BUG-01 TCP (sys_shutdown={use_system_shutdown}): writer exited prematurely or failed to arm sleep while enqueuer was active"
                );
                assert!(
                    !handle.writer.inner.write_queue.is_closed(),
                    "BUG-01 TCP (sys_shutdown={use_system_shutdown}): writer closed queue before active enqueuer finished"
                );
                tokio::task::yield_now().await;
            }

            // Release producer: pushes tail bytes and drops `IoEnqueueGuard` -> wakes writer.
            release_tx.send(()).unwrap();
            prod.join().unwrap();

            let received = tokio::time::timeout(Duration::from_secs(5), peer_task)
                .await
                .expect("peer read timed out")
                .unwrap();
            assert_eq!(
                received.as_slice(),
                payload.as_ref(),
                "BUG-01 TCP (sys_shutdown={use_system_shutdown}): peer must receive the tail packet"
            );

            if let Some(t) = shutdown_task {
                t.await.unwrap();
            } else {
                drop(handle);
                sys.shutdown().await.unwrap();
            }
        }
    }

    #[tokio::test]
    async fn bug06_tcp_drain_respects_deadline_without_spinning_on_reserved_mpmc_slot() {
        use super::{
            AcceptedConnParams, allocate_conn_id, create_tcp_conn_parts,
            drain_tcp_writes_on_shutdown,
        };
        use std::sync::mpsc;
        use tokio::io::AsyncReadExt;

        // 1. Deadline enforcement with zero busy-spin while a producer is
        //    preempted strictly after `BoundedMpmcRing` `tail` CAS and before `sequence.store`.
        {
            let sys = ActorSystem::new(Default::default()).unwrap();
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let server_addr = listener.local_addr().unwrap();
            let accept_task = tokio::spawn(async move { listener.accept().await.unwrap() });
            let client_stream = tokio::net::TcpStream::connect(server_addr).await.unwrap();
            let (_server_stream, _) = accept_task.await.unwrap();
            let (_read_half, write_half) = client_stream.into_split();

            let (inner, _writer, _rc) = create_tcp_conn_parts(
                &sys,
                allocate_conn_id(),
                server_addr,
                server_addr,
                AcceptedConnParams::from_config(&TcpConnConfig::default()),
            );

            let (entered_tx, entered_rx) = mpsc::channel();
            let (release_tx, release_rx) = mpsc::channel();
            let inner_prod = Arc::clone(&inner);
            let prod = std::thread::spawn(move || {
                let payload = Bytes::from_static(b"bug06-tcp-stalled");
                let _ = inner_prod
                    .write_queue
                    .try_push_or_return_with_after_ring_reserve_hook(
                        payload.clone(),
                        payload.len(),
                        move || {
                            entered_tx.send(()).unwrap();
                            let _ = release_rx.recv();
                        },
                    );
            });

            entered_rx.recv().unwrap();
            assert!(!inner.write_queue.is_empty());
            assert!(!inner.write_queue.has_ready_item());

            let inner_drain = Arc::clone(&inner);
            let start = tokio::time::Instant::now();
            let drain_task = tokio::spawn(async move {
                let mut write_half = super::IoWriteHalf::Plain(write_half);
                let mut batch = Vec::new();
                let mut coalesce_buf = Vec::new();
                let mut server_close_wait = std::pin::pin!(std::future::pending::<()>());
                let mut close_notified = std::pin::pin!(inner_drain.close_wake.notified());
                close_notified.as_mut().enable();
                let deadline = tokio::time::Instant::now() + Duration::from_millis(200);
                drain_tcp_writes_on_shutdown(
                    &inner_drain,
                    &mut write_half,
                    &mut batch,
                    &mut coalesce_buf,
                    deadline,
                    &mut server_close_wait,
                    &mut close_notified,
                )
                .await;
            });

            // Deterministically verify `drain_tcp_writes_on_shutdown` entered async
            // sleep instead of busy-spinning on `!is_empty()`.
            let dl_sleep = tokio::time::Instant::now() + Duration::from_secs(1);
            while !inner.write_queue.is_writer_sleeping() {
                assert!(
                    tokio::time::Instant::now() < dl_sleep,
                    "BUG-06 TCP: drain loop must sleep rather than busy-spin on reserved slot"
                );
                tokio::task::yield_now().await;
            }

            // Drain MUST exit promptly at the 200ms deadline even while the
            // producer remains blocked after `tail` CAS.
            tokio::time::timeout(Duration::from_millis(800), drain_task)
                .await
                .expect("BUG-06 TCP: drain_tcp_writes_on_shutdown exceeded deadline")
                .unwrap();
            let elapsed = start.elapsed();
            assert!(
                elapsed >= Duration::from_millis(150) && elapsed < Duration::from_millis(800),
                "BUG-06 TCP: unexpected drain elapsed={elapsed:?}"
            );

            release_tx.send(()).unwrap();
            prod.join().unwrap();
            sys.shutdown().await.unwrap();
        }

        // 2. Wakeup & tail-packet delivery when the preempted producer resumes
        //    and publishes BEFORE the shutdown deadline on a real TCP loopback.
        {
            let sys = ActorSystem::new(Default::default()).unwrap();
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let server_addr = listener.local_addr().unwrap();
            let peer_task = tokio::spawn(async move {
                let (mut stream, _) = listener.accept().await.unwrap();
                let mut buf = Vec::new();
                stream.read_to_end(&mut buf).await.unwrap();
                buf
            });

            let events = Arc::new(std::sync::Mutex::new(Vec::new()));
            let notify = Arc::new(Notify::new());
            let sink = sys
                .spawn_ready(CollectorActor {
                    events,
                    notify,
                    slow_delay: None,
                    dynamic_read: None,
                    expecting_header: false,
                })
                .await
                .unwrap();
            let handle = TcpClient::connect(
                &sys,
                server_addr,
                TcpConnConfig::default(),
                sink.recipient::<IoMsg>(),
                IoMsg,
            )
            .await
            .unwrap();

            let payload = Bytes::from_static(b"bug06-tcp-recovered-tail");
            let (entered_tx, entered_rx) = mpsc::channel();
            let (release_tx, release_rx) = mpsc::channel();
            let inner_prod = Arc::clone(&handle.writer.inner);
            let payload_prod = payload.clone();
            let prod = std::thread::spawn(move || {
                inner_prod
                    .write_queue
                    .try_push_or_return_with_after_ring_reserve_hook(
                        payload_prod.clone(),
                        payload_prod.len(),
                        move || {
                            entered_tx.send(()).unwrap();
                            release_rx.recv().unwrap();
                        },
                    )
                    .unwrap();
            });

            entered_rx.recv().unwrap();
            assert!(!handle.writer.inner.write_queue.is_empty());
            assert!(!handle.writer.inner.write_queue.has_ready_item());

            let sys_sd = sys.clone();
            let shutdown_task = tokio::spawn(async move {
                sys_sd.shutdown().await.unwrap();
            });

            let dl = tokio::time::Instant::now() + Duration::from_secs(2);
            while !(handle.writer.inner.write_queue.is_writes_retired()
                && handle.writer.inner.write_queue.is_writer_sleeping())
            {
                assert!(
                    tokio::time::Instant::now() < dl,
                    "BUG-06 TCP recovery: writer must sleep while slot is unpublished"
                );
                tokio::task::yield_now().await;
            }

            release_tx.send(()).unwrap();
            prod.join().unwrap();

            let received = tokio::time::timeout(Duration::from_secs(5), peer_task)
                .await
                .expect("BUG-06 TCP recovery: peer timed out")
                .unwrap();
            assert_eq!(received.as_slice(), payload.as_ref());
            shutdown_task.await.unwrap();
        }
    }
}
