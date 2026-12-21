//! High-performance UDP server & client IO abstraction (`raf::io::udp`).
//!
//! 100% Safe Rust. Counterpart to C++ CAF's `datagram_servant` / `datagram_handle`,
//! adding:
//! - Reusable [`BytesMut`] read slab pool with `BufMut::limit` (no zero-fill,
//!   in-place reclamation when the receiving actor drops `Bytes`, and automatic
//!   small-packet copy-out `<= 1 KiB` so caching short datagrams never pins a
//!   large multi-KiB slab);
//! - Connectionless server/peer mode ([`UdpEndpoint::bind`]) and connected client
//!   mode ([`UdpEndpoint::connect`] / [`UdpEndpoint::connect_host`]);
//! - Unix `SO_REUSEPORT` multi-actor parallel receive sharding;
//! - Runtime IPv4/IPv6 multicast group management, broadcast, and TTL control;
//! - Strict read backpressure ([`ReadControlHandle`] + bounded mailbox `.send_async()`)
//!   and lock-free bounded outbound send queue (`BoundedIoWriteQueue`).

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::{BufMut, Bytes, BytesMut};
use concurrent_queue::ConcurrentQueue;
use socket2::{Domain, Protocol as SocketProtocol, SockAddr, Socket, Type};
use tokio::net::UdpSocket;
use tokio::sync::Notify;

use crate::actor::OneWayTarget;
use crate::error::{ActorError, ErrorCode, SendError};
use crate::io::{
    BoundedIoWriteQueue, DatagramId, DetachOnDrop, IoCloseReason, ReadControlHandle, ReadPolicy,
    allocate_datagram_id, validate_io_host,
};
use crate::request::anon_mail;
use crate::runtime::ActorSystem;

/// Maximum theoretical IPv4 UDP payload size (`65,535 - 20 IP - 8 UDP = 65,507`).
pub const MAX_UDP_DATAGRAM_SIZE: usize = 65_507;

/// Configuration for [`UdpEndpoint::bind`], [`UdpEndpoint::connect`], and
/// [`UdpEndpoint::connect_host`].
#[derive(Clone, Debug)]
pub struct UdpConfig {
    /// Maximum single UDP datagram payload size in bytes (default: `65,507`).
    ///
    /// Lowering this to your protocol MTU (e.g. `1,500` or `4,096`) lets more
    /// datagrams share a single read slab allocation.
    pub max_datagram_size: usize,
    /// Pre-allocated `BytesMut` read slab capacity in bytes (default: `256 KiB`).
    pub read_pool_capacity: usize,
    /// Maximum queued outbound datagrams before backpressure (`WriteQueueFull`, default: `1,024`).
    pub max_write_queue_datagrams: usize,
    /// Maximum queued outbound datagram bytes before backpressure (`WriteQueueFull`, default: `4 MiB`).
    pub max_write_queue_bytes: usize,
    /// Enables `SO_REUSEADDR` on the UDP socket (default: `false`; enabled
    /// automatically when `reuse_port == true` or binding a multicast address).
    pub reuse_address: bool,
    /// Enables Unix `SO_REUSEPORT` so multiple independent actors can bind the
    /// same UDP port for kernel-hashed multi-core parallel packet reception (default: `false`).
    pub reuse_port: bool,
    /// Emits [`UdpEvent::Sent`] after each outbound datagram is handed to the OS socket (default: `false`).
    pub ack_writes: bool,
    /// Starts the endpoint halted so the actor can initialize before calling
    /// `handle.read_control().trigger()` / `trigger_n(k)` (default: `false`).
    pub start_halted: bool,
}

impl Default for UdpConfig {
    fn default() -> Self {
        Self {
            max_datagram_size: MAX_UDP_DATAGRAM_SIZE,
            read_pool_capacity: 256 * 1024,
            max_write_queue_datagrams: 1_024,
            max_write_queue_bytes: 4 * 1024 * 1024,
            // Disabled by default (`V02-L24`) to prevent accidental UDP port
            // hijacking; automatically enabled when `reuse_port == true` or
            // binding a multicast address, or when explicitly opted in.
            reuse_address: false,
            reuse_port: false,
            ack_writes: false,
            start_halted: false,
        }
    }
}

/// Hard upper bound for `UdpConfig::max_write_queue_datagrams` to prevent
/// absurd / overflowing queue limits (`R13`).
const MAX_UDP_WRITE_QUEUE_DATAGRAMS: usize = 16 * 1024 * 1024;

impl UdpConfig {
    /// Validates all configuration bounds before binding the UDP socket.
    pub fn validate(&self) -> Result<(), ActorError> {
        if self.max_datagram_size == 0 || self.max_datagram_size > MAX_UDP_DATAGRAM_SIZE {
            return Err(ActorError::with_message(
                ErrorCode::InvalidArgument,
                format!(
                    "UdpConfig::max_datagram_size {} must be within 1..={MAX_UDP_DATAGRAM_SIZE}",
                    self.max_datagram_size
                ),
            ));
        }
        if self.read_pool_capacity == 0 || self.read_pool_capacity > isize::MAX as usize {
            return Err(ActorError::with_message(
                ErrorCode::InvalidArgument,
                "UdpConfig::read_pool_capacity must be within 1..=isize::MAX",
            ));
        }
        if self.max_write_queue_datagrams == 0
            || self.max_write_queue_datagrams > MAX_UDP_WRITE_QUEUE_DATAGRAMS
        {
            return Err(ActorError::with_message(
                ErrorCode::InvalidArgument,
                format!(
                    "UdpConfig::max_write_queue_datagrams {} must be within 1..={MAX_UDP_WRITE_QUEUE_DATAGRAMS}",
                    self.max_write_queue_datagrams
                ),
            ));
        }
        if self.max_write_queue_bytes == 0 || self.max_write_queue_bytes > isize::MAX as usize {
            return Err(ActorError::with_message(
                ErrorCode::InvalidArgument,
                "UdpConfig::max_write_queue_bytes must be within 1..=isize::MAX",
            ));
        }
        #[cfg(not(unix))]
        if self.reuse_port {
            return Err(ActorError::with_message(
                ErrorCode::InvalidArgument,
                "UdpConfig::reuse_port (SO_REUSEPORT) is only supported on Unix platforms",
            ));
        }
        Ok(())
    }
}

/// Events emitted by a [`UdpEndpoint`] into its bound RAF target actor.
#[derive(Clone, Debug)]
pub enum UdpEvent {
    /// Inbound UDP datagram sliced zero-copy from the reusable `BytesMut` slab pool.
    Datagram {
        /// Owning UDP endpoint identifier.
        id: DatagramId,
        /// Remote sender socket address.
        peer_addr: SocketAddr,
        /// Zero-copy datagram payload.
        data: Bytes,
    },
    /// Optional outbound send confirmation (emitted when `UdpConfig::ack_writes == true`).
    Sent {
        /// Owning UDP endpoint identifier.
        id: DatagramId,
        /// Destination peer address (if specified or connected).
        peer_addr: Option<SocketAddr>,
        /// Number of payload bytes transmitted to the kernel socket.
        written: usize,
    },
    /// Emitted when a finite [`ReadControlHandle::trigger_n`] credit budget
    /// reaches `0` and the endpoint automatically pauses.
    Passivated {
        /// Owning UDP endpoint identifier.
        id: DatagramId,
    },
    /// Terminal endpoint closure notification (guaranteed delivered at most once).
    Closed {
        /// Owning UDP endpoint identifier.
        id: DatagramId,
        /// Exact closure reason.
        reason: IoCloseReason,
    },
}

struct OutboundDatagram {
    target: Option<SocketAddr>,
    data: Bytes,
}

struct UdpInner {
    id: DatagramId,
    local_addr: SocketAddr,
    connected_peer: Option<SocketAddr>,
    max_datagram_size: usize,
    ack_writes: bool,
    /// Cleared immediately upon `close_with_reason` so the OS UDP socket FD is
    /// released as soon as reader/writer tasks exit even if user `UdpHandle`
    /// clones remain alive (prevents `EADDRINUSE` on immediate rebind).
    socket: std::sync::RwLock<Option<Arc<UdpSocket>>>,
    write_queue: BoundedIoWriteQueue<OutboundDatagram>,
    ack_queue: ConcurrentQueue<(Option<SocketAddr>, usize)>,
    ack_wake: Notify,
    read_control: ReadControlHandle,
    writer_exited: AtomicBool,
    local_exit_draining: AtomicBool,
    close_reason: Mutex<Option<IoCloseReason>>,
    close_wake: Notify,
    system: ActorSystem,
}

impl UdpInner {
    #[inline]
    fn active_socket(&self) -> Result<Arc<UdpSocket>, ActorError> {
        self.socket
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .as_ref()
            .map(Arc::clone)
            .ok_or_else(|| {
                ActorError::with_message(ErrorCode::RemoteLinkUnreachable, "UDP endpoint is closed")
            })
    }

    fn close_with_reason(&self, reason: IoCloseReason) {
        {
            let mut slot = self.close_reason.lock().unwrap_or_else(|p| p.into_inner());
            if slot.is_none() {
                *slot = Some(reason);
            }
        }
        self.write_queue.close();
        self.read_control.mark_closed();
        self.close_wake.notify_waiters();
        let taken = self
            .socket
            .write()
            .unwrap_or_else(|p| p.into_inner())
            .take();
        drop(taken);
    }

    fn retire_writes_on_system_shutdown(&self) {
        {
            let mut slot = self.close_reason.lock().unwrap_or_else(|p| p.into_inner());
            if slot.is_none() {
                *slot = Some(IoCloseReason::SystemShutdown);
            }
        }
        self.read_control.mark_closed();
        self.write_queue.retire_writes();
    }

    /// Graceful target-actor `Normal`/`Unreachable` exit transition (`IO-B2`):
    /// stops inbound reads and retires outbound writes WITHOUT immediately
    /// hard-closing `write_queue`, allowing `run_udp_writer_loop` to flush any
    /// final queued response datagrams within `UDP_SHUTDOWN_DRAIN_GRACE`.
    fn retire_writes_on_local_exit(&self) {
        self.local_exit_draining.store(true, Ordering::Release);
        {
            let mut slot = self.close_reason.lock().unwrap_or_else(|p| p.into_inner());
            if slot.is_none() {
                *slot = Some(IoCloseReason::LocalClosed);
            }
        }
        self.read_control.mark_closed();
        self.write_queue.retire_writes();
        std::sync::atomic::fence(Ordering::SeqCst);
        if self.writer_exited.load(Ordering::Acquire) {
            self.close_with_reason(IoCloseReason::LocalClosed);
        }
    }

    fn take_close_reason_or(&self, fallback: IoCloseReason) -> IoCloseReason {
        let mut slot = self.close_reason.lock().unwrap_or_else(|p| p.into_inner());
        slot.get_or_insert(fallback).clone()
    }
}

/// Thread-safe handle to an active [`UdpEndpoint`] supporting lock-free bounded
/// outbound sends, flow control, multicast membership, and clean shutdown.
#[derive(Clone)]
pub struct UdpHandle {
    inner: Arc<UdpInner>,
}

impl fmt::Debug for UdpHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UdpHandle")
            .field("id", &self.inner.id)
            .field("local_addr", &self.inner.local_addr)
            .field("connected_peer", &self.inner.connected_peer)
            .field("closed", &self.is_closed())
            .finish()
    }
}

impl UdpHandle {
    /// Returns this endpoint's unique [`DatagramId`].
    #[inline]
    pub fn id(&self) -> DatagramId {
        self.inner.id
    }

    /// Returns the concrete local [`SocketAddr`] bound by this UDP socket.
    #[inline]
    pub fn local_addr(&self) -> SocketAddr {
        self.inner.local_addr
    }

    /// Returns this endpoint's non-blocking [`ReadControlHandle`].
    #[inline]
    pub fn read_control(&self) -> &ReadControlHandle {
        &self.inner.read_control
    }

    /// Synchronously enqueues an outbound datagram addressed to `target` without blocking.
    ///
    /// Returns [`SendError::WriteQueueFull`] if bounded datagram or byte limits
    /// would be exceeded, [`SendError::SystemShutdown`] during shutdown,
    /// [`SendError::NoRouteToReceivingNode`] if called on a connected UDP
    /// socket with a mismatched `target` (`V02-L28`), or
    /// [`SendError::ProxyUnreachable`] once closed.
    pub fn try_send_to(&self, target: SocketAddr, data: Bytes) -> Result<(), SendError> {
        if self.inner.system.is_shutting_down() {
            return Err(SendError::SystemShutdown);
        }
        if let Some(peer) = self.inner.connected_peer
            && peer != target
        {
            log::warn!(
                "UDP {} try_send_to target {target} does not match connected peer {peer}",
                self.inner.id
            );
            return Err(SendError::NoRouteToReceivingNode);
        }
        let len = data.len();
        if len > self.inner.max_datagram_size {
            return Err(SendError::WriteQueueFull);
        }
        self.inner
            .write_queue
            .try_push_or_return(
                OutboundDatagram {
                    target: Some(target),
                    data,
                },
                len,
            )
            .map_err(|(err, _)| err)
    }

    /// Asynchronously enqueues an outbound datagram addressed to `target`,
    /// suspending under backpressure while the bounded outbound queue is full.
    ///
    /// Returns [`SendError::NoRouteToReceivingNode`] if called on a connected
    /// UDP socket with a mismatched `target` (`V02-L28`).
    pub async fn send_to_async(&self, target: SocketAddr, data: Bytes) -> Result<(), SendError> {
        if let Some(peer) = self.inner.connected_peer
            && peer != target
        {
            log::warn!(
                "UDP {} send_to_async target {target} does not match connected peer {peer}",
                self.inner.id
            );
            return Err(SendError::NoRouteToReceivingNode);
        }
        let len = data.len();
        if len > self.inner.max_datagram_size {
            return Err(SendError::WriteQueueFull);
        }
        self.inner
            .write_queue
            .push_async(
                &self.inner.system,
                OutboundDatagram {
                    target: Some(target),
                    data,
                },
                len,
                None,
            )
            .await
    }

    /// Synchronously enqueues an outbound datagram for a **connected** UDP client
    /// created via [`UdpEndpoint::connect`] or [`UdpEndpoint::connect_host`].
    ///
    /// Returns [`SendError::NoRouteToReceivingNode`] if called on a connectionless
    /// socket created via [`UdpEndpoint::bind`].
    pub fn try_send(&self, data: Bytes) -> Result<(), SendError> {
        if self.inner.system.is_shutting_down() {
            return Err(SendError::SystemShutdown);
        }
        if self.inner.connected_peer.is_none() {
            return Err(SendError::NoRouteToReceivingNode);
        }
        let len = data.len();
        if len > self.inner.max_datagram_size {
            return Err(SendError::WriteQueueFull);
        }
        self.inner
            .write_queue
            .try_push_or_return(OutboundDatagram { target: None, data }, len)
            .map_err(|(err, _)| err)
    }

    /// Asynchronously enqueues an outbound datagram for a **connected** UDP client
    /// under bounded outbound backpressure.
    pub async fn send_async(&self, data: Bytes) -> Result<(), SendError> {
        if self.inner.connected_peer.is_none() {
            return Err(SendError::NoRouteToReceivingNode);
        }
        let len = data.len();
        if len > self.inner.max_datagram_size {
            return Err(SendError::WriteQueueFull);
        }
        self.inner
            .write_queue
            .push_async(
                &self.inner.system,
                OutboundDatagram { target: None, data },
                len,
                None,
            )
            .await
    }

    /// Joins an IPv4 multicast group (`IP_ADD_MEMBERSHIP`).
    pub fn join_multicast_v4(
        &self,
        multiaddr: Ipv4Addr,
        interface: Ipv4Addr,
    ) -> Result<(), ActorError> {
        let sock = self.inner.active_socket()?;
        sock.join_multicast_v4(multiaddr, interface).map_err(|err| {
            ActorError::with_message(
                ErrorCode::InvalidArgument,
                format!("UDP join_multicast_v4({multiaddr}, {interface}) failed: {err}"),
            )
        })
    }

    /// Leaves an IPv4 multicast group (`IP_DROP_MEMBERSHIP`).
    pub fn leave_multicast_v4(
        &self,
        multiaddr: Ipv4Addr,
        interface: Ipv4Addr,
    ) -> Result<(), ActorError> {
        let sock = self.inner.active_socket()?;
        sock.leave_multicast_v4(multiaddr, interface)
            .map_err(|err| {
                ActorError::with_message(
                    ErrorCode::InvalidArgument,
                    format!("UDP leave_multicast_v4({multiaddr}, {interface}) failed: {err}"),
                )
            })
    }

    /// Joins an IPv6 multicast group (`IPV6_JOIN_GROUP`).
    pub fn join_multicast_v6(
        &self,
        multiaddr: &Ipv6Addr,
        interface: u32,
    ) -> Result<(), ActorError> {
        let sock = self.inner.active_socket()?;
        sock.join_multicast_v6(multiaddr, interface).map_err(|err| {
            ActorError::with_message(
                ErrorCode::InvalidArgument,
                format!("UDP join_multicast_v6({multiaddr}, {interface}) failed: {err}"),
            )
        })
    }

    /// Leaves an IPv6 multicast group (`IPV6_LEAVE_GROUP`).
    pub fn leave_multicast_v6(
        &self,
        multiaddr: &Ipv6Addr,
        interface: u32,
    ) -> Result<(), ActorError> {
        let sock = self.inner.active_socket()?;
        sock.leave_multicast_v6(multiaddr, interface)
            .map_err(|err| {
                ActorError::with_message(
                    ErrorCode::InvalidArgument,
                    format!("UDP leave_multicast_v6({multiaddr}, {interface}) failed: {err}"),
                )
            })
    }

    /// Configures `SO_BROADCAST` on the underlying UDP socket.
    pub fn set_broadcast(&self, on: bool) -> Result<(), ActorError> {
        let sock = self.inner.active_socket()?;
        sock.set_broadcast(on).map_err(|err| {
            ActorError::with_message(
                ErrorCode::InvalidArgument,
                format!("UDP set_broadcast({on}) failed: {err}"),
            )
        })
    }

    /// Configures the IP TTL (`IP_TTL`) on the underlying UDP socket.
    pub fn set_ttl(&self, ttl: u32) -> Result<(), ActorError> {
        let sock = self.inner.active_socket()?;
        sock.set_ttl(ttl).map_err(|err| {
            ActorError::with_message(
                ErrorCode::InvalidArgument,
                format!("UDP set_ttl({ttl}) failed: {err}"),
            )
        })
    }

    /// Immediately closes this UDP endpoint, stopping both reader and writer
    /// tasks and releasing the underlying OS socket file descriptor.
    pub fn close(&self) {
        self.inner.close_with_reason(IoCloseReason::LocalClosed);
    }

    /// Returns `true` if this UDP endpoint has been closed.
    #[inline]
    pub fn is_closed(&self) -> bool {
        self.inner.write_queue.is_closed()
    }
}

fn bind_udp_socket2(
    tokio_handle: &tokio::runtime::Handle,
    bind_addr: SocketAddr,
    reuse_address: bool,
    reuse_port: bool,
) -> Result<(Arc<UdpSocket>, SocketAddr), ActorError> {
    let domain = Domain::for_address(bind_addr);
    let sock = Socket::new(domain, Type::DGRAM, Some(SocketProtocol::UDP)).map_err(|err| {
        ActorError::with_message(
            ErrorCode::RemoteLinkUnreachable,
            format!("failed to create UDP socket for {bind_addr}: {err}"),
        )
    })?;
    let effective_reuse_addr = reuse_address || reuse_port || bind_addr.ip().is_multicast();
    sock.set_reuse_address(effective_reuse_addr)
        .map_err(|err| {
            ActorError::with_message(
                ErrorCode::InvalidArgument,
                format!(
                    "failed to set UDP SO_REUSEADDR={effective_reuse_addr} on {bind_addr}: {err}"
                ),
            )
        })?;
    #[cfg(unix)]
    if reuse_port {
        sock.set_reuse_port(true).map_err(|err| {
            ActorError::with_message(
                ErrorCode::InvalidArgument,
                format!("failed to set UDP SO_REUSEPORT on {bind_addr}: {err}"),
            )
        })?;
    }
    #[cfg(not(unix))]
    let _ = reuse_port;

    sock.set_nonblocking(true).map_err(|err| {
        ActorError::with_message(
            ErrorCode::RemoteLinkUnreachable,
            format!("failed to set non-blocking UDP socket for {bind_addr}: {err}"),
        )
    })?;
    sock.bind(&SockAddr::from(bind_addr)).map_err(|err| {
        ActorError::with_message(
            ErrorCode::RemoteLinkUnreachable,
            format!("failed to bind UDP socket on {bind_addr}: {err}"),
        )
    })?;

    let std_udp: std::net::UdpSocket = sock.into();
    let _enter = tokio_handle.enter();
    let tokio_udp = UdpSocket::from_std(std_udp).map_err(|err| {
        ActorError::with_message(
            ErrorCode::RemoteLinkUnreachable,
            format!("failed to register UDP socket with Tokio for {bind_addr}: {err}"),
        )
    })?;
    let local_addr = tokio_udp.local_addr().map_err(|err| {
        ActorError::with_message(
            ErrorCode::RemoteLinkUnreachable,
            format!("failed to query UDP local_addr: {err}"),
        )
    })?;
    Ok((Arc::new(tokio_udp), local_addr))
}

/// Maximum grace window for flushing already-queued UDP datagrams during
/// Phase A shutdown (`V02-H20`).
const UDP_SHUTDOWN_DRAIN_GRACE: Duration = Duration::from_secs(2);

/// Copies small datagrams out of large multi-KiB slabs so caching small
/// packets never pins a 256 KiB slab buffer (`V02-M30`).
const UDP_SMALL_COPY_THRESHOLD: usize = 1024;

/// Maximum `UdpEvent::Sent` acknowledgements drained per reader loop turn so
/// continuous outbound traffic with `ack_writes == true` cannot starve inbound
/// datagram reception (`IO-B7`).
const MAX_UDP_ACK_DRAIN_BATCH: usize = 64;

async fn drain_udp_writes_on_shutdown(
    inner: &UdpInner,
    socket: &UdpSocket,
    deadline: tokio::time::Instant,
    close_notified: &mut std::pin::Pin<&mut tokio::sync::futures::Notified<'_>>,
) {
    inner.write_queue.retire_writes();
    loop {
        if inner.write_queue.is_closed() {
            return;
        }
        let Some(item) = inner.write_queue.pop() else {
            // `BUG-01`: Check `retired && enqueuers == 0` BEFORE re-checking
            // queue readiness so a tail datagram pushed right after our empty
            // `pop()` is flushed instead of dropped.
            if inner.write_queue.is_retired_and_drained() {
                return;
            }
            // `BUG-06`: Enforce shutdown `deadline` BEFORE any retry branch and
            // check `has_ready_item()` (published head slot) instead of `!is_empty()`
            // so a producer preempted after `BoundedMpmcRing` `tail` CAS sleeps
            // until notified or `deadline` instead of busy-spinning.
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
                _ = close_notified.as_mut() => return,
                _ = tokio::time::sleep_until(deadline) => return,
                _ = &mut notified => continue,
            }
        };
        let byte_len = item.data.len();
        let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
        if rem.is_zero() {
            inner.write_queue.release_budget(1, byte_len);
            return;
        }
        let send_fut = tokio::time::timeout(rem, async {
            match (item.target, inner.connected_peer) {
                (Some(dst), Some(peer)) if dst == peer => socket.send(&item.data).await,
                (Some(dst), _) => socket.send_to(&item.data, dst).await,
                (None, Some(_)) => socket.send(&item.data).await,
                (None, None) => Ok(0),
            }
        });
        let outcome = tokio::select! {
            biased;
            _ = close_notified.as_mut() => None,
            res = send_fut => Some(res),
        };
        inner.write_queue.release_budget(1, byte_len);
        if !matches!(outcome, Some(Ok(_))) {
            return;
        }
    }
}

/// Owning RAII exit guard constructed OUTSIDE `run_udp_writer_loop` and moved
/// into the writer future so even a pre-first-poll `abort()` (or panic/shutdown)
/// deterministically closes `UdpInner` and releases the OS UDP socket FD (`R05`,
/// `G17-BUG-06`).
struct UdpWriterExitGuard {
    inner: Arc<UdpInner>,
    reason: IoCloseReason,
}

impl Drop for UdpWriterExitGuard {
    fn drop(&mut self) {
        self.inner.writer_exited.store(true, Ordering::Release);
        self.inner.close_with_reason(self.reason.clone());
    }
}

async fn run_udp_writer_loop(mut exit_guard: UdpWriterExitGuard, socket: Arc<UdpSocket>) {
    let inner = Arc::clone(&exit_guard.inner);

    let shutdown_check = inner.system.shutdown_signal();
    let mut shutdown_sig = inner.system.shutdown_signal();
    let mut shutdown_wait = std::pin::pin!(shutdown_sig.wait());
    let mut shutdown_fired = false;
    let mut close_notified = std::pin::pin!(inner.close_wake.notified());
    close_notified.as_mut().enable();

    loop {
        if inner.write_queue.is_closed() {
            return;
        }
        if shutdown_fired || shutdown_check.is_triggered() {
            exit_guard.reason = IoCloseReason::SystemShutdown;
            let deadline = tokio::time::Instant::now() + UDP_SHUTDOWN_DRAIN_GRACE;
            drain_udp_writes_on_shutdown(&inner, &socket, deadline, &mut close_notified).await;
            return;
        }
        if inner.write_queue.is_writes_retired() {
            let deadline = tokio::time::Instant::now() + UDP_SHUTDOWN_DRAIN_GRACE;
            drain_udp_writes_on_shutdown(&inner, &socket, deadline, &mut close_notified).await;
            return;
        }

        let mut processed_items = 0usize;
        let mut release_items = 0usize;
        let mut release_bytes = 0usize;
        let mut aborted = false;

        for _ in 0..64 {
            let Some(item) = inner.write_queue.pop() else {
                break;
            };
            let byte_len = item.data.len();

            if inner.write_queue.is_closed() {
                processed_items += 1;
                release_items += 1;
                release_bytes += byte_len;
                aborted = true;
                break;
            }

            // Non-blocking fast path avoids `select!` and `Notify` overhead when
            // the kernel UDP send buffer has space (the 99.9% common case).
            let try_res = match (item.target, inner.connected_peer) {
                (Some(dst), Some(peer)) if dst == peer => socket.try_send(&item.data),
                (Some(dst), _) => socket.try_send_to(&item.data, dst),
                (None, Some(_)) => socket.try_send(&item.data),
                (None, None) => Ok(0),
            };

            let send_res = match try_res {
                Err(ref err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                    // Flush accumulated budget before suspending so blocked producers wake promptly.
                    if release_items > 0 || release_bytes > 0 {
                        inner
                            .write_queue
                            .release_budget(release_items, release_bytes);
                        release_items = 0;
                        release_bytes = 0;
                    }
                    let send_fut = async {
                        match (item.target, inner.connected_peer) {
                            (Some(dst), Some(peer)) if dst == peer => socket.send(&item.data).await,
                            (Some(dst), _) => socket.send_to(&item.data, dst).await,
                            (None, Some(_)) => socket.send(&item.data).await,
                            (None, None) => Ok(0),
                        }
                    };
                    let retire_notified = inner.write_queue.retire_notified();
                    tokio::pin!(retire_notified);
                    retire_notified.as_mut().enable();
                    std::sync::atomic::fence(Ordering::SeqCst);
                    let mut retired_fired = inner.write_queue.is_writes_retired();
                    let outcome = if retired_fired {
                        None
                    } else {
                        tokio::select! {
                            biased;
                            _ = shutdown_wait.as_mut(), if !shutdown_fired => {
                                shutdown_fired = true;
                                None
                            }
                            _ = close_notified.as_mut() => None,
                            _ = &mut retire_notified => {
                                retired_fired = true;
                                None
                            }
                            res = send_fut => Some(res),
                        }
                    };
                    processed_items += 1;
                    let Some(res) = outcome else {
                        release_items += 1;
                        release_bytes += byte_len;
                        if shutdown_fired || retired_fired {
                            // Flush current + remaining datagrams under ONE shared
                            // `UDP_SHUTDOWN_DRAIN_GRACE` deadline while still honoring
                            // explicit `handle.close()` preemption (`G17-BUG-06`, `IO-B2`).
                            if shutdown_fired {
                                exit_guard.reason = IoCloseReason::SystemShutdown;
                            }
                            inner
                                .write_queue
                                .release_budget(release_items, release_bytes);
                            release_items = 0;
                            release_bytes = 0;
                            let deadline = tokio::time::Instant::now() + UDP_SHUTDOWN_DRAIN_GRACE;
                            let cur_send = tokio::time::timeout_at(deadline, async {
                                match (item.target, inner.connected_peer) {
                                    (Some(dst), Some(peer)) if dst == peer => {
                                        socket.send(&item.data).await
                                    }
                                    (Some(dst), _) => socket.send_to(&item.data, dst).await,
                                    (None, Some(_)) => socket.send(&item.data).await,
                                    (None, None) => Ok(0),
                                }
                            });
                            let cur_ok = tokio::select! {
                                biased;
                                _ = close_notified.as_mut() => false,
                                res = cur_send => res.is_ok(),
                            };
                            if cur_ok {
                                drain_udp_writes_on_shutdown(
                                    &inner,
                                    &socket,
                                    deadline,
                                    &mut close_notified,
                                )
                                .await;
                            }
                        }
                        aborted = true;
                        break;
                    };
                    res
                }
                other => {
                    processed_items += 1;
                    other
                }
            };

            release_bytes += byte_len;

            if item.target.is_none() && inner.connected_peer.is_none() {
                release_items += 1;
                continue;
            }

            match send_res {
                Ok(written) => {
                    if inner.ack_writes {
                        // Transfer the 1 item slot permit to the pending
                        // `UdpEvent::Sent` entry in the lazy unbounded
                        // `ack_queue`: `drain_udp_sent_acks` releases it once
                        // delivered to the target actor mailbox, guaranteeing
                        // bounded memory with ZERO silently dropped acks and
                        // exact per-datagram `(peer_addr, written)` boundaries
                        // (`R03`, `R13`).
                        let ack_peer = item.target.or(inner.connected_peer);
                        let _ = inner.ack_queue.push((ack_peer, written));
                        inner.ack_wake.notify_one();
                    } else {
                        release_items += 1;
                    }
                }
                Err(err) => {
                    // No `UdpEvent::Sent` emitted on send failure; release item slot immediately.
                    release_items += 1;
                    // Transient per-datagram send errors (e.g. EMSGSIZE or ICMP
                    // port-unreachable on localhost) should not crash a shared
                    // connectionless UDP server socket; log and continue unless closed.
                    log::debug!(
                        "UDP {} send error (peer={:?}): {err}",
                        inner.id,
                        item.target.or(inner.connected_peer)
                    );
                }
            }
        }

        if release_items > 0 || release_bytes > 0 {
            inner
                .write_queue
                .release_budget(release_items, release_bytes);
        }
        if aborted || inner.write_queue.is_closed() {
            return;
        }
        if shutdown_fired || shutdown_check.is_triggered() {
            exit_guard.reason = IoCloseReason::SystemShutdown;
            let deadline = tokio::time::Instant::now() + UDP_SHUTDOWN_DRAIN_GRACE;
            drain_udp_writes_on_shutdown(&inner, &socket, deadline, &mut close_notified).await;
            return;
        }
        if inner.write_queue.is_writes_retired() {
            let deadline = tokio::time::Instant::now() + UDP_SHUTDOWN_DRAIN_GRACE;
            drain_udp_writes_on_shutdown(&inner, &socket, deadline, &mut close_notified).await;
            return;
        }

        if processed_items >= 64 && inner.write_queue.has_ready_item() {
            tokio::task::yield_now().await;
            continue;
        }
        if inner.write_queue.has_ready_item() {
            continue;
        }

        let notified = inner.write_queue.writer_notified();
        tokio::pin!(notified);
        notified.as_mut().enable();
        let _sleep_guard = inner.write_queue.mark_writer_sleeping();
        std::sync::atomic::fence(Ordering::SeqCst);

        if inner.write_queue.is_closed() {
            return;
        }
        if shutdown_fired || shutdown_check.is_triggered() {
            exit_guard.reason = IoCloseReason::SystemShutdown;
            let deadline = tokio::time::Instant::now() + UDP_SHUTDOWN_DRAIN_GRACE;
            drain_udp_writes_on_shutdown(&inner, &socket, deadline, &mut close_notified).await;
            return;
        }
        if inner.write_queue.is_writes_retired() {
            let deadline = tokio::time::Instant::now() + UDP_SHUTDOWN_DRAIN_GRACE;
            drain_udp_writes_on_shutdown(&inner, &socket, deadline, &mut close_notified).await;
            return;
        }
        if inner.write_queue.has_ready_item() {
            continue;
        }

        tokio::select! {
            biased;
            _ = shutdown_wait.as_mut(), if !shutdown_fired => {
                exit_guard.reason = IoCloseReason::SystemShutdown;
                let deadline = tokio::time::Instant::now() + UDP_SHUTDOWN_DRAIN_GRACE;
                drain_udp_writes_on_shutdown(&inner, &socket, deadline, &mut close_notified).await;
                return;
            }
            _ = close_notified.as_mut() => return,
            _ = &mut notified => {}
        }
    }
}

async fn send_udp_event_fast<T, M, F>(
    inner: &UdpInner,
    target: &T,
    map_event: &mut F,
    event: UdpEvent,
    shutdown_check: &crate::ShutdownSignal,
    shutdown_wait: &mut std::pin::Pin<&mut impl std::future::Future<Output = ()>>,
    close_notified: &mut std::pin::Pin<&mut tokio::sync::futures::Notified<'_>>,
) -> Result<(), IoCloseReason>
where
    M: Send + 'static,
    T: OneWayTarget<M>,
    F: FnMut(UdpEvent) -> M + Send + 'static,
{
    if shutdown_check.is_triggered() {
        return Err(IoCloseReason::SystemShutdown);
    }
    if inner.write_queue.is_closed() {
        return Err(inner.take_close_reason_or(IoCloseReason::LocalClosed));
    }
    let msg = (map_event)(event);
    let mut send_fut = std::pin::pin!(anon_mail(msg).send_async(target));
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
            if err == SendError::ActorStopped && !inner.write_queue.is_closed() {
                inner.retire_writes_on_local_exit();
            }
            IoCloseReason::LocalClosed
        }
    })
}

async fn drain_udp_sent_acks<T, M, F>(
    inner: &UdpInner,
    target: &T,
    map_event: &mut F,
    shutdown_check: &crate::ShutdownSignal,
    shutdown_wait: &mut std::pin::Pin<&mut impl std::future::Future<Output = ()>>,
    close_notified: &mut std::pin::Pin<&mut tokio::sync::futures::Notified<'_>>,
) -> Result<(), IoCloseReason>
where
    M: Send + 'static,
    T: OneWayTarget<M>,
    F: FnMut(UdpEvent) -> M + Send + 'static,
{
    if !inner.ack_writes || inner.ack_queue.is_empty() {
        return Ok(());
    }
    struct AckPermitReleaseGuard<'a>(&'a BoundedIoWriteQueue<OutboundDatagram>);
    impl Drop for AckPermitReleaseGuard<'_> {
        #[inline]
        fn drop(&mut self) {
            self.0.release_budget(1, 0);
        }
    }
    let mut drained = 0usize;
    while drained < MAX_UDP_ACK_DRAIN_BATCH
        && let Ok((peer_addr, written)) = inner.ack_queue.pop()
    {
        drained += 1;
        let _release_on_done = AckPermitReleaseGuard(&inner.write_queue);
        send_udp_event_fast(
            inner,
            target,
            map_event,
            UdpEvent::Sent {
                id: inner.id,
                peer_addr,
                written,
            },
            shutdown_check,
            shutdown_wait,
            close_notified,
        )
        .await?;
    }
    Ok(())
}

#[inline]
fn is_transient_udp_recv_error(err: &std::io::Error, is_connectionless: bool) -> bool {
    use std::io::ErrorKind;
    // Windows `WSAEMSGSIZE` (10040) indicates a single oversized datagram was
    // dropped by the OS; drop it without killing either connected or
    // connectionless UDP endpoints (`V02-H19`).
    if err.raw_os_error() == Some(10040) {
        return true;
    }
    match err.kind() {
        ErrorKind::Interrupted | ErrorKind::WouldBlock => true,
        // On connectionless UDP server sockets, per-peer ICMP errors (Windows
        // WSAECONNRESET, Linux IP_RECVERR) MUST NOT kill the shared server endpoint!
        ErrorKind::ConnectionReset | ErrorKind::ConnectionRefused if is_connectionless => true,
        _ => false,
    }
}

async fn run_udp_reader_loop<T, M, F>(
    inner: Arc<UdpInner>,
    socket: Arc<UdpSocket>,
    max_datagram_size: usize,
    read_pool_capacity: usize,
    target: T,
    mut map_event: F,
) where
    M: Send + 'static,
    T: OneWayTarget<M>,
    F: FnMut(UdpEvent) -> M + Send + 'static,
{
    let id = inner.id;
    // Always probe 1 extra byte beyond `max_datagram_size` (including at
    // `MAX_UDP_DATAGRAM_SIZE = 65_507` so IPv6 65_508..=65_527 byte packets
    // are also detected and dropped rather than silently truncated, `R2-BUG-16`).
    let recv_probe_limit = max_datagram_size.saturating_add(1);
    let slab_cap = read_pool_capacity.max(recv_probe_limit);
    let mut slab = BytesMut::with_capacity(slab_cap);
    let shutdown_check = inner.system.shutdown_signal();
    let mut shutdown_sig = inner.system.shutdown_signal();
    let mut shutdown_wait = std::pin::pin!(shutdown_sig.wait());
    let mut close_notified = std::pin::pin!(inner.close_wake.notified());
    close_notified.as_mut().enable();
    let (mut ctrl_closed, mut ctrl_halted, _, mut ctrl_ver) = inner.read_control.snapshot();
    let mut burst_count = 0usize;

    let weak_inner = Arc::downgrade(&inner);
    let _detach_guard =
        DetachOnDrop::new(target.downgrade_one_way().attach_on_terminate_revocable(
            move |reason| {
                if let Some(udp) = weak_inner.upgrade() {
                    if matches!(reason, crate::error::ExitReason::UserShutdown)
                        && udp.system.is_shutting_down()
                    {
                        udp.retire_writes_on_system_shutdown();
                    } else if matches!(
                        reason,
                        crate::error::ExitReason::Normal | crate::error::ExitReason::Unreachable
                    ) {
                        if udp.system.is_shutting_down() {
                            udp.retire_writes_on_system_shutdown();
                        } else {
                            udp.retire_writes_on_local_exit();
                        }
                    } else {
                        udp.close_with_reason(IoCloseReason::LocalClosed);
                    }
                }
            },
        ));

    let terminal_reason: IoCloseReason = 'udp: loop {
        if let Err(reason) = drain_udp_sent_acks(
            &inner,
            &target,
            &mut map_event,
            &shutdown_check,
            &mut shutdown_wait,
            &mut close_notified,
        )
        .await
        {
            break 'udp reason;
        }

        if shutdown_check.is_triggered() {
            break 'udp IoCloseReason::SystemShutdown;
        }

        if inner.read_control.version() != ctrl_ver {
            (ctrl_closed, ctrl_halted, _, ctrl_ver) = inner.read_control.snapshot();
        }
        if ctrl_closed || inner.write_queue.is_closed() {
            break 'udp inner.take_close_reason_or(IoCloseReason::LocalClosed);
        }

        if ctrl_halted {
            burst_count = 0;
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
                (ctrl_closed, ctrl_halted, _, ctrl_ver) = inner.read_control.snapshot();
            }
            if ctrl_closed || inner.write_queue.is_closed() {
                break 'udp inner.take_close_reason_or(IoCloseReason::LocalClosed);
            }
            if !ctrl_halted || (inner.ack_writes && !inner.ack_queue.is_empty()) {
                continue 'udp;
            }

            tokio::select! {
                biased;
                _ = shutdown_wait.as_mut() => break 'udp IoCloseReason::SystemShutdown,
                _ = close_notified.as_mut() => {
                    break 'udp inner.take_close_reason_or(IoCloseReason::LocalClosed);
                }
                _ = &mut ack_notified, if inner.ack_writes => continue 'udp,
                _ = &mut ctrl_notified => continue 'udp,
            }
        }

        // Reuse the pre-allocated `BytesMut` slab in-place whenever the actor
        // has dropped prior `Bytes` slices (`try_reclaim` prevents reallocating
        // on every packet when `read_pool_capacity <= max_datagram_size`).
        slab.clear();
        if slab.capacity() < recv_probe_limit && !slab.try_reclaim(recv_probe_limit) {
            slab.reserve(slab_cap);
        }

        // Fast non-blocking burst receive: drain queued kernel datagrams without
        // re-registering `Notify` / `select!` per packet.
        let try_outcome: std::io::Result<SocketAddr> = if let Some(peer) = inner.connected_peer {
            let mut limited = (&mut slab).limit(recv_probe_limit);
            socket.try_recv_buf(&mut limited).map(|_| peer)
        } else {
            let mut limited = (&mut slab).limit(recv_probe_limit);
            socket.try_recv_buf_from(&mut limited).map(|(_, peer)| peer)
        };

        let recv_outcome = match try_outcome {
            Err(ref err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                burst_count = 0;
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
                    (ctrl_closed, ctrl_halted, _, ctrl_ver) = inner.read_control.snapshot();
                    if ctrl_closed || inner.write_queue.is_closed() {
                        break 'udp inner.take_close_reason_or(IoCloseReason::LocalClosed);
                    }
                    continue 'udp;
                }
                if inner.write_queue.is_closed() {
                    break 'udp inner.take_close_reason_or(IoCloseReason::LocalClosed);
                }
                if inner.ack_writes && !inner.ack_queue.is_empty() {
                    continue 'udp;
                }

                if let Some(peer) = inner.connected_peer {
                    let mut limited = (&mut slab).limit(recv_probe_limit);
                    tokio::select! {
                        biased;
                        _ = shutdown_wait.as_mut() => break 'udp IoCloseReason::SystemShutdown,
                        _ = close_notified.as_mut() => {
                            break 'udp inner.take_close_reason_or(IoCloseReason::LocalClosed);
                        }
                        _ = &mut ack_notified, if inner.ack_writes => continue 'udp,
                        _ = &mut ctrl_notified => continue 'udp,
                        res = socket.recv_buf(&mut limited) => res.map(|_| peer),
                    }
                } else {
                    let mut limited = (&mut slab).limit(recv_probe_limit);
                    tokio::select! {
                        biased;
                        _ = shutdown_wait.as_mut() => break 'udp IoCloseReason::SystemShutdown,
                        _ = close_notified.as_mut() => {
                            break 'udp inner.take_close_reason_or(IoCloseReason::LocalClosed);
                        }
                        _ = &mut ack_notified, if inner.ack_writes => continue 'udp,
                        _ = &mut ctrl_notified => continue 'udp,
                        res = socket.recv_buf_from(&mut limited) => res.map(|(_, peer)| peer),
                    }
                }
            }
            other => other,
        };

        let peer_addr = match recv_outcome {
            Ok(peer) => peer,
            Err(err) => {
                if is_transient_udp_recv_error(&err, inner.connected_peer.is_none()) {
                    if err.raw_os_error() == Some(10040) {
                        log::warn!(
                            "UDP {id} dropped oversized datagram exceeding max_datagram_size={max_datagram_size} ({err})"
                        );
                    } else {
                        log::debug!("UDP {id} ignoring transient recv error: {err}");
                    }
                    continue 'udp;
                }
                // On connected UDP sockets, ICMP `ConnectionRefused` or fatal OS
                // errors terminate the endpoint cleanly with IoError.
                break 'udp IoCloseReason::IoError(err.to_string());
            }
        };

        if slab.len() > max_datagram_size {
            log::warn!(
                "UDP {id} dropped oversized datagram from {peer_addr} (>{max_datagram_size} bytes)"
            );
            slab.clear();
            continue 'udp;
        }

        // Avoid pinning a large reusable slab (e.g. 256 KiB) when caching small
        // datagrams (`V02-M30`): copy small packets cleanly and reuse `slab` at 0.
        let data =
            if slab.len() <= UDP_SMALL_COPY_THRESHOLD && slab_cap > slab.len().saturating_mul(4) {
                let copied = Bytes::copy_from_slice(&slab);
                slab.clear();
                copied
            } else {
                slab.split().freeze()
            };
        // Consume finite `trigger_n` credit strictly BEFORE delivering `Datagram`
        // so a handler calling `trigger_n(k)` inside `Datagram` never has its
        // fresh credit stolen!
        let should_passivate = inner.read_control.consume_one_event();
        let ev = UdpEvent::Datagram {
            id,
            peer_addr,
            data,
        };
        if let Err(reason) = send_udp_event_fast(
            &inner,
            &target,
            &mut map_event,
            ev,
            &shutdown_check,
            &mut shutdown_wait,
            &mut close_notified,
        )
        .await
        {
            break 'udp reason;
        }

        // Suppress spurious `Passivated` if actor resumed during mailbox wait (`V02-L25`).
        if should_passivate
            && inner.read_control.is_halted()
            && let Err(reason) = send_udp_event_fast(
                &inner,
                &target,
                &mut map_event,
                UdpEvent::Passivated { id },
                &shutdown_check,
                &mut shutdown_wait,
                &mut close_notified,
            )
            .await
        {
            break 'udp reason;
        }

        burst_count += 1;
        if burst_count >= 64 {
            burst_count = 0;
            tokio::task::yield_now().await;
        }
    };

    match terminal_reason {
        IoCloseReason::SystemShutdown => inner.retire_writes_on_system_shutdown(),
        IoCloseReason::LocalClosed if inner.local_exit_draining.load(Ordering::Acquire) => {
            inner.retire_writes_on_local_exit();
        }
        ref other => inner.close_with_reason(other.clone()),
    }
    drop(socket);
    drop(slab);
    if terminal_reason == IoCloseReason::SystemShutdown || shutdown_check.is_triggered() {
        if inner.ack_writes {
            while let Ok((peer_addr, written)) = inner.ack_queue.pop() {
                let msg = (map_event)(UdpEvent::Sent {
                    id,
                    peer_addr,
                    written,
                });
                let _ = anon_mail(msg).send(&target);
            }
        }
        let closed_msg = (map_event)(UdpEvent::Closed {
            id,
            reason: terminal_reason,
        });
        let _ = anon_mail(closed_msg).send(&target);
    } else {
        let mut shutdown_fired = false;
        if inner.ack_writes {
            while let Ok((peer_addr, written)) = inner.ack_queue.pop() {
                let msg = (map_event)(UdpEvent::Sent {
                    id,
                    peer_addr,
                    written,
                });
                let ok = tokio::select! {
                    biased;
                    _ = shutdown_wait.as_mut() => {
                        shutdown_fired = true;
                        false
                    }
                    res = anon_mail(msg).send_async(&target) => res.is_ok(),
                };
                if !ok {
                    break;
                }
            }
        }
        let closed_msg = (map_event)(UdpEvent::Closed {
            id,
            reason: terminal_reason,
        });
        if shutdown_fired || shutdown_check.is_triggered() {
            let _ = anon_mail(closed_msg).send(&target);
        } else {
            tokio::select! {
                biased;
                _ = shutdown_wait.as_mut() => {}
                _ = anon_mail(closed_msg).send_async(&target) => {}
            }
        }
    }
}

/// High-performance UDP server & client endpoint builder delivering zero-copy
/// slab-pooled [`UdpEvent`]s into any RAF [`OneWayTarget`].
pub struct UdpEndpoint;

impl UdpEndpoint {
    /// Binds a **connectionless** UDP server / peer socket (`recv_from` / `send_to`).
    pub async fn bind<T, M, F>(
        system: &ActorSystem,
        bind_addr: SocketAddr,
        config: UdpConfig,
        target: T,
        map_event: F,
    ) -> Result<UdpHandle, ActorError>
    where
        M: Send + 'static,
        T: OneWayTarget<M>,
        F: FnMut(UdpEvent) -> M + Send + 'static,
    {
        if system.is_shutting_down() {
            return Err(ActorError::new(ErrorCode::ActorSystemShutdown));
        }
        config.validate()?;

        let rt_handle = system.handle();
        let (socket, local_addr) = bind_udp_socket2(
            &rt_handle,
            bind_addr,
            config.reuse_address,
            config.reuse_port,
        )?;
        Self::spawn_pumps(system, socket, local_addr, None, config, target, map_event)
    }

    /// Binds a local socket and establishes a **connected** UDP client filtered
    /// by the OS kernel to `remote_addr` (`recv` / `send`).
    pub async fn connect<T, M, F>(
        system: &ActorSystem,
        bind_addr: SocketAddr,
        remote_addr: SocketAddr,
        config: UdpConfig,
        target: T,
        map_event: F,
    ) -> Result<UdpHandle, ActorError>
    where
        M: Send + 'static,
        T: OneWayTarget<M>,
        F: FnMut(UdpEvent) -> M + Send + 'static,
    {
        if system.is_shutting_down() {
            return Err(ActorError::new(ErrorCode::ActorSystemShutdown));
        }
        config.validate()?;

        let rt_handle = system.handle();
        let (socket, bound_local_addr) = bind_udp_socket2(
            &rt_handle,
            bind_addr,
            config.reuse_address,
            config.reuse_port,
        )?;
        socket.connect(remote_addr).await.map_err(|err| {
            ActorError::with_message(
                ErrorCode::RemoteLinkUnreachable,
                format!("UDP connect to {remote_addr} failed: {err}"),
            )
        })?;
        // Refresh local_addr after connect() so `0.0.0.0:port` resolves to the
        // kernel-selected interface address for `remote_addr`.
        let local_addr = socket.local_addr().unwrap_or(bound_local_addr);
        Self::spawn_pumps(
            system,
            socket,
            local_addr,
            Some(remote_addr),
            config,
            target,
            map_event,
        )
    }

    /// Resolves `(host, port)` asynchronously (selecting an address matching
    /// `bind_addr`'s IPv4/IPv6 family) and establishes a **connected** UDP client.
    pub async fn connect_host<T, M, F>(
        system: &ActorSystem,
        bind_addr: SocketAddr,
        host: &str,
        port: u16,
        config: UdpConfig,
        target: T,
        map_event: F,
    ) -> Result<UdpHandle, ActorError>
    where
        M: Send + 'static,
        T: OneWayTarget<M>,
        F: FnMut(UdpEvent) -> M + Send + 'static,
    {
        if system.is_shutting_down() {
            return Err(ActorError::new(ErrorCode::ActorSystemShutdown));
        }
        config.validate()?;
        validate_io_host(host)?;

        // Fast path for IP literals (`IO-P6`): avoid spawning a blocking DNS lookup thread.
        if let Ok(ip) = host.parse::<IpAddr>() {
            return Self::connect(
                system,
                bind_addr,
                SocketAddr::new(ip, port),
                config,
                target,
                map_event,
            )
            .await;
        }

        let mut shutdown_sig = system.shutdown_signal();
        let mut addrs = tokio::select! {
            biased;
            _ = shutdown_sig.wait() => {
                return Err(ActorError::new(ErrorCode::ActorSystemShutdown));
            }
            res = tokio::time::timeout(Duration::from_secs(10), tokio::net::lookup_host((host, port))) => {
                res.map_err(|_| {
                    ActorError::with_message(
                        ErrorCode::ConnectionTimeout,
                        format!("UDP DNS lookup for `{host}:{port}` timed out"),
                    )
                })?
                .map_err(|err| {
                    ActorError::with_message(
                        ErrorCode::RemoteLinkUnreachable,
                        format!("UDP DNS lookup for `{host}:{port}` failed: {err}"),
                    )
                })?
            }
        };

        let want_v6 = bind_addr.is_ipv6();
        let mut fallback = None;
        let mut chosen = None;
        for addr in &mut addrs {
            if addr.is_ipv6() == want_v6 {
                chosen = Some(addr);
                break;
            }
            if fallback.is_none() {
                fallback = Some(addr);
            }
        }
        let remote_addr = chosen.or(fallback).ok_or_else(|| {
            ActorError::with_message(
                ErrorCode::RemoteLinkUnreachable,
                format!("UDP DNS lookup for `{host}:{port}` returned no addresses"),
            )
        })?;

        Self::connect(system, bind_addr, remote_addr, config, target, map_event).await
    }

    fn spawn_pumps<T, M, F>(
        system: &ActorSystem,
        socket: Arc<UdpSocket>,
        local_addr: SocketAddr,
        connected_peer: Option<SocketAddr>,
        config: UdpConfig,
        target: T,
        map_event: F,
    ) -> Result<UdpHandle, ActorError>
    where
        M: Send + 'static,
        T: OneWayTarget<M>,
        F: FnMut(UdpEvent) -> M + Send + 'static,
    {
        let id = allocate_datagram_id();
        let read_control = ReadControlHandle::new(
            ReadPolicy::AtMost(config.max_datagram_size),
            config.start_halted,
        );
        let writer_socket = Arc::clone(&socket);
        let reader_socket = Arc::clone(&socket);
        let inner = Arc::new(UdpInner {
            id,
            local_addr,
            connected_peer,
            max_datagram_size: config.max_datagram_size,
            ack_writes: config.ack_writes,
            socket: std::sync::RwLock::new(Some(socket)),
            write_queue: BoundedIoWriteQueue::new(
                config.max_write_queue_datagrams,
                config.max_write_queue_bytes,
            ),
            // Lazy unbounded queue strictly admission-bounded via
            // `write_queue.queued_items` permits: 0 upfront allocation on idle
            // endpoints and zero silent ack drops under slow consumers (`R03`, `R13`).
            ack_queue: ConcurrentQueue::unbounded(),
            ack_wake: Notify::new(),
            read_control,
            writer_exited: AtomicBool::new(false),
            local_exit_draining: AtomicBool::new(false),
            close_reason: Mutex::new(None),
            close_wake: Notify::new(),
            system: system.internal_view(),
        });

        let exit_guard = UdpWriterExitGuard {
            inner: Arc::clone(&inner),
            reason: IoCloseReason::LocalClosed,
        };
        let reader_inner = Arc::clone(&inner);
        let writer_ok = system.spawn_io_task(run_udp_writer_loop(exit_guard, writer_socket));
        if !writer_ok {
            inner.close_with_reason(IoCloseReason::SystemShutdown);
            return Err(ActorError::new(ErrorCode::ActorSystemShutdown));
        }
        let reader_ok = system.spawn_io_task(run_udp_reader_loop(
            reader_inner,
            reader_socket,
            config.max_datagram_size,
            config.read_pool_capacity,
            target,
            map_event,
        ));
        if !reader_ok {
            inner.close_with_reason(IoCloseReason::SystemShutdown);
            return Err(ActorError::new(ErrorCode::ActorSystemShutdown));
        }

        Ok(UdpHandle { inner })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::actor::{Actor, Context};
    use crate::id::{CodecId, ProtocolId, ProtocolVersion};
    use crate::protocol::{Payload, Protocol, stable_protocol_id};
    use crate::request::promise::RawReplyRoute;
    use std::sync::mpsc;

    #[derive(Debug)]
    enum NullUdpProto {
        Event,
    }

    impl Protocol for NullUdpProto {
        const WIRE_NAME: &'static str = "raf.test.io.udp.null";
        const PROTOCOL_ID: ProtocolId = stable_protocol_id(Self::WIRE_NAME);
        const PROTOCOL_VERSION: ProtocolVersion = ProtocolVersion::V1;
        const CODEC_ID: CodecId = CodecId::WINCODE_SERDE;
        type BlockingMessage = Self;
        fn into_blocking_message(payload: Payload<Self>, _: Option<RawReplyRoute>) -> Self {
            match payload {
                Payload::Owned(v) => v,
                Payload::Shared(_) => Self::Event,
            }
        }
    }

    impl crate::protocol::OneWayMessage<NullUdpProto> for NullUdpProto {
        fn into_protocol(self) -> NullUdpProto {
            self
        }
    }

    struct NullUdpActor;
    impl Actor for NullUdpActor {
        type Protocol = NullUdpProto;
    }

    impl crate::actor::HandlerDispatch for NullUdpActor {
        const IS_SYNC: bool = true;
        const MODE: crate::actor::DispatchMode = crate::actor::DispatchMode::AllSync;

        fn dispatch_sync(
            &mut self,
            _ctx: &mut Context<Self>,
            _payload: Payload<Self::Protocol>,
            _reply_route: Option<RawReplyRoute>,
        ) {
        }

        async fn dispatch_async(
            &mut self,
            _ctx: &mut Context<Self>,
            _payload: Payload<Self::Protocol>,
            _reply_route: Option<RawReplyRoute>,
        ) {
        }
    }

    #[tokio::test]
    async fn bug01_udp_graceful_close_flushes_in_flight_tail_datagram_under_enqueue_race() {
        let sys = ActorSystem::new(Default::default()).unwrap();
        let peer_sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let peer_addr = peer_sock.local_addr().unwrap();

        let sink = sys.spawn_ready(NullUdpActor).await.unwrap();
        let udp = UdpEndpoint::connect(
            &sys,
            "127.0.0.1:0".parse().unwrap(),
            peer_addr,
            UdpConfig::default(),
            sink.recipient(),
            |_| NullUdpProto::Event,
        )
        .await
        .unwrap();

        let payload = Bytes::from_static(b"bug01-udp-tail-datagram");
        let (entered_tx, entered_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel();
        let inner_prod = Arc::clone(&udp.inner);
        let payload_prod = payload.clone();
        let prod = std::thread::spawn(move || {
            inner_prod
                .write_queue
                .try_push_or_return_with_before_push_hook(
                    OutboundDatagram {
                        data: payload_prod.clone(),
                        target: Some(peer_addr),
                    },
                    payload_prod.len(),
                    || {
                        entered_tx.send(()).unwrap();
                        release_rx.recv().unwrap();
                    },
                )
                .map_err(|(e, _)| e)
                .unwrap();
        });

        // Producer holds `IoEnqueueGuard` with empty queue.
        entered_rx.recv().unwrap();
        assert!(udp.inner.write_queue.has_active_enqueuers());
        assert!(udp.inner.write_queue.is_empty());

        // Trigger graceful UDP write retirement (same drain path as local exit & shutdown).
        udp.inner.retire_writes_on_local_exit();

        // Deterministically confirm `drain_udp_writes_on_shutdown` observed the
        // active enqueuer, did NOT exit early, and armed writer sleep.
        let dl = tokio::time::Instant::now() + Duration::from_secs(3);
        while !(udp.inner.write_queue.is_writes_retired()
            && udp.inner.write_queue.is_writer_sleeping())
        {
            assert!(
                tokio::time::Instant::now() < dl,
                "BUG-01 UDP: writer exited prematurely or failed to arm sleep while enqueuer was active"
            );
            assert!(
                !udp.inner.write_queue.is_closed(),
                "BUG-01 UDP: writer closed queue before active enqueuer finished"
            );
            tokio::task::yield_now().await;
        }

        // Release producer: pushes tail datagram and drops `IoEnqueueGuard` -> wakes writer.
        release_tx.send(()).unwrap();
        prod.join().unwrap();

        let mut buf = [0u8; 64];
        let (n, _from) =
            tokio::time::timeout(Duration::from_secs(5), peer_sock.recv_from(&mut buf))
                .await
                .expect("BUG-01 UDP: peer timed out waiting for tail datagram")
                .unwrap();
        assert_eq!(
            &buf[..n],
            payload.as_ref(),
            "BUG-01 UDP: peer must receive the in-flight tail datagram"
        );

        drop(udp);
        sys.shutdown().await.unwrap();
    }

    #[tokio::test]
    async fn bug06_udp_drain_respects_deadline_without_spinning_on_reserved_mpmc_slot() {
        // 1. Deadline enforcement with zero busy-spin while a producer is
        //    preempted after `BoundedMpmcRing` `tail` CAS and before `sequence.store`.
        {
            let sys = ActorSystem::new(Default::default()).unwrap();
            let peer_sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let peer_addr = peer_sock.local_addr().unwrap();
            let local_sock = Arc::new(tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap());
            let inner = Arc::new(UdpInner {
                id: allocate_datagram_id(),
                local_addr: local_sock.local_addr().unwrap(),
                connected_peer: Some(peer_addr),
                max_datagram_size: 1472,
                ack_writes: false,
                socket: std::sync::RwLock::new(Some(Arc::clone(&local_sock))),
                write_queue: BoundedIoWriteQueue::new(16, 64 * 1024),
                ack_queue: ConcurrentQueue::unbounded(),
                ack_wake: Notify::new(),
                read_control: ReadControlHandle::new(ReadPolicy::AtMost(1472), false),
                writer_exited: AtomicBool::new(false),
                local_exit_draining: AtomicBool::new(false),
                close_reason: Mutex::new(None),
                close_wake: Notify::new(),
                system: sys.internal_view(),
            });

            let (entered_tx, entered_rx) = mpsc::channel();
            let (release_tx, release_rx) = mpsc::channel();
            let inner_prod = Arc::clone(&inner);
            let prod = std::thread::spawn(move || {
                let payload = Bytes::from_static(b"bug06-udp-stalled");
                let _ = inner_prod
                    .write_queue
                    .try_push_or_return_with_after_ring_reserve_hook(
                        OutboundDatagram {
                            data: payload.clone(),
                            target: Some(peer_addr),
                        },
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
            let sock_drain = Arc::clone(&local_sock);
            let start = tokio::time::Instant::now();
            let drain_task = tokio::spawn(async move {
                let mut close_notified = std::pin::pin!(inner_drain.close_wake.notified());
                close_notified.as_mut().enable();
                let deadline = tokio::time::Instant::now() + Duration::from_millis(200);
                drain_udp_writes_on_shutdown(
                    &inner_drain,
                    &sock_drain,
                    deadline,
                    &mut close_notified,
                )
                .await;
            });

            // Deterministically verify the drain loop went to async sleep
            // instead of busy-spinning on `!is_empty()`.
            let dl_sleep = tokio::time::Instant::now() + Duration::from_secs(1);
            while !inner.write_queue.is_writer_sleeping() {
                assert!(
                    tokio::time::Instant::now() < dl_sleep,
                    "BUG-06 UDP: drain loop must sleep rather than busy-spin on reserved slot"
                );
                tokio::task::yield_now().await;
            }

            // Drain MUST return right at its 200ms deadline even though the
            // producer is still blocked past `tail` CAS.
            tokio::time::timeout(Duration::from_millis(800), drain_task)
                .await
                .expect("BUG-06 UDP: drain_udp_writes_on_shutdown exceeded deadline")
                .unwrap();
            let elapsed = start.elapsed();
            assert!(
                elapsed >= Duration::from_millis(150) && elapsed < Duration::from_millis(800),
                "BUG-06 UDP: unexpected drain elapsed={elapsed:?}"
            );

            release_tx.send(()).unwrap();
            prod.join().unwrap();
            sys.shutdown().await.unwrap();
        }

        // 2. Wakeup & tail-datagram delivery when the preempted producer
        //    resumes and publishes BEFORE the shutdown deadline.
        {
            let sys = ActorSystem::new(Default::default()).unwrap();
            let peer_sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let peer_addr = peer_sock.local_addr().unwrap();
            let sink = sys.spawn_ready(NullUdpActor).await.unwrap();
            let udp = UdpEndpoint::connect(
                &sys,
                "127.0.0.1:0".parse().unwrap(),
                peer_addr,
                UdpConfig::default(),
                sink.recipient(),
                |_| NullUdpProto::Event,
            )
            .await
            .unwrap();

            let payload = Bytes::from_static(b"bug06-udp-recovered-tail");
            let (entered_tx, entered_rx) = mpsc::channel();
            let (release_tx, release_rx) = mpsc::channel();
            let inner_prod = Arc::clone(&udp.inner);
            let payload_prod = payload.clone();
            let prod = std::thread::spawn(move || {
                inner_prod
                    .write_queue
                    .try_push_or_return_with_after_ring_reserve_hook(
                        OutboundDatagram {
                            data: payload_prod.clone(),
                            target: Some(peer_addr),
                        },
                        payload_prod.len(),
                        move || {
                            entered_tx.send(()).unwrap();
                            release_rx.recv().unwrap();
                        },
                    )
                    .map_err(|(e, _)| e)
                    .unwrap();
            });

            entered_rx.recv().unwrap();
            assert!(!udp.inner.write_queue.is_empty());
            assert!(!udp.inner.write_queue.has_ready_item());

            udp.inner.retire_writes_on_local_exit();
            let dl = tokio::time::Instant::now() + Duration::from_secs(2);
            while !(udp.inner.write_queue.is_writes_retired()
                && udp.inner.write_queue.is_writer_sleeping())
            {
                assert!(
                    tokio::time::Instant::now() < dl,
                    "BUG-06 UDP recovery: writer must sleep while slot is unpublished"
                );
                tokio::task::yield_now().await;
            }

            release_tx.send(()).unwrap();
            prod.join().unwrap();

            let mut buf = [0u8; 64];
            let (n, _) =
                tokio::time::timeout(Duration::from_secs(3), peer_sock.recv_from(&mut buf))
                    .await
                    .expect("BUG-06 UDP recovery: peer timed out waiting for recovered datagram")
                    .unwrap();
            assert_eq!(&buf[..n], payload.as_ref());

            drop(udp);
            sys.shutdown().await.unwrap();
        }
    }
}
