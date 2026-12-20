//! Explicit runtime, blocking, remote transport, and TLS configuration structs.
//!
//! RAF intentionally avoids CLI parsers, configuration files, and environment
//! variable magic. All settings are passed explicitly via Rust structs and
//! validated upfront via `validate()`.

#[cfg(feature = "tls")]
use std::fmt;
#[cfg(feature = "tls")]
use std::fs;
#[cfg(feature = "tls")]
use std::io;
#[cfg(feature = "remote")]
use std::net::SocketAddr;
#[cfg(feature = "tls")]
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

#[cfg(feature = "tls")]
use rustls_pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject};
#[cfg(feature = "tls")]
use tokio_rustls::rustls;

#[cfg(feature = "tls")]
use crate::constants::DEFAULT_TLS_ALPN;
use crate::constants::{
    DEFAULT_BATCH_SIZE, DEFAULT_BLOCKING_STACK_SIZE, DEFAULT_CONNECTION_TIMEOUT,
    DEFAULT_HEARTBEAT_INTERVAL, DEFAULT_MAX_FRAME_SIZE, DEFAULT_MAX_SYSTEM_PENDING_REQUESTS,
    DEFAULT_MAX_USER_PENDING_REQUESTS_PER_ENDPOINT, DEFAULT_MAX_WRITE_QUEUE_BYTES,
    DEFAULT_MAX_WRITE_QUEUE_FRAMES, DEFAULT_RAF_HANDSHAKE_TIMEOUT, DEFAULT_REMOTE_LOOKUP_TIMEOUT,
    DEFAULT_REMOTE_SPAWN_MAX_INIT_TIMEOUT, DEFAULT_REMOTE_SPAWN_MAX_TOMBSTONES,
    DEFAULT_REMOTE_SPAWN_RESPONSE_WRITE_TIMEOUT, DEFAULT_REMOTE_SPAWN_TOMBSTONE_TTL,
    DEFAULT_SHUTDOWN_TIMEOUT, DEFAULT_TCP_CONNECT_TIMEOUT, DEFAULT_TLS_HANDSHAKE_TIMEOUT,
    HARD_MAX_FRAME_SIZE,
};
#[cfg(feature = "remote")]
use crate::constants::{
    DEFAULT_CONNECT_MAX_ATTEMPTS, DEFAULT_RETRY_BACKOFF_MULTIPLIER, DEFAULT_RETRY_INITIAL_BACKOFF,
    DEFAULT_RETRY_JITTER_PERCENT, DEFAULT_RETRY_MAX_BACKOFF,
};
use crate::error::{ActorError, ErrorCode};
use crate::id::{ApplicationId, NodeIdGenerator};
use crate::runtime::clock::Clock;

// ── ActorSystemConfig ────────────────────────────────────────────────────────

/// Top-level configuration for creating an `ActorSystem`.
#[derive(Clone, Debug)]
#[cfg_attr(feature = "serde-config", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "serde-config", serde(default))]
pub struct ActorSystemConfig {
    /// Optional human-readable stable node name for diagnostics and logging
    /// (`system.node_name()`). Never used as a routing identity.
    pub node_name: Option<String>,
    /// Cluster/application namespace identifier checked during remote handshake.
    pub application_id: ApplicationId,
    /// Number of Tokio worker threads when creating an Owned runtime.
    /// `None` defaults to `std::thread::available_parallelism()`.
    pub worker_threads: Option<usize>,
    /// Maximum envelopes processed per actor turn before `yield_now()`.
    pub batch_size: usize,
    /// Default bounded mailbox capacity for newly spawned actors (`None` = unbounded).
    pub default_mailbox_capacity: Option<usize>,
    /// Per-endpoint user pending request limit (internal quota of 128 is added separately).
    pub max_user_pending_requests_per_endpoint: usize,
    /// Limit for immediate user requests across endpoints. Scheduled requests
    /// have a separate pool of the same size. This also caps reserved service
    /// slots (including completed replies awaiting consumption).
    pub max_system_pending_requests: usize,
    /// Overall graceful shutdown timeout (`Draining -> Kill -> Join`).
    pub shutdown_timeout: Duration,
    /// Interval between remote connection `Ping` frames.
    pub heartbeat_interval: Duration,
    /// Duration without any valid inbound frame before closing a connection.
    pub connection_timeout: Duration,
    /// Maximum allowed total frame size (must be `<= HARD_MAX_FRAME_SIZE`).
    pub max_frame_size: usize,
    /// Maximum number of queued `High` + `Normal` outbound frames per connection.
    pub max_write_queue_frames: usize,
    /// Maximum total queued `High` + `Normal` outbound bytes per connection
    /// (must be `>= max_frame_size`).
    pub max_write_queue_bytes: usize,
    /// Default TCP connect timeout.
    pub tcp_connect_timeout: Duration,
    /// Default TLS handshake timeout.
    pub tls_handshake_timeout: Duration,
    /// Default RAF protocol handshake timeout.
    pub raf_handshake_timeout: Duration,
    /// Default overall timeout for `remote_actor` and `remote_lookup`.
    pub remote_lookup_timeout: Duration,
    /// Server-side maximum initialization timeout for remote spawn (`on_start`).
    pub remote_spawn_max_init_timeout: Duration,
    /// Timeout for flushing a successful remote spawn response frame.
    pub remote_spawn_response_write_timeout: Duration,
    /// Retention TTL for `SpawnId` idempotency tombstones.
    pub remote_spawn_tombstone_ttl: Duration,
    /// Maximum number of `SpawnId` tombstones tracked per node.
    pub remote_spawn_max_tombstones: usize,
    /// When `true`, `ActorSystem::open()` / `publish*()` rejects
    /// `ApplicationId::DEFAULT` (`0`) with `ErrorCode::InvalidArgument` to
    /// prevent accidental cross-cluster connections in production (default: `false`).
    pub require_application_id_on_open: bool,
    /// Optional inbound frame payload byte threshold above which `OneWay` and
    /// `Request` payload decoding is offloaded from the connection reader loop
    /// onto Tokio's blocking pool while preserving strict `(source, dest)` FIFO
    /// ordering (`None` = inline decoding with zero thread-hop latency; default: `None`).
    pub large_frame_decode_offload_bytes: Option<usize>,
    /// Batch sampling bitmask for `raf.actor.batch_duration_seconds` histogram
    /// when `feature = "metrics"` is enabled (`0x3F` = sample 1 in 64 batches;
    /// `0` = measure every batch; ignored when `metrics` is disabled).
    pub metrics_sample_rate_mask: u32,
    /// Opt-in multi-hop indirect relay routing via `FrameKind::ReservedRouted (0xFF)`
    /// (`S59`, default: `false` so nodes never act as open relays unless explicitly configured).
    pub allow_indirect_routing: bool,
    /// Maximum hop TTL permitted for `FrameKind::ReservedRouted (0xFF)` frames
    /// (`S59`, default: `4`, valid range: `1..=8`).
    pub max_route_hops: u8,
    /// Optional injected system [`Clock`] (e.g. `MockClock` for deterministic tests).
    #[cfg_attr(feature = "serde-config", serde(skip))]
    pub clock: Option<Arc<dyn Clock>>,
    /// Optional injected [`NodeIdGenerator`] for deterministic test node IDs.
    #[cfg_attr(feature = "serde-config", serde(skip))]
    pub node_id_generator: Option<Arc<dyn NodeIdGenerator>>,
}

impl Default for ActorSystemConfig {
    fn default() -> Self {
        Self {
            node_name: None,
            application_id: ApplicationId::DEFAULT,
            worker_threads: None,
            batch_size: DEFAULT_BATCH_SIZE,
            default_mailbox_capacity: None,
            max_user_pending_requests_per_endpoint: DEFAULT_MAX_USER_PENDING_REQUESTS_PER_ENDPOINT,
            max_system_pending_requests: DEFAULT_MAX_SYSTEM_PENDING_REQUESTS,
            shutdown_timeout: DEFAULT_SHUTDOWN_TIMEOUT,
            heartbeat_interval: DEFAULT_HEARTBEAT_INTERVAL,
            connection_timeout: DEFAULT_CONNECTION_TIMEOUT,
            max_frame_size: DEFAULT_MAX_FRAME_SIZE,
            max_write_queue_frames: DEFAULT_MAX_WRITE_QUEUE_FRAMES,
            max_write_queue_bytes: DEFAULT_MAX_WRITE_QUEUE_BYTES,
            tcp_connect_timeout: DEFAULT_TCP_CONNECT_TIMEOUT,
            tls_handshake_timeout: DEFAULT_TLS_HANDSHAKE_TIMEOUT,
            raf_handshake_timeout: DEFAULT_RAF_HANDSHAKE_TIMEOUT,
            remote_lookup_timeout: DEFAULT_REMOTE_LOOKUP_TIMEOUT,
            remote_spawn_max_init_timeout: DEFAULT_REMOTE_SPAWN_MAX_INIT_TIMEOUT,
            remote_spawn_response_write_timeout: DEFAULT_REMOTE_SPAWN_RESPONSE_WRITE_TIMEOUT,
            remote_spawn_tombstone_ttl: DEFAULT_REMOTE_SPAWN_TOMBSTONE_TTL,
            remote_spawn_max_tombstones: DEFAULT_REMOTE_SPAWN_MAX_TOMBSTONES,
            require_application_id_on_open: false,
            large_frame_decode_offload_bytes: None,
            metrics_sample_rate_mask: 0x3F,
            allow_indirect_routing: false,
            max_route_hops: 4,
            clock: None,
            node_id_generator: None,
        }
    }
}

impl ActorSystemConfig {
    /// Returns a production-hardened configuration preset for cluster
    /// `application_id` (`require_application_id_on_open = true`, bounded
    /// default mailbox capacity `4_096` auto-upgrading to `BoundedMpmcRing`).
    #[inline]
    pub fn production_defaults(application_id: ApplicationId) -> Self {
        Self {
            application_id,
            require_application_id_on_open: true,
            default_mailbox_capacity: Some(4_096),
            ..Self::default()
        }
    }
    /// Validates all invariants on this configuration before system startup.
    ///
    /// Enforced hard invariants include:
    /// - `batch_size >= 1`
    /// - `worker_threads` (if set) `>= 1`
    /// - `default_mailbox_capacity` (if set) `>= 1`
    /// - `max_user_pending_requests_per_endpoint >= 1` and `max_system_pending_requests >= 1`
    /// - `heartbeat_interval > 0` and `connection_timeout > heartbeat_interval`
    /// - `1 <= max_frame_size <= HARD_MAX_FRAME_SIZE` (64 MiB)
    /// - `max_write_queue_frames >= 1` and `max_write_queue_bytes >= max_frame_size`
    /// - all timeout durations `> 0` and `remote_spawn_max_tombstones >= 1`
    pub fn validate(&self) -> Result<(), ActorError> {
        if let Some(workers) = self.worker_threads
            && workers == 0
        {
            return Err(invalid_arg("worker_threads must be >= 1"));
        }
        if self.batch_size == 0 {
            return Err(invalid_arg("batch_size must be >= 1"));
        }
        if let Some(cap) = self.default_mailbox_capacity {
            if cap == 0 {
                return Err(invalid_arg("default_mailbox_capacity must be >= 1"));
            }
            if cap > crate::lockfree::MAX_MPMC_RING_CAPACITY {
                return Err(invalid_arg(format!(
                    "default_mailbox_capacity ({cap}) exceeds maximum supported capacity ({})",
                    crate::lockfree::MAX_MPMC_RING_CAPACITY
                )));
            }
        }
        if self.max_user_pending_requests_per_endpoint == 0 {
            return Err(invalid_arg(
                "max_user_pending_requests_per_endpoint must be >= 1",
            ));
        }
        if self.max_system_pending_requests == 0 {
            return Err(invalid_arg("max_system_pending_requests must be >= 1"));
        }
        if self.shutdown_timeout.is_zero() {
            return Err(invalid_arg("shutdown_timeout must be > 0"));
        }
        if self.heartbeat_interval.is_zero() {
            return Err(invalid_arg("heartbeat_interval must be > 0"));
        }
        if self.connection_timeout <= self.heartbeat_interval {
            return Err(invalid_arg(
                "connection_timeout must be strictly greater than heartbeat_interval",
            ));
        }
        if self.max_frame_size == 0 {
            return Err(invalid_arg("max_frame_size must be >= 1"));
        }
        if self.max_frame_size > HARD_MAX_FRAME_SIZE {
            return Err(invalid_arg(format!(
                "max_frame_size ({}) exceeds HARD_MAX_FRAME_SIZE ({HARD_MAX_FRAME_SIZE})",
                self.max_frame_size
            )));
        }
        if self.max_write_queue_frames == 0 {
            return Err(invalid_arg("max_write_queue_frames must be >= 1"));
        }
        if self.max_write_queue_bytes < self.max_frame_size {
            return Err(invalid_arg(format!(
                "max_write_queue_bytes ({}) must be >= max_frame_size ({})",
                self.max_write_queue_bytes, self.max_frame_size
            )));
        }
        if self.tcp_connect_timeout.is_zero() {
            return Err(invalid_arg("tcp_connect_timeout must be > 0"));
        }
        if self.tls_handshake_timeout.is_zero() {
            return Err(invalid_arg("tls_handshake_timeout must be > 0"));
        }
        if self.raf_handshake_timeout.is_zero() {
            return Err(invalid_arg("raf_handshake_timeout must be > 0"));
        }
        if self.remote_lookup_timeout.is_zero() {
            return Err(invalid_arg("remote_lookup_timeout must be > 0"));
        }
        if self.remote_spawn_max_init_timeout.is_zero() {
            return Err(invalid_arg("remote_spawn_max_init_timeout must be > 0"));
        }
        if self.remote_spawn_response_write_timeout.is_zero() {
            return Err(invalid_arg(
                "remote_spawn_response_write_timeout must be > 0",
            ));
        }
        if self.remote_spawn_tombstone_ttl.is_zero() {
            return Err(invalid_arg("remote_spawn_tombstone_ttl must be > 0"));
        }
        if self.remote_spawn_max_tombstones == 0 {
            return Err(invalid_arg("remote_spawn_max_tombstones must be >= 1"));
        }
        if let Some(threshold) = self.large_frame_decode_offload_bytes
            && threshold == 0
        {
            return Err(invalid_arg(
                "large_frame_decode_offload_bytes must be >= 1 when specified",
            ));
        }
        if !(1..=8).contains(&self.max_route_hops) {
            return Err(invalid_arg(format!(
                "max_route_hops ({}) must be in 1..=8",
                self.max_route_hops
            )));
        }
        Ok(())
    }
}

// ── MailboxPolicy & SpawnOptions ─────────────────────────────────────────────

/// Backend queue strategy for an actor's business (`High`/`Normal`) mailbox.
///
/// Regardless of policy, [`ActorRef<P>`](crate::ActorRef) preserves the exact
/// same type signature with zero generic pollution, and `Control`/`Response`
/// channels remain unbounded.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
#[cfg_attr(feature = "serde-config", derive(serde::Serialize, serde::Deserialize))]
pub enum MailboxPolicy {
    /// Default strict-FIFO policy:
    /// - When unbounded (`capacity == None`): uses `concurrent-queue`
    ///   (strict global linearizable FIFO across Tokio worker migrations,
    ///   ~0 B retained heap after drain).
    /// - When bounded with `capacity <= 4_096` and upfront ring preallocation
    ///   within `512 KiB`: automatically uses [`crate::lockfree::BoundedMpmcRing`]
    ///   for strict global FIFO with zero post-construction heap allocations
    ///   (+34.7% geomean / 2.7× 1p1c); larger capacities or message payloads fall
    ///   back to `concurrent-queue`.
    #[default]
    StrictFifo,
    /// Explicitly selects a pre-allocated bounded lock-free MPMC ring buffer
    /// ([`crate::lockfree::BoundedMpmcRing`]) with the given business capacity
    /// (`>= 1`), strict global linearizable FIFO, and zero post-construction
    /// heap allocations on the hot path.
    BoundedRing(usize),
    /// Opt-in high-throughput thread-sharded lock-free MPSC queue
    /// ([`crate::lockfree::ShardedMpsc`], 3.5×–8.3× throughput / 101× lower
    /// 64p1c producer p99 latency).
    ///
    /// Shards producers by OS thread ID (FIFO per OS thread, non-linearizable
    /// across Tokio worker migrations) and retains `O(P)` per-thread sub-queue
    /// memory (~3.5 KiB per active producer thread). Best suited for stateless
    /// or commutative hotspot actors (telemetry, aggregators, routers) or
    /// thread-pinned / single-threaded actors.
    UnorderedSharded,
}

impl MailboxPolicy {
    /// Validates this mailbox policy (e.g. `BoundedRing(cap)` requires
    /// `1 <= cap <= MAX_MPMC_RING_CAPACITY`).
    pub fn validate(&self) -> Result<(), ActorError> {
        if let Self::BoundedRing(cap) = *self {
            if cap == 0 {
                return Err(invalid_arg(
                    "MailboxPolicy::BoundedRing capacity must be >= 1",
                ));
            }
            if cap > crate::lockfree::MAX_MPMC_RING_CAPACITY {
                return Err(invalid_arg(
                    "MailboxPolicy::BoundedRing capacity exceeds MAX_MPMC_RING_CAPACITY (67108864)",
                ));
            }
        }
        Ok(())
    }
}

/// Per-actor spawn options for an event-based [`Actor`](crate::Actor).
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
#[cfg_attr(feature = "serde-config", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "serde-config", serde(default))]
pub struct SpawnOptions {
    /// Optional bounded mailbox capacity (`None` = inherit policy / system default).
    pub mailbox_capacity: Option<usize>,
    /// Optional mailbox queue backend override (`None` = inherit `P::MAILBOX_POLICY`).
    pub mailbox_policy: Option<MailboxPolicy>,
    /// When `true`, this actor is excluded from the initial user-actor drain
    /// phase during [`crate::ActorSystem::shutdown`], remaining alive and
    /// serving requests until all non-hidden user actors have exited (`CAF spawn<hidden>`).
    pub hidden: bool,
}

impl SpawnOptions {
    /// Creates a default `SpawnOptions` instance (unbounded/default capacity,
    /// protocol default `MailboxPolicy`, `hidden = false`).
    #[inline]
    pub const fn new() -> Self {
        Self {
            mailbox_capacity: None,
            mailbox_policy: None,
            hidden: false,
        }
    }

    /// Sets an explicit bounded mailbox capacity (`>= 1`) for this actor.
    #[inline]
    pub const fn capacity(mut self, cap: usize) -> Self {
        self.mailbox_capacity = Some(cap);
        self
    }

    /// Clears any explicit bounded mailbox capacity override (inheriting
    /// policy / system default).
    #[inline]
    pub const fn unbounded(mut self) -> Self {
        self.mailbox_capacity = None;
        self
    }

    /// Sets an explicit [`MailboxPolicy`] backend strategy for this actor.
    #[inline]
    pub const fn mailbox_policy(mut self, policy: MailboxPolicy) -> Self {
        self.mailbox_policy = Some(policy);
        self
    }

    /// Marks this actor as a `hidden` daemon actor that remains available
    /// throughout user-actor shutdown draining and is torn down immediately
    /// after all non-hidden user actors exit.
    #[inline]
    pub const fn hidden(mut self, hidden: bool) -> Self {
        self.hidden = hidden;
        self
    }

    /// Sets an explicit bounded mailbox capacity for this actor.
    #[inline]
    pub const fn with_mailbox_capacity(mut self, capacity: usize) -> Self {
        self.mailbox_capacity = Some(capacity);
        self
    }

    /// Sets an explicit [`MailboxPolicy`] backend strategy for this actor.
    #[inline]
    pub const fn with_mailbox_policy(mut self, policy: MailboxPolicy) -> Self {
        self.mailbox_policy = Some(policy);
        self
    }

    /// Validates this `SpawnOptions` instance.
    pub fn validate(&self) -> Result<(), ActorError> {
        if let Some(cap) = self.mailbox_capacity {
            if cap == 0 {
                return Err(invalid_arg("mailbox capacity must be >= 1 when specified"));
            }
            if cap > crate::lockfree::MAX_MPMC_RING_CAPACITY {
                return Err(invalid_arg(format!(
                    "mailbox capacity ({cap}) exceeds maximum supported capacity ({})",
                    crate::lockfree::MAX_MPMC_RING_CAPACITY
                )));
            }
        }
        if let Some(policy) = self.mailbox_policy {
            policy.validate()?;
            if let (MailboxPolicy::BoundedRing(_), Some(cap)) = (policy, self.mailbox_capacity) {
                MailboxPolicy::BoundedRing(cap).validate()?;
            }
        }
        Ok(())
    }
}

// ── BlockingOptions ──────────────────────────────────────────────────────────

/// Per-actor spawn options for a dedicated OS-thread `BlockingActor`.
#[derive(Clone, PartialEq, Eq, Debug)]
#[cfg_attr(feature = "serde-config", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "serde-config", serde(default))]
pub struct BlockingOptions {
    /// OS thread stack size in bytes (default: [`DEFAULT_BLOCKING_STACK_SIZE`], 2 MiB).
    pub stack_size: usize,
    /// Optional OS thread name for profiling/debugging.
    pub thread_name: Option<String>,
    /// Optional bounded mailbox capacity (`None` = use system default / unbounded).
    pub mailbox_capacity: Option<usize>,
    /// Optional mailbox queue backend override (`None` = inherit `P::MAILBOX_POLICY`).
    pub mailbox_policy: Option<MailboxPolicy>,
}

impl Default for BlockingOptions {
    fn default() -> Self {
        Self {
            stack_size: DEFAULT_BLOCKING_STACK_SIZE,
            thread_name: None,
            mailbox_capacity: None,
            mailbox_policy: None,
        }
    }
}

impl BlockingOptions {
    /// Sets the OS thread stack size in bytes.
    #[inline]
    pub const fn with_stack_size(mut self, stack_size: usize) -> Self {
        self.stack_size = stack_size;
        self
    }

    /// Sets the OS thread name.
    #[inline]
    pub fn with_thread_name(mut self, name: impl Into<String>) -> Self {
        self.thread_name = Some(name.into());
        self
    }

    /// Sets an explicit bounded mailbox capacity for this blocking actor.
    #[inline]
    pub const fn with_mailbox_capacity(mut self, capacity: usize) -> Self {
        self.mailbox_capacity = Some(capacity);
        self
    }

    /// Sets an explicit [`MailboxPolicy`] backend strategy for this blocking actor.
    #[inline]
    pub const fn with_mailbox_policy(mut self, policy: MailboxPolicy) -> Self {
        self.mailbox_policy = Some(policy);
        self
    }

    /// Validates this `BlockingOptions` instance.
    pub fn validate(&self) -> Result<(), ActorError> {
        if self.stack_size == 0 {
            return Err(invalid_arg("blocking stack_size must be >= 1"));
        }
        if let Some(ref name) = self.thread_name
            && name.contains('\0')
        {
            return Err(invalid_arg(
                "blocking thread_name must not contain interior NUL bytes",
            ));
        }
        if let Some(cap) = self.mailbox_capacity {
            if cap == 0 {
                return Err(invalid_arg("blocking mailbox_capacity must be >= 1"));
            }
            if cap > crate::lockfree::MAX_MPMC_RING_CAPACITY {
                return Err(invalid_arg(format!(
                    "blocking mailbox_capacity ({cap}) exceeds maximum supported capacity ({})",
                    crate::lockfree::MAX_MPMC_RING_CAPACITY
                )));
            }
        }
        if let Some(policy) = self.mailbox_policy {
            policy.validate()?;
            if let (MailboxPolicy::BoundedRing(_), Some(cap)) = (policy, self.mailbox_capacity) {
                MailboxPolicy::BoundedRing(cap).validate()?;
            }
        }
        Ok(())
    }
}

// ── Remote Configuration (feature = "remote") ────────────────────────────────

/// Listener transport selection (plain TCP or TLS/mTLS).
#[cfg(feature = "remote")]
#[derive(Debug)]
pub enum ListenTransport {
    /// Unencrypted TCP listener.
    Plain,
    /// TLS listener (upgrades to mandatory mTLS when `client_ca` is set).
    #[cfg(feature = "tls")]
    Tls(TlsServerConfig),
}

/// Configuration for `ActorSystem::open`.
#[cfg(feature = "remote")]
#[derive(Debug)]
pub struct ListenConfig {
    /// Local socket address to bind.
    pub bind_addr: SocketAddr,
    /// Optional externally reachable socket address advertised to remote peers.
    /// When `None`, the actual bound `local_addr` is advertised.
    pub advertised_addr: Option<SocketAddr>,
    /// Optional externally reachable DNS hostname + port advertised inside
    /// `WireActorRef` (`FLAG_HOST_ADDR`) for Kubernetes / container deployments.
    ///
    /// When `port == 0`, the actual bound ephemeral listener port is inherited.
    pub advertised_host: Option<(String, u16)>,
    /// Plain TCP or TLS transport settings.
    pub transport: ListenTransport,
}

#[cfg(feature = "remote")]
impl ListenConfig {
    /// Creates a plain TCP `ListenConfig` binding to `bind_addr`.
    #[inline]
    pub const fn tcp(bind_addr: SocketAddr) -> Self {
        Self {
            bind_addr,
            advertised_addr: None,
            advertised_host: None,
            transport: ListenTransport::Plain,
        }
    }

    /// Creates a TLS `ListenConfig` binding to `bind_addr`.
    #[cfg(feature = "tls")]
    #[inline]
    pub const fn tls(bind_addr: SocketAddr, tls: TlsServerConfig) -> Self {
        Self {
            bind_addr,
            advertised_addr: None,
            advertised_host: None,
            transport: ListenTransport::Tls(tls),
        }
    }

    /// Overrides the advertised socket address reported to remote peers.
    #[inline]
    pub const fn with_advertised_addr(mut self, addr: SocketAddr) -> Self {
        self.advertised_addr = Some(addr);
        self
    }

    /// Advertises a DNS hostname + port in `WireActorRef` for K8s / container
    /// deployments (pass `port = 0` to inherit the bound listener port).
    #[inline]
    pub fn with_advertised_host(mut self, host: impl Into<String>, port: u16) -> Self {
        self.advertised_host = Some((host.into(), port));
        self
    }

    /// Validates this `ListenConfig` (checking `advertised_addr` non-zero port
    /// and unicast routability, plus `advertised_host` RFC 1123 syntax and IP
    /// literal safety if set, matching `WireActorRef::decode_wire` — `G17-BUG-20`).
    pub fn validate(&self) -> Result<(), ActorError> {
        if let Some(adv) = self.advertised_addr {
            if adv.port() == 0 {
                return Err(invalid_arg(
                    "ListenConfig::advertised_addr port must be non-zero",
                ));
            }
            let check_ip = match adv.ip() {
                std::net::IpAddr::V6(v6) => {
                    v6.to_ipv4_mapped().map_or(adv.ip(), std::net::IpAddr::V4)
                }
                v4 => v4,
            };
            let is_broadcast = matches!(check_ip, std::net::IpAddr::V4(v4) if v4.is_broadcast());
            if check_ip.is_multicast() || is_broadcast {
                return Err(invalid_arg(format!(
                    "ListenConfig::advertised_addr IP {} cannot be multicast or broadcast",
                    adv.ip()
                )));
            }
            if self.advertised_host.is_none() && check_ip.is_unspecified() {
                return Err(invalid_arg(format!(
                    "ListenConfig::advertised_addr IP {} cannot be unspecified without advertised_host",
                    adv.ip()
                )));
            }
        }
        if let Some((ref host, _)) = self.advertised_host {
            crate::remote::dns::validate_hostname(host)?;
            let trimmed = host.trim();
            let raw_ip = trimmed.strip_suffix('.').unwrap_or(trimmed);
            if let Ok(parsed_ip) = raw_ip.parse::<std::net::IpAddr>() {
                let check_ip = match parsed_ip {
                    std::net::IpAddr::V6(v6) => {
                        v6.to_ipv4_mapped().map_or(parsed_ip, std::net::IpAddr::V4)
                    }
                    v4 => v4,
                };
                let is_broadcast =
                    matches!(check_ip, std::net::IpAddr::V4(v4) if v4.is_broadcast());
                if check_ip.is_unspecified() || check_ip.is_multicast() || is_broadcast {
                    return Err(invalid_arg(format!(
                        "ListenConfig::advertised_host IP literal `{host}` cannot be unspecified, multicast, or broadcast"
                    )));
                }
            }
        }
        Ok(())
    }
}

/// Client connection transport selection (plain TCP or TLS/mTLS).
#[cfg(feature = "remote")]
#[derive(Debug)]
pub enum ConnectTransport {
    /// Unencrypted TCP connection.
    Plain,
    /// TLS connection with mandatory certificate chain and SAN verification.
    #[cfg(feature = "tls")]
    Tls(TlsClientConfig),
}

/// Configuration for `ActorSystem::connect`, `connect_with_retry`, and
/// `remote_actor`.
#[cfg(feature = "remote")]
#[derive(Debug)]
pub struct ConnectConfig {
    /// Remote target endpoint (direct [`SocketAddr`] or DNS hostname + port).
    pub target: crate::remote::EndpointAddr,
    /// Plain TCP or TLS transport settings.
    pub transport: ConnectTransport,
    /// Optional override for TCP connect timeout.
    pub tcp_connect_timeout: Option<Duration>,
    /// Optional override for TLS handshake timeout.
    pub tls_handshake_timeout: Option<Duration>,
    /// Optional override for RAF protocol handshake timeout.
    pub raf_handshake_timeout: Option<Duration>,
    /// Optional override for the overall connect/lookup timeout.
    pub overall_timeout: Option<Duration>,
}

#[cfg(feature = "remote")]
impl ConnectConfig {
    /// Creates a plain TCP `ConnectConfig` targeting direct `SocketAddr`.
    #[inline]
    pub const fn tcp(addr: SocketAddr) -> Self {
        Self {
            target: crate::remote::EndpointAddr::Socket(addr),
            transport: ConnectTransport::Plain,
            tcp_connect_timeout: None,
            tls_handshake_timeout: None,
            raf_handshake_timeout: None,
            overall_timeout: None,
        }
    }

    /// Creates a plain TCP `ConnectConfig` targeting a DNS hostname + port.
    #[inline]
    pub fn tcp_host(host: impl Into<Arc<str>>, port: u16) -> Self {
        Self {
            target: crate::remote::EndpointAddr::Host {
                host: host.into(),
                port,
            },
            transport: ConnectTransport::Plain,
            tcp_connect_timeout: None,
            tls_handshake_timeout: None,
            raf_handshake_timeout: None,
            overall_timeout: None,
        }
    }

    /// Creates a TLS `ConnectConfig` targeting direct `SocketAddr`.
    #[cfg(feature = "tls")]
    #[inline]
    pub const fn tls(addr: SocketAddr, tls: TlsClientConfig) -> Self {
        Self {
            target: crate::remote::EndpointAddr::Socket(addr),
            transport: ConnectTransport::Tls(tls),
            tcp_connect_timeout: None,
            tls_handshake_timeout: None,
            raf_handshake_timeout: None,
            overall_timeout: None,
        }
    }

    /// Creates a TLS `ConnectConfig` targeting a DNS hostname + port.
    #[cfg(feature = "tls")]
    #[inline]
    pub fn tls_host(host: impl Into<Arc<str>>, port: u16, tls: TlsClientConfig) -> Self {
        Self {
            target: crate::remote::EndpointAddr::Host {
                host: host.into(),
                port,
            },
            transport: ConnectTransport::Tls(tls),
            tcp_connect_timeout: None,
            tls_handshake_timeout: None,
            raf_handshake_timeout: None,
            overall_timeout: None,
        }
    }

    /// Returns the configured [`crate::remote::EndpointAddr`].
    #[inline]
    pub fn endpoint_addr(&self) -> &crate::remote::EndpointAddr {
        &self.target
    }

    /// Validates the target hostname/port and per-connection timeout overrides.
    pub fn validate(&self) -> Result<(), ActorError> {
        match &self.target {
            crate::remote::EndpointAddr::Socket(addr) => {
                if addr.port() == 0 {
                    return Err(invalid_arg("connect target port must be >= 1"));
                }
            }
            crate::remote::EndpointAddr::Host { host, port } => {
                if *port == 0 {
                    return Err(invalid_arg("connect target port must be >= 1"));
                }
                if host.parse::<std::net::IpAddr>().is_err() {
                    crate::remote::dns::validate_hostname(host)?;
                }
            }
        }
        if let Some(d) = self.tcp_connect_timeout
            && d.is_zero()
        {
            return Err(invalid_arg("tcp_connect_timeout must be > 0"));
        }
        if let Some(d) = self.tls_handshake_timeout
            && d.is_zero()
        {
            return Err(invalid_arg("tls_handshake_timeout must be > 0"));
        }
        if let Some(d) = self.raf_handshake_timeout
            && d.is_zero()
        {
            return Err(invalid_arg("raf_handshake_timeout must be > 0"));
        }
        if let Some(d) = self.overall_timeout
            && d.is_zero()
        {
            return Err(invalid_arg("overall_timeout must be > 0"));
        }
        Ok(())
    }
}

#[cfg(feature = "remote")]
impl From<SocketAddr> for ConnectConfig {
    #[inline]
    fn from(addr: SocketAddr) -> Self {
        Self::tcp(addr)
    }
}

#[cfg(feature = "remote")]
impl From<crate::remote::EndpointAddr> for ConnectConfig {
    #[inline]
    fn from(target: crate::remote::EndpointAddr) -> Self {
        Self {
            target,
            transport: ConnectTransport::Plain,
            tcp_connect_timeout: None,
            tls_handshake_timeout: None,
            raf_handshake_timeout: None,
            overall_timeout: None,
        }
    }
}

/// Bounded exponential-backoff retry policy for `ActorSystem::connect_with_retry`.
#[cfg(feature = "remote")]
#[derive(Clone, PartialEq, Eq, Debug)]
#[cfg_attr(feature = "serde-config", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "serde-config", serde(default))]
pub struct RetryPolicy {
    /// Maximum total connection attempts (default: 5).
    pub max_attempts: usize,
    /// Backoff before the second attempt (default: 100 ms).
    pub initial_backoff: Duration,
    /// Upper cap on backoff delay (default: 2 s).
    pub max_backoff: Duration,
    /// Exponential backoff factor applied per retry (default: 2).
    pub multiplier: u32,
    /// Symmetric random jitter percentage `±jitter_percent%` (default: 20, range `0..=100`).
    pub jitter_percent: u8,
}

#[cfg(feature = "remote")]
impl Default for RetryPolicy {
    fn default() -> Self {
        Self {
            max_attempts: DEFAULT_CONNECT_MAX_ATTEMPTS,
            initial_backoff: DEFAULT_RETRY_INITIAL_BACKOFF,
            max_backoff: DEFAULT_RETRY_MAX_BACKOFF,
            multiplier: DEFAULT_RETRY_BACKOFF_MULTIPLIER,
            jitter_percent: DEFAULT_RETRY_JITTER_PERCENT,
        }
    }
}

#[cfg(feature = "remote")]
impl RetryPolicy {
    /// Validates the retry policy parameters.
    pub fn validate(&self) -> Result<(), ActorError> {
        if self.max_attempts == 0 {
            return Err(invalid_arg("retry max_attempts must be >= 1"));
        }
        if self.initial_backoff.is_zero() {
            return Err(invalid_arg("retry initial_backoff must be > 0"));
        }
        if self.max_backoff < self.initial_backoff {
            return Err(invalid_arg("retry max_backoff must be >= initial_backoff"));
        }
        if self.multiplier == 0 {
            return Err(invalid_arg("retry multiplier must be >= 1"));
        }
        if self.jitter_percent > 100 {
            return Err(invalid_arg("retry jitter_percent must be <= 100"));
        }
        Ok(())
    }
}

/// Execution mode for a remotely spawned actor factory.
#[cfg(feature = "remote")]
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Default)]
#[cfg_attr(feature = "serde-config", derive(serde::Serialize, serde::Deserialize))]
pub enum FactoryExecution {
    /// Event-based actor executed on Tokio tasks.
    #[default]
    Event,
    /// Dedicated OS-thread `BlockingActor`.
    Blocking,
}

/// Options supplied when registering a remote spawn factory.
#[cfg(feature = "remote")]
#[derive(Clone, PartialEq, Eq, Debug, Default)]
#[cfg_attr(feature = "serde-config", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "serde-config", serde(default))]
pub struct FactoryOptions {
    /// Whether the factory produces an event-based or blocking actor.
    pub execution: FactoryExecution,
    /// Optional OS thread stack size when `execution == FactoryExecution::Blocking`.
    /// Defaults to [`DEFAULT_BLOCKING_STACK_SIZE`] (2 MiB).
    pub stack_size: Option<usize>,
    /// Optional bounded mailbox capacity for spawned actors.
    pub mailbox_capacity: Option<usize>,
    /// Optional mailbox backend strategy override for spawned actors.
    pub mailbox_policy: Option<MailboxPolicy>,
}

#[cfg(feature = "remote")]
impl FactoryOptions {
    /// Creates options for an event-based actor factory.
    #[inline]
    pub const fn event() -> Self {
        Self {
            execution: FactoryExecution::Event,
            stack_size: None,
            mailbox_capacity: None,
            mailbox_policy: None,
        }
    }

    /// Creates options for a dedicated OS-thread blocking actor factory.
    #[inline]
    pub const fn blocking() -> Self {
        Self {
            execution: FactoryExecution::Blocking,
            stack_size: Some(DEFAULT_BLOCKING_STACK_SIZE),
            mailbox_capacity: None,
            mailbox_policy: None,
        }
    }

    /// Sets the OS thread stack size (valid for blocking factories).
    #[inline]
    pub const fn with_stack_size(mut self, stack_size: usize) -> Self {
        self.stack_size = Some(stack_size);
        self
    }

    /// Sets an explicit bounded mailbox capacity.
    #[inline]
    pub const fn with_mailbox_capacity(mut self, capacity: usize) -> Self {
        self.mailbox_capacity = Some(capacity);
        self
    }

    /// Sets an explicit [`MailboxPolicy`] backend strategy.
    #[inline]
    pub const fn with_mailbox_policy(mut self, policy: MailboxPolicy) -> Self {
        self.mailbox_policy = Some(policy);
        self
    }

    /// Validates the factory options.
    pub fn validate(&self) -> Result<(), ActorError> {
        if let Some(size) = self.stack_size
            && size == 0
        {
            return Err(invalid_arg("factory stack_size must be >= 1"));
        }
        if let Some(cap) = self.mailbox_capacity {
            if cap == 0 {
                return Err(invalid_arg("factory mailbox_capacity must be >= 1"));
            }
            if cap > crate::lockfree::MAX_MPMC_RING_CAPACITY {
                return Err(invalid_arg(format!(
                    "factory mailbox_capacity ({cap}) exceeds maximum supported capacity ({})",
                    crate::lockfree::MAX_MPMC_RING_CAPACITY
                )));
            }
        }
        if let Some(policy) = self.mailbox_policy {
            policy.validate()?;
            if let (MailboxPolicy::BoundedRing(_), Some(cap)) = (policy, self.mailbox_capacity) {
                MailboxPolicy::BoundedRing(cap).validate()?;
            }
        }
        Ok(())
    }
}

// ── TLS Configuration (feature = "tls") ──────────────────────────────────────

/// Error returned when loading or parsing PEM certificates or private keys.
#[cfg(feature = "tls")]
#[derive(Debug)]
pub enum TlsConfigError {
    /// Failed to read a PEM file from disk.
    Io {
        /// Human-readable description of which file failed.
        context: &'static str,
        /// Underlying I/O error.
        source: io::Error,
    },
    /// PEM certificate chain was malformed or contained no certificates.
    InvalidCertificateChain(String),
    /// PEM private key was malformed, missing, or contained multiple keys.
    InvalidPrivateKey(String),
}

#[cfg(feature = "tls")]
impl fmt::Display for TlsConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io { context, source } => write!(f, "TLS config I/O error ({context}): {source}"),
            Self::InvalidCertificateChain(msg) => {
                write!(f, "invalid TLS certificate chain: {msg}")
            }
            Self::InvalidPrivateKey(msg) => write!(f, "invalid TLS private key: {msg}"),
        }
    }
}

#[cfg(feature = "tls")]
impl std::error::Error for TlsConfigError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io { source, .. } => Some(source),
            Self::InvalidCertificateChain(_) | Self::InvalidPrivateKey(_) => None,
        }
    }
}

#[cfg(feature = "tls")]
impl From<TlsConfigError> for ActorError {
    fn from(err: TlsConfigError) -> Self {
        ActorError::with_message(ErrorCode::InvalidArgument, err.to_string())
    }
}

/// Private key wrapper that intentionally implements neither `Clone` nor
/// plaintext `Debug`.
#[cfg(feature = "tls")]
pub(crate) struct RedactedPrivateKey(pub(crate) PrivateKeyDer<'static>);

#[cfg(feature = "tls")]
impl fmt::Debug for RedactedPrivateKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("<redacted private key>")
    }
}

/// X.509 certificate chain paired with its private key (PKCS8 PEM recommended).
///
/// Security invariants:
/// - Does **not** implement `Clone` so private key material is not casually duplicated.
/// - `Debug` strictly redacts all private key bytes.
#[cfg(feature = "tls")]
pub struct TlsIdentity {
    cert_chain: Vec<CertificateDer<'static>>,
    private_key: RedactedPrivateKey,
}

#[cfg(feature = "tls")]
impl TlsIdentity {
    /// Parses a PEM-encoded certificate chain and private key from memory.
    ///
    /// PKCS8 PEM private keys are recommended (`-----BEGIN PRIVATE KEY-----`),
    /// though PKCS1 and SEC1 keys are also supported.
    pub fn from_pem(cert_chain_pem: &[u8], private_key_pem: &[u8]) -> Result<Self, TlsConfigError> {
        let cert_chain = parse_pem_certs(cert_chain_pem)?;
        let private_key = parse_pem_private_key(private_key_pem)?;
        Ok(Self {
            cert_chain,
            private_key: RedactedPrivateKey(private_key),
        })
    }

    /// Loads and parses a PEM-encoded certificate chain and private key from disk.
    pub fn from_pem_file(
        cert_chain_path: impl AsRef<Path>,
        private_key_path: impl AsRef<Path>,
    ) -> Result<Self, TlsConfigError> {
        let cert_bytes = fs::read(cert_chain_path).map_err(|source| TlsConfigError::Io {
            context: "certificate chain",
            source,
        })?;
        let key_bytes = fs::read(private_key_path).map_err(|source| TlsConfigError::Io {
            context: "private key",
            source,
        })?;
        Self::from_pem(&cert_bytes, &key_bytes)
    }

    /// Returns the number of certificates in the chain.
    #[inline]
    pub fn cert_chain_len(&self) -> usize {
        self.cert_chain.len()
    }

    #[allow(dead_code)]
    #[inline]
    pub(crate) fn into_parts(self) -> (Vec<CertificateDer<'static>>, PrivateKeyDer<'static>) {
        (self.cert_chain, self.private_key.0)
    }

    #[allow(dead_code)]
    #[inline]
    pub(crate) fn clone_parts_internal(
        &self,
    ) -> (Vec<CertificateDer<'static>>, PrivateKeyDer<'static>) {
        (self.cert_chain.clone(), self.private_key.0.clone_key())
    }
}

#[cfg(feature = "tls")]
impl fmt::Debug for TlsIdentity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TlsIdentity")
            .field("cert_chain_len", &self.cert_chain.len())
            .field("private_key", &self.private_key)
            .finish()
    }
}

/// Bundle of one or more PEM-encoded X.509 CA certificates used as trust roots
/// (client server-verification or server mTLS client-verification).
#[cfg(feature = "tls")]
#[derive(Clone)]
pub struct TlsCaBundle {
    certs: Arc<[CertificateDer<'static>]>,
    cached_root_store: Arc<std::sync::OnceLock<Arc<rustls::RootCertStore>>>,
}

#[cfg(feature = "tls")]
impl TlsCaBundle {
    /// Parses one or more PEM-encoded CA certificates from memory.
    pub fn from_pem(ca_pem: &[u8]) -> Result<Self, TlsConfigError> {
        let certs = parse_pem_certs(ca_pem)?;
        Ok(Self {
            certs: Arc::from(certs),
            cached_root_store: Arc::new(std::sync::OnceLock::new()),
        })
    }

    /// Loads and parses one or more PEM-encoded CA certificates from disk.
    pub fn from_pem_file(path: impl AsRef<Path>) -> Result<Self, TlsConfigError> {
        let bytes = fs::read(path).map_err(|source| TlsConfigError::Io {
            context: "CA bundle",
            source,
        })?;
        Self::from_pem(&bytes)
    }

    /// Loads OS-trusted root CA certificates via `rustls-native-certs`
    /// (`feature = "tls-native-roots"`).
    #[cfg(feature = "tls-native-roots")]
    pub fn from_native_roots() -> Result<Self, ActorError> {
        let native = rustls_native_certs::load_native_certs();
        if native.certs.is_empty() {
            let reason = native
                .errors
                .into_iter()
                .map(|e| e.to_string())
                .collect::<Vec<_>>()
                .join("; ");
            return Err(ActorError::with_message(
                ErrorCode::InvalidArgument,
                if reason.is_empty() {
                    "OS native trust store contained zero usable CA certificates".to_owned()
                } else {
                    format!("failed to load OS native root certificates: {reason}")
                },
            ));
        }
        Ok(Self {
            certs: Arc::from(native.certs),
            cached_root_store: Arc::new(std::sync::OnceLock::new()),
        })
    }

    /// Returns the number of CA certificates in this bundle.
    #[inline]
    pub fn len(&self) -> usize {
        self.certs.len()
    }

    /// Returns `true` if the bundle contains no certificates (never true for valid bundles).
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.certs.is_empty()
    }

    #[allow(dead_code)]
    #[inline]
    pub(crate) fn certs(&self) -> &[CertificateDer<'static>] {
        &self.certs
    }

    #[allow(dead_code)]
    #[inline]
    pub(crate) fn cached_root_store(&self) -> &std::sync::OnceLock<Arc<rustls::RootCertStore>> {
        &self.cached_root_store
    }
}

#[cfg(feature = "tls")]
impl fmt::Debug for TlsCaBundle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TlsCaBundle")
            .field("cert_count", &self.certs.len())
            .finish()
    }
}

#[cfg(feature = "tls")]
pub(crate) enum TlsServerConfigKind {
    Standard {
        identity: TlsIdentity,
        client_ca: Option<TlsCaBundle>,
        alpn_protocols: Vec<Vec<u8>>,
    },
    Custom {
        config: Arc<rustls::ServerConfig>,
        mutator_error: Option<&'static str>,
    },
}

#[cfg(feature = "tls")]
impl fmt::Debug for TlsServerConfigKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Standard {
                identity,
                client_ca,
                alpn_protocols,
            } => f
                .debug_struct("Standard")
                .field("identity", identity)
                .field("client_ca", client_ca)
                .field("alpn_protocols", alpn_protocols)
                .finish(),
            Self::Custom { mutator_error, .. } => f
                .debug_struct("Custom")
                .field("config", &"Arc<rustls::ServerConfig>")
                .field("mutator_error", mutator_error)
                .finish(),
        }
    }
}

/// Server-side TLS configuration for `ListenConfig::tls`.
///
/// Setting `client_ca` enables mandatory mutual TLS (mTLS). Default ALPN is
/// `["raf/1"]` (customizable via [`Self::with_alpn_protocols`]), and advanced
/// users can supply a fully customized `rustls::ServerConfig` via
/// [`Self::from_rustls`].
#[cfg(feature = "tls")]
#[derive(Debug)]
pub struct TlsServerConfig {
    pub(crate) kind: TlsServerConfigKind,
}

#[cfg(feature = "tls")]
impl TlsServerConfig {
    /// Creates a server TLS configuration without client certificate authentication
    /// and with default ALPN `["raf/1"]`.
    #[inline]
    pub fn new(identity: TlsIdentity) -> Self {
        Self {
            kind: TlsServerConfigKind::Standard {
                identity,
                client_ca: None,
                alpn_protocols: vec![DEFAULT_TLS_ALPN.to_vec()],
            },
        }
    }

    /// Wraps a caller-customized [`rustls::ServerConfig`] (custom cipher suites,
    /// `ResolvesServerCert` hot rotation, HSM signer, FIPS provider, etc.).
    #[inline]
    pub fn from_rustls(config: Arc<rustls::ServerConfig>) -> Self {
        Self {
            kind: TlsServerConfigKind::Custom {
                config,
                mutator_error: None,
            },
        }
    }

    /// Enables mandatory mTLS client certificate verification using `client_ca`.
    ///
    /// Note: chaining this method onto [`Self::from_rustls`] is rejected with
    /// [`ErrorCode::InvalidArgument`] when the TLS acceptor is built, so mTLS
    /// cannot be silently downgraded.
    #[inline]
    pub fn with_client_ca(mut self, client_ca: TlsCaBundle) -> Self {
        match &mut self.kind {
            TlsServerConfigKind::Standard {
                client_ca: slot, ..
            } => {
                *slot = Some(client_ca);
            }
            TlsServerConfigKind::Custom { mutator_error, .. } => {
                *mutator_error = Some(
                    "TlsServerConfig::with_client_ca cannot be combined with TlsServerConfig::from_rustls; configure client verification directly on rustls::ServerConfig",
                );
            }
        }
        self
    }

    /// Overrides ALPN protocol identifiers advertised by this server
    /// (defaults to `vec![b"raf/1".to_vec()]`; empty disables ALPN).
    ///
    /// Note: chaining this method onto [`Self::from_rustls`] is rejected with
    /// [`ErrorCode::InvalidArgument`] when the TLS acceptor is built.
    #[inline]
    pub fn with_alpn_protocols(mut self, protocols: Vec<Vec<u8>>) -> Self {
        match &mut self.kind {
            TlsServerConfigKind::Standard { alpn_protocols, .. } => {
                *alpn_protocols = protocols;
            }
            TlsServerConfigKind::Custom { mutator_error, .. } => {
                mutator_error.get_or_insert(
                    "TlsServerConfig::with_alpn_protocols cannot be combined with TlsServerConfig::from_rustls; configure alpn_protocols directly on rustls::ServerConfig",
                );
            }
        }
        self
    }

    /// Returns the configured ALPN protocol identifiers.
    #[inline]
    pub fn alpn_protocols(&self) -> &[Vec<u8>] {
        match &self.kind {
            TlsServerConfigKind::Standard { alpn_protocols, .. } => alpn_protocols,
            TlsServerConfigKind::Custom { config, .. } => &config.alpn_protocols,
        }
    }
}

#[cfg(feature = "tls")]
pub(crate) struct StandardTlsClientConfig {
    pub(crate) root_ca: TlsCaBundle,
    pub(crate) identity: Option<TlsIdentity>,
    pub(crate) alpn_protocols: Vec<Vec<u8>>,
    pub(crate) cached_config: std::sync::OnceLock<Arc<rustls::ClientConfig>>,
}

#[cfg(feature = "tls")]
pub(crate) enum TlsClientConfigKind {
    Standard(Box<StandardTlsClientConfig>),
    Custom {
        config: Arc<rustls::ClientConfig>,
        mutator_error: Option<&'static str>,
    },
}

#[cfg(feature = "tls")]
impl fmt::Debug for TlsClientConfigKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Standard(std_cfg) => f
                .debug_struct("Standard")
                .field("root_ca", &std_cfg.root_ca)
                .field("identity", &std_cfg.identity)
                .field("alpn_protocols", &std_cfg.alpn_protocols)
                .finish(),
            Self::Custom { mutator_error, .. } => f
                .debug_struct("Custom")
                .field("config", &"Arc<rustls::ClientConfig>")
                .field("mutator_error", mutator_error)
                .finish(),
        }
    }
}

/// Client-side TLS configuration for `ConnectConfig::tls` / `ConnectConfig::tls_host`.
///
/// Certificate chain and SAN (`DnsName` or `IpAddress`) verification are
/// **always enforced**; RAF intentionally offers no API to disable TLS
/// certificate verification.
#[cfg(feature = "tls")]
#[derive(Debug)]
pub struct TlsClientConfig {
    pub(crate) kind: TlsClientConfigKind,
    /// Optional explicit SNI & certificate SAN verification target (`DnsName` or IP string).
    pub server_name: Option<String>,
}

#[cfg(feature = "tls")]
impl TlsClientConfig {
    /// Creates a client TLS configuration trusting `root_ca` with default ALPN `["raf/1"]`.
    #[inline]
    pub fn new(root_ca: TlsCaBundle) -> Self {
        Self {
            kind: TlsClientConfigKind::Standard(Box::new(StandardTlsClientConfig {
                root_ca,
                identity: None,
                alpn_protocols: vec![DEFAULT_TLS_ALPN.to_vec()],
                cached_config: std::sync::OnceLock::new(),
            })),
            server_name: None,
        }
    }

    /// Creates a client TLS configuration trusting the OS native root CA store
    /// (`feature = "tls-native-roots"`), with default ALPN `["raf/1"]`.
    #[cfg(feature = "tls-native-roots")]
    pub fn with_native_roots() -> Result<Self, ActorError> {
        let roots = TlsCaBundle::from_native_roots()?;
        Ok(Self::new(roots))
    }

    /// Wraps a caller-customized [`rustls::ClientConfig`] (custom cipher suites,
    /// custom verifier/HSM signer, FIPS provider, etc.).
    #[inline]
    pub fn from_rustls(config: Arc<rustls::ClientConfig>) -> Self {
        Self {
            kind: TlsClientConfigKind::Custom {
                config,
                mutator_error: None,
            },
            server_name: None,
        }
    }

    /// Attaches a client certificate and private key for mutual TLS (mTLS).
    ///
    /// Note: chaining this method onto [`Self::from_rustls`] is rejected with
    /// [`ErrorCode::InvalidArgument`] when the TLS connector is built.
    #[inline]
    pub fn with_identity(mut self, identity: TlsIdentity) -> Self {
        match &mut self.kind {
            TlsClientConfigKind::Standard(std_cfg) => {
                std_cfg.identity = Some(identity);
                std_cfg.cached_config = std::sync::OnceLock::new();
            }
            TlsClientConfigKind::Custom { mutator_error, .. } => {
                *mutator_error = Some(
                    "TlsClientConfig::with_identity cannot be combined with TlsClientConfig::from_rustls; configure client authentication directly on rustls::ClientConfig",
                );
            }
        }
        self
    }

    /// Overrides the TLS SNI & certificate SAN verification target (`DnsName` or `IpAddress`).
    #[inline]
    pub fn with_server_name(mut self, name: impl Into<String>) -> Self {
        self.server_name = Some(name.into());
        self
    }

    /// Overrides ALPN protocol identifiers offered by this client
    /// (defaults to `vec![b"raf/1".to_vec()]`; empty disables ALPN).
    ///
    /// Note: chaining this method onto [`Self::from_rustls`] is rejected with
    /// [`ErrorCode::InvalidArgument`] when the TLS connector is built.
    #[inline]
    pub fn with_alpn_protocols(mut self, protocols: Vec<Vec<u8>>) -> Self {
        match &mut self.kind {
            TlsClientConfigKind::Standard(std_cfg) => {
                std_cfg.alpn_protocols = protocols;
                std_cfg.cached_config = std::sync::OnceLock::new();
            }
            TlsClientConfigKind::Custom { mutator_error, .. } => {
                mutator_error.get_or_insert(
                    "TlsClientConfig::with_alpn_protocols cannot be combined with TlsClientConfig::from_rustls; configure alpn_protocols directly on rustls::ClientConfig",
                );
            }
        }
        self
    }

    /// Compiles (and caches) the underlying [`rustls::ClientConfig`] so callers
    /// establishing many outbound TLS connections can reuse one compiled config
    /// and preserve TLS session resumption via [`Self::from_rustls`].
    pub fn build_rustls_config(&self) -> Result<Arc<rustls::ClientConfig>, ActorError> {
        crate::remote::tls::build_tls_client_config(self)
    }

    /// Returns the explicit SNI / SAN override, if configured.
    #[inline]
    pub fn server_name(&self) -> Option<&str> {
        self.server_name.as_deref()
    }

    /// Returns the configured ALPN protocol identifiers.
    #[inline]
    pub fn alpn_protocols(&self) -> &[Vec<u8>] {
        match &self.kind {
            TlsClientConfigKind::Standard(std_cfg) => &std_cfg.alpn_protocols,
            TlsClientConfigKind::Custom { config, .. } => &config.alpn_protocols,
        }
    }
}

#[cfg(feature = "tls")]
fn parse_pem_certs(pem: &[u8]) -> Result<Vec<CertificateDer<'static>>, TlsConfigError> {
    let certs = CertificateDer::pem_slice_iter(pem)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| TlsConfigError::InvalidCertificateChain(e.to_string()))?;
    if certs.is_empty() {
        return Err(TlsConfigError::InvalidCertificateChain(
            "no PEM certificates found".to_owned(),
        ));
    }
    Ok(certs)
}

#[cfg(feature = "tls")]
fn parse_pem_private_key(pem: &[u8]) -> Result<PrivateKeyDer<'static>, TlsConfigError> {
    let mut keys = PrivateKeyDer::pem_slice_iter(pem)
        .map(|key| key.map_err(|e| TlsConfigError::InvalidPrivateKey(e.to_string())));
    let first = keys
        .next()
        .transpose()?
        .ok_or_else(|| TlsConfigError::InvalidPrivateKey("no PEM private key found".to_owned()))?;

    // Reject ambiguous PEM inputs carrying more than one private key.
    if keys.next().transpose()?.is_some() {
        return Err(TlsConfigError::InvalidPrivateKey(
            "multiple private keys found in PEM input".to_owned(),
        ));
    }
    Ok(first)
}

#[inline]
fn invalid_arg(message: impl Into<Arc<str>>) -> ActorError {
    ActorError::with_message(ErrorCode::InvalidArgument, message)
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;
    use crate::constants::async_client_shard_count;

    #[test]
    fn default_system_config_is_valid_and_matches_frozen_constants() {
        let cfg = ActorSystemConfig::default();
        assert!(cfg.validate().is_ok());
        assert_eq!(cfg.batch_size, 64);
        assert_eq!(cfg.default_mailbox_capacity, None);
        assert_eq!(cfg.max_user_pending_requests_per_endpoint, 1_024);
        assert_eq!(cfg.max_system_pending_requests, 65_536);
        assert_eq!(cfg.shutdown_timeout, Duration::from_secs(30));
        assert_eq!(cfg.heartbeat_interval, Duration::from_secs(5));
        assert_eq!(cfg.connection_timeout, Duration::from_secs(15));
        assert_eq!(cfg.max_frame_size, 16 * 1024 * 1024);
        assert_eq!(cfg.max_write_queue_frames, 4_096);
        assert_eq!(cfg.max_write_queue_bytes, 64 * 1024 * 1024);
        assert_eq!(cfg.tcp_connect_timeout, Duration::from_secs(5));
        assert_eq!(cfg.tls_handshake_timeout, Duration::from_secs(10));
        assert_eq!(cfg.raf_handshake_timeout, Duration::from_secs(5));
        assert_eq!(cfg.remote_lookup_timeout, Duration::from_secs(30));
        assert_eq!(cfg.remote_spawn_max_init_timeout, Duration::from_secs(30));
        assert_eq!(
            cfg.remote_spawn_response_write_timeout,
            Duration::from_secs(10)
        );
        assert_eq!(cfg.remote_spawn_tombstone_ttl, Duration::from_secs(300));
        assert_eq!(cfg.remote_spawn_max_tombstones, 1_024);
    }

    #[test]
    fn system_config_validate_enforces_hard_invariants() {
        // max_frame_size > 64 MiB
        let cfg = ActorSystemConfig {
            max_frame_size: HARD_MAX_FRAME_SIZE + 1,
            max_write_queue_bytes: HARD_MAX_FRAME_SIZE + 1,
            ..Default::default()
        };
        assert_eq!(cfg.validate().unwrap_err().code, ErrorCode::InvalidArgument);

        // max_write_queue_bytes < max_frame_size
        let cfg = ActorSystemConfig {
            max_frame_size: 32 * 1024 * 1024,
            max_write_queue_bytes: 16 * 1024 * 1024,
            ..Default::default()
        };
        assert_eq!(cfg.validate().unwrap_err().code, ErrorCode::InvalidArgument);

        // max_frame_size == HARD_MAX_FRAME_SIZE with matching write queue is allowed
        let cfg = ActorSystemConfig {
            max_frame_size: HARD_MAX_FRAME_SIZE,
            max_write_queue_bytes: HARD_MAX_FRAME_SIZE,
            ..Default::default()
        };
        assert!(cfg.validate().is_ok());

        // connection_timeout <= heartbeat_interval
        let mut cfg = ActorSystemConfig {
            heartbeat_interval: Duration::from_secs(5),
            connection_timeout: Duration::from_secs(5),
            ..Default::default()
        };
        assert_eq!(cfg.validate().unwrap_err().code, ErrorCode::InvalidArgument);

        cfg.connection_timeout = Duration::from_secs(4);
        assert_eq!(cfg.validate().unwrap_err().code, ErrorCode::InvalidArgument);

        // zero batch_size / zero workers / zero mailbox capacity
        let cfg = ActorSystemConfig {
            batch_size: 0,
            ..Default::default()
        };
        assert_eq!(cfg.validate().unwrap_err().code, ErrorCode::InvalidArgument);

        let cfg = ActorSystemConfig {
            worker_threads: Some(0),
            ..Default::default()
        };
        assert_eq!(cfg.validate().unwrap_err().code, ErrorCode::InvalidArgument);

        let cfg = ActorSystemConfig {
            default_mailbox_capacity: Some(0),
            ..Default::default()
        };
        assert_eq!(cfg.validate().unwrap_err().code, ErrorCode::InvalidArgument);
    }

    #[test]
    fn async_client_shards_are_power_of_two_in_bounds() {
        assert_eq!(async_client_shard_count(0), 8);
        assert_eq!(async_client_shard_count(1), 8);
        assert_eq!(async_client_shard_count(8), 8);
        assert_eq!(async_client_shard_count(9), 16);
        assert_eq!(async_client_shard_count(16), 16);
        assert_eq!(async_client_shard_count(33), 64);
        assert_eq!(async_client_shard_count(256), 64);
    }

    #[test]
    fn blocking_options_defaults_and_validation() {
        let opts = BlockingOptions::default();
        assert_eq!(opts.stack_size, 2 * 1024 * 1024);
        assert!(opts.validate().is_ok());

        let bad_stack = BlockingOptions::default().with_stack_size(0);
        assert_eq!(
            bad_stack.validate().unwrap_err().code,
            ErrorCode::InvalidArgument
        );

        let bad_cap = BlockingOptions::default().with_mailbox_capacity(0);
        assert_eq!(
            bad_cap.validate().unwrap_err().code,
            ErrorCode::InvalidArgument
        );
    }

    #[cfg(feature = "remote")]
    #[test]
    fn retry_policy_and_factory_options_validation() {
        let policy = RetryPolicy::default();
        assert_eq!(policy.max_attempts, 5);
        assert_eq!(policy.initial_backoff, Duration::from_millis(100));
        assert_eq!(policy.max_backoff, Duration::from_secs(2));
        assert_eq!(policy.multiplier, 2);
        assert_eq!(policy.jitter_percent, 20);
        assert!(policy.validate().is_ok());

        let bad = RetryPolicy {
            max_backoff: Duration::from_millis(50),
            ..Default::default()
        };
        assert_eq!(bad.validate().unwrap_err().code, ErrorCode::InvalidArgument);

        let bad_jitter = RetryPolicy {
            jitter_percent: 101,
            ..Default::default()
        };
        assert_eq!(
            bad_jitter.validate().unwrap_err().code,
            ErrorCode::InvalidArgument
        );

        assert!(FactoryOptions::event().validate().is_ok());
        assert!(FactoryOptions::blocking().validate().is_ok());
        assert_eq!(
            FactoryOptions::blocking()
                .with_stack_size(0)
                .validate()
                .unwrap_err()
                .code,
            ErrorCode::InvalidArgument
        );
    }

    #[cfg(feature = "tls")]
    #[test]
    fn tls_pem_checks_the_entire_chain_and_key_input() {
        let leaf = rcgen::generate_simple_self_signed(vec!["leaf.local".into()]).unwrap();
        let issuer = rcgen::generate_simple_self_signed(vec!["issuer.local".into()]).unwrap();
        let chain = format!("{}{}", leaf.cert.pem(), issuer.cert.pem());
        let key = leaf.key_pair.serialize_pem();
        let id = TlsIdentity::from_pem(chain.as_bytes(), key.as_bytes()).unwrap();
        assert_eq!(
            id.cert_chain,
            [leaf.cert.der().clone(), issuer.cert.der().clone()]
        );
        assert_eq!(TlsCaBundle::from_pem(chain.as_bytes()).unwrap().len(), 2);

        let bad_chain =
            format!("{chain}-----BEGIN CERTIFICATE-----\n!\n-----END CERTIFICATE-----\n");
        assert!(matches!(
            TlsCaBundle::from_pem(bad_chain.as_bytes()),
            Err(TlsConfigError::InvalidCertificateChain(_))
        ));
        let bad_key = format!("{key}-----BEGIN PRIVATE KEY-----\n!\n-----END PRIVATE KEY-----\n");
        assert!(matches!(
            TlsIdentity::from_pem(chain.as_bytes(), bad_key.as_bytes()),
            Err(TlsConfigError::InvalidPrivateKey(_))
        ));
    }

    #[cfg(feature = "tls")]
    #[test]
    fn tls_identity_loads_pem_and_files_and_redacts_debug() {
        let cert =
            rcgen::generate_simple_self_signed(vec!["127.0.0.1".to_owned(), "::1".to_owned()])
                .expect("rcgen self-signed cert");
        let cert_pem = cert.cert.pem();
        let key_pem = cert.key_pair.serialize_pem();

        // In-memory PEM parsing
        let id = TlsIdentity::from_pem(cert_pem.as_bytes(), key_pem.as_bytes())
            .expect("parse in-memory PEM identity");
        assert_eq!(id.cert_chain_len(), 1);

        // Debug output must NEVER leak key content
        let dbg = format!("{id:?}");
        assert!(dbg.contains("<redacted private key>"));
        assert!(!dbg.contains("BEGIN PRIVATE KEY"));
        assert!(!dbg.contains(&key_pem[30..60]));

        // File-based PEM loading using tempfile
        let dir = tempfile::tempdir().expect("tempdir");
        let cert_path = dir.path().join("cert.pem");
        let key_path = dir.path().join("key.pem");
        fs::write(&cert_path, &cert_pem).expect("write cert");
        fs::write(&key_path, &key_pem).expect("write key");

        let file_id = TlsIdentity::from_pem_file(&cert_path, &key_path)
            .expect("parse PEM identity from files");
        assert_eq!(file_id.cert_chain_len(), 1);

        let ca = TlsCaBundle::from_pem_file(&cert_path).expect("parse CA bundle from file");
        assert_eq!(ca.len(), 1);
        assert!(!ca.is_empty());

        let server_cfg = TlsServerConfig::new(id).with_client_ca(ca.clone());
        assert!(format!("{server_cfg:?}").contains("<redacted private key>"));

        let client_cfg = TlsClientConfig::new(ca).with_identity(file_id);
        assert!(format!("{client_cfg:?}").contains("<redacted private key>"));

        // Invalid PEM rejection
        assert!(matches!(
            TlsIdentity::from_pem(b"not a cert", key_pem.as_bytes()),
            Err(TlsConfigError::InvalidCertificateChain(_))
        ));
        assert!(matches!(
            TlsIdentity::from_pem(cert_pem.as_bytes(), b"not a key"),
            Err(TlsConfigError::InvalidPrivateKey(_))
        ));

        // Multiple keys rejected
        let double_key = format!("{key_pem}\n{key_pem}");
        assert!(matches!(
            TlsIdentity::from_pem(cert_pem.as_bytes(), double_key.as_bytes()),
            Err(TlsConfigError::InvalidPrivateKey(_))
        ));
    }

    #[cfg(feature = "remote")]
    #[test]
    fn listen_config_with_advertised_addr_sets_override() {
        use std::net::{IpAddr, Ipv4Addr, SocketAddr};

        let bind = SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 9000);
        let adv = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10)), 9000);
        let cfg = ListenConfig::tcp(bind).with_advertised_addr(adv);
        assert_eq!(cfg.bind_addr, bind);
        assert_eq!(cfg.advertised_addr, Some(adv));
    }

    #[cfg(feature = "serde-config")]
    #[test]
    fn s39_serde_config_roundtrip_and_defaults() {
        fn assert_serde<T: serde::Serialize + serde::de::DeserializeOwned>() {}
        assert_serde::<ActorSystemConfig>();
        assert_serde::<MailboxPolicy>();
        assert_serde::<SpawnOptions>();
        assert_serde::<BlockingOptions>();
        #[cfg(feature = "remote")]
        {
            assert_serde::<RetryPolicy>();
            assert_serde::<FactoryExecution>();
            assert_serde::<FactoryOptions>();

            let cfg = ActorSystemConfig {
                node_name: Some("node-alpha".to_owned()),
                application_id: ApplicationId::new(0xDEAD_BEEF),
                batch_size: 128,
                default_mailbox_capacity: Some(512),
                ..Default::default()
            };
            let sys = crate::ActorSystem::new(ActorSystemConfig::default()).unwrap();
            let mut encoded = bytes::BytesMut::new();
            crate::SerdeWincodeCodec::encode(&cfg, &mut encoded, &mut crate::EncodeCtx::new(&sys))
                .unwrap();
            let decoded: ActorSystemConfig = crate::SerdeWincodeCodec::decode(
                &mut &encoded[..],
                &mut crate::DecodeCtx::new(&sys),
            )
            .unwrap();
            assert_eq!(decoded.node_name.as_deref(), Some("node-alpha"));
            assert_eq!(decoded.application_id, ApplicationId::new(0xDEAD_BEEF));
            assert_eq!(decoded.batch_size, 128);
            assert_eq!(decoded.default_mailbox_capacity, Some(512));
            assert!(decoded.clock.is_none());
            assert!(decoded.node_id_generator.is_none());
            decoded.validate().expect("decoded config is valid");

            let opts = SpawnOptions::default()
                .with_mailbox_capacity(256)
                .with_mailbox_policy(MailboxPolicy::BoundedRing(256));
            encoded.clear();
            crate::SerdeWincodeCodec::encode(&opts, &mut encoded, &mut crate::EncodeCtx::new(&sys))
                .unwrap();
            let opts_dec: SpawnOptions = crate::SerdeWincodeCodec::decode(
                &mut &encoded[..],
                &mut crate::DecodeCtx::new(&sys),
            )
            .unwrap();
            sys.shutdown_blocking().unwrap();
            assert_eq!(opts_dec, opts);
        }
    }
}
