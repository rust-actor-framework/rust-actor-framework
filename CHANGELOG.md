# Changelog

All notable changes to `rust-actor-framework` (`raf`) and its official workspace companion crates are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

The dates for `0.1.0`, `0.2.0`, and `0.3.0` mark when development of each version was completed.
Versions `0.1.0` and `0.2.0` were internal milestones. Version `0.3.0` was the first public release on GitHub and crates.io.

## [Unreleased]

### Added
- Added runnable rustdoc examples (`cargo test --doc`) across core `raf::actor` public types (`Actor`, `Context`, `ActorRef`, `Recipient`, `RequestRecipient`, `Stash`, `ActorCompanion`, and `StreamSubscription`) and comprehensive deterministic regression coverage in `tests/actor_audit_regressions.rs`.

### Changed
- Optimized `Context::consume_stream` (`src/actor/stream_consumer.rs`) to pull ready bursts of up to `(batch_credits - in_flight).min(64)` items into a lazily grown staging buffer, publish them via a single `SpscProducer::push_bulk` + amortized `in_flight` update, lazily register `producer_wake.notified()` only on `Poll::Pending`, and perform a read-only `drain_scheduled` fast check before CAS (+9% to +69% throughput on fast sync/async streams, zero regression on 1-by-1 async `mpsc` streams, and `O(1)` capped staging overhead for large `batch_credits`).
- Optimized `poll_with_3way_dispatch` (`src/actor/cell.rs`) to keep zero `WakeSlot` overhead on zero-suspend async handlers while re-arming `WakeSlot` at the top of the poll loop once suspended, eliminating spurious double-polls after every RPC reply (-27% to -32% future polls and +12% to +64% throughput on sequential and fan-out async RPCs).
- Removed dead `pending_slot_releases` bookkeeping in `run_sync_batch` and redundant `flush_unstashed_staging()` calls before `clear_current_meta()` in `src/actor/cell.rs`.

### Fixed
- **`Context::pipe_to_self` / `pipe_to_self_urgent` on bounded mailboxes (`ACT-B1`)**: switched piped result delivery to asynchronous backpressure (`DetachedRegistry::spawn_piped_async` + `LocalStrongRef::send_envelope_async`, with a tracked async fallback when `DetachedHandle::abort()` races against a full bounded mailbox) so results and `TaskFailed::Cancelled` notifications are no longer silently dropped on `SendError::MailboxFull`.
- **3-way async `.await` double-poll and deferred control signals (`ACT-B2`)**: fixed `poll_with_3way_dispatch` so consuming an RPC reply or deferring a non-`Kill` control signal (`NodeDown`, `UserShutdown`, `LinkedExit(Normal)`) no longer triggers a spurious extra poll of the suspended handler future.
- **Stream consumer edge cases (`ACT-B3`)**: fixed `poll_fn` in `start_stream_consumer` to loop `while notified.as_mut().poll(cx).is_ready()` so cancellation wakeups cannot be lost after concurrent credit releases, cleared `task_handle` on natural EOF so retained `StreamSubscription` values do not pin finished handles, and returned an immediately cancelled subscription without polling when called on an already-closed actor.
- **`on_exit` resource scheduling guards (`ACT-B4`)**: guarded `run_delayed`, `run_delayed_weak`, `set_idle_timeout`, `run_interval*`, `monitor_node`, and `consume_stream*` against already-closed (`CLOSED_BIT`) actors so calls inside `Actor::on_exit` return cancelled/no-op immediately without pinning strong self-references or leaking timers/monitors; also ensured `Context::drop` cleans up timers and unstashed envelopes.
- **`spawn_with` retained `init_ctx` cleanup (`ACT-B5`)**: tracked adoption state on `InitTransfer` so an initialization `Context<A>` moved into `A` or a detached task and dropped after `adopt_init_transfer` directly cleans up its timers, node monitors, and unstashed envelopes instead of depositing them into an already-adopted transfer slot.
- **Unstashed normal ordering (`ACT-B6`)**: fixed `Context::pop_unstashed_normal_with_slot` to drain in the documented order `stashed_normal -> prefetched_normal -> stream_batches`.
- **`Recipient::send_async` / `send_timeout` metric accuracy (`ACT-B7`)**: routed `local_one_way_start_async` through `push_envelope_no_metric` and `send_envelope_async_after_full`, eliminating false `raf.actor.mailbox_full_rejections_total` counts on backpressured successes, double increments on timeouts, and redundant synchronous push retries.
- **`Stash::push_request` priority preservation**: preserved the original `RawReplyRoute` priority (e.g., `Priority::High`) when stashing a deferred request from a handler running at a different priority.

## [0.3.2] - 2026-12-21

### Added
- Added complete `#[inline(always)]` `watch*` / `unwatch*` aliases mirroring `monitor*` / `demonitor*` across every endpoint (`Context`, `BlockingCtx`, `AsyncClient`, `ScopedActor`, `ActorCompanion`, and `Probe`): `watch`, `watch_urgent`, `unwatch`, `watch_node`, `unwatch_node`, `spawn_watched`, and `spawn_watched_with_options`.

### Changed
- Optimized the native `wincode` (`CodecId::WINCODE = 2`) and Serde bridge (`CodecId::WINCODE_SERDE = 3`) adapters with zero wire-format changes and no relaxation of frame or collection safety limits:
  - Replaced `WincodeCodec::encode`'s per-field `BytesMut::extend_from_slice` wrapper with `wire_buf::write_wincode_exact` writing directly into `BytesMut` spare capacity via wincode's trusted slice writer (keeping `native_wincode` `#![forbid(unsafe_code)]`, cutting nested `book` encode latency by ~67% and `tick` encode latency by ~14%).
  - Generated exact `encode_plan` / `reply_plan_for_variant` hints for `codec = "wincode"` protocols with optional `>= 8 KiB` 32-byte relative alignment (`WincodePayload::MAY_HAVE_BULK_ALIGN` / `WincodeCodec::bulk_align_hint`), eliminating 2 heap allocations per RPC across small and medium frames and closing the 1 MiB `words` TCP framing gap.
  - Added opt-in zero-copy trailing `Bytes >= 16 KiB` segmented unicast framing (`WincodePayload::MAY_DETACH_TAIL`, `detached_tail_len`, `encode_detached_prefix`, and `WincodeCodec::encode_detached_tail`), enabled out of the box for top-level `Bytes` and matching `raf_binary` TCP/mTLS throughput on `borrowed` 1 MB payloads.
  - Optimized `SerdeWincodeCodec` in 100% safe Rust by caching remaining frame byte budget, adding adaptive ZST-safe first-element sequence/map pre-reservation capped at `256 KiB` to prevent memory amplification on sparse collections, and routing scalar/slice reads and writes directly through `wire_buf`, cutting 1 MiB bulk microbenchmark latency by ~41% and eliminating ~26–41 reallocations per 1 MiB RPC.
- Restored and extended `raf_binary` bulk fixed-array fast paths on both decode (`WireDecode::DIRECT_VARIANT_SIZE` and `FixedBufReader::take_bytes` delegating to `wire_decode_fixed_array`) and little-endian cursor encode (`WireEncode::wire_encode_fixed_slice` / `FixedBufWriter::put_native_slice`), and added `benches/fixed_arrays.rs`.
- Polished codec hot paths without changing any wire formats:
  - Carried `WireEncodePlan::exact_wincode_size` through `EncodeCtx` so outbound `WincodeCodec::encode` avoids a second `O(N)` `wincode::serialized_size` pass on variable-width collections (such as `Vec<String>`), and made `WincodeCodec::encode_detached_tail` unconditionally verify zero-size prefixes through `wire_buf::write_wincode_exact`.
  - Routed `SerdeWincodeCodec` enum variant tag decoding directly through `wire_buf::get_u32_le`.
- Scaled local and remote registry hot paths with zero new `unsafe` code:
  - Added a per-thread 8-slot `(system_uid, TypeId)` verification cache in `ActorSystem::register_protocol` so repeated `find` / `lookup` / `spawn` calls bypass the global `protocol_registry` `RwLock` and utilize `EndpointDirectory`'s 64 shards.
  - Added a 16-shard cache-padded `hot_targets` dispatch mirror, leaf-locked `WatcherIndex` with `O(K_peer)` `by_peer` disconnect cleanup, and `O(K_ep)` `actors_by_endpoint` indexing in `ExportTable`.
  - Indexed active requesting endpoints lazily in `EndpointDirectory::active_requesters` so peer disconnects and shutdowns sweep `O(K_active_requesters)` instead of scanning all 64 shards across passive actors.
  - Shared a single `Arc<str>` across `NameTable` keys and per-actor alias indices, and eliminated temporary `String` allocations and response buffer over/under-allocation in `RegistryServ`.
- **Breaking API and wire change (`BroadcastMessage::Unsubscribe`).** Changed `BroadcastMessage::Unsubscribe` from `Unsubscribe(ActorRef<P>)` to `Unsubscribe(ActorAddr)` (with helper `BroadcastMessage::unsubscribe(&member)`), encoding exact 16-byte `ActorAddr` values on the wire (variant 1) so remote unsubscriptions work after `unpublish()` and never allocate proxies, exchange `ProxyWatch`/`ProxyUnwatch`, or trigger third-node lazy dials on decode. Upgrade peers using remote `BroadcastActor` unsubscription together.
- Optimized local and remote multicast / broadcast fan-out with zero new `unsafe` code:
  - Replaced per-member `Arc<AtomicBool>` flags in `Multicaster<P>` with a single lazily allocated shared `DeadTracker` (`AtomicUsize` fast-path counter + race-safe slot reconciliation), eliminating N heap allocations and fan-out pointer chasing, making `len()` / `is_empty()` strictly `O(1)`, moving the original `Arc<P>` directly into the final local subscriber without an extra `Arc::clone`, and adding `Multicaster::{prune, push_msg_from_blocking, push_urgent, push_msg_urgent, push_urgent_from, push_msg_urgent_from, push_urgent_from_blocking}` plus hysteresis capacity shrinking.
  - Implemented `remote_wire_encode_plan` / `encode_plan` for `BroadcastMessage<P>` and carried `WireEncodePlan::detached_tail_len` (`full_contiguous_hint()`) into `encode_broadcast_body` to avoid 4-byte-to-1 MiB reallocations on large `raf_binary` `Bytes` broadcasts.
  - Sized `< 1 KiB` pre-encoded remote broadcast frames to their exact wire header length (eliminating per-subscriber `Box<Shared>` allocations on `BytesMut::freeze()`), added single-allocation `WireFrame::encode_routed_one_way_preencoded` for multi-hop `Routed` broadcasts, and fast-failed missing routes without copying large payloads.
- Optimized TCP/UDP/TLS `raf::io` (`io_broker`) hot paths and idle memory footprint with zero new `unsafe` code:
  - Added single-poll non-blocking fast paths for TCP/TLS reads and writes (`run_tcp_reader_loop`, `poll_writer_io_with_guards`), bypassing `Notify` waitlist registration, `SeqCst` fences, and 7-branch `tokio::select!` whenever sockets are immediately ready.
  - Reused the accepted-connection `io_tasks` task inline for `run_tcp_reader_loop` in both `TcpServer::bind_broker` and `TcpServer::bind_per_connection`, eliminating 1 Tokio task allocation and 3 global `io_tasks` mutex acquisitions per connection.
  - Packed `IO_WRITER_SLEEPING_BIT` into `BoundedIoWriteQueue::lifecycle_and_enq` so `IoEnqueueGuard::drop` skips `writer_wake.notify_one()` while the writer loop is awake with zero extra atomic RMWs and strict `AcqRel` linearizability.
  - Lazily allocated `BoundedIoWriteQueue` backing storage (`BoundedMpmcRing` / `ConcurrentQueue`) on first outbound write and deferred plain-TCP `BytesMut` read-buffer and writer batch allocations until first readability/write, cutting idle server RSS by ~64% (`63.0 -> 22.5 KiB/conn`).
  - Cached parsed `Arc<rustls::RootCertStore>` across cloned `TlsCaBundle` instances, boxed `TlsClientConfigKind::Standard` with cached `OnceLock<Arc<rustls::ClientConfig>>`, and added `TlsClientConfig::build_rustls_config()`.
  - Isolated `TcpConnInner` hot writer and lifecycle atomics onto separate 64-byte cache lines and added an IP-literal fast path to `UdpEndpoint::connect_host`.
- Optimized one-way `watch`/`monitor` and bidirectional `link` lifecycle paths with zero new `unsafe` code:
  - Upgraded `ControlBlockHeader`'s `monitors` and `on_terminate` storage to hybrid `Small(Vec)` (<= 8 inline) / `Large(Box<HashMap>)` with a fast deterministic local-ID hasher, eliminating `O(M)` linear scans under `lifecycle_mu` (~45× faster `demonitor` at 10,000 watchers).
  - Stored local actor monitors inline via `MonitorSink::Actor(LocalWeakHeader)` and stored remote proxy monitors as weak `Weak<ProxyControlBlock>` handles in `outgoing_remote_monitors`, achieving **0 heap allocations per op** on both local and remote actor `monitor`/`demonitor` churn (~38% lower latency) and cutting `spawn_monitored` churn latency by ~49%.
  - Compacted `LifecycleAttachments` by lazily boxing `outgoing_monitors`, `outgoing_remote_monitors`, `links`, and cold race/suppression tables (`LifecycleRareState`), eliminating upfront `RandomState` initialization on ordinary lifecycle attachments.
  - Removed redundant `edge_counts` / `peer_edge_counts` hash maps in `LinkSessionTable`, shrank secondary index keys from 24 B to 16 B, and used lock-free `is_terminated()` fast checks (~47% faster remote `link`/`unlink` churn).
  - Indexed `RemoteManager`'s node monitors by peer `NodeId` (`NodeMonitorIndex`) for `O(K_peer)` disconnect fan-out and replaced `Context`/`BlockingCtx` `Arc<Mutex<HashSet<NodeMonitorId>>>` with single-actor lazy `Option<HashSet<NodeMonitorId>>`.

### Fixed
- Tightened the fixed-layout `HashMap` / `BTreeMap` fast-path condition to require both key and value wire widths to be non-zero (`kf > 0 && vf > 0`), ensuring mixed non-zero/ZST maps always enforce RAF's cumulative zero-byte work budget.
- Fixed five registry edge cases with deterministic regression coverage:
  - `ExportTable::lookup_named` on `NodeId` lookups now returns the named alias's actual bound `AdvertisedEndpoint` and matching `advertised_host` instead of shadowing them with the actor's primary endpoint.
  - `ExportTable::publish_*` and `NameTable::insert_entry*` now re-verify `upgrade().is_some()` inside the write lock and roll back newly added bindings on concurrent `on_exit` (`CLOSED_BIT`) transitions, preventing stale bindings from blocking replacement actors.
  - Sealed `NameTable`, `ExportTable`, and `FactoryRegistry` on `clear_all()`, re-checked `is_shutting_down()` inside `ExportTable` write locks, and rejected foreign-system handles in `ActorSystem::register` after protocol registration.
  - Verified `(ProtocolId, ProtocolVersion, CodecId)` in `ProxyRegistry::{find, get_or_create_ready_proxy, get_or_create_routed_proxy, get_or_create_connecting_proxy}` to reject same-`WIRE_NAME` version or codec mismatches.
  - Deferred `NameTable` termination-hook installation, hook detachment, and strong `ActorRef` drops strictly outside `ExportTable::state` write locks.
- Fixed five additional multicast / broadcast group edge cases with deterministic regression coverage:
  - `Multicaster::subscribe` now rejects actors already closed or executing `on_exit` (`CLOSED_BIT` set) without leaking termination hooks or inflating live counts.
  - `BroadcastActor<P>` now preserves `ctx.current_priority()` (`.urgent()` / `Priority::High`) when fanning out `BroadcastMessage::Publish` to both local and remote subscribers.
  - Replaced `std::any::type_name` discrimination in `ActorSystem::register_protocol` with `Protocol::INNER_WIRE_NAME` (`BroadcastMessage<P>` forwards `Some(P::WIRE_NAME)`), allowing rolling-upgrade versions of the same inner protocol to coexist in one `ActorSystem` while still catching inner `ProtocolId` collisions.
  - Preserved exact `RemoteEncodeError::Codec` in `ProxyControlBlock::send_preencoded_one_way` so multi-hop `Routed` `FrameTooLarge` reports under `BroadcastReport::encode_failed` without misreporting `mailbox_full` or evicting healthy subscribers, and added missing `!replacement.is_writes_retired()` validation on routed retirement retries.
  - Cleared `sender` to `None` when inbound `OneWay` `source_node` clamping rejects `NodeId::INVALID`, `sys.node_id()` (e.g. Node A -> remote `BroadcastActor` on Node B -> subscriber on Node A), or unvalidated third-node relays, avoiding fabricated `(peer, foreign_actor_id)` sender addresses.
- Fixed seven `raf::io` (`io_broker`) concurrency, lifecycle, and backpressure bugs with deterministic regression coverage:
  - Moved `fence(Ordering::SeqCst)` in `TcpConnInner::on_peer_eof` ahead of `peer_eof_wake.notify_waiters()` to close a Dekker Store-Load lost-wakeup race on stalled zero-window writers.
  - Added graceful outbound write retirement (`UdpInner::retire_writes_on_local_exit`) for `Normal` / `Unreachable` actor exits (and `Normal` exits during `ActorSystem::shutdown()`), preserving final queued UDP datagrams instead of hard-closing `write_queue`.
  - Routed explicit TLS `flush()` through `poll_writer_io_with_guards` so stalled zero-window flushes honor `graceful_retire_wait` and sliding 2-second stall deadlines after `peer_eof` or `shutdown_write()`.
  - Fixed `SpaceWaiterSlot` byte-budget wakeup checks so 0-byte UDP datagram waiters (`needed_bytes == 0`) still wake whenever `avail_frames > 0` even when `avail_bytes == 0` or `rem_bytes` reaches `0`.
  - Passed `conn_graceful_retire_rx` into `TcpServer::bind_broker`'s `finish_accepted_stream` TLS handshake and `NewConnection` delivery so stalled handshakes abort immediately upon graceful broker exit.
  - Marked `write_queue.close()` when `SystemShutdown` interrupts `bounded_graceful_shutdown_write` so `TcpWriterHandle::is_closed()` never remains `false` after both pumps exit.
- Fixed six `watch` / `monitor` / `link` lifecycle and concurrency bugs with deterministic regression coverage (`tests/watch_link_regressions.rs` and module unit tests):
  - Routed `LinkSessionTable`'s local exit hook `WireFrame::LinkExited` through the proxy before `remove_link`, ensuring `Connecting` proxies queue `LinkExited` strictly behind `LinkEstablish` (preventing permanent remote zombie links and lost crash propagation) and keeping `Ready` deliveries scoped to `bound_peer_nonce`.
  - Guarded `LinkSessionTable::establish_outbound` against already-terminated and concurrently terminating local actors so `LinkEstablish` is never transmitted after `LinkExited` without a trailing teardown.
  - Updated `BlockingCtx::wait_for_any_response` (and `Probe`) to call `accept_linked_exit` when ignoring `ExitReason::Normal` linked exits under `trap_exit = false`, preventing permanent `pending_linked_exits` leaks and false suppression of subsequent abnormal exits.
  - Detached monitor callbacks from surviving (e.g., cross-system) targets when `ScopedActor::wait_down_inner` observes full shutdown and added post-install shutdown re-checks to `ScopedActor::{monitor, monitor_node}`.
  - Carried `NodeMonitorId` in internal `ControlSignal::NodeDown` so `Context::{demonitor_node, unwatch_node}` and `BlockingCtx::{demonitor_node, unwatch_node}` suppress already-queued `NodeDown` notifications consistently with `demonitor` and `unlink`.
  - Aborted `BlockingCtx::check_early_control_before_start` (and `inspect_closed_control_reason`) on active `LinkedExit(Kill)` matching event actors, and wrapped `ProxyControlBlock::{terminate, maybe_unwatch_and_gc}` callback loops in `catch_unwind`.
  - Replaced `yield_now()` busy spins during TCP/UDP shutdown active-enqueuer draining with sleep-armed `writer_notified()` waits, bounded per-turn `WriteAck` / `UdpEvent::Sent` draining to 64 entries so continuous ack traffic cannot starve inbound reads, and corrected `UdpConfig::reuse_address` default documentation.
- Fixed four concurrency and isolation races across I/O graceful close, remote linking, multicast dead-member tracking, and cross-system publishing with deterministic regression tests:
  - Added `BoundedIoWriteQueue::is_retired_and_drained()` checking `IO_RETIRED_BIT && enqueuers == 0` with `Acquire` strictly before `queue.is_empty()` across TCP half-close, TCP shutdown drain, and UDP shutdown drain, preventing tail-packet loss when an active enqueuer finishes pushing right after an empty dequeue.
  - Stamped monotonic `outbound_gen` ownership on `LinkSessionTable` edges and `ProxyControlBlock::links`, re-verifying ownership after `proxy.add_link` and rolling back strictly matching generations via `remove_link_if_gen`, eliminating orphaned proxy links and missing `ProxyUnwatch` under concurrent `LinkRemove(revoke_both)` / proxy termination while staying ABA-safe.
  - Reconciled `Multicaster<P>`'s shared dead-member tracking (`DeadTracker`) against in-flight `on_terminate` callbacks whose `detach_on_terminate()` returns `false`, preventing premature counter decrements from reporting `len() > 0` / `is_empty() == false` when zero live subscribers remain.
  - Added `ActorSystem::is_owned_local_actor` instance-identity validation in `ExportTable::validate_local_exportable` (invoked before `ensure_open` in `publish` / `publish_named`), `ActorSystem::{unpublish, unpublish_at}`, `ActorSystem::register`, and `EncodeCtx::resolve_wire_actor_ref`, preventing foreign actors from another `ActorSystem` sharing the same `NodeId` from opening listeners, publishing, serializing local exports, or unpublishing local actors.
- Fixed two adjacent concurrency races across remote link wire ordering and bounded I/O shutdown draining with deterministic regression coverage:
  - Serialized per-edge `LinkSessionTable` state transitions with outbound `LinkEstablish` / `LinkRemove` / `LinkExited` control-frame enqueue via 16-shard `wire_order` locks strictly outside `LinkSessionTable::state` and `RemoteManager::peers`, eliminating crossing bidirectional `unlink` + re-`link` windows where a stale `LinkEstablish` could overtake a compensating `LinkRemove(revoke_both = false)` and leave a one-sided remote zombie edge.
  - Added `BoundedMpmcRing::has_ready_item()` (and `BoundedIoWriteQueue::has_ready_item()`) distinguishing published head slots from slots merely reserved between `tail` CAS and `sequence.store(Release)`, and checked shutdown `deadline` before any retry branch in TCP/UDP drain loops so preempted producers sleep until notified or `deadline` instead of busy-spinning past the 2-second grace window.

## [0.3.1] - 2026-12-19

### Changed
- TLS now reads PEM certificate chains and private keys directly with `rustls-pki-types`. Inputs with multiple private keys are still rejected.
- Removed unused Criterion and its transitive CLI parser.
- **Breaking wire change.** Retired the unmaintained `bincode` Serde backend (and its advisory exception) and removed the unused `CodecId::JSON` constant; replaced the Serde path with `wincode` and `wincode_serde`, and renumbered built-in `CodecId` constants sequentially without gaps (`RAF_BINARY = 1`, `WINCODE = 2`, `WINCODE_SERDE = 3`; ID `0` remains unallocated). Upgrade all communicating peers together, including `raf_binary` nodes and factories using the default `SpawnArgs` codec. See the [migration guide](doc/user/05-serialization-and-codecs.md).
- Optimized `raf_binary` integer-vector encoding, framing, and decoding while keeping its binary payload wire layout unchanged. Added separate vector, codec timing (including 12-byte prefix and bare-vector alignment control cases `numbers_12b` / `numbers_bare`), allocation, and `--inflight N` concurrent benchmarks.
  - Use bounded frame size estimates and avoid recomputing them during unicast encoding. Eligible copied bulk numeric slices (`>= 8 KiB` for numeric `Vec`, `8–16 KiB` for copied `Bytes`) apply 32-byte relative alignment without wire padding.
  - Allow direct unicast frames to share a trailing `Bytes` payload of at least 16 KiB. Each frame owns its segment across nested and scoped-thread encoding. Invalid writes after a detached payload return a serialization error.
  - Merge 4-byte length prefixes with payloads for strings, `Bytes`, numeric `Vec<T>`, fixed-layout `Vec<Fixed>`, and fixed-KV `HashMap<K, V>` / `BTreeMap<K, V>`; coalesce contiguous fixed-size prefix fields on derived structs and replace `enter_nested` with compile-time static depth checks when exact nesting depth is known.
  - Decode fixed-layout protocol variants directly via `FixedBufReader` (eliminating intermediate stack copies), initialize fixed-layout vectors in spare capacity with unwind safety, bulk-copy little-endian primitive arrays, and validate UTF-8 via 64-byte ASCII chunk fast paths while preserving field-relative error offsets.
  - Support empty tuple and named variants in generated frame plans.
- Removed two bookkeeping allocations from the `wincode_serde` scope per encode or decode.

## [0.3.0] - 2026-12-15

### Added
- **Deterministic Single-Actor Test Harness (`feature = "test-util"`)**: Added `TestActorHarness<A>` (`start`, `actor_ref`, `actor`, `actor_mut`, `push`, `step_one`, `drain_idle`, `advance_and_drain`, `stop`) enabling synchronous single-step message execution and between-step state inspection on the caller's thread with zero intrusion on production hot paths.
- **Opt-In Multi-Hop Indirect Routing (`feature = "remote"`)**: Activated `FrameKind::ReservedRouted (0xFF)` with explicit static next-hop routing (`ActorSystem::{add_route, remove_route}`), `ActorSystemConfig::{allow_indirect_routing, max_route_hops}` (disabled by default to prevent open relays, bounded `hop_ttl` `1..=8`, strict rejection of nested `0xFF` frames), transparent cross-hop `Request`/`Response`/`ProxyWatch`/`ProxyDown`/`Link*` forwarding, and end-to-end destination `ExportTable` / `ExportGeneration` isolation.
- **Backward-Compatible Rolling Protocol Upgrades**: Added `Protocol::MIN_COMPATIBLE_VERSION` (defaulting to `PROTOCOL_VERSION` for 100% backward compatibility), `#[protocol(version = N, min_compatible_version = M)]` compile-time checked macro support, `[min_compatible_version, protocol_version]` range verification across `ExportTable` / `RegistryServ` / `SpawnServ`, and `RemoteProtocol::decode_variant_for_version`.
- **Four New `#![forbid(unsafe_code)]` Companion Crates**:
  - `raf-patterns`: `RoundRobinPool`, `RandomPool`, `ConsistentHashPool`, `ScatterGatherPool`, and demand-driven backpressured `WorkPullingCoordinator` with automatic dead-worker eviction.
  - `raf-supervise`: OTP-style supervision trees (`SupervisionStrategy::{OneForOne, OneForAll, RestForOne}`, exponential-backoff `RestartPolicy`, `ChildSpec`, `SupervisorHandle`) and `await_all_actors_done`.
  - `raf-flow`: Demand-driven backpressured stream pipelines (`Flow<T>::{from_stream, from_spsc, map, filter, batch, buffer_bounded, throttle, merge, consume_on}`) over `raf::lockfree::SpscRing` and `futures-core::Stream`.
  - `raf-console`: Lightweight zero-TUI terminal and JSON runtime inspector built on `ActorSystem::snapshot()` and optional `/metrics` scraping.
- **33 Hierarchical Runnable Examples & Complete Public Manual**: Added 28 categorized core examples (`examples/{basics,concurrency,io,remoting,testing}/`), 5 companion crate examples (`crates/*/examples/`), 13 public documentation guides under `doc/user/`, `CHANGELOG.md`, `CONTRIBUTING.md`, and `scripts/prepare_release_check.sh`.

### Changed
- **Local Microkernel & Queue Optimizations**:
  - Enabled 32-message `StackBatch` prefetching in `DispatchMode::Mixed` so hot synchronous variants stay on the zero-Future fast path even when cold `#[variant(async)]` handlers exist on the same protocol.
  - Relaxed `ShardedMpsc` hot push ordering from `SeqCst` to `AcqRel`/`Acquire` on `aarch64` (verified by exhaustive `loom` models) by moving Dekker `closed` synchronization to cold subqueue creation.
  - Upgraded `AsyncFanOutRequest` (`select_all` / `select_any`) and blocking `wait_for_any_response` from linear slot scanning to `O(1)` ready-queue wakeups; replaced `Condvar::notify_all` in mailbox backpressure with counted `notify_one` wakeups.
  - Added idle-period tail shrinking to `SlotGenSlab`, exact variable-length `Vec<T>::wire_size_hint` summation, and zero-`Box` inline type erasure for `Shared::project_arc` blocking broadcasts.
- **Remote Transport & IO Optimizations**:
  - Added segmented `write_vectored` (`IoSlice`) zero-copy outbound writes for large remote multicast payloads and plaintext `raf::io` TCP connections.
  - Indexed `ProxyRegistry` and `LinkSessionTable` by `NodeId` (`O(peer_items)` disconnect cleanup), lazily allocated connection `high_queue` buffers to cut idle per-connection memory, added byte-budget-aware writer wakeups, and eliminated temporary heap keys in `peer_for_host` lookups.

## [0.2.0] - 2026-08-20

### Added
- **Per-Variant Mixed Sync/Async Dispatch & Two-Phase Spawning**: Added `#[variant(async)]` and `#[request(..., async)]` (`DispatchMode::Mixed`), `Spawner` builder (`sys.spawner()`), and two-phase `spawn_with` / `spawn_ready_with` reusing the merged `MaybeUninit<A>` control-block slot.
- **High-Concurrency `ShardedWheelClock`, `Stash<P>`, `IdleTimeout` & Streams**: Replaced single-heap timers with a 16-shard 4-level `ShardedWheelClock` (`+607.9%` geomean throughput, zero early fires); added bounded `Stash<P>` (`unstash_one` / `unstash_all`), zero-churn `Context::set_idle_timeout`, `run_interval` / `run_interval_weak`, `SpawnOptions::hidden`, `spawn_linked` / `spawn_monitored`, `ActorCompanion<P>` (supporting `!Send` `LocalSet` hosts), `Recipient<M>` / `RequestRecipient<Req, Reply>`, `fan_out_request` (`select_all` / `select_any`), explicit `.send_async()` / `.send_timeout()` mailbox backpressure, and credit-driven `Context::consume_stream`.
- **High-Performance Safe TCP/UDP IO Broker (`feature = "io"`)**: Added 100% Safe Rust `raf::io::{TcpServer, TcpClient, UdpEndpoint}`, `ReadPolicy::{AtMost, Exactly, AtLeast, LengthPrefixed}`, `ReadControlHandle` (`halt` / `trigger` / `trigger_n`), centralized Broker and Per-Connection server modes, parallel TLS handshakes, and UDP `BytesMut` slab pooling with multicast and `SO_REUSEPORT`.
- **Async DNS, Dual-Stack TLS/mTLS & Connection Draining**: Added `EndpointAddr` async DNS + RFC 8305 Happy-Eyeballs (`ConnectConfig::{tcp_host, tls_host}`, `ListenConfig::with_advertised_host`), dual DNS SNI & IP SAN TLS verification, ALPN `"raf/1"`, `tls-native-roots`, `from_rustls` escape hatches, single-encode remote multicast caching, graceful `retire_writes()` half-close draining, and optional `large_frame_decode_offload_bytes`.
- **Zero-Overhead `metrics` & Prometheus Companion Crate**: Added conditional `feature = "metrics"` (12 runtime metrics; 0-byte ZST when disabled), always-on `ActorSystem::snapshot()` (`SystemSnapshot`), and the `#![forbid(unsafe_code)]` zero-`axum` crate `raf-metrics-prometheus`.

### Fixed
- Hardened full-stack `InstanceNonce` generation isolation across `ProxyControlBlock`, `PendingTable`, and `LinkSessionTable`; resolved inline re-entrant `Waker` livelock in `SingleConsumerWaker`; enforced strict cross-channel `High`/`Normal` FIFO ordering on `Stash::unstash_all`; and added lexical `unsafe` whitelist auditing across `#[cfg(test)]` and `#[cfg_attr(...)]` boundaries.

## [0.1.0] - 2025-09-25

### Added
- **Static-Protocol Actor Microkernel**: Initial release of `rust-actor-framework` (`raf`) and `raf-macros` targeting Rust Edition `2024` (MSRV `1.100`, `panic = "unwind"`).
- **Merged `ActorControlBlock` & Lock-Free Mailboxes**: Single-allocation intrusive control block with cache-line-padded `RefCountCore`, 4-channel priority mailbox (`Control`, `Response`, `High`, `Normal`), and static-dispatch backends (`StrictFifo`, `BoundedRing`, `UnorderedSharded`).
- **Execution Models & External Endpoints**: 64-batch zero-Future synchronous handlers, native AFIT async handlers with 3-way `.await` multiplexing, dedicated OS-thread `BlockingActor`, sharded `AsyncClient`, zero-thread `ScopedActor`, and `sync_request`.
- **Zero-`oneshot` Request Engine & Local Multicast**: 64-bit generational `SlotGen64` (`PendingTable`), non-escaping `RequestFuture<'c, R>`, `ResponsePromise<R>` (`deliver`, `fail`, cross-protocol `delegate`), zero-`Clone` `#[broadcast]`, `Multicaster<P>`, `BroadcastActor<P>`, and node-local `NameTable`.
- **BASP-Inspired Remoting & TLS**: Direct TCP and `tokio-rustls` TLS transport, handwritten binary `#[derive(WireCodec)]` (`raf_binary`) and the original Serde adapter, private-by-default `ExportTable` (`publish` / `publish_named`), `remote_actor` / `remote_lookup`, non-blocking third-node lazy direct connect, A+ `remote_spawn` with idempotency tombstones, and deterministic `TestSystem` / `MockClock` / `Probe<P>`.
