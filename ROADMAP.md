# RAF Roadmap

RAF (`rust-actor-framework`) is a statically typed actor framework for Rust,
inspired by the C++ Actor Framework (CAF). It focuses on predictable actor
semantics, high-throughput local messaging, bounded backpressure, distributed
communication, and deterministic testing.

This roadmap describes user-visible milestones. It does not include internal
implementation tasks or commit to calendar dates.

## Status Overview

| Stage | Target version | Status | Primary focus |
|---|---|---|---|
| Stage 0 | Design and project foundations | Complete | Requirements, architecture, wire contracts, and quality strategy |
| Stage 1 | `0.1.x` | Completed internal milestone | Actor microkernel and distributed systems foundation |
| Stage 2 | `0.2.0` | Completed internal milestone | Production lifecycle, actor primitives, I/O, and observability |
| Stage 3 | `0.3.x` | **Current public release (`0.3.2`)** | Distributed routing, companion crates, wincode/raf_binary codecs, testing, examples, and documentation |
| Stage 4 | `0.4.0` | Planned | QUIC, distributed streams, discovery, and cluster operations |
| Stage 5 | `0.5.0` | Longer-term planning | C, C++, and Python bindings over the shared Rust core |

Versions before `0.3.0` represent internal development milestones. The public
GitHub and crates.io release history begins with `0.3.0`.

## Stage 0 — Design and Project Foundations

**Status: Complete**

Stage 0 established the architectural and engineering boundaries for the
project:

- A statically typed protocol model with compile-time protocol and variant
  identities.
- Rust Edition 2024 and a documented minimum supported Rust version.
- Event-based actors, dedicated-thread blocking actors, and external
  asynchronous and synchronous clients.
- Explicit actor lifecycle, monitoring, linking, supervision boundaries, and
  failure propagation.
- Bounded resource management for mailboxes, pending requests, network frames,
  and write queues.
- A binary transport protocol with explicit size and structural limits.
- Performance benchmarks, concurrency model checking, memory-safety checks,
  fuzzing, and long-running soak tests.
- A modular Cargo workspace with optional functionality kept out of minimal
  builds.

## Stage 1 — Actor and Distributed Systems Foundation

**Internal milestone: `0.1.x`**

Stage 1 delivered the initial end-to-end actor framework.

### Actor Runtime

- Statically typed protocols and the `#[derive(Protocol)]` procedural macro.
- Event-based actors with synchronous fast-path handlers and native async
  handlers.
- Dedicated-thread blocking actors.
- `AsyncClient`, `ScopedActor`, and synchronous request helpers.
- Actor spawning, readiness, orderly shutdown, panic isolation, and structured
  exit reasons.
- Monitoring, linking, delayed messages, timers, and detached task integration.
- Local name registration, actor lookup, multicast, and broadcast facilities.

### Requests and Messaging

- Typed one-way messages and request-response interactions.
- Message correlation through `MessageId` and pending-request tables.
- `ResponsePromise` delivery, failure, delegation, and broken-promise handling.
- Bounded pending-request accounting and cancellation cleanup.
- Typed recipient handles and zero-copy broadcast payloads.

### Distributed Communication

- TCP transport with optional TLS and mutual TLS.
- Actor export, named publication, remote lookup, and proxy lifecycle
  management.
- Cross-node actor references and non-blocking third-party connection
  establishment.
- Typed remote actor factories and remote spawning with bounded recovery state.
- Serde interoperability and RAF's handwritten binary codec pipeline.
- Frame validation, heartbeat handling, connection deduplication, and peer
  failure notifications.

### Engineering Foundation

- Core benchmarks and performance baselines.
- Concurrency and memory-safety verification.
- Network fuzz targets, malformed-input regression tests, and soak-test
  infrastructure.
- Initial API documentation and runnable examples.

## Stage 2 — Production Lifecycle, I/O, and Observability

**Internal milestone: `0.2.0`**

Stage 2 expanded the core runtime into a more complete application framework.

### Actor and Runtime Enhancements

- Mixed synchronous and asynchronous handlers within one protocol.
- Bounded-mailbox asynchronous sending and timeout-aware backpressure.
- Delayed anonymous messages.
- Sharded hierarchical timing-wheel clocks.
- Bounded message stashing for state-machine-style actors.
- Idle handlers and periodic timers.
- Atomic spawn-and-link and spawn-and-monitor operations.
- More complete actor-system shutdown and blocking-thread reclamation.

### Messaging and External Integrations

- Fan-out requests with all-results and first-success coordination.
- Narrowed `Recipient` and `RequestRecipient` handles.
- `ActorCompanion` for UI loops, `LocalSet`, and other external event loops,
  including `!Send` host integration.
- Demand-driven local stream consumption with explicit credits.
- More precise remote error propagation and bounded pre-connect queues.

### Networking and Security

- Asynchronous DNS resolution and Happy Eyeballs connection establishment.
- Hostname advertisement without changing the fixed-size socket endpoint type.
- TLS DNS SNI, ALPN, native root certificates, and custom Rustls configuration.
- TCP half-close handling and bounded write draining.
- Optional offloading of large inbound frame decoding.

### Actor-Oriented I/O

- TCP clients and servers with centralized broker and per-connection actor
  modes.
- Configurable stream framing through `ReadPolicy`.
- Read-side credit control and bounded write queues.
- UDP connected and connectionless endpoints, multicast, and buffer reuse.

### Observability

- Optional metrics through the `metrics` facade.
- Read-only actor-system snapshots.
- The lightweight `raf-metrics-prometheus` companion crate.

## Stage 3 — Initial Public Release

**Current version: `0.3.2`**

Stage 3 is the first public GitHub and crates.io release.

### Deterministic Testing

- `TestActorHarness` for single-actor, synchronous, step-by-step testing.
- Deterministic virtual-time testing through `MockClock`.
- Typed probes and multi-actor integration testing.
- Expanded regression coverage for lifecycle, codec, mailbox, routing, and
  backpressure behavior.

### Distributed Routing and Protocol Evolution

- Opt-in multi-hop routing through explicit static next-hop routes.
- Bounded hop counts and validation of routed control and business frames.
- Private-by-default actor export checks at the final destination.
- Protocol version ranges and `min_compatible_version` negotiation.
- Version-aware message decoding for compatible rolling upgrades.

### Official Companion Crates

- **`raf-patterns`**: routing pools, scatter-gather, consistent hashing, and
  work-pulling coordination.
- **`raf-supervise`**: OTP-inspired supervision strategies, restart policies,
  backoff, and coordinated shutdown.
- **`raf-flow`**: bounded flow pipelines with mapping, filtering, batching,
  buffering, throttling, merging, and actor consumption.
- **`raf-console`**: lightweight runtime inspection through text, JSON, and
  Prometheus endpoints.
- **`raf-metrics-prometheus`**: Prometheus and health endpoints for RAF
  applications.

### Performance and Resource Management

- Stack-based synchronous batch dispatch.
- More efficient pending-request completion and fan-out collection.
- Reduced allocation and copying in codec, stream, and broadcast paths.
- Bounded connection, mailbox, request, and write-queue resources.
- Performance regression checks against documented baselines.

### Public Developer Experience

- Categorized runnable examples for core actors, concurrency, I/O, remoting,
  and testing.
- A structured user manual, FAQ, migration guide, and common-pitfalls guide.
- Documentation for all official companion crates.
- docs.rs configuration for the complete feature set.
- Contribution, changelog, licensing, and release-hygiene documentation.

## Stage 4 — QUIC, Distributed Streams, and Cluster Operations

**Target version: `0.4.0` — Planned**

Stage 4 focuses on larger distributed systems and more sophisticated network
semantics. Its scope may move to later versions if the required protocol and
correctness work is not complete.

### QUIC Multi-Stream Transport

- An optional QUIC backend based on Quinn.
- Independent ordered streams for isolated actor-to-actor traffic.
- A causal-barrier protocol that preserves lifecycle ordering across streams.
- Explicit coexistence and compatibility testing with TCP/TLS.
- Mutual TLS and conservative handling of QUIC features such as 0-RTT.
- Benchmarks comparing QUIC and TCP/TLS under mixed small-message and
  large-frame workloads.

### Distributed Credit-Based Streams

- Stream establishment, credit grants, bounded batches, completion, and
  cancellation across nodes.
- End-to-end backpressure from slow remote consumers to remote producers.
- Isolation of stream traffic from unrelated request-response traffic.
- Deterministic cleanup after cancellation, actor termination, connection
  failure, and route changes.
- Integration with `raf-flow` without adding a large reactive operator library
  to the core runtime.

### Discovery and Elastic Mesh Routing

- An optional `raf-discovery` companion crate.
- Static seed nodes, DNS SRV, Kubernetes headless-service discovery, and
  optionally mDNS.
- Dynamic route learning and controlled failover.
- Upgrading relayed communication to a direct connection when connectivity
  becomes available.
- Preservation of actor-export isolation, peer identity checks, and TLS trust
  boundaries.

### I/O and Application Integration Examples

- Custom channel injection and additional `raf::io` integration options.
- Reconnection helpers and Unix domain socket support.
- Standalone HTTP/SSE, WebSocket, and custom JSON codec examples using
  ecosystem libraries.
- These examples will remain integrations and demonstrations rather than
  built-in application protocol frameworks.

### Operations and Diagnostics

- TLS certificate hot reload without interrupting established connections.
- Support for appropriately protected PEM private keys.
- Optional OpenTelemetry trace-context propagation across actors and nodes.
- Allocation tracking for performance-sensitive tests.
- Evaluation of dedicated-thread event actors and wall-clock timer helpers.
- Additional cluster churn, failure-injection, and long-running soak coverage.

### Stage 4 Exit Criteria

- QUIC ordering and distributed-stream protocols have reviewed specifications.
- Existing TCP/TLS behavior remains covered by compatibility tests.
- Optional dependencies do not expand minimal default builds.
- New network paths pass functional, fuzz, performance, and soak validation.
- User documentation and runnable examples cover the new capabilities.

## Stage 5 — Multi-Language Bindings

**Target version: `0.5.0` — Longer-term planning**

Stage 5 explores C, C++, and Python bindings over the same Rust actor core.
It starts after the Stage 4 network and stream contracts are sufficiently
stable for an external ABI review.

### Shared Dynamic Bridge

- An optional, disabled-by-default `dynamic-bridge` feature.
- Runtime envelopes identified by protocol, variant, codec, and payload bytes.
- Raw actor publication and lookup that reuse the existing export and proxy
  security model.
- No additional field, virtual dispatch, or conditional branch in the default
  Rust hot path.

### C and C++

- A versioned C11 ABI exposed by the `raf-ffi` binding crate.
- Opaque handles, explicit ownership, bounded byte views, and structured status
  reporting.
- Panic containment at every Rust-to-C boundary.
- Generated C headers checked for drift in CI.
- A header-only C++17 RAII layer with `noexcept` callback adapters.
- C++ operation without requiring C++ exceptions.
- Separate C/C++ workspaces and sanitizer-enabled integration tests.

### Python

- Python 3.14+ bindings using PyO3 and Maturin.
- Standard and free-threaded Python packaging targets, subject to validation on
  the supported interpreter versions.
- `asyncio` actors through `ActorCompanion`.
- Synchronous actors on isolated worker threads.
- Buffer-protocol integration and typed Python stubs.
- Pythonic exceptions mapped from structured RAF errors.

### Cross-Language Messages

- A reviewed public byte specification for `raf_binary`.
- Golden-byte vectors checked across Rust, C, C++, and Python.
- A cross-language Protobuf example using ecosystem codec implementations.
- Cross-process interoperability tests covering messages, requests, failures,
  monitoring, linking, and actor-reference propagation.

### Stage 5 Exit Criteria

- Default Rust builds retain their existing runtime and memory-cost model.
- No Rust panic or C++ exception crosses an incompatible language boundary.
- C/C++ bindings pass their configured sanitizer and concurrency test suites.
- Python bindings pass standard and free-threaded test matrices where
  supported.
- Packaging and documentation cover C, C++, Python, and cross-language
  deployment.

## Continuing Work

Independent of feature milestones, RAF will continue to prioritize:

- Correctness and memory safety.
- Security fixes and clear vulnerability reporting.
- Deterministic regression tests for reported failures.
- Bounded resource usage under overload and disconnections.
- API documentation, examples, and migration guidance.
- Performance measurements using documented hardware and workloads.
- Dependency, license, rustdoc, and package-content checks.

Security fixes and correctness fixes take priority over roadmap features.

## Non-Goals

The following are intentional boundaries rather than pending roadmap items:

- Binary or source-level compatibility with C++ CAF.
- A replacement global scheduler for Tokio.
- Dynamically typed actors or a dynamic `become`/`unbecome` behavior stack.
- A strongly consistent global registry, distributed key-value store, or
  consensus implementation.
- Built-in HTTP, WebSocket, or JSON application-framework crates.
- A general-purpose CLI, INI, or HOCON parsing framework.
- A built-in asynchronous logging backend; RAF uses the `log` facade.
- A full ReactiveX-style operator library in the core crate.
- Legacy global CAF groups; RAF uses multicast, broadcast, and flow facilities.
- Tight coupling to Qt, libcurl, serial-device, or other platform-specific
  application frameworks.

These boundaries may be revisited through a focused RFC if user requirements
change.

## Release and Compatibility Policy

- RAF currently follows the compatibility expectations of a `0.x` project.
- Source-incompatible changes and required migrations are documented in
  `CHANGELOG.md` and the user manual.
- Wire compatibility is evaluated separately from Rust source compatibility.
- Protocol-version negotiation does not imply that arbitrary RAF versions or
  message schemas are interchangeable.
- Features may move to a later milestone when additional correctness,
  security, or protocol work is required.
- No calendar release date is implied by this roadmap.

## Related Documentation

- [Project overview and quick start](README.md)
- [Release history](CHANGELOG.md)
- [User manual](doc/user/README.md)
- [Public specifications](doc/spec/README.md)
- [Contribution guide](CONTRIBUTING.md)
- [Security policy](SECURITY.md)
