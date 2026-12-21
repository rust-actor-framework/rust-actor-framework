# `rust-actor-framework` (`raf` `v0.3.2`) Documentation

[Return to the repository home](../../README.md)

Welcome to the official RAF technical manual. This directory contains thirteen structured guides covering the quick start, actor microkernel concepts, distributed security, performance tuning, testing, and common pitfalls.

## 1. Reading Tracks

- **Rust backend developers getting started**
  1. [02. Getting started and configuration](02-getting-started.md) — Install the dependency, understand Attached/Owned runtimes, and use the `XxxConfig + XxxActor::new(cfg)` construction pattern.
  2. [03. Actors and lifecycle](03-actors-and-lifecycle.md) — Learn event actors, blocking actors, external endpoints, links, monitors, and `Stash` state machines.
  3. [04. Messaging and requests](04-messaging-and-requests.md) — Learn `MailBuilder`, `ResponsePromise::delegate`, `fan_out_request`, backpressure, and broadcast.
  4. [Common pitfalls](CommonPitfalls.md) — Review incorrect and correct production patterns before deployment.
- **Distributed systems and network architects**
  1. [01. Concepts and architecture](01-concepts-and-architecture.md)
  2. [05. Serialization and codecs](05-serialization-and-codecs.md) — `#[derive(WireCodec)]` (`raf_binary`), zero-copy buffers, and cross-node `ActorRef` propagation.
  3. [06. Distributed clusters, I/O brokers, and TLS security](06-distributed-and-tls.md) — `raf::io`, private exports, mTLS, multi-hop trust boundaries, rolling upgrades, and local-versus-network semantics.
  4. [07. Official companion crates](07-ecosystem-crates.md) — Routing pools, OTP supervision, backpressured flows, Prometheus, and terminal inspection.
- **Teams migrating from C++ CAF**
  1. [10. Migrating from C++ CAF](10-migrating-from-caf.md) — Concept and API mapping for `typed_actor`, state machines and `Stash`, groups, brokers, and flows.
  2. [Frequently asked questions](FAQ.md)
- **Performance engineers and SREs**
  1. [08. Observability and deterministic testing](08-observability-and-testing.md) — Core metrics, `SystemSnapshot`, and the two-level `TestActorHarness` / `MockClock` testing model.
  2. [09. Performance profiling and tuning](09-performance-and-tuning.md) — Envelope size, mailbox-policy selection, NUMA affinity, and batch-yield tuning.

## 2. Complete Table of Contents

| Chapter | File | Main topics |
|---|---|---|
| **Index** | [`README.md`](README.md) | Reading tracks, chapter navigation, and example cross-references |
| **01** | [`01-concepts-and-architecture.md`](01-concepts-and-architecture.md) | Static protocols, merged actor control blocks, batch dispatch, three-way `.await` handling, and `SlotGen64` correlation |
| **02** | [`02-getting-started.md`](02-getting-started.md) | Cargo dependencies, feature selection, Owned/Attached actor systems, `ActorSystemConfig`, `serde-config`, and actor construction |
| **03** | [`03-actors-and-lifecycle.md`](03-actors-and-lifecycle.md) | Sync/async/mixed event actors, two-phase spawning, `BlockingActor`, `AsyncClient`, `ScopedActor`, `ActorCompanion`, links, monitors, `Stash`, and idle timeouts |
| **04** | [`04-messaging-and-requests.md`](04-messaging-and-requests.md) | Five mail builders, request futures, response promises and delegation, fan-out, recipients, broadcast, backpressure, and stream consumption |
| **05** | [`05-serialization-and-codecs.md`](05-serialization-and-codecs.md) | `WireCodec`, `WincodeCodec` and `SerdeWincodeCodec`, codec security budgets, remote `ActorRef` values, and protocol identities |
| **06** | [`06-distributed-and-tls.md`](06-distributed-and-tls.md) | TCP/UDP brokers, distributed frames, export isolation, lazy connections, remote spawning, DNS/SNI/ALPN/mTLS, multi-hop routing, and rolling upgrades |
| **07** | [`07-ecosystem-crates.md`](07-ecosystem-crates.md) | Integration guidance for all five official companion crates and external HTTP/WebSocket applications |
| **08** | [`08-observability-and-testing.md`](08-observability-and-testing.md) | Metrics, runtime snapshots, deterministic testing, Miri, Loom, fuzzing, and soak tests |
| **09** | [`09-performance-and-tuning.md`](09-performance-and-tuning.md) | Compact envelopes, mailbox thresholds, batch yielding, large-frame offload, and NUMA methodology |
| **10** | [`10-migrating-from-caf.md`](10-migrating-from-caf.md) | Mapping C++ CAF concepts, lifecycle, state machines, multicast, I/O brokers, and streams to RAF |
| **Appendix A** | [`FAQ.md`](FAQ.md) | MSRV, unwinding, request correlation, blocking actors, rolling upgrades, NAT, and architectural questions |
| **Appendix B** | [`CommonPitfalls.md`](CommonPitfalls.md) | Frequent production mistakes with incorrect-versus-correct code comparisons |

## 3. Example Cross-Reference

- **Basics (11)**: `examples/basics/01_hello_world.rs` through `11_infinite_timeout.rs`; see chapters 02, 03, and 04.
- **Concurrency and backpressure (7)**: `examples/concurrency/01_fan_out_select.rs` through `07_dining_philosophers.rs`; see chapters 04 and 09.
- **TCP/UDP brokers (3)**: `examples/io/01_tcp_echo_server_and_client.rs` through `03_udp_datagram_broker.rs`; see chapter 06.
- **Distribution and security (6)**: `examples/remoting/01_distributed_calculator.rs` through `06_rolling_upgrade_versions.rs`; see chapters 05 and 06.
- **Deterministic testing (2)**: `examples/testing/01_deterministic_mock_clock.rs` and `02_single_actor_harness.rs`; see chapter 08.
- **Companion crates (5)**: `crates/{raf-metrics-prometheus,raf-patterns,raf-supervise,raf-flow,raf-console}/examples/`; see chapters 07 and 08.

For planned functionality, see the root [ROADMAP.md](../../ROADMAP.md). For public design contracts, see [`doc/spec/`](../spec/README.md).
