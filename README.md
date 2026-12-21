# `rust-actor-framework` (`raf`)

<p align="center">
  <img src="https://raw.githubusercontent.com/rust-actor-framework/rust-actor-framework/main/assets/raf-logo.png" alt="RAF — Rust Actor Framework logo" width="360" />
</p>

[![Crates.io](https://img.shields.io/crates/v/rust-actor-framework.svg)](https://crates.io/crates/rust-actor-framework)
[![docs.rs](https://docs.rs/rust-actor-framework/badge.svg)](https://docs.rs/rust-actor-framework)
[![CI](https://img.shields.io/github/actions/workflow/status/rust-actor-framework/rust-actor-framework/ci-test-matrix.yml?branch=main&label=CI)](https://github.com/rust-actor-framework/rust-actor-framework/actions)
[![MSRV](https://img.shields.io/badge/MSRV-1.100%2B-blue.svg)](https://www.rust-lang.org)
[![License](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-green.svg)](#safety-toolchain--license)

**`rust-actor-framework` (`raf` `v0.3.2`)** is a statically typed actor framework inspired by the [C++ Actor Framework (CAF)](https://github.com/actor-framework/actor-framework), designed for low-latency and high-concurrency applications.

RAF uses compile-time, strongly typed protocol macros to avoid per-message `Box<dyn Any>` boxing and per-request `oneshot` channels. It provides local concurrency, non-blocking TCP/UDP I/O brokers, BASP-inspired distributed communication with TLS/mTLS, multi-hop relay routing, rolling protocol upgrades, observability, and deterministic testing.

## Core Architecture Highlights

- **Static protocols and mixed sync/async dispatch (`#[derive(Protocol)]`)**: Generates strongly typed `handle_*` handlers, `on_*` lifecycle hooks, zero-`Clone` borrowed broadcasts through `#[broadcast]`, and the companion `<Protocol>BlockingMessage` enum. Per-variant `#[variant(async)]` and `#[request(..., async)]` annotations enable `DispatchMode::Mixed`, keeping synchronous variants on a zero-`Future` fast path while native Rust 2024 async handlers use three-way `.await` multiplexing.
- **Request-response without per-request `oneshot` channels (`SlotGen64`)**: Uses 64-bit generational slot IDs, bounded pending-request quotas, non-escaping `RequestFuture<'c, R>`, cross-protocol forwarding through `ResponsePromise::delegate`, and coordinated fan-out with `select_all` / `select_any` across `Context`, `AsyncClient`, `BlockingCtx`, and `ScopedActor`.
- **Merged `ActorControlBlock` allocation and statically dispatched mailboxes**: Cache-line-separated reference counts, four priority lanes (`Control > Response > High > Normal`), and three mailbox policies: `StrictFifo`, `BoundedRing`, and `UnorderedSharded`. `Recipient<M>` and `RequestRecipient<Req, Reply>` provide allocation-free protocol narrowing, while `spawn_ready_with` supports two-phase asynchronous initialization.
- **Sharded timing wheels, explicit state machines, and bounded streams**: Includes `ShardedWheelClock`, `Stash<P>` with Rust `enum` state machines, generation-based `set_idle_timeout`, `ActorCompanion<P>` for Tokio `LocalSet` and GUI loops, and demand-driven stream consumption through `Context::consume_stream`.
- **Distributed communication and rolling upgrades (`remote` / `tls`)**: Provides `#[derive(WireCodec)]` with in-place `BytesMut` encoding, zero-copy `Bytes` slicing, vectored writes, and native or Serde-based wincode integration. The distributed stack includes private-by-default exports, asynchronous DNS with RFC 8305 Happy Eyeballs, DNS SNI and IP SAN verification, TLS/mTLS with ALPN `"raf/1"`, non-blocking third-party connections, typed remote spawning, opt-in multi-hop routing, and `min_compatible_version` negotiation.
- **Controlled memory-safety policy**: The root crate uses `#![deny(unsafe_code)]` with an audited allowlist for selected hot paths. `raf-macros` and all five companion crates use `#![forbid(unsafe_code)]`. The safety workflow includes `scripts/check_unsafe_whitelist.sh`, Loom models, Miri with Stacked and Tree Borrows, fuzzing, and regression tests.

## Quick Start

For stateful or configurable actors, RAF recommends the **`XxxConfig + #[inline]/const fn XxxActor::new(cfg)`** construction pattern:

```rust
use std::time::Duration;
use raf::prelude::*;

#[derive(Clone, Debug)]
struct Add { a: i64, b: i64 }

#[derive(Clone, Debug)]
struct AsyncBonus { bonus: i64 }

#[derive(Protocol, Clone, Debug)]
#[protocol(name = "quickstart.calc")]
enum CalcProto {
    #[request(reply = i64)]
    Add(Add),
    #[request(reply = i64, async)]
    AsyncBonus(AsyncBonus),
    Reset,
}

struct CalcConfig { initial: i64 }
struct Calculator { total: i64 }

impl Calculator {
    #[inline]
    const fn new(cfg: CalcConfig) -> Self { Self { total: cfg.initial } }
}
impl Actor for Calculator { type Protocol = CalcProto; }

impl CalcProtoHandler for Calculator {
    fn handle_add(&mut self, _ctx: &mut Context<Self>, msg: Add) -> i64 {
        self.total += msg.a + msg.b;
        self.total
    }
    async fn handle_async_bonus(&mut self, _ctx: &mut Context<Self>, msg: AsyncBonus) -> i64 {
        tokio::task::yield_now().await;
        self.total += msg.bonus;
        self.total
    }
    fn handle_reset(&mut self, _ctx: &mut Context<Self>) { self.total = 0; }
}

fn main() {
    let sys = ActorSystem::new(ActorSystemConfig::default()).unwrap();
    sys.block_on(async {
        let calc = sys.spawn_ready(Calculator::new(CalcConfig { initial: 0 })).await.unwrap();
        let client = sys.async_client();
        assert_eq!(client.mail(Add { a: 20, b: 20 }).request(&calc, Duration::from_secs(5)).await.unwrap(), 40);
        assert_eq!(client.mail(AsyncBonus { bonus: 2 }).request(&calc, Duration::from_secs(5)).await.unwrap(), 42);
        client.mail(CalcProto::Reset).send(&calc).unwrap();
    });
    sys.shutdown_blocking().unwrap();
}
```

## Feature Flags & Companion Crates Matrix

### Cargo Feature Flags (`rust-actor-framework`)

| Feature | Default | Description |
|---|---|---|
| `macros` | **Yes** | Enables `#[derive(Protocol)]` from `raf-macros`; combining it with `remote` also exports `#[derive(WireCodec)]`. |
| `io` | No | Safe, non-blocking TCP/UDP brokers through `raf::io::{TcpServer, TcpClient, UdpEndpoint}`, `ReadPolicy`, and `ReadControlHandle`. |
| `remote` | No | BASP-inspired distributed messaging, asynchronous DNS and Happy Eyeballs, `WireCodec`, `WincodeCodec` and `SerdeWincodeCodec`, `ExportTable`, lazy third-party connections, typed remote spawning, opt-in multi-hop routing, and protocol-version negotiation. |
| `tls` | No | Implies `remote`; enables TLS/mTLS through `tokio-rustls`, DNS SNI and IP SAN verification, ALPN `"raf/1"`, and `from_rustls` customization. |
| `tls-native-roots` | No | Implies `tls`; enables `TlsCaBundle::from_native_roots()` for loading operating-system root certificates. |
| `metrics` | No | Enables instrumentation through `metrics = "0.24"`; disabled instrumentation compiles away. |
| `serde-config` | No | Derives `serde::{Serialize, Deserialize}` for `ActorSystemConfig` and `BlockingOptions`. |
| `test-util` | No | Enables `TestSystem`, `MockClock`, `Probe<P>`, and the single-step `TestActorHarness<A>`. |

### Workspace & Official Companion Crates (`v0.3.2`)

| Crate | Version | Safety Policy | Purpose |
|---|---:|---|---|
| `rust-actor-framework` (`raf`) | `0.3.2` | `#![deny(unsafe_code)]` with an audited allowlist | Actor microkernel, lock-free queues, and optional `io`, `remote`/`tls`, `metrics`, and `test-util` capabilities. |
| [`raf-macros`](raf-macros/README.md) | `0.3.2` | `#![forbid(unsafe_code)]` | Compile-time `#[derive(Protocol)]` and `#[derive(WireCodec)]` procedural macros. |
| [`raf-metrics-prometheus`](crates/raf-metrics-prometheus/README.md) | `0.3.2` | `#![forbid(unsafe_code)]` | Lightweight Prometheus `GET /metrics` export and Linux `/proc/self` process metrics without Axum or Hyper. |
| [`raf-patterns`](crates/raf-patterns/README.md) | `0.3.2` | `#![forbid(unsafe_code)]` | Worker routing through `RoundRobinPool`, `RandomPool`, `ConsistentHashPool`, `ScatterGatherPool`, and backpressured `WorkPullingCoordinator`. |
| [`raf-supervise`](crates/raf-supervise/README.md) | `0.3.2` | `#![forbid(unsafe_code)]` | OTP-style supervision trees (`OneForOne`, `OneForAll`, `RestForOne`), exponential-backoff `RestartPolicy`, and `await_all_actors_done`. |
| [`raf-flow`](crates/raf-flow/README.md) | `0.3.2` | `#![forbid(unsafe_code)]` | Demand-driven backpressure pipelines through `SpscRing`, `futures-core::Stream`, and `Flow<T>::consume_on`. |
| [`raf-console`](crates/raf-console/README.md) | `0.3.2` | `#![forbid(unsafe_code)]` | Lightweight runtime inspection through `ActorSystem::snapshot()` and `/metrics`, without a heavy TUI stack. |

See [ROADMAP.md](ROADMAP.md) for planned QUIC transport, distributed streams, discovery, and multi-language bindings. Application-layer HTTP/SSE, WebSocket, and custom JSON codec integrations are demonstrated as examples rather than built into the core.

## Performance Highlights

Reference measurements were recorded on a dual-socket `Intel Xeon E5-2680 v4 @ 2.40GHz` system running Linux x86_64 with `rustc 1.100.1 --release`. To reduce NUMA and SMT interference, the benchmarks used physical cores on NUMA node 0 (`taskset -c 0-4`), four Tokio workers, and the median of seven runs. Values are in `M msg/s`; each cell shows two independent runs (`Run 1 / Run 2`).

| Benchmark Scenario | Tellus 0.6 | Kameo 0.22 | RAF `StrictFifo` (default) | RAF `BoundedRing` | RAF `UnorderedSharded` | Observed comparison |
|---|---:|---:|---:|---:|---:|---|
| `flood (1p1c, 100k)` | `4.38 / 4.52` | `1.53 / 1.56` | **`7.83 / 6.56`** | **`9.79 / 7.88`** | **`18.40 / 14.15`** | Up to **4.2× Tellus / 12.0× Kameo** |
| `fan_out (8, 100k)` | `3.32 / 3.84` | `3.63 / 3.62` | **`4.39 / 4.82`** | `3.99 / 4.28` | `3.97 / 4.21` | Default mailbox approximately **+26% to +32% over Tellus** |
| `fan_out (32, 100k)` | `2.05 / 2.15` | `2.21 / 2.29` | `1.97 / 2.13` | `2.16 / 2.25` | **`2.26 / 2.40`** | Sharded mailbox leads Tellus and Kameo |
| `ping_pong (1 pair)` | `1.82 / 1.81` | `1.21 / 1.16` | `2.34 / 2.21` | **`2.63 / 2.17`** | `2.33 / 2.12` | Approximately **+17% to +44% over Tellus** |
| `ping_pong (8 pairs)` | `7.20 / 7.55` | `5.72 / 5.80` | `13.13 / 13.08` | **`14.67 / 14.42`** | `13.88 / 13.63` | Approximately **1.91× to 2.04× Tellus** and **2.5× Kameo** |
| `flood_4p1c (200k)` | `3.88 / 3.67` | `1.98 / 1.99` | `4.81 / 4.76` | `5.53 / 5.76` | **`20.79 / 20.31`** | Sharded mailbox approximately **5.4× Tellus / 10.4× Kameo** |
| `flood_16p1c (400k, 16w)` | `3.70 / 3.60` | `1.15 / 1.12` | `7.74 / 5.62` | `5.35 / 5.21` | **`20.09 / 21.68`** | Sharded mailbox approximately **6.0× Tellus / 19.4× Kameo** |

- Additional recorded subsystem results include **`14.99 Mops/s`** for `ShardedWheelClock`, **`74.96 Mops/s`** for the `SlotGen64` correlation engine, **`32.9 ns`** for a 32-byte `raf_binary` round trip, and zero-copy slicing of a 1 MiB `Bytes` payload.
- These measurements describe the documented host and workloads. See [`doc/user/09-performance-and-tuning.md`](doc/user/09-performance-and-tuning.md) for methodology, NUMA considerations, and mailbox selection guidance.

## Documentation & Examples Navigation

### Public Technical Manual ([`doc/user/`](doc/user/README.md))

- [**Documentation index and reading tracks**](doc/user/README.md)
- **Fundamentals**: [01. Concepts and architecture](doc/user/01-concepts-and-architecture.md) · [02. Getting started and configuration](doc/user/02-getting-started.md) · [03. Actors and lifecycle](doc/user/03-actors-and-lifecycle.md) · [04. Messaging and requests](doc/user/04-messaging-and-requests.md)
- **Distribution, I/O, and ecosystem**: [05. Serialization and codecs](doc/user/05-serialization-and-codecs.md) · [06. Distributed clusters, I/O brokers, and TLS security](doc/user/06-distributed-and-tls.md) · [07. Official companion crates](doc/user/07-ecosystem-crates.md)
- **Operations, tuning, and migration**: [08. Observability and deterministic testing](doc/user/08-observability-and-testing.md) · [09. Performance profiling and tuning](doc/user/09-performance-and-tuning.md) · [10. Migrating from C++ CAF](doc/user/10-migrating-from-caf.md) · [FAQ](doc/user/FAQ.md) · [Common pitfalls](doc/user/CommonPitfalls.md)
- **Design and planning**: [Public specifications](doc/spec/README.md) · [Roadmap](ROADMAP.md)

### Runnable Examples (`examples/` & `crates/*/examples/`)

The repository contains 33 core examples, five companion-crate examples, and one console CLI smoke target.

| Group | Count | Example commands | Coverage |
|---|---:|---|---|
| `examples/basics/` | 11 | `cargo run --example basics_01_hello_world`<br>`cargo run --example basics_11_infinite_timeout` | Minimal systems, mixed dispatch, error handling, delegation, response promises, state machines with `Stash`, timers, idle timeouts, links and monitors, blocking/scoped actors, `AsyncClient`, `ActorCompanion`, and infinite timeouts. |
| `examples/concurrency/` | 7 | `cargo run --example concurrency_01_fan_out_select`<br>`cargo run --example concurrency_03_multicast_broadcast` | Fan-out requests, bounded-mailbox `.send_async()` backpressure, zero-copy broadcasts, stream consumption, dedicated worker threads, `pipe_to_self`, actor pipelines, and dining philosophers. |
| `examples/io/` | 3 | `cargo run --features io --example io_01_tcp_echo_server_and_client`<br>`cargo run --features io --example io_03_udp_datagram_broker` | Centralized and per-connection TCP servers, length-prefixed framing, `TcpClient`, `ReadControlHandle`, UDP endpoints, multicast, and buffer pooling. |
| `examples/remoting/` | 6 | `cargo run --features remote --example remoting_01_distributed_calculator`<br>`cargo run --features tls --example remoting_04_dns_and_mtls` | Cross-node RPC with `WireCodec`, typed remote spawning, lazy third-party connections, DNS and mTLS, multi-hop routing, and rolling protocol upgrades. |
| `examples/testing/` | 2 | `cargo run --features test-util --example testing_01_deterministic_mock_clock`<br>`cargo run --features test-util --example testing_02_single_actor_harness` | Deterministic virtual-time testing with `TestSystem`, `MockClock`, `Probe<P>`, and `TestActorHarness<A>`. |
| `crates/*/examples/` | 5 | `cargo run -p raf-metrics-prometheus --example prometheus_metrics`<br>`cargo run -p raf-patterns --example work_pulling_and_router` | Prometheus metrics, work pulling, supervision, flow pipelines, and console inspection without introducing dependency cycles into the root crate. |

## Safety, Toolchain & License

- **Rust Toolchain**: Rust Edition `2024`, **MSRV `1.100+`**, using stable Rust syntax outside explicitly nightly-only tools such as fuzzing and Miri.
- **Panic Strategy**: **`panic = "unwind"` is required**. RAF relies on unwinding to isolate actor panics, construct `ExitReason::Panic`, and perform `Down`/`Link` and pending-request cleanup. `panic = "abort"` is unsupported.
- **Supported Platforms**: Tier 1 `x86_64-unknown-linux-gnu`; Tier 2 `aarch64-unknown-linux-gnu`. `no_std` is unsupported.
- **Safety Audit Model**: Production `unsafe` blocks carry `// SAFETY:` invariants and are covered by the allowlist checker, Loom models, Miri, fuzzing, and regression tests.
- **License**: Dual-licensed under the [MIT License](LICENSE-MIT) or [Apache License, Version 2.0](LICENSE-APACHE), at your option. See [CONTRIBUTING.md](CONTRIBUTING.md), [CHANGELOG.md](CHANGELOG.md), [ROADMAP.md](ROADMAP.md), and [SECURITY.md](SECURITY.md) for project policies.
