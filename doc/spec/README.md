# RAF Public Specifications

[Return to the repository home](../../README.md) · [User manual](../user/README.md) · [Roadmap](../../ROADMAP.md)

These documents describe the public architecture and behavioral contracts of RAF `v0.3.2`. They are maintained separately from internal interviews, historical planning documents, and implementation-task logs.

The Rust API reference on [docs.rs](https://docs.rs/rust-actor-framework) is authoritative for exact generic bounds and method signatures. When an older design example differs from the current implementation, the implementation and its regression tests determine the actual behavior.

## Specification Index

| Topic | Document | Scope |
|---|---|---|
| Runtime and lifecycle | [01. Runtime and lifecycle](01-runtime/SPEC.md) | Actor execution, spawning, ownership, lifecycle, links, monitors, clocks, and shutdown |
| Messaging and requests | [02. Messaging and requests](02-messaging/SPEC.md) | Protocols, mail builders, mailbox policies, pending requests, promises, and delegation |
| Registry and remoting | [03. Registry and remoting](03-remoting/SPEC.md) | Exports, proxies, frames, TCP/TLS, DNS, lazy connections, routing, and version negotiation |
| Remote spawning | [04. Remote spawn](04-remote-spawn/SPEC.md) | Typed factories, readiness, cancellation, idempotency, and orphan boundaries |
| Multicast and broadcast | [05. Multicast and broadcast](05-multicast/SPEC.md) | Subscriptions, fan-out, delivery reports, and lifecycle cleanup |
| Engineering and validation | [06. Engineering and validation](06-engineering/SPEC.md) | Features, configuration, testing, CI, benchmarks, safety, and release checks |
| Risks and limitations | [07. Risks and limitations](07-risks/SPEC.md) | Failure ambiguity, resource limits, identity risks, and operational constraints |
| References | [08. References](08-references/SPEC.md) | Public CAF and Rust ecosystem references |
| API map | [09. API map](09-api/SPEC.md) | Navigation to the principal public types and methods |

## Contract Conventions

- `remote`, `tls`, `io`, `metrics`, and `test-util` capabilities are feature-gated.
- The default feature set contains `macros`.
- Rust Edition 2024 and MSRV `1.100` apply to the public crates.
- `panic = "unwind"` is required for actor failure isolation.
- Actor references are private by default and require explicit publication before remote use.
- Network delivery is at-most-once. A timeout or disconnect can leave remote execution outcome unknown.
- High-priority traffic can starve normal traffic; use priorities deliberately.
- Public APIs and wire compatibility are different contracts and are reviewed separately.

## Versioning and Evolution

RAF currently follows `0.x` versioning. Public API changes are recorded in [CHANGELOG.md](../../CHANGELOG.md), with migration guidance where necessary.

Protocol versions and compatible-version ranges apply to application protocols. They do not imply that arbitrary RAF implementations or arbitrarily changed field layouts are compatible. Cross-version golden tests and real multi-node tests are required for a supported upgrade path.
