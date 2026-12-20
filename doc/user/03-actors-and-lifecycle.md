# 03. Actors and Lifecycle

[← Previous: 02. Getting started and configuration](02-getting-started.md) · [Documentation index](README.md) · [Next: 04. Messaging and requests →](04-messaging-and-requests.md)

RAF provides one statically typed communication model with five complementary execution and interaction mechanisms: event-based **`Actor`**, **`BlockingActor`**, **`AsyncClient`**, **`ScopedActor`**, and **`ActorCompanion<P>`**.

## 1. Event-Based `Actor`: Synchronous, Asynchronous, and Mixed Dispatch

Most concurrent stateful services implement the `Actor` trait. `#[derive(Protocol)]` supports three handler modes:

1. **Synchronous fast path (`DispatchMode::AllSync`, the default)**: Every `handle_*` is an ordinary synchronous `fn`, executed in batches without constructing a future for each message.
2. **Fully asynchronous mode (`DispatchMode::AllAsync`)**: Mark the protocol with `#[protocol(..., async)]`; all handlers use native Rust 2024 `async fn`.
3. **Per-variant mixed mode (`DispatchMode::Mixed`)**: Keep most of the protocol synchronous and mark only cold asynchronous variants with `#[variant(async)]` or `#[request(reply = R, async)]`. Consecutive synchronous messages still use stack-based batch dispatch, and only an asynchronous variant enters `.await` polling.

```rust
use std::time::Duration;
use raf::prelude::*;

#[derive(Clone, Debug)]
struct FastIncr(u64);

#[derive(Clone, Debug)]
struct SlowFlush;

#[derive(Protocol, Clone, Debug)]
#[protocol(name = "guide.mixed_counter")]
enum CounterProto {
    /// Hot path: synchronous batched execution without a per-message future.
    FastIncr(FastIncr),
    /// Cold path: this variant may await asynchronous operations.
    #[request(reply = u64, async)]
    SlowFlush(SlowFlush),
}

struct CounterActorConfig {
    initial: u64,
}

struct CounterActor {
    count: u64,
}

impl CounterActor {
    #[inline]
    const fn new(cfg: CounterActorConfig) -> Self {
        Self { count: cfg.initial }
    }
}

impl Actor for CounterActor {
    type Protocol = CounterProto;

    async fn on_start(&mut self, _ctx: &mut Context<Self>) -> Result<(), ActorError> {
        Ok(())
    }

    fn on_exit(&mut self, _ctx: &mut Context<Self>, _reason: ExitReason) {}
}

impl CounterProtoHandler for CounterActor {
    fn handle_fast_incr(&mut self, _ctx: &mut Context<Self>, msg: FastIncr) {
        self.count += msg.0;
    }

    async fn handle_slow_flush(&mut self, _ctx: &mut Context<Self>, _msg: SlowFlush) -> u64 {
        tokio::time::sleep(Duration::from_millis(1)).await;
        self.count
    }
}
```

## 2. Initial State and Two-Phase Asynchronous Spawning

### 2.1 `spawn` vs `spawn_ready` and `SpawnOptions`

- **`sys.spawn(actor)`**: Allocates and schedules the actor, then synchronously returns `Result<ActorRef<P>, ActorError>`. Messages can be queued immediately and are consumed after successful startup. If `on_start` returns `Err`, the actor runs `on_exit(ExitReason::Failed(err))` and pending requests are failed.
- **`sys.spawn_ready(actor).await`**: Waits for successful `on_start` completion before returning `Result<ActorRef<P>, SpawnFailed>`. Use it when dependent services must not start before this actor is ready.
- **`SpawnOptions` and the chained `Spawner`**: Configure mailbox capacity, mailbox policy, and hidden status through `sys.spawner()` or `ctx.spawner()`. A `hidden(true)` background actor is excluded from `active_user_actors` and is terminated after ordinary user actors have drained during system shutdown.

```rust
use raf::prelude::*;

async fn spawn_configured<A: Actor + HandlerDispatch>(
    sys: &ActorSystem,
    actor: A,
) -> Result<ActorRef<A::Protocol>, SpawnFailed> {
    sys.spawner()
        .mailbox_capacity(4_096)
        .mailbox_policy(MailboxPolicy::BoundedRing(4_096))
        .hidden(false)
        .spawn_ready(actor)
        .await
}
```

### 2.2 Two-Phase Initialization Without `Option` Fields

When an actor needs a resource created with `.await`, such as a database connection or a negotiated child-actor handle, and initialization also needs `ctx.self_ref()`, use **`XxxConfig` + `spawn_ready_with`**.

The runtime uses the control block's `MaybeUninit<A>` storage directly, avoiding `Option<Client>` in the actor's steady-state representation:

```rust
use raf::prelude::*;

#[derive(Protocol, Clone, Debug)]
#[protocol(name = "guide.db_worker")]
enum DbProto {
    Ping,
}

struct DbWorkerConfig {
    dsn: String,
}

struct FakeConn(String);

struct DbWorker {
    conn: FakeConn,
}

impl DbWorker {
    #[inline]
    fn new(_cfg: DbWorkerConfig, conn: FakeConn) -> Self {
        Self { conn }
    }
}

impl Actor for DbWorker { type Protocol = DbProto; }
impl DbProtoHandler for DbWorker {
    fn handle_ping(&mut self, _ctx: &mut Context<Self>) {
        let _ = &self.conn.0;
    }
}

async fn spawn_db_worker(sys: &ActorSystem, cfg: DbWorkerConfig) -> Result<ActorRef<DbProto>, SpawnFailed> {
    sys.spawner()
        .mailbox_capacity(1_024)
        .spawn_ready_with(|ctx| async move {
            let _my_addr = ctx.self_addr();
            let conn = FakeConn(cfg.dsn.clone());
            Ok(DbWorker::new(cfg, conn))
        })
        .await
}
```

## 3. `BlockingActor`: A Pull Model on a Dedicated OS Thread

Components that perform blocking disk I/O, call synchronous C FFI libraries, access hardware devices, or perform CPU-heavy blocking work should implement `BlockingActor` instead of occupying Tokio's asynchronous workers.

- Each `BlockingActor` runs on a dedicated managed OS thread. `BlockingOptions` configures the thread name, mailbox capacity, and stack size (2 MiB by default).
- `#[derive(Protocol)]` generates `<Protocol>BlockingMessage`. Request variants become `(Req, ResponsePromise<Reply>)`; dropping an unanswered promise returns `RequestError::BrokenPromise`. Broadcast variants contain zero-copy read-only `Shared<T>` values.

```rust
use raf::prelude::*;

#[derive(Clone, Debug)]
struct HashJob(Vec<u8>);

#[derive(Protocol, Clone, Debug)]
#[protocol(name = "guide.blocking_hasher")]
enum HasherProto {
    #[request(reply = u64)]
    Compute(HashJob),
}

struct HasherConfig {
    seed: u64,
}

struct HasherActor {
    seed: u64,
}

impl HasherActor {
    #[inline]
    const fn new(cfg: HasherConfig) -> Self {
        Self { seed: cfg.seed }
    }
}

impl BlockingActor for HasherActor {
    type Protocol = HasherProto;

    fn run(&mut self, ctx: &mut BlockingCtx<Self>) {
        loop {
            match ctx.receive() {
                BlockingEvent::Message(HasherProtoBlockingMessage::Compute(job, promise)) => {
                    let digest = job.0.iter().fold(self.seed, |acc, &b| acc.wrapping_mul(1099511628211) ^ (b as u64));
                    promise.deliver(digest);
                }
                BlockingEvent::Stop(_reason) => break,
                _ => {}
            }
        }
    }
}
```

> **Important**: An OS-blocking system call cannot be preempted by the async runtime. Sending `Kill` wakes `ctx.receive()` and `ctx.receive_timeout()`, but cannot forcibly interrupt a third-party C function that is already blocked.

## 4. External Endpoints and `ActorCompanion<P>`

Non-actor code can interact with actors through three complementary endpoint types:

| Endpoint | Construction | Threading model and use cases |
|---|---|---|
| **`AsyncClient`** | `sys.async_client()` | `Clone + Send + Sync`; clones share an identity, sharded pending state, a response-router task, and a common pending-request quota. Suitable for asynchronous Axum/Tonic handlers and other Tokio tasks. |
| **`ScopedActor`** | `sys.scoped()` / `sync_request(&who, msg, timeout)` | A synchronous, `!Sync` endpoint that uses the caller's current OS thread for requests and `wait_down`, without creating a background thread. |
| **`ActorCompanion<P>`** | `sys.spawn_companion::<P>(cap)` | Returns `(ActorRef<P>, ActorCompanion<P>)`. The `ActorRef` can cross threads and be published remotely; the external event loop drives the companion through `.next().await` or `.try_next()`. |

### Driving `!Send` State in a Tokio `LocalSet`

RAF's core `Actor` remains `Send`, avoiding a split trait hierarchy. Applications that must manipulate `!Send` objects such as `Rc<RefCell<_>>`, WASM/JS handles, or single-threaded GUI controls can hold an `ActorCompanion<P>` inside a `tokio::task::LocalSet` while retaining a normal typed `ActorRef<P>`:

```rust
use std::cell::RefCell;
use std::rc::Rc;
use std::time::Duration;
use raf::prelude::*;

#[derive(Clone, Debug)]
struct ReadLocal;

#[derive(Protocol, Clone, Debug)]
#[protocol(name = "guide.localset_companion")]
enum UiProto {
    #[request(reply = usize)]
    ReadLocal(ReadLocal),
}

async fn bridge_non_send_localset(sys: &ActorSystem) -> Result<(), ActorError> {
    let (ui_ref, mut companion) = sys.spawn_companion::<UiProto>(Some(256))?;

    let local = tokio::task::LocalSet::new();
    let local_driver = local.run_until(async move {
        // !Send state stays inside the current single-threaded LocalSet.
        let non_send_dom: Rc<RefCell<Vec<String>>> = Rc::new(RefCell::new(vec!["ready".into()]));

        if let Some(CompanionEvent::Message { msg, sender: _sender, .. }) = companion.next().await {
            match msg {
                UiProtoBlockingMessage::ReadLocal(_, promise) => {
                    promise.deliver(non_send_dom.borrow().len());
                }
            }
        }
        companion.close(ExitReason::Normal);
    });

    let client = sys.async_client();
    let (_, len) = tokio::join!(local_driver, async {
        client.mail(ReadLocal).request(&ui_ref, Duration::from_secs(3)).await.unwrap()
    });
    assert_eq!(len, 1);
    Ok(())
}
```

The complete runnable example is `examples/basics/10_async_client_and_companion.rs`.

## 5. Lifecycle Hooks, `ExitReason`, `Monitor`, and `Link`

### 5.1 Structured Exit Reasons

- **`ExitReason::Normal`**: Voluntary normal termination and the only variant for which `reason.is_normal()` returns `true`.
- **`ExitReason::UserShutdown`**: Graceful termination initiated by actor-system shutdown.
- **`ExitReason::Unreachable`**: Automatic collection after the actor loses all strong keepalive references and pending work.
- **`ExitReason::Kill`**: Forced termination through the control channel.
- **`ExitReason::Panic(PanicError)`**: A panic captured during actor execution or lifecycle handling.
- **`ExitReason::Failed(ActorError)`**: A structured actor failure.
- **`ExitReason::RemoteLinkUnreachable`**: A remote peer or route became unavailable.

Use `reason.is_abnormal()` when deciding whether link failure propagation applies. `UserShutdown` and `Unreachable` are distinct lifecycle outcomes, not aliases for `Normal`.

### 5.2 One-Way `Monitor` vs Bidirectional `Link`

- **`ctx.monitor(&target)` / `ctx.watch(&target)`** (and **`ctx.spawn_monitored(child)` / `ctx.spawn_watched(child)`**): One-way observation. When the target terminates, the watcher receives `on_watched_down(&mut self, ctx, Down { source, reason, monitor_id })`. Ordered delivery follows earlier business messages by default; use `ctx.monitor_urgent(&target)` / `ctx.watch_urgent(&target)` when the notification must bypass ordinary backlog, and `ctx.demonitor(id)` / `ctx.unwatch(id)` to cancel. The `#[inline(always)]` `watch*` / `unwatch*` aliases (`watch`, `watch_urgent`, `unwatch`, `watch_node`, `unwatch_node`, `spawn_watched`, `spawn_watched_with_options`) are available consistently across `Context`, `BlockingCtx`, `AsyncClient`, `ScopedActor`, `ActorCompanion`, and `Probe`.
- **`ctx.link(&target)`** or **`ctx.spawn_linked(child)`**: Bidirectional lifecycle coupling. An abnormal peer exit normally propagates to the linked actor. Supervisors can override `on_linked_down(&mut self, ctx, exit: Exit)` to intercept it. A blocking actor can instead call `ctx.set_trap_exit(true)` to receive the event in its pull loop.

## 6. State Machines with `Stash<P>` and Generation-Based Idle Timeouts

RAF deliberately uses **Rust `enum` state machines + bounded `Stash<P>`** rather than CAF-style dynamically allocated `become` / `unbecome` closures. This keeps states explicit and preserves compile-time checks.

- While in `Initializing`, `Locked`, or another temporarily incompatible state, use `self.stash.push(ctx, msg)`, `self.stash.push_current_broadcast(ctx)`, or `self.stash.push_request(ctx, req, promise)` to defer one-way messages, broadcasts, and deferred requests.
- Once ready, call `self.stash.unstash_all(ctx)` or `unstash_one(ctx)`. Deferred messages are replayed before newly arriving traffic while preserving their original `High`/`Normal` ordering.
- **Generation-based idle timeouts**: `ctx.set_idle_timeout` advances activity generations rather than reallocating a timer for every message. `IdleRefMode::Weak` does not prevent `Unreachable` collection, while `IdleRefMode::Strong` keeps the actor alive. `IdleRepeat::Once` and `IdleRepeat::Repeat` select one-shot or repeating behavior.

See `examples/basics/06_state_machine_stash.rs` and `examples/basics/07_timers_and_idle_timeout.rs` for complete examples.
