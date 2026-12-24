//! Event-based [`Actor`] abstraction, system lifecycle events, and zero-overhead
//! static message dispatch traits.

use std::future::Future;

use crate::error::{ActorError, ExitReason};
use crate::id::{ActorAddr, MonitorId, NodeId};
use crate::protocol::{Payload, Protocol};
use crate::request::promise::RawReplyRoute;

pub(crate) mod cell;
pub(crate) mod companion;
pub(crate) mod context;
pub(crate) mod handle;
pub(crate) mod lifecycle;
pub(crate) mod recipient;
pub(crate) mod stash;
pub(crate) mod stream_consumer;

pub use companion::{ActorCompanion, CompanionEvent};
pub use context::{Context, IdleRefMode, IdleRepeat};
pub use handle::{ActorRef, WeakActorRef};
pub use recipient::{
    OneWayTarget, Recipient, RequestRecipient, RequestTarget, WeakRecipient, WeakRequestRecipient,
};
pub use stash::{Stash, StashFullError};
pub use stream_consumer::StreamSubscription;

/// System notification delivered to an actor when a monitored target terminates.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Down {
    /// Address of the terminated actor.
    pub source: ActorAddr,
    /// Reason the monitored actor exited.
    pub reason: ExitReason,
    /// Monitor registration handle identifying which `monitor` triggered this event.
    pub monitor_id: MonitorId,
}

/// System notification delivered to an actor when a linked peer terminates.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Exit {
    /// Address of the terminated linked actor.
    pub source: ActorAddr,
    /// Reason the linked actor exited.
    pub reason: ExitReason,
}

/// System notification delivered when a monitored remote node disconnects or
/// becomes unreachable.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct NodeDown {
    /// Node instance that disconnected or is unreachable.
    pub node_id: NodeId,
    /// Structured error describing why the connection closed or was unavailable.
    pub error: ActorError,
}

/// Core lifecycle and system-event trait for event-based actors.
///
/// Naming discipline:
/// - Lifecycle and system hooks on `Actor` always use the `on_*` prefix.
/// - Protocol business message handlers on generated `<Protocol>Handler` traits
///   always use the `handle_*` prefix.
///
/// # Example
///
/// ```rust
/// # #[cfg(feature = "macros")]
/// # fn main() {
/// use std::time::Duration;
/// use raf::prelude::*;
///
/// #[derive(Clone, Debug)]
/// struct Inc(i64);
///
/// #[derive(Protocol, Clone, Debug)]
/// #[protocol(name = "doc.actor.counter")]
/// enum CounterProto {
///     #[request(reply = i64)]
///     Inc(Inc),
/// }
///
/// struct Counter { value: i64 }
///
/// impl Actor for Counter {
///     type Protocol = CounterProto;
/// }
///
/// impl CounterProtoHandler for Counter {
///     fn handle_inc(&mut self, _ctx: &mut Context<Self>, msg: Inc) -> i64 {
///         self.value += msg.0;
///         self.value
///     }
/// }
///
/// let sys = ActorSystem::new(ActorSystemConfig::default()).unwrap();
/// sys.block_on(async {
///     let counter = sys.spawn_ready(Counter { value: 10 }).await.unwrap();
///     let out = sys
///         .async_client()
///         .mail(Inc(5))
///         .request(&counter, Duration::from_secs(5))
///         .await
///         .unwrap();
///     assert_eq!(out, 15);
/// });
/// sys.shutdown_blocking().unwrap();
/// # }
/// # #[cfg(not(feature = "macros"))]
/// # fn main() {}
/// ```
pub trait Actor: Send + Sized + 'static {
    /// Static message protocol accepted by this actor.
    type Protocol: Protocol;

    /// Asynchronous initialization hook executed once before processing business
    /// messages (native AFIT, zero boxing).
    ///
    /// If `on_start` returns `Err(err)`, calls `ctx.quit(...)`, or panics, the
    /// actor still runs the unified exit sequence and invokes [`Actor::on_exit`]
    /// exactly once.
    fn on_start(
        &mut self,
        _ctx: &mut Context<Self>,
    ) -> impl Future<Output = Result<(), ActorError>> + Send {
        async { Ok(()) }
    }

    /// Invoked when a monitored actor terminates.
    fn on_watched_down(&mut self, _ctx: &mut Context<Self>, down: Down) {
        log::warn!(
            "unhandled down message from {:?} ({:?}): {}",
            down.source,
            down.monitor_id,
            down.reason
        );
    }

    /// Invoked when a linked actor terminates.
    ///
    /// By default, abnormal exits terminate the local actor via `ctx.quit(exit.reason)`,
    /// whereas [`ExitReason::Normal`] is ignored.
    fn on_linked_down(&mut self, ctx: &mut Context<Self>, exit: Exit) {
        if !exit.reason.is_normal() {
            ctx.quit(exit.reason);
        }
    }

    /// Invoked when a monitored remote node disconnects or becomes unreachable.
    fn on_node_down(&mut self, _ctx: &mut Context<Self>, nd: NodeDown) {
        log::warn!("unhandled node_down from {:?}: {}", nd.node_id, nd.error);
    }

    /// Final synchronous cleanup hook invoked **exactly once** during actor exit.
    fn on_exit(&mut self, _ctx: &mut Context<Self>, _reason: ExitReason) {}
}

/// Compile-time message dispatch mode computed by `#[derive(Protocol)]`.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum DispatchMode {
    /// Every variant is synchronous: 100% zero-Future 64-msg batch fast path.
    AllSync,
    /// Mixed protocol (`#[variant(async)]` / `#[request(..., async)]`):
    /// synchronous variants run on the zero-Future fast path while only async
    /// variants enter `poll_with_3way_dispatch`.
    Mixed,
    /// Protocol-wide `#[protocol(async)]`: all variants return native AFIT futures.
    AllAsync,
}

/// Protocol-indexed message dispatch bridge implemented by `#[derive(Protocol)]`
/// (or manually for macro-free protocols).
///
/// Putting the protocol type as `Self` satisfies Rust's orphan rules in
/// downstream crates (`impl<A: MyProtoHandler> ProtocolDispatch<A> for MyProto`),
/// enabling zero-boilerplate `system.spawn(actor)` for both sync and async actors.
pub trait ProtocolDispatch<A: Actor<Protocol = Self>>: Protocol {
    /// `true` when all variant handlers are synchronous (enables the zero-Future
    /// 64-message batch fast path in `ActorTask`).
    const IS_SYNC: bool;

    /// Fine-grained compile-time dispatch mode (`AllSync` / `Mixed` / `AllAsync`).
    const MODE: DispatchMode = if Self::IS_SYNC {
        DispatchMode::AllSync
    } else {
        DispatchMode::AllAsync
    };

    /// Returns `true` if `payload` targets an asynchronous variant handler.
    ///
    /// For `AllSync` / `AllAsync` protocols this constant-folds completely; for
    /// `Mixed` protocols it performs an inline discriminant check so synchronous
    /// variants bypass Future polling altogether.
    /// Returns `true` if `msg` targets an asynchronous variant handler (`PERF-05`).
    #[inline(always)]
    fn is_async_protocol(_msg: &Self) -> bool {
        !Self::IS_SYNC
    }

    #[inline(always)]
    fn is_async_payload(payload: &Payload<Self>) -> bool {
        <Self as ProtocolDispatch<A>>::is_async_protocol(payload.as_ref())
    }

    /// Synchronous message dispatch entry point (used for `AllSync` protocols and
    /// synchronous variants of `Mixed` protocols).
    fn dispatch_sync(
        actor: &mut A,
        ctx: &mut Context<A>,
        payload: Payload<Self>,
        reply_route: Option<RawReplyRoute>,
    );

    /// Native AFIT asynchronous message dispatch entry point (used for `AllAsync`
    /// protocols and asynchronous variants of `Mixed` protocols).
    fn dispatch_async(
        actor: &mut A,
        ctx: &mut Context<A>,
        payload: Payload<Self>,
        reply_route: Option<RawReplyRoute>,
    ) -> impl Future<Output = ()> + Send;
}

/// Unified spawn-bound dispatch trait automatically implemented for every
/// `A: Actor` whose protocol implements [`ProtocolDispatch<A>`].
pub trait HandlerDispatch: Actor {
    /// `true` if this actor uses the zero-Future synchronous batch fast path.
    const IS_SYNC: bool;

    /// Fine-grained compile-time dispatch mode (`AllSync` / `Mixed` / `AllAsync`).
    const MODE: DispatchMode = if Self::IS_SYNC {
        DispatchMode::AllSync
    } else {
        DispatchMode::AllAsync
    };

    /// Returns `true` if `msg` must be dispatched asynchronously (`PERF-05`).
    #[inline(always)]
    fn is_async_protocol(_msg: &Self::Protocol) -> bool {
        !Self::IS_SYNC
    }

    /// Returns `true` if `payload` must be dispatched asynchronously.
    #[inline(always)]
    fn is_async_payload(payload: &Payload<Self::Protocol>) -> bool {
        Self::is_async_protocol(payload.as_ref())
    }

    /// Dispatches a message synchronously.
    fn dispatch_sync(
        &mut self,
        ctx: &mut Context<Self>,
        payload: Payload<Self::Protocol>,
        reply_route: Option<RawReplyRoute>,
    );

    /// Dispatches a message asynchronously via native AFIT.
    fn dispatch_async(
        &mut self,
        ctx: &mut Context<Self>,
        payload: Payload<Self::Protocol>,
        reply_route: Option<RawReplyRoute>,
    ) -> impl Future<Output = ()> + Send;
}

impl<A> HandlerDispatch for A
where
    A: Actor,
    A::Protocol: ProtocolDispatch<A>,
{
    const IS_SYNC: bool = <A::Protocol as ProtocolDispatch<A>>::IS_SYNC;
    const MODE: DispatchMode = <A::Protocol as ProtocolDispatch<A>>::MODE;

    #[inline(always)]
    fn is_async_protocol(msg: &Self::Protocol) -> bool {
        <A::Protocol as ProtocolDispatch<A>>::is_async_protocol(msg)
    }

    #[inline(always)]
    fn is_async_payload(payload: &Payload<Self::Protocol>) -> bool {
        <A::Protocol as ProtocolDispatch<A>>::is_async_payload(payload)
    }

    #[inline]
    fn dispatch_sync(
        &mut self,
        ctx: &mut Context<Self>,
        payload: Payload<Self::Protocol>,
        reply_route: Option<RawReplyRoute>,
    ) {
        <A::Protocol as ProtocolDispatch<A>>::dispatch_sync(self, ctx, payload, reply_route);
    }

    #[inline]
    fn dispatch_async(
        &mut self,
        ctx: &mut Context<Self>,
        payload: Payload<Self::Protocol>,
        reply_route: Option<RawReplyRoute>,
    ) -> impl Future<Output = ()> + Send {
        <A::Protocol as ProtocolDispatch<A>>::dispatch_async(self, ctx, payload, reply_route)
    }
}
