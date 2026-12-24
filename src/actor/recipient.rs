#![allow(unsafe_code)]
//! Zero-heap-allocation narrowed protocol projection handles ([`Recipient<M>`],
//! [`WeakRecipient<M>`], [`RequestRecipient<Req, Reply>`], [`WeakRequestRecipient<Req, Reply>`])
//! and unified target traits ([`OneWayTarget<M>`], [`RequestTarget<Req>`]).
//!
//! # Architecture & Zero-Allocation Invariant
//!
//! - **Local targets** reuse the target's existing inline `ActorControlBlock`
//!   strong/weak reference counts (`LocalStrongErased` / `LocalWeakErased`, 8 B)
//!   paired with a compile-time monomorphized static vtable — **zero `Arc`
//!   wrapper heap allocation** on `.recipient()`, `.request_recipient()`,
//!   `.clone()`, `.downgrade()`, `.upgrade()`, `.send()`, or `.request()`.
//! - **Remote targets** reuse the existing `Arc<dyn ProxyToken>` and
//!   `ProxyControlBlock::strong_refs` paired with a static vtable — **zero
//!   additional heap allocation**.
//! - **Zero-`oneshot` requests**: [`RequestRecipient<Req, Reply>`] pushes
//!   directly into the target's `ActorMailbox<P>` (or remote `ConnectionHandle`)
//!   using the caller's `SlotGen64` `MessageId` + `RawReplyRoute` without
//!   boxing `Req` or creating intermediate channels.
//! - **Zero-alloc async fast path**: `send_one_way_async` attempts synchronous
//!   enqueue first and only boxes a backpressure future when `MailboxFull` or
//!   `WriteQueueFull` is actually encountered.

use std::fmt;
use std::future::Future;
use std::hash::{Hash, Hasher};
use std::pin::Pin;
use std::time::Duration;

use crate::actor::{ActorRef, WeakActorRef};
#[cfg(feature = "remote")]
use crate::error::ActorError;
use crate::error::{RequestError, SendError};
use crate::id::ActorAddr;
use crate::mailbox::{Envelope, MessageOrigin, Priority};
use crate::protocol::{OneWayMessage, Payload, Protocol, RequestMessage};
#[cfg(feature = "remote")]
use crate::remote::proxy::{
    ProtocolEncodeFn, ProxyControlBlock, RemoteStrongErased, RemoteWeakErased,
};
use crate::request::MessageId;
use crate::request::promise::RawReplyRoute;
use crate::runtime::ActorSystem;
use crate::runtime::control_block::{LocalStrongErased, LocalWeakErased};

mod sealed {
    use std::future::Future;
    use std::time::Duration;

    #[cfg(feature = "remote")]
    use crate::actor::recipient::RemoteReplyDecoder;
    use crate::actor::recipient::{WeakRecipient, WeakRequestRecipient};
    use crate::error::{RequestError, SendError};
    use crate::id::ActorAddr;
    use crate::mailbox::Priority;
    #[cfg(feature = "remote")]
    use crate::remote::proxy::ProxyControlBlock;
    use crate::request::MessageId;
    use crate::request::promise::RawReplyRoute;
    use crate::runtime::ActorSystem;

    pub(crate) trait OneWayTargetSealed<M: Send + 'static> {
        fn send_one_way_timeout<'a>(
            &'a self,
            sender: Option<ActorAddr>,
            priority: Priority,
            msg: M,
            system: Option<&'a ActorSystem>,
            timeout: Option<Duration>,
        ) -> impl Future<Output = Result<(), SendError>> + Send + 'a;

        fn send_one_way_blocking_timeout(
            &self,
            sender: Option<ActorAddr>,
            priority: Priority,
            msg: M,
            system: &ActorSystem,
            timeout: Duration,
        ) -> Result<(), SendError>;

        fn downgrade_one_way(&self) -> WeakRecipient<M>;
    }

    pub(crate) trait RequestTargetSealed<Req: Send + 'static> {
        type SealedReply: Send + 'static;

        fn try_push_request(
            &self,
            sender: Option<ActorAddr>,
            reply_route: RawReplyRoute,
            message_id: MessageId,
            priority: Priority,
            req: Req,
        ) -> Result<(), (RequestError, Option<RawReplyRoute>)>;

        fn downgrade_request(&self) -> WeakRequestRecipient<Req, Self::SealedReply>;

        fn owner_system(&self) -> Option<ActorSystem>;

        #[cfg(feature = "remote")]
        fn try_remote_pcb(&self) -> Option<std::sync::Arc<ProxyControlBlock>>;

        #[cfg(feature = "remote")]
        fn remote_reply_decoder(&self) -> RemoteReplyDecoder<Self::SealedReply>;
    }
}

pub(crate) use sealed::RequestTargetSealed;

#[cfg(feature = "remote")]
#[repr(transparent)]
#[derive(Clone, Copy)]
struct ErasedEncodeFn(*const ());

// SAFETY: `ErasedEncodeFn` strictly stores an immutable static `ProtocolEncodeFn<P>`
// function pointer cast to `*const ()`; function pointers are stateless and
// safe to send and share across threads.
#[cfg(feature = "remote")]
unsafe impl Send for ErasedEncodeFn {}
// SAFETY: Same as `Send`; immutable static function pointer address.
#[cfg(feature = "remote")]
unsafe impl Sync for ErasedEncodeFn {}

#[cfg(feature = "remote")]
impl ErasedEncodeFn {
    #[inline]
    fn from_fn<P: Protocol>(f: ProtocolEncodeFn<P>) -> Self {
        Self(f as *const ())
    }

    /// Restores the original `ProtocolEncodeFn<P>` function pointer.
    ///
    /// # Safety
    ///
    /// Caller must supply the exact protocol type `P` originally passed to
    /// [`Self::from_fn`].
    #[inline]
    unsafe fn into_fn<P: Protocol>(self) -> ProtocolEncodeFn<P> {
        // SAFETY: Converting `*const ()` back to the exact original `ProtocolEncodeFn<P>`
        // avoids cross-signature function-pointer transmutation and satisfies LLVM CFI.
        unsafe { std::mem::transmute::<*const (), ProtocolEncodeFn<P>>(self.0) }
    }
}

#[cfg(feature = "remote")]
pub(crate) type RemoteReplyDecoder<R> =
    fn(&mut &[u8], &mut crate::codec::DecodeCtx<'_>) -> Result<R, ActorError>;

/// Result of attempting a zero-allocation fast send before falling back to a
/// boxed backpressure future on `MailboxFull` / `WriteQueueFull`.
enum FastOrAsync<'a> {
    Ready(Result<(), SendError>),
    Pending(Pin<Box<dyn Future<Output = Result<(), SendError>> + Send + 'a>>),
}

// ── Static Monomorphized VTables (One-Way) ───────────────────────────────────

type LocalOneWayTrySendFn<M> =
    unsafe fn(&LocalStrongErased, Option<ActorAddr>, Priority, M) -> Result<(), SendError>;
type LocalOneWayStartAsyncFn<M> = for<'a> unsafe fn(
    &LocalStrongErased,
    Option<ActorAddr>,
    Priority,
    M,
    Option<&'a ActorSystem>,
    Option<Duration>,
) -> FastOrAsync<'a>;
type LocalOneWaySendBlockingFn<M> = unsafe fn(
    &LocalStrongErased,
    Option<ActorAddr>,
    Priority,
    M,
    &ActorSystem,
    Duration,
) -> Result<(), SendError>;

struct LocalOneWayVTable<M: Send + 'static> {
    try_send: LocalOneWayTrySendFn<M>,
    start_async: LocalOneWayStartAsyncFn<M>,
    send_blocking: LocalOneWaySendBlockingFn<M>,
}

impl<M: Send + 'static> LocalOneWayVTable<M> {
    const fn for_protocol<P>() -> &'static Self
    where
        P: Protocol,
        M: OneWayMessage<P>,
    {
        &Self {
            try_send: local_one_way_try_send::<P, M>,
            start_async: local_one_way_start_async::<P, M>,
            send_blocking: local_one_way_send_blocking::<P, M>,
        }
    }
}

// SAFETY: Caller must guarantee `erased` was created for protocol `P`.
unsafe fn local_one_way_try_send<P, M>(
    erased: &LocalStrongErased,
    sender: Option<ActorAddr>,
    priority: Priority,
    msg: M,
) -> Result<(), SendError>
where
    P: Protocol,
    M: OneWayMessage<P>,
{
    let env = Envelope::one_way(
        sender,
        priority,
        MessageOrigin::Direct,
        Payload::Owned(msg.into_protocol()),
    );
    // SAFETY: Vtable was instantiated for the exact protocol `P` of `erased`.
    let local = unsafe { erased.borrow_typed::<P>() };
    local.push_envelope(env).map(|_| ()).map_err(|(err, _)| err)
}

// SAFETY: Caller must guarantee `erased` was created for protocol `P`.
unsafe fn local_one_way_start_async<'a, P, M>(
    erased: &LocalStrongErased,
    sender: Option<ActorAddr>,
    priority: Priority,
    msg: M,
    system: Option<&'a ActorSystem>,
    timeout: Option<Duration>,
) -> FastOrAsync<'a>
where
    P: Protocol,
    M: OneWayMessage<P>,
{
    if system.is_some_and(ActorSystem::is_fully_shutdown) {
        return FastOrAsync::Ready(Err(SendError::SystemShutdown));
    }
    let env = Envelope::one_way(
        sender,
        priority,
        MessageOrigin::Direct,
        Payload::Owned(msg.into_protocol()),
    );
    // SAFETY: Vtable was instantiated for the exact protocol `P` of `erased`.
    let local = unsafe { erased.borrow_typed::<P>() };
    let returned = match local.push_envelope_no_metric(env) {
        Ok(_) => return FastOrAsync::Ready(Ok(())),
        Err((SendError::MailboxFull, env)) => env,
        Err((err, _)) => return FastOrAsync::Ready(Err(err)),
    };
    if timeout == Some(Duration::ZERO) {
        crate::telemetry::record_mailbox_full(P::WIRE_NAME);
        return FastOrAsync::Ready(Err(SendError::MailboxFull));
    }
    // SAFETY: Same protocol `P` invariant as above; owned clone keeps control block alive across `.await`.
    let owned = unsafe { erased.clone_typed::<P>() };
    FastOrAsync::Pending(Box::pin(async move {
        owned
            .send_envelope_async_after_full(returned, system, timeout)
            .await
    }))
}

// SAFETY: Caller must guarantee `erased` was created for protocol `P`.
unsafe fn local_one_way_send_blocking<P, M>(
    erased: &LocalStrongErased,
    sender: Option<ActorAddr>,
    priority: Priority,
    msg: M,
    system: &ActorSystem,
    timeout: Duration,
) -> Result<(), SendError>
where
    P: Protocol,
    M: OneWayMessage<P>,
{
    let env = Envelope::one_way(
        sender,
        priority,
        MessageOrigin::Direct,
        Payload::Owned(msg.into_protocol()),
    );
    // SAFETY: Vtable was instantiated for the exact protocol `P` of `erased`.
    let local = unsafe { erased.borrow_typed::<P>() };
    local.send_envelope_blocking_timeout(env, system, timeout)
}

#[cfg(feature = "remote")]
type RemoteOneWayTrySendFn<M> = unsafe fn(
    &RemoteStrongErased,
    ErasedEncodeFn,
    Option<ActorAddr>,
    Priority,
    M,
) -> Result<(), SendError>;
#[cfg(feature = "remote")]
type RemoteOneWayStartAsyncFn<M> = for<'a> unsafe fn(
    &RemoteStrongErased,
    ErasedEncodeFn,
    Option<ActorAddr>,
    Priority,
    M,
    Option<&'a ActorSystem>,
    Option<Duration>,
) -> FastOrAsync<'a>;
#[cfg(feature = "remote")]
type RemoteOneWaySendBlockingFn<M> = unsafe fn(
    &RemoteStrongErased,
    ErasedEncodeFn,
    Option<ActorAddr>,
    Priority,
    M,
    &ActorSystem,
    Duration,
) -> Result<(), SendError>;

#[cfg(feature = "remote")]
struct RemoteOneWayVTable<M: Send + 'static> {
    try_send: RemoteOneWayTrySendFn<M>,
    start_async: RemoteOneWayStartAsyncFn<M>,
    send_blocking: RemoteOneWaySendBlockingFn<M>,
}

#[cfg(feature = "remote")]
impl<M: Send + 'static> RemoteOneWayVTable<M> {
    const fn for_protocol<P>() -> &'static Self
    where
        P: Protocol,
        M: OneWayMessage<P>,
    {
        &Self {
            try_send: remote_one_way_try_send::<P, M>,
            start_async: remote_one_way_start_async::<P, M>,
            send_blocking: remote_one_way_send_blocking::<P, M>,
        }
    }
}

// SAFETY: Caller must guarantee `erased` and `encode_fn` match protocol `P`.
#[cfg(feature = "remote")]
unsafe fn remote_one_way_try_send<P, M>(
    erased: &RemoteStrongErased,
    encode_fn: ErasedEncodeFn,
    sender: Option<ActorAddr>,
    priority: Priority,
    msg: M,
) -> Result<(), SendError>
where
    P: Protocol,
    M: OneWayMessage<P>,
{
    // SAFETY: `encode_fn` was created via `ErasedEncodeFn::from_fn::<P>` for this exact vtable `P`.
    let enc: ProtocolEncodeFn<P> = unsafe { encode_fn.into_fn::<P>() };
    let env = Envelope::one_way(
        sender,
        priority,
        MessageOrigin::Direct,
        Payload::Owned(msg.into_protocol()),
    );
    erased
        .push_envelope_with(enc, env)
        .map(|_| ())
        .map_err(|(err, _)| err)
}

// SAFETY: Caller must guarantee `erased` and `encode_fn` match protocol `P`.
#[cfg(feature = "remote")]
unsafe fn remote_one_way_start_async<'a, P, M>(
    erased: &RemoteStrongErased,
    encode_fn: ErasedEncodeFn,
    sender: Option<ActorAddr>,
    priority: Priority,
    msg: M,
    system: Option<&'a ActorSystem>,
    timeout: Option<Duration>,
) -> FastOrAsync<'a>
where
    P: Protocol,
    M: OneWayMessage<P>,
{
    if system.is_some_and(ActorSystem::is_fully_shutdown) {
        return FastOrAsync::Ready(Err(SendError::SystemShutdown));
    }
    // SAFETY: `encode_fn` was created via `ErasedEncodeFn::from_fn::<P>` for this exact vtable `P`.
    let enc: ProtocolEncodeFn<P> = unsafe { encode_fn.into_fn::<P>() };
    let env = Envelope::one_way(
        sender,
        priority,
        MessageOrigin::Direct,
        Payload::Owned(msg.into_protocol()),
    );
    let returned = match erased.push_envelope_with(enc, env) {
        Ok(_) => return FastOrAsync::Ready(Ok(())),
        Err((SendError::WriteQueueFull, env)) => env,
        Err((err, _)) => return FastOrAsync::Ready(Err(err)),
    };
    if timeout == Some(Duration::ZERO) {
        return FastOrAsync::Ready(Err(SendError::WriteQueueFull));
    }
    let owned = erased.clone_typed(enc);
    FastOrAsync::Pending(Box::pin(async move {
        owned.send_envelope_async(returned, system, timeout).await
    }))
}

// SAFETY: Caller must guarantee `erased` and `encode_fn` match protocol `P`.
#[cfg(feature = "remote")]
unsafe fn remote_one_way_send_blocking<P, M>(
    erased: &RemoteStrongErased,
    encode_fn: ErasedEncodeFn,
    sender: Option<ActorAddr>,
    priority: Priority,
    msg: M,
    system: &ActorSystem,
    timeout: Duration,
) -> Result<(), SendError>
where
    P: Protocol,
    M: OneWayMessage<P>,
{
    // SAFETY: `encode_fn` was created via `ErasedEncodeFn::from_fn::<P>` for this exact vtable `P`.
    let enc: ProtocolEncodeFn<P> = unsafe { encode_fn.into_fn::<P>() };
    let env = Envelope::one_way(
        sender,
        priority,
        MessageOrigin::Direct,
        Payload::Owned(msg.into_protocol()),
    );
    erased.send_envelope_blocking_with(enc, env, system, timeout)
}

// ── Static Monomorphized VTables (Request) ───────────────────────────────────

type LocalRequestTryPushFn<Req> = unsafe fn(
    &LocalStrongErased,
    Option<ActorAddr>,
    RawReplyRoute,
    MessageId,
    Priority,
    Req,
) -> Result<(), (RequestError, Option<RawReplyRoute>)>;

struct LocalRequestVTable<Req: Send + 'static, Reply: Send + 'static> {
    try_push_request: LocalRequestTryPushFn<Req>,
    #[cfg(feature = "remote")]
    remote_reply_decoder: RemoteReplyDecoder<Reply>,
    #[cfg(not(feature = "remote"))]
    _reply: std::marker::PhantomData<fn() -> Reply>,
}

impl<Req: Send + 'static, Reply: Send + 'static> LocalRequestVTable<Req, Reply> {
    const fn for_protocol<P>() -> &'static Self
    where
        P: Protocol,
        Req: RequestMessage<P, Reply = Reply>,
    {
        &Self {
            try_push_request: local_req_try_push::<P, Req>,
            #[cfg(feature = "remote")]
            remote_reply_decoder: Req::decode_remote_reply,
            #[cfg(not(feature = "remote"))]
            _reply: std::marker::PhantomData,
        }
    }
}

// SAFETY: Caller must guarantee `erased` was created for protocol `P`.
unsafe fn local_req_try_push<P, Req>(
    erased: &LocalStrongErased,
    sender: Option<ActorAddr>,
    reply_route: RawReplyRoute,
    message_id: MessageId,
    priority: Priority,
    req: Req,
) -> Result<(), (RequestError, Option<RawReplyRoute>)>
where
    P: Protocol,
    Req: RequestMessage<P>,
{
    let env = Envelope::request(
        sender,
        reply_route,
        message_id,
        priority,
        req.into_protocol(),
    );
    // SAFETY: Vtable was instantiated for the exact protocol `P` of `erased`.
    let local = unsafe { erased.borrow_typed::<P>() };
    match local.push_envelope(env) {
        Ok(_) => Ok(()),
        Err((err, mut unsent)) => Err((err.into_request_error(), unsent.take_reply_route())),
    }
}

#[cfg(feature = "remote")]
type RemoteRequestTryPushFn<Req> = unsafe fn(
    &RemoteStrongErased,
    ErasedEncodeFn,
    Option<ActorAddr>,
    RawReplyRoute,
    MessageId,
    Priority,
    Req,
) -> Result<(), (RequestError, Option<RawReplyRoute>)>;

#[cfg(feature = "remote")]
struct RemoteRequestVTable<Req: Send + 'static, Reply: Send + 'static> {
    try_push_request: RemoteRequestTryPushFn<Req>,
    remote_reply_decoder: RemoteReplyDecoder<Reply>,
}

#[cfg(feature = "remote")]
impl<Req: Send + 'static, Reply: Send + 'static> RemoteRequestVTable<Req, Reply> {
    const fn for_protocol<P>() -> &'static Self
    where
        P: Protocol,
        Req: RequestMessage<P, Reply = Reply>,
    {
        &Self {
            try_push_request: remote_req_try_push::<P, Req>,
            remote_reply_decoder: Req::decode_remote_reply,
        }
    }
}

// SAFETY: Caller must guarantee `erased` and `encode_fn` match protocol `P`.
#[cfg(feature = "remote")]
unsafe fn remote_req_try_push<P, Req>(
    erased: &RemoteStrongErased,
    encode_fn: ErasedEncodeFn,
    sender: Option<ActorAddr>,
    reply_route: RawReplyRoute,
    message_id: MessageId,
    priority: Priority,
    req: Req,
) -> Result<(), (RequestError, Option<RawReplyRoute>)>
where
    P: Protocol,
    Req: RequestMessage<P>,
{
    // SAFETY: `encode_fn` was created via `ErasedEncodeFn::from_fn::<P>` for this exact vtable `P`.
    let enc: ProtocolEncodeFn<P> = unsafe { encode_fn.into_fn::<P>() };
    let env = Envelope::request(
        sender,
        reply_route,
        message_id,
        priority,
        req.into_protocol(),
    );
    match erased.push_request_envelope_with(enc, env) {
        Ok(_) => Ok(()),
        Err((err, mut unsent)) => Err((err, unsent.take_reply_route())),
    }
}

// ── Recipient<M> & WeakRecipient<M> ──────────────────────────────────────────

enum RecipientRepr<M: Send + 'static> {
    Local {
        strong: LocalStrongErased,
        vtable: &'static LocalOneWayVTable<M>,
    },
    #[cfg(feature = "remote")]
    Remote {
        strong: RemoteStrongErased,
        encode_fn: ErasedEncodeFn,
        vtable: &'static RemoteOneWayVTable<M>,
    },
}

enum WeakRecipientRepr<M: Send + 'static> {
    Local {
        weak: LocalWeakErased,
        vtable: &'static LocalOneWayVTable<M>,
    },
    #[cfg(feature = "remote")]
    Remote {
        weak: RemoteWeakErased,
        encode_fn: ErasedEncodeFn,
        vtable: &'static RemoteOneWayVTable<M>,
    },
}

/// Zero-hop narrowed strong handle accepting only a single one-way message type `M`.
///
/// Created via [`ActorRef::recipient`]. Reuses the underlying actor's inline
/// `ActorControlBlock` (or remote `ProxyControlBlock`) reference count with
/// zero additional heap allocation, and works seamlessly with all five
/// `mail(msg)` builder entrypoints via [`OneWayTarget<M>`].
///
/// # Example
///
/// ```rust
/// # #[cfg(feature = "macros")]
/// # fn main() {
/// use std::time::Duration;
/// use raf::actor::Recipient;
/// use raf::prelude::*;
///
/// #[derive(Clone, Debug)]
/// struct Add(i32);
/// #[derive(Clone, Debug)]
/// struct Get;
///
/// #[derive(Protocol, Clone, Debug)]
/// #[protocol(name = "doc.recipient.acc")]
/// enum AccProto {
///     Add(Add),
///     #[request(reply = i32)]
///     Get(Get),
/// }
///
/// struct Acc(i32);
/// impl Actor for Acc { type Protocol = AccProto; }
/// impl AccProtoHandler for Acc {
///     fn handle_add(&mut self, _ctx: &mut Context<Self>, msg: Add) { self.0 += msg.0; }
///     fn handle_get(&mut self, _ctx: &mut Context<Self>, _msg: Get) -> i32 { self.0 }
/// }
///
/// let sys = ActorSystem::new(ActorSystemConfig::default()).unwrap();
/// sys.block_on(async {
///     let actor = sys.spawn_ready(Acc(0)).await.unwrap();
///     let sink: Recipient<Add> = actor.recipient();
///     let client = sys.async_client();
///     client.mail(Add(12)).send(&sink).unwrap();
///     let total = client.mail(Get).request(&actor, Duration::from_secs(5)).await.unwrap();
///     assert_eq!(total, 12);
/// });
/// sys.shutdown_blocking().unwrap();
/// # }
/// # #[cfg(not(feature = "macros"))]
/// # fn main() {}
/// ```
pub struct Recipient<M: Send + 'static> {
    repr: RecipientRepr<M>,
}

/// Non-owning weak counterpart to [`Recipient<M>`].
///
/// Permanently returns `None` from [`Self::upgrade`] once the target actor
/// terminates, its strong count reaches `0`, or a remote proxy closes.
pub struct WeakRecipient<M: Send + 'static> {
    repr: WeakRecipientRepr<M>,
}

impl<M: Send + 'static> Recipient<M> {
    #[inline]
    pub(crate) fn from_local_erased<P>(strong: LocalStrongErased) -> Self
    where
        P: Protocol,
        M: OneWayMessage<P>,
    {
        Self {
            repr: RecipientRepr::Local {
                strong,
                vtable: LocalOneWayVTable::<M>::for_protocol::<P>(),
            },
        }
    }

    #[cfg(feature = "remote")]
    #[inline]
    pub(crate) fn from_remote_erased<P>(
        strong: RemoteStrongErased,
        encode_fn: ProtocolEncodeFn<P>,
    ) -> Self
    where
        P: Protocol,
        M: OneWayMessage<P>,
    {
        let erased_fn = ErasedEncodeFn::from_fn::<P>(encode_fn);
        Self {
            repr: RecipientRepr::Remote {
                strong,
                encode_fn: erased_fn,
                vtable: RemoteOneWayVTable::<M>::for_protocol::<P>(),
            },
        }
    }

    /// Returns the 16-byte global [`ActorAddr`] of the target actor.
    #[inline]
    pub fn addr(&self) -> ActorAddr {
        match &self.repr {
            RecipientRepr::Local { strong, .. } => strong.addr(),
            #[cfg(feature = "remote")]
            RecipientRepr::Remote { strong, .. } => strong.addr(),
        }
    }

    /// Creates a non-owning [`WeakRecipient<M>`] pointing to the same actor.
    #[inline]
    pub fn downgrade(&self) -> WeakRecipient<M> {
        match &self.repr {
            RecipientRepr::Local { strong, vtable } => WeakRecipient {
                repr: WeakRecipientRepr::Local {
                    weak: strong.downgrade(),
                    vtable,
                },
            },
            #[cfg(feature = "remote")]
            RecipientRepr::Remote {
                strong,
                encode_fn,
                vtable,
            } => WeakRecipient {
                repr: WeakRecipientRepr::Remote {
                    weak: strong.downgrade(),
                    encode_fn: *encode_fn,
                    vtable,
                },
            },
        }
    }
}

impl<M: Send + 'static> Clone for Recipient<M> {
    #[inline]
    fn clone(&self) -> Self {
        match &self.repr {
            RecipientRepr::Local { strong, vtable } => Self {
                repr: RecipientRepr::Local {
                    strong: strong.clone(),
                    vtable,
                },
            },
            #[cfg(feature = "remote")]
            RecipientRepr::Remote {
                strong,
                encode_fn,
                vtable,
            } => Self {
                repr: RecipientRepr::Remote {
                    strong: strong.clone(),
                    encode_fn: *encode_fn,
                    vtable,
                },
            },
        }
    }
}

impl<M: Send + 'static> PartialEq for Recipient<M> {
    #[inline]
    fn eq(&self, other: &Self) -> bool {
        self.addr() == other.addr()
    }
}

impl<M: Send + 'static> Eq for Recipient<M> {}

impl<M: Send + 'static> Hash for Recipient<M> {
    #[inline]
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.addr().hash(state);
    }
}

impl<M: Send + 'static> fmt::Debug for Recipient<M> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Recipient")
            .field("addr", &self.addr())
            .finish()
    }
}

impl<M: Send + 'static> WeakRecipient<M> {
    #[inline]
    pub(crate) fn from_local_erased<P>(weak: LocalWeakErased) -> Self
    where
        P: Protocol,
        M: OneWayMessage<P>,
    {
        Self {
            repr: WeakRecipientRepr::Local {
                weak,
                vtable: LocalOneWayVTable::<M>::for_protocol::<P>(),
            },
        }
    }

    #[cfg(feature = "remote")]
    #[inline]
    pub(crate) fn from_remote_erased<P>(
        weak: RemoteWeakErased,
        encode_fn: ProtocolEncodeFn<P>,
    ) -> Self
    where
        P: Protocol,
        M: OneWayMessage<P>,
    {
        let erased_fn = ErasedEncodeFn::from_fn::<P>(encode_fn);
        Self {
            repr: WeakRecipientRepr::Remote {
                weak,
                encode_fn: erased_fn,
                vtable: RemoteOneWayVTable::<M>::for_protocol::<P>(),
            },
        }
    }

    /// Returns the 16-byte global [`ActorAddr`] of the referenced actor.
    #[inline]
    pub fn addr(&self) -> ActorAddr {
        match &self.repr {
            WeakRecipientRepr::Local { weak, .. } => weak.addr(),
            #[cfg(feature = "remote")]
            WeakRecipientRepr::Remote { weak, .. } => weak.addr(),
        }
    }

    /// Attaches a revocable one-shot termination callback onto the target actor.
    #[allow(dead_code)]
    pub(crate) fn attach_on_terminate_revocable<F>(
        &self,
        callback: F,
    ) -> crate::actor::handle::TerminateAttachment
    where
        F: FnOnce(&crate::error::ExitReason) + Send + 'static,
    {
        match &self.repr {
            WeakRecipientRepr::Local { weak, .. } => {
                let hdr = weak.weak_header();
                let id = hdr.attach_on_terminate(callback);
                crate::actor::handle::TerminateAttachment::from_local(hdr, id)
            }
            #[cfg(feature = "remote")]
            WeakRecipientRepr::Remote { weak, .. } => weak.attach_on_terminate_revocable(callback),
        }
    }

    /// Attempts to upgrade this weak handle into a strong [`Recipient<M>`].
    #[inline]
    pub fn upgrade(&self) -> Option<Recipient<M>> {
        match &self.repr {
            WeakRecipientRepr::Local { weak, vtable } => weak.upgrade().map(|strong| Recipient {
                repr: RecipientRepr::Local { strong, vtable },
            }),
            #[cfg(feature = "remote")]
            WeakRecipientRepr::Remote {
                weak,
                encode_fn,
                vtable,
            } => weak.upgrade().map(|strong| Recipient {
                repr: RecipientRepr::Remote {
                    strong,
                    encode_fn: *encode_fn,
                    vtable,
                },
            }),
        }
    }
}

impl<M: Send + 'static> Clone for WeakRecipient<M> {
    #[inline]
    fn clone(&self) -> Self {
        match &self.repr {
            WeakRecipientRepr::Local { weak, vtable } => Self {
                repr: WeakRecipientRepr::Local {
                    weak: weak.clone(),
                    vtable,
                },
            },
            #[cfg(feature = "remote")]
            WeakRecipientRepr::Remote {
                weak,
                encode_fn,
                vtable,
            } => Self {
                repr: WeakRecipientRepr::Remote {
                    weak: weak.clone(),
                    encode_fn: *encode_fn,
                    vtable,
                },
            },
        }
    }
}

impl<M: Send + 'static> PartialEq for WeakRecipient<M> {
    #[inline]
    fn eq(&self, other: &Self) -> bool {
        self.addr() == other.addr()
    }
}

impl<M: Send + 'static> Eq for WeakRecipient<M> {}

impl<M: Send + 'static> Hash for WeakRecipient<M> {
    #[inline]
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.addr().hash(state);
    }
}

impl<M: Send + 'static> fmt::Debug for WeakRecipient<M> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WeakRecipient")
            .field("addr", &self.addr())
            .finish()
    }
}

// ── RequestRecipient<Req, Reply> & WeakRequestRecipient<Req, Reply> ──────────

enum RequestRecipientRepr<Req: Send + 'static, Reply: Send + 'static> {
    Local {
        strong: LocalStrongErased,
        vtable: &'static LocalRequestVTable<Req, Reply>,
    },
    #[cfg(feature = "remote")]
    Remote {
        strong: RemoteStrongErased,
        encode_fn: ErasedEncodeFn,
        vtable: &'static RemoteRequestVTable<Req, Reply>,
    },
}

enum WeakRequestRecipientRepr<Req: Send + 'static, Reply: Send + 'static> {
    Local {
        weak: LocalWeakErased,
        vtable: &'static LocalRequestVTable<Req, Reply>,
    },
    #[cfg(feature = "remote")]
    Remote {
        weak: RemoteWeakErased,
        encode_fn: ErasedEncodeFn,
        vtable: &'static RemoteRequestVTable<Req, Reply>,
    },
}

/// Zero-hop, zero-`oneshot` narrowed strong handle accepting only a single
/// request/reply pair `Req -> Reply`.
///
/// Created via [`ActorRef::request_recipient`]. Supports `.request(&who, timeout)`,
/// delayed requests, `ResponsePromise::delegate`, and `raf::sync_request` with
/// zero extra heap allocations.
///
/// # Example
///
/// ```rust
/// # #[cfg(feature = "macros")]
/// # fn main() {
/// use std::time::Duration;
/// use raf::actor::RequestRecipient;
/// use raf::prelude::*;
///
/// #[derive(Clone, Debug)]
/// struct Square(i32);
///
/// #[derive(Protocol, Clone, Debug)]
/// #[protocol(name = "doc.req_recipient.sq")]
/// enum SqProto {
///     #[request(reply = i32)]
///     Square(Square),
/// }
///
/// struct Squarer;
/// impl Actor for Squarer { type Protocol = SqProto; }
/// impl SqProtoHandler for Squarer {
///     fn handle_square(&mut self, _ctx: &mut Context<Self>, msg: Square) -> i32 { msg.0 * msg.0 }
/// }
///
/// let sys = ActorSystem::new(ActorSystemConfig::default()).unwrap();
/// sys.block_on(async {
///     let actor = sys.spawn_ready(Squarer).await.unwrap();
///     let target: RequestRecipient<Square, i32> = actor.request_recipient();
///     let val = sys
///         .async_client()
///         .mail(Square(9))
///         .request(&target, Duration::from_secs(5))
///         .await
///         .unwrap();
///     assert_eq!(val, 81);
/// });
/// sys.shutdown_blocking().unwrap();
/// # }
/// # #[cfg(not(feature = "macros"))]
/// # fn main() {}
/// ```
pub struct RequestRecipient<Req: Send + 'static, Reply: Send + 'static> {
    repr: RequestRecipientRepr<Req, Reply>,
}

/// Non-owning weak counterpart to [`RequestRecipient<Req, Reply>`].
pub struct WeakRequestRecipient<Req: Send + 'static, Reply: Send + 'static> {
    repr: WeakRequestRecipientRepr<Req, Reply>,
}

impl<Req: Send + 'static, Reply: Send + 'static> RequestRecipient<Req, Reply> {
    #[inline]
    pub(crate) fn from_local_erased<P>(strong: LocalStrongErased) -> Self
    where
        P: Protocol,
        Req: RequestMessage<P, Reply = Reply>,
    {
        Self {
            repr: RequestRecipientRepr::Local {
                strong,
                vtable: LocalRequestVTable::<Req, Reply>::for_protocol::<P>(),
            },
        }
    }

    #[cfg(feature = "remote")]
    #[inline]
    pub(crate) fn from_remote_erased<P>(
        strong: RemoteStrongErased,
        encode_fn: ProtocolEncodeFn<P>,
    ) -> Self
    where
        P: Protocol,
        Req: RequestMessage<P, Reply = Reply>,
    {
        let erased_fn = ErasedEncodeFn::from_fn::<P>(encode_fn);
        Self {
            repr: RequestRecipientRepr::Remote {
                strong,
                encode_fn: erased_fn,
                vtable: RemoteRequestVTable::<Req, Reply>::for_protocol::<P>(),
            },
        }
    }

    /// Returns the 16-byte global [`ActorAddr`] of the target actor.
    #[inline]
    pub fn addr(&self) -> ActorAddr {
        match &self.repr {
            RequestRecipientRepr::Local { strong, .. } => strong.addr(),
            #[cfg(feature = "remote")]
            RequestRecipientRepr::Remote { strong, .. } => strong.addr(),
        }
    }

    /// Creates a non-owning [`WeakRequestRecipient<Req, Reply>`] pointing to the same actor.
    #[inline]
    pub fn downgrade(&self) -> WeakRequestRecipient<Req, Reply> {
        match &self.repr {
            RequestRecipientRepr::Local { strong, vtable } => WeakRequestRecipient {
                repr: WeakRequestRecipientRepr::Local {
                    weak: strong.downgrade(),
                    vtable,
                },
            },
            #[cfg(feature = "remote")]
            RequestRecipientRepr::Remote {
                strong,
                encode_fn,
                vtable,
            } => WeakRequestRecipient {
                repr: WeakRequestRecipientRepr::Remote {
                    weak: strong.downgrade(),
                    encode_fn: *encode_fn,
                    vtable,
                },
            },
        }
    }
}

impl<Req: Send + 'static, Reply: Send + 'static> Clone for RequestRecipient<Req, Reply> {
    #[inline]
    fn clone(&self) -> Self {
        match &self.repr {
            RequestRecipientRepr::Local { strong, vtable } => Self {
                repr: RequestRecipientRepr::Local {
                    strong: strong.clone(),
                    vtable,
                },
            },
            #[cfg(feature = "remote")]
            RequestRecipientRepr::Remote {
                strong,
                encode_fn,
                vtable,
            } => Self {
                repr: RequestRecipientRepr::Remote {
                    strong: strong.clone(),
                    encode_fn: *encode_fn,
                    vtable,
                },
            },
        }
    }
}

impl<Req: Send + 'static, Reply: Send + 'static> PartialEq for RequestRecipient<Req, Reply> {
    #[inline]
    fn eq(&self, other: &Self) -> bool {
        self.addr() == other.addr()
    }
}

impl<Req: Send + 'static, Reply: Send + 'static> Eq for RequestRecipient<Req, Reply> {}

impl<Req: Send + 'static, Reply: Send + 'static> Hash for RequestRecipient<Req, Reply> {
    #[inline]
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.addr().hash(state);
    }
}

impl<Req: Send + 'static, Reply: Send + 'static> fmt::Debug for RequestRecipient<Req, Reply> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RequestRecipient")
            .field("addr", &self.addr())
            .finish()
    }
}

impl<Req: Send + 'static, Reply: Send + 'static> WeakRequestRecipient<Req, Reply> {
    #[inline]
    pub(crate) fn from_local_erased<P>(weak: LocalWeakErased) -> Self
    where
        P: Protocol,
        Req: RequestMessage<P, Reply = Reply>,
    {
        Self {
            repr: WeakRequestRecipientRepr::Local {
                weak,
                vtable: LocalRequestVTable::<Req, Reply>::for_protocol::<P>(),
            },
        }
    }

    #[cfg(feature = "remote")]
    #[inline]
    pub(crate) fn from_remote_erased<P>(
        weak: RemoteWeakErased,
        encode_fn: ProtocolEncodeFn<P>,
    ) -> Self
    where
        P: Protocol,
        Req: RequestMessage<P, Reply = Reply>,
    {
        let erased_fn = ErasedEncodeFn::from_fn::<P>(encode_fn);
        Self {
            repr: WeakRequestRecipientRepr::Remote {
                weak,
                encode_fn: erased_fn,
                vtable: RemoteRequestVTable::<Req, Reply>::for_protocol::<P>(),
            },
        }
    }

    /// Returns the 16-byte global [`ActorAddr`] of the referenced actor.
    #[inline]
    pub fn addr(&self) -> ActorAddr {
        match &self.repr {
            WeakRequestRecipientRepr::Local { weak, .. } => weak.addr(),
            #[cfg(feature = "remote")]
            WeakRequestRecipientRepr::Remote { weak, .. } => weak.addr(),
        }
    }

    /// Attempts to upgrade this weak handle into a strong [`RequestRecipient<Req, Reply>`].
    #[inline]
    pub fn upgrade(&self) -> Option<RequestRecipient<Req, Reply>> {
        match &self.repr {
            WeakRequestRecipientRepr::Local { weak, vtable } => {
                weak.upgrade().map(|strong| RequestRecipient {
                    repr: RequestRecipientRepr::Local { strong, vtable },
                })
            }
            #[cfg(feature = "remote")]
            WeakRequestRecipientRepr::Remote {
                weak,
                encode_fn,
                vtable,
            } => weak.upgrade().map(|strong| RequestRecipient {
                repr: RequestRecipientRepr::Remote {
                    strong,
                    encode_fn: *encode_fn,
                    vtable,
                },
            }),
        }
    }
}

impl<Req: Send + 'static, Reply: Send + 'static> Clone for WeakRequestRecipient<Req, Reply> {
    #[inline]
    fn clone(&self) -> Self {
        match &self.repr {
            WeakRequestRecipientRepr::Local { weak, vtable } => Self {
                repr: WeakRequestRecipientRepr::Local {
                    weak: weak.clone(),
                    vtable,
                },
            },
            #[cfg(feature = "remote")]
            WeakRequestRecipientRepr::Remote {
                weak,
                encode_fn,
                vtable,
            } => Self {
                repr: WeakRequestRecipientRepr::Remote {
                    weak: weak.clone(),
                    encode_fn: *encode_fn,
                    vtable,
                },
            },
        }
    }
}

impl<Req: Send + 'static, Reply: Send + 'static> PartialEq for WeakRequestRecipient<Req, Reply> {
    #[inline]
    fn eq(&self, other: &Self) -> bool {
        self.addr() == other.addr()
    }
}

impl<Req: Send + 'static, Reply: Send + 'static> Eq for WeakRequestRecipient<Req, Reply> {}

impl<Req: Send + 'static, Reply: Send + 'static> Hash for WeakRequestRecipient<Req, Reply> {
    #[inline]
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.addr().hash(state);
    }
}

impl<Req: Send + 'static, Reply: Send + 'static> fmt::Debug for WeakRequestRecipient<Req, Reply> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WeakRequestRecipient")
            .field("addr", &self.addr())
            .finish()
    }
}

// ── Unified Target Traits: OneWayTarget<M> & RequestTarget<Req> ──────────────

/// Unified one-way send target implemented by both [`ActorRef<P>`] (whenever
/// `M: OneWayMessage<P>`) and narrowed [`Recipient<M>`].
///
/// Sealed so RAF can guarantee zero-allocation dispatch and sound control-block
/// lifecycle invariants across all five `mail(msg)` builder families.
#[allow(private_bounds)]
pub trait OneWayTarget<M: Send + 'static>:
    sealed::OneWayTargetSealed<M> + Clone + Send + Sync + 'static
{
    /// Returns the 16-byte global [`ActorAddr`] of this target.
    fn target_addr(&self) -> ActorAddr;

    /// Synchronously enqueues a one-way message into this target without blocking.
    fn try_send_one_way(
        &self,
        sender: Option<ActorAddr>,
        priority: Priority,
        msg: M,
    ) -> Result<(), SendError>;

    /// Asynchronously enqueues a one-way message, awaiting bounded mailbox or
    /// remote write-queue capacity if full.
    fn send_one_way_async(
        &self,
        sender: Option<ActorAddr>,
        priority: Priority,
        msg: M,
    ) -> impl Future<Output = Result<(), SendError>> + Send;
}

/// Unified zero-`oneshot` request target implemented by both [`ActorRef<P>`]
/// (whenever `Req: RequestMessage<P>`) and narrowed [`RequestRecipient<Req, Reply>`].
#[allow(private_bounds)]
pub trait RequestTarget<Req: Send + 'static>:
    sealed::RequestTargetSealed<Req, SealedReply = Self::Reply> + Clone + Send + Sync + 'static
{
    /// Typed reply produced by the target actor for `Req`.
    type Reply: Send + 'static;

    /// Returns the 16-byte global [`ActorAddr`] of this target.
    fn target_addr(&self) -> ActorAddr;
}

// ── Sealed + Trait Implementations for ActorRef<P> ───────────────────────────

impl<P, M> sealed::OneWayTargetSealed<M> for ActorRef<P>
where
    P: Protocol,
    M: OneWayMessage<P>,
{
    #[inline]
    fn send_one_way_timeout<'a>(
        &'a self,
        sender: Option<ActorAddr>,
        priority: Priority,
        msg: M,
        system: Option<&'a ActorSystem>,
        timeout: Option<Duration>,
    ) -> impl Future<Output = Result<(), SendError>> + Send + 'a {
        let env = Envelope::one_way(
            sender,
            priority,
            MessageOrigin::Direct,
            Payload::Owned(msg.into_protocol()),
        );
        async move { self.send_envelope_async(env, system, timeout).await }
    }

    #[inline]
    fn send_one_way_blocking_timeout(
        &self,
        sender: Option<ActorAddr>,
        priority: Priority,
        msg: M,
        system: &ActorSystem,
        timeout: Duration,
    ) -> Result<(), SendError> {
        let env = Envelope::one_way(
            sender,
            priority,
            MessageOrigin::Direct,
            Payload::Owned(msg.into_protocol()),
        );
        self.send_envelope_blocking_timeout(env, system, timeout)
    }

    #[inline]
    fn downgrade_one_way(&self) -> WeakRecipient<M> {
        self.downgrade().weak_recipient::<M>()
    }
}

impl<P, M> OneWayTarget<M> for ActorRef<P>
where
    P: Protocol,
    M: OneWayMessage<P>,
{
    #[inline]
    fn target_addr(&self) -> ActorAddr {
        self.addr()
    }

    #[inline]
    fn try_send_one_way(
        &self,
        sender: Option<ActorAddr>,
        priority: Priority,
        msg: M,
    ) -> Result<(), SendError> {
        let env = Envelope::one_way(
            sender,
            priority,
            MessageOrigin::Direct,
            Payload::Owned(msg.into_protocol()),
        );
        self.push_envelope(env).map(|_| ()).map_err(|(err, _)| err)
    }

    #[inline]
    fn send_one_way_async(
        &self,
        sender: Option<ActorAddr>,
        priority: Priority,
        msg: M,
    ) -> impl Future<Output = Result<(), SendError>> + Send {
        let env = Envelope::one_way(
            sender,
            priority,
            MessageOrigin::Direct,
            Payload::Owned(msg.into_protocol()),
        );
        async move { self.send_envelope_async(env, None, None).await }
    }
}

impl<P, Req> sealed::RequestTargetSealed<Req> for ActorRef<P>
where
    P: Protocol,
    Req: RequestMessage<P>,
{
    type SealedReply = Req::Reply;

    #[inline]
    fn try_push_request(
        &self,
        sender: Option<ActorAddr>,
        reply_route: RawReplyRoute,
        message_id: MessageId,
        priority: Priority,
        req: Req,
    ) -> Result<(), (RequestError, Option<RawReplyRoute>)> {
        let env = Envelope::request(
            sender,
            reply_route,
            message_id,
            priority,
            req.into_protocol(),
        );
        match self.push_request_envelope(env) {
            Ok(_) => Ok(()),
            Err((err, mut unsent)) => Err((err, unsent.take_reply_route())),
        }
    }

    #[inline]
    fn downgrade_request(&self) -> WeakRequestRecipient<Req, Self::SealedReply> {
        self.downgrade().weak_request_recipient::<Req>()
    }

    #[inline]
    fn owner_system(&self) -> Option<ActorSystem> {
        self.owner_system()
    }

    #[cfg(feature = "remote")]
    #[inline]
    fn try_remote_pcb(&self) -> Option<std::sync::Arc<ProxyControlBlock>> {
        self.try_remote_pcb()
    }

    #[cfg(feature = "remote")]
    #[inline]
    fn remote_reply_decoder(&self) -> RemoteReplyDecoder<Self::SealedReply> {
        Req::decode_remote_reply
    }
}

impl<P, Req> RequestTarget<Req> for ActorRef<P>
where
    P: Protocol,
    Req: RequestMessage<P>,
{
    type Reply = Req::Reply;

    #[inline]
    fn target_addr(&self) -> ActorAddr {
        self.addr()
    }
}

// ── Trait Implementations for Recipient<M> & RequestRecipient<Req, Reply> ────

impl<M: Send + 'static> sealed::OneWayTargetSealed<M> for Recipient<M> {
    #[inline]
    async fn send_one_way_timeout<'a>(
        &'a self,
        sender: Option<ActorAddr>,
        priority: Priority,
        msg: M,
        system: Option<&'a ActorSystem>,
        timeout: Option<Duration>,
    ) -> Result<(), SendError> {
        let fast_or_bp = match &self.repr {
            RecipientRepr::Local { strong, vtable } => {
                // SAFETY: `strong` and `vtable` were paired for the same protocol `P` on construction.
                unsafe { (vtable.start_async)(strong, sender, priority, msg, system, timeout) }
            }
            #[cfg(feature = "remote")]
            RecipientRepr::Remote {
                strong,
                encode_fn,
                vtable,
            } => {
                // SAFETY: `strong`, `encode_fn`, and `vtable` were paired for the same protocol `P`.
                unsafe {
                    (vtable.start_async)(strong, *encode_fn, sender, priority, msg, system, timeout)
                }
            }
        };
        match fast_or_bp {
            FastOrAsync::Ready(res) => res,
            FastOrAsync::Pending(fut) => fut.await,
        }
    }

    #[inline]
    fn send_one_way_blocking_timeout(
        &self,
        sender: Option<ActorAddr>,
        priority: Priority,
        msg: M,
        system: &ActorSystem,
        timeout: Duration,
    ) -> Result<(), SendError> {
        match &self.repr {
            RecipientRepr::Local { strong, vtable } => {
                // SAFETY: `strong` and `vtable` were paired for the same protocol `P` on construction.
                unsafe { (vtable.send_blocking)(strong, sender, priority, msg, system, timeout) }
            }
            #[cfg(feature = "remote")]
            RecipientRepr::Remote {
                strong,
                encode_fn,
                vtable,
            } => {
                // SAFETY: `strong`, `encode_fn`, and `vtable` were paired for the same protocol `P`.
                unsafe {
                    (vtable.send_blocking)(
                        strong, *encode_fn, sender, priority, msg, system, timeout,
                    )
                }
            }
        }
    }

    #[inline]
    fn downgrade_one_way(&self) -> WeakRecipient<M> {
        self.downgrade()
    }
}

impl<M: Send + 'static> OneWayTarget<M> for Recipient<M> {
    #[inline]
    fn target_addr(&self) -> ActorAddr {
        self.addr()
    }

    #[inline]
    fn try_send_one_way(
        &self,
        sender: Option<ActorAddr>,
        priority: Priority,
        msg: M,
    ) -> Result<(), SendError> {
        match &self.repr {
            RecipientRepr::Local { strong, vtable } => {
                // SAFETY: `strong` and `vtable` were paired for the same protocol `P` on construction.
                unsafe { (vtable.try_send)(strong, sender, priority, msg) }
            }
            #[cfg(feature = "remote")]
            RecipientRepr::Remote {
                strong,
                encode_fn,
                vtable,
            } => {
                // SAFETY: `strong`, `encode_fn`, and `vtable` were paired for the same protocol `P`.
                unsafe { (vtable.try_send)(strong, *encode_fn, sender, priority, msg) }
            }
        }
    }

    #[inline]
    fn send_one_way_async(
        &self,
        sender: Option<ActorAddr>,
        priority: Priority,
        msg: M,
    ) -> impl Future<Output = Result<(), SendError>> + Send {
        <Self as sealed::OneWayTargetSealed<M>>::send_one_way_timeout(
            self, sender, priority, msg, None, None,
        )
    }
}

impl<Req: Send + 'static, Reply: Send + 'static> sealed::RequestTargetSealed<Req>
    for RequestRecipient<Req, Reply>
{
    type SealedReply = Reply;

    #[inline]
    fn try_push_request(
        &self,
        sender: Option<ActorAddr>,
        reply_route: RawReplyRoute,
        message_id: MessageId,
        priority: Priority,
        req: Req,
    ) -> Result<(), (RequestError, Option<RawReplyRoute>)> {
        match &self.repr {
            RequestRecipientRepr::Local { strong, vtable } => {
                // SAFETY: `strong` and `vtable` were paired for the same protocol `P` on construction.
                unsafe {
                    (vtable.try_push_request)(
                        strong,
                        sender,
                        reply_route,
                        message_id,
                        priority,
                        req,
                    )
                }
            }
            #[cfg(feature = "remote")]
            RequestRecipientRepr::Remote {
                strong,
                encode_fn,
                vtable,
            } => {
                // SAFETY: `strong`, `encode_fn`, and `vtable` were paired for the same protocol `P`.
                unsafe {
                    (vtable.try_push_request)(
                        strong,
                        *encode_fn,
                        sender,
                        reply_route,
                        message_id,
                        priority,
                        req,
                    )
                }
            }
        }
    }

    #[inline]
    fn downgrade_request(&self) -> WeakRequestRecipient<Req, Self::SealedReply> {
        self.downgrade()
    }

    #[inline]
    fn owner_system(&self) -> Option<ActorSystem> {
        match &self.repr {
            RequestRecipientRepr::Local { strong, .. } => strong.owner_system(),
            #[cfg(feature = "remote")]
            RequestRecipientRepr::Remote { strong, .. } => Some(strong.owner_system()),
        }
    }

    #[cfg(feature = "remote")]
    #[inline]
    fn try_remote_pcb(&self) -> Option<std::sync::Arc<ProxyControlBlock>> {
        match &self.repr {
            RequestRecipientRepr::Local { .. } => None,
            RequestRecipientRepr::Remote { strong, .. } => Some(strong.pcb()),
        }
    }

    #[cfg(feature = "remote")]
    #[inline]
    fn remote_reply_decoder(&self) -> RemoteReplyDecoder<Self::SealedReply> {
        match &self.repr {
            RequestRecipientRepr::Local { vtable, .. } => vtable.remote_reply_decoder,
            RequestRecipientRepr::Remote { vtable, .. } => vtable.remote_reply_decoder,
        }
    }
}

impl<Req: Send + 'static, Reply: Send + 'static> RequestTarget<Req>
    for RequestRecipient<Req, Reply>
{
    type Reply = Reply;

    #[inline]
    fn target_addr(&self) -> ActorAddr {
        self.addr()
    }
}

// ── ActorRef / WeakActorRef Projection Constructors ──────────────────────────

impl<P: Protocol> ActorRef<P> {
    /// Projects this full protocol handle into a zero-allocation narrowed
    /// [`Recipient<M>`] that accepts only one-way message type `M`.
    #[inline]
    pub fn recipient<M: OneWayMessage<P>>(&self) -> Recipient<M> {
        self.to_recipient::<M>()
    }

    /// Projects this full protocol handle into a zero-allocation, zero-`oneshot`
    /// narrowed [`RequestRecipient<Req, Req::Reply>`] accepting only `Req`.
    #[inline]
    pub fn request_recipient<Req: RequestMessage<P>>(&self) -> RequestRecipient<Req, Req::Reply> {
        self.to_request_recipient::<Req>()
    }
}

impl<P: Protocol> WeakActorRef<P> {
    /// Projects this weak handle into a narrowed [`WeakRecipient<M>`].
    #[inline]
    pub fn weak_recipient<M: OneWayMessage<P>>(&self) -> WeakRecipient<M> {
        self.to_weak_recipient::<M>()
    }

    /// Projects this weak handle into a narrowed [`WeakRequestRecipient<Req, Req::Reply>`].
    #[inline]
    pub fn weak_request_recipient<Req: RequestMessage<P>>(
        &self,
    ) -> WeakRequestRecipient<Req, Req::Reply> {
        self.to_weak_request_recipient::<Req>()
    }
}

#[cfg(test)]
mod tests {
    use std::any::Any;
    use std::collections::HashSet;
    #[cfg(feature = "remote")]
    use std::sync::Arc;
    use std::sync::mpsc;

    use super::*;
    use crate::error::RequestError;
    use crate::id::{ActorId, CodecId, NodeId, ProtocolId, ProtocolVersion, VariantId};
    use crate::mailbox::{EnvelopeBody, WakeSlot};
    use crate::protocol::{Payload, Protocol, stable_protocol_id, stable_variant_id};
    use crate::request::promise::ReplySink;
    use crate::runtime::control_block::{HostAnchor, ParkDecision};

    #[derive(Debug, PartialEq, Eq)]
    struct Ping(u32);

    #[derive(Debug, PartialEq, Eq)]
    struct Compute(u64);

    #[derive(Debug, PartialEq, Eq)]
    enum MiniProto {
        Ping(Ping),
        Compute(Compute),
    }

    impl Protocol for MiniProto {
        const WIRE_NAME: &'static str = "raf.test.s40.mini_proto";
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
                Payload::Shared(_) => unreachable!(),
            }
        }
    }

    impl OneWayMessage<MiniProto> for Ping {
        fn into_protocol(self) -> MiniProto {
            MiniProto::Ping(self)
        }
    }

    impl RequestMessage<MiniProto> for Compute {
        type Reply = u64;
        const VARIANT_ID: VariantId = stable_variant_id(MiniProto::WIRE_NAME, "Compute");
        fn into_protocol(self) -> MiniProto {
            MiniProto::Compute(self)
        }
    }

    struct CaptureSink(mpsc::Sender<Result<Box<dyn Any + Send>, RequestError>>);
    impl ReplySink for CaptureSink {
        fn deliver_boxed(self: Box<Self>, value: Box<dyn Any + Send>) {
            let _ = self.0.send(Ok(value));
        }
        fn fail_request(self: Box<Self>, error: RequestError) {
            let _ = self.0.send(Err(error));
        }
        fn message_id(&self) -> MessageId {
            MessageId::from_raw(42)
        }
        fn original_sender(&self) -> Option<ActorAddr> {
            None
        }
        fn priority(&self) -> Priority {
            Priority::Normal
        }
    }

    #[test]
    fn zero_alloc_local_recipient_and_request_recipient_miri_lifecycle_and_dispatch() {
        // Verify compact inline handle layouts (zero Arc wrapper indirection).
        assert!(std::mem::size_of::<Recipient<Ping>>() <= 32);
        assert!(std::mem::size_of::<WeakRecipient<Ping>>() <= 32);
        assert!(std::mem::size_of::<RequestRecipient<Compute, u64>>() <= 32);
        assert!(std::mem::size_of::<WeakRequestRecipient<Compute, u64>>() <= 32);

        let addr = ActorAddr::new(NodeId::new(1), ActorId::new(100));
        let (local_strong, anchor) =
            HostAnchor::<MiniProto, u32>::allocate(addr, Some(2), WakeSlot::new_async(), 0);
        let actor_ref = ActorRef::from_local(local_strong);

        let recip: Recipient<Ping> = actor_ref.recipient::<Ping>();
        let req_recip: RequestRecipient<Compute, u64> = actor_ref.request_recipient::<Compute>();
        assert_eq!(recip.addr(), addr);
        assert_eq!(req_recip.addr(), addr);
        assert_eq!(recip, recip.clone());
        assert_eq!(req_recip, req_recip.clone());

        let mut set = HashSet::new();
        assert!(set.insert(recip.clone()));
        assert!(!set.insert(recip.clone()));

        let weak_recip = recip.downgrade();
        let weak_req = req_recip.downgrade();
        assert_eq!(weak_recip.addr(), addr);
        assert_eq!(weak_req.addr(), addr);
        assert!(weak_recip.upgrade().is_some());
        assert!(weak_req.upgrade().is_some());

        // Push 1 one-way via Recipient + 1 request via RequestRecipient (fills capacity = 2)
        assert_eq!(
            recip.try_send_one_way(None, Priority::Normal, Ping(7)),
            Ok(())
        );
        let (tx, rx) = mpsc::channel();
        let route = RawReplyRoute::new(CaptureSink(tx));
        assert!(
            req_recip
                .try_push_request(
                    None,
                    route,
                    MessageId::from_raw(42),
                    Priority::High,
                    Compute(9)
                )
                .is_ok()
        );
        // 3rd push hits MailboxFull cleanly without leaks
        assert_eq!(
            recip.try_send_one_way(None, Priority::Normal, Ping(8)),
            Err(SendError::MailboxFull)
        );

        // High-priority request pops before Normal one-way
        let env1 = anchor.mailbox().pop_envelope().expect("request envelope");
        match env1.body {
            EnvelopeBody::Request {
                payload: MiniProto::Compute(Compute(9)),
                reply_to,
                ..
            } => reply_to.deliver(81u64),
            _ => panic!("expected Compute(9) request"),
        }
        let reply = rx.recv().unwrap().unwrap();
        assert_eq!(*reply.downcast::<u64>().unwrap(), 81);

        let env2 = anchor.mailbox().pop_envelope().expect("ping envelope");
        assert!(matches!(
            env2.body,
            EnvelopeBody::Message(Payload::Owned(MiniProto::Ping(Ping(7))))
        ));

        // Dropping all strong refs (`actor_ref`, `recip`, `req_recip`, `set`) transitions
        // strong_keepalive to 0, seals WeakRecipient/WeakRequestRecipient upgrade permanently!
        drop(set);
        drop(actor_ref);
        drop(recip);
        drop(req_recip);
        assert_eq!(anchor.try_park_or_unreachable(), ParkDecision::Unreachable);
        assert!(weak_recip.upgrade().is_none());
        assert!(weak_req.upgrade().is_none());
        drop(weak_recip);
        drop(weak_req);
        drop(anchor);
    }

    #[cfg(feature = "remote")]
    #[test]
    fn remote_erased_encode_fn_pointer_roundtrip_miri_safe() {
        fn sample_encoder(
            _msg: &MiniProto,
            _dst: &mut bytes::BytesMut,
            _ctx: &mut crate::codec::EncodeCtx<'_>,
        ) -> Result<VariantId, ActorError> {
            Ok(VariantId::new(123))
        }

        let orig: ProtocolEncodeFn<MiniProto> = sample_encoder;
        let erased = ErasedEncodeFn::from_fn::<MiniProto>(orig);
        // SAFETY: Restoring the exact original function pointer type via `*const ()`.
        let restored: ProtocolEncodeFn<MiniProto> = unsafe { erased.into_fn::<MiniProto>() };
        assert_eq!(orig as usize, restored as usize);
        let _ = Arc::new(1u8);
    }
}
