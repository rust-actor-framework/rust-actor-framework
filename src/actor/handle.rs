//! Strong ([`ActorRef<P>`]) and weak ([`WeakActorRef<P>`]) actor handles.
//!
//! Zero `unsafe` code: all pointer management lives inside the audited
//! `runtime::control_block` module via safe RAII handles.
//!
//! Design invariants:
//! - `ActorRef<P>` intentionally exposes **no** `.tell()` / `.request()` method
//!   aliases; all messaging goes through the five `mail(msg)` builder entrypoints
//!   (and `sync_request(&who, msg, timeout)`).
//! - `PartialEq`, `Eq`, and `Hash` compare strictly by [`ActorAddr`], allowing
//!   handles to serve directly as `HashMap`/`HashSet` keys.
//! - Once `strong_keepalive` reaches `0` (or the actor begins exiting),
//!   [`WeakActorRef::upgrade`] permanently returns `None`.

use std::fmt;
use std::hash::{Hash, Hasher};

use crate::error::{ExitReason, SendError};
use crate::id::{ActorAddr, MonitorId};
use crate::mailbox::{ControlSignal, Envelope, Priority, PushOutcome, ResponseEnvelope};
use crate::protocol::Protocol;
#[cfg(feature = "remote")]
use crate::remote::proxy::{ProxyControlBlock, RemoteProxyRef, RemoteWeakProxyRef};
use crate::runtime::ActorSystem;
use crate::runtime::control_block::{
    AttachmentId, DownDeliveryFn, LocalStrongRef, LocalWeakHeader, LocalWeakRef,
};

enum ActorRefRepr<P: Protocol> {
    Local(LocalStrongRef<P>),
    #[cfg(feature = "remote")]
    Remote(RemoteProxyRef<P>),
}

enum WeakActorRefRepr<P: Protocol> {
    Local(LocalWeakRef<P>),
    #[cfg(feature = "remote")]
    Remote(RemoteWeakProxyRef<P>),
}

/// Protocol-erased weak monitor target supporting both local actors and remote
/// proxies (`AsyncClient` / `ScopedActor` `demonitor` & cleanup).
#[derive(Clone)]
pub(crate) enum MonitorTarget {
    Local(LocalWeakHeader),
    #[cfg(feature = "remote")]
    Remote(std::sync::Weak<ProxyControlBlock>),
}

impl MonitorTarget {
    pub(crate) fn remove_monitor_entry(&self, monitor_id: MonitorId) {
        match self {
            Self::Local(hdr) => {
                let _ = hdr.remove_monitor_entry(monitor_id);
            }
            #[cfg(feature = "remote")]
            Self::Remote(weak_pcb) => {
                if let Some(pcb) = weak_pcb.upgrade() {
                    pcb.remove_monitor_entry(monitor_id);
                }
            }
        }
    }
}

/// Protocol-erased revocable handle for a single `attach_on_terminate`
/// callback on either a local actor or a remote proxy.
pub(crate) struct TerminateAttachment {
    target: MonitorTarget,
    id: AttachmentId,
}

impl TerminateAttachment {
    #[allow(dead_code)]
    #[inline]
    pub(crate) fn from_local(hdr: LocalWeakHeader, id: AttachmentId) -> Self {
        Self {
            target: MonitorTarget::Local(hdr),
            id,
        }
    }

    #[cfg(feature = "remote")]
    #[allow(dead_code)]
    #[inline]
    pub(crate) fn from_remote(
        weak_pcb: std::sync::Weak<ProxyControlBlock>,
        id: AttachmentId,
    ) -> Self {
        Self {
            target: MonitorTarget::Remote(weak_pcb),
            id,
        }
    }

    #[inline]
    pub(crate) const fn is_none(&self) -> bool {
        self.id.is_none()
    }

    /// Revokes the attached termination callback if it has not yet fired.
    pub(crate) fn detach(self) -> bool {
        if self.id.is_none() {
            return false;
        }
        match self.target {
            MonitorTarget::Local(hdr) => hdr.detach_on_terminate(self.id),
            #[cfg(feature = "remote")]
            MonitorTarget::Remote(weak_pcb) => weak_pcb
                .upgrade()
                .is_some_and(|pcb| pcb.detach_on_terminate(self.id)),
        }
    }
}

/// Strongly-typed strong reference handle to an actor accepting protocol `P`.
///
/// Keeping at least one `ActorRef<P>` alive prevents the target actor from
/// terminating with [`ExitReason::Unreachable`]. Use [`ActorRef::downgrade`] to
/// obtain a non-owning [`WeakActorRef<P>`] that can break reference cycles.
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
/// struct Ping(u32);
///
/// #[derive(Protocol, Clone, Debug)]
/// #[protocol(name = "doc.handle.ping")]
/// enum PingProto {
///     #[request(reply = u32)]
///     Ping(Ping),
/// }
///
/// struct Echo;
/// impl Actor for Echo { type Protocol = PingProto; }
/// impl PingProtoHandler for Echo {
///     fn handle_ping(&mut self, _ctx: &mut Context<Self>, msg: Ping) -> u32 { msg.0 }
/// }
///
/// let sys = ActorSystem::new(ActorSystemConfig::default()).unwrap();
/// sys.block_on(async {
///     let actor = sys.spawn_ready(Echo).await.unwrap();
///     let weak: WeakActorRef<PingProto> = actor.downgrade();
///     let upgraded = weak.upgrade().expect("actor is alive");
///     let res = sys
///         .async_client()
///         .mail(Ping(7))
///         .request(&upgraded, Duration::from_secs(5))
///         .await
///         .unwrap();
///     assert_eq!(res, 7);
/// });
/// sys.shutdown_blocking().unwrap();
/// # }
/// # #[cfg(not(feature = "macros"))]
/// # fn main() {}
/// ```
pub struct ActorRef<P: Protocol> {
    repr: ActorRefRepr<P>,
}

impl<P: Protocol> ActorRef<P> {
    #[inline]
    pub(crate) fn from_local(inner: LocalStrongRef<P>) -> Self {
        Self {
            repr: ActorRefRepr::Local(inner),
        }
    }

    #[cfg(feature = "remote")]
    #[inline]
    pub(crate) fn from_remote(inner: RemoteProxyRef<P>) -> Self {
        Self {
            repr: ActorRefRepr::Remote(inner),
        }
    }

    /// Constructs a pre-closed, permanently stopped local handle for `addr`.
    ///
    /// Used when deserializing a wire [`ActorRef<P>`] pointing to a local actor
    /// that has already terminated or been unpublished (SPEC §12.3): sending
    /// immediately returns `SendError::ActorStopped`, monitoring immediately
    /// fires `Down(reason)`, and `downgrade().upgrade()` permanently returns `None`.
    #[cfg(feature = "remote")]
    pub(crate) fn stopped_local(
        addr: ActorAddr,
        reason: ExitReason,
        system: &crate::runtime::ActorSystem,
    ) -> Self {
        let (local_strong, anchor) =
            crate::runtime::control_block::HostAnchor::<P, ()>::allocate_for_system(
                addr,
                None,
                crate::mailbox::WakeSlot::new_async(),
                (),
                system,
            );
        if system.is_shutting_down() {
            anchor.header().mark_system_shutting_down();
        }
        anchor.header().mark_closed();
        anchor.mailbox().close_inbox();
        anchor.header().notify_terminated(&reason);
        drop(anchor);
        Self::from_local(local_strong)
    }

    /// Returns the 16-byte global [`ActorAddr`] of the target actor.
    #[inline]
    pub fn addr(&self) -> ActorAddr {
        match &self.repr {
            ActorRefRepr::Local(local) => local.addr(),
            #[cfg(feature = "remote")]
            ActorRefRepr::Remote(remote) => remote.addr(),
        }
    }

    /// Returns `true` if this handle's target actor or remote proxy has already
    /// closed (including local actors currently executing `on_exit`).
    #[inline]
    pub(crate) fn is_closed(&self) -> bool {
        match &self.repr {
            ActorRefRepr::Local(local) => local.is_closed(),
            #[cfg(feature = "remote")]
            ActorRefRepr::Remote(remote) => remote.is_closed(),
        }
    }

    /// Creates a non-owning [`WeakActorRef<P>`] pointing to the same actor.
    #[inline]
    pub fn downgrade(&self) -> WeakActorRef<P> {
        match &self.repr {
            ActorRefRepr::Local(local) => WeakActorRef {
                repr: WeakActorRefRepr::Local(local.downgrade()),
            },
            #[cfg(feature = "remote")]
            ActorRefRepr::Remote(remote) => WeakActorRef {
                repr: WeakActorRefRepr::Remote(remote.downgrade()),
            },
        }
    }

    /// Idempotently sends a preemptive `Kill` signal via the control channel.
    ///
    /// Cancels suspended `.await` futures in event-based actors, wakes blocked
    /// `BlockingActor`s at the next `receive()` boundary, and sends `KillActor`
    /// for exported remote actors.
    #[inline]
    pub fn kill(&self) {
        match &self.repr {
            ActorRefRepr::Local(local) => local.kill(),
            #[cfg(feature = "remote")]
            ActorRefRepr::Remote(remote) => remote.kill(),
        }
    }

    /// Enqueues a protocol-typed business envelope directly into the mailbox
    /// (or encodes & enqueues onto the remote connection's write queue).
    #[allow(dead_code)]
    #[inline]
    pub(crate) fn push_envelope(
        &self,
        envelope: Envelope<P>,
    ) -> Result<PushOutcome, (SendError, Envelope<P>)> {
        match &self.repr {
            ActorRefRepr::Local(local) => local.push_envelope(envelope),
            #[cfg(feature = "remote")]
            ActorRefRepr::Remote(remote) => remote.push_envelope(envelope),
        }
    }

    /// Request-path enqueue preserving exact remote codec errors
    /// (`SerializationFailed` / `FrameTooLarge`) as `RequestError::Failed`.
    #[inline]
    pub(crate) fn push_request_envelope(
        &self,
        envelope: Envelope<P>,
    ) -> Result<PushOutcome, (crate::error::RequestError, Envelope<P>)> {
        match &self.repr {
            ActorRefRepr::Local(local) => local
                .push_envelope(envelope)
                .map_err(|(err, env)| (err.into_request_error(), env)),
            #[cfg(feature = "remote")]
            ActorRefRepr::Remote(remote) => remote.push_request_envelope(envelope),
        }
    }

    /// Returns the underlying [`RemoteProxyRef<P>`] if this `ActorRef` targets
    /// a remote actor (used by `Multicaster` single-encode remote broadcast cache).
    #[cfg(feature = "remote")]
    #[inline]
    pub(crate) fn remote_proxy(&self) -> Option<&RemoteProxyRef<P>> {
        match &self.repr {
            ActorRefRepr::Local(_) => None,
            ActorRefRepr::Remote(remote) => Some(remote),
        }
    }

    /// Asynchronously enqueues a one-way business envelope, awaiting bounded
    /// mailbox or remote write-queue capacity up to `timeout` (or indefinitely
    /// when `timeout` is `None`).
    pub(crate) async fn send_envelope_async(
        &self,
        envelope: Envelope<P>,
        system: Option<&ActorSystem>,
        timeout: Option<std::time::Duration>,
    ) -> Result<(), SendError> {
        match &self.repr {
            ActorRefRepr::Local(local) => {
                local.send_envelope_async(envelope, system, timeout).await
            }
            #[cfg(feature = "remote")]
            ActorRefRepr::Remote(remote) => {
                remote.send_envelope_async(envelope, system, timeout).await
            }
        }
    }

    /// Synchronously enqueues a one-way business envelope, blocking the calling
    /// OS thread up to `timeout` waiting for bounded mailbox or remote
    /// write-queue capacity.
    pub(crate) fn send_envelope_blocking_timeout(
        &self,
        envelope: Envelope<P>,
        system: &ActorSystem,
        timeout: std::time::Duration,
    ) -> Result<(), SendError> {
        match &self.repr {
            ActorRefRepr::Local(local) => {
                local.send_envelope_blocking_timeout(envelope, system, timeout)
            }
            #[cfg(feature = "remote")]
            ActorRefRepr::Remote(remote) => {
                remote.send_envelope_blocking_timeout(envelope, system, timeout)
            }
        }
    }

    #[inline]
    pub(crate) fn to_recipient<M>(&self) -> crate::actor::Recipient<M>
    where
        M: crate::protocol::OneWayMessage<P>,
    {
        match &self.repr {
            ActorRefRepr::Local(local) => {
                crate::actor::Recipient::from_local_erased::<P>(local.to_erased())
            }
            #[cfg(feature = "remote")]
            ActorRefRepr::Remote(remote) => {
                let (erased, encode_fn) = remote.to_erased_parts();
                crate::actor::Recipient::from_remote_erased::<P>(erased, encode_fn)
            }
        }
    }

    #[inline]
    pub(crate) fn to_request_recipient<Req>(
        &self,
    ) -> crate::actor::RequestRecipient<Req, Req::Reply>
    where
        Req: crate::protocol::RequestMessage<P>,
    {
        match &self.repr {
            ActorRefRepr::Local(local) => {
                crate::actor::RequestRecipient::from_local_erased::<P>(local.to_erased())
            }
            #[cfg(feature = "remote")]
            ActorRefRepr::Remote(remote) => {
                let (erased, encode_fn) = remote.to_erased_parts();
                crate::actor::RequestRecipient::from_remote_erased::<P>(erased, encode_fn)
            }
        }
    }

    /// Enqueues an internal system envelope (`Down` barrier or `run_delayed` action).
    #[allow(dead_code)]
    #[inline]
    pub(crate) fn push_system_envelope(
        &self,
        envelope: Envelope<P>,
    ) -> Result<PushOutcome, (SendError, Envelope<P>)> {
        match &self.repr {
            ActorRefRepr::Local(local) => local.push_system_envelope(envelope),
            #[cfg(feature = "remote")]
            ActorRefRepr::Remote(_) => Err((SendError::ProxyUnreachable, envelope)),
        }
    }

    /// Pushes a control signal into the target actor's unbounded control channel.
    #[allow(dead_code)]
    #[inline]
    pub(crate) fn push_control(&self, signal: ControlSignal) {
        match &self.repr {
            ActorRefRepr::Local(local) => local.push_control(signal),
            #[cfg(feature = "remote")]
            ActorRefRepr::Remote(remote) => {
                if matches!(signal, ControlSignal::Kill) {
                    remote.kill();
                }
            }
        }
    }

    /// Pushes a response envelope into the target actor's unbounded response channel.
    #[allow(dead_code)]
    #[inline]
    pub(crate) fn push_response(&self, response: ResponseEnvelope) {
        match &self.repr {
            ActorRefRepr::Local(local) => local.push_response(response),
            #[cfg(feature = "remote")]
            ActorRefRepr::Remote(_) => {}
        }
    }

    /// Attaches a one-shot termination callback (fires immediately and returns
    /// [`AttachmentId::NONE`] if already dead).
    #[allow(dead_code)]
    pub(crate) fn attach_on_terminate<F>(&self, callback: F) -> AttachmentId
    where
        F: FnOnce(&ExitReason) + Send + 'static,
    {
        match &self.repr {
            ActorRefRepr::Local(local) => local.attach_on_terminate(callback),
            #[cfg(feature = "remote")]
            ActorRefRepr::Remote(remote) => remote.attach_on_terminate(callback),
        }
    }

    /// Revokes a previously attached termination callback by [`AttachmentId`].
    #[inline]
    pub(crate) fn detach_on_terminate(&self, id: AttachmentId) -> bool {
        match &self.repr {
            ActorRefRepr::Local(local) => local.detach_on_terminate(id),
            #[cfg(feature = "remote")]
            ActorRefRepr::Remote(remote) => remote.detach_on_terminate(id),
        }
    }

    /// Attaches a one-shot termination callback and returns a protocol-erased
    /// [`TerminateAttachment`] revocation handle (used by `NameTable` and future
    /// Stage 2 subsystems).
    pub(crate) fn attach_on_terminate_handle<F>(&self, callback: F) -> TerminateAttachment
    where
        F: FnOnce(&ExitReason) + Send + 'static,
    {
        match &self.repr {
            ActorRefRepr::Local(local) => {
                let target = MonitorTarget::Local(local.weak_header());
                let id = local.attach_on_terminate(callback);
                TerminateAttachment { target, id }
            }
            #[cfg(feature = "remote")]
            ActorRefRepr::Remote(remote) => {
                let target = MonitorTarget::Remote(remote.downgrade_pcb());
                let id = remote.attach_on_terminate(callback);
                TerminateAttachment { target, id }
            }
        }
    }

    /// Installs a one-way `monitor` from a local actor (`EventActor` or
    /// `BlockingActor`) onto either a local actor or a remote proxy.
    pub(crate) fn install_monitor_from_actor(
        &self,
        watcher: &LocalWeakHeader,
        monitor_id: MonitorId,
        priority: Priority,
    ) {
        match &self.repr {
            ActorRefRepr::Local(local) => {
                local
                    .weak_header()
                    .install_monitor_from_actor(watcher, monitor_id, priority);
            }
            #[cfg(feature = "remote")]
            ActorRefRepr::Remote(remote) => {
                remote
                    .pcb()
                    .install_monitor_from_actor(watcher, monitor_id, priority);
            }
        }
    }

    /// Returns a weak [`MonitorTarget`] handle for this actor or remote proxy
    /// (used by `AsyncClient`/`ScopedActor` to insert their waiter slot BEFORE
    /// installing the termination callback, eliminating any already-dead race).
    pub(crate) fn monitor_target(&self) -> MonitorTarget {
        match &self.repr {
            ActorRefRepr::Local(local) => MonitorTarget::Local(local.weak_header()),
            #[cfg(feature = "remote")]
            ActorRefRepr::Remote(remote) => {
                MonitorTarget::Remote(std::sync::Arc::downgrade(&remote.pcb()))
            }
        }
    }

    /// Installs a callback-based `monitor` from `AsyncClient` or `ScopedActor`
    /// onto either a local actor or a remote proxy.
    pub(crate) fn install_monitor_callback(
        &self,
        monitor_id: MonitorId,
        priority: Priority,
        callback: DownDeliveryFn,
    ) {
        match &self.repr {
            ActorRefRepr::Local(local) => {
                local
                    .weak_header()
                    .install_monitor_callback(monitor_id, priority, callback);
            }
            #[cfg(feature = "remote")]
            ActorRefRepr::Remote(remote) => {
                remote
                    .pcb()
                    .install_monitor_callback(monitor_id, priority, callback);
            }
        }
    }

    /// Returns a protocol-erased weak control block header for local-only
    /// operations (`ExportTable` / local `link`).
    #[inline]
    pub(crate) fn local_weak_header(&self) -> LocalWeakHeader {
        match &self.repr {
            ActorRefRepr::Local(local) => local.weak_header(),
            #[cfg(feature = "remote")]
            ActorRefRepr::Remote(_) => {
                panic!("local_weak_header called on remote proxy ActorRef")
            }
        }
    }

    /// Returns `Some(WireActorRef)` if this handle is a remote proxy.
    #[cfg(feature = "remote")]
    #[inline]
    pub(crate) fn remote_wire_actor_ref(&self) -> Option<crate::codec::WireActorRef> {
        match &self.repr {
            ActorRefRepr::Local(_) => None,
            ActorRefRepr::Remote(remote) => Some(remote.pcb().wire_actor_ref()),
        }
    }

    /// Returns `Some(Arc<ProxyControlBlock>)` if this handle is a remote proxy.
    #[cfg(feature = "remote")]
    #[inline]
    pub(crate) fn try_remote_pcb(&self) -> Option<std::sync::Arc<ProxyControlBlock>> {
        match &self.repr {
            ActorRefRepr::Local(_) => None,
            ActorRefRepr::Remote(remote) => Some(remote.pcb()),
        }
    }

    /// Returns `Some(LocalWeakHeader)` if this handle points to a local actor,
    /// or `None` if it is a remote proxy.
    #[inline]
    pub(crate) fn try_local_weak_header(&self) -> Option<LocalWeakHeader> {
        match &self.repr {
            ActorRefRepr::Local(local) => Some(local.weak_header()),
            #[cfg(feature = "remote")]
            ActorRefRepr::Remote(_) => None,
        }
    }

    /// Returns the owning [`ActorSystem`] associated with this actor handle, if still live.
    #[inline]
    pub(crate) fn owner_system(&self) -> Option<ActorSystem> {
        match &self.repr {
            ActorRefRepr::Local(local) => local.owner_system(),
            #[cfg(feature = "remote")]
            ActorRefRepr::Remote(remote) => Some(remote.owner_system()),
        }
    }
}

impl<P: Protocol> Clone for ActorRef<P> {
    #[inline]
    fn clone(&self) -> Self {
        match &self.repr {
            ActorRefRepr::Local(local) => Self {
                repr: ActorRefRepr::Local(local.clone()),
            },
            #[cfg(feature = "remote")]
            ActorRefRepr::Remote(remote) => Self {
                repr: ActorRefRepr::Remote(remote.clone()),
            },
        }
    }
}

impl<P: Protocol> PartialEq for ActorRef<P> {
    #[inline]
    fn eq(&self, other: &Self) -> bool {
        self.addr() == other.addr()
    }
}

impl<P: Protocol> Eq for ActorRef<P> {}

impl<P: Protocol> Hash for ActorRef<P> {
    #[inline]
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.addr().hash(state);
    }
}

impl<P: Protocol> fmt::Debug for ActorRef<P> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ActorRef")
            .field("addr", &self.addr())
            .field("protocol", &P::WIRE_NAME)
            .finish()
    }
}

#[cfg(feature = "remote")]
impl<P: Protocol> serde::Serialize for ActorRef<P> {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let wire = crate::codec::serde_wincode::serde_encode_actor_ref(self)
            .map_err(serde::ser::Error::custom)?;
        wire.serialize(serializer)
    }
}

#[cfg(feature = "remote")]
impl<'de, P: Protocol> serde::Deserialize<'de> for ActorRef<P> {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let wire = <crate::codec::WireActorRef as serde::Deserialize>::deserialize(deserializer)?;
        crate::codec::serde_wincode::serde_decode_actor_ref::<P>(wire)
            .map_err(serde::de::Error::custom)
    }
}

/// Non-owning weak reference handle to an actor accepting protocol `P`.
///
/// Does not prevent the target actor from terminating with
/// [`ExitReason::Unreachable`].
pub struct WeakActorRef<P: Protocol> {
    repr: WeakActorRefRepr<P>,
}

impl<P: Protocol> WeakActorRef<P> {
    #[allow(dead_code)]
    #[inline]
    pub(crate) fn from_local(inner: LocalWeakRef<P>) -> Self {
        Self {
            repr: WeakActorRefRepr::Local(inner),
        }
    }

    /// Returns the 16-byte global [`ActorAddr`] of the target actor.
    #[inline]
    pub fn addr(&self) -> ActorAddr {
        match &self.repr {
            WeakActorRefRepr::Local(local) => local.addr(),
            #[cfg(feature = "remote")]
            WeakActorRefRepr::Remote(remote) => remote.addr(),
        }
    }

    /// Attempts to upgrade this weak handle into a strong [`ActorRef<P>`].
    ///
    /// Permanently returns `None` once the target actor enters termination,
    /// its `strong_keepalive` reaches `0`, or a remote proxy disconnects / is
    /// unpublished.
    #[inline]
    pub fn upgrade(&self) -> Option<ActorRef<P>> {
        match &self.repr {
            WeakActorRefRepr::Local(local) => local.upgrade().map(ActorRef::from_local),
            #[cfg(feature = "remote")]
            WeakActorRefRepr::Remote(remote) => remote.upgrade().map(ActorRef::from_remote),
        }
    }

    /// Attaches a one-shot termination callback (fires immediately and returns
    /// [`AttachmentId::NONE`] if already dead).
    #[allow(dead_code)]
    pub(crate) fn attach_on_terminate<F>(&self, callback: F) -> AttachmentId
    where
        F: FnOnce(&ExitReason) + Send + 'static,
    {
        match &self.repr {
            WeakActorRefRepr::Local(local) => local.attach_on_terminate(callback),
            #[cfg(feature = "remote")]
            WeakActorRefRepr::Remote(remote) => remote.attach_on_terminate(callback),
        }
    }

    /// Revokes a previously attached termination callback by [`AttachmentId`].
    #[allow(dead_code)]
    #[inline]
    pub(crate) fn detach_on_terminate(&self, id: AttachmentId) -> bool {
        match &self.repr {
            WeakActorRefRepr::Local(local) => local.detach_on_terminate(id),
            #[cfg(feature = "remote")]
            WeakActorRefRepr::Remote(remote) => remote.detach_on_terminate(id),
        }
    }

    #[inline]
    pub(crate) fn to_weak_recipient<M>(&self) -> crate::actor::WeakRecipient<M>
    where
        M: crate::protocol::OneWayMessage<P>,
    {
        match &self.repr {
            WeakActorRefRepr::Local(local) => {
                crate::actor::WeakRecipient::from_local_erased::<P>(local.to_erased())
            }
            #[cfg(feature = "remote")]
            WeakActorRefRepr::Remote(remote) => {
                let (erased, encode_fn) = remote.to_erased_parts();
                crate::actor::WeakRecipient::from_remote_erased::<P>(erased, encode_fn)
            }
        }
    }

    #[inline]
    pub(crate) fn to_weak_request_recipient<Req>(
        &self,
    ) -> crate::actor::WeakRequestRecipient<Req, Req::Reply>
    where
        Req: crate::protocol::RequestMessage<P>,
    {
        match &self.repr {
            WeakActorRefRepr::Local(local) => {
                crate::actor::WeakRequestRecipient::from_local_erased::<P>(local.to_erased())
            }
            #[cfg(feature = "remote")]
            WeakActorRefRepr::Remote(remote) => {
                let (erased, encode_fn) = remote.to_erased_parts();
                crate::actor::WeakRequestRecipient::from_remote_erased::<P>(erased, encode_fn)
            }
        }
    }
}

impl<P: Protocol> Clone for WeakActorRef<P> {
    #[inline]
    fn clone(&self) -> Self {
        match &self.repr {
            WeakActorRefRepr::Local(local) => Self {
                repr: WeakActorRefRepr::Local(local.clone()),
            },
            #[cfg(feature = "remote")]
            WeakActorRefRepr::Remote(remote) => Self {
                repr: WeakActorRefRepr::Remote(remote.clone()),
            },
        }
    }
}

impl<P: Protocol> PartialEq for WeakActorRef<P> {
    #[inline]
    fn eq(&self, other: &Self) -> bool {
        self.addr() == other.addr()
    }
}

impl<P: Protocol> Eq for WeakActorRef<P> {}

impl<P: Protocol> Hash for WeakActorRef<P> {
    #[inline]
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.addr().hash(state);
    }
}

impl<P: Protocol> fmt::Debug for WeakActorRef<P> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WeakActorRef")
            .field("addr", &self.addr())
            .field("protocol", &P::WIRE_NAME)
            .finish()
    }
}

#[cfg(all(test, feature = "macros"))]
mod r07_monitor_cleanup_tests {
    use super::*;

    #[tokio::test]
    async fn r07_cross_system_async_client_shutdown_detaches_unawaited_monitors() {
        #[derive(raf_macros::Protocol)]
        enum Ping {
            One(u32),
        }

        let a = crate::ActorSystem::new(Default::default()).unwrap();
        let b = crate::ActorSystem::new(Default::default()).unwrap();
        let (who, companion) = b.spawn_companion::<Ping>(None).unwrap();
        let client = a.async_client();
        let id_unawaited = client.monitor(&who);
        let id_awaited = client.monitor(&who);
        assert_eq!(client.active_pending_requests(), 2);

        a.shutdown().await.unwrap();

        #[allow(irrefutable_let_patterns)]
        let MonitorTarget::Local(hdr) = who.monitor_target() else {
            panic!("expected local monitor target");
        };
        assert!(
            !hdr.remove_monitor_entry(id_unawaited),
            "R07: surviving cross-system target must not retain unawaited monitor callback after client shutdown"
        );
        assert!(
            !hdr.remove_monitor_entry(id_awaited),
            "R07: surviving cross-system target must not retain monitor callback after client shutdown"
        );
        assert_eq!(
            client.active_pending_requests(),
            0,
            "R07: client quota must return to 0 on shutdown"
        );
        let wait_res = client.wait_down(id_awaited).await;
        assert_eq!(wait_res, Err(crate::error::RequestError::SystemShutdown));

        drop(companion);
        b.shutdown().await.unwrap();
    }
}
