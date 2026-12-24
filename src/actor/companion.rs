//! External event-loop actor gateway [`ActorCompanion<P>`] (counterpart to CAF
//! `actor_companion`, also supporting `!Send` hosts such as GUI threads or
//! Tokio `LocalSet`).
//!
//! `ActorSystem::spawn_companion::<P>(capacity)` returns a first-class
//! `(ActorRef<P>, ActorCompanion<P>)` pair:
//! - The [`ActorRef<P>`] is `Clone + Send + Sync + 'static`, can be registered
//!   in `NameTable`, subscribed to `BroadcastActor` / `Multicaster`, monitored /
//!   linked, or even remotely `publish`ed when `P: RemoteProtocol`.
//! - The [`ActorCompanion<P>`] owns the `HostAnchor<P, ()>` directly and can be
//!   driven asynchronously (`next().await`, cancellation-safe for `tokio::select!`)
//!   or polled non-blockingly (`try_next()`) from any external event loop.
//! - Calling [`ActorCompanion::close`] or dropping the companion executes the
//!   standard exit teardown: sealing `WeakActorRef::upgrade()`, closing the
//!   mailbox, bouncing queued requests with `RequestError::ReceiverDown`,
//!   notifying all watchers/links with `Down`/`Exit`, and unregistering from
//!   `ActorSystem`.

use std::fmt;

use crate::actor::lifecycle::{demonitor_local_actor, monitor_local_actor};
use crate::actor::{ActorRef, Down};
use crate::error::{ActorError, ErrorCode, ExitReason};
use crate::id::{ActorAddr, MonitorId};
use crate::mailbox::{ControlSignal, EnvelopeBody, Priority, WakeSlot};
use crate::protocol::{Payload, Protocol};
use crate::runtime::ActorSystem;
use crate::runtime::control_block::{ActorPhase, HostAnchor, LocalWeakHeader, ParkDecision};
use crate::runtime::system::{ActiveActorEntry, ActorKind};

/// Event yielded to an external event loop by [`ActorCompanion<P>`].
pub enum CompanionEvent<P: Protocol> {
    /// Incoming business message (or request unpacked into `P::BlockingMessage`
    /// carrying its live `ResponsePromise<R>`, or `#[broadcast]` carrying `Shared<T>`).
    Message {
        /// Unpacked protocol message for pull-based consumption.
        msg: P::BlockingMessage,
        /// Logical sender address, or `None` for anonymous messages.
        sender: Option<ActorAddr>,
        /// Broadcaster address if delivered via `BroadcastActor` / `Multicaster::push_from`.
        broadcaster: Option<ActorAddr>,
    },
    /// Ordered `Down` notification from a monitored target actor.
    WatchedDown(Down),
    /// Terminal lifecycle stop event (`Kill`, `UserShutdown`, or explicit `Quit`).
    ///
    /// After yielding [`CompanionEvent::Stop`], the companion executes full exit
    /// teardown and all subsequent [`ActorCompanion::try_next`] /
    /// [`ActorCompanion::next`] calls return `None`.
    Stop(ExitReason),
}

impl<P: Protocol> fmt::Debug for CompanionEvent<P> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Message {
                sender,
                broadcaster,
                ..
            } => f
                .debug_struct("CompanionEvent::Message")
                .field("sender", sender)
                .field("broadcaster", broadcaster)
                .finish_non_exhaustive(),
            Self::WatchedDown(down) => f
                .debug_tuple("CompanionEvent::WatchedDown")
                .field(down)
                .finish(),
            Self::Stop(reason) => f.debug_tuple("CompanionEvent::Stop").field(reason).finish(),
        }
    }
}

/// First-class [`ActorRef<P>`] receiver gateway for external event loops
/// (GUI main threads, game frame loops, FFI hosts, Tokio `LocalSet` `!Send`
/// tasks, or custom `tokio::select!` services).
///
/// Created via [`ActorSystem::spawn_companion`]. Bounded capacities automatically
/// leverage `PriorityQueueBackend`'s lock-free `BoundedMpmcRing` fast path.
///
/// # Example
///
/// ```rust
/// # #[cfg(feature = "macros")]
/// # fn main() {
/// use raf::actor::CompanionEvent;
/// use raf::prelude::*;
///
/// #[derive(Protocol, Clone, Debug)]
/// #[protocol(name = "doc.companion.ui")]
/// enum UiProto {
///     Notify(u32),
/// }
///
/// let sys = ActorSystem::new(ActorSystemConfig::default()).unwrap();
/// sys.block_on(async {
///     let (handle, mut companion) = sys.spawn_companion::<UiProto>(Some(8)).unwrap();
///     sys.async_client().mail(UiProto::Notify(42)).send(&handle).unwrap();
///     match companion.next().await.unwrap() {
///         CompanionEvent::Message { msg: UiProtoBlockingMessage::Notify(v), .. } => assert_eq!(v, 42),
///         other => panic!("unexpected event: {other:?}"),
///     }
///     companion.close(ExitReason::Normal);
/// });
/// sys.shutdown_blocking().unwrap();
/// # }
/// # #[cfg(not(feature = "macros"))]
/// # fn main() {}
/// ```
pub struct ActorCompanion<P: Protocol> {
    addr: ActorAddr,
    system: ActorSystem,
    actor_ref: ActorRef<P>,
    weak_header: LocalWeakHeader,
    anchor: HostAnchor<P, ()>,
    draining_shutdown: bool,
    terminated: bool,
}

impl<P: Protocol> ActorCompanion<P> {
    /// Spawns a new `ActorCompanion<P>` registered on `system` and returns
    /// `(ActorRef<P>, ActorCompanion<P>)`.
    pub(crate) fn spawn(
        system: &ActorSystem,
        capacity: Option<usize>,
    ) -> Result<(ActorRef<P>, Self), ActorError> {
        if system.is_shutting_down() {
            return Err(ActorError::new(ErrorCode::ActorSystemShutdown));
        }
        P::MAILBOX_POLICY.validate()?;
        if let Some(cap) = capacity
            && (cap == 0 || cap > crate::lockfree::MAX_MPMC_RING_CAPACITY)
        {
            return Err(ActorError::with_message(
                ErrorCode::InvalidArgument,
                format!(
                    "companion mailbox capacity must be in 1..={}",
                    crate::lockfree::MAX_MPMC_RING_CAPACITY
                ),
            ));
        }
        system.register_protocol::<P>()?;

        let addr = system.allocate_actor_addr();
        let effective_capacity = match (capacity, P::MAILBOX_POLICY) {
            (Some(cap), crate::config::MailboxPolicy::BoundedRing(_)) => {
                crate::config::MailboxPolicy::BoundedRing(cap).validate()?;
                Some(cap)
            }
            (Some(cap), _) => Some(cap),
            (None, crate::config::MailboxPolicy::BoundedRing(cap)) => Some(cap),
            (None, _) => system.config().default_mailbox_capacity,
        };
        let (local_strong, anchor) = HostAnchor::<P, ()>::allocate_for_system_with_policy(
            addr,
            effective_capacity,
            P::MAILBOX_POLICY,
            WakeSlot::new_async(),
            (),
            system,
        );
        anchor.header().disable_responses();
        anchor.header().set_phase(ActorPhase::Running);

        let weak_header = local_strong.weak_header();
        let actor_ref = ActorRef::from_local(local_strong);

        if let Err(err) = system.register_active_actor(
            addr,
            ActiveActorEntry::local(actor_ref.local_weak_header(), ActorKind::Companion, false),
        ) {
            drop(actor_ref);
            drop(anchor);
            return Err(err);
        }

        system
            .endpoint_dir()
            .register_actor(addr.actor_id, actor_ref.local_weak_header());

        let companion = Self {
            addr,
            system: system.internal_view(),
            actor_ref: actor_ref.clone(),
            weak_header,
            anchor,
            draining_shutdown: false,
            terminated: false,
        };
        Ok((actor_ref, companion))
    }

    /// Returns this companion actor's 16-byte [`ActorAddr`].
    #[inline]
    pub fn addr(&self) -> ActorAddr {
        self.addr
    }

    /// Returns a cloned strong [`ActorRef<P>`] pointing to this companion.
    #[inline]
    pub fn actor_ref(&self) -> ActorRef<P> {
        self.actor_ref.clone()
    }

    /// Registers a default ordered (`Priority::Normal`) monitor from this
    /// companion onto `target`. Terminations arrive as
    /// [`CompanionEvent::WatchedDown`].
    #[inline]
    pub fn monitor<Q: Protocol>(&self, target: &ActorRef<Q>) -> MonitorId {
        monitor_local_actor(&self.weak_header, target, Priority::Normal)
    }

    /// Synonym for [`Self::monitor`].
    #[inline(always)]
    pub fn watch<Q: Protocol>(&self, target: &ActorRef<Q>) -> MonitorId {
        self.monitor(target)
    }

    /// Registers an urgent (`Priority::High`) monitor from this companion onto `target`.
    #[inline]
    pub fn monitor_urgent<Q: Protocol>(&self, target: &ActorRef<Q>) -> MonitorId {
        monitor_local_actor(&self.weak_header, target, Priority::High)
    }

    /// Synonym for [`Self::monitor_urgent`].
    #[inline(always)]
    pub fn watch_urgent<Q: Protocol>(&self, target: &ActorRef<Q>) -> MonitorId {
        self.monitor_urgent(target)
    }

    /// Cancels a previously registered monitor on this companion.
    #[inline]
    pub fn demonitor(&self, id: MonitorId) {
        demonitor_local_actor(&self.weak_header, id);
    }

    /// Synonym for [`Self::demonitor`].
    #[inline(always)]
    pub fn unwatch(&self, id: MonitorId) {
        self.demonitor(id);
    }

    /// Non-blocking poll for the next [`CompanionEvent<P>`] (suitable for game
    /// frame loops, GUI ticks, or FFI polling).
    ///
    /// Returns `None` if no event is currently queued OR if the companion has
    /// already terminated.
    pub fn try_next(&mut self) -> Option<CompanionEvent<P>> {
        if self.terminated {
            return None;
        }

        // 1. Drain live Control signals (highest priority).
        while let Some(sig) = self.anchor.mailbox().pop_control() {
            match sig {
                ControlSignal::Kill => {
                    self.finalize_exit(ExitReason::Kill);
                    return Some(CompanionEvent::Stop(ExitReason::Kill));
                }
                ControlSignal::Quit(reason) => {
                    self.finalize_exit(reason.clone());
                    return Some(CompanionEvent::Stop(reason));
                }
                ControlSignal::UserShutdown => {
                    self.draining_shutdown = true;
                }
                ControlSignal::Unreachable => {
                    // Companion holds `self.actor_ref`, so Unreachable only fires if
                    // forced internally; treat as graceful drain.
                    self.draining_shutdown = true;
                }
                ControlSignal::LinkedExit(exit) => {
                    if !self.anchor.header().accept_linked_exit(exit.source) {
                        continue;
                    }
                    if exit.reason == ExitReason::Kill {
                        self.finalize_exit(ExitReason::Kill);
                        return Some(CompanionEvent::Stop(ExitReason::Kill));
                    }
                    if !exit.reason.is_normal() {
                        let reason = exit.reason;
                        self.finalize_exit(reason.clone());
                        return Some(CompanionEvent::Stop(reason));
                    }
                }
                ControlSignal::NodeDown(_, _) => {}
            }
        }

        // Defensively drain any unexpected responses (bounded to 64 per call;
        // `disable_responses()` already blocks new response enqueues, `G17-BUG-03`).
        for _ in 0..64 {
            if self.anchor.mailbox().pop_response().is_none() {
                break;
            }
        }

        // 2. Pop next High/Normal business envelope or ordered Down barrier.
        loop {
            let Some(env) = self.anchor.mailbox().pop_envelope() else {
                if self.draining_shutdown {
                    self.finalize_exit(ExitReason::UserShutdown);
                    return Some(CompanionEvent::Stop(ExitReason::UserShutdown));
                }
                return None;
            };

            let sender = env.sender();
            let broadcaster = env.broadcaster();
            match env.body {
                EnvelopeBody::Message(payload) | EnvelopeBody::Multicast { payload, .. } => {
                    crate::telemetry::record_processed_messages(P::WIRE_NAME, 1);
                    let msg = <P as Protocol>::into_blocking_message(payload, None);
                    return Some(CompanionEvent::Message {
                        msg,
                        sender,
                        broadcaster,
                    });
                }
                EnvelopeBody::Request {
                    payload, reply_to, ..
                } => {
                    crate::telemetry::record_processed_messages(P::WIRE_NAME, 1);
                    let msg = <P as Protocol>::into_blocking_message(
                        Payload::Owned(payload),
                        Some(reply_to),
                    );
                    return Some(CompanionEvent::Message {
                        msg,
                        sender,
                        broadcaster,
                    });
                }
                EnvelopeBody::Down(down) => {
                    let down = *down;
                    if !self.anchor.header().clear_fired_monitor(down.monitor_id) {
                        continue;
                    }
                    return Some(CompanionEvent::WatchedDown(down));
                }
                EnvelopeBody::Action(_) => {
                    // Companions do not execute internal `ActorAction<A>` closures.
                    log::warn!(
                        "actor companion {} received unexpected ActorAction envelope; ignoring",
                        self.addr
                    );
                    continue;
                }
            }
        }
    }

    /// Asynchronously waits for the next [`CompanionEvent<P>`].
    ///
    /// Returns `None` once the companion has terminated (after yielding
    /// [`CompanionEvent::Stop`]). Fully cancellation-safe for use inside
    /// `tokio::select!`.
    /// Note on lifetime vs `mpsc::Receiver`: an `ActorCompanion<P>` retains an
    /// internal strong `ActorRef<P>` so [`Self::actor_ref`] can always mint new
    /// handles on demand (e.g., GUI / `LocalSet` event bridges). Dropping all
    /// *external* `ActorRef<P>` clones will therefore NOT terminate `next()`;
    /// call `companion.actor_ref().kill()`, `ActorSystem::shutdown()`, or drop
    /// the `ActorCompanion` itself to end its lifecycle.
    pub async fn next(&mut self) -> Option<CompanionEvent<P>> {
        loop {
            if let Some(ev) = self.try_next() {
                return Some(ev);
            }
            if self.terminated {
                return None;
            }
            match self.anchor.try_park_or_unreachable_after_drain() {
                ParkDecision::Continue => continue,
                ParkDecision::Unreachable => {
                    self.finalize_exit(ExitReason::Unreachable);
                    return Some(CompanionEvent::Stop(ExitReason::Unreachable));
                }
                ParkDecision::AlreadyClosed => {
                    if let Some(ev) = self.try_next() {
                        return Some(ev);
                    }
                    self.finalize_exit(ExitReason::Normal);
                    return Some(CompanionEvent::Stop(ExitReason::Normal));
                }
                ParkDecision::Park => {
                    self.anchor.mailbox().wake_slot().notified().await;
                    self.anchor.header().ensure_active_on_wake();
                }
            }
        }
    }

    /// Explicitly closes this companion with `reason`, executing the full exit
    /// teardown immediately (sealing `upgrade()`, bouncing queued requests with
    /// `RequestError::ReceiverDown`, and notifying all monitors/links).
    pub fn close(mut self, reason: ExitReason) {
        self.finalize_exit(reason);
    }

    fn finalize_exit(&mut self, reason: ExitReason) {
        if self.terminated {
            return;
        }
        self.terminated = true;
        // Standard unified exit cleanup (Steps 1, 4, 5, 6):
        // 1. Seal weak upgrades, mark Exiting, close mailbox and bounce all
        //    queued requests with `RequestError::ReceiverDown`.
        self.anchor.header().mark_closed();
        self.anchor.header().set_phase(ActorPhase::Exiting);
        let _ = self.anchor.mailbox().close_and_drain();
        // 2. Fire all termination attachments (`NameTable`, `Multicaster`,
        //    `ExportTable`, `LinkSessionTable`) and fan out `Down`/`Exit`.
        self.anchor.header().notify_terminated(&reason);
        // 3. Unregister from `ActorSystem::active_actors` & `EndpointDirectory`.
        self.system.unregister_active_actor(self.addr);
    }
}

impl<P: Protocol> Drop for ActorCompanion<P> {
    fn drop(&mut self) {
        if self.terminated {
            return;
        }
        let mut pending_reason: Option<ExitReason> = None;
        while let Some(sig) = self.anchor.mailbox().pop_control() {
            match sig {
                ControlSignal::Kill => {
                    pending_reason = Some(ExitReason::Kill);
                    break;
                }
                ControlSignal::Quit(r) => {
                    pending_reason = Some(r);
                    break;
                }
                ControlSignal::LinkedExit(exit)
                    if self.anchor.header().accept_linked_exit(exit.source) =>
                {
                    if exit.reason == ExitReason::Kill {
                        pending_reason = Some(ExitReason::Kill);
                        break;
                    }
                    if pending_reason.is_none() && !exit.reason.is_normal() {
                        pending_reason = Some(exit.reason);
                    }
                }
                ControlSignal::UserShutdown | ControlSignal::Unreachable => {
                    self.draining_shutdown = true;
                }
                _ => {}
            }
        }
        let reason = pending_reason.unwrap_or(if self.draining_shutdown {
            ExitReason::UserShutdown
        } else {
            ExitReason::Normal
        });
        self.finalize_exit(reason);
    }
}

impl<P: Protocol> fmt::Debug for ActorCompanion<P> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ActorCompanion")
            .field("addr", &self.addr)
            .field("terminated", &self.terminated)
            .finish()
    }
}

#[cfg(all(test, feature = "macros"))]
mod tests {
    use std::cell::RefCell;
    use std::rc::Rc;
    use std::sync::Arc;
    use std::time::Duration;

    use super::{ActorCompanion, CompanionEvent};
    use crate::actor::{Actor, Context};
    use crate::config::ActorSystemConfig;
    use crate::error::{ExitReason, RequestError};
    use crate::multicast::{BroadcastActor, BroadcastMessage};
    use crate::request::anon_mail;
    use crate::runtime::ActorSystem;
    use raf_macros::Protocol;

    #[derive(Debug, Clone, PartialEq, Eq)]
    struct Note(u32);

    #[derive(Debug, Clone, PartialEq, Eq)]
    struct Tick(u32);

    #[derive(Debug, Clone)]
    struct DoubleReq(u32);

    #[derive(Debug, Protocol)]
    #[protocol(name = "test.companion.proto")]
    enum CompProto {
        Note(Note),
        #[broadcast]
        Tick(Tick),
        #[request(reply = u32)]
        Double(DoubleReq),
    }

    #[derive(Debug, Protocol)]
    #[protocol(name = "test.companion.ephemeral")]
    enum EphemeralProto {
        Quit,
    }
    struct EphemeralActor;
    impl Actor for EphemeralActor {
        type Protocol = EphemeralProto;
    }
    impl EphemeralProtoHandler for EphemeralActor {
        fn handle_quit(&mut self, ctx: &mut Context<Self>) {
            ctx.quit(ExitReason::Normal);
        }
    }

    #[tokio::test]
    async fn forced_unreachable_drains_consistently_on_poll_and_drop() {
        let sys = ActorSystem::new(ActorSystemConfig::default()).unwrap();
        for poll in [true, false] {
            let (actor, mut companion) = sys.spawn_companion::<CompProto>(None).unwrap();
            let observed = Arc::new(std::sync::OnceLock::new());
            let record = Arc::clone(&observed);
            actor.attach_on_terminate(move |reason| record.set(reason.clone()).unwrap());
            companion
                .anchor
                .mailbox()
                .push_control(crate::mailbox::ControlSignal::Unreachable);
            if poll {
                assert!(matches!(
                    companion.try_next(),
                    Some(CompanionEvent::Stop(ExitReason::UserShutdown))
                ));
            }
            drop(companion);
            assert_eq!(observed.get(), Some(&ExitReason::UserShutdown));
        }
        sys.shutdown().await.unwrap();
    }

    #[tokio::test]
    async fn s44_actor_companion_async_sync_broadcast_request_monitor_and_drop_teardown() {
        let sys = ActorSystem::new(ActorSystemConfig::default()).unwrap();
        let (comp_ref, mut comp): (_, ActorCompanion<CompProto>) =
            sys.spawn_companion(Some(16)).unwrap();
        assert_eq!(comp.addr(), comp_ref.addr());
        assert_eq!(comp.actor_ref().addr(), comp_ref.addr());
        assert!(comp.try_next().is_none());

        let client = sys.async_client();

        // 1. Direct message + request + BroadcastActor subscription!
        let bc = sys
            .spawn_ready(BroadcastActor::<CompProto>::new())
            .await
            .unwrap();
        client
            .mail(BroadcastMessage::Subscribe(comp_ref.clone()))
            .send(&bc)
            .unwrap();
        tokio::time::sleep(Duration::from_millis(15)).await;

        client.mail(Note(7)).send(&comp_ref).unwrap();
        let req_fut = client
            .mail(DoubleReq(21))
            .request(&comp_ref, Duration::from_secs(2));
        client
            .mail(BroadcastMessage::Publish(Arc::new(CompProto::Tick(Tick(
                99,
            )))))
            .send(&bc)
            .unwrap();

        let mut saw_note = false;
        let mut saw_tick = false;
        let mut saw_req = false;
        for _ in 0..3 {
            match comp.next().await.expect("expected companion event") {
                CompanionEvent::Message {
                    msg,
                    sender,
                    broadcaster,
                } => match msg {
                    CompProtoBlockingMessage::Note(n) => {
                        assert_eq!(n, Note(7));
                        assert_eq!(sender, Some(client.addr()));
                        assert!(broadcaster.is_none());
                        saw_note = true;
                    }
                    CompProtoBlockingMessage::Tick(t) => {
                        assert_eq!(*t, Tick(99));
                        assert_eq!(broadcaster, Some(bc.addr()));
                        saw_tick = true;
                    }
                    CompProtoBlockingMessage::Double(r, promise) => {
                        promise.deliver(r.0 * 2);
                        saw_req = true;
                    }
                },
                other => panic!("unexpected companion event: {other:?}"),
            }
        }
        assert!(saw_note && saw_tick && saw_req);
        assert_eq!(req_fut.await.unwrap(), 42);

        // 2. Monitor an actor from companion -> receives CompanionEvent::WatchedDown!
        let eph = sys.spawn_ready(EphemeralActor).await.unwrap();
        let mid = comp.monitor(&eph);
        anon_mail(EphemeralProto::Quit).send(&eph).unwrap();
        match comp.next().await.expect("expected WatchedDown") {
            CompanionEvent::WatchedDown(down) => {
                assert_eq!(down.monitor_id, mid);
                assert_eq!(down.source, eph.addr());
                assert_eq!(down.reason, ExitReason::Normal);
            }
            other => panic!("expected WatchedDown, got {other:?}"),
        }

        // 3. `!Send` LocalSet host driving an ActorCompanion with Rc<RefCell<...>>!
        let local = tokio::task::LocalSet::new();
        let local_sum = local
            .run_until(async {
                let (lref, mut lcomp) = sys.spawn_companion::<CompProto>(Some(8)).unwrap();
                let not_send_acc = Rc::new(RefCell::new(0u32));
                let acc_clone = Rc::clone(&not_send_acc);
                let handle = tokio::task::spawn_local(async move {
                    while let Some(ev) = lcomp.next().await {
                        if let CompanionEvent::Message {
                            msg: CompProtoBlockingMessage::Note(n),
                            ..
                        } = ev
                        {
                            *acc_clone.borrow_mut() += n.0;
                            if *acc_clone.borrow() >= 30 {
                                lcomp.close(ExitReason::Normal);
                                break;
                            }
                        }
                    }
                });
                anon_mail(Note(10)).send(&lref).unwrap();
                anon_mail(Note(20)).send(&lref).unwrap();
                handle.await.unwrap();
                *not_send_acc.borrow()
            })
            .await;
        assert_eq!(local_sum, 30);

        // 4. Dropping companion with queued unconsumed request bounces ReceiverDown & notifies monitors!
        let watch_id = client.monitor(&comp_ref);
        let queued_req = client
            .mail(DoubleReq(5))
            .request(&comp_ref, Duration::from_secs(2));
        drop(comp);
        assert_eq!(queued_req.await.unwrap_err(), RequestError::ReceiverDown);
        let down = client.wait_down(watch_id).await.unwrap();
        assert_eq!(down.source, comp_ref.addr());
        assert_eq!(down.reason, ExitReason::Normal);

        // 5. Companion also gracefully stops on ActorSystem::shutdown() with Stop(UserShutdown)!
        let (comp2_ref, mut comp2) = sys.spawn_companion::<CompProto>(None).unwrap();
        let sys_sd = sys.clone();
        let sd_task = tokio::spawn(async move { sys_sd.shutdown().await });
        match comp2.next().await {
            Some(CompanionEvent::Stop(ExitReason::UserShutdown)) => {}
            other => panic!("expected Stop(UserShutdown), got {other:?}"),
        }
        assert!(comp2.next().await.is_none());
        drop(comp2_ref);
        drop(comp2);
        drop(bc);
        drop(comp_ref);
        drop(client);
        sd_task.await.unwrap().unwrap();
    }

    #[cfg(feature = "remote")]
    #[tokio::test]
    async fn s44_actor_companion_remote_publish_and_rpc() {
        use crate::config::{ConnectConfig, ListenConfig};
        use serde::{Deserialize, Serialize};

        #[derive(Debug, Clone, Serialize, Deserialize)]
        struct RemoteEcho(String);

        #[derive(Debug, Clone, Serialize, Deserialize, Protocol)]
        #[protocol(name = "test.companion.remote_echo", remote)]
        enum RemoteCompProto {
            #[request(reply = String)]
            Echo(RemoteEcho),
        }

        let server = ActorSystem::new(ActorSystemConfig::default()).unwrap();
        let listen = server
            .open(ListenConfig::tcp("127.0.0.1:0".parse().unwrap()))
            .await
            .unwrap();
        let (comp_ref, mut comp) = server.spawn_companion::<RemoteCompProto>(Some(8)).unwrap();
        server
            .publish_named("remote_companion", comp_ref, listen)
            .await
            .unwrap();

        let client_sys = ActorSystem::new(ActorSystemConfig::default()).unwrap();
        let peer = client_sys
            .connect(ConnectConfig::tcp(listen.addr))
            .await
            .unwrap();
        let remote: crate::ActorRef<RemoteCompProto> = client_sys
            .remote_lookup(peer, "remote_companion")
            .await
            .unwrap();

        let ac = client_sys.async_client();
        let fut = ac
            .mail(RemoteEcho("hello-companion".into()))
            .request(&remote, Duration::from_secs(3));

        match comp.next().await.unwrap() {
            CompanionEvent::Message {
                msg: RemoteCompProtoBlockingMessage::Echo(req, promise),
                ..
            } => promise.deliver(format!("reply:{}", req.0)),
            other => panic!("unexpected event: {other:?}"),
        }
        assert_eq!(fut.await.unwrap(), "reply:hello-companion");

        comp.close(ExitReason::Normal);
        drop(remote);
        drop(ac);
        client_sys.shutdown().await.unwrap();
        server.shutdown().await.unwrap();
    }

    #[tokio::test]
    async fn m2_companion_validates_protocol_mailbox_policy() {
        use crate::config::MailboxPolicy;
        use crate::error::ErrorCode;
        use crate::id::{CodecId, ProtocolId, ProtocolVersion};
        use crate::protocol::{Payload, Protocol, stable_protocol_id};
        use crate::request::promise::RawReplyRoute;

        #[derive(Clone, Debug)]
        enum InvalidRingProto {
            #[allow(dead_code)]
            Ping,
        }
        impl Protocol for InvalidRingProto {
            const WIRE_NAME: &'static str = "raf.test.m2.invalid_ring_companion";
            const PROTOCOL_ID: ProtocolId = stable_protocol_id(Self::WIRE_NAME);
            const PROTOCOL_VERSION: ProtocolVersion = ProtocolVersion::V1;
            const CODEC_ID: CodecId = CodecId::WINCODE_SERDE;
            const MAILBOX_POLICY: MailboxPolicy = MailboxPolicy::BoundedRing(0);
            type BlockingMessage = Self;
            fn into_blocking_message(
                payload: Payload<Self>,
                _reply_route: Option<RawReplyRoute>,
            ) -> Self {
                match payload {
                    Payload::Owned(v) => v,
                    Payload::Shared(a) => (*a).clone(),
                }
            }
        }

        let sys = ActorSystem::new(ActorSystemConfig::default()).unwrap();
        let err = ActorCompanion::<InvalidRingProto>::spawn(&sys, None)
            .expect_err("BoundedRing(0) must be rejected by ActorCompanion::spawn");
        assert_eq!(err.code, ErrorCode::InvalidArgument);
        sys.shutdown().await.unwrap();
    }

    #[tokio::test]
    async fn g17_bug03_companion_and_probe_reject_injected_responses_without_livelock() {
        use std::pin::pin;
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::task::{Context, Poll, Wake, Waker};

        use crate::error::RequestError;
        use crate::mailbox::{Priority, ResponseEnvelope};
        use crate::request::MessageId;

        struct FlagWaker(AtomicBool);
        impl Wake for FlagWaker {
            fn wake(self: Arc<Self>) {
                self.0.store(true, Ordering::Release);
            }
            fn wake_by_ref(self: &Arc<Self>) {
                self.0.store(true, Ordering::Release);
            }
        }

        let sys = ActorSystem::new(ActorSystemConfig::default()).unwrap();
        let (_comp_ref, mut comp) = ActorCompanion::<CompProto>::spawn(&sys, None).unwrap();
        let comp_addr = comp.addr();

        // Injecting a forged/stale ResponseErr directly via `endpoint_dir` MUST be
        // rejected because `ActorCompanion` disables response intake (`G17-BUG-03`).
        let delivered = sys.endpoint_dir().deliver_response(
            comp_addr.actor_id,
            ResponseEnvelope::new(
                MessageId::from_raw(1),
                None,
                Priority::Normal,
                Err(RequestError::Timeout),
            ),
        );
        assert!(
            !delivered,
            "ActorCompanion must reject inbound responses so response_lane stays empty"
        );

        // Verify `comp.next()` parks cleanly (`Poll::Pending`) without self-waking / livelocking.
        let woken = Arc::new(FlagWaker(AtomicBool::new(false)));
        let waker = Waker::from(Arc::clone(&woken));
        let mut cx = Context::from_waker(&waker);
        {
            let mut next_fut = pin!(comp.next());
            assert!(matches!(next_fut.as_mut().poll(&mut cx), Poll::Pending));
            assert!(
                !woken.0.load(Ordering::Acquire),
                "ActorCompanion::next must park cleanly without spinning after rejected response"
            );
        }

        // Same invariant for `Probe` (`test-util`).
        #[cfg(feature = "test-util")]
        {
            let probe = crate::test_util::Probe::<CompProto>::spawn(&sys).unwrap();
            let probe_delivered = sys.endpoint_dir().deliver_response(
                probe.addr().actor_id,
                ResponseEnvelope::new(
                    MessageId::from_raw(2),
                    None,
                    Priority::Normal,
                    Err(RequestError::Timeout),
                ),
            );
            assert!(
                !probe_delivered,
                "Probe must reject inbound responses so response_lane cannot livelock"
            );
            drop(probe);
        }

        comp.close(ExitReason::Normal);
        sys.shutdown().await.unwrap();
    }
}
