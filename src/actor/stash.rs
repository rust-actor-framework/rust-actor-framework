//! Bounded explicit message stash [`Stash<P>`] for stateful / FSM event-based
//! actors (counterpart to CAF `skip` & `mail_cache`).
//!
//! Preserves original `sender`, `broadcaster`, `priority`, zero-copy
//! `#[broadcast]` `Arc<P>` payloads, and live [`ResponsePromise<R>`] reply routes.
//!
//! # Drop & Exit Invariants
//!
//! - If a [`Stash<P>`] is dropped while its owning actor is closing or exiting
//!   (e.g. during `on_exit`, `ctx.quit`, `Kill`, `UserShutdown`, `Unreachable`,
//!   or panic unwind into exit step 6), every stashed request bounces back to
//!   its requester with [`crate::RequestError::ReceiverDown`].
//! - If a temporary/local [`Stash<P>`] is dropped while the owning actor remains
//!   alive, standard [`ResponsePromise`] drop semantics apply, notifying any
//!   stashed requester with [`crate::RequestError::BrokenPromise`].

use std::collections::VecDeque;
use std::fmt;

use crate::actor::{Actor, Context};
use crate::constants::DEFAULT_STASH_CAPACITY;
use crate::mailbox::{Envelope, MessageOrigin};
use crate::protocol::{OneWayMessage, Payload, Protocol, RequestMessage};
use crate::request::MessageId;
use crate::request::promise::{RawReplyRoute, ResponsePromise};
use crate::runtime::control_block::LocalWeakHeader;

/// Error returned when a [`Stash`] cannot accept another message (either because
/// it has reached its configured `max_capacity`, or because
/// [`Stash::push_current_broadcast`] was called outside a `#[broadcast]` handler).
///
/// The original payload (and live [`ResponsePromise`] for requests) is returned
/// inside `self.0` so the caller never loses ownership or accidentally triggers
/// `BrokenPromise`.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct StashFullError<T>(pub T);

impl<T> StashFullError<T> {
    /// Extracts the rejected payload from this error.
    #[inline]
    pub fn into_inner(self) -> T {
        self.0
    }
}

impl<T> fmt::Display for StashFullError<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("actor message stash is full or unavailable for this message")
    }
}

impl<T: fmt::Debug> std::error::Error for StashFullError<T> {}

/// Bounded explicit message stash for stateful / FSM event-based actors.
///
/// Re-queued messages (`unstash_one` / `unstash_all`) are delivered ahead of
/// newly arriving external messages of the same priority while still respecting
/// `Control` (`Kill`/`Quit`/`LinkedExit`/`NodeDown`), `Response`, and
/// `Priority::High` preemption.
///
/// Constructed with [`Stash::new`] or [`Stash::default`] (default capacity:
/// [`DEFAULT_STASH_CAPACITY`] = `1,024`).
///
/// # Example
///
/// ```rust
/// # #[cfg(feature = "macros")]
/// # fn main() {
/// use std::time::Duration;
/// use raf::actor::Stash;
/// use raf::prelude::*;
///
/// #[derive(Clone, Debug)]
/// struct Query;
///
/// #[derive(Protocol, Clone, Debug)]
/// #[protocol(name = "doc.stash.fsm")]
/// enum FsmProto {
///     Ready(u32),
///     #[request(reply = u32, deferred)]
///     Query(Query),
/// }
///
/// struct Fsm {
///     value: Option<u32>,
///     stash: Stash<FsmProto>,
/// }
/// impl Actor for Fsm { type Protocol = FsmProto; }
/// impl FsmProtoHandler for Fsm {
///     fn handle_ready(&mut self, ctx: &mut Context<Self>, v: u32) {
///         self.value = Some(v);
///         self.stash.unstash_all(ctx);
///     }
///     fn handle_query(&mut self, ctx: &mut Context<Self>, req: Query, promise: ResponsePromise<u32>) {
///         if let Some(v) = self.value {
///             promise.deliver(v);
///         } else {
///             self.stash.push_request(ctx, req, promise).unwrap();
///         }
///     }
/// }
///
/// let sys = ActorSystem::new(ActorSystemConfig::default()).unwrap();
/// sys.block_on(async {
///     let fsm = sys.spawn_ready(Fsm { value: None, stash: Stash::new(16) }).await.unwrap();
///     let client = sys.async_client();
///     let req = client.mail(Query).request(&fsm, Duration::from_secs(5));
///     client.mail(FsmProto::Ready(99)).send(&fsm).unwrap();
///     assert_eq!(req.await.unwrap(), 99);
/// });
/// sys.shutdown_blocking().unwrap();
/// # }
/// # #[cfg(not(feature = "macros"))]
/// # fn main() {}
/// ```
pub struct Stash<P: Protocol> {
    queue: VecDeque<Envelope<P>>,
    max_capacity: usize,
    owner: Option<LocalWeakHeader>,
}

impl<P: Protocol> Stash<P> {
    /// Creates an empty bounded stash capable of holding up to `max_capacity`
    /// envelopes.
    #[inline]
    pub fn new(max_capacity: usize) -> Self {
        Self {
            queue: VecDeque::new(),
            max_capacity,
            owner: None,
        }
    }

    /// Returns the number of currently stashed messages.
    #[inline]
    pub fn len(&self) -> usize {
        self.queue.len()
    }

    /// Returns `true` if the stash currently holds no messages.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.queue.is_empty()
    }

    /// Returns the maximum configured capacity of this stash.
    #[inline]
    pub const fn capacity(&self) -> usize {
        self.max_capacity
    }

    #[inline]
    fn bind_owner<A: Actor<Protocol = P>>(&mut self, ctx: &Context<A>) {
        if self.owner.is_none() {
            self.owner = ctx.self_header_weak();
        }
    }

    /// Stashes a one-way message alongside the current `ctx.sender()`,
    /// `ctx.broadcaster()`, and message priority.
    ///
    /// Returns `Err(StashFullError(msg))` without dropping `msg` if the stash
    /// has already reached [`Self::capacity`].
    pub fn push<A, M>(&mut self, ctx: &Context<A>, msg: M) -> Result<(), StashFullError<M>>
    where
        A: Actor<Protocol = P>,
        M: OneWayMessage<P>,
    {
        if self.queue.len() >= self.max_capacity {
            return Err(StashFullError(msg));
        }
        self.bind_owner(ctx);
        let origin = match ctx.broadcaster() {
            Some(broadcaster) => MessageOrigin::Multicast { broadcaster },
            None => MessageOrigin::Direct,
        };
        self.queue.push_back(Envelope::one_way(
            ctx.sender(),
            ctx.current_priority(),
            origin,
            Payload::Owned(msg.into_protocol()),
        ));
        Ok(())
    }

    /// Zero-copy stashes the currently executing `#[broadcast]` message,
    /// reusing its shared `Arc<P>` payload and preserving `sender`,
    /// `broadcaster`, and priority.
    ///
    /// Returns `Err(StashFullError(()))` if the stash is full or if called
    /// outside a shared `#[broadcast]` handler.
    pub fn push_current_broadcast<A>(&mut self, ctx: &Context<A>) -> Result<(), StashFullError<()>>
    where
        A: Actor<Protocol = P>,
    {
        if self.queue.len() >= self.max_capacity {
            return Err(StashFullError(()));
        }
        let Some(shared_arc) = ctx.current_broadcast_arc() else {
            return Err(StashFullError(()));
        };
        self.bind_owner(ctx);
        let origin = match ctx.broadcaster() {
            Some(broadcaster) => MessageOrigin::Multicast { broadcaster },
            None => MessageOrigin::Direct,
        };
        self.queue.push_back(Envelope::one_way(
            ctx.sender(),
            ctx.current_priority(),
            origin,
            Payload::Shared(shared_arc),
        ));
        Ok(())
    }

    /// Stashes a deferred request alongside its live [`ResponsePromise`],
    /// preserving original `sender`, `MessageId`, and priority.
    ///
    /// If the stash is full, returns `Err(StashFullError((req, promise)))`
    /// with the live `promise` completely intact.
    #[allow(clippy::type_complexity)]
    pub fn push_request<A, M>(
        &mut self,
        ctx: &Context<A>,
        req: M,
        promise: ResponsePromise<M::Reply>,
    ) -> Result<(), StashFullError<(M, ResponsePromise<M::Reply>)>>
    where
        A: Actor<Protocol = P>,
        M: RequestMessage<P>,
    {
        if self.queue.len() >= self.max_capacity {
            return Err(StashFullError((req, promise)));
        }
        self.bind_owner(ctx);
        let (route, message_id, sender, priority) = match promise.into_raw_route() {
            Some(raw) => {
                let mid = raw.message_id();
                let sender = raw.original_sender().or_else(|| ctx.sender());
                let priority = raw.priority_opt().unwrap_or_else(|| ctx.current_priority());
                (raw, mid, sender, priority)
            }
            None => (
                RawReplyRoute::empty(),
                MessageId::NONE,
                ctx.sender(),
                ctx.current_priority(),
            ),
        };
        self.queue.push_back(Envelope::request(
            sender,
            route,
            message_id,
            priority,
            req.into_protocol(),
        ));
        Ok(())
    }

    /// Re-queues the oldest stashed message at the front of `ctx`'s actor
    /// mailbox (ahead of newly arriving messages of the same priority).
    ///
    /// Returns `true` if a message was unstashed, or `false` if empty.
    #[inline]
    pub fn unstash_one<A: Actor<Protocol = P>>(&mut self, ctx: &Context<A>) -> bool {
        let Some(env) = self.queue.pop_front() else {
            return false;
        };
        ctx.push_unstashed_one(env);
        true
    }

    /// Re-queues all stashed messages in strict FIFO order ahead of newly
    /// arriving external messages of the same priority.
    ///
    /// Returns the number of messages re-queued.
    #[inline]
    pub fn unstash_all<A: Actor<Protocol = P>>(&mut self, ctx: &Context<A>) -> usize {
        let count = self.queue.len();
        if count == 0 {
            return 0;
        }
        ctx.push_unstashed_drain(self.queue.drain(..));
        count
    }

    /// Discards all currently stashed messages.
    ///
    /// If the owning actor is already closing/exiting, stashed requests bounce
    /// with [`crate::RequestError::ReceiverDown`]; while the owning actor is
    /// alive, stashed requests fail with [`crate::RequestError::BrokenPromise`].
    pub fn clear(&mut self) {
        if self.queue.is_empty() {
            return;
        }
        if let Some(owner) = &self.owner
            && owner.is_closed()
        {
            let addr = owner.addr();
            while let Some(env) = self.queue.pop_front() {
                env.discard_on_close(addr);
            }
        } else {
            while let Some(mut env) = self.queue.pop_front() {
                if let Some(route) = env.take_reply_route() {
                    route.fail_request(crate::error::RequestError::BrokenPromise);
                }
            }
        }
    }
}

impl<P: Protocol> Default for Stash<P> {
    #[inline]
    fn default() -> Self {
        Self::new(DEFAULT_STASH_CAPACITY)
    }
}

impl<P: Protocol> fmt::Debug for Stash<P> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Stash")
            .field("len", &self.queue.len())
            .field("max_capacity", &self.max_capacity)
            .finish()
    }
}

impl<P: Protocol> Drop for Stash<P> {
    fn drop(&mut self) {
        self.clear();
    }
}

#[cfg(all(test, feature = "macros"))]
mod tests {
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};
    use std::time::{Duration, Instant};

    use super::{Stash, StashFullError};
    use crate::actor::{Actor, Context};
    use crate::config::{ActorSystemConfig, MailboxPolicy};
    use crate::error::{ExitReason, RequestError};
    use crate::id::ActorAddr;
    use crate::multicast::{BroadcastActor, BroadcastMessage};
    use crate::request::{ResponsePromise, anon_mail};
    use crate::runtime::ActorSystem;
    use raf_macros::Protocol;

    #[derive(Debug, Clone, PartialEq, Eq)]
    struct OneWayItem(u32);

    #[derive(Debug, Clone, PartialEq, Eq)]
    struct BroadcastTick {
        seq: u32,
        tag: String,
    }

    #[derive(Debug, Clone)]
    struct SyncQueryReq(u32);

    #[derive(Debug, Clone)]
    struct DeferredQueryReq(u32);

    #[derive(Debug, Clone)]
    struct Authenticate {
        unstash_mode: u8, // 0 = unstash_all, 1 = unstash_one
    }

    #[derive(Debug, Clone)]
    struct DropTempStashReq(u32);

    #[derive(Debug, Clone)]
    struct CrashNow;

    #[derive(Debug, Clone)]
    struct QuitNow;

    #[derive(Debug, Protocol)]
    #[protocol(name = "test.stash.fsm")]
    enum FsmProto {
        OneWay(OneWayItem),
        #[broadcast]
        Tick(BroadcastTick),
        #[request(reply = (u32, Option<ActorAddr>))]
        Query(SyncQueryReq),
        #[request(reply = u32, deferred)]
        DeferredQuery(DeferredQueryReq),
        #[request(reply = u32, deferred)]
        DropTempStash(DropTempStashReq),
        Auth(Authenticate),
        Crash(CrashNow),
        Quit(QuitNow),
    }

    struct FsmActor {
        authed: bool,
        stash: Stash<FsmProto>,
        events: Arc<Mutex<Vec<String>>>,
        broadcast_ptrs: Arc<Mutex<Vec<usize>>>,
    }

    impl Actor for FsmActor {
        type Protocol = FsmProto;
    }

    impl FsmProtoHandler for FsmActor {
        fn handle_one_way(&mut self, ctx: &mut Context<Self>, msg: OneWayItem) {
            if !self.authed {
                if self.stash.push(ctx, msg.clone()).is_err() {
                    self.events
                        .lock()
                        .unwrap()
                        .push(format!("stash_full:{}", msg.0));
                }
                return;
            }
            self.events
                .lock()
                .unwrap()
                .push(format!("one_way:{}:{:?}", msg.0, ctx.sender()));
        }

        fn handle_tick(&mut self, ctx: &mut Context<Self>, msg: &BroadcastTick) {
            if !self.authed {
                let ptr = msg as *const BroadcastTick as usize;
                self.broadcast_ptrs.lock().unwrap().push(ptr);
                self.stash
                    .push_current_broadcast(ctx)
                    .expect("inside broadcast handler, push_current_broadcast succeeds");
                return;
            }
            let ptr = msg as *const BroadcastTick as usize;
            self.broadcast_ptrs.lock().unwrap().push(ptr);
            self.events.lock().unwrap().push(format!(
                "tick:{}:{}:bc={}",
                msg.seq,
                msg.tag,
                ctx.broadcaster().is_some()
            ));
        }

        fn handle_query(
            &mut self,
            ctx: &mut Context<Self>,
            msg: SyncQueryReq,
        ) -> (u32, Option<ActorAddr>) {
            (msg.0 * 10, ctx.sender())
        }

        fn handle_deferred_query(
            &mut self,
            ctx: &mut Context<Self>,
            msg: DeferredQueryReq,
            promise: ResponsePromise<u32>,
        ) {
            if !self.authed {
                if let Err(StashFullError((_req, p))) = self.stash.push_request(ctx, msg, promise) {
                    p.deliver(999_999);
                }
                return;
            }
            self.events.lock().unwrap().push(format!(
                "req:{}:sender_some={}",
                msg.0,
                ctx.sender().is_some()
            ));
            promise.deliver(msg.0 + 100);
        }

        fn handle_drop_temp_stash(
            &mut self,
            ctx: &mut Context<Self>,
            msg: DropTempStashReq,
            promise: ResponsePromise<u32>,
        ) {
            // Stash into a local temporary Stash and drop it while this actor stays alive!
            let mut temp = Stash::<FsmProto>::new(4);
            temp.push_request(ctx, DeferredQueryReq(msg.0), promise)
                .expect("temp stash has capacity");
            assert_eq!(temp.len(), 1);
            drop(temp);
        }

        fn handle_auth(&mut self, ctx: &mut Context<Self>, msg: Authenticate) {
            self.authed = true;
            match msg.unstash_mode {
                0 => {
                    self.stash.unstash_all(ctx);
                }
                _ => {
                    self.stash.unstash_one(ctx);
                }
            }
        }

        fn handle_crash(&mut self, _ctx: &mut Context<Self>, _msg: CrashNow) {
            panic!("injected S41 crash while stash holds pending requests");
        }

        fn handle_quit(&mut self, ctx: &mut Context<Self>, _msg: QuitNow) {
            ctx.quit(ExitReason::Normal);
        }
    }

    #[tokio::test]
    async fn s41_stash_preserves_fifo_broadcast_zero_copy_sender_priority_and_capacity() {
        // Test across BOTH default StrictFifo AND BoundedRing (run_sync_batch stack prefetch!)
        for policy in [MailboxPolicy::StrictFifo, MailboxPolicy::BoundedRing(64)] {
            let sys = ActorSystem::new(ActorSystemConfig::default()).unwrap();
            let events = Arc::new(Mutex::new(Vec::new()));
            let broadcast_ptrs = Arc::new(Mutex::new(Vec::new()));
            let fsm = sys
                .spawner()
                .mailbox_capacity(64)
                .mailbox_policy(policy)
                .spawn_ready(FsmActor {
                    authed: false,
                    stash: Stash::new(5),
                    events: Arc::clone(&events),
                    broadcast_ptrs: Arc::clone(&broadcast_ptrs),
                })
                .await
                .unwrap();

            let bc = sys
                .spawn_ready(BroadcastActor::<FsmProto>::new())
                .await
                .unwrap();
            let client = sys.async_client();
            client
                .mail(BroadcastMessage::Subscribe(fsm.clone()))
                .send(&bc)
                .unwrap();

            // Wait for subscription to register before publishing.
            tokio::time::sleep(Duration::from_millis(15)).await;

            // Enqueue: OneWay(1), DeferredQuery(2), BroadcastTick(3), OneWay(4, urgent), DeferredQuery(5)
            // -> 5 items fill Stash::new(5), 6th item triggers StashFullError!
            client.mail(OneWayItem(1)).send(&fsm).unwrap();
            let req2 = client
                .mail(DeferredQueryReq(2))
                .request(&fsm, Duration::from_secs(2));
            client
                .mail(BroadcastMessage::Publish(Arc::new(FsmProto::Tick(
                    BroadcastTick {
                        seq: 3,
                        tag: "alpha".into(),
                    },
                ))))
                .send(&bc)
                .unwrap();
            // Small wait so broadcast arrives in order before urgent item 4 & req 5.
            let deadline = Instant::now() + Duration::from_secs(2);
            while broadcast_ptrs.lock().unwrap().is_empty() && Instant::now() < deadline {
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
            client.mail(OneWayItem(4)).urgent().send(&fsm).unwrap();
            let req5 = client
                .mail(DeferredQueryReq(5))
                .request(&fsm, Duration::from_secs(2));

            // 6th item overflows capacity=5 -> handler records "stash_full:6".
            // Wait briefly for req5 to be stashed first.
            tokio::time::sleep(Duration::from_millis(15)).await;
            client.mail(OneWayItem(6)).send(&fsm).unwrap();
            let req_overflow = client
                .mail(DeferredQueryReq(7))
                .request(&fsm, Duration::from_secs(2));
            assert_eq!(
                req_overflow.await.unwrap(),
                999_999,
                "StashFullError must return intact ResponsePromise"
            );

            // Now authenticate (unstash_all) and immediately send OneWay(99) AFTER Auth!
            // Unstashed items (1, 2, 3, 4, 5) MUST run BEFORE newly arriving OneWay(99),
            // and urgent OneWay(4) must preempt Normal unstashed items (1, 2, 3, 5)!
            client
                .mail(Authenticate { unstash_mode: 0 })
                .send(&fsm)
                .unwrap();
            client.mail(OneWayItem(99)).send(&fsm).unwrap();

            assert_eq!(req2.await.unwrap(), 102);
            assert_eq!(req5.await.unwrap(), 105);

            let deadline = Instant::now() + Duration::from_secs(2);
            while events.lock().unwrap().len() < 7 && Instant::now() < deadline {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }

            let evs = events.lock().unwrap().clone();
            assert_eq!(evs[0], "stash_full:6");
            // Urgent OneWay(4) is unstashed into `unstashed_front.high` -> runs FIRST!
            assert!(
                evs[1].starts_with("one_way:4:Some("),
                "urgent unstashed item must preempt normal unstashed items; got {evs:?}"
            );
            // Normal unstashed items run in strict FIFO order (1, 2, 3, 5) BEFORE OneWay(99)!
            assert!(evs[2].starts_with("one_way:1:Some("), "got {evs:?}");
            assert_eq!(evs[3], "req:2:sender_some=true", "got {evs:?}");
            assert_eq!(evs[4], "tick:3:alpha:bc=true", "got {evs:?}");
            assert_eq!(evs[5], "req:5:sender_some=true", "got {evs:?}");
            assert!(
                evs[6].starts_with("one_way:99:Some("),
                "newly arriving external message must run AFTER unstashed messages; got {evs:?}"
            );

            // Verify broadcast zero-copy: both initial delivery & replayed delivery saw the
            // EXACT same heap address for `BroadcastTick` inside `Arc<FsmProto>`!
            let ptrs = broadcast_ptrs.lock().unwrap().clone();
            assert_eq!(ptrs.len(), 2);
            assert_eq!(
                ptrs[0], ptrs[1],
                "push_current_broadcast must zero-copy reuse Arc<P>"
            );

            drop(bc);
            drop(fsm);
            sys.shutdown().await.unwrap();
        }
    }

    #[tokio::test]
    async fn s41_stash_drop_bounces_receiver_down_on_crash_or_quit_and_broken_promise_while_live() {
        let sys = ActorSystem::new(ActorSystemConfig::default()).unwrap();
        let client = sys.async_client();

        // 1. Live actor drops a temporary local Stash -> requester receives BrokenPromise (NOT ReceiverDown)!
        let live_actor = sys
            .spawn_ready(FsmActor {
                authed: true,
                stash: Stash::new(8),
                events: Arc::new(Mutex::new(Vec::new())),
                broadcast_ptrs: Arc::new(Mutex::new(Vec::new())),
            })
            .await
            .unwrap();
        let err = client
            .mail(DropTempStashReq(42))
            .request(&live_actor, Duration::from_secs(2))
            .await
            .unwrap_err();
        assert_eq!(
            err,
            RequestError::BrokenPromise,
            "dropping a temporary Stash while the actor stays alive must yield BrokenPromise"
        );
        // Verify live_actor is indeed still alive and serving requests!
        let (val, sender) = client
            .mail(SyncQueryReq(7))
            .request(&live_actor, Duration::from_secs(2))
            .await
            .unwrap();
        assert_eq!(val, 70);
        assert_eq!(sender, Some(client.addr()));

        // 2. Actor panics while holding stashed requests -> Stash::drop bounces ReceiverDown!
        let crash_actor = sys
            .spawn_ready(FsmActor {
                authed: false,
                stash: Stash::new(8),
                events: Arc::new(Mutex::new(Vec::new())),
                broadcast_ptrs: Arc::new(Mutex::new(Vec::new())),
            })
            .await
            .unwrap();
        let r1 = client
            .mail(DeferredQueryReq(11))
            .request(&crash_actor, Duration::from_secs(2));
        let r2 = client
            .mail(DeferredQueryReq(12))
            .request(&crash_actor, Duration::from_secs(2));
        tokio::time::sleep(Duration::from_millis(15)).await;
        anon_mail(CrashNow).send(&crash_actor).unwrap();
        assert_eq!(r1.await.unwrap_err(), RequestError::ReceiverDown);
        assert_eq!(r2.await.unwrap_err(), RequestError::ReceiverDown);

        // 3. Actor calls ctx.quit() after unstash_all() -> unstashed_front bounces ReceiverDown!
        let quit_actor = sys
            .spawn_ready(FsmActor {
                authed: false,
                stash: Stash::new(8),
                events: Arc::new(Mutex::new(Vec::new())),
                broadcast_ptrs: Arc::new(Mutex::new(Vec::new())),
            })
            .await
            .unwrap();
        let rq = client
            .mail(DeferredQueryReq(21))
            .request(&quit_actor, Duration::from_secs(2));
        tokio::time::sleep(Duration::from_millis(15)).await;
        anon_mail(QuitNow).send(&quit_actor).unwrap();
        assert_eq!(rq.await.unwrap_err(), RequestError::ReceiverDown);

        // 4. Push current broadcast outside a broadcast handler returns Err(StashFullError(())).
        let ctx = Context::<FsmActor>::__new_test_context();
        let mut s = Stash::<FsmProto>::default();
        assert_eq!(s.capacity(), crate::constants::DEFAULT_STASH_CAPACITY);
        assert!(s.is_empty());
        assert_eq!(s.push_current_broadcast(&ctx), Err(StashFullError(())));

        // 5. `unstash_one` replays strictly one item at a time.
        let one_events = Arc::new(Mutex::new(Vec::new()));
        let one_actor = sys
            .spawn_ready(FsmActor {
                authed: false,
                stash: Stash::new(8),
                events: Arc::clone(&one_events),
                broadcast_ptrs: Arc::new(Mutex::new(Vec::new())),
            })
            .await
            .unwrap();
        client.mail(OneWayItem(10)).send(&one_actor).unwrap();
        client.mail(OneWayItem(20)).send(&one_actor).unwrap();
        tokio::time::sleep(Duration::from_millis(15)).await;
        client
            .mail(Authenticate { unstash_mode: 1 })
            .send(&one_actor)
            .unwrap();
        let deadline = Instant::now() + Duration::from_secs(2);
        while one_events.lock().unwrap().is_empty() && Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        tokio::time::sleep(Duration::from_millis(15)).await;
        let got = one_events.lock().unwrap().clone();
        assert_eq!(got.len(), 1, "unstash_one must replay only the oldest item");
        assert!(got[0].starts_with("one_way:10:"));

        // Also test Kill preemption while unstashed_front has queued items (async actor).
        #[derive(Debug, Protocol)]
        #[protocol(name = "test.stash.kill", async)]
        enum KillStashProto {
            #[request(reply = u32, deferred)]
            Hold(DeferredQueryReq),
            UnstashAndBlock,
        }

        struct KillStashActor {
            stash: Stash<KillStashProto>,
            entered: Arc<AtomicBool>,
            release: Arc<tokio::sync::Notify>,
            replayed: Arc<AtomicUsize>,
        }
        impl Actor for KillStashActor {
            type Protocol = KillStashProto;
        }
        impl KillStashProtoHandler for KillStashActor {
            async fn handle_hold(
                &mut self,
                ctx: &mut Context<Self>,
                msg: DeferredQueryReq,
                promise: ResponsePromise<u32>,
            ) {
                if self.entered.load(Ordering::Acquire) {
                    self.replayed.fetch_add(1, Ordering::SeqCst);
                    promise.deliver(msg.0);
                } else {
                    self.stash.push_request(ctx, msg, promise).unwrap();
                }
            }
            async fn handle_unstash_and_block(&mut self, ctx: &mut Context<Self>) {
                self.entered.store(true, Ordering::Release);
                self.stash.unstash_all(ctx);
                self.release.notified().await;
            }
        }

        let kill_actor = sys
            .spawn_ready(KillStashActor {
                stash: Stash::new(8),
                entered: Arc::new(AtomicBool::new(false)),
                release: Arc::new(tokio::sync::Notify::new()),
                replayed: Arc::new(AtomicUsize::new(0)),
            })
            .await
            .unwrap();
        let kr = client
            .mail(DeferredQueryReq(77))
            .request(&kill_actor, Duration::from_secs(2));
        tokio::time::sleep(Duration::from_millis(15)).await;
        anon_mail(KillStashProto::UnstashAndBlock)
            .send(&kill_actor)
            .unwrap();
        tokio::time::sleep(Duration::from_millis(15)).await;
        kill_actor.kill();
        assert_eq!(
            kr.await.unwrap_err(),
            RequestError::ReceiverDown,
            "Kill while unstashed_front holds a request must bounce ReceiverDown"
        );

        drop(live_actor);
        drop(crash_actor);
        drop(quit_actor);
        drop(one_actor);
        drop(kill_actor);
        sys.shutdown().await.unwrap();
    }
}
