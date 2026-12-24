#![forbid(unsafe_code)]
#![cfg(feature = "macros")]

use std::collections::VecDeque;
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context as TaskContext, Poll};
use std::time::Duration;

use futures_core::Stream;
use raf::actor::{
    CompanionEvent, Down, Exit, IdleRefMode, IdleRepeat, NodeDown, Stash, StreamSubscription,
};
use raf::prelude::*;
use raf::runtime::TaskFailed;
use tokio::sync::Notify;

// ---------------------------------------------------------------------------
// Safe drop tracker & poll-counting future helpers (zero unsafe)
// ---------------------------------------------------------------------------

struct DropFlag(Arc<AtomicBool>);

impl Drop for DropFlag {
    fn drop(&mut self) {
        self.0.store(true, Ordering::SeqCst);
    }
}

struct SafeCountingFuture<F> {
    inner: Pin<Box<F>>,
    polls: Arc<AtomicUsize>,
    on_first_poll: Option<Box<dyn FnOnce() + Send>>,
}

impl<F: Future> SafeCountingFuture<F> {
    fn new(fut: F, polls: Arc<AtomicUsize>) -> Self {
        Self {
            inner: Box::pin(fut),
            polls,
            on_first_poll: None,
        }
    }

    fn with_first_poll_hook(
        fut: F,
        polls: Arc<AtomicUsize>,
        hook: impl FnOnce() + Send + 'static,
    ) -> Self {
        Self {
            inner: Box::pin(fut),
            polls,
            on_first_poll: Some(Box::new(hook)),
        }
    }
}

impl<F: Future> Future for SafeCountingFuture<F> {
    type Output = F::Output;

    fn poll(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<Self::Output> {
        self.polls.fetch_add(1, Ordering::SeqCst);
        let res = self.inner.as_mut().poll(cx);
        if res.is_pending()
            && let Some(hook) = self.on_first_poll.take()
        {
            hook();
        }
        res
    }
}

// ---------------------------------------------------------------------------
// ACT-B1: pipe_to_self & pipe_to_self_urgent backpressure on full bounded mailbox
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
struct PipeResult {
    tag: &'static str,
    outcome: Result<u32, TaskFailed>,
}

#[derive(Protocol, Clone, Debug)]
#[protocol(name = "audit.b1.pipe_full")]
enum PipeFullProto {
    #[variant(async)]
    HoldWhileFull {
        entered: Arc<Notify>,
        pipes_launched: Arc<Notify>,
        release: Arc<Notify>,
        all_done: Arc<Notify>,
    },
    Filler,
    Piped(PipeResult),
}

type PipeLog = Arc<Mutex<Vec<(&'static str, Result<u32, TaskFailed>)>>>;

struct PipeFullActor {
    received: PipeLog,
    all_done: Option<Arc<Notify>>,
}

impl Actor for PipeFullActor {
    type Protocol = PipeFullProto;
}

impl PipeFullProtoHandler for PipeFullActor {
    async fn handle_hold_while_full(
        &mut self,
        ctx: &mut Context<Self>,
        entered: Arc<Notify>,
        pipes_launched: Arc<Notify>,
        release: Arc<Notify>,
        all_done: Arc<Notify>,
    ) {
        self.all_done = Some(all_done);
        // Step 1: Let test fill the 1-slot bounded mailbox while we stay in this handler.
        let gate_n = Arc::new(Notify::new());
        let gate_u = Arc::new(Notify::new());
        entered.notify_one();
        pipes_launched.notified().await;

        // Step 2: Mailbox is now 100% full (Filler occupies the sole slot).
        // Launch normal, urgent, and aborted pipe_to_self tasks and wait until
        // the normal & urgent futures finish computing while the mailbox is still full.
        let done_n = Arc::new(Notify::new());
        let done_n_tx = Arc::clone(&done_n);
        let gate_n_rx = Arc::clone(&gate_n);
        let _h1 = ctx.pipe_to_self(
            async move {
                gate_n_rx.notified().await;
                done_n_tx.notify_one();
                101u32
            },
            |outcome| {
                PipeFullProto::Piped(PipeResult {
                    tag: "normal",
                    outcome,
                })
            },
        );

        let done_u = Arc::new(Notify::new());
        let done_u_tx = Arc::clone(&done_u);
        let gate_u_rx = Arc::clone(&gate_u);
        let _h2 = ctx.pipe_to_self_urgent(
            async move {
                gate_u_rx.notified().await;
                done_u_tx.notify_one();
                202u32
            },
            |outcome| {
                PipeFullProto::Piped(PipeResult {
                    tag: "urgent",
                    outcome,
                })
            },
        );

        let h3 = ctx.pipe_to_self(std::future::pending::<u32>(), |outcome| {
            PipeFullProto::Piped(PipeResult {
                tag: "aborted",
                outcome,
            })
        });
        // Abort while the 1-slot mailbox is full.
        h3.abort();
        // Release normal and urgent futures and wait for them to complete while mailbox is STILL full.
        let wn = done_n.notified();
        let wu = done_u.notified();
        gate_n.notify_one();
        gate_u.notify_one();
        wn.await;
        wu.await;

        // Yield once so both tasks enter `send_envelope_async` and hit `MailboxFull`.
        tokio::task::yield_now().await;

        // Wait for caller release (caller verifies mailbox is STILL full), then exit handler.
        release.notified().await;
    }

    fn handle_filler(&mut self, _ctx: &mut Context<Self>) {}

    fn handle_piped(&mut self, _ctx: &mut Context<Self>, res: PipeResult) {
        let mut guard = self.received.lock().unwrap();
        guard.push((res.tag, res.outcome));
        if guard.len() == 3
            && let Some(done) = self.all_done.take()
        {
            done.notify_one();
        }
    }
}

#[test]
fn act_b1_pipe_to_self_delivers_all_results_and_abort_on_full_bounded_mailbox() {
    let sys = ActorSystem::new(ActorSystemConfig {
        worker_threads: Some(2),
        ..Default::default()
    })
    .unwrap();

    sys.block_on(async {
        let received = Arc::new(Mutex::new(Vec::new()));
        let actor = sys
            .spawn_ready_with_options(
                PipeFullActor {
                    received: Arc::clone(&received),
                    all_done: None,
                },
                SpawnOptions::default().with_mailbox_capacity(1),
            )
            .await
            .unwrap();
        let client = sys.async_client();

        let entered = Arc::new(Notify::new());
        let pipes_launched = Arc::new(Notify::new());
        let release = Arc::new(Notify::new());
        let all_done = Arc::new(Notify::new());

        let wait_entered = entered.notified();
        let wait_all = all_done.notified();

        client
            .mail(PipeFullProto::HoldWhileFull {
                entered: Arc::clone(&entered),
                pipes_launched: Arc::clone(&pipes_launched),
                release: Arc::clone(&release),
                all_done: Arc::clone(&all_done),
            })
            .send(&actor)
            .unwrap();
        wait_entered.await;

        // Fill the single bounded mailbox slot and confirm it is full.
        client.mail(PipeFullProto::Filler).send(&actor).unwrap();
        assert_eq!(
            client.mail(PipeFullProto::Filler).send(&actor),
            Err(SendError::MailboxFull)
        );

        // Let the actor launch & complete its 3 piped tasks while mailbox stays full.
        pipes_launched.notify_one();
        // Release the actor to drain Filler and accept the 3 backpressured pipe deliveries.
        release.notify_one();

        tokio::time::timeout(Duration::from_secs(5), wait_all)
            .await
            .expect("all 3 piped results must be delivered despite full bounded mailbox");

        let mut got = received.lock().unwrap().clone();
        got.sort_by_key(|(tag, _)| *tag);
        assert_eq!(
            got,
            vec![
                ("aborted", Err(TaskFailed::Cancelled)),
                ("normal", Ok(101)),
                ("urgent", Ok(202)),
            ]
        );
    });

    sys.shutdown_blocking().unwrap();
}

// ---------------------------------------------------------------------------
// ACT-B2 / ACT-P2: poll_with_3way_dispatch zero spurious double-polls
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
struct EchoReq(u64);

#[derive(Protocol, Clone, Debug)]
#[protocol(name = "audit.b2.worker")]
enum EchoWorkerProto {
    #[request(reply = u64)]
    Echo(EchoReq),
}

struct EchoWorker;
impl Actor for EchoWorker {
    type Protocol = EchoWorkerProto;
}
impl EchoWorkerProtoHandler for EchoWorker {
    fn handle_echo(&mut self, _ctx: &mut Context<Self>, req: EchoReq) -> u64 {
        req.0 + 1
    }
}

#[derive(Clone, Debug)]
struct Seq3Req(u64);

#[derive(Clone, Debug)]
struct ControlDuringAwaitReq {
    release: Arc<Notify>,
    entered: Arc<Notify>,
}

#[derive(Clone, Debug)]
struct NodeDownCountReq;

#[derive(Protocol, Clone, Debug)]
#[protocol(name = "audit.b2.coord")]
enum B2CoordProto {
    #[request(reply = u64, async)]
    Seq3(Seq3Req),
    #[request(reply = usize, async)]
    ControlDuringAwait(ControlDuringAwaitReq),
    #[request(reply = usize)]
    NodeDownCount(NodeDownCountReq),
}

struct B2CoordActor {
    worker: ActorRef<EchoWorkerProto>,
    polls: Arc<AtomicUsize>,
    node_downs: usize,
}

impl Actor for B2CoordActor {
    type Protocol = B2CoordProto;

    fn on_node_down(&mut self, _ctx: &mut Context<Self>, _nd: NodeDown) {
        self.node_downs += 1;
    }
}

impl B2CoordProtoHandler for B2CoordActor {
    async fn handle_seq3(&mut self, ctx: &mut Context<Self>, req: Seq3Req) -> u64 {
        let t = Duration::from_secs(5);
        let a = SafeCountingFuture::new(
            ctx.mail(EchoReq(req.0)).request(&self.worker, t),
            Arc::clone(&self.polls),
        )
        .await
        .unwrap();
        let b = SafeCountingFuture::new(
            ctx.mail(EchoReq(a)).request(&self.worker, t),
            Arc::clone(&self.polls),
        )
        .await
        .unwrap();
        SafeCountingFuture::new(
            ctx.mail(EchoReq(b)).request(&self.worker, t),
            Arc::clone(&self.polls),
        )
        .await
        .unwrap()
    }

    async fn handle_control_during_await(
        &mut self,
        ctx: &mut Context<Self>,
        req: ControlDuringAwaitReq,
    ) -> usize {
        // Trigger a synchronous `ControlSignal::NodeDown` onto our own mailbox
        // while `SafeCountingFuture` returns `Poll::Pending` on its very first poll.
        let sys = ctx.system();
        let fake_remote = NodeId::new(0xBAD_F00D_1234_5678);
        let self_ref = ctx.self_ref();
        let _ = (&sys, &self_ref);
        let entered = Arc::clone(&req.entered);
        let release = Arc::clone(&req.release);
        let polls = Arc::clone(&self.polls);
        let ctx_ptr_nm = ctx.monitor_node(fake_remote);
        let _ = ctx_ptr_nm;
        // Wait until `release` fires; `monitor_node` already enqueued a `ControlSignal::NodeDown`
        // before this `.await`, and we also trigger a second `NodeDown` from inside the
        // first poll via an external notify handoff.
        SafeCountingFuture::with_first_poll_hook(
            async move {
                release.notified().await;
            },
            Arc::clone(&polls),
            move || {
                entered.notify_one();
            },
        )
        .await;
        // `on_node_down` MUST NOT have run re-entrantly during the `.await`.
        assert_eq!(self.node_downs, 0);
        polls.load(Ordering::SeqCst)
    }

    fn handle_node_down_count(
        &mut self,
        _ctx: &mut Context<Self>,
        _req: NodeDownCountReq,
    ) -> usize {
        self.node_downs
    }
}

#[test]
fn act_b2_poll_with_3way_dispatch_eliminates_spurious_double_polls() {
    let sys = ActorSystem::new(ActorSystemConfig {
        worker_threads: Some(2),
        ..Default::default()
    })
    .unwrap();

    sys.block_on(async {
        let worker = sys.spawn_ready(EchoWorker).await.unwrap();
        let polls = Arc::new(AtomicUsize::new(0));
        let coord = sys
            .spawn_ready(B2CoordActor {
                worker,
                polls: Arc::clone(&polls),
                node_downs: 0,
            })
            .await
            .unwrap();
        let client = sys.async_client();
        let t = Duration::from_secs(5);

        // 1. Sequential 3-RPC handler must perform at most 6 polls (exact minimum: 2 per RPC;
        //    previously performed 8 due to spurious double-poll after every reply).
        for round in 0..20u64 {
            polls.store(0, Ordering::SeqCst);
            let out = client
                .mail(Seq3Req(round))
                .request(&coord, t)
                .await
                .unwrap();
            assert_eq!(out, round + 3);
            let count = polls.load(Ordering::SeqCst);
            assert!(
                count <= 6,
                "expected at most 6 polls for 3 sequential RPCs, got {count} on round {round}"
            );
        }

        // 2. Non-Kill ControlSignal (`NodeDown`) arriving before/during `.await`
        //    is deferred without re-entrancy and without spuriously double-polling `fut`.
        polls.store(0, Ordering::SeqCst);
        let entered = Arc::new(Notify::new());
        let release = Arc::new(Notify::new());
        let wait_entered = entered.notified();
        let req_fut = client
            .mail(ControlDuringAwaitReq {
                release: Arc::clone(&release),
                entered: Arc::clone(&entered),
            })
            .request(&coord, t);
        let handle = tokio::spawn(req_fut);
        wait_entered.await;
        // Release after entering Pending; total polls should be exactly 2 (initial Pending + Ready).
        release.notify_one();
        let observed_polls = handle.await.unwrap().unwrap();
        assert_eq!(
            observed_polls, 2,
            "deferred non-Kill control signal must not cause spurious double-poll"
        );
        // After handler boundary, deferred `NodeDown` executes cleanly.
        let downs = client
            .mail(NodeDownCountReq)
            .request(&coord, t)
            .await
            .unwrap();
        assert_eq!(downs, 1);
    });

    sys.shutdown_blocking().unwrap();
}

// ---------------------------------------------------------------------------
// ACT-B3 & ACT-B4: on_exit scheduling guards + stream_consumer cancellation/EOF
// ---------------------------------------------------------------------------

struct CountingStream {
    polls: Arc<AtomicUsize>,
    _dropped: DropFlag,
}

impl Stream for CountingStream {
    type Item = u32;

    fn poll_next(self: Pin<&mut Self>, _cx: &mut TaskContext<'_>) -> Poll<Option<Self::Item>> {
        self.polls.fetch_add(1, Ordering::SeqCst);
        Poll::Pending
    }
}

struct PendingCancelStream {
    items_left: usize,
}

impl Stream for PendingCancelStream {
    type Item = u32;

    fn poll_next(mut self: Pin<&mut Self>, _cx: &mut TaskContext<'_>) -> Poll<Option<Self::Item>> {
        if self.items_left > 0 {
            self.items_left -= 1;
            Poll::Ready(Some(1))
        } else {
            Poll::Pending
        }
    }
}

#[derive(Protocol, Clone, Debug)]
#[protocol(name = "audit.b3b4.exit_guard")]
enum ExitGuardProto {
    Item(u32),
    StopNow,
}

struct ExitGuardReport {
    delayed_cancelled: bool,
    delayed_weak_cancelled: bool,
    interval_cancelled: bool,
    stream_cancelled: bool,
    stream_polls: Arc<AtomicUsize>,
    delayed_dropped: Arc<AtomicBool>,
    delayed_weak_dropped: Arc<AtomicBool>,
    interval_dropped: Arc<AtomicBool>,
    idle_dropped: Arc<AtomicBool>,
    stream_dropped: Arc<AtomicBool>,
    exited: Arc<Notify>,
}

struct ExitGuardActor {
    report: Arc<Mutex<ExitGuardReport>>,
}

impl Actor for ExitGuardActor {
    type Protocol = ExitGuardProto;

    fn on_exit(&mut self, ctx: &mut Context<Self>, _reason: ExitReason) {
        let r = self.report.lock().unwrap();
        let d1 = DropFlag(Arc::clone(&r.delayed_dropped));
        let d2 = DropFlag(Arc::clone(&r.delayed_weak_dropped));
        let d3 = DropFlag(Arc::clone(&r.interval_dropped));
        let d4 = DropFlag(Arc::clone(&r.idle_dropped));
        let d5 = DropFlag(Arc::clone(&r.stream_dropped));
        let polls = Arc::clone(&r.stream_polls);
        let exited = Arc::clone(&r.exited);
        drop(r);

        let s1 = ctx.run_delayed(Duration::from_secs(3600), move |_, _| {
            let _ = &d1;
        });
        let s2 = ctx.run_delayed_weak(Duration::from_secs(3600), move |_, _| {
            let _ = &d2;
        });
        let s3 = ctx.run_interval(Duration::from_secs(3600), move |_, _| {
            let _ = &d3;
        });
        ctx.set_idle_timeout(
            Duration::from_secs(3600),
            IdleRefMode::Strong,
            IdleRepeat::Once,
            move |_, _| {
                let _ = &d4;
            },
        );
        let _nm = ctx.monitor_node(NodeId::new(0xCAFE_BABE));
        let sub = ctx.consume_stream_with_keepalive(
            CountingStream {
                polls,
                _dropped: d5,
            },
            4,
            ExitGuardProto::Item,
            || None,
        );

        let mut r = self.report.lock().unwrap();
        r.delayed_cancelled = s1.is_cancelled();
        r.delayed_weak_cancelled = s2.is_cancelled();
        r.interval_cancelled = s3.is_cancelled();
        r.stream_cancelled = sub.is_cancelled();
        drop(r);
        exited.notify_one();
    }
}

impl ExitGuardProtoHandler for ExitGuardActor {
    fn handle_item(&mut self, _ctx: &mut Context<Self>, _v: u32) {}

    fn handle_stop_now(&mut self, ctx: &mut Context<Self>) {
        ctx.quit(ExitReason::Normal);
    }
}

#[test]
fn act_b3_b4_on_exit_scheduling_returns_cancelled_without_leaks_or_keepalives() {
    let sys = ActorSystem::new(ActorSystemConfig {
        worker_threads: Some(2),
        ..Default::default()
    })
    .unwrap();

    sys.block_on(async {
        let exited = Arc::new(Notify::new());
        let report = Arc::new(Mutex::new(ExitGuardReport {
            delayed_cancelled: false,
            delayed_weak_cancelled: false,
            interval_cancelled: false,
            stream_cancelled: false,
            stream_polls: Arc::new(AtomicUsize::new(0)),
            delayed_dropped: Arc::new(AtomicBool::new(false)),
            delayed_weak_dropped: Arc::new(AtomicBool::new(false)),
            interval_dropped: Arc::new(AtomicBool::new(false)),
            idle_dropped: Arc::new(AtomicBool::new(false)),
            stream_dropped: Arc::new(AtomicBool::new(false)),
            exited: Arc::clone(&exited),
        }));

        let actor = sys
            .spawn_ready(ExitGuardActor {
                report: Arc::clone(&report),
            })
            .await
            .unwrap();
        let weak = actor.downgrade();
        let wait_exit = exited.notified();
        sys.async_client()
            .mail(ExitGuardProto::StopNow)
            .send(&actor)
            .unwrap();
        wait_exit.await;

        // Wait for actor to be fully terminated.
        drop(actor);
        for _ in 0..200 {
            if weak.upgrade().is_none() && sys.snapshot().active_user_actors == 0 {
                break;
            }
            tokio::task::yield_now().await;
        }
        assert!(weak.upgrade().is_none());
        assert_eq!(sys.snapshot().active_user_actors, 0);
        assert_eq!(sys.snapshot().active_detached_tasks, 0);

        let r = report.lock().unwrap();
        assert!(
            r.delayed_cancelled,
            "run_delayed in on_exit must be cancelled"
        );
        assert!(
            r.delayed_weak_cancelled,
            "run_delayed_weak in on_exit must be cancelled"
        );
        assert!(
            r.interval_cancelled,
            "run_interval in on_exit must be cancelled"
        );
        assert!(
            r.stream_cancelled,
            "consume_stream in on_exit must return cancelled"
        );
        assert_eq!(
            r.stream_polls.load(Ordering::SeqCst),
            0,
            "stream passed to consume_stream in on_exit must never be polled"
        );
        assert!(r.delayed_dropped.load(Ordering::SeqCst));
        assert!(r.delayed_weak_dropped.load(Ordering::SeqCst));
        assert!(r.interval_dropped.load(Ordering::SeqCst));
        assert!(r.idle_dropped.load(Ordering::SeqCst));
        assert!(r.stream_dropped.load(Ordering::SeqCst));
    });

    sys.shutdown_blocking().unwrap();
}

#[derive(Protocol, Clone, Debug)]
#[protocol(name = "audit.b3.stream_cancel")]
enum StreamCancelProto {
    Item(u32),
    Done,
    StartPending {
        item_seen: Arc<Notify>,
        sub_out: Arc<Mutex<Option<StreamSubscription>>>,
    },
    StartFinite {
        count: usize,
        done_notify: Arc<Notify>,
        sub_out: Arc<Mutex<Option<StreamSubscription>>>,
    },
}

struct StreamCancelActor {
    item_seen: Option<Arc<Notify>>,
    done_notify: Option<Arc<Notify>>,
    received: usize,
    expected: usize,
}

impl Actor for StreamCancelActor {
    type Protocol = StreamCancelProto;
}

impl StreamCancelProtoHandler for StreamCancelActor {
    fn handle_item(&mut self, _ctx: &mut Context<Self>, _v: u32) {
        self.received += 1;
        if let Some(n) = self.item_seen.take() {
            n.notify_one();
        }
    }

    fn handle_done(&mut self, _ctx: &mut Context<Self>) {
        assert_eq!(self.received, self.expected);
        if let Some(n) = self.done_notify.take() {
            n.notify_one();
        }
    }

    fn handle_start_pending(
        &mut self,
        ctx: &mut Context<Self>,
        item_seen: Arc<Notify>,
        sub_out: Arc<Mutex<Option<StreamSubscription>>>,
    ) {
        self.item_seen = Some(item_seen);
        let sub = ctx.consume_stream(
            PendingCancelStream { items_left: 1 },
            1,
            StreamCancelProto::Item,
            || None,
        );
        *sub_out.lock().unwrap() = Some(sub);
    }

    fn handle_start_finite(
        &mut self,
        ctx: &mut Context<Self>,
        count: usize,
        done_notify: Arc<Notify>,
        sub_out: Arc<Mutex<Option<StreamSubscription>>>,
    ) {
        self.received = 0;
        self.expected = count;
        self.done_notify = Some(done_notify);
        struct VecStream(VecDeque<u32>);
        impl Stream for VecStream {
            type Item = u32;
            fn poll_next(
                mut self: Pin<&mut Self>,
                _cx: &mut TaskContext<'_>,
            ) -> Poll<Option<Self::Item>> {
                Poll::Ready(self.0.pop_front())
            }
        }
        let items: VecDeque<u32> = (0..count as u32).collect();
        let sub =
            ctx.consume_stream_with_keepalive(VecStream(items), 8, StreamCancelProto::Item, || {
                Some(StreamCancelProto::Done)
            });
        *sub_out.lock().unwrap() = Some(sub);
    }
}

#[test]
fn act_b3_stream_cancel_after_credit_release_never_hangs_and_eof_releases_handle() {
    let sys = ActorSystem::new(ActorSystemConfig {
        worker_threads: Some(2),
        ..Default::default()
    })
    .unwrap();

    sys.block_on(async {
        let actor = sys
            .spawn_ready(StreamCancelActor {
                item_seen: None,
                done_notify: None,
                received: 0,
                expected: 0,
            })
            .await
            .unwrap();
        let client = sys.async_client();

        // 1. Rapid cancel right after item #1 consumes credit and triggers `notify_one()`
        //    while stream is now `Pending` (exercises the `while notified.poll(cx).is_ready()` fix).
        for _ in 0..80 {
            let item_seen = Arc::new(Notify::new());
            let sub_out = Arc::new(Mutex::new(None));
            let wait_item = item_seen.notified();
            client
                .mail(StreamCancelProto::StartPending {
                    item_seen: Arc::clone(&item_seen),
                    sub_out: Arc::clone(&sub_out),
                })
                .send(&actor)
                .unwrap();
            wait_item.await;
            let sub = sub_out.lock().unwrap().take().unwrap();
            sub.cancel();
            assert!(sub.is_cancelled());
        }

        // Wait until all cancelled pullers exit cleanly.
        tokio::time::timeout(Duration::from_secs(5), async {
            while sys.snapshot().active_detached_tasks > 0 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("all cancelled stream pullers must terminate cleanly without lost wakeup");

        // 2. Natural EOF releases keepalive and `task_handle`, allowing Unreachable GC
        //    even while caller still retains `StreamSubscription`.
        let done = Arc::new(Notify::new());
        let sub_out = Arc::new(Mutex::new(None));
        let wait_done = done.notified();
        client
            .mail(StreamCancelProto::StartFinite {
                count: 32,
                done_notify: Arc::clone(&done),
                sub_out: Arc::clone(&sub_out),
            })
            .send(&actor)
            .unwrap();
        wait_done.await;
        let _retained_sub = sub_out.lock().unwrap().take().unwrap();

        let weak = actor.downgrade();
        drop(actor);
        tokio::time::timeout(Duration::from_secs(5), async {
            while weak.upgrade().is_some() || sys.snapshot().active_detached_tasks > 0 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect(
            "actor must reach Unreachable GC cleanly after stream EOF while subscription is held",
        );
    });

    sys.shutdown_blocking().unwrap();
}

// ---------------------------------------------------------------------------
// ACT-B5: spawn_with init_ctx retained past adopt_init_transfer cleans up on drop
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
struct DropRetainedCtxReq;

#[derive(Clone, Debug)]
struct RetainedPingReq;

#[derive(Protocol, Clone, Debug)]
#[protocol(name = "audit.b5.retained_init")]
enum RetainedInitProto {
    #[request(reply = ())]
    DropRetainedCtx(DropRetainedCtxReq),
    #[request(reply = ())]
    Ping(RetainedPingReq),
}

struct RetainedInitActor {
    retained_ctx: Option<Context<Self>>,
}

impl Actor for RetainedInitActor {
    type Protocol = RetainedInitProto;
}

impl RetainedInitProtoHandler for RetainedInitActor {
    fn handle_drop_retained_ctx(&mut self, _ctx: &mut Context<Self>, _req: DropRetainedCtxReq) {
        let _ = self.retained_ctx.take();
    }

    fn handle_ping(&mut self, _ctx: &mut Context<Self>, _req: RetainedPingReq) {}
}

#[test]
fn act_b5_retained_init_ctx_dropped_after_adoption_cleans_up_timers() {
    let sys = ActorSystem::new(ActorSystemConfig {
        worker_threads: Some(2),
        ..Default::default()
    })
    .unwrap();

    sys.block_on(async {
        let interval_dropped = Arc::new(AtomicBool::new(false));
        let idle_dropped = Arc::new(AtomicBool::new(false));
        let interval_flag = DropFlag(Arc::clone(&interval_dropped));
        let idle_flag = DropFlag(Arc::clone(&idle_dropped));

        let actor = sys
            .spawn_ready_with(|init_ctx: Context<RetainedInitActor>| async move {
                let _iv = init_ctx.run_interval(Duration::from_secs(3600), move |_, _| {
                    let _ = &interval_flag;
                });
                init_ctx.set_idle_timeout(
                    Duration::from_secs(3600),
                    IdleRefMode::Strong,
                    IdleRepeat::Once,
                    move |_, _| {
                        let _ = &idle_flag;
                    },
                );
                let _nm = init_ctx.monitor_node(NodeId::new(0x1234_5678));
                // Retain `init_ctx` inside the actor so it drops AFTER `adopt_init_transfer`!
                Ok(RetainedInitActor {
                    retained_ctx: Some(init_ctx),
                })
            })
            .await
            .unwrap();

        let client = sys.async_client();
        let t = Duration::from_secs(5);
        client
            .mail(DropRetainedCtxReq)
            .request(&actor, t)
            .await
            .unwrap();
        client
            .mail(RetainedPingReq)
            .request(&actor, t)
            .await
            .unwrap();

        // Dropping `retained_ctx` after adoption must immediately cancel & drop its
        // interval and strong idle timeout so the actor is not pinned alive.
        let weak = actor.downgrade();
        drop(actor);
        tokio::time::timeout(Duration::from_secs(5), async {
            while weak.upgrade().is_some()
                || !interval_dropped.load(Ordering::SeqCst)
                || !idle_dropped.load(Ordering::SeqCst)
            {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("retained init_ctx timers must be cleaned up on drop after adoption");
    });

    sys.shutdown_blocking().unwrap();
}

// ---------------------------------------------------------------------------
// ACT-B7: Recipient::send_async & send_timeout mailbox_full metrics accuracy
// ---------------------------------------------------------------------------

#[cfg(feature = "metrics")]
mod act_b7_metrics_test {
    use std::collections::HashMap;
    use std::sync::OnceLock;

    use metrics::{
        Counter, CounterFn, Gauge, Histogram, Key, KeyName, Metadata, Recorder, SharedString, Unit,
    };

    use super::*;

    struct TestCounter(Arc<AtomicUsize>);
    impl CounterFn for TestCounter {
        fn increment(&self, value: u64) {
            self.0.fetch_add(value as usize, Ordering::SeqCst);
        }
        fn absolute(&self, value: u64) {
            self.0.store(value as usize, Ordering::SeqCst);
        }
    }

    struct AuditRecorder {
        mailbox_full: Mutex<HashMap<String, Arc<AtomicUsize>>>,
    }

    impl AuditRecorder {
        fn count_for(&self, protocol: &str) -> usize {
            self.mailbox_full
                .lock()
                .unwrap()
                .get(protocol)
                .map_or(0, |c| c.load(Ordering::SeqCst))
        }
    }

    impl Recorder for AuditRecorder {
        fn describe_counter(&self, _: KeyName, _: Option<Unit>, _: SharedString) {}
        fn describe_gauge(&self, _: KeyName, _: Option<Unit>, _: SharedString) {}
        fn describe_histogram(&self, _: KeyName, _: Option<Unit>, _: SharedString) {}

        fn register_counter(&self, key: &Key, _metadata: &Metadata<'_>) -> Counter {
            if key.name() == "raf.actor.mailbox_full_rejections_total"
                && let Some(label) = key.labels().find(|l| l.key() == "protocol")
            {
                let mut map = self.mailbox_full.lock().unwrap();
                let counter = map
                    .entry(label.value().to_owned())
                    .or_insert_with(|| Arc::new(AtomicUsize::new(0)))
                    .clone();
                return Counter::from_arc(Arc::new(TestCounter(counter)));
            }
            Counter::noop()
        }

        fn register_gauge(&self, _: &Key, _: &Metadata<'_>) -> Gauge {
            Gauge::noop()
        }
        fn register_histogram(&self, _: &Key, _: &Metadata<'_>) -> Histogram {
            Histogram::noop()
        }
    }

    static RECORDER: OnceLock<&'static AuditRecorder> = OnceLock::new();

    fn audit_recorder() -> &'static AuditRecorder {
        RECORDER.get_or_init(|| {
            let rec: &'static AuditRecorder = Box::leak(Box::new(AuditRecorder {
                mailbox_full: Mutex::new(HashMap::new()),
            }));
            metrics::set_global_recorder(rec).expect("install audit metrics recorder");
            rec
        })
    }

    #[derive(Clone, Debug)]
    struct GateMsg {
        entered: Arc<Notify>,
        release: Arc<Notify>,
    }

    #[derive(Clone, Debug)]
    struct PingMsg(#[allow(dead_code)] u32);

    #[derive(Protocol, Clone, Debug)]
    #[protocol(name = "audit.b7.metrics")]
    enum B7Proto {
        #[variant(async)]
        Gate(GateMsg),
        Ping(PingMsg),
    }

    struct B7Actor {
        pings: Arc<AtomicUsize>,
        two_pings_done: Arc<Notify>,
    }
    impl Actor for B7Actor {
        type Protocol = B7Proto;
    }
    impl B7ProtoHandler for B7Actor {
        async fn handle_gate(&mut self, _ctx: &mut Context<Self>, msg: GateMsg) {
            msg.entered.notify_one();
            msg.release.notified().await;
        }
        fn handle_ping(&mut self, _ctx: &mut Context<Self>, _msg: PingMsg) {
            if self.pings.fetch_add(1, Ordering::SeqCst) + 1 == 2 {
                self.two_pings_done.notify_one();
            }
        }
    }

    #[test]
    fn act_b7_recipient_send_async_and_send_timeout_count_mailbox_full_accurately() {
        let rec = audit_recorder();
        let sys = ActorSystem::new(ActorSystemConfig {
            worker_threads: Some(2),
            ..Default::default()
        })
        .unwrap();

        sys.block_on(async {
            let pings = Arc::new(AtomicUsize::new(0));
            let two_pings_done = Arc::new(Notify::new());
            let actor = sys
                .spawn_ready_with_options(
                    B7Actor {
                        pings: Arc::clone(&pings),
                        two_pings_done: Arc::clone(&two_pings_done),
                    },
                    SpawnOptions::default().with_mailbox_capacity(1),
                )
                .await
                .unwrap();
            let recipient = actor.recipient::<PingMsg>();
            let client = sys.async_client();

            let base = rec.count_for("audit.b7.metrics");

            // Hold actor in Gate and fill its 1-slot bounded mailbox.
            let entered = Arc::new(Notify::new());
            let release = Arc::new(Notify::new());
            let wait_entered = entered.notified();
            client
                .mail(GateMsg {
                    entered: Arc::clone(&entered),
                    release: Arc::clone(&release),
                })
                .send(&actor)
                .unwrap();
            wait_entered.await;
            client.mail(PingMsg(1)).send(&recipient).unwrap();

            // 1. Poll `send_async` once deterministically so it hits `MailboxFull`
            //    and parks on `SpaceWaiterSlot`, then release the gate and confirm
            //    0 `mailbox_full` increments on backpressured success.
            let wait_two = two_pings_done.notified();
            let mut send_fut = Box::pin(client.mail(PingMsg(2)).send_async(&recipient));
            let first_poll = std::future::poll_fn(|cx| Poll::Ready(send_fut.as_mut().poll(cx))).await;
            assert!(
                first_poll.is_pending(),
                "send_async must observe MailboxFull and suspend while 1-slot mailbox is full"
            );
            release.notify_one();
            send_fut.await.unwrap();
            wait_two.await;
            assert_eq!(
                rec.count_for("audit.b7.metrics") - base,
                0,
                "successful backpressured Recipient::send_async must not increment mailbox_full metric"
            );

            // Re-fill mailbox for timeout tests (mailbox is now guaranteed drained).
            let entered2 = Arc::new(Notify::new());
            let release2 = Arc::new(Notify::new());
            let wait_entered2 = entered2.notified();
            client
                .mail(GateMsg {
                    entered: Arc::clone(&entered2),
                    release: Arc::clone(&release2),
                })
                .send(&actor)
                .unwrap();
            wait_entered2.await;
            client.mail(PingMsg(3)).send(&recipient).unwrap();

            // 2. `send_timeout` with non-zero timeout that times out must record EXACTLY 1 rejection.
            let err = client
                .mail(PingMsg(4))
                .send_timeout(&recipient, Duration::from_millis(15))
                .await;
            assert_eq!(err, Err(SendError::MailboxFull));
            assert_eq!(
                rec.count_for("audit.b7.metrics") - base,
                1,
                "timed-out Recipient::send_timeout must increment mailbox_full exactly once"
            );

            // 3. `send_timeout` with Duration::ZERO when full must record EXACTLY 1 rejection.
            let err0 = client
                .mail(PingMsg(5))
                .send_timeout(&recipient, Duration::ZERO)
                .await;
            assert_eq!(err0, Err(SendError::MailboxFull));
            assert_eq!(
                rec.count_for("audit.b7.metrics") - base,
                2,
                "zero-timeout Recipient::send_timeout on full mailbox must increment mailbox_full once"
            );

            release2.notify_one();
        });

        sys.shutdown_blocking().unwrap();
    }
}

// ---------------------------------------------------------------------------
// ActorCompanion: tokio::select! cancellation safety + watch/unwatch aliases
// ---------------------------------------------------------------------------

#[derive(Protocol, Clone, Debug)]
#[protocol(name = "audit.companion")]
enum AuditCompanionProto {
    Seq(u32),
}

#[derive(Protocol, Clone, Debug)]
#[protocol(name = "audit.companion_target")]
enum TargetProto {
    QuitNow,
}

struct TargetActor;
impl Actor for TargetActor {
    type Protocol = TargetProto;
}
impl TargetProtoHandler for TargetActor {
    fn handle_quit_now(&mut self, ctx: &mut Context<Self>) {
        ctx.quit(ExitReason::Normal);
    }
}

#[test]
fn companion_next_select_cancellation_safety_and_watch_aliases() {
    let sys = ActorSystem::new(ActorSystemConfig {
        worker_threads: Some(2),
        ..Default::default()
    })
    .unwrap();

    sys.block_on(async {
        let (comp_ref, mut companion) = sys
            .spawn_companion::<AuditCompanionProto>(Some(16))
            .unwrap();
        let client = sys.async_client();

        // 1. Verify `watch` / `watch_urgent` / `unwatch` aliases on `ActorCompanion`.
        let t_watched = sys.spawn_ready(TargetActor).await.unwrap();
        let t_unwatched = sys.spawn_ready(TargetActor).await.unwrap();
        let m_keep = companion.watch_urgent(&t_watched);
        let m_drop = companion.watch(&t_unwatched);
        companion.unwatch(m_drop);

        client
            .mail(TargetProto::QuitNow)
            .send(&t_unwatched)
            .unwrap();
        client.mail(TargetProto::QuitNow).send(&t_watched).unwrap();

        let ev = tokio::time::timeout(Duration::from_secs(5), companion.next())
            .await
            .expect("watched target must deliver WatchedDown")
            .unwrap();
        match ev {
            CompanionEvent::WatchedDown(Down {
                source,
                reason,
                monitor_id,
            }) => {
                assert_eq!(source, t_watched.addr());
                assert_eq!(reason, ExitReason::Normal);
                assert_eq!(monitor_id, m_keep);
            }
            other => panic!("expected WatchedDown for watched target, got {other:?}"),
        }

        // 2. Repeatedly cancel `companion.next()` inside `tokio::select!` while
        //    concurrently sending messages, then verify strict FIFO zero-loss delivery.
        let total = 60u32;
        for i in 0..total {
            let cancel_now = Notify::new();
            cancel_now.notify_one();
            tokio::select! {
                biased;
                _ = cancel_now.notified() => {}
                _ = companion.next() => panic!("mailbox was empty before send"),
            }
            client
                .mail(AuditCompanionProto::Seq(i))
                .send(&comp_ref)
                .unwrap();
            let got = tokio::time::timeout(Duration::from_secs(5), companion.next())
                .await
                .expect("companion.next() must never lose wakeup after select! cancellation")
                .unwrap();
            match got {
                CompanionEvent::Message {
                    msg: AuditCompanionProtoBlockingMessage::Seq(v),
                    ..
                } => assert_eq!(v, i),
                other => panic!("expected Seq({i}), got {other:?}"),
            }
        }

        let comp_weak = comp_ref.downgrade();
        companion.close(ExitReason::Normal);
        assert!(comp_weak.upgrade().is_none());
    });

    sys.shutdown_blocking().unwrap();
}

// ---------------------------------------------------------------------------
// Stash::push_request preserves original Priority::High from Normal handler
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
struct HighStashReq(u32);

#[derive(Protocol, Clone, Debug)]
#[protocol(name = "audit.stash_prio")]
enum StashPrioProto {
    #[request(reply = u32, deferred)]
    HighReq(HighStashReq),
    StashDeferredInNormal,
    NormalMarker,
    FlushAll,
}

struct StashPrioActor {
    held: Option<(HighStashReq, ResponsePromise<u32>)>,
    stash: Stash<StashPrioProto>,
    ready: bool,
    order: Arc<Mutex<Vec<&'static str>>>,
    all_seen: Arc<Notify>,
}

impl Actor for StashPrioActor {
    type Protocol = StashPrioProto;

    fn on_linked_down(&mut self, _ctx: &mut Context<Self>, _exit: Exit) {}
}

impl StashPrioProtoHandler for StashPrioActor {
    fn handle_high_req(
        &mut self,
        _ctx: &mut Context<Self>,
        req: HighStashReq,
        promise: ResponsePromise<u32>,
    ) {
        if !self.ready {
            self.held = Some((req, promise));
        } else {
            let mut o = self.order.lock().unwrap();
            o.push("high_req");
            if o.len() == 2 {
                self.all_seen.notify_one();
            }
            promise.deliver(req.0 * 10);
        }
    }

    fn handle_stash_deferred_in_normal(&mut self, ctx: &mut Context<Self>) {
        // Stash a Normal message FIRST, then stash the deferred High request from
        // this `Priority::Normal` handler. If `push_request` preserves the
        // promise's `Priority::High`, `HighReq` will preempt `NormalMarker` on
        // `unstash_all`; if downgraded to Normal, FIFO would deliver `NormalMarker` first.
        self.stash.push(ctx, StashPrioProto::NormalMarker).unwrap();
        let (req, promise) = self.held.take().expect("high req already arrived");
        self.stash.push_request(ctx, req, promise).unwrap();
    }

    fn handle_normal_marker(&mut self, _ctx: &mut Context<Self>) {
        let mut o = self.order.lock().unwrap();
        o.push("normal_marker");
        if o.len() == 2 {
            self.all_seen.notify_one();
        }
    }

    fn handle_flush_all(&mut self, ctx: &mut Context<Self>) {
        self.ready = true;
        self.stash.unstash_all(ctx);
    }
}

#[test]
fn stash_push_request_preserves_original_high_priority() {
    let sys = ActorSystem::new(ActorSystemConfig {
        worker_threads: Some(2),
        ..Default::default()
    })
    .unwrap();

    sys.block_on(async {
        let order = Arc::new(Mutex::new(Vec::new()));
        let all_seen = Arc::new(Notify::new());
        let actor = sys
            .spawn_ready(StashPrioActor {
                held: None,
                stash: Stash::new(16),
                ready: false,
                order: Arc::clone(&order),
                all_seen: Arc::clone(&all_seen),
            })
            .await
            .unwrap();
        let client = sys.async_client();

        // `request()` synchronously enqueues `HighReq` into the actor's High lane
        // before returning its future, so subsequent Normal messages are ordered behind it.
        let wait_all = all_seen.notified();
        let req_fut = client
            .mail(HighStashReq(7))
            .urgent()
            .request(&actor, Duration::from_secs(5));
        // `request()` has ALREADY enqueued `HighReq` into the actor's High lane!
        client
            .mail(StashPrioProto::StashDeferredInNormal)
            .send(&actor)
            .unwrap();
        client
            .mail(StashPrioProto::FlushAll)
            .send(&actor)
            .unwrap();

        let reply = req_fut.await.unwrap();
        assert_eq!(reply, 70);
        tokio::time::timeout(Duration::from_secs(5), wait_all)
            .await
            .expect("both messages must be processed");

        assert_eq!(
            *order.lock().unwrap(),
            vec!["high_req", "normal_marker"],
            "stashed Priority::High request must preempt Normal messages even when stashed from a Normal handler"
        );
    });

    sys.shutdown_blocking().unwrap();
}
