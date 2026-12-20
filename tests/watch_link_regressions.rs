#![forbid(unsafe_code)]
#![cfg(feature = "macros")]

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use raf::prelude::*;
use raf::{
    ActorSystemConfig, BlockingActor, BlockingCtx, BlockingEvent, BlockingOptions, CompanionEvent,
    NodeId, RequestError, SpawnOptions,
};

#[derive(Clone, Debug)]
struct SlowReq;

#[derive(Clone, Debug)]
struct QuitNormal;

#[derive(Clone, Debug)]
struct QuitFail;

#[derive(Protocol, Clone, Debug)]
#[protocol(name = "test.wl.worker")]
enum WorkerProto {
    QuitNormal(QuitNormal),
    QuitFail(QuitFail),
    #[request(reply = u32, async)]
    Slow(SlowReq),
}

struct WorkerActor {
    gate: Arc<tokio::sync::Notify>,
}

impl Actor for WorkerActor {
    type Protocol = WorkerProto;
}

impl WorkerProtoHandler for WorkerActor {
    fn handle_quit_normal(&mut self, ctx: &mut Context<Self>, _: QuitNormal) {
        ctx.quit(ExitReason::Normal);
    }
    fn handle_quit_fail(&mut self, ctx: &mut Context<Self>, _: QuitFail) {
        ctx.quit(ExitReason::Failed(ActorError::with_message(
            ErrorCode::InvalidArgument,
            "boom",
        )));
    }
    async fn handle_slow(&mut self, _ctx: &mut Context<Self>, _: SlowReq) -> u32 {
        self.gate.notified().await;
        77
    }
}

/// `WL-B4`: `ScopedActor::wait_down` on a shutdown system MUST detach the monitor
/// entry from a surviving cross-system target actor, and post-shutdown `monitor`/`watch`
/// must release quota immediately.
#[test]
fn wl_b4_scoped_actor_shutdown_detaches_cross_system_monitor() {
    let sys_a = ActorSystem::new(ActorSystemConfig::default()).unwrap();
    let sys_b = ActorSystem::new(ActorSystemConfig::default()).unwrap();

    let target_b = sys_b.block_on(async {
        sys_b
            .spawn_ready(WorkerActor {
                gate: Arc::new(tokio::sync::Notify::new()),
            })
            .await
            .unwrap()
    });

    let scoped_a = sys_a.scoped();
    let mon_id = scoped_a.watch(&target_b);
    assert_eq!(scoped_a.active_pending_requests(), 1);

    // Shut down `sys_a` while `target_b` on `sys_b` stays alive.
    sys_a.shutdown_blocking().unwrap();

    let err = scoped_a.wait_down(mon_id).unwrap_err();
    assert_eq!(err, RequestError::SystemShutdown);
    assert_eq!(
        scoped_a.active_pending_requests(),
        0,
        "quota must be released when wait_down observes full shutdown"
    );

    // Post-shutdown `watch` and `watch_node` must immediately fail without holding quota.
    let late_id = scoped_a.watch(&target_b);
    assert_eq!(scoped_a.active_pending_requests(), 0);
    assert_eq!(
        scoped_a.wait_down(late_id).unwrap_err(),
        RequestError::SystemShutdown
    );

    let late_node_id = scoped_a.watch_node(NodeId::new(9999));
    assert_eq!(scoped_a.active_pending_requests(), 0);
    assert_eq!(
        scoped_a.wait_node_down(late_node_id).unwrap_err(),
        RequestError::SystemShutdown
    );

    drop(scoped_a);
    drop(target_b);
    sys_b.shutdown_blocking().unwrap();
}

/// `WL-B5`: `demonitor_node` / `unwatch_node` on BOTH `Context` and `BlockingCtx`
/// MUST suppress already-queued `NodeDown` notifications (matching `demonitor` / `unlink`).
#[tokio::test]
async fn wl_b5_demonitor_node_suppresses_queued_node_down_in_event_and_blocking_actors() {
    #[derive(Clone, Debug)]
    struct TriggerNodeMonitors(NodeId);

    #[derive(Protocol, Clone, Debug)]
    #[protocol(name = "test.wl.node_mon")]
    enum NodeMonProto {
        #[request(reply = ())]
        Trigger(TriggerNodeMonitors),
        #[request(reply = usize)]
        Count(SlowReq),
    }

    struct EventNodeMonActor {
        fired: Arc<AtomicUsize>,
    }

    impl Actor for EventNodeMonActor {
        type Protocol = NodeMonProto;
        fn on_node_down(&mut self, _ctx: &mut Context<Self>, _nd: NodeDown) {
            self.fired.fetch_add(1, Ordering::SeqCst);
        }
    }

    impl NodeMonProtoHandler for EventNodeMonActor {
        fn handle_trigger(&mut self, ctx: &mut Context<Self>, msg: TriggerNodeMonitors) {
            // Both `monitor_node` and `watch_node` on an offline node immediately enqueue
            // `ControlSignal::NodeDown`; cancelling them before returning must suppress both.
            let cancelled_a = ctx.monitor_node(msg.0);
            ctx.demonitor_node(cancelled_a);
            let cancelled_b = ctx.watch_node(msg.0);
            ctx.unwatch_node(cancelled_b);
            // Leave one active watch_node so we confirm genuine notifications still arrive.
            let _active = ctx.watch_node(msg.0);
        }

        fn handle_count(&mut self, _ctx: &mut Context<Self>, _: SlowReq) -> usize {
            self.fired.load(Ordering::SeqCst)
        }
    }

    let sys = ActorSystem::new(ActorSystemConfig::default()).unwrap();
    let client = sys.async_client();
    let offline_node = NodeId::new(0xDEAD_BEEF_1234);

    let fired = Arc::new(AtomicUsize::new(0));
    let ev_actor = sys
        .spawn_ready(EventNodeMonActor {
            fired: Arc::clone(&fired),
        })
        .await
        .unwrap();

    client
        .mail(TriggerNodeMonitors(offline_node))
        .request(&ev_actor, Duration::from_secs(5))
        .await
        .unwrap();

    // Next request acts as a barrier after the control channel has been drained.
    let count = client
        .mail(SlowReq)
        .request(&ev_actor, Duration::from_secs(5))
        .await
        .unwrap();
    assert_eq!(
        count, 1,
        "WL-B5: cancelled monitor_node/watch_node must not invoke on_node_down"
    );

    // Same invariant on `BlockingCtx`:
    struct BlockingNodeMonActor {
        offline_node: NodeId,
        observed: Arc<AtomicUsize>,
    }

    impl BlockingActor for BlockingNodeMonActor {
        type Protocol = NodeMonProto;
        fn run(&mut self, ctx: &mut BlockingCtx<Self>) {
            let cancelled_a = ctx.monitor_node(self.offline_node);
            ctx.demonitor_node(cancelled_a);
            let cancelled_b = ctx.watch_node(self.offline_node);
            ctx.unwatch_node(cancelled_b);
            let _active = ctx.watch_node(self.offline_node);

            loop {
                match ctx.receive() {
                    BlockingEvent::NodeDown(_) => {
                        self.observed.fetch_add(1, Ordering::SeqCst);
                    }
                    BlockingEvent::Message(NodeMonProtoBlockingMessage::Count(_, reply)) => {
                        reply.deliver(self.observed.load(Ordering::SeqCst));
                    }
                    BlockingEvent::Message(NodeMonProtoBlockingMessage::Trigger(_, reply)) => {
                        reply.deliver(());
                    }
                    BlockingEvent::Stop(_) => break,
                    _ => {}
                }
            }
        }
    }

    let blk_observed = Arc::new(AtomicUsize::new(0));
    let blk_actor = sys
        .spawn_blocking_ready(
            BlockingNodeMonActor {
                offline_node,
                observed: Arc::clone(&blk_observed),
            },
            BlockingOptions::default(),
        )
        .await
        .unwrap();

    let blk_count = client
        .mail(SlowReq)
        .request(&blk_actor, Duration::from_secs(5))
        .await
        .unwrap();
    assert_eq!(
        blk_count, 1,
        "WL-B5: cancelled BlockingCtx::demonitor_node/unwatch_node must not yield NodeDown"
    );

    drop(ev_actor);
    drop(blk_actor);
    sys.shutdown().await.unwrap();
}

/// `WL-B3` end-to-end: a `BlockingActor` (`trap_exit = false`) waiting on a request
/// ignores a `Normal` linked exit cleanly without corrupting later abnormal link exits.
#[tokio::test]
async fn wl_b3_blocking_wait_response_normal_exit_does_not_corrupt_subsequent_abnormal_exit() {
    #[derive(Clone, Debug)]
    struct RunWaitReq {
        slow_target: ActorRef<WorkerProto>,
        normal_peer: ActorRef<WorkerProto>,
        abnormal_peer: ActorRef<WorkerProto>,
    }

    #[derive(Protocol, Clone, Debug)]
    #[protocol(name = "test.wl.blocking_wait")]
    enum BlkWaitProto {
        #[request(reply = u32)]
        Run(RunWaitReq),
    }

    struct BlkWaitActor {
        exit_reason: Arc<Mutex<Option<ExitReason>>>,
    }

    impl BlockingActor for BlkWaitActor {
        type Protocol = BlkWaitProto;
        fn run(&mut self, ctx: &mut BlockingCtx<Self>) {
            loop {
                match ctx.receive() {
                    BlockingEvent::Message(BlkWaitProtoBlockingMessage::Run(req, reply)) => {
                        ctx.link(&req.normal_peer);
                        ctx.link(&req.abnormal_peer);
                        // Trigger `normal_peer` to exit `Normal` while blocked inside `.receive()`.
                        let _ = ctx.mail(QuitNormal).send(&req.normal_peer);
                        let val = ctx
                            .mail(SlowReq)
                            .request(&req.slow_target, Duration::from_secs(5))
                            .receive()
                            .expect("Normal linked exit must not abort blocking request");
                        reply.deliver(val);
                    }
                    BlockingEvent::Stop(_) => break,
                    _ => {}
                }
            }
        }

        fn on_exit(&mut self, _ctx: &mut BlockingCtx<Self>, reason: ExitReason) {
            *self.exit_reason.lock().unwrap() = Some(reason);
        }
    }

    let sys = ActorSystem::new(ActorSystemConfig::default()).unwrap();
    let client = sys.async_client();
    let gate = Arc::new(tokio::sync::Notify::new());

    let slow = sys
        .spawn_ready(WorkerActor {
            gate: Arc::clone(&gate),
        })
        .await
        .unwrap();
    let normal_peer = sys
        .spawn_ready(WorkerActor {
            gate: Arc::new(tokio::sync::Notify::new()),
        })
        .await
        .unwrap();
    let abnormal_peer = sys
        .spawn_ready(WorkerActor {
            gate: Arc::new(tokio::sync::Notify::new()),
        })
        .await
        .unwrap();

    let exit_reason = Arc::new(Mutex::new(None));
    let blk = sys
        .spawn_blocking_ready(
            BlkWaitActor {
                exit_reason: Arc::clone(&exit_reason),
            },
            BlockingOptions::default(),
        )
        .await
        .unwrap();

    let req_task = tokio::spawn({
        let client_c = client.clone();
        let blk_c = blk.clone();
        let req = RunWaitReq {
            slow_target: slow.clone(),
            normal_peer: normal_peer.clone(),
            abnormal_peer: abnormal_peer.clone(),
        };
        async move {
            client_c
                .mail(req)
                .request(&blk_c, Duration::from_secs(5))
                .await
        }
    });

    // Wait for `normal_peer` to terminate so its `Normal` LinkedExit arrives while
    // `blk` is suspended inside `wait_for_any_response`, then release `slow`.
    sys.wait_actor_done(normal_peer.addr()).await;
    tokio::time::sleep(Duration::from_millis(20)).await;
    gate.notify_one();

    let val = req_task.await.unwrap().unwrap();
    assert_eq!(val, 77);

    // Subsequent abnormal exit from `abnormal_peer` must still terminate `blk`.
    client.mail(QuitFail).send(&abnormal_peer).unwrap();
    sys.wait_actor_done(blk.addr()).await;
    assert!(matches!(
        *exit_reason.lock().unwrap(),
        Some(ExitReason::Failed(_))
    ));

    sys.shutdown().await.unwrap();
}

/// Verifies `#[inline(always)]` `watch*` / `unwatch*` aliases across ALL 6
/// endpoints (`Context`, `BlockingCtx`, `AsyncClient`, `ScopedActor`,
/// `ActorCompanion`, and `Probe`).
#[tokio::test]
async fn wl_watch_unwatch_aliases_work_across_all_endpoints() {
    #[derive(Clone, Debug)]
    struct ExerciseAliases(ActorRef<WorkerProto>);

    #[derive(Protocol, Clone, Debug)]
    #[protocol(name = "test.wl.alias_driver")]
    enum AliasDriverProto {
        #[request(reply = usize)]
        Run(ExerciseAliases),
    }

    struct AliasEventActor {
        downs: Arc<AtomicUsize>,
    }

    impl Actor for AliasEventActor {
        type Protocol = AliasDriverProto;
        fn on_watched_down(&mut self, _ctx: &mut Context<Self>, _down: Down) {
            self.downs.fetch_add(1, Ordering::SeqCst);
        }
    }

    impl AliasDriverProtoHandler for AliasEventActor {
        fn handle_run(&mut self, ctx: &mut Context<Self>, msg: ExerciseAliases) -> usize {
            let id1 = ctx.watch(&msg.0);
            ctx.unwatch(id1);
            let id2 = ctx.watch_urgent(&msg.0);
            ctx.unwatch(id2);
            let n1 = ctx.watch_node(NodeId::new(0xBEEF));
            ctx.unwatch_node(n1);

            let (c1, _m1) = ctx
                .spawn_watched(WorkerActor {
                    gate: Arc::new(tokio::sync::Notify::new()),
                })
                .unwrap();
            let (c2, _m2) = ctx
                .spawn_watched_with_options(
                    WorkerActor {
                        gate: Arc::new(tokio::sync::Notify::new()),
                    },
                    SpawnOptions::new().capacity(8),
                )
                .unwrap();
            let _ = ctx.mail(QuitNormal).send(&c1);
            let _ = ctx.mail(QuitNormal).send(&c2);
            2
        }
    }

    struct AliasBlockingActor;
    impl BlockingActor for AliasBlockingActor {
        type Protocol = AliasDriverProto;
        fn run(&mut self, ctx: &mut BlockingCtx<Self>) {
            loop {
                match ctx.receive() {
                    BlockingEvent::Message(AliasDriverProtoBlockingMessage::Run(msg, reply)) => {
                        let id1 = ctx.watch(&msg.0);
                        ctx.unwatch(id1);
                        let id2 = ctx.watch_urgent(&msg.0);
                        ctx.unwatch(id2);
                        let n1 = ctx.watch_node(NodeId::new(0xBEEF));
                        ctx.unwatch_node(n1);
                        let (c1, m1) = ctx
                            .spawn_watched(WorkerActor {
                                gate: Arc::new(tokio::sync::Notify::new()),
                            })
                            .unwrap();
                        let (c2, m2) = ctx
                            .spawn_watched_with_options(
                                WorkerActor {
                                    gate: Arc::new(tokio::sync::Notify::new()),
                                },
                                SpawnOptions::new().capacity(8),
                            )
                            .unwrap();
                        let _ = ctx.mail(QuitNormal).send(&c1);
                        let _ = ctx.mail(QuitNormal).send(&c2);
                        let mut seen = 0usize;
                        while seen < 2 {
                            if let BlockingEvent::WatchedDown(d) =
                                ctx.receive_timeout(Duration::from_secs(3)).unwrap()
                                && (d.monitor_id == m1 || d.monitor_id == m2)
                            {
                                seen += 1;
                            }
                        }
                        reply.deliver(seen);
                    }
                    BlockingEvent::Stop(_) => break,
                    _ => {}
                }
            }
        }
    }

    let sys = ActorSystem::new(ActorSystemConfig::default()).unwrap();
    let client = sys.async_client();

    let live_worker = sys
        .spawn_ready(WorkerActor {
            gate: Arc::new(tokio::sync::Notify::new()),
        })
        .await
        .unwrap();

    // 1. Context aliases
    let ev_downs = Arc::new(AtomicUsize::new(0));
    let ev = sys
        .spawn_ready(AliasEventActor {
            downs: Arc::clone(&ev_downs),
        })
        .await
        .unwrap();
    let expected = client
        .mail(ExerciseAliases(live_worker.clone()))
        .request(&ev, Duration::from_secs(5))
        .await
        .unwrap();
    let dl = Instant::now() + Duration::from_secs(3);
    while ev_downs.load(Ordering::SeqCst) < expected && Instant::now() < dl {
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert_eq!(ev_downs.load(Ordering::SeqCst), 2);

    // 2. BlockingCtx aliases
    let blk = sys
        .spawn_blocking_ready(AliasBlockingActor, BlockingOptions::default())
        .await
        .unwrap();
    let blk_seen = client
        .mail(ExerciseAliases(live_worker.clone()))
        .request(&blk, Duration::from_secs(5))
        .await
        .unwrap();
    assert_eq!(blk_seen, 2);

    // 3. AsyncClient aliases
    let cid = client.watch(&live_worker);
    client.unwatch(cid);
    let cnid = client.watch_node(NodeId::new(0xCAFE));
    client.unwatch_node(cnid);
    assert_eq!(client.active_pending_requests(), 0);

    // 4. ScopedActor aliases
    let scoped = sys.scoped();
    let sid = scoped.watch(&live_worker);
    scoped.unwatch(sid);
    let snid = scoped.watch_node(NodeId::new(0xCAFE));
    scoped.unwatch_node(snid);
    assert_eq!(scoped.active_pending_requests(), 0);
    drop(scoped);

    // 5. ActorCompanion aliases
    let (_comp_ref, mut comp) = sys.spawn_companion::<WorkerProto>(None).unwrap();
    let short = sys
        .spawn_ready(WorkerActor {
            gate: Arc::new(tokio::sync::Notify::new()),
        })
        .await
        .unwrap();
    let mid_cancel = comp.watch_urgent(&live_worker);
    comp.unwatch(mid_cancel);
    let mid_watch = comp.watch(&short);
    client.mail(QuitNormal).send(&short).unwrap();
    match comp.next().await.expect("expected WatchedDown") {
        CompanionEvent::WatchedDown(d) => {
            assert_eq!(d.monitor_id, mid_watch);
            assert_eq!(d.source, short.addr());
        }
        other => panic!("unexpected companion event: {other:?}"),
    }
    comp.close(ExitReason::Normal);

    // 6. Probe aliases (`feature = "test-util"`)
    #[cfg(feature = "test-util")]
    {
        let probe = raf::test_util::Probe::<WorkerProto>::spawn(&sys).unwrap();
        let p_cancel = probe.watch_urgent(&live_worker);
        probe.unwatch(p_cancel);
        let short2 = sys
            .spawn_ready(WorkerActor {
                gate: Arc::new(tokio::sync::Notify::new()),
            })
            .await
            .unwrap();
        let p_mid = probe.watch(&short2);
        client.mail(QuitNormal).send(&short2).unwrap();
        let d = probe.wait_down(Duration::from_secs(2)).await;
        assert_eq!(d.monitor_id, p_mid);
        assert_eq!(d.source, short2.addr());
    }

    drop(ev);
    drop(blk);
    drop(live_worker);
    sys.shutdown().await.unwrap();
}

/// `WL-P2` & `WL-P6`: verifies remote actor `watch`/`unwatch` (zero-alloc weak proxy
/// cleanup on local exit & unwatch) and peer-isolated `NodeMonitorIndex` disconnect fan-out.
#[cfg(feature = "remote")]
#[tokio::test]
async fn wl_p2_and_p6_remote_watch_unwatch_and_node_monitor_peer_isolation() {
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};

    use raf::ListenConfig;

    #[derive(Protocol, Clone, Debug)]
    #[protocol(name = "test.wl.remote_echo", codec = "raf_binary", remote)]
    enum RemoteEchoProto {
        Ping,
    }
    struct RemoteEcho;
    impl Actor for RemoteEcho {
        type Protocol = RemoteEchoProto;
    }
    impl RemoteEchoProtoHandler for RemoteEcho {
        fn handle_ping(&mut self, _ctx: &mut Context<Self>) {}
    }

    #[derive(Clone, Debug)]
    struct WatchAndUnwatchReq(ActorRef<RemoteEchoProto>);

    #[derive(Clone, Debug)]
    struct WatchKeepReq(ActorRef<RemoteEchoProto>);

    #[derive(Protocol, Clone, Debug)]
    #[protocol(name = "test.wl.remote_watcher")]
    enum RemoteWatcherProto {
        #[request(reply = ())]
        WatchAndUnwatch(WatchAndUnwatchReq),
        #[request(reply = ())]
        WatchKeep(WatchKeepReq),
    }

    struct RemoteWatcherActor {
        downs: Arc<AtomicUsize>,
    }
    impl Actor for RemoteWatcherActor {
        type Protocol = RemoteWatcherProto;
        fn on_watched_down(&mut self, _ctx: &mut Context<Self>, _down: Down) {
            self.downs.fetch_add(1, Ordering::SeqCst);
        }
    }
    impl RemoteWatcherProtoHandler for RemoteWatcherActor {
        fn handle_watch_and_unwatch(&mut self, ctx: &mut Context<Self>, msg: WatchAndUnwatchReq) {
            let id = ctx.watch(&msg.0);
            ctx.unwatch(id);
        }
        fn handle_watch_keep(&mut self, ctx: &mut Context<Self>, msg: WatchKeepReq) {
            let _ = ctx.watch(&msg.0);
        }
    }

    let sys_a = ActorSystem::new(ActorSystemConfig::default()).unwrap();
    let sys_b = ActorSystem::new(ActorSystemConfig::default()).unwrap();
    let sys_c = ActorSystem::new(ActorSystemConfig::default()).unwrap();

    let b_actor = sys_b.spawn_ready(RemoteEcho).await.unwrap();
    let ep_b = sys_b
        .publish(
            b_actor.clone(),
            ListenConfig::tcp(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)),
        )
        .await
        .unwrap();
    let c_actor = sys_c.spawn_ready(RemoteEcho).await.unwrap();
    let ep_c = sys_c
        .publish(
            c_actor.clone(),
            ListenConfig::tcp(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)),
        )
        .await
        .unwrap();

    let proxy_b = sys_a
        .remote_actor::<RemoteEchoProto>(ep_b.addr)
        .await
        .unwrap();
    let proxy_c = sys_a
        .remote_actor::<RemoteEchoProto>(ep_c.addr)
        .await
        .unwrap();

    let client_a = sys_a.async_client();

    // 1. `WL-P2`: Local actor watches + unwatches remote proxy (no Down on remote exit),
    //    then a second actor watches remote proxy and receives Down when remote dies.
    let downs1 = Arc::new(AtomicUsize::new(0));
    let w1 = sys_a
        .spawn_ready(RemoteWatcherActor {
            downs: Arc::clone(&downs1),
        })
        .await
        .unwrap();
    client_a
        .mail(WatchAndUnwatchReq(proxy_b.clone()))
        .request(&w1, Duration::from_secs(5))
        .await
        .unwrap();

    let downs2 = Arc::new(AtomicUsize::new(0));
    let w2 = sys_a
        .spawn_ready(RemoteWatcherActor {
            downs: Arc::clone(&downs2),
        })
        .await
        .unwrap();
    client_a
        .mail(WatchKeepReq(proxy_b.clone()))
        .request(&w2, Duration::from_secs(5))
        .await
        .unwrap();

    b_actor.kill();
    let dl = Instant::now() + Duration::from_secs(3);
    while downs2.load(Ordering::SeqCst) < 1 && Instant::now() < dl {
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert_eq!(downs2.load(Ordering::SeqCst), 1);
    assert_eq!(downs1.load(Ordering::SeqCst), 0);

    // 2. `WL-P6`: `NodeMonitorIndex` peer isolation — register monitors on BOTH node B
    //    and node C, disconnect node C, verify ONLY node C's monitor fires while node B's
    //    monitor stays pending until cleanly cancelled via `unwatch_node`.
    let mon_b = client_a.watch_node(sys_b.node_id());
    let mon_c = client_a.watch_node(sys_c.node_id());

    drop(proxy_c);
    drop(c_actor);
    sys_c.shutdown().await.unwrap();

    let nd_c = tokio::time::timeout(Duration::from_secs(3), client_a.wait_node_down(mon_c))
        .await
        .expect("node C disconnect must fire NodeDown promptly")
        .expect("NodeDown outcome");
    assert_eq!(nd_c.node_id, sys_c.node_id());

    // Node B's monitor must NOT have fired.
    assert!(
        tokio::time::timeout(Duration::from_millis(60), client_a.wait_node_down(mon_b))
            .await
            .is_err(),
        "node B monitor must stay pending while node B remains connected"
    );
    client_a.unwatch_node(mon_b);
    assert_eq!(client_a.active_pending_requests(), 0);

    drop(w1);
    drop(w2);
    drop(proxy_b);
    sys_a.shutdown().await.unwrap();
    sys_b.shutdown().await.unwrap();
}
