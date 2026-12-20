#![cfg(feature = "macros")]

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use raf::{
    Actor, ActorAddr, ActorRef, ActorSystem, ActorSystemConfig, BlockingActor, BlockingCtx,
    BlockingEvent, BlockingOptions, BroadcastActor, BroadcastMessage, BroadcastReport, Context,
    ErrorCode, ExitReason, GroupRef, Multicaster, Protocol, ProtocolId, RAF_BROADCAST_MAGIC,
    anon_mail, const_mix64,
};
use tokio::sync::{Notify, oneshot};

// ── Protocols ────────────────────────────────────────────────────────────────

/// Non-Clone payload proving zero-copy `Arc<P>` / `Shared<T>` broadcast fan-out!
#[derive(Debug)]
struct MarketTick {
    symbol: String,
    price_cents: i64,
}

#[derive(Debug)]
struct GetReceivedCount;

#[derive(Debug)]
struct BlockOnGate(oneshot::Receiver<()>);

#[derive(Debug, Protocol)]
#[protocol(name = "test.regmulti.feed", async)]
enum FeedProto {
    #[broadcast]
    Tick(MarketTick),
    #[request(reply = usize)]
    GetCount(GetReceivedCount),
    BlockOnGate(BlockOnGate),
    QuitNow,
}

#[derive(Debug, Protocol)]
#[protocol(name = "test.regmulti.other")]
#[allow(dead_code)]
enum OtherProto {
    Noop,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct ObservedTick {
    symbol: String,
    price_cents: i64,
    sender: Option<ActorAddr>,
    broadcaster: Option<ActorAddr>,
}

struct FeedSubscriber {
    ticks: Arc<Mutex<Vec<ObservedTick>>>,
    exited: Option<Arc<AtomicBool>>,
    exit_notify: Option<Arc<Notify>>,
}

impl Actor for FeedSubscriber {
    type Protocol = FeedProto;

    fn on_exit(&mut self, _ctx: &mut Context<Self>, _reason: ExitReason) {
        if let Some(ref flag) = self.exited {
            flag.store(true, Ordering::SeqCst);
        }
        if let Some(ref n) = self.exit_notify {
            n.notify_waiters();
        }
    }
}

impl FeedProtoHandler for FeedSubscriber {
    async fn handle_tick(&mut self, ctx: &mut Context<Self>, msg: &MarketTick) {
        self.ticks.lock().unwrap().push(ObservedTick {
            symbol: msg.symbol.clone(),
            price_cents: msg.price_cents,
            sender: ctx.sender(),
            broadcaster: ctx.broadcaster(),
        });
    }

    async fn handle_get_count(
        &mut self,
        _ctx: &mut Context<Self>,
        _msg: GetReceivedCount,
    ) -> usize {
        self.ticks.lock().unwrap().len()
    }

    async fn handle_block_on_gate(&mut self, _ctx: &mut Context<Self>, msg: BlockOnGate) {
        let _ = msg.0.await;
    }

    async fn handle_quit_now(&mut self, ctx: &mut Context<Self>) {
        ctx.quit(ExitReason::Normal);
    }
}

struct BlockingFeedSubscriber {
    ticks: Arc<Mutex<Vec<ObservedTick>>>,
}

impl BlockingActor for BlockingFeedSubscriber {
    type Protocol = FeedProto;

    fn run(&mut self, ctx: &mut BlockingCtx<Self>) {
        loop {
            match ctx.receive() {
                BlockingEvent::Message(FeedProtoBlockingMessage::Tick(shared_tick)) => {
                    self.ticks.lock().unwrap().push(ObservedTick {
                        symbol: shared_tick.symbol.clone(),
                        price_cents: shared_tick.price_cents,
                        sender: ctx.sender(),
                        broadcaster: ctx.broadcaster(),
                    });
                }
                BlockingEvent::Message(FeedProtoBlockingMessage::GetCount(_, promise)) => {
                    promise.deliver(self.ticks.lock().unwrap().len());
                }
                BlockingEvent::Message(FeedProtoBlockingMessage::BlockOnGate(_)) => {}
                BlockingEvent::Message(FeedProtoBlockingMessage::QuitNow) => {
                    ctx.quit(ExitReason::Normal);
                }
                BlockingEvent::Stop(_) => break,
                _ => {}
            }
        }
    }
}

// ── Publisher Actor Embedding Multicaster + Publishing to BroadcastActor ─────

#[derive(Debug)]
struct EmbedSubscribe(ActorRef<FeedProto>);

#[derive(Debug)]
struct EmbedPush(MarketTick, oneshot::Sender<BroadcastReport>);

#[derive(Debug)]
struct ForwardToGroup(GroupRef<FeedProto>, MarketTick);

#[derive(Debug, Protocol)]
#[protocol(name = "test.regmulti.publisher")]
enum PublisherProto {
    EmbedSubscribe(EmbedSubscribe),
    EmbedPush(EmbedPush),
    ForwardToGroup(ForwardToGroup),
}

struct PublisherActor {
    multicaster: Multicaster<FeedProto>,
}

impl Actor for PublisherActor {
    type Protocol = PublisherProto;
}

impl PublisherProtoHandler for PublisherActor {
    fn handle_embed_subscribe(&mut self, _ctx: &mut Context<Self>, msg: EmbedSubscribe) {
        let _ = self.multicaster.subscribe(msg.0);
    }

    fn handle_embed_push(&mut self, ctx: &mut Context<Self>, msg: EmbedPush) {
        let report = self.multicaster.push_msg_from(ctx, msg.0);
        let _ = msg.1.send(report);
    }

    fn handle_forward_to_group(&mut self, ctx: &mut Context<Self>, msg: ForwardToGroup) {
        ctx.mail(BroadcastMessage::publish_msg(msg.1))
            .send(&msg.0)
            .unwrap();
    }
}

// ── S17 Tests ────────────────────────────────────────────────────────────────

#[tokio::test]
async fn two_tier_registry_name_table_aliases_keepalive_and_weak_endpoint_directory() {
    let sys = ActorSystem::new(ActorSystemConfig::default()).unwrap();
    assert_eq!(sys.endpoint_directory_len(), 0);

    let exited = Arc::new(AtomicBool::new(false));
    let exit_notify = Arc::new(Notify::new());
    let wait_exit = exit_notify.notified();
    tokio::pin!(wait_exit);
    wait_exit.as_mut().enable();

    let sub1 = sys
        .spawn_ready(FeedSubscriber {
            ticks: Arc::new(Mutex::new(Vec::new())),
            exited: Some(Arc::clone(&exited)),
            exit_notify: Some(Arc::clone(&exit_notify)),
        })
        .await
        .unwrap();
    let sub1_addr = sub1.addr();

    let sub2 = sys
        .spawn_ready(FeedSubscriber {
            ticks: Arc::new(Mutex::new(Vec::new())),
            exited: None,
            exit_notify: None,
        })
        .await
        .unwrap();

    // 1. Weak EndpointDirectory finds live actors & validates protocol, never matching external endpoints!
    assert_eq!(sys.find::<FeedProto>(sub1_addr), Some(sub1.clone()));
    assert!(sys.find::<OtherProto>(sub1_addr).is_none());

    let client = sys.async_client();
    assert!(sys.find::<FeedProto>(client.addr()).is_none());
    drop(client);

    // 2. Strong NameTable supports multiple aliases, conflict rejection, protocol mismatch check, and keepalive!
    sys.register("feed.v1", sub1.clone()).unwrap();
    sys.register("feed.stable", sub1.clone()).unwrap();
    // Re-registering same name to SAME actor is idempotent Ok(())
    sys.register("feed.v1", sub1.clone()).unwrap();
    // Registering occupied name to DIFFERENT actor returns AlreadyRegistered!
    assert_eq!(
        sys.register("feed.v1", sub2.clone()).unwrap_err().code,
        ErrorCode::AlreadyRegistered
    );
    // Lookup with wrong protocol returns ProtocolMismatch!
    assert_eq!(
        sys.lookup::<OtherProto>("feed.v1").unwrap_err().code,
        ErrorCode::ProtocolMismatch
    );
    assert_eq!(
        sys.lookup::<FeedProto>("feed.stable").unwrap(),
        Some(sub1.clone())
    );
    assert_eq!(sys.lookup::<FeedProto>("nonexistent").unwrap(), None);

    // Dropping caller's ActorRef does NOT kill sub1 while registered in NameTable!
    drop(sub1);
    tokio::time::sleep(Duration::from_millis(20)).await;
    assert!(!exited.load(Ordering::SeqCst));
    assert!(sys.find::<FeedProto>(sub1_addr).is_some());

    // Unregistering first alias leaves second alias keeping sub1 alive!
    sys.unregister("feed.v1").unwrap();
    assert!(sys.lookup::<FeedProto>("feed.v1").unwrap().is_none());
    assert!(sys.lookup::<FeedProto>("feed.stable").unwrap().is_some());
    assert!(!exited.load(Ordering::SeqCst));

    // Unregistering last alias drops last strong ref -> Unreachable GC runs (AND EndpointDirectory does NOT block it!)
    sys.unregister("feed.stable").unwrap();
    if !exited.load(Ordering::SeqCst) {
        tokio::time::timeout(Duration::from_secs(2), wait_exit)
            .await
            .expect("actor should exit Unreachable once unregistered and unreferenced");
    }
    assert!(exited.load(Ordering::SeqCst));
    let deadline = Instant::now() + Duration::from_secs(2);
    while sys.find::<FeedProto>(sub1_addr).is_some() && Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(2)).await;
    }
    assert!(sys.find::<FeedProto>(sub1_addr).is_none());

    // 3. Multi-alias auto-cleanup when actor exits explicitly via Quit!
    let sub2_addr = sub2.addr();
    sys.register("alias.a", sub2.clone()).unwrap();
    sys.register("alias.b", sub2.clone()).unwrap();
    anon_mail(FeedProto::QuitNow).send(&sub2).unwrap();
    drop(sub2);
    let deadline = Instant::now() + Duration::from_secs(2);
    while (sys.lookup::<FeedProto>("alias.a").unwrap().is_some()
        || sys.lookup::<FeedProto>("alias.b").unwrap().is_some()
        || sys.find::<FeedProto>(sub2_addr).is_some())
        && Instant::now() < deadline
    {
        tokio::time::sleep(Duration::from_millis(2)).await;
    }
    assert!(sys.lookup::<FeedProto>("alias.a").unwrap().is_none());
    assert!(sys.lookup::<FeedProto>("alias.b").unwrap().is_none());
    assert!(sys.find::<FeedProto>(sub2_addr).is_none());

    // 4. BlockingActor is also findable by ActorAddr in EndpointDirectory!
    let b_ticks = Arc::new(Mutex::new(Vec::new()));
    let blocking = sys
        .spawn_blocking_ready(
            BlockingFeedSubscriber {
                ticks: Arc::clone(&b_ticks),
            },
            BlockingOptions::default(),
        )
        .await
        .unwrap();
    assert_eq!(
        sys.find::<FeedProto>(blocking.addr()),
        Some(blocking.clone())
    );
    drop(blocking);

    sys.shutdown().await.unwrap();
    assert_eq!(sys.endpoint_directory_len(), 0);
}

#[tokio::test]
async fn multicaster_strong_keepalive_lazy_compaction_backpressure_and_broadcaster_origin() {
    let sys = ActorSystem::new(ActorSystemConfig::default()).unwrap();
    let client = sys.async_client();

    let t1 = Arc::new(Mutex::new(Vec::new()));
    let s1 = sys
        .spawn_ready(FeedSubscriber {
            ticks: Arc::clone(&t1),
            exited: None,
            exit_notify: None,
        })
        .await
        .unwrap();

    let t2 = Arc::new(Mutex::new(Vec::new()));
    let s2 = sys
        .spawn_ready(FeedSubscriber {
            ticks: Arc::clone(&t2),
            exited: None,
            exit_notify: None,
        })
        .await
        .unwrap();

    // Bounded capacity=1 subscriber to verify MailboxFull skipping without blocking healthy peers!
    let t_full = Arc::new(Mutex::new(Vec::new()));
    let s_full = sys
        .spawn_ready_with_capacity(
            FeedSubscriber {
                ticks: Arc::clone(&t_full),
                exited: None,
                exit_notify: None,
            },
            Some(1),
        )
        .await
        .unwrap();
    let (gate_tx, gate_rx) = oneshot::channel();
    anon_mail(BlockOnGate(gate_rx)).send(&s_full).unwrap();
    tokio::time::sleep(Duration::from_millis(10)).await;
    // Fill its 1-slot mailbox
    anon_mail(MarketTick {
        symbol: "FILLER".to_owned(),
        price_cents: 1,
    })
    .send(&s_full)
    .unwrap();

    // 1. Standalone Multicaster outside any actor (sender=None, broadcaster=None)
    let mut mc = Multicaster::<FeedProto>::new();
    assert!(mc.subscribe(s1.clone()));
    assert!(!mc.subscribe(s1.clone())); // duplicate ignored
    assert!(mc.subscribe(s2.clone()));
    assert!(mc.subscribe(s_full.clone()));
    assert_eq!(mc.len(), 3);

    // Drop external ref to s1 -> Multicaster holds strong ref so s1 stays alive!
    let s1_addr = s1.addr();
    drop(s1);

    let report = mc.push_msg(MarketTick {
        symbol: "BTC".to_owned(),
        price_cents: 9_000_000,
    });
    assert_eq!(
        report,
        BroadcastReport {
            accepted: 2,
            mailbox_full: 1,
            closed: 0,
            encode_failed: 0,
        }
    );

    // Verify s2 received tick with sender=None and broadcaster=None
    assert_eq!(
        client
            .mail(GetReceivedCount)
            .request(&s2, Duration::from_secs(5))
            .await
            .unwrap(),
        1
    );
    assert_eq!(
        t2.lock().unwrap()[0],
        ObservedTick {
            symbol: "BTC".to_owned(),
            price_cents: 9_000_000,
            sender: None,
            broadcaster: None,
        }
    );
    assert_eq!(t1.lock().unwrap().len(), 1);

    // 2. Quit s2 -> attach_on_terminate marks it terminated; next push lazily compacts it!
    anon_mail(FeedProto::QuitNow).send(&s2).unwrap();
    let deadline = Instant::now() + Duration::from_secs(2);
    while mc.len() > 2 && Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(2)).await;
    }
    assert_eq!(mc.len(), 2); // immediately reflects live count without on_watched_down!

    let report2 = mc.push_msg(MarketTick {
        symbol: "ETH".to_owned(),
        price_cents: 350_000,
    });
    assert_eq!(
        report2,
        BroadcastReport {
            accepted: 1,
            mailbox_full: 1,
            closed: 1,
            encode_failed: 0,
        }
    );
    // Subsequent push has closed == 0 because s2 was compacted out!
    let report3 = mc.push_msg(MarketTick {
        symbol: "SOL".to_owned(),
        price_cents: 20_000,
    });
    assert_eq!(
        report3,
        BroadcastReport {
            accepted: 1,
            mailbox_full: 1,
            closed: 0,
            encode_failed: 0,
        }
    );

    // Unsubscribe s1 cleanly
    assert!(mc.unsubscribe(s1_addr));
    assert!(!mc.unsubscribe(s1_addr));
    gate_tx.send(()).unwrap();
    drop(mc);

    // 3. Embedded Multicaster `push_msg_from(ctx, ...)` sets sender AND broadcaster = Some(pub.addr())!
    let t_embed = Arc::new(Mutex::new(Vec::new()));
    let sub_embed = sys
        .spawn_ready(FeedSubscriber {
            ticks: Arc::clone(&t_embed),
            exited: None,
            exit_notify: None,
        })
        .await
        .unwrap();
    let pub_actor = sys
        .spawn_ready(PublisherActor {
            multicaster: Multicaster::new(),
        })
        .await
        .unwrap();
    anon_mail(EmbedSubscribe(sub_embed.clone()))
        .send(&pub_actor)
        .unwrap();
    let (rep_tx, rep_rx) = oneshot::channel();
    anon_mail(EmbedPush(
        MarketTick {
            symbol: "NVDA".to_owned(),
            price_cents: 15_000,
        },
        rep_tx,
    ))
    .send(&pub_actor)
    .unwrap();
    assert_eq!(rep_rx.await.unwrap().accepted, 1);
    assert_eq!(
        client
            .mail(GetReceivedCount)
            .request(&sub_embed, Duration::from_secs(5))
            .await
            .unwrap(),
        1
    );
    assert_eq!(
        t_embed.lock().unwrap()[0],
        ObservedTick {
            symbol: "NVDA".to_owned(),
            price_cents: 15_000,
            sender: Some(pub_actor.addr()),
            broadcaster: Some(pub_actor.addr()),
        }
    );

    sys.shutdown().await.unwrap();
}

#[tokio::test]
async fn broadcast_actor_group_ref_protocol_id_derivation_and_sender_broadcaster_split() {
    // Verify deterministic const_mix64 ProtocolId derivation without type_name()!
    assert_eq!(
        BroadcastMessage::<FeedProto>::PROTOCOL_ID,
        ProtocolId::new(const_mix64(
            RAF_BROADCAST_MAGIC,
            FeedProto::PROTOCOL_ID.as_u64()
        ))
    );
    assert_ne!(
        BroadcastMessage::<FeedProto>::PROTOCOL_ID,
        BroadcastMessage::<OtherProto>::PROTOCOL_ID
    );

    let sys = ActorSystem::new(ActorSystemConfig::default()).unwrap();
    let client = sys.async_client();

    let group: GroupRef<FeedProto> = sys
        .spawn_ready(BroadcastActor::<FeedProto>::new())
        .await
        .unwrap();
    let pub_actor = sys
        .spawn_ready(PublisherActor {
            multicaster: Multicaster::new(),
        })
        .await
        .unwrap();

    // Subscribe BOTH an Event Actor and a BlockingActor to the BroadcastActor!
    let ev_ticks = Arc::new(Mutex::new(Vec::new()));
    let ev_sub = sys
        .spawn_ready(FeedSubscriber {
            ticks: Arc::clone(&ev_ticks),
            exited: None,
            exit_notify: None,
        })
        .await
        .unwrap();

    let blk_ticks = Arc::new(Mutex::new(Vec::new()));
    let blk_sub = sys
        .spawn_blocking_ready(
            BlockingFeedSubscriber {
                ticks: Arc::clone(&blk_ticks),
            },
            BlockingOptions::default(),
        )
        .await
        .unwrap();

    anon_mail(BroadcastMessage::Subscribe(ev_sub.clone()))
        .send(&group)
        .unwrap();
    anon_mail(BroadcastMessage::Subscribe(blk_sub.clone()))
        .send(&group)
        .unwrap();

    // Publish from `pub_actor` -> subscribers MUST observe:
    //   sender == Some(pub_actor.addr())  (original publisher preserved!)
    //   broadcaster == Some(group.addr()) (BroadcastActor recorded as broadcaster!)
    anon_mail(ForwardToGroup(
        group.clone(),
        MarketTick {
            symbol: "AAPL".to_owned(),
            price_cents: 22_000,
        },
    ))
    .send(&pub_actor)
    .unwrap();

    // Wait via request barrier on both subscribers
    let deadline = Instant::now() + Duration::from_secs(2);
    while (ev_ticks.lock().unwrap().is_empty() || blk_ticks.lock().unwrap().is_empty())
        && Instant::now() < deadline
    {
        tokio::time::sleep(Duration::from_millis(2)).await;
    }

    let expected = ObservedTick {
        symbol: "AAPL".to_owned(),
        price_cents: 22_000,
        sender: Some(pub_actor.addr()),
        broadcaster: Some(group.addr()),
    };
    assert_eq!(ev_ticks.lock().unwrap()[0], expected);
    assert_eq!(blk_ticks.lock().unwrap()[0], expected);

    // Unsubscribe ev_sub -> next publish reaches ONLY blk_sub!
    anon_mail(BroadcastMessage::Unsubscribe(ev_sub.addr()))
        .send(&group)
        .unwrap();
    anon_mail(ForwardToGroup(
        group.clone(),
        MarketTick {
            symbol: "GOOG".to_owned(),
            price_cents: 19_000,
        },
    ))
    .send(&pub_actor)
    .unwrap();

    let deadline = Instant::now() + Duration::from_secs(2);
    while blk_ticks.lock().unwrap().len() < 2 && Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(2)).await;
    }
    assert_eq!(
        client
            .mail(GetReceivedCount)
            .request(&ev_sub, Duration::from_secs(5))
            .await
            .unwrap(),
        1
    );
    assert_eq!(blk_ticks.lock().unwrap().len(), 2);

    sys.shutdown().await.unwrap();
}

#[tokio::test]
async fn g2_broadcast_actor_and_multicaster_propagate_urgent_priority_and_blocking_helper() {
    let sys = ActorSystem::new(ActorSystemConfig::default()).unwrap();
    let client = sys.async_client();

    // 1. BroadcastActor preserves `.urgent()` (`Priority::High`) end-to-end so urgent
    //    broadcasts preempt already-queued Normal broadcasts at the subscriber!
    let paused_ticks = Arc::new(Mutex::new(Vec::new()));
    let paused_sub = sys
        .spawn_ready(FeedSubscriber {
            ticks: Arc::clone(&paused_ticks),
            exited: None,
            exit_notify: None,
        })
        .await
        .unwrap();
    let obs_ticks = Arc::new(Mutex::new(Vec::new()));
    let obs_sub = sys
        .spawn_ready(FeedSubscriber {
            ticks: Arc::clone(&obs_ticks),
            exited: None,
            exit_notify: None,
        })
        .await
        .unwrap();

    let group: GroupRef<FeedProto> = sys
        .spawn_ready(BroadcastActor::<FeedProto>::new())
        .await
        .unwrap();
    client
        .mail(BroadcastMessage::Subscribe(paused_sub.clone()))
        .send(&group)
        .unwrap();
    client
        .mail(BroadcastMessage::Subscribe(obs_sub.clone()))
        .send(&group)
        .unwrap();

    // Pause `paused_sub` inside `handle_block_on_gate` using a deterministic request barrier first.
    let _ = client
        .mail(GetReceivedCount)
        .request(&paused_sub, Duration::from_secs(5))
        .await
        .unwrap();
    let (gate_tx, gate_rx) = oneshot::channel();
    let gate_entered = Arc::new(Notify::new());
    struct GatedSub {
        ticks: Arc<Mutex<Vec<String>>>,
        entered: Arc<Notify>,
    }
    impl Actor for GatedSub {
        type Protocol = FeedProto;
    }
    impl FeedProtoHandler for GatedSub {
        async fn handle_tick(&mut self, _ctx: &mut Context<Self>, msg: &MarketTick) {
            self.ticks.lock().unwrap().push(msg.symbol.clone());
        }
        async fn handle_get_count(
            &mut self,
            _ctx: &mut Context<Self>,
            _msg: GetReceivedCount,
        ) -> usize {
            self.ticks.lock().unwrap().len()
        }
        async fn handle_block_on_gate(&mut self, _ctx: &mut Context<Self>, msg: BlockOnGate) {
            self.entered.notify_one();
            let _ = msg.0.await;
        }
        async fn handle_quit_now(&mut self, ctx: &mut Context<Self>) {
            ctx.quit(ExitReason::Normal);
        }
    }
    let gated_symbols = Arc::new(Mutex::new(Vec::new()));
    let gated_sub = sys
        .spawn_ready(GatedSub {
            ticks: Arc::clone(&gated_symbols),
            entered: Arc::clone(&gate_entered),
        })
        .await
        .unwrap();
    client
        .mail(BroadcastMessage::Subscribe(gated_sub.clone()))
        .send(&group)
        .unwrap();
    // Ensure Subscribe is processed on `group` before publishing.
    client
        .mail(BroadcastMessage::publish_msg(MarketTick {
            symbol: "WARMUP".to_owned(),
            price_cents: 0,
        }))
        .send(&group)
        .unwrap();
    while client
        .mail(GetReceivedCount)
        .request(&gated_sub, Duration::from_secs(5))
        .await
        .unwrap()
        < 1
    {
        tokio::task::yield_now().await;
    }
    gated_symbols.lock().unwrap().clear();

    // Park `gated_sub` deterministically inside `handle_block_on_gate`.
    client.mail(BlockOnGate(gate_rx)).send(&gated_sub).unwrap();
    gate_entered.notified().await;

    // Publish NORMAL then URGENT through `BroadcastActor`.
    // Wait until `obs_sub` has received the NORMAL tick before sending URGENT so
    // `BroadcastActor` fans out NORMAL first, then URGENT!
    client
        .mail(BroadcastMessage::publish_msg(MarketTick {
            symbol: "NORMAL".to_owned(),
            price_cents: 1,
        }))
        .send(&group)
        .unwrap();
    while client
        .mail(GetReceivedCount)
        .request(&obs_sub, Duration::from_secs(5))
        .await
        .unwrap()
        < 2
    {
        tokio::task::yield_now().await;
    }
    client
        .mail(BroadcastMessage::publish_msg(MarketTick {
            symbol: "URGENT".to_owned(),
            price_cents: 2,
        }))
        .urgent()
        .send(&group)
        .unwrap();
    while client
        .mail(GetReceivedCount)
        .request(&obs_sub, Duration::from_secs(5))
        .await
        .unwrap()
        < 3
    {
        tokio::task::yield_now().await;
    }

    // Release gate: `gated_sub` MUST dequeue `URGENT` BEFORE `NORMAL`!
    gate_tx.send(()).unwrap();
    while client
        .mail(GetReceivedCount)
        .request(&gated_sub, Duration::from_secs(5))
        .await
        .unwrap()
        < 2
    {
        tokio::task::yield_now().await;
    }
    assert_eq!(
        *gated_symbols.lock().unwrap(),
        vec!["URGENT".to_owned(), "NORMAL".to_owned()],
        "G2: BroadcastActor must preserve Priority::High so urgent broadcasts preempt Normal"
    );

    // 2. Direct `Multicaster::push_msg_urgent` also preempts `Normal`!
    gated_symbols.lock().unwrap().clear();
    let (gate2_tx, gate2_rx) = oneshot::channel();
    client.mail(BlockOnGate(gate2_rx)).send(&gated_sub).unwrap();
    gate_entered.notified().await;

    let mut mc = Multicaster::<FeedProto>::new();
    assert!(mc.subscribe(gated_sub.clone()));
    assert_eq!(
        mc.push_msg(MarketTick {
            symbol: "MC_NORMAL".to_owned(),
            price_cents: 10,
        })
        .accepted,
        1
    );
    assert_eq!(
        mc.push_msg_urgent(MarketTick {
            symbol: "MC_URGENT".to_owned(),
            price_cents: 20,
        })
        .accepted,
        1
    );
    gate2_tx.send(()).unwrap();
    while client
        .mail(GetReceivedCount)
        .request(&gated_sub, Duration::from_secs(5))
        .await
        .unwrap()
        < 2
    {
        tokio::task::yield_now().await;
    }
    assert_eq!(
        *gated_symbols.lock().unwrap(),
        vec!["MC_URGENT".to_owned(), "MC_NORMAL".to_owned()]
    );

    drop(mc);
    drop(paused_sub);
    sys.shutdown().await.unwrap();
}

// ── S45: Multicaster & BroadcastActor single-encode remote broadcast cache ──

#[cfg(feature = "remote")]
mod s45_remote_multicast {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use bytes::BytesMut;
    use raf::codec::{DecodeCtx, EncodeCtx, WireDecode, WireEncode};
    use raf::{ActorError, ConnectConfig, DeterministicIdentityGenerator, ErrorCode, ListenConfig};

    static S45_ENCODE_CALLS: AtomicUsize = AtomicUsize::new(0);

    #[derive(Clone, Debug, PartialEq, Eq)]
    struct CountedTick(u64);

    impl WireEncode for CountedTick {
        fn wire_encode(
            &self,
            dst: &mut BytesMut,
            _ctx: &mut EncodeCtx<'_>,
        ) -> Result<(), ActorError> {
            S45_ENCODE_CALLS.fetch_add(1, Ordering::SeqCst);
            dst.extend_from_slice(&self.0.to_le_bytes());
            Ok(())
        }
    }

    impl WireDecode for CountedTick {
        fn wire_decode(src: &mut &[u8], _ctx: &mut DecodeCtx<'_>) -> Result<Self, ActorError> {
            if src.len() < 8 {
                return Err(ActorError::new(ErrorCode::SerializationFailed));
            }
            let mut buf = [0u8; 8];
            buf.copy_from_slice(&src[..8]);
            *src = &src[8..];
            Ok(Self(u64::from_le_bytes(buf)))
        }
    }

    #[derive(Clone, Debug, Protocol)]
    #[protocol(
        name = "raf.test.s45.counted_broadcast",
        version = 1,
        remote,
        codec = "raf_binary"
    )]
    enum CountedBroadcastProto {
        #[broadcast]
        Tick(CountedTick),
    }

    struct CountedSubscriber {
        received: Arc<Mutex<Vec<u64>>>,
    }

    impl Actor for CountedSubscriber {
        type Protocol = CountedBroadcastProto;
    }

    impl CountedBroadcastProtoHandler for CountedSubscriber {
        fn handle_tick(&mut self, _ctx: &mut Context<Self>, msg: &CountedTick) {
            self.received.lock().unwrap().push(msg.0);
        }
    }

    #[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
    struct GetAllSubscribers;

    #[derive(Clone, Debug, serde::Serialize, serde::Deserialize, Protocol)]
    #[protocol(name = "raf.test.s45.sub_directory", version = 1, remote)]
    enum SubDirectoryProto {
        #[request(reply = Vec<ActorRef<CountedBroadcastProto>>)]
        GetAllSubscribers(GetAllSubscribers),
    }

    struct SubDirectoryActor {
        subs: Vec<ActorRef<CountedBroadcastProto>>,
    }

    impl Actor for SubDirectoryActor {
        type Protocol = SubDirectoryProto;
    }

    impl SubDirectoryProtoHandler for SubDirectoryActor {
        fn handle_get_all_subscribers(
            &mut self,
            _ctx: &mut Context<Self>,
            _msg: GetAllSubscribers,
        ) -> Vec<ActorRef<CountedBroadcastProto>> {
            self.subs.clone()
        }
    }

    #[tokio::test]
    async fn s45_multicaster_and_broadcast_actor_single_encode_for_ten_remote_proxies() {
        let sub_sys = ActorSystem::new(ActorSystemConfig {
            application_id: raf::ApplicationId::new(0x5451),
            node_id_generator: Some(DeterministicIdentityGenerator::new(801, 8001).into_arc()),
            ..Default::default()
        })
        .unwrap();
        let pub_sys = ActorSystem::new(ActorSystemConfig {
            application_id: raf::ApplicationId::new(0x5451),
            node_id_generator: Some(DeterministicIdentityGenerator::new(802, 8002).into_arc()),
            ..Default::default()
        })
        .unwrap();

        let ep = sub_sys
            .open(ListenConfig::tcp("127.0.0.1:0".parse().unwrap()))
            .await
            .unwrap();
        let mut received_vecs = Vec::with_capacity(10);
        let mut sub_refs = Vec::with_capacity(10);
        for idx in 0..10 {
            let log = Arc::new(Mutex::new(Vec::new()));
            let sub = sub_sys
                .spawn_ready(CountedSubscriber {
                    received: Arc::clone(&log),
                })
                .await
                .unwrap();
            sub_sys
                .publish_named(format!("sub-{idx}"), sub.clone(), ep)
                .await
                .unwrap();
            received_vecs.push(log);
            sub_refs.push(sub);
        }

        let dir = sub_sys
            .spawn_ready(SubDirectoryActor { subs: sub_refs })
            .await
            .unwrap();
        sub_sys.publish(dir, ep).await.unwrap();

        // Connect from pub_sys and pull all 10 remote proxies!
        let dir_proxy = pub_sys
            .remote_actor::<SubDirectoryProto>(ConnectConfig::tcp(ep.addr))
            .await
            .unwrap();
        let ac = pub_sys.async_client();
        let remote_proxies = ac
            .mail(GetAllSubscribers)
            .request(&dir_proxy, Duration::from_secs(5))
            .await
            .unwrap();
        assert_eq!(remote_proxies.len(), 10);

        // 1. Standalone Multicaster with 10 remote proxies + 1 local subscriber:
        //    encodes strictly ONCE!
        let local_log = Arc::new(Mutex::new(Vec::new()));
        let local_sub = pub_sys
            .spawn_ready(CountedSubscriber {
                received: Arc::clone(&local_log),
            })
            .await
            .unwrap();

        let mut mc = Multicaster::<CountedBroadcastProto>::new();
        assert!(mc.subscribe(local_sub));
        for rp in &remote_proxies {
            assert!(mc.subscribe(rp.clone()));
        }

        S45_ENCODE_CALLS.store(0, Ordering::SeqCst);
        let rep = mc.push_msg(CountedTick(777));
        assert_eq!(rep.accepted, 11);
        assert_eq!(rep.mailbox_full, 0);
        assert_eq!(rep.closed, 0);
        assert_eq!(
            S45_ENCODE_CALLS.load(Ordering::SeqCst),
            1,
            "Multicaster MUST encode a remote broadcast message strictly ONCE for 10 remote proxies"
        );

        let deadline = Instant::now() + Duration::from_secs(3);
        while (local_log.lock().unwrap().is_empty()
            || received_vecs.iter().any(|v| v.lock().unwrap().is_empty()))
            && Instant::now() < deadline
        {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert_eq!(*local_log.lock().unwrap(), vec![777]);
        for (idx, v) in received_vecs.iter().enumerate() {
            assert_eq!(*v.lock().unwrap(), vec![777], "remote sub #{idx}");
        }

        // 2. BroadcastActor with 10 remote proxies: also encodes strictly ONCE!
        let group: GroupRef<CountedBroadcastProto> = pub_sys
            .spawn_ready(BroadcastActor::<CountedBroadcastProto>::new())
            .await
            .unwrap();
        for rp in &remote_proxies {
            anon_mail(BroadcastMessage::Subscribe(rp.clone()))
                .send(&group)
                .unwrap();
        }
        tokio::time::sleep(Duration::from_millis(20)).await;

        S45_ENCODE_CALLS.store(0, Ordering::SeqCst);
        anon_mail(BroadcastMessage::Publish(Arc::new(
            CountedBroadcastProto::Tick(CountedTick(888)),
        )))
        .send(&group)
        .unwrap();

        let deadline = Instant::now() + Duration::from_secs(3);
        while received_vecs.iter().any(|v| v.lock().unwrap().len() < 2) && Instant::now() < deadline
        {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert_eq!(
            S45_ENCODE_CALLS.load(Ordering::SeqCst),
            1,
            "BroadcastActor MUST encode a remote broadcast message strictly ONCE for 10 remote proxies"
        );
        for (idx, v) in received_vecs.iter().enumerate() {
            assert_eq!(*v.lock().unwrap(), vec![777, 888], "remote sub #{idx}");
        }

        drop(mc);
        drop(remote_proxies);
        drop(dir_proxy);
        pub_sys.shutdown().await.unwrap();
        sub_sys.shutdown().await.unwrap();
    }

    #[derive(Clone, Debug, PartialEq, Eq, raf::WireCodec)]
    struct SizedPayload {
        tag: u32,
        data: bytes::Bytes,
    }

    #[derive(Clone, Debug, Protocol)]
    #[protocol(
        name = "raf.test.g4_g6.sized_bcast",
        version = 1,
        remote,
        codec = "raf_binary"
    )]
    enum SizedBcastProto {
        #[broadcast]
        Blob(SizedPayload),
    }

    struct SizedSub {
        tx: tokio::sync::mpsc::UnboundedSender<(u32, usize, Option<ActorAddr>, Option<ActorAddr>)>,
    }
    impl Actor for SizedSub {
        type Protocol = SizedBcastProto;
    }
    impl SizedBcastProtoHandler for SizedSub {
        fn handle_blob(&mut self, ctx: &mut Context<Self>, msg: &SizedPayload) {
            let _ = self
                .tx
                .send((msg.tag, msg.data.len(), ctx.sender(), ctx.broadcaster()));
        }
    }

    #[tokio::test]
    async fn g4_and_gp3_routed_broadcast_frame_too_large_reports_encode_failed_without_evicting() {
        let mk_sys = |node_id: u64, nonce: u64| {
            ActorSystem::new(ActorSystemConfig {
                application_id: raf::ApplicationId::new(0x6404),
                max_frame_size: 2048,
                allow_indirect_routing: true,
                max_route_hops: 4,
                node_id_generator: Some(
                    DeterministicIdentityGenerator::new(node_id, nonce).into_arc(),
                ),
                ..Default::default()
            })
            .unwrap()
        };
        let node_a = mk_sys(901, 9001);
        let node_b = mk_sys(902, 9002);
        let node_c = mk_sys(903, 9003);

        let ep_b = node_b
            .open(ListenConfig::tcp("127.0.0.1:0".parse().unwrap()))
            .await
            .unwrap();
        let ep_c = node_c
            .open(ListenConfig::tcp("127.0.0.1:0".parse().unwrap()))
            .await
            .unwrap();

        // Linear topology: A <-> B <-> C (no direct A <-> C connection).
        node_b.connect(ConnectConfig::tcp(ep_c.addr)).await.unwrap();
        node_a.connect(ConnectConfig::tcp(ep_b.addr)).await.unwrap();
        node_a
            .add_route(node_c.node_id(), node_b.node_id())
            .unwrap();
        node_c
            .add_route(node_a.node_id(), node_b.node_id())
            .unwrap();

        let (tx_b, mut rx_b) = tokio::sync::mpsc::unbounded_channel();
        let (tx_c, mut rx_c) = tokio::sync::mpsc::unbounded_channel();
        let sub_b = node_b.spawn_ready(SizedSub { tx: tx_b }).await.unwrap();
        let sub_c = node_c.spawn_ready(SizedSub { tx: tx_c }).await.unwrap();
        node_b
            .publish_named("sub_b", sub_b.clone(), ep_b)
            .await
            .unwrap();
        node_c
            .publish_named("sub_c", sub_c.clone(), ep_c)
            .await
            .unwrap();

        let proxy_b = node_a
            .remote_lookup::<SizedBcastProto>(node_b.node_id(), "sub_b")
            .await
            .unwrap();
        let proxy_c = node_a
            .remote_lookup::<SizedBcastProto>(node_c.node_id(), "sub_c")
            .await
            .unwrap();

        let mut mc = Multicaster::<SizedBcastProto>::new();
        assert!(mc.subscribe(proxy_b));
        assert!(mc.subscribe(proxy_c));

        // Direct OneWay overhead (no sender, no broadcaster) = 46 B; body = 4 (tag) + 4 (len) + N.
        // Choose N = 1985 => body = 1993 B:
        //   Direct total = 46 + 1993 = 2039 <= 2048 (OK!)
        //   Routed total = 31 + 38 + 1993 = 2062 > 2048 (FrameTooLarge!)
        let rep_edge = mc.push_msg(SizedPayload {
            tag: 1,
            data: bytes::Bytes::from(vec![0xAB; 1985]),
        });
        assert_eq!(rep_edge.accepted, 1, "direct subscriber B must accept");
        assert_eq!(
            rep_edge.encode_failed, 1,
            "G4: routed subscriber C exceeding max_frame_size must report encode_failed, not mailbox_full"
        );
        assert_eq!(rep_edge.mailbox_full, 0);
        assert_eq!(rep_edge.closed, 0);
        assert_eq!(mc.len(), 2, "G4: FrameTooLarge must NOT evict subscriber C");

        let got_b1 = tokio::time::timeout(Duration::from_secs(3), rx_b.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!((got_b1.0, got_b1.1), (1, 1985));

        // Follow-up broadcasts (< 1 KiB AND >= 1 KiB) MUST reach BOTH B and C!
        for &(tag, len) in &[(2u32, 128usize), (3u32, 1200usize)] {
            let rep = mc.push_msg(SizedPayload {
                tag,
                data: bytes::Bytes::from(vec![0xCD; len]),
            });
            assert_eq!(rep.accepted, 2);
            assert_eq!(rep.encode_failed, 0);
            let gb = tokio::time::timeout(Duration::from_secs(3), rx_b.recv())
                .await
                .unwrap()
                .unwrap();
            let gc = tokio::time::timeout(Duration::from_secs(3), rx_c.recv())
                .await
                .unwrap()
                .unwrap();
            assert_eq!((gb.0, gb.1), (tag, len));
            assert_eq!((gc.0, gc.1), (tag, len));
        }

        // Removing the route to C fast-fails immediately as `closed` without copying 1200 B.
        node_a.remove_route(node_c.node_id());
        let rep_noroute = mc.push_msg(SizedPayload {
            tag: 4,
            data: bytes::Bytes::from(vec![0xEF; 1200]),
        });
        assert_eq!(rep_noroute.accepted, 1);
        assert_eq!(rep_noroute.closed, 1);
        assert_eq!(mc.len(), 1);

        drop(mc);
        node_a.shutdown().await.unwrap();
        node_b.shutdown().await.unwrap();
        node_c.shutdown().await.unwrap();
    }

    #[tokio::test]
    async fn g5_remote_broadcast_loopback_clears_clamped_sender_instead_of_fabricating_peer_addr() {
        let mk_sys = |node_id: u64, nonce: u64| {
            ActorSystem::new(ActorSystemConfig {
                application_id: raf::ApplicationId::new(0x6505),
                node_id_generator: Some(
                    DeterministicIdentityGenerator::new(node_id, nonce).into_arc(),
                ),
                ..Default::default()
            })
            .unwrap()
        };
        let node_a = mk_sys(910, 9100);
        let node_b = mk_sys(920, 9200);

        let ep_a = node_a
            .open(ListenConfig::tcp("127.0.0.1:0".parse().unwrap()))
            .await
            .unwrap();
        let ep_b = node_b
            .open(ListenConfig::tcp("127.0.0.1:0".parse().unwrap()))
            .await
            .unwrap();

        let (tx_a, mut rx_a) = tokio::sync::mpsc::unbounded_channel();
        let sub_a = node_a.spawn_ready(SizedSub { tx: tx_a }).await.unwrap();
        node_a.publish(sub_a.clone(), ep_a).await.unwrap();

        let group_b = node_b
            .spawn_ready(BroadcastActor::<SizedBcastProto>::new())
            .await
            .unwrap();
        let group_b_addr = group_b.addr();
        node_b.publish(group_b.clone(), ep_b).await.unwrap();

        let remote_group_b = node_a
            .remote_actor::<BroadcastMessage<SizedBcastProto>>(ConnectConfig::tcp(ep_b.addr))
            .await
            .unwrap();
        let cli_a = node_a.async_client();

        // Node A subscribes `sub_a` (on Node A) to `group_b` (on Node B), then publishes from Node A!
        cli_a
            .mail(BroadcastMessage::Subscribe(sub_a.clone()))
            .send(&remote_group_b)
            .unwrap();
        cli_a
            .mail(BroadcastMessage::publish_msg(SizedPayload {
                tag: 55,
                data: bytes::Bytes::from_static(b"loopback"),
            }))
            .send(&remote_group_b)
            .unwrap();

        let (tag, len, sender, broadcaster) =
            tokio::time::timeout(Duration::from_secs(3), rx_a.recv())
                .await
                .expect("Node A subscriber must receive loopback broadcast from Node B group")
                .unwrap();
        assert_eq!((tag, len), (55, 8));
        assert_eq!(broadcaster, Some(group_b_addr));
        assert_eq!(
            sender, None,
            "G5: clamped loopback source_node must clear sender to None rather than fabricating (Node B, pub_a.actor_id)"
        );

        drop(remote_group_b);
        drop(cli_a);
        node_a.shutdown().await.unwrap();
        node_b.shutdown().await.unwrap();
    }

    #[tokio::test]
    async fn g6_and_gp2_remote_unsubscribe_uses_16b_addr_and_publish_preserves_plan() {
        use raf::codec::RemoteProtocol;

        // 1. GP2 + G6 plan verification: Unsubscribe is 16 exact bytes; Publish shifts
        //    inner plan by +4 while retaining `detached_tail_len` for `full_contiguous_hint`.
        let fake_addr = ActorAddr::new(raf::NodeId::new(9999), raf::ActorId::new(777));
        let unsub_plan = BroadcastMessage::<SizedBcastProto>::encode_plan(
            &BroadcastMessage::Unsubscribe(fake_addr),
        );
        assert_eq!(unsub_plan.contiguous_hint, Some(16));
        assert_eq!(unsub_plan.detached_tail_len, 0);

        let big_payload = SizedBcastProto::Blob(SizedPayload {
            tag: 9,
            data: bytes::Bytes::from(vec![0x11; 32 * 1024]),
        });
        let inner_plan = SizedBcastProto::encode_plan(&big_payload);
        let pub_plan = BroadcastMessage::<SizedBcastProto>::encode_plan(
            &BroadcastMessage::Publish(Arc::new(big_payload)),
        );
        assert_eq!(
            pub_plan.contiguous_hint,
            inner_plan.contiguous_hint.map(|h| h + 4)
        );
        assert_eq!(pub_plan.detached_tail_len, 32 * 1024);
        assert_eq!(
            pub_plan.full_contiguous_hint(),
            inner_plan.full_contiguous_hint().map(|h| h + 4)
        );

        // 2. Real 2-node remote Unsubscribe verification:
        //    - Unsubscribing an unknown 3rd-node ActorAddr creates ZERO proxies/connections on Node B.
        //    - Unsubscribing a local actor AFTER `unpublish()` still succeeds (no ExportTable needed!).
        let mk_sys = |node_id: u64, nonce: u64| {
            ActorSystem::new(ActorSystemConfig {
                application_id: raf::ApplicationId::new(0x6606),
                node_id_generator: Some(
                    DeterministicIdentityGenerator::new(node_id, nonce).into_arc(),
                ),
                ..Default::default()
            })
            .unwrap()
        };
        let node_a = mk_sys(930, 9300);
        let node_b = mk_sys(940, 9400);

        let ep_a = node_a
            .open(ListenConfig::tcp("127.0.0.1:0".parse().unwrap()))
            .await
            .unwrap();
        let ep_b = node_b
            .open(ListenConfig::tcp("127.0.0.1:0".parse().unwrap()))
            .await
            .unwrap();

        let (tx_a, mut rx_a) = tokio::sync::mpsc::unbounded_channel();
        let sub_a = node_a.spawn_ready(SizedSub { tx: tx_a }).await.unwrap();
        node_a.publish(sub_a.clone(), ep_a).await.unwrap();

        let (tx_b, mut rx_b) = tokio::sync::mpsc::unbounded_channel();
        let sub_b = node_b.spawn_ready(SizedSub { tx: tx_b }).await.unwrap();

        let group_b = node_b
            .spawn_ready(BroadcastActor::<SizedBcastProto>::new())
            .await
            .unwrap();
        node_b
            .async_client()
            .mail(BroadcastMessage::Subscribe(sub_b))
            .send(&group_b)
            .unwrap();
        node_b.publish(group_b.clone(), ep_b).await.unwrap();

        let remote_group_b = node_a
            .remote_actor::<BroadcastMessage<SizedBcastProto>>(ConnectConfig::tcp(ep_b.addr))
            .await
            .unwrap();
        let cli_a = node_a.async_client();

        // Send Unsubscribe for an unknown non-existent 3rd node (9999) + barrier publish.
        cli_a
            .mail(BroadcastMessage::Unsubscribe(fake_addr))
            .send(&remote_group_b)
            .unwrap();
        cli_a
            .mail(BroadcastMessage::publish_msg(SizedPayload {
                tag: 100,
                data: bytes::Bytes::from_static(b"ok"),
            }))
            .send(&remote_group_b)
            .unwrap();
        let got_b = tokio::time::timeout(Duration::from_secs(3), rx_b.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(got_b.0, 100);
        assert_eq!(
            node_b.active_connection_count(),
            1,
            "G6: Unsubscribe for unknown 3rd node must NOT trigger lazy dial"
        );

        // Subscribe sub_a, verify delivery, then unpublish sub_a FIRST and send Unsubscribe!
        cli_a
            .mail(BroadcastMessage::Subscribe(sub_a.clone()))
            .send(&remote_group_b)
            .unwrap();
        cli_a
            .mail(BroadcastMessage::publish_msg(SizedPayload {
                tag: 101,
                data: bytes::Bytes::from_static(b"hi"),
            }))
            .send(&remote_group_b)
            .unwrap();
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(3), rx_a.recv())
                .await
                .unwrap()
                .unwrap()
                .0,
            101
        );
        let _ = tokio::time::timeout(Duration::from_secs(3), rx_b.recv())
            .await
            .unwrap()
            .unwrap();

        node_a.unpublish(&sub_a).unwrap();
        // Even AFTER `unpublish(&sub_a)`, remote `BroadcastMessage::unsubscribe(&sub_a)`
        // MUST encode cleanly as 16B ActorAddr without `SerializationFailed` (`G6`)!
        cli_a
            .mail(BroadcastMessage::unsubscribe(&sub_a))
            .send(&remote_group_b)
            .expect("G6: remote Unsubscribe must succeed even after unpublish()");
        cli_a
            .mail(BroadcastMessage::publish_msg(SizedPayload {
                tag: 102,
                data: bytes::Bytes::from_static(b"after"),
            }))
            .send(&remote_group_b)
            .unwrap();
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(3), rx_b.recv())
                .await
                .unwrap()
                .unwrap()
                .0,
            102
        );
        assert!(rx_a.try_recv().is_err());

        drop(remote_group_b);
        drop(cli_a);
        node_a.shutdown().await.unwrap();
        node_b.shutdown().await.unwrap();
    }
}
