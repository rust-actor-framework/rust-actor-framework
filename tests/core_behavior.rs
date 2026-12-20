#![cfg(feature = "macros")]

use std::collections::HashSet;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context as TaskContext, Poll};
use std::time::Duration;

use futures_core::Stream;
use raf::prelude::*;

async fn wait_until(mut predicate: impl FnMut() -> bool) {
    tokio::time::timeout(Duration::from_secs(4), async {
        loop {
            if predicate() {
                return;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("condition was not satisfied before timeout");
}

#[test]
fn core_configuration_validation_matrix() {
    fn assert_invalid(configure: impl FnOnce(&mut ActorSystemConfig)) {
        let mut cfg = ActorSystemConfig::default();
        configure(&mut cfg);
        assert_eq!(cfg.validate().unwrap_err().code, ErrorCode::InvalidArgument);
    }

    assert_invalid(|cfg| cfg.worker_threads = Some(0));
    assert_invalid(|cfg| cfg.batch_size = 0);
    assert_invalid(|cfg| cfg.default_mailbox_capacity = Some(0));
    assert_invalid(|cfg| cfg.max_user_pending_requests_per_endpoint = 0);
    assert_invalid(|cfg| cfg.max_system_pending_requests = 0);
    assert_invalid(|cfg| cfg.shutdown_timeout = Duration::ZERO);
    assert_invalid(|cfg| cfg.heartbeat_interval = Duration::ZERO);
    assert_invalid(|cfg| {
        cfg.heartbeat_interval = Duration::from_secs(5);
        cfg.connection_timeout = Duration::from_secs(5);
    });
    assert_invalid(|cfg| cfg.max_frame_size = 0);
    assert_invalid(|cfg| cfg.max_write_queue_frames = 0);
    assert_invalid(|cfg| {
        cfg.max_frame_size = 128;
        cfg.max_write_queue_bytes = 127;
    });
    assert_invalid(|cfg| cfg.tcp_connect_timeout = Duration::ZERO);
    assert_invalid(|cfg| cfg.tls_handshake_timeout = Duration::ZERO);
    assert_invalid(|cfg| cfg.raf_handshake_timeout = Duration::ZERO);
    assert_invalid(|cfg| cfg.remote_lookup_timeout = Duration::ZERO);
    assert_invalid(|cfg| cfg.remote_spawn_max_init_timeout = Duration::ZERO);
    assert_invalid(|cfg| cfg.remote_spawn_response_write_timeout = Duration::ZERO);
    assert_invalid(|cfg| cfg.remote_spawn_tombstone_ttl = Duration::ZERO);
    assert_invalid(|cfg| cfg.remote_spawn_max_tombstones = 0);
    assert_invalid(|cfg| cfg.large_frame_decode_offload_bytes = Some(0));
}

#[test]
fn spawn_and_blocking_options_builders_and_validation() {
    let spawn = SpawnOptions::new()
        .capacity(8)
        .unbounded()
        .with_mailbox_capacity(4)
        .with_mailbox_policy(MailboxPolicy::BoundedRing(4))
        .hidden(true);
    assert_eq!(spawn.mailbox_capacity, Some(4));
    assert_eq!(spawn.mailbox_policy, Some(MailboxPolicy::BoundedRing(4)));
    assert!(spawn.hidden);
    spawn.validate().unwrap();
    assert_eq!(
        spawn
            .mailbox_policy(MailboxPolicy::StrictFifo)
            .mailbox_policy,
        Some(MailboxPolicy::StrictFifo)
    );
    assert_eq!(
        SpawnOptions::default()
            .capacity(0)
            .validate()
            .unwrap_err()
            .code,
        ErrorCode::InvalidArgument
    );
    assert_eq!(
        SpawnOptions::default()
            .with_mailbox_policy(MailboxPolicy::BoundedRing(0))
            .validate()
            .unwrap_err()
            .code,
        ErrorCode::InvalidArgument
    );

    let blocking = BlockingOptions::default()
        .with_stack_size(128 * 1024)
        .with_thread_name("core-behavior-worker")
        .with_mailbox_capacity(8)
        .with_mailbox_policy(MailboxPolicy::StrictFifo);
    assert_eq!(blocking.stack_size, 128 * 1024);
    assert_eq!(
        blocking.thread_name.as_deref(),
        Some("core-behavior-worker")
    );
    assert_eq!(blocking.mailbox_capacity, Some(8));
    assert_eq!(blocking.mailbox_policy, Some(MailboxPolicy::StrictFifo));
    blocking.validate().unwrap();

    assert_eq!(
        BlockingOptions::default()
            .with_stack_size(0)
            .validate()
            .unwrap_err()
            .code,
        ErrorCode::InvalidArgument
    );
    assert_eq!(
        BlockingOptions::default()
            .with_mailbox_capacity(0)
            .validate()
            .unwrap_err()
            .code,
        ErrorCode::InvalidArgument
    );
    assert_eq!(
        BlockingOptions::default()
            .with_thread_name("bad\0name")
            .validate()
            .unwrap_err()
            .code,
        ErrorCode::InvalidArgument
    );
    assert_eq!(
        BlockingOptions::default()
            .with_mailbox_policy(MailboxPolicy::BoundedRing(0))
            .validate()
            .unwrap_err()
            .code,
        ErrorCode::InvalidArgument
    );
}

#[test]
fn public_error_timeout_and_receive_timeout_semantics() {
    let first = ActorError::custom_with_message(7, 42, "first diagnostic");
    let second = ActorError::custom_with_message(7, 42, "second diagnostic");
    assert_eq!(first, second);
    assert_eq!(
        first.code,
        ErrorCode::Custom {
            domain: 7,
            code: 42
        }
    );
    assert!(first.to_string().contains("first diagnostic"));
    assert_eq!(ActorError::from(first.code), ActorError::custom(7, 42));

    let mut errors = HashSet::new();
    errors.insert(first.clone());
    errors.insert(second);
    assert_eq!(errors.len(), 1);

    assert_eq!(
        PanicError::from_panic_payload(&"boom").summary.as_deref(),
        Some("boom")
    );
    assert!(PanicError::from_panic_payload(&42u32).summary.is_none());
    assert!(ExitReason::Failed(first).is_abnormal());
    assert!(!ExitReason::Normal.is_abnormal());
    assert_eq!(
        SendError::ActorStopped.into_request_error(),
        RequestError::ReceiverDown
    );
    assert_eq!(
        SendError::SystemShutdown.into_request_error(),
        RequestError::SystemShutdown
    );

    let bounded = Timeout::from(Duration::from_millis(25));
    assert_eq!(bounded.as_duration(), Some(Duration::from_millis(25)));
    assert!(!bounded.is_infinite());
    assert!(Timeout::Infinite.is_infinite());
    assert_eq!(Timeout::Infinite.as_duration(), None);
    assert_eq!(ReceiveTimeout.to_string(), "blocking receive timed out");
}

#[allow(dead_code)]
#[derive(Clone, Debug)]
struct EchoReq(u64);

#[derive(Protocol, Clone, Debug)]
#[protocol(name = "raf.tests.core_behavior.companion")]
enum CompanionProto {
    #[request(reply = u64)]
    Echo(EchoReq),
}

#[allow(dead_code)]
#[derive(Protocol, Clone, Debug)]
#[protocol(name = "raf.tests.core_behavior.other")]
enum OtherProto {
    Ping,
}

#[tokio::test]
async fn companion_validation_type_lookup_and_explicit_close() {
    let sys = ActorSystem::new(ActorSystemConfig::default()).unwrap();
    let invalid = sys.spawn_companion::<CompanionProto>(Some(0));
    assert!(matches!(invalid, Err(err) if err.code == ErrorCode::InvalidArgument));

    let (comp_ref, comp) = sys.spawn_companion::<CompanionProto>(Some(1)).unwrap();
    let addr = comp.addr();
    assert_eq!(addr, comp_ref.addr());
    assert_eq!(comp.actor_ref(), comp_ref);
    assert!(sys.find::<CompanionProto>(addr).is_some());
    assert!(sys.find::<OtherProto>(addr).is_none());

    let client = sys.async_client();
    let monitor_id = client.watch(&comp_ref);
    let pending = client
        .mail(EchoReq(9))
        .request(&comp_ref, Duration::from_secs(2));
    comp.close(ExitReason::Kill);

    assert_eq!(pending.await.unwrap_err(), RequestError::ReceiverDown);
    let down = client.wait_down(monitor_id).await.unwrap();
    assert_eq!(down.source, addr);
    assert_eq!(down.reason, ExitReason::Kill);
    assert!(sys.find::<CompanionProto>(addr).is_none());
    assert_eq!(sys.active_actor_count(), 0);

    drop(comp_ref);
    drop(client);
    sys.shutdown().await.unwrap();
}

#[derive(Debug)]
struct CountStream {
    next: usize,
    total: Option<usize>,
    pulled: Arc<AtomicUsize>,
}

impl Stream for CountStream {
    type Item = usize;

    fn poll_next(mut self: Pin<&mut Self>, _cx: &mut TaskContext<'_>) -> Poll<Option<Self::Item>> {
        if self.total.is_some_and(|total| self.next >= total) {
            return Poll::Ready(None);
        }
        let current = self.next;
        self.next = self.next.wrapping_add(1);
        self.pulled.fetch_add(1, Ordering::SeqCst);
        Poll::Ready(Some(current))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SubscriptionMode {
    DropImmediately,
    ShareWithTest,
}

#[derive(Debug)]
struct StartSubscription {
    total: Option<usize>,
    mode: SubscriptionMode,
    pulled: Arc<AtomicUsize>,
    shared: Arc<Mutex<Option<StreamSubscription>>>,
}

#[derive(Debug)]
struct StreamItem(usize);

#[derive(Debug)]
struct StreamComplete;

#[derive(Debug)]
struct CountItems;

#[derive(Protocol, Debug)]
#[protocol(name = "raf.tests.core_behavior.stream")]
enum CoreStreamProto {
    Start(StartSubscription),
    Item(StreamItem),
    Complete(StreamComplete),
    #[request(reply = usize)]
    Count(CountItems),
}

struct CoreStreamActor {
    seen: Arc<Mutex<Vec<usize>>>,
    complete: Arc<AtomicBool>,
    shared: Arc<Mutex<Option<StreamSubscription>>>,
    subscription: Option<StreamSubscription>,
}

impl Actor for CoreStreamActor {
    type Protocol = CoreStreamProto;
}

impl CoreStreamProtoHandler for CoreStreamActor {
    fn handle_start(&mut self, ctx: &mut Context<Self>, msg: StartSubscription) {
        let stream = CountStream {
            next: 0,
            total: msg.total,
            pulled: msg.pulled,
        };
        let subscription = ctx.consume_stream(
            stream,
            2,
            |item| CoreStreamProto::Item(StreamItem(item)),
            || Some(CoreStreamProto::Complete(StreamComplete)),
        );
        match msg.mode {
            SubscriptionMode::DropImmediately => drop(subscription),
            SubscriptionMode::ShareWithTest => {
                let clone = subscription.clone();
                *msg.shared.lock().unwrap() = Some(clone);
                *self.shared.lock().unwrap() = Some(subscription.clone());
                self.subscription = Some(subscription);
            }
        }
    }

    fn handle_item(&mut self, _ctx: &mut Context<Self>, msg: StreamItem) {
        self.seen.lock().unwrap().push(msg.0);
    }

    fn handle_complete(&mut self, _ctx: &mut Context<Self>, _msg: StreamComplete) {
        self.complete.store(true, Ordering::Release);
    }

    fn handle_count(&mut self, _ctx: &mut Context<Self>, _msg: CountItems) -> usize {
        self.seen.lock().unwrap().len()
    }
}

#[tokio::test]
async fn stream_subscription_drop_and_shared_clone_cancellation() {
    let sys = ActorSystem::new(ActorSystemConfig::default()).unwrap();
    let client = sys.async_client();

    let seen = Arc::new(Mutex::new(Vec::new()));
    let complete = Arc::new(AtomicBool::new(false));
    let actor = sys
        .spawn_ready(CoreStreamActor {
            seen: Arc::clone(&seen),
            complete: Arc::clone(&complete),
            shared: Arc::new(Mutex::new(None)),
            subscription: None,
        })
        .await
        .unwrap();
    client
        .mail(StartSubscription {
            total: Some(5),
            mode: SubscriptionMode::DropImmediately,
            pulled: Arc::new(AtomicUsize::new(0)),
            shared: Arc::new(Mutex::new(None)),
        })
        .send(&actor)
        .unwrap();
    wait_until(|| complete.load(Ordering::Acquire)).await;
    assert_eq!(*seen.lock().unwrap(), vec![0, 1, 2, 3, 4]);

    let shared = Arc::new(Mutex::new(None));
    let pulled = Arc::new(AtomicUsize::new(0));
    let seen_cancel = Arc::new(Mutex::new(Vec::new()));
    let actor_cancel = sys
        .spawn_ready(CoreStreamActor {
            seen: Arc::clone(&seen_cancel),
            complete: Arc::new(AtomicBool::new(false)),
            shared: Arc::clone(&shared),
            subscription: None,
        })
        .await
        .unwrap();
    client
        .mail(StartSubscription {
            total: None,
            mode: SubscriptionMode::ShareWithTest,
            pulled: Arc::clone(&pulled),
            shared: Arc::clone(&shared),
        })
        .send(&actor_cancel)
        .unwrap();
    wait_until(|| shared.lock().unwrap().is_some()).await;
    wait_until(|| !seen_cancel.lock().unwrap().is_empty()).await;

    let subscription = shared.lock().unwrap().clone().unwrap();
    subscription.cancel();
    assert!(subscription.is_cancelled());
    let _ = client
        .mail(CountItems)
        .request(&actor_cancel, Duration::from_secs(2))
        .await
        .unwrap();
    let pulled_after_barrier = pulled.load(Ordering::SeqCst);
    let _ = client
        .mail(CountItems)
        .request(&actor_cancel, Duration::from_secs(2))
        .await
        .unwrap();
    assert_eq!(pulled.load(Ordering::SeqCst), pulled_after_barrier);

    drop(actor);
    drop(actor_cancel);
    drop(client);
    sys.shutdown().await.unwrap();
}

#[tokio::test]
async fn detached_handle_clone_abort_and_post_shutdown_spawn() {
    let sys = ActorSystem::new(ActorSystemConfig::default()).unwrap();
    let started = Arc::new(AtomicBool::new(false));
    let started_task = Arc::clone(&started);
    let handle = sys.spawn_detached(async move {
        started_task.store(true, Ordering::Release);
        std::future::pending::<()>().await;
    });
    let cloned = handle.clone();
    wait_until(|| started.load(Ordering::Acquire)).await;
    cloned.abort();
    wait_until(|| handle.is_finished()).await;
    assert!(cloned.is_finished());

    sys.shutdown().await.unwrap();
    let ran = Arc::new(AtomicBool::new(false));
    let ran_task = Arc::clone(&ran);
    let after_shutdown = sys.spawn_detached(async move {
        ran_task.store(true, Ordering::Release);
    });
    assert!(after_shutdown.is_finished());
    assert!(!ran.load(Ordering::Acquire));
}

#[derive(Clone, Debug)]
struct BroadcastTick(u64);

#[derive(Clone, Debug)]
struct CountBroadcastTicks;

#[derive(Protocol, Clone, Debug)]
#[protocol(name = "raf.tests.core_behavior.broadcast")]
enum CoreBroadcastProto {
    #[broadcast]
    Tick(BroadcastTick),
    #[request(reply = usize)]
    Count(CountBroadcastTicks),
}

struct CoreBroadcastActor(Arc<Mutex<Vec<u64>>>);

impl Actor for CoreBroadcastActor {
    type Protocol = CoreBroadcastProto;
}

impl CoreBroadcastProtoHandler for CoreBroadcastActor {
    fn handle_tick(&mut self, _ctx: &mut Context<Self>, msg: &BroadcastTick) {
        self.0.lock().unwrap().push(msg.0);
    }

    fn handle_count(&mut self, _ctx: &mut Context<Self>, _msg: CountBroadcastTicks) -> usize {
        self.0.lock().unwrap().len()
    }
}

#[tokio::test]
async fn broadcast_publish_helper_unsubscribe_and_debug_api() {
    let sys = ActorSystem::new(ActorSystemConfig::default()).unwrap();
    let ticks = Arc::new(Mutex::new(Vec::new()));
    let subscriber = sys
        .spawn_ready(CoreBroadcastActor(Arc::clone(&ticks)))
        .await
        .unwrap();
    let group = sys
        .spawn_ready(BroadcastActor::<CoreBroadcastProto>::new())
        .await
        .unwrap();
    let client = sys.async_client();

    let subscribe = BroadcastMessage::Subscribe(subscriber.clone());
    assert!(format!("{subscribe:?}").contains("Subscribe"));
    client.mail(subscribe).send(&group).unwrap();
    client
        .mail(BroadcastMessage::publish_msg(BroadcastTick(11)))
        .send(&group)
        .unwrap();
    wait_until(|| ticks.lock().unwrap().len() == 1).await;

    client
        .mail(BroadcastMessage::unsubscribe(&subscriber))
        .send(&group)
        .unwrap();
    let publish = BroadcastMessage::publish_msg(BroadcastTick(12));
    assert!(format!("{publish:?}").contains("Publish"));
    client.mail(publish).send(&group).unwrap();
    let count = client
        .mail(CountBroadcastTicks)
        .request(&subscriber, Duration::from_secs(2))
        .await
        .unwrap();
    assert_eq!(count, 1);
    assert_eq!(*ticks.lock().unwrap(), vec![11]);

    drop(subscriber);
    drop(group);
    drop(client);
    sys.shutdown().await.unwrap();
}
