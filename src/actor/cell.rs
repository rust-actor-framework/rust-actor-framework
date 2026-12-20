//! Event-based `ActorTask` state machine:
//! - `Initializing` (`on_start` via native AFIT + `spawn_ready` gate)
//! - `Running` (sync 64-msg zero-Future batch fast path + `yield_now()`;
//!   async `.await` 3-way dispatch: real-time `Response`, preemptive `Kill`,
//!   non-reentrant deferred control/system hooks)
//! - `Exiting` (unified 6-step cleanup, `catch_unwind` around `on_exit` and `Drop`)

#[cfg(debug_assertions)]
use std::cell::Cell;
use std::collections::VecDeque;
use std::future::{Future, poll_fn};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::pin::pin;
use std::task::Poll;

use tokio::sync::oneshot;

use crate::actor::context::ActorAction;
use crate::actor::{Actor, ActorRef, Context, DispatchMode, HandlerDispatch};
use crate::config::{MailboxPolicy, SpawnOptions};
use crate::error::{ActorError, ExitReason, PanicError, SpawnFailed};
use crate::id::ActorAddr;
use crate::mailbox::{
    ActorMailbox, ControlSignal, Envelope, EnvelopeBody, ResponseEnvelope, StackBatch, WakeSlot,
};
use crate::protocol::Protocol;
use crate::runtime::ActorSystem;
use crate::runtime::control_block::{ActorPhase, HostAnchor, ParkDecision};
use crate::runtime::system::{ActiveActorEntry, ActorKind};

#[cfg(debug_assertions)]
thread_local! {
    /// Nesting depth of active event-based actor handler/hook execution on the
    /// current worker thread. Checked in debug builds by `raf::sync_request` to
    /// catch accidental blocking calls inside event-based actors.
    static EVENT_ACTOR_DEPTH: Cell<u32> = const { Cell::new(0) };
}

struct EventActorContextGuard;

impl EventActorContextGuard {
    #[inline]
    fn enter() -> Self {
        #[cfg(debug_assertions)]
        EVENT_ACTOR_DEPTH.with(|d| d.set(d.get() + 1));
        Self
    }
}

impl Drop for EventActorContextGuard {
    #[inline]
    fn drop(&mut self) {
        #[cfg(debug_assertions)]
        EVENT_ACTOR_DEPTH.with(|d| d.set(d.get().saturating_sub(1)));
    }
}

/// Returns `true` if the current thread is actively executing an event-based
/// actor hook or handler (`on_start`, `handle_*`, `on_watched_down`,
/// `on_linked_down`, `on_node_down`, `on_exit`, or `run_delayed`).
#[inline]
pub(crate) fn is_in_event_actor_context() -> bool {
    #[cfg(debug_assertions)]
    {
        EVENT_ACTOR_DEPTH.with(|d| d.get() > 0)
    }
    #[cfg(not(debug_assertions))]
    {
        false
    }
}

fn prepare_spawn_params<P: Protocol>(
    system: &ActorSystem,
    opts: SpawnOptions,
) -> Result<(ActorAddr, Option<usize>, MailboxPolicy), ActorError> {
    opts.validate()?;
    let effective_policy = opts.mailbox_policy.unwrap_or(P::MAILBOX_POLICY);
    effective_policy.validate()?;
    if system.is_shutting_down() {
        return Err(ActorError::new(
            crate::error::ErrorCode::ActorSystemShutdown,
        ));
    }
    system.register_protocol::<P>()?;

    let addr = system.allocate_actor_addr();
    let effective_capacity = match effective_policy {
        MailboxPolicy::BoundedRing(ring_cap) => {
            let cap = opts.mailbox_capacity.unwrap_or(ring_cap);
            MailboxPolicy::BoundedRing(cap).validate()?;
            Some(cap)
        }
        MailboxPolicy::StrictFifo | MailboxPolicy::UnorderedSharded => opts
            .mailbox_capacity
            .or(system.config().default_mailbox_capacity),
    };
    Ok((addr, effective_capacity, effective_policy))
}

fn register_event_actor<P: Protocol, A: Send + 'static>(
    system: &ActorSystem,
    addr: ActorAddr,
    is_hidden: bool,
    actor_ref: ActorRef<P>,
    anchor: HostAnchor<P, A>,
) -> Result<(ActorRef<P>, HostAnchor<P, A>), ActorError> {
    // Register weak-referenced shutdown hooks in `ActorSystem::active_actors`
    // (using `LocalWeakHeader` inline with zero `Box` allocations so
    // `active_actors` NEVER prevents `Unreachable` GC while still reaching
    // actors draining messages with `strong_refs == 0`).
    if let Err(err) = system.register_active_actor(
        addr,
        ActiveActorEntry::local(actor_ref.local_weak_header(), ActorKind::Event, is_hidden),
    ) {
        // System transitioned to Draining concurrently while we were allocating.
        drop(actor_ref);
        drop(anchor);
        return Err(err);
    }

    // Weakly register in EndpointDirectory (zero extra `Box`, never prevents `Unreachable` GC!).
    system
        .endpoint_dir()
        .register_actor(addr.actor_id, actor_ref.local_weak_header());

    Ok((actor_ref, anchor))
}

/// Spawns an event-based actor onto `system.handle()`.
///
/// If `ready_tx` is `Some`, notifies `Ok(())` once `on_start` completes
/// successfully, or `Err(SpawnFailed)` if initialization fails/quits/panics/is killed.
pub(crate) fn spawn_event_actor<A>(
    system: &ActorSystem,
    actor: A,
    opts: SpawnOptions,
    ready_tx: Option<oneshot::Sender<Result<(), SpawnFailed>>>,
) -> Result<ActorRef<A::Protocol>, ActorError>
where
    A: Actor + HandlerDispatch,
{
    spawn_event_actor_hooked(system, actor, opts, ready_tx, |_| {})
}

/// Spawns an event-based actor onto `system.handle()`, executing `before_schedule`
/// strictly AFTER active registration and strictly BEFORE submitting `ActorTask`
/// to the Tokio scheduler (used by atomic `spawn_linked` / `spawn_monitored`).
pub(crate) fn spawn_event_actor_hooked<A, Hook>(
    system: &ActorSystem,
    actor: A,
    opts: SpawnOptions,
    ready_tx: Option<oneshot::Sender<Result<(), SpawnFailed>>>,
    before_schedule: Hook,
) -> Result<ActorRef<A::Protocol>, ActorError>
where
    A: Actor + HandlerDispatch,
    Hook: FnOnce(&ActorRef<A::Protocol>),
{
    let (addr, effective_capacity, effective_policy) =
        prepare_spawn_params::<A::Protocol>(system, opts)?;
    let (local_strong, anchor) = HostAnchor::<A::Protocol, A>::allocate_for_system_with_policy(
        addr,
        effective_capacity,
        effective_policy,
        WakeSlot::new_async(),
        actor,
        system,
    );
    let (actor_ref, anchor) = register_event_actor(
        system,
        addr,
        opts.hidden,
        ActorRef::from_local(local_strong),
        anchor,
    )?;

    before_schedule(&actor_ref);

    let sys_view = system.internal_view();
    system
        .handle()
        .spawn(run_actor_task(addr, sys_view, anchor, ready_tx));

    Ok(actor_ref)
}

/// Spawns an event-based actor with an uninitialized inline `MaybeUninit<A>`
/// slot that is asynchronously constructed inside its own `ActorTask` via `init`.
///
/// `init` replaces [`Actor::on_start`] for this actor. Messages queued before
/// `init` returns `Ok(actor)` are buffered in the mailbox and processed in order
/// once the actor enters `Running`.
pub(crate) fn spawn_event_actor_with<A, F, Fut>(
    system: &ActorSystem,
    init: F,
    opts: SpawnOptions,
    ready_tx: Option<oneshot::Sender<Result<(), SpawnFailed>>>,
) -> Result<ActorRef<A::Protocol>, ActorError>
where
    A: Actor + HandlerDispatch,
    F: FnOnce(Context<A>) -> Fut + Send + 'static,
    Fut: Future<Output = Result<A, ActorError>> + Send + 'static,
{
    let (addr, effective_capacity, effective_policy) =
        prepare_spawn_params::<A::Protocol>(system, opts)?;
    let (local_strong, anchor) =
        HostAnchor::<A::Protocol, A>::allocate_uninit_for_system_with_policy(
            addr,
            effective_capacity,
            effective_policy,
            WakeSlot::new_async(),
            system,
        );
    let (actor_ref, anchor) = register_event_actor(
        system,
        addr,
        opts.hidden,
        ActorRef::from_local(local_strong),
        anchor,
    )?;

    let sys_view = system.internal_view();
    system
        .handle()
        .spawn(run_actor_task_with(addr, sys_view, anchor, init, ready_tx));

    Ok(actor_ref)
}

enum AsyncPollOutcome<T> {
    Completed(T),
    Panicked(PanicError),
    Killed,
}

/// Polls an async future (`on_start` or `dispatch_async`) under SPEC §2.2's
/// 3-way `.await` multiplexing discipline:
/// 1. `ControlSignal::Kill` immediately returns `AsyncPollOutcome::Killed`,
///    dropping `fut` at the `.await` suspension point.
/// 2. `Response` envelopes drain in real time BEFORE polling `fut` (never
///    touching `&mut A`).
/// 3. Non-Kill control signals (`NodeDown`, `LinkedExit`, `UserShutdown`,
///    `Unreachable`, `Quit`) are buffered in `deferred_controls` with ZERO
///    `&mut A` re-entrancy, and processed at the next message boundary.
async fn poll_with_3way_dispatch<P, F, T>(
    fut: F,
    header: &crate::runtime::control_block::ControlBlockHeader,
    mailbox: &ActorMailbox<P>,
    deferred_controls: &mut VecDeque<ControlSignal>,
    mut on_response: impl FnMut(ResponseEnvelope, &std::task::Waker),
) -> AsyncPollOutcome<T>
where
    P: Protocol,
    F: Future<Output = T>,
{
    let mut fut = pin!(fut);
    let mut wake_fut = pin!(mailbox.wake_slot().notified());

    poll_fn(|cx| {
        loop {
            // 1. Check Control channel: preempt immediately on Kill or active linked Kill;
            //    defer all other signals.
            while let Some(sig) = mailbox.pop_control() {
                match sig {
                    ControlSignal::Kill => return Poll::Ready(AsyncPollOutcome::Killed),
                    ControlSignal::LinkedExit(ref exit) if exit.reason == ExitReason::Kill => {
                        if header.accept_linked_exit(exit.source) {
                            return Poll::Ready(AsyncPollOutcome::Killed);
                        }
                    }
                    other => deferred_controls.push_back(other),
                }
            }

            // 2. Drain Response channel in real time before polling the suspended handler future.
            while let Some(resp) = mailbox.pop_response() {
                on_response(resp, cx.waker());
            }

            // 3. Poll the handler / on_start future inside `catch_unwind` with event-actor guard.
            match catch_unwind(AssertUnwindSafe(|| {
                let _guard = EventActorContextGuard::enter();
                fut.as_mut().poll(cx)
            })) {
                Ok(Poll::Ready(val)) => return Poll::Ready(AsyncPollOutcome::Completed(val)),
                Err(payload) => {
                    return Poll::Ready(AsyncPollOutcome::Panicked(
                        PanicError::from_panic_payload(&*payload),
                    ));
                }
                Ok(Poll::Pending) => {}
            }

            // 4. Register/check WakeSlot so incoming Kill or Response immediately wakes this poll.
            match wake_fut.as_mut().poll(cx) {
                Poll::Ready(()) => {
                    wake_fut.set(mailbox.wake_slot().notified());
                    // Re-loop immediately to inspect why WakeSlot fired.
                }
                Poll::Pending => return Poll::Pending,
            }
        }
    })
    .await
}

async fn run_actor_task<A>(
    addr: ActorAddr,
    system: ActorSystem,
    mut anchor: HostAnchor<A::Protocol, A>,
    mut ready_tx: Option<oneshot::Sender<Result<(), SpawnFailed>>>,
) where
    A: Actor + HandlerDispatch,
{
    let mut ctx = Context::<A>::new_live(anchor.weak_ref(), system.internal_view());
    let mut deferred_controls: VecDeque<ControlSignal> = VecDeque::new();
    let batch_limit = system.config().batch_size;

    // ── Phase 1: Initializing (`on_start`) ───────────────────────────────────
    let init_exit_reason: Option<ExitReason> = {
        // Check if Kill or Unreachable already arrived before `on_start` even started.
        let mut early_reason = None;
        while let Some(sig) = anchor.mailbox().pop_control() {
            match sig {
                ControlSignal::Kill => {
                    early_reason = Some(ExitReason::Kill);
                    break;
                }
                ControlSignal::LinkedExit(ref exit) if exit.reason == ExitReason::Kill => {
                    if anchor.header().accept_linked_exit(exit.source) {
                        early_reason = Some(ExitReason::Kill);
                        break;
                    }
                }
                ControlSignal::Unreachable => {
                    early_reason = Some(ExitReason::Unreachable);
                    break;
                }
                other => deferred_controls.push_back(other),
            }
        }

        if let Some(reason) = early_reason {
            Some(reason)
        } else {
            let start_outcome = {
                let (actor, header, mailbox) = anchor.split_actor_header_and_mailbox_mut();
                let start_fut = actor.on_start(&mut ctx);
                poll_with_3way_dispatch(
                    start_fut,
                    header,
                    mailbox,
                    &mut deferred_controls,
                    |resp, current_waker| {
                        if let Some(requester) = header.requester() {
                            requester.deliver_response_inline(resp, current_waker);
                        }
                    },
                )
                .await
            };

            match start_outcome {
                AsyncPollOutcome::Killed => Some(ExitReason::Kill),
                AsyncPollOutcome::Panicked(panic_err) => {
                    crate::telemetry::record_actor_panic(A::Protocol::WIRE_NAME, "on_start");
                    Some(ExitReason::Panic(panic_err))
                }
                AsyncPollOutcome::Completed(Err(err)) => Some(ExitReason::Failed(err)),
                AsyncPollOutcome::Completed(Ok(())) => {
                    ctx.flush_unstashed_staging();
                    ctx.__take_quit_reason()
                }
            }
        }
    };

    if let Some(reason) = init_exit_reason {
        // Unified 6-step exit STILL executes `on_exit(reason)` once on `on_start` failure!
        run_unified_exit(&mut anchor, &mut ctx, &system, addr, reason.clone());
        if let Some(tx) = ready_tx.take() {
            let _ = tx.send(Err(SpawnFailed::new(reason)));
        }
        drop(ctx);
        drop(anchor);
        return;
    }

    // Initialization succeeded -> transition to Running and wake `spawn_ready` caller!
    anchor.header().set_phase(ActorPhase::Running);
    if let Some(tx) = ready_tx.take() {
        let _ = tx.send(Ok(()));
    }

    run_actor_running_and_exit(addr, system, anchor, ctx, deferred_controls, batch_limit).await;
}

async fn run_actor_task_with<A, F, Fut>(
    addr: ActorAddr,
    system: ActorSystem,
    mut anchor: HostAnchor<A::Protocol, A>,
    init: F,
    mut ready_tx: Option<oneshot::Sender<Result<(), SpawnFailed>>>,
) where
    A: Actor + HandlerDispatch,
    F: FnOnce(Context<A>) -> Fut + Send + 'static,
    Fut: Future<Output = Result<A, ActorError>> + Send + 'static,
{
    let mut ctx = Context::<A>::new_live(anchor.weak_ref(), system.internal_view());
    let mut deferred_controls: VecDeque<ControlSignal> = VecDeque::new();
    let batch_limit = system.config().batch_size;

    // ── Phase 1: Two-Phase Async Construction (`spawn_with` / `spawn_ready_with`) ──
    let init_exit_reason: Option<ExitReason> = {
        let mut early_reason = None;
        while let Some(sig) = anchor.mailbox().pop_control() {
            match sig {
                ControlSignal::Kill => {
                    early_reason = Some(ExitReason::Kill);
                    break;
                }
                ControlSignal::LinkedExit(ref exit) if exit.reason == ExitReason::Kill => {
                    if anchor.header().accept_linked_exit(exit.source) {
                        early_reason = Some(ExitReason::Kill);
                        break;
                    }
                }
                ControlSignal::Unreachable => {
                    early_reason = Some(ExitReason::Unreachable);
                    break;
                }
                other => deferred_controls.push_back(other),
            }
        }

        if let Some(reason) = early_reason {
            // Drop the uninvoked closure safely; `anchor.is_actor_live()` remains `false`.
            let _ = catch_unwind(AssertUnwindSafe(move || drop(init)));
            Some(reason)
        } else {
            let (init_ctx, init_transfer) = ctx.spawn_init_view();
            let init_fut_res = catch_unwind(AssertUnwindSafe(move || {
                let _guard = EventActorContextGuard::enter();
                init(init_ctx)
            }));
            let res = match init_fut_res {
                Err(payload) => {
                    crate::telemetry::record_actor_panic(A::Protocol::WIRE_NAME, "on_start");
                    Some(ExitReason::Panic(PanicError::from_panic_payload(&*payload)))
                }
                Ok(init_fut) => {
                    let header = anchor.header();
                    let outcome = poll_with_3way_dispatch(
                        init_fut,
                        header,
                        anchor.mailbox(),
                        &mut deferred_controls,
                        |resp, current_waker| {
                            if let Some(requester) = header.requester() {
                                requester.deliver_response_inline(resp, current_waker);
                            }
                        },
                    )
                    .await;

                    match outcome {
                        AsyncPollOutcome::Killed => Some(ExitReason::Kill),
                        AsyncPollOutcome::Panicked(panic_err) => {
                            crate::telemetry::record_actor_panic(
                                A::Protocol::WIRE_NAME,
                                "on_start",
                            );
                            Some(ExitReason::Panic(panic_err))
                        }
                        AsyncPollOutcome::Completed(Err(err)) => Some(ExitReason::Failed(err)),
                        AsyncPollOutcome::Completed(Ok(actor)) => {
                            // Initialize the inline `MaybeUninit<A>` slot in place.
                            anchor.init_actor(actor);
                            None
                        }
                    }
                }
            };
            // Always adopt `idle_state`, `idle_generation`, `unstashed_front`, and
            // any `quit()` reason from `init_ctx` so timers are preserved on success
            // and cleaned up cleanly by `run_unified_exit` on failure/panic/kill!
            let init_quit_reason = ctx.adopt_init_transfer(&init_transfer);
            res.or(init_quit_reason)
        }
    };

    if let Some(reason) = init_exit_reason {
        // If `anchor.is_actor_live()` is true (e.g. `ctx.quit()` during `init`
        // before returning `Ok(actor)`), `run_unified_exit` runs `on_exit` once
        // and drops `A`; otherwise `on_exit` and `drop_actor_in_place` are skipped
        // while all remaining cleanup (close/drain, pending cancel, monitors, active
        // registry teardown) executes identically.
        run_unified_exit(&mut anchor, &mut ctx, &system, addr, reason.clone());
        if let Some(tx) = ready_tx.take() {
            let _ = tx.send(Err(SpawnFailed::new(reason)));
        }
        drop(ctx);
        drop(anchor);
        return;
    }

    // Construction succeeded -> transition to Running and wake `spawn_ready_with` caller!
    anchor.header().set_phase(ActorPhase::Running);
    if let Some(tx) = ready_tx.take() {
        let _ = tx.send(Ok(()));
    }

    run_actor_running_and_exit(addr, system, anchor, ctx, deferred_controls, batch_limit).await;
}

/// Shared Phase 2 (Running) + Phase 3 (Unified 6-Step Exit) loop monomorphized
/// strictly over `A` (never over `spawn_with`'s closure/future types `F`, `Fut`).
async fn run_actor_running_and_exit<A>(
    addr: ActorAddr,
    system: ActorSystem,
    mut anchor: HostAnchor<A::Protocol, A>,
    mut ctx: Context<A>,
    mut deferred_controls: VecDeque<ControlSignal>,
    batch_limit: usize,
) where
    A: Actor + HandlerDispatch,
{
    // ── Phase 2: Running Loop ────────────────────────────────────────────────
    let mut draining_shutdown = false;
    let mut unreachable_shutdown = false;
    // `S3P-01` + `PERF-05`: Both `AllSync` and `Mixed` (bounded & unbounded)
    // actors use the 32-envelope `StackBatch` zero-Future fast path on batch-capable
    // backends (`BoundedRing` / `UnorderedSharded`). Bounded `Mixed` actors pop
    // contiguous synchronous prefixes and defer `queued_len` slot release until
    // consumption so `.await` points strictly enforce `<= capacity`.
    let use_sync_batch_pop = match A::MODE {
        DispatchMode::AllSync | DispatchMode::Mixed => anchor.mailbox().supports_batch_pop(),
        DispatchMode::AllAsync => false,
    };
    let sample_mask = system.config().metrics_sample_rate_mask;
    let mut batch_telemetry = crate::telemetry::ActorBatchTelemetry::new();
    let exit_reason: ExitReason = 'run: loop {
        let mut processed = 0usize;

        if use_sync_batch_pop {
            let batch_timer = batch_telemetry.start_batch(sample_mask);
            let mut total_biz_processed = 0usize;
            loop {
                let rem_budget = batch_limit.saturating_sub(processed);
                if rem_budget == 0 {
                    batch_telemetry.finish_batch(
                        A::Protocol::WIRE_NAME,
                        total_biz_processed,
                        batch_timer,
                    );
                    tokio::task::yield_now().await;
                    continue 'run;
                }
                let (outcome, biz_processed) = run_sync_batch(
                    &mut anchor,
                    &mut ctx,
                    &mut deferred_controls,
                    addr,
                    rem_budget,
                    &mut draining_shutdown,
                    &mut unreachable_shutdown,
                );
                total_biz_processed += biz_processed;
                match outcome {
                    SyncBatchOutcome::Exit(reason) => {
                        batch_telemetry.finish_batch(
                            A::Protocol::WIRE_NAME,
                            total_biz_processed,
                            batch_timer,
                        );
                        break 'run reason;
                    }
                    SyncBatchOutcome::Yield => {
                        batch_telemetry.finish_batch(
                            A::Protocol::WIRE_NAME,
                            total_biz_processed,
                            batch_timer,
                        );
                        tokio::task::yield_now().await;
                        continue 'run;
                    }
                    SyncBatchOutcome::Empty => {
                        batch_telemetry.finish_batch(
                            A::Protocol::WIRE_NAME,
                            total_biz_processed,
                            batch_timer,
                        );
                        break;
                    }
                    SyncBatchOutcome::AsyncStep {
                        env,
                        processed: sync_steps,
                    } => {
                        processed += sync_steps;
                        let async_exit = run_single_async_envelope(
                            &mut anchor,
                            &mut ctx,
                            &mut deferred_controls,
                            env,
                        )
                        .await;
                        total_biz_processed += 1;
                        processed += 1;
                        ctx.touch_activity();
                        if let Some(reason) = async_exit {
                            batch_telemetry.finish_batch(
                                A::Protocol::WIRE_NAME,
                                total_biz_processed,
                                batch_timer,
                            );
                            break 'run reason;
                        }
                        if processed >= batch_limit {
                            batch_telemetry.finish_batch(
                                A::Protocol::WIRE_NAME,
                                total_biz_processed,
                                batch_timer,
                            );
                            tokio::task::yield_now().await;
                            continue 'run;
                        }
                    }
                }
            }
        } else {
            let batch_timer = batch_telemetry.start_batch(sample_mask);
            let mut biz_processed = 0usize;
            let mut dirty_activity = false;
            let batch_exit: Option<ExitReason> = 'batch: {
                while processed < batch_limit {
                    if !deferred_controls.is_empty() || anchor.mailbox().has_aux_pending() {
                        // 1. Drain deferred & live Control signals (highest priority).
                        while let Some(sig) = deferred_controls
                            .pop_front()
                            .or_else(|| anchor.mailbox().pop_control())
                        {
                            match sig {
                                ControlSignal::Kill => break 'batch Some(ExitReason::Kill),
                                ControlSignal::Unreachable => {
                                    // Preserve send-then-drop delivery guarantee: finish
                                    // draining any business envelopes enqueued strictly
                                    // before the last external ActorRef dropped!
                                    unreachable_shutdown = true;
                                }
                                ControlSignal::Quit(reason) => break 'batch Some(reason),
                                ControlSignal::UserShutdown => {
                                    draining_shutdown = true;
                                }
                                ControlSignal::NodeDown(id, nd) => {
                                    if !ctx.accept_node_down(id) {
                                        continue;
                                    }
                                    ctx.clear_current_meta();
                                    let res = catch_unwind(AssertUnwindSafe(|| {
                                        let _guard = EventActorContextGuard::enter();
                                        anchor.actor_mut().on_node_down(&mut ctx, nd);
                                    }));
                                    ctx.flush_unstashed_staging();
                                    if let Err(payload) = res {
                                        crate::telemetry::record_actor_panic(
                                            A::Protocol::WIRE_NAME,
                                            "handler",
                                        );
                                        break 'batch Some(ExitReason::Panic(
                                            PanicError::from_panic_payload(&*payload),
                                        ));
                                    }
                                    if let Some(r) = ctx.__take_quit_reason() {
                                        break 'batch Some(r);
                                    }
                                    processed += 1;
                                    if processed >= batch_limit {
                                        break;
                                    }
                                }
                                ControlSignal::LinkedExit(exit) => {
                                    if !anchor.header().accept_linked_exit(exit.source) {
                                        continue;
                                    }
                                    // SPEC §8.2 / CAF scheduled_actor.cpp:704:
                                    // `ExitReason::Kill` is unconditionally fatal and cannot be trapped.
                                    if exit.reason == ExitReason::Kill {
                                        break 'batch Some(ExitReason::Kill);
                                    }
                                    ctx.clear_current_meta();
                                    let res = catch_unwind(AssertUnwindSafe(|| {
                                        let _guard = EventActorContextGuard::enter();
                                        anchor.actor_mut().on_linked_down(&mut ctx, exit);
                                    }));
                                    ctx.flush_unstashed_staging();
                                    if let Err(payload) = res {
                                        crate::telemetry::record_actor_panic(
                                            A::Protocol::WIRE_NAME,
                                            "handler",
                                        );
                                        break 'batch Some(ExitReason::Panic(
                                            PanicError::from_panic_payload(&*payload),
                                        ));
                                    }
                                    if let Some(r) = ctx.__take_quit_reason() {
                                        break 'batch Some(r);
                                    }
                                    processed += 1;
                                    if processed >= batch_limit {
                                        break;
                                    }
                                }
                            }
                        }
                        if processed >= batch_limit {
                            break;
                        }

                        // 2. Drain any ready Response envelopes into the actor's PendingTable.
                        while let Some(resp) = anchor.mailbox().pop_response() {
                            if let Some(requester) = anchor.header().requester() {
                                requester.deliver_response(resp);
                            }
                        }
                    }

                    // 3. Pop next High/Normal business envelope, giving unstashed messages
                    //    priority ahead of newly arriving external messages of the same priority
                    //    (`unstashed_high > external_high > unstashed_normal > external_normal`).
                    let next_env = if ctx.has_unstashed() {
                        ctx.pop_unstashed_high()
                            .or_else(|| anchor.mailbox().pop_high_envelope())
                            .or_else(|| {
                                ctx.pop_unstashed_normal_with_slot().map(|(e, holds_slot)| {
                                    if holds_slot {
                                        anchor.mailbox().release_bounded_slots(1);
                                    }
                                    e
                                })
                            })
                            .or_else(|| anchor.mailbox().pop_envelope())
                    } else {
                        anchor.mailbox().pop_envelope()
                    };
                    let Some(env) = next_env else {
                        if unreachable_shutdown {
                            break 'batch Some(ExitReason::Unreachable);
                        }
                        if draining_shutdown {
                            break 'batch Some(ExitReason::UserShutdown);
                        }
                        break;
                    };

                    ctx.set_current_meta(env.sender(), env.broadcaster(), env.priority);
                    let is_business_msg = matches!(
                        env.body,
                        EnvelopeBody::Message(_)
                            | EnvelopeBody::Multicast { .. }
                            | EnvelopeBody::Request { .. }
                    );
                    let step_exit: Option<ExitReason> = match env.body {
                        EnvelopeBody::Down(down) => {
                            let down = *down;
                            // Release fired monitor bookkeeping + weak ref to terminated target immediately;
                            // suppress delivery if `demonitor` already cancelled this monitor!
                            if !anchor.header().clear_fired_monitor(down.monitor_id) {
                                None
                            } else {
                                let res = catch_unwind(AssertUnwindSafe(|| {
                                    let _guard = EventActorContextGuard::enter();
                                    anchor.actor_mut().on_watched_down(&mut ctx, down);
                                }));
                                match res {
                                    Ok(()) => ctx.__take_quit_reason(),
                                    Err(payload) => {
                                        crate::telemetry::record_actor_panic(
                                            A::Protocol::WIRE_NAME,
                                            "handler",
                                        );
                                        Some(ExitReason::Panic(PanicError::from_panic_payload(
                                            &*payload,
                                        )))
                                    }
                                }
                            }
                        }
                        EnvelopeBody::Action(boxed_any) => {
                            if dirty_activity {
                                ctx.touch_activity();
                                dirty_activity = false;
                            }
                            if let Ok(action) = boxed_any.downcast::<ActorAction<A>>() {
                                let res = catch_unwind(AssertUnwindSafe(|| {
                                    let _guard = EventActorContextGuard::enter();
                                    (action.0)(anchor.actor_mut(), &mut ctx);
                                }));
                                match res {
                                    Ok(()) => ctx.__take_quit_reason(),
                                    Err(payload) => {
                                        crate::telemetry::record_actor_panic(
                                            A::Protocol::WIRE_NAME,
                                            "handler",
                                        );
                                        Some(ExitReason::Panic(PanicError::from_panic_payload(
                                            &*payload,
                                        )))
                                    }
                                }
                            } else {
                                log::error!(
                                    "actor {addr} received mismatched ActorAction type; dropping action"
                                );
                                None
                            }
                        }
                        EnvelopeBody::Message(payload)
                        | EnvelopeBody::Multicast { payload, .. } => {
                            if let crate::protocol::Payload::Shared(ref arc) = payload {
                                ctx.set_current_broadcast(std::sync::Arc::clone(arc));
                            }
                            let run_sync = match A::MODE {
                                DispatchMode::AllSync => true,
                                DispatchMode::AllAsync => false,
                                DispatchMode::Mixed => !A::is_async_payload(&payload),
                            };
                            if run_sync {
                                // Zero-Future synchronous fast path!
                                let res = catch_unwind(AssertUnwindSafe(|| {
                                    let _guard = EventActorContextGuard::enter();
                                    anchor.actor_mut().dispatch_sync(&mut ctx, payload, None);
                                }));
                                match res {
                                    Ok(()) => ctx.__take_quit_reason(),
                                    Err(payload) => {
                                        crate::telemetry::record_actor_panic(
                                            A::Protocol::WIRE_NAME,
                                            "handler",
                                        );
                                        Some(ExitReason::Panic(PanicError::from_panic_payload(
                                            &*payload,
                                        )))
                                    }
                                }
                            } else {
                                if dirty_activity {
                                    ctx.touch_activity();
                                    dirty_activity = false;
                                }
                                // Native AFIT async path with 3-way `.await` multiplexing!
                                let outcome = {
                                    let (actor, header, mailbox) =
                                        anchor.split_actor_header_and_mailbox_mut();
                                    let fut = actor.dispatch_async(&mut ctx, payload, None);
                                    poll_with_3way_dispatch(
                                        fut,
                                        header,
                                        mailbox,
                                        &mut deferred_controls,
                                        |resp, current_waker| {
                                            if let Some(requester) = header.requester() {
                                                requester
                                                    .deliver_response_inline(resp, current_waker);
                                            }
                                        },
                                    )
                                    .await
                                };
                                match outcome {
                                    AsyncPollOutcome::Completed(()) => ctx.__take_quit_reason(),
                                    AsyncPollOutcome::Panicked(err) => {
                                        crate::telemetry::record_actor_panic(
                                            A::Protocol::WIRE_NAME,
                                            "handler",
                                        );
                                        Some(ExitReason::Panic(err))
                                    }
                                    AsyncPollOutcome::Killed => Some(ExitReason::Kill),
                                }
                            }
                        }
                        EnvelopeBody::Request {
                            payload, reply_to, ..
                        } => {
                            let payload = crate::protocol::Payload::Owned(payload);
                            let run_sync = match A::MODE {
                                DispatchMode::AllSync => true,
                                DispatchMode::AllAsync => false,
                                DispatchMode::Mixed => !A::is_async_payload(&payload),
                            };
                            if run_sync {
                                let res = catch_unwind(AssertUnwindSafe(|| {
                                    let _guard = EventActorContextGuard::enter();
                                    anchor.actor_mut().dispatch_sync(
                                        &mut ctx,
                                        payload,
                                        Some(reply_to),
                                    );
                                }));
                                match res {
                                    Ok(()) => ctx.__take_quit_reason(),
                                    Err(payload) => {
                                        crate::telemetry::record_actor_panic(
                                            A::Protocol::WIRE_NAME,
                                            "handler",
                                        );
                                        Some(ExitReason::Panic(PanicError::from_panic_payload(
                                            &*payload,
                                        )))
                                    }
                                }
                            } else {
                                if dirty_activity {
                                    ctx.touch_activity();
                                    dirty_activity = false;
                                }
                                let outcome = {
                                    let (actor, header, mailbox) =
                                        anchor.split_actor_header_and_mailbox_mut();
                                    let fut =
                                        actor.dispatch_async(&mut ctx, payload, Some(reply_to));
                                    poll_with_3way_dispatch(
                                        fut,
                                        header,
                                        mailbox,
                                        &mut deferred_controls,
                                        |resp, current_waker| {
                                            if let Some(requester) = header.requester() {
                                                requester
                                                    .deliver_response_inline(resp, current_waker);
                                            }
                                        },
                                    )
                                    .await
                                };
                                match outcome {
                                    AsyncPollOutcome::Completed(()) => ctx.__take_quit_reason(),
                                    AsyncPollOutcome::Panicked(err) => {
                                        crate::telemetry::record_actor_panic(
                                            A::Protocol::WIRE_NAME,
                                            "handler",
                                        );
                                        Some(ExitReason::Panic(err))
                                    }
                                    AsyncPollOutcome::Killed => Some(ExitReason::Kill),
                                }
                            }
                        }
                    };
                    ctx.clear_current_meta();
                    if is_business_msg {
                        dirty_activity = true;
                        biz_processed += 1;
                    }

                    if let Some(reason) = step_exit {
                        break 'batch Some(reason);
                    }
                    processed += 1;
                }
                if dirty_activity {
                    ctx.touch_activity();
                }
                None
            };
            batch_telemetry.finish_batch(A::Protocol::WIRE_NAME, biz_processed, batch_timer);
            if let Some(reason) = batch_exit {
                break 'run reason;
            }

            // Hit batch ceiling (default 64) -> cooperatively yield worker while keeping
            // internal High > Normal priority intact.
            if processed >= batch_limit {
                tokio::task::yield_now().await;
                continue;
            }
        }

        // Check deferred controls, unstashed messages, or UserShutdown/Unreachable before parking.
        if !deferred_controls.is_empty() || ctx.has_unstashed() {
            continue;
        }
        if unreachable_shutdown {
            break 'run ExitReason::Unreachable;
        }
        if draining_shutdown {
            break 'run ExitReason::UserShutdown;
        }

        match anchor.try_park_or_unreachable_after_drain() {
            ParkDecision::Continue => continue,
            ParkDecision::Unreachable => break 'run ExitReason::Unreachable,
            ParkDecision::AlreadyClosed => {
                // Inspect control queue to preserve exact Kill / Quit reason.
                while let Some(sig) = anchor.mailbox().pop_control() {
                    match sig {
                        ControlSignal::Kill => break 'run ExitReason::Kill,
                        ControlSignal::Unreachable => {}
                        ControlSignal::Quit(r) => break 'run r,
                        ControlSignal::UserShutdown => draining_shutdown = true,
                        other => deferred_controls.push_back(other),
                    }
                }
                // Drain any business envelopes enqueued strictly before the
                // last ActorRef dropped (Dekker window in `try_park_inner`).
                if anchor.mailbox().has_envelopes()
                    || !deferred_controls.is_empty()
                    || ctx.has_unstashed()
                {
                    unreachable_shutdown = true;
                    continue;
                }
                break 'run ExitReason::Unreachable;
            }
            ParkDecision::Park => {
                anchor.mailbox().wake_slot().notified().await;
                // Restore ACTIVE_BIT immediately on wakeup (including stale Notify permits)
                // without an unnecessary SeqCst fence on the normal path.
                anchor.header().ensure_active_on_wake();
            }
        }
    };

    // ── Phase 3: Unified 6-Step Exit Sequence ────────────────────────────────
    run_unified_exit(&mut anchor, &mut ctx, &system, addr, exit_reason);
    drop(ctx);
    drop(anchor);
}

/// Stack batch capacity for the synchronous amortized pop fast path
/// (`BoundedRing` / `UnorderedSharded`). Sized at 32 envelopes (~2.5 KiB) so
/// the active batch stays hot inside L1d cache while amortizing consumer atomic
/// updates by up to 32×.
const SYNC_STACK_BATCH_CAP: usize = 32;

#[allow(clippy::large_enum_variant)]
enum SyncBatchOutcome<P: Protocol> {
    Empty,
    Yield,
    Exit(ExitReason),
    AsyncStep { env: Envelope<P>, processed: usize },
}

async fn run_single_async_envelope<A>(
    anchor: &mut HostAnchor<A::Protocol, A>,
    ctx: &mut Context<A>,
    deferred_controls: &mut VecDeque<ControlSignal>,
    env: Envelope<A::Protocol>,
) -> Option<ExitReason>
where
    A: Actor + HandlerDispatch,
{
    let sender = env.sender();
    let broadcaster = env.broadcaster();
    let priority = env.priority;
    ctx.set_current_meta(sender, broadcaster, priority);
    let step_exit = match env.body {
        EnvelopeBody::Message(payload) | EnvelopeBody::Multicast { payload, .. } => {
            if let crate::protocol::Payload::Shared(ref arc) = payload {
                ctx.set_current_broadcast(std::sync::Arc::clone(arc));
            }
            let outcome = {
                let (actor, header, mailbox) = anchor.split_actor_header_and_mailbox_mut();
                let fut = actor.dispatch_async(ctx, payload, None);
                poll_with_3way_dispatch(
                    fut,
                    header,
                    mailbox,
                    deferred_controls,
                    |resp, current_waker| {
                        if let Some(requester) = header.requester() {
                            requester.deliver_response_inline(resp, current_waker);
                        }
                    },
                )
                .await
            };
            match outcome {
                AsyncPollOutcome::Completed(()) => ctx.__take_quit_reason(),
                AsyncPollOutcome::Panicked(err) => {
                    crate::telemetry::record_actor_panic(A::Protocol::WIRE_NAME, "handler");
                    Some(ExitReason::Panic(err))
                }
                AsyncPollOutcome::Killed => Some(ExitReason::Kill),
            }
        }
        EnvelopeBody::Request {
            payload, reply_to, ..
        } => {
            let payload = crate::protocol::Payload::Owned(payload);
            let outcome = {
                let (actor, header, mailbox) = anchor.split_actor_header_and_mailbox_mut();
                let fut = actor.dispatch_async(ctx, payload, Some(reply_to));
                poll_with_3way_dispatch(
                    fut,
                    header,
                    mailbox,
                    deferred_controls,
                    |resp, current_waker| {
                        if let Some(requester) = header.requester() {
                            requester.deliver_response_inline(resp, current_waker);
                        }
                    },
                )
                .await
            };
            match outcome {
                AsyncPollOutcome::Completed(()) => ctx.__take_quit_reason(),
                AsyncPollOutcome::Panicked(err) => {
                    crate::telemetry::record_actor_panic(A::Protocol::WIRE_NAME, "handler");
                    Some(ExitReason::Panic(err))
                }
                AsyncPollOutcome::Killed => Some(ExitReason::Kill),
            }
        }
        _ => None,
    };
    ctx.flush_unstashed_staging();
    ctx.clear_current_meta();
    step_exit
}

/// Pure synchronous batch runner for `A::IS_SYNC` actors backed by a
/// batch-capable mailbox queue (`BoundedRing` or `UnorderedSharded`).
///
/// Kept as a plain non-`async` function so [`StackBatch`] lives strictly on the
/// CPU stack and adds **0 bytes** to the Tokio actor Future state machine.
#[allow(clippy::too_many_arguments)]
#[inline]
fn is_sync_envelope<A: Actor + HandlerDispatch>(env: &Envelope<A::Protocol>) -> bool {
    match &env.body {
        EnvelopeBody::Message(p) | EnvelopeBody::Multicast { payload: p, .. } => {
            !A::is_async_payload(p)
        }
        EnvelopeBody::Request { payload, .. } => !A::is_async_protocol(payload),
        EnvelopeBody::Down(_) | EnvelopeBody::Action(_) => true,
    }
}

#[allow(clippy::too_many_arguments)]
fn run_sync_batch<A>(
    anchor: &mut HostAnchor<A::Protocol, A>,
    ctx: &mut Context<A>,
    deferred_controls: &mut VecDeque<ControlSignal>,
    addr: ActorAddr,
    batch_limit: usize,
    draining_shutdown: &mut bool,
    unreachable_shutdown: &mut bool,
) -> (SyncBatchOutcome<A::Protocol>, usize)
where
    A: Actor + HandlerDispatch,
{
    let mut batch = StackBatch::<Envelope<A::Protocol>, SYNC_STACK_BATCH_CAP>::new();
    let is_bounded = anchor.mailbox().is_bounded();
    let is_mixed = matches!(A::MODE, DispatchMode::Mixed);
    let mut batch_holds_slots = false;
    let mut pending_slot_releases = 0usize;
    let mut processed = 0usize;
    let mut biz_processed = 0usize;
    let mut dirty_activity = false;

    let spill_batch = |batch: &mut StackBatch<Envelope<A::Protocol>, SYNC_STACK_BATCH_CAP>,
                       holds_slots: bool,
                       pending_releases: &mut usize,
                       mailbox: &ActorMailbox<A::Protocol>,
                       ctx: &Context<A>| {
        if *pending_releases > 0 {
            mailbox.release_bounded_slots(*pending_releases);
            *pending_releases = 0;
        }
        if !batch.is_empty() {
            ctx.prepend_prefetched_normal_from_batch(batch, holds_slots);
        }
    };

    let refill_normal_batch =
        |batch: &mut StackBatch<Envelope<A::Protocol>, SYNC_STACK_BATCH_CAP>,
         holds_slots: &mut bool,
         pending_releases: &mut usize,
         mailbox: &ActorMailbox<A::Protocol>,
         max_fill: usize|
         -> Option<(Envelope<A::Protocol>, bool)> {
            if *pending_releases > 0 {
                mailbox.release_bounded_slots(*pending_releases);
                *pending_releases = 0;
            }
            if is_mixed {
                // `R4-PERF-04` + `R4-BUG-06`: Both bounded AND unbounded `Mixed`
                // actors pop only the contiguous synchronous prefix so async
                // envelopes stay at the head of the queue with 0 `Vec` spill.
                if mailbox.fill_normal_sync_prefix_deferred(batch, max_fill, is_sync_envelope::<A>)
                    > 0
                {
                    let env = batch.pop_front().expect("batch just refilled");
                    let item_slot = is_bounded && env.counts_toward_capacity();
                    *holds_slots = is_bounded && !batch.is_empty();
                    Some((env, item_slot))
                } else {
                    *holds_slots = false;
                    mailbox.pop_envelope().map(|e| (e, false))
                }
            } else if is_bounded {
                // `R4-BUG-06`: Bounded `AllSync` actors amortize consumer queue-head
                // updates across 32 messages while releasing each bounded slot only
                // as its handler starts (preventing `capacity + 31` over-admission).
                if mailbox.fill_normal_batch_deferred(batch, max_fill) > 0 {
                    let env = batch.pop_front().expect("batch just refilled");
                    let item_slot = env.counts_toward_capacity();
                    *holds_slots = !batch.is_empty();
                    Some((env, item_slot))
                } else {
                    *holds_slots = false;
                    mailbox.pop_envelope().map(|e| (e, false))
                }
            } else if mailbox.fill_normal_batch(batch, max_fill) > 0 {
                *holds_slots = false;
                Some((batch.pop_front().expect("batch just refilled"), false))
            } else {
                *holds_slots = false;
                mailbox.pop_envelope().map(|e| (e, false))
            }
        };

    while processed < batch_limit {
        if !deferred_controls.is_empty() || anchor.mailbox().has_aux_pending() {
            // 1. Drain deferred & live Control signals (highest priority).
            while let Some(sig) = deferred_controls
                .pop_front()
                .or_else(|| anchor.mailbox().pop_control())
            {
                match sig {
                    ControlSignal::Kill => {
                        spill_batch(
                            &mut batch,
                            batch_holds_slots,
                            &mut pending_slot_releases,
                            anchor.mailbox(),
                            ctx,
                        );
                        return (SyncBatchOutcome::Exit(ExitReason::Kill), biz_processed);
                    }
                    ControlSignal::Unreachable => {
                        *unreachable_shutdown = true;
                    }
                    ControlSignal::Quit(reason) => {
                        spill_batch(
                            &mut batch,
                            batch_holds_slots,
                            &mut pending_slot_releases,
                            anchor.mailbox(),
                            ctx,
                        );
                        return (SyncBatchOutcome::Exit(reason), biz_processed);
                    }
                    ControlSignal::UserShutdown => {
                        *draining_shutdown = true;
                    }
                    ControlSignal::NodeDown(id, nd) => {
                        if !ctx.accept_node_down(id) {
                            continue;
                        }
                        ctx.clear_current_meta();
                        let res = catch_unwind(AssertUnwindSafe(|| {
                            let _guard = EventActorContextGuard::enter();
                            anchor.actor_mut().on_node_down(ctx, nd);
                        }));
                        ctx.flush_unstashed_staging();
                        if let Err(payload) = res {
                            crate::telemetry::record_actor_panic(A::Protocol::WIRE_NAME, "handler");
                            spill_batch(
                                &mut batch,
                                batch_holds_slots,
                                &mut pending_slot_releases,
                                anchor.mailbox(),
                                ctx,
                            );
                            return (
                                SyncBatchOutcome::Exit(ExitReason::Panic(
                                    PanicError::from_panic_payload(&*payload),
                                )),
                                biz_processed,
                            );
                        }
                        if let Some(r) = ctx.__take_quit_reason() {
                            spill_batch(
                                &mut batch,
                                batch_holds_slots,
                                &mut pending_slot_releases,
                                anchor.mailbox(),
                                ctx,
                            );
                            return (SyncBatchOutcome::Exit(r), biz_processed);
                        }
                        processed += 1;
                        if processed >= batch_limit {
                            break;
                        }
                    }
                    ControlSignal::LinkedExit(exit) => {
                        if !anchor.header().accept_linked_exit(exit.source) {
                            continue;
                        }
                        if exit.reason == ExitReason::Kill {
                            spill_batch(
                                &mut batch,
                                batch_holds_slots,
                                &mut pending_slot_releases,
                                anchor.mailbox(),
                                ctx,
                            );
                            return (SyncBatchOutcome::Exit(ExitReason::Kill), biz_processed);
                        }
                        ctx.clear_current_meta();
                        let res = catch_unwind(AssertUnwindSafe(|| {
                            let _guard = EventActorContextGuard::enter();
                            anchor.actor_mut().on_linked_down(ctx, exit);
                        }));
                        ctx.flush_unstashed_staging();
                        if let Err(payload) = res {
                            crate::telemetry::record_actor_panic(A::Protocol::WIRE_NAME, "handler");
                            spill_batch(
                                &mut batch,
                                batch_holds_slots,
                                &mut pending_slot_releases,
                                anchor.mailbox(),
                                ctx,
                            );
                            return (
                                SyncBatchOutcome::Exit(ExitReason::Panic(
                                    PanicError::from_panic_payload(&*payload),
                                )),
                                biz_processed,
                            );
                        }
                        if let Some(r) = ctx.__take_quit_reason() {
                            spill_batch(
                                &mut batch,
                                batch_holds_slots,
                                &mut pending_slot_releases,
                                anchor.mailbox(),
                                ctx,
                            );
                            return (SyncBatchOutcome::Exit(r), biz_processed);
                        }
                        processed += 1;
                        if processed >= batch_limit {
                            break;
                        }
                    }
                }
            }

            // 2. Drain any ready Response envelopes into the actor's PendingTable.
            while let Some(resp) = anchor.mailbox().pop_response() {
                if let Some(requester) = anchor.header().requester() {
                    requester.deliver_response(resp);
                }
            }
            if processed >= batch_limit {
                break;
            }
        }

        // 3. Pop next High/Normal envelope preserving strict priority:
        //    `unstashed_high > external_high > unstashed_normal > external_normal (batch/mailbox)`.
        let (env, item_holds_slot) = if ctx.has_unstashed() {
            if let Some(u_hi) = ctx.pop_unstashed_high() {
                (u_hi, false)
            } else if anchor.mailbox().has_high_pending()
                && let Some(ext_hi) = anchor.mailbox().pop_high_envelope()
            {
                (ext_hi, false)
            } else if let Some(u_norm) = ctx.pop_unstashed_normal_with_slot() {
                u_norm
            } else if let Some(norm) = batch.pop_front() {
                let has_slot = batch_holds_slots && norm.counts_toward_capacity();
                if batch.is_empty() {
                    batch_holds_slots = false;
                }
                (norm, has_slot)
            } else {
                let max_fill = (batch_limit - processed).min(SYNC_STACK_BATCH_CAP);
                let Some(pair) = refill_normal_batch(
                    &mut batch,
                    &mut batch_holds_slots,
                    &mut pending_slot_releases,
                    anchor.mailbox(),
                    max_fill,
                ) else {
                    break;
                };
                pair
            }
        } else if anchor.mailbox().has_high_pending() {
            if let Some(hi) = anchor.mailbox().pop_high_envelope() {
                (hi, false)
            } else if let Some(norm) = batch.pop_front() {
                let has_slot = batch_holds_slots && norm.counts_toward_capacity();
                if batch.is_empty() {
                    batch_holds_slots = false;
                }
                (norm, has_slot)
            } else {
                let max_fill = (batch_limit - processed).min(SYNC_STACK_BATCH_CAP);
                let Some(pair) = refill_normal_batch(
                    &mut batch,
                    &mut batch_holds_slots,
                    &mut pending_slot_releases,
                    anchor.mailbox(),
                    max_fill,
                ) else {
                    break;
                };
                pair
            }
        } else if let Some(norm) = batch.pop_front() {
            let has_slot = batch_holds_slots && norm.counts_toward_capacity();
            if batch.is_empty() {
                batch_holds_slots = false;
            }
            (norm, has_slot)
        } else {
            let max_fill = (batch_limit - processed).min(SYNC_STACK_BATCH_CAP);
            let Some(pair) = refill_normal_batch(
                &mut batch,
                &mut batch_holds_slots,
                &mut pending_slot_releases,
                anchor.mailbox(),
                max_fill,
            ) else {
                break;
            };
            pair
        };

        if item_holds_slot {
            // `R4-BUG-06`: Release this message's bounded mailbox slot immediately
            // before its handler executes so synchronous self-sends and immediate
            // caller follow-up sends on `capacity >= 2` actors never observe a
            // phantom `MailboxFull`, while queued/prefetched items behind it keep
            // holding their slots until their turn begins.
            anchor.mailbox().release_bounded_slots(1);
        }

        if matches!(A::MODE, DispatchMode::Mixed)
            && matches!(
                &env.body,
                EnvelopeBody::Message(p) | EnvelopeBody::Multicast { payload: p, .. }
                    if A::is_async_payload(p)
            )
        {
            if dirty_activity {
                ctx.touch_activity();
            }
            spill_batch(
                &mut batch,
                batch_holds_slots,
                &mut pending_slot_releases,
                anchor.mailbox(),
                ctx,
            );
            return (
                SyncBatchOutcome::AsyncStep { env, processed },
                biz_processed,
            );
        }

        let env_sender = env.sender();
        let env_priority = env.priority;
        ctx.set_current_meta(env_sender, env.broadcaster(), env_priority);
        let is_business_msg = matches!(
            env.body,
            EnvelopeBody::Message(_)
                | EnvelopeBody::Multicast { .. }
                | EnvelopeBody::Request { .. }
        );
        let step_exit: Option<ExitReason> = match env.body {
            EnvelopeBody::Down(down) => {
                let down = *down;
                if !anchor.header().clear_fired_monitor(down.monitor_id) {
                    None
                } else {
                    let res = catch_unwind(AssertUnwindSafe(|| {
                        let _guard = EventActorContextGuard::enter();
                        anchor.actor_mut().on_watched_down(ctx, down);
                    }));
                    match res {
                        Ok(()) => ctx.__take_quit_reason(),
                        Err(payload) => {
                            crate::telemetry::record_actor_panic(A::Protocol::WIRE_NAME, "handler");
                            Some(ExitReason::Panic(PanicError::from_panic_payload(&*payload)))
                        }
                    }
                }
            }
            EnvelopeBody::Action(boxed_any) => {
                if dirty_activity {
                    ctx.touch_activity();
                    dirty_activity = false;
                }
                if let Ok(action) = boxed_any.downcast::<ActorAction<A>>() {
                    let res = catch_unwind(AssertUnwindSafe(|| {
                        let _guard = EventActorContextGuard::enter();
                        (action.0)(anchor.actor_mut(), ctx);
                    }));
                    match res {
                        Ok(()) => ctx.__take_quit_reason(),
                        Err(payload) => {
                            crate::telemetry::record_actor_panic(A::Protocol::WIRE_NAME, "handler");
                            Some(ExitReason::Panic(PanicError::from_panic_payload(&*payload)))
                        }
                    }
                } else {
                    log::error!(
                        "actor {addr} received mismatched ActorAction type; dropping action"
                    );
                    None
                }
            }
            EnvelopeBody::Message(payload) | EnvelopeBody::Multicast { payload, .. } => {
                if let crate::protocol::Payload::Shared(ref arc) = payload {
                    ctx.set_current_broadcast(std::sync::Arc::clone(arc));
                }
                let res = catch_unwind(AssertUnwindSafe(|| {
                    let _guard = EventActorContextGuard::enter();
                    anchor.actor_mut().dispatch_sync(ctx, payload, None);
                }));
                match res {
                    Ok(()) => ctx.__take_quit_reason(),
                    Err(payload) => {
                        crate::telemetry::record_actor_panic(A::Protocol::WIRE_NAME, "handler");
                        Some(ExitReason::Panic(PanicError::from_panic_payload(&*payload)))
                    }
                }
            }
            EnvelopeBody::Request {
                message_id,
                payload,
                reply_to,
            } => {
                let wrapped = crate::protocol::Payload::Owned(payload);
                if matches!(A::MODE, DispatchMode::Mixed) && A::is_async_payload(&wrapped) {
                    let raw_payload = match wrapped {
                        crate::protocol::Payload::Owned(p) => p,
                        crate::protocol::Payload::Shared(_) => unreachable!(),
                    };
                    ctx.clear_current_meta();
                    if dirty_activity {
                        ctx.touch_activity();
                    }
                    spill_batch(
                        &mut batch,
                        batch_holds_slots,
                        &mut pending_slot_releases,
                        anchor.mailbox(),
                        ctx,
                    );
                    let rebuilt = Envelope::request(
                        env_sender,
                        reply_to,
                        message_id,
                        env_priority,
                        raw_payload,
                    );
                    return (
                        SyncBatchOutcome::AsyncStep {
                            env: rebuilt,
                            processed,
                        },
                        biz_processed,
                    );
                }
                let res = catch_unwind(AssertUnwindSafe(|| {
                    let _guard = EventActorContextGuard::enter();
                    anchor
                        .actor_mut()
                        .dispatch_sync(ctx, wrapped, Some(reply_to));
                }));
                match res {
                    Ok(()) => ctx.__take_quit_reason(),
                    Err(payload) => {
                        crate::telemetry::record_actor_panic(A::Protocol::WIRE_NAME, "handler");
                        Some(ExitReason::Panic(PanicError::from_panic_payload(&*payload)))
                    }
                }
            }
        };
        ctx.clear_current_meta();
        if is_business_msg {
            dirty_activity = true;
            biz_processed += 1;
        }

        if let Some(reason) = step_exit {
            spill_batch(
                &mut batch,
                batch_holds_slots,
                &mut pending_slot_releases,
                anchor.mailbox(),
                ctx,
            );
            return (SyncBatchOutcome::Exit(reason), biz_processed);
        }
        processed += 1;
    }

    if dirty_activity {
        ctx.touch_activity();
    }
    spill_batch(
        &mut batch,
        batch_holds_slots,
        &mut pending_slot_releases,
        anchor.mailbox(),
        ctx,
    );

    let outcome = if processed >= batch_limit || ctx.has_unstashed() {
        SyncBatchOutcome::Yield
    } else if *unreachable_shutdown {
        SyncBatchOutcome::Exit(ExitReason::Unreachable)
    } else if *draining_shutdown {
        SyncBatchOutcome::Exit(ExitReason::UserShutdown)
    } else {
        SyncBatchOutcome::Empty
    };
    (outcome, biz_processed)
}

/// Executes the unified 6-step exit sequence (SPEC §2.5) exactly once.
fn run_unified_exit<A>(
    anchor: &mut HostAnchor<A::Protocol, A>,
    ctx: &mut Context<A>,
    system: &ActorSystem,
    addr: ActorAddr,
    reason: ExitReason,
) where
    A: Actor,
{
    // Step 1: Permanently seal `upgrade()`, close mailbox, bounce all unstashed
    // and queued requests with `RequestError::ReceiverDown`, and dead-letter trace queued tells.
    anchor.header().mark_closed();
    anchor.header().set_phase(ActorPhase::Exiting);
    let released_prefetched = ctx.drain_unstashed_on_close(addr);
    if released_prefetched > 0 {
        anchor.mailbox().release_bounded_slots(released_prefetched);
    }
    let _drained = anchor.mailbox().close_and_drain();

    // Step 2: Cancel waiting-side pending request timers, idle/interval timers,
    // and node monitors, releasing quotas/keepalives immediately.
    anchor.header().cancel_all_pending();
    ctx.cleanup_timers();
    ctx.cleanup_node_monitors();

    // Step 3: Invoke synchronous `on_exit(reason)` exactly once inside `catch_unwind`
    // (only when the actor instance `A` is live — skipped if `spawn_with` failed,
    // panicked, or was killed before constructing `A`).
    // Even if `on_exit` panics, Steps 4-6 MUST still execute!
    if anchor.is_actor_live() {
        ctx.clear_current_meta();
        let on_exit_reason = reason.clone();
        if let Err(payload) = catch_unwind(AssertUnwindSafe(|| {
            let _guard = EventActorContextGuard::enter();
            anchor.actor_mut().on_exit(ctx, on_exit_reason);
        })) {
            crate::telemetry::record_actor_panic(A::Protocol::WIRE_NAME, "on_exit");
            let panic_err = PanicError::from_panic_payload(&*payload);
            log::error!("actor {addr} panicked inside on_exit({reason}): {panic_err}");
        }
    }

    // Step 4 & 5: Clean up attachments & fan out termination notifications
    // (`Down`/`Exit` fan-out added in S12; `attach_on_terminate` fires now).
    anchor.header().notify_terminated(&reason);

    // Step 6: Drop `A` in place on this host task (wrapped in `catch_unwind`),
    // then unregister from `ActorSystem::active_actors` so `shutdown().await`
    // observes full actor teardown.
    if let Err(payload) = catch_unwind(AssertUnwindSafe(|| {
        anchor.drop_actor_in_place();
    })) {
        crate::telemetry::record_actor_panic(A::Protocol::WIRE_NAME, "drop");
        let panic_err = PanicError::from_panic_payload(&*payload);
        log::error!("actor {addr} panicked inside Drop: {panic_err}");
    }

    system.unregister_active_actor(addr);
}

// ── Deterministic Single-Actor Harness Entry Points (`S57`, `feature = "test-util"`) ──

#[cfg(feature = "test-util")]
#[allow(clippy::large_enum_variant)]
pub(crate) enum HarnessInitOutcome<A: Actor> {
    Started {
        addr: ActorAddr,
        actor_ref: ActorRef<A::Protocol>,
        anchor: HostAnchor<A::Protocol, A>,
        ctx: Context<A>,
        deferred_controls: VecDeque<ControlSignal>,
    },
    Failed(ExitReason),
}

#[cfg(feature = "test-util")]
pub(crate) async fn harness_prepare_and_start<A>(
    system: &ActorSystem,
    actor: A,
    opts: SpawnOptions,
) -> Result<HarnessInitOutcome<A>, ActorError>
where
    A: Actor + HandlerDispatch,
{
    let (addr, effective_capacity, effective_policy) =
        prepare_spawn_params::<A::Protocol>(system, opts)?;
    let (local_strong, anchor) = HostAnchor::<A::Protocol, A>::allocate_for_system_with_policy(
        addr,
        effective_capacity,
        effective_policy,
        WakeSlot::new_async(),
        actor,
        system,
    );
    let (actor_ref, mut anchor) = register_event_actor(
        system,
        addr,
        opts.hidden,
        ActorRef::from_local(local_strong),
        anchor,
    )?;

    let sys_view = system.internal_view();
    let mut ctx = Context::<A>::new_live(anchor.weak_ref(), sys_view.clone());
    let mut deferred_controls: VecDeque<ControlSignal> = VecDeque::new();

    let start_outcome = {
        let (actor_mut, header, mailbox) = anchor.split_actor_header_and_mailbox_mut();
        let start_fut = actor_mut.on_start(&mut ctx);
        poll_with_3way_dispatch(
            start_fut,
            header,
            mailbox,
            &mut deferred_controls,
            |resp, current_waker| {
                if let Some(requester) = header.requester() {
                    requester.deliver_response_inline(resp, current_waker);
                }
            },
        )
        .await
    };

    let init_err = match start_outcome {
        AsyncPollOutcome::Killed => Some(ExitReason::Kill),
        AsyncPollOutcome::Panicked(p) => {
            crate::telemetry::record_actor_panic(A::Protocol::WIRE_NAME, "on_start");
            Some(ExitReason::Panic(p))
        }
        AsyncPollOutcome::Completed(Err(err)) => Some(ExitReason::Failed(err)),
        AsyncPollOutcome::Completed(Ok(())) => {
            ctx.flush_unstashed_staging();
            ctx.__take_quit_reason()
        }
    };

    if let Some(reason) = init_err {
        drop(actor_ref);
        run_unified_exit(&mut anchor, &mut ctx, &sys_view, addr, reason.clone());
        drop(ctx);
        drop(anchor);
        return Ok(HarnessInitOutcome::Failed(reason));
    }

    anchor.header().set_phase(ActorPhase::Running);
    Ok(HarnessInitOutcome::Started {
        addr,
        actor_ref,
        anchor,
        ctx,
        deferred_controls,
    })
}

#[cfg(feature = "test-util")]
pub(crate) async fn harness_step_one<A>(
    anchor: &mut HostAnchor<A::Protocol, A>,
    ctx: &mut Context<A>,
    deferred_controls: &mut VecDeque<ControlSignal>,
    addr: ActorAddr,
    draining_shutdown: &mut bool,
    unreachable_shutdown: &mut bool,
) -> (bool, Option<ExitReason>)
where
    A: Actor + HandlerDispatch,
{
    // 1. Process at most ONE pending control signal first (highest priority).
    if let Some(sig) = deferred_controls
        .pop_front()
        .or_else(|| anchor.mailbox().pop_control())
    {
        match sig {
            ControlSignal::Kill => return (true, Some(ExitReason::Kill)),
            ControlSignal::Unreachable => {
                *unreachable_shutdown = true;
                let idle = !anchor.mailbox().has_envelopes()
                    && !anchor.mailbox().has_aux_pending()
                    && deferred_controls.is_empty()
                    && !ctx.has_unstashed();
                return (true, idle.then_some(ExitReason::Unreachable));
            }
            ControlSignal::Quit(reason) => return (true, Some(reason)),
            ControlSignal::UserShutdown => {
                *draining_shutdown = true;
                let idle = !anchor.mailbox().has_envelopes()
                    && !anchor.mailbox().has_aux_pending()
                    && deferred_controls.is_empty()
                    && !ctx.has_unstashed();
                return (true, idle.then_some(ExitReason::UserShutdown));
            }
            ControlSignal::NodeDown(id, nd) => {
                if !ctx.accept_node_down(id) {
                    return (true, None);
                }
                ctx.clear_current_meta();
                let res = catch_unwind(AssertUnwindSafe(|| {
                    let _guard = EventActorContextGuard::enter();
                    anchor.actor_mut().on_node_down(ctx, nd);
                }));
                ctx.flush_unstashed_staging();
                if let Err(payload) = res {
                    return (
                        true,
                        Some(ExitReason::Panic(PanicError::from_panic_payload(&*payload))),
                    );
                }
                return (true, ctx.__take_quit_reason());
            }
            ControlSignal::LinkedExit(exit) => {
                if !anchor.header().accept_linked_exit(exit.source) {
                    return (true, None);
                }
                if exit.reason == ExitReason::Kill {
                    return (true, Some(ExitReason::Kill));
                }
                ctx.clear_current_meta();
                let res = catch_unwind(AssertUnwindSafe(|| {
                    let _guard = EventActorContextGuard::enter();
                    anchor.actor_mut().on_linked_down(ctx, exit);
                }));
                ctx.flush_unstashed_staging();
                if let Err(payload) = res {
                    return (
                        true,
                        Some(ExitReason::Panic(PanicError::from_panic_payload(&*payload))),
                    );
                }
                return (true, ctx.__take_quit_reason());
            }
        }
    }

    // 2. Drain any ready responses before stepping the next envelope.
    let mut delivered_resp = false;
    while let Some(resp) = anchor.mailbox().pop_response() {
        delivered_resp = true;
        if let Some(requester) = anchor.header().requester() {
            requester.deliver_response(resp);
        }
    }

    // 3. Pop at most ONE High/Normal envelope preserving strict priority.
    let next_env = if ctx.has_unstashed() {
        ctx.pop_unstashed_high()
            .or_else(|| anchor.mailbox().pop_high_envelope())
            .or_else(|| {
                ctx.pop_unstashed_normal_with_slot().map(|(e, holds_slot)| {
                    if holds_slot {
                        anchor.mailbox().release_bounded_slots(1);
                    }
                    e
                })
            })
            .or_else(|| anchor.mailbox().pop_envelope())
    } else {
        anchor.mailbox().pop_envelope()
    };

    let Some(env) = next_env else {
        if *unreachable_shutdown {
            return (true, Some(ExitReason::Unreachable));
        }
        if *draining_shutdown {
            return (true, Some(ExitReason::UserShutdown));
        }
        return (delivered_resp, None);
    };

    ctx.set_current_meta(env.sender(), env.broadcaster(), env.priority);
    let is_business_msg = matches!(
        env.body,
        EnvelopeBody::Message(_) | EnvelopeBody::Multicast { .. } | EnvelopeBody::Request { .. }
    );

    let step_exit: Option<ExitReason> = match env.body {
        EnvelopeBody::Down(down) => {
            let down = *down;
            if !anchor.header().clear_fired_monitor(down.monitor_id) {
                None
            } else {
                let res = catch_unwind(AssertUnwindSafe(|| {
                    let _guard = EventActorContextGuard::enter();
                    anchor.actor_mut().on_watched_down(ctx, down);
                }));
                match res {
                    Ok(()) => ctx.__take_quit_reason(),
                    Err(payload) => {
                        Some(ExitReason::Panic(PanicError::from_panic_payload(&*payload)))
                    }
                }
            }
        }
        EnvelopeBody::Action(boxed_any) => {
            if let Ok(action) = boxed_any.downcast::<ActorAction<A>>() {
                let res = catch_unwind(AssertUnwindSafe(|| {
                    let _guard = EventActorContextGuard::enter();
                    (action.0)(anchor.actor_mut(), ctx);
                }));
                match res {
                    Ok(()) => ctx.__take_quit_reason(),
                    Err(payload) => {
                        Some(ExitReason::Panic(PanicError::from_panic_payload(&*payload)))
                    }
                }
            } else {
                log::error!("actor {addr} received mismatched ActorAction type; dropping action");
                None
            }
        }
        EnvelopeBody::Message(payload) | EnvelopeBody::Multicast { payload, .. } => {
            if let crate::protocol::Payload::Shared(ref arc) = payload {
                ctx.set_current_broadcast(std::sync::Arc::clone(arc));
            }
            let run_sync = match A::MODE {
                DispatchMode::AllSync => true,
                DispatchMode::AllAsync => false,
                DispatchMode::Mixed => !A::is_async_payload(&payload),
            };
            if run_sync {
                let res = catch_unwind(AssertUnwindSafe(|| {
                    let _guard = EventActorContextGuard::enter();
                    anchor.actor_mut().dispatch_sync(ctx, payload, None);
                }));
                match res {
                    Ok(()) => ctx.__take_quit_reason(),
                    Err(payload) => {
                        Some(ExitReason::Panic(PanicError::from_panic_payload(&*payload)))
                    }
                }
            } else {
                let outcome = {
                    let (actor_mut, header, mailbox) = anchor.split_actor_header_and_mailbox_mut();
                    let fut = actor_mut.dispatch_async(ctx, payload, None);
                    poll_with_3way_dispatch(
                        fut,
                        header,
                        mailbox,
                        deferred_controls,
                        |resp, current_waker| {
                            if let Some(requester) = header.requester() {
                                requester.deliver_response_inline(resp, current_waker);
                            }
                        },
                    )
                    .await
                };
                match outcome {
                    AsyncPollOutcome::Completed(()) => ctx.__take_quit_reason(),
                    AsyncPollOutcome::Panicked(err) => Some(ExitReason::Panic(err)),
                    AsyncPollOutcome::Killed => Some(ExitReason::Kill),
                }
            }
        }
        EnvelopeBody::Request {
            payload, reply_to, ..
        } => {
            let payload = crate::protocol::Payload::Owned(payload);
            let run_sync = match A::MODE {
                DispatchMode::AllSync => true,
                DispatchMode::AllAsync => false,
                DispatchMode::Mixed => !A::is_async_payload(&payload),
            };
            if run_sync {
                let res = catch_unwind(AssertUnwindSafe(|| {
                    let _guard = EventActorContextGuard::enter();
                    anchor
                        .actor_mut()
                        .dispatch_sync(ctx, payload, Some(reply_to));
                }));
                match res {
                    Ok(()) => ctx.__take_quit_reason(),
                    Err(payload) => {
                        Some(ExitReason::Panic(PanicError::from_panic_payload(&*payload)))
                    }
                }
            } else {
                let outcome = {
                    let (actor_mut, header, mailbox) = anchor.split_actor_header_and_mailbox_mut();
                    let fut = actor_mut.dispatch_async(ctx, payload, Some(reply_to));
                    poll_with_3way_dispatch(
                        fut,
                        header,
                        mailbox,
                        deferred_controls,
                        |resp, current_waker| {
                            if let Some(requester) = header.requester() {
                                requester.deliver_response_inline(resp, current_waker);
                            }
                        },
                    )
                    .await
                };
                match outcome {
                    AsyncPollOutcome::Completed(()) => ctx.__take_quit_reason(),
                    AsyncPollOutcome::Panicked(err) => Some(ExitReason::Panic(err)),
                    AsyncPollOutcome::Killed => Some(ExitReason::Kill),
                }
            }
        }
    };

    ctx.flush_unstashed_staging();
    ctx.clear_current_meta();
    if is_business_msg {
        ctx.touch_activity();
        crate::telemetry::record_processed_messages(A::Protocol::WIRE_NAME, 1);
    }
    (true, step_exit)
}

#[cfg(feature = "test-util")]
#[inline]
pub(crate) fn harness_run_exit<A>(
    anchor: &mut HostAnchor<A::Protocol, A>,
    ctx: &mut Context<A>,
    system: &ActorSystem,
    addr: ActorAddr,
    reason: ExitReason,
) where
    A: Actor,
{
    run_unified_exit(anchor, ctx, system, addr, reason);
}
