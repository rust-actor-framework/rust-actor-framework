#![allow(dead_code)]
//! Multi-channel priority [`ActorMailbox<P>`] with Control, Response, High, and
//! Normal channels, bounded/unbounded synchronous enqueue, idle/wakeup fences,
//! and close-and-drain request bouncing.

use std::sync::atomic::{AtomicU64, Ordering};

use concurrent_queue::ConcurrentQueue;

const AUX_CTRL_UNIT: u64 = 1;
const AUX_CTRL_MASK: u64 = 0xFFFF_FFFF;
const AUX_RESP_UNIT: u64 = 1u64 << 32;
const AUX_RESP_MASK: u64 = !AUX_CTRL_MASK;

use crate::config::MailboxPolicy;
use crate::error::SendError;
use crate::id::ActorAddr;
use crate::protocol::Protocol;

pub(crate) mod backpressure;
pub(crate) mod envelope;
pub(crate) mod queue_backend;
pub(crate) mod waker;

#[allow(unused_imports)]
pub(crate) use backpressure::SpaceWaiterSlot;
pub use envelope::Priority;
#[allow(unused_imports)]
pub(crate) use envelope::{
    ControlSignal, Envelope, EnvelopeBody, MessageKind, MessageOrigin, ResponseEnvelope,
};
#[allow(unused_imports)]
pub(crate) use queue_backend::{
    IdleTransition, PriorityQueueBackend, PushOutcome, QueueBackendKind, StackBatch,
};
#[allow(unused_imports)]
pub(crate) use waker::WakeSlot;

/// Four-channel actor mailbox:
/// 1. `control`: unbounded preemptive control channel (`Kill`, `UserShutdown`,
///    `Unreachable`, `LinkedExit`, `NodeDown`) — never blocked by `MailboxFull`.
/// 2. `responses_high` / `responses_normal`: unbounded response channel with
///    strict `High` > `Normal` priority — drainable in real time even while an
///    async handler is suspended at `.await`.
/// 3. `business`: two-level strict-priority (`High` > `Normal`) business
///    envelope queue backed by the B0-winning `concurrent-queue` backend,
///    optionally bounded with immediate synchronous `SendError::MailboxFull`.
pub(crate) struct ActorMailbox<P: Protocol> {
    target: ActorAddr,
    /// Packed upper-bound counters for rare auxiliary channels:
    /// - low 32 bits (`AUX_CTRL_MASK`): control signals queued or in-flight.
    /// - high 32 bits (`AUX_RESP_MASK`): response envelopes queued or in-flight.
    ///
    /// Allows the hot message loop and `has_any_work()` to skip `control`,
    /// `responses_high`, and `responses_normal` with a single L1 `Acquire` load
    /// during the common pure-business path.
    aux_pending: AtomicU64,
    control: ConcurrentQueue<ControlSignal>,
    responses_high: ConcurrentQueue<ResponseEnvelope>,
    responses_normal: ConcurrentQueue<ResponseEnvelope>,
    business: PriorityQueueBackend<Envelope<P>>,
    wake: WakeSlot,
}

impl<P: Protocol> ActorMailbox<P> {
    /// Creates a new four-channel mailbox for `target` using `P::MAILBOX_POLICY`.
    pub(crate) fn new(target: ActorAddr, capacity: Option<usize>, wake: WakeSlot) -> Self {
        Self::with_policy(target, capacity, P::MAILBOX_POLICY, wake)
    }

    /// Creates a new four-channel mailbox for `target` with an explicit [`MailboxPolicy`].
    pub(crate) fn with_policy(
        target: ActorAddr,
        capacity: Option<usize>,
        policy: MailboxPolicy,
        wake: WakeSlot,
    ) -> Self {
        Self {
            target,
            aux_pending: AtomicU64::new(0),
            control: ConcurrentQueue::unbounded(),
            responses_high: ConcurrentQueue::unbounded(),
            responses_normal: ConcurrentQueue::unbounded(),
            business: PriorityQueueBackend::with_policy(capacity, policy),
            wake,
        }
    }

    /// Fast single-load check indicating whether any `Control` or `Response`
    /// item may be pending.
    #[inline]
    pub(crate) fn has_aux_pending(&self) -> bool {
        self.aux_pending.load(Ordering::Acquire) != 0
    }

    /// `SeqCst` variant of [`Self::has_aux_pending`] paired with
    /// `SingleNotified::poll`'s `SeqCst` `WAKE_PARKED` publication inside
    /// `poll_with_3way_dispatch` to form an architecture-independent Dekker
    /// handshake (`ACT-B2` / `ACT-P2`).
    #[inline]
    pub(crate) fn has_aux_pending_seqcst(&self) -> bool {
        self.aux_pending.load(Ordering::SeqCst) != 0
    }

    /// Returns the concrete statically-dispatched business queue backend kind.
    #[inline]
    #[allow(dead_code)]
    pub(crate) const fn backend_kind(&self) -> QueueBackendKind {
        self.business.backend_kind()
    }

    /// Fast enqueue path called by `LocalStrongRef::push_envelope` where
    /// `ControlBlockHeader::mark_active()` handles the single `SeqCst` fence
    /// and wakeup transition.
    #[inline]
    pub(crate) fn push_envelope_for_control_block(
        &self,
        envelope: Envelope<P>,
        record_full_metric: bool,
    ) -> Result<(), (SendError, Envelope<P>)> {
        let priority = envelope.priority;
        match self.business.push_for_control_block(envelope, priority) {
            Ok(()) => Ok(()),
            Err((err, env)) => {
                if err == SendError::MailboxFull {
                    if record_full_metric {
                        crate::telemetry::record_mailbox_full(P::WIRE_NAME);
                    }
                    if log::log_enabled!(log::Level::Trace) {
                        log::trace!(
                            "mailbox full: target={}, sender={:?}, protocol={}, priority={:?}",
                            self.target,
                            env.sender(),
                            P::WIRE_NAME,
                            env.priority,
                        );
                    }
                }
                Err((err, env))
            }
        }
    }

    /// System-internal enqueue (ordered `Down` barriers and `run_delayed`
    /// actions) that preserves exact `High`/`Normal` FIFO ordering while
    /// bypassing bounded business `capacity` (SPEC §4.1).
    #[inline]
    pub(crate) fn push_system_for_control_block(
        &self,
        envelope: Envelope<P>,
    ) -> Result<(), (SendError, Envelope<P>)> {
        let priority = envelope.priority;
        self.business
            .push_system_for_control_block(envelope, priority)
    }

    /// Synchronously enqueues a business or ordered-`Down` envelope into the
    /// `High` or `Normal` channel, waking the owning actor if it transitioned
    /// from idle.
    ///
    /// Never blocks or awaits. On `MailboxFull` or `ActorStopped`, returns the
    /// unsent envelope along with the exact [`SendError`].
    #[inline]
    pub(crate) fn push_envelope(
        &self,
        envelope: Envelope<P>,
    ) -> Result<PushOutcome, (SendError, Envelope<P>)> {
        let priority = envelope.priority;
        match self.business.push(envelope, priority) {
            Ok(outcome) => {
                if outcome == PushOutcome::WokeIdle {
                    self.wake.wake();
                }
                Ok(outcome)
            }
            Err((err, env)) => {
                if err == SendError::MailboxFull {
                    crate::telemetry::record_mailbox_full(P::WIRE_NAME);
                    if log::log_enabled!(log::Level::Trace) {
                        log::trace!(
                            "mailbox full: target={}, sender={:?}, protocol={}, priority={:?}",
                            self.target,
                            env.sender(),
                            P::WIRE_NAME,
                            env.priority,
                        );
                    }
                }
                Err((err, env))
            }
        }
    }

    /// Pops the next business / ordered-`Down` envelope (`High` before `Normal`,
    /// FIFO within each priority level).
    #[inline]
    pub(crate) fn pop_envelope(&self) -> Option<Envelope<P>> {
        self.business.pop_counted(Envelope::counts_toward_capacity)
    }

    /// Returns `true` when this mailbox's business backend benefits from
    /// batched `Normal`-lane popping (`BoundedRing` / `UnorderedSharded`).
    #[inline]
    pub(crate) const fn supports_batch_pop(&self) -> bool {
        self.business.supports_batch_pop()
    }

    #[inline]
    pub(crate) const fn is_bounded(&self) -> bool {
        self.business.is_bounded()
    }

    /// Fast single-load check indicating whether any `High` business envelope
    /// may be pending.
    #[inline]
    pub(crate) fn has_high_pending(&self) -> bool {
        self.business.has_high_pending()
    }

    /// Pops one envelope exclusively from the `High` business lane (never
    /// falls through to `Normal`).
    #[inline]
    pub(crate) fn pop_high_envelope(&self) -> Option<Envelope<P>> {
        self.business
            .pop_high_counted(Envelope::counts_toward_capacity)
    }

    /// Refills an empty [`StackBatch`] with up to `max.min(N)` `Normal`-lane
    /// envelopes in a single amortized batch pop when `High` is empty.
    #[inline]
    pub(crate) fn fill_normal_batch<const N: usize>(
        &self,
        batch: &mut StackBatch<Envelope<P>, N>,
        max: usize,
    ) -> usize {
        self.business
            .fill_normal_batch(batch, max, Envelope::counts_toward_capacity)
    }

    /// Refills an empty [`StackBatch`] with up to `max.min(N)` `Normal`-lane
    /// envelopes **without** decrementing bounded `queued_len` upfront (`R4-BUG-06`).
    #[inline]
    pub(crate) fn fill_normal_batch_deferred<const N: usize>(
        &self,
        batch: &mut StackBatch<Envelope<P>, N>,
        max: usize,
    ) -> usize {
        self.business.fill_normal_batch_deferred(batch, max)
    }

    /// Pops a contiguous synchronous prefix of up to `max.min(N)` `Normal`-lane
    /// envelopes satisfying `take` without releasing bounded capacity yet (`PERF-05`).
    #[inline]
    pub(crate) fn fill_normal_sync_prefix_deferred<const N: usize>(
        &self,
        batch: &mut StackBatch<Envelope<P>, N>,
        max: usize,
        take: impl FnMut(&Envelope<P>) -> bool,
    ) -> usize {
        self.business
            .fill_normal_batch_while_deferred(batch, max, take)
    }

    /// Releases `freed_counted` deferred bounded mailbox slots (`PERF-05`).
    #[inline]
    pub(crate) fn release_bounded_slots(&self, freed_counted: usize) {
        self.business.release_bounded_slots(freed_counted);
    }

    /// Queue-only control push used by `ControlBlockHeader` vtable paths, which
    /// order `mark_active()` strictly before `wake()` without dead
    /// `business.mark_active()` CAS or duplicate wakeups.
    #[inline]
    pub(crate) fn push_control_for_control_block(&self, signal: ControlSignal) {
        self.aux_pending.fetch_add(AUX_CTRL_UNIT, Ordering::Relaxed);
        let _ = self.control.push(signal);
    }

    /// Pushes a control signal (unbounded; bypasses business mailbox capacity
    /// and closed state so `Kill`/`Unreachable` always wakes the owner).
    #[inline]
    pub(crate) fn push_control(&self, signal: ControlSignal) {
        self.push_control_for_control_block(signal);
        self.business.mark_active();
        self.wake.wake();
    }

    /// Pops the next control signal in FIFO order.
    #[inline]
    pub(crate) fn pop_control(&self) -> Option<ControlSignal> {
        if (self.aux_pending.load(Ordering::Acquire) & AUX_CTRL_MASK) == 0 {
            return None;
        }
        let sig = self.control.pop().ok()?;
        self.aux_pending.fetch_sub(AUX_CTRL_UNIT, Ordering::Relaxed);
        Some(sig)
    }

    /// Queue-only response push used by `ControlBlockHeader` vtable paths, which
    /// order `mark_active()` strictly before `wake()` without dead
    /// `business.mark_active()` CAS or duplicate wakeups.
    #[inline]
    pub(crate) fn push_response_for_control_block(&self, response: ResponseEnvelope) {
        self.aux_pending.fetch_add(AUX_RESP_UNIT, Ordering::Relaxed);
        let res = match response.priority {
            Priority::High => self.responses_high.push(response),
            Priority::Normal => self.responses_normal.push(response),
        };
        if res.is_err() {
            self.aux_pending.fetch_sub(AUX_RESP_UNIT, Ordering::Relaxed);
        }
    }

    /// Pushes a response envelope into the dedicated unbounded response channel
    /// (never blocked by business `MailboxFull`).
    #[inline]
    pub(crate) fn push_response(&self, response: ResponseEnvelope) {
        self.push_response_for_control_block(response);
        self.business.mark_active();
        self.wake.wake();
    }

    /// Pops the next response envelope (`High` responses before `Normal` responses).
    #[inline]
    pub(crate) fn pop_response(&self) -> Option<ResponseEnvelope> {
        if (self.aux_pending.load(Ordering::Acquire) & AUX_RESP_MASK) == 0 {
            return None;
        }
        let resp = self
            .responses_high
            .pop()
            .ok()
            .or_else(|| self.responses_normal.pop().ok())?;
        self.aux_pending.fetch_sub(AUX_RESP_UNIT, Ordering::Relaxed);
        Some(resp)
    }

    /// Returns `true` if any control signal is queued.
    #[inline]
    pub(crate) fn has_control(&self) -> bool {
        (self.aux_pending.load(Ordering::Acquire) & AUX_CTRL_MASK) != 0 && !self.control.is_empty()
    }

    /// Returns `true` if any response envelope is queued.
    #[inline]
    pub(crate) fn has_responses(&self) -> bool {
        (self.aux_pending.load(Ordering::Acquire) & AUX_RESP_MASK) != 0
            && (!self.responses_high.is_empty() || !self.responses_normal.is_empty())
    }

    /// Returns `true` if any business envelope is queued.
    #[inline]
    pub(crate) fn has_envelopes(&self) -> bool {
        self.business.has_items()
    }

    /// Returns `true` if any of the four channels currently has pending work.
    #[inline]
    pub(crate) fn has_any_work(&self) -> bool {
        let aux = self.aux_pending.load(Ordering::Acquire);
        if aux != 0 {
            if (aux & AUX_CTRL_MASK) != 0 && !self.control.is_empty() {
                return true;
            }
            if (aux & AUX_RESP_MASK) != 0
                && (!self.responses_high.is_empty() || !self.responses_normal.is_empty())
            {
                return true;
            }
        }
        self.business.has_items()
    }

    /// Returns the approximate number of queued business envelopes.
    #[inline]
    pub(crate) fn queued_envelopes(&self) -> usize {
        self.business.len()
    }

    /// Attempts to mark the mailbox idle before parking on [`Self::wake_slot`].
    ///
    /// Checks all four channels (`Control`, `Response`, `High`, `Normal`) across
    /// a `SeqCst` fence so no wakeup can be lost.
    #[inline]
    pub(crate) fn try_mark_idle(&self) -> IdleTransition {
        let res = self
            .business
            .try_mark_idle(|| !self.has_control() && !self.has_responses());
        if res == IdleTransition::Parked && (self.has_control() || self.has_responses()) {
            self.business.mark_active();
            return IdleTransition::HasItems;
        }
        res
    }

    /// Closes the business inbox immediately so all subsequent business sends
    /// fail with `SendError::ActorStopped`, and wakes the owning actor.
    #[inline]
    pub(crate) fn close_inbox(&self) {
        self.business.close();
        self.wake.wake();
    }

    /// Closes the business inbox and drains every remaining business envelope:
    /// - Undelivered `Request` envelopes immediately bounce `RequestError::ReceiverDown`.
    /// - Undelivered `OneWay` envelopes log a structured `log::trace!` dead-letter record.
    ///
    /// Returns the number of drained business envelopes.
    pub(crate) fn close_and_drain(&self) -> usize {
        let target = self.target;
        let drained =
            self.business
                .close_and_drain_counted(Envelope::counts_toward_capacity, |env| {
                    if let Err(payload) =
                        std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || {
                            env.discard_on_close(target)
                        }))
                    {
                        let panic_err = crate::error::PanicError::from_panic_payload(&*payload);
                        log::error!(
                            "envelope drop panicked while closing mailbox for {target}: {panic_err}"
                        );
                    }
                });
        // Close and drain both response queues so late responses racing with actor
        // close are released immediately rather than pinned until `weak_count == 0`.
        self.responses_high.close();
        self.responses_normal.close();
        while let Ok(resp) = self.responses_high.pop() {
            self.aux_pending.fetch_sub(AUX_RESP_UNIT, Ordering::Relaxed);
            if let Err(payload) =
                std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || drop(resp)))
            {
                let panic_err = crate::error::PanicError::from_panic_payload(&*payload);
                log::error!(
                    "high-priority response drop panicked while closing mailbox for {target}: {panic_err}"
                );
            }
        }
        while let Ok(resp) = self.responses_normal.pop() {
            self.aux_pending.fetch_sub(AUX_RESP_UNIT, Ordering::Relaxed);
            if let Err(payload) =
                std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || drop(resp)))
            {
                let panic_err = crate::error::PanicError::from_panic_payload(&*payload);
                log::error!(
                    "response drop panicked while closing mailbox for {target}: {panic_err}"
                );
            }
        }
        drained
    }

    /// Returns `true` if the business inbox has been closed.
    #[inline]
    pub(crate) fn is_closed(&self) -> bool {
        self.business.is_closed()
    }

    /// Returns a reference to the owning actor's [`WakeSlot`].
    #[allow(dead_code)]
    #[inline]
    pub(crate) fn wake_slot(&self) -> &WakeSlot {
        &self.wake
    }

    /// Returns the bounded backpressure waiter slot for this mailbox.
    #[inline]
    pub(crate) fn space_waiter_slot(&self) -> &SpaceWaiterSlot {
        self.business.space_waiter_slot()
    }

    /// Wakes all producers currently waiting on bounded mailbox backpressure
    /// (called on actor close or system shutdown).
    #[inline]
    pub(crate) fn wake_space_waiters_closed(&self) {
        self.business.wake_space_waiters_closed();
    }
}

#[cfg(test)]
mod tests {
    use std::any::Any;
    use std::sync::{Arc, mpsc};
    use std::thread;

    use super::*;
    use crate::actor::Down;
    use crate::error::{ExitReason, RequestError};
    use crate::id::{ActorId, CodecId, MonitorId, NodeId, ProtocolId, ProtocolVersion};
    use crate::protocol::{Payload, Protocol, stable_protocol_id};
    use crate::request::message_id::MessageId;
    use crate::request::promise::{RawReplyRoute, ReplySink};

    #[derive(Debug, PartialEq, Eq)]
    enum TestProto {
        Val(u32),
    }

    impl Protocol for TestProto {
        const WIRE_NAME: &'static str = "raf.test.mailbox";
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

    struct TestSink(mpsc::Sender<Result<Box<dyn Any + Send>, RequestError>>);

    impl ReplySink for TestSink {
        fn deliver_boxed(self: Box<Self>, value: Box<dyn Any + Send>) {
            let _ = self.0.send(Ok(value));
        }

        fn fail_request(self: Box<Self>, error: RequestError) {
            let _ = self.0.send(Err(error));
        }
    }

    fn make_addr(id: u64) -> ActorAddr {
        ActorAddr::new(NodeId(1), ActorId(id))
    }

    #[test]
    fn four_channel_ordering_and_termination_barrier_down() {
        let mb = ActorMailbox::<TestProto>::new(make_addr(16), None, WakeSlot::new_async());
        assert!(!mb.has_any_work());

        // Normal messages + ordered Down termination barrier
        mb.push_envelope(Envelope::one_way(
            Some(make_addr(20)),
            Priority::Normal,
            MessageOrigin::Direct,
            Payload::Owned(TestProto::Val(1)),
        ))
        .unwrap();
        mb.push_envelope(Envelope::ordered_down(
            Down {
                source: make_addr(20),
                reason: ExitReason::Normal,
                monitor_id: MonitorId::new(1),
            },
            Priority::Normal,
        ))
        .unwrap();

        // Urgent message preempts normal messages & normal Down
        mb.push_envelope(Envelope::one_way(
            Some(make_addr(21)),
            Priority::High,
            MessageOrigin::Multicast {
                broadcaster: make_addr(99),
            },
            Payload::Owned(TestProto::Val(999)),
        ))
        .unwrap();

        // Control and Response channels are independent
        mb.push_control(ControlSignal::Kill);
        mb.push_response(ResponseEnvelope::new(
            MessageId::from_raw(1),
            Some(make_addr(30)),
            Priority::Normal,
            Ok(Box::new(10u32)),
        ));
        mb.push_response(ResponseEnvelope::new(
            MessageId::from_raw(2),
            Some(make_addr(31)),
            Priority::High,
            Ok(Box::new(20u32)),
        ));

        assert!(mb.has_control());
        assert!(mb.has_responses());
        assert!(mb.has_envelopes());
        assert_eq!(mb.queued_envelopes(), 3);

        // Control pops FIFO
        assert!(matches!(mb.pop_control(), Some(ControlSignal::Kill)));
        assert!(!mb.has_control());

        // Responses pop High before Normal
        let r1 = mb.pop_response().unwrap();
        assert_eq!(r1.message_id, MessageId::from_raw(2));
        let r2 = mb.pop_response().unwrap();
        assert_eq!(r2.message_id, MessageId::from_raw(1));
        assert!(mb.pop_response().is_none());

        // Business channel pops High first, then Normal FIFO (Val(1) strictly BEFORE ordered Down!)
        let e1 = mb.pop_envelope().unwrap();
        assert_eq!(e1.priority, Priority::High);
        assert_eq!(e1.broadcaster(), Some(make_addr(99)));
        assert!(matches!(
            e1.body,
            EnvelopeBody::Multicast {
                payload: Payload::Owned(TestProto::Val(999)),
                ..
            }
        ));

        let e2 = mb.pop_envelope().unwrap();
        assert!(matches!(
            e2.body,
            EnvelopeBody::Message(Payload::Owned(TestProto::Val(1)))
        ));

        let e3 = mb.pop_envelope().unwrap();
        assert!(matches!(e3.body, EnvelopeBody::Down(d) if d.source == make_addr(20)));
        assert!(mb.pop_envelope().is_none());
    }

    #[test]
    fn bounded_mailbox_returns_full_while_control_and_response_stay_unbounded() {
        let mb = ActorMailbox::<TestProto>::new(make_addr(16), Some(2), WakeSlot::new_async());

        for i in 0..2u32 {
            mb.push_envelope(Envelope::one_way(
                None,
                Priority::Normal,
                MessageOrigin::Direct,
                Payload::Owned(TestProto::Val(i)),
            ))
            .unwrap();
        }

        // 3rd business message fails synchronously with MailboxFull
        let err = mb.push_envelope(Envelope::one_way(
            None,
            Priority::High,
            MessageOrigin::Direct,
            Payload::Owned(TestProto::Val(3)),
        ));
        assert!(matches!(err, Err((SendError::MailboxFull, _))));

        // Control & Response channels remain completely unaffected by business capacity!
        mb.push_control(ControlSignal::UserShutdown);
        mb.push_response(ResponseEnvelope::new(
            MessageId::from_raw(7),
            None,
            Priority::Normal,
            Ok(Box::new(42u32)),
        ));
        assert!(mb.pop_control().is_some());
        assert!(mb.pop_response().is_some());

        // Popping one frees capacity for one more business message
        assert!(mb.pop_envelope().is_some());
        mb.push_envelope(Envelope::one_way(
            None,
            Priority::High,
            MessageOrigin::Direct,
            Payload::Owned(TestProto::Val(4)),
        ))
        .unwrap();
        assert_eq!(mb.queued_envelopes(), 2);
    }

    #[test]
    fn close_and_drain_bounces_requests_and_rejects_future_pushes() {
        let mb = ActorMailbox::<TestProto>::new(make_addr(16), None, WakeSlot::new_async());

        let (tx, rx) = mpsc::channel();
        mb.push_envelope(Envelope::request(
            Some(make_addr(22)),
            RawReplyRoute::new(TestSink(tx)),
            MessageId::from_raw(11),
            Priority::Normal,
            TestProto::Val(1),
        ))
        .unwrap();
        mb.push_envelope(Envelope::one_way(
            Some(make_addr(22)),
            Priority::Normal,
            MessageOrigin::Direct,
            Payload::Owned(TestProto::Val(2)),
        ))
        .unwrap();

        let drained = mb.close_and_drain();
        assert_eq!(drained, 2);
        assert!(mb.is_closed());
        assert_eq!(rx.recv().unwrap().unwrap_err(), RequestError::ReceiverDown);

        // Post-close business send fails immediately with ActorStopped
        let res = mb.push_envelope(Envelope::one_way(
            None,
            Priority::Normal,
            MessageOrigin::Direct,
            Payload::Owned(TestProto::Val(3)),
        ));
        assert!(matches!(res, Err((SendError::ActorStopped, _))));
    }

    #[test]
    fn idle_transition_and_blocking_wake_have_no_lost_wakeups() {
        let mb = Arc::new(ActorMailbox::<TestProto>::new(
            make_addr(16),
            None,
            WakeSlot::new_blocking(),
        ));
        let producer_mb = Arc::clone(&mb);
        let total = 2_000u32;

        let producer = thread::spawn(move || {
            for i in 0..total {
                producer_mb
                    .push_envelope(Envelope::one_way(
                        None,
                        if i % 5 == 0 {
                            Priority::High
                        } else {
                            Priority::Normal
                        },
                        MessageOrigin::Direct,
                        Payload::Owned(TestProto::Val(i)),
                    ))
                    .unwrap();
                if i % 17 == 0 {
                    thread::yield_now();
                }
            }
            producer_mb.close_inbox();
        });

        let mut count = 0u32;
        loop {
            if mb.pop_envelope().is_some() {
                count += 1;
                continue;
            }
            match mb.try_mark_idle() {
                IdleTransition::HasItems => continue,
                IdleTransition::Closed => {
                    while mb.pop_envelope().is_some() {
                        count += 1;
                    }
                    break;
                }
                IdleTransition::Parked => {
                    mb.wake_slot().wait_blocking();
                }
            }
        }

        producer.join().unwrap();
        assert_eq!(count, total);
    }

    #[test]
    fn priority_queue_static_dispatch_selects_expected_backends_and_preserves_size() {
        use crate::config::MailboxPolicy;
        use crate::mailbox::queue_backend::{AUTO_BOUNDED_RING_MAX_CAPACITY, QueueBackendKind};

        let q_unbounded = PriorityQueueBackend::<u64>::new(None);
        assert_eq!(
            q_unbounded.backend_kind(),
            QueueBackendKind::UnboundedStrict
        );

        // Bounded StrictFifo <= 4_096 (within 512 KiB preallocation) automatically
        // selects BoundedMpmcRing.
        let q_auto_ring = PriorityQueueBackend::<u64>::new(Some(64));
        assert_eq!(q_auto_ring.backend_kind(), QueueBackendKind::BoundedRing);

        // Bounded StrictFifo > 4_096 stays on chunked ConcurrentQueue to avoid
        // huge upfront RAM.
        let q_huge_cap = PriorityQueueBackend::<u64>::new(Some(AUTO_BOUNDED_RING_MAX_CAPACITY + 1));
        assert_eq!(q_huge_cap.backend_kind(), QueueBackendKind::UnboundedStrict);

        // Explicit BoundedRing and UnorderedSharded policies.
        let q_explicit_ring =
            PriorityQueueBackend::<u64>::with_policy(None, MailboxPolicy::BoundedRing(32));
        assert_eq!(
            q_explicit_ring.backend_kind(),
            QueueBackendKind::BoundedRing
        );

        let q_sharded =
            PriorityQueueBackend::<u64>::with_policy(None, MailboxPolicy::UnorderedSharded);
        assert_eq!(q_sharded.backend_kind(), QueueBackendKind::UnorderedSharded);

        // Static enum dispatch adds zero meaningful bloat over a plain ConcurrentQueue pair.
        let cq_pair_size = 2 * std::mem::size_of::<ConcurrentQueue<u64>>();
        assert!(
            std::mem::size_of::<PriorityQueueBackend<u64>>() <= cq_pair_size + 128,
            "PriorityQueueBackend inline size grew unexpectedly: {} vs 2*ConcurrentQueue={}",
            std::mem::size_of::<PriorityQueueBackend<u64>>(),
            cq_pair_size
        );
    }

    #[test]
    fn bounded_ring_mailbox_handles_system_down_storm_in_strict_fifo() {
        use crate::config::MailboxPolicy;

        // Business cap = 2, underlying ring = 16 slots -> 40 system items force overflow!
        let q = PriorityQueueBackend::<(bool, u32)>::with_policy(
            Some(2),
            MailboxPolicy::BoundedRing(2),
        );

        q.push_for_control_block((true, 1), Priority::Normal)
            .unwrap();
        q.push_for_control_block((true, 2), Priority::Normal)
            .unwrap();
        assert!(matches!(
            q.push_for_control_block((true, 99), Priority::Normal),
            Err((SendError::MailboxFull, (true, 99)))
        ));

        // 40 system-internal barriers (`counts_toward_capacity = false`) MUST all succeed
        // in strict FIFO order even while business capacity is saturated!
        for seq in 100..140u32 {
            q.push_system_for_control_block((false, seq), Priority::Normal)
                .unwrap();
        }

        // Pop 1 business item -> frees 1 business slot; new business item 3 must
        // land strictly AFTER all 40 system barriers (100..139), never jumping ahead!
        assert_eq!(q.pop_counted(|(biz, _)| *biz), Some((true, 1)));
        q.push_for_control_block((true, 3), Priority::Normal)
            .unwrap();
        assert!(matches!(
            q.push_for_control_block((true, 4), Priority::Normal),
            Err((SendError::MailboxFull, (true, 4)))
        ));

        let mut drained = Vec::new();
        while let Some((_, seq)) = q.pop_counted(|(biz, _)| *biz) {
            drained.push(seq);
        }
        let mut expected = vec![2u32];
        expected.extend(100..140u32);
        expected.push(3);
        assert_eq!(drained, expected);
        assert!(!q.has_items());

        // Close-and-drain while overflow is active drops 100% of items and seals future pushes.
        q.push_for_control_block((true, 10), Priority::Normal)
            .unwrap();
        q.push_for_control_block((true, 11), Priority::Normal)
            .unwrap();
        for seq in 200..225u32 {
            q.push_system_for_control_block((false, seq), Priority::Normal)
                .unwrap();
        }
        let mut dropped = 0usize;
        let n = q.close_and_drain_counted(|(biz, _)| *biz, |_| dropped += 1);
        assert_eq!(n, 27);
        assert_eq!(dropped, 27);
        assert!(matches!(
            q.push_for_control_block((true, 12), Priority::Normal),
            Err((SendError::ActorStopped, _))
        ));
        assert!(matches!(
            q.push_system_for_control_block((false, 999), Priority::Normal),
            Err((SendError::ActorStopped, _))
        ));
    }

    #[test]
    fn unordered_sharded_mailbox_concurrent_dekker_wakeups_and_close_drain() {
        use crate::config::MailboxPolicy;

        let mb = Arc::new(ActorMailbox::<TestProto>::with_policy(
            make_addr(99),
            None,
            MailboxPolicy::UnorderedSharded,
            WakeSlot::new_blocking(),
        ));
        assert_eq!(mb.backend_kind(), QueueBackendKind::UnorderedSharded);

        let producers = 4usize;
        let per_prod = 200u32;
        let total = producers as u32 * per_prod;
        let mut handles = Vec::with_capacity(producers);
        for p in 0..producers {
            let pmb = Arc::clone(&mb);
            handles.push(thread::spawn(move || {
                for i in 0..per_prod {
                    let prio = if i % 8 == 0 {
                        Priority::High
                    } else {
                        Priority::Normal
                    };
                    pmb.push_envelope(Envelope::one_way(
                        None,
                        prio,
                        MessageOrigin::Direct,
                        Payload::Owned(TestProto::Val((p as u32) * 10_000 + i)),
                    ))
                    .unwrap();
                    if i % 19 == 0 {
                        thread::yield_now();
                    }
                }
            }));
        }

        let mut received = 0u32;
        while received < total {
            if mb.pop_envelope().is_some() {
                received += 1;
                continue;
            }
            match mb.try_mark_idle() {
                IdleTransition::HasItems => continue,
                IdleTransition::Closed => break,
                IdleTransition::Parked => mb.wake_slot().wait_blocking(),
            }
        }
        for h in handles {
            h.join().unwrap();
        }
        assert_eq!(received, total);
        assert!(!mb.has_envelopes());

        // Close-and-drain drops remaining items cleanly.
        for i in 0..15u32 {
            mb.push_envelope(Envelope::one_way(
                None,
                if i % 2 == 0 {
                    Priority::High
                } else {
                    Priority::Normal
                },
                MessageOrigin::Direct,
                Payload::Owned(TestProto::Val(i)),
            ))
            .unwrap();
        }
        assert_eq!(mb.close_and_drain(), 15);
        assert!(mb.is_closed());
    }

    #[test]
    fn bounded_ring_lazy_high_lane_handles_priority_overflow_and_concurrent_close() {
        // Large bounded ring (>256) verifies lazy `High` lane allocates on first
        // `Priority::High` push, spills cleanly past 256 in strict FIFO order,
        // and still strictly preempts `Normal`.
        let q =
            PriorityQueueBackend::<u32>::with_policy(Some(512), MailboxPolicy::BoundedRing(512));
        assert_eq!(q.backend_kind(), QueueBackendKind::BoundedRing);

        // Normal-only push/pop never initializes `High` lane and stays fast.
        for i in 0..10u32 {
            q.push(i, Priority::Normal).unwrap();
        }
        assert!(q.has_items());
        for i in 0..10u32 {
            assert_eq!(q.pop(), Some(i));
        }
        assert!(!q.has_items());

        // Now push 300 High messages (> 256 high ring cap -> tests FIFO overflow)
        // interleaved with 50 Normal messages.
        for i in 0..50u32 {
            q.push(10_000 + i, Priority::Normal).unwrap();
        }
        for i in 0..300u32 {
            q.push(i, Priority::High).unwrap();
        }
        // All 300 High items MUST pop first in strict FIFO order.
        for i in 0..300u32 {
            assert_eq!(q.pop(), Some(i));
        }
        // Then all 50 Normal items in strict FIFO order.
        for i in 0..50u32 {
            assert_eq!(q.pop(), Some(10_000 + i));
        }
        assert!(!q.has_items());

        // Concurrent first-time `push(High)` vs `close()` must never leak or accept after close.
        let q2 = Arc::new(PriorityQueueBackend::<u32>::with_policy(
            Some(128),
            MailboxPolicy::BoundedRing(128),
        ));
        let q2_p = Arc::clone(&q2);
        let q2_c = Arc::clone(&q2);
        let prod = thread::spawn(move || {
            let mut accepted = 0usize;
            for i in 0..64u32 {
                if q2_p.push(i, Priority::High).is_ok() {
                    accepted += 1;
                }
            }
            accepted
        });
        let closer = thread::spawn(move || {
            thread::yield_now();
            q2_c.close_and_drain(|_| {})
        });
        let accepted = prod.join().unwrap();
        let drained = closer.join().unwrap();
        assert!(q2.is_closed());
        // Any remaining items accepted before close completes are drained on final close_and_drain.
        let extra = q2.close_and_drain(|_| {});
        assert_eq!(drained + extra, accepted);
        assert!(q2.push(999, Priority::High).is_err());
    }

    #[test]
    fn single_consumer_waker_cached_reuse_permit_cancel_and_concurrent_wake() {
        use std::future::Future;
        use std::pin::pin;
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::task::{Context, Poll, Wake, Waker};

        struct CountWaker {
            wakes: AtomicUsize,
        }
        impl Wake for CountWaker {
            fn wake(self: Arc<Self>) {
                self.wakes.fetch_add(1, Ordering::SeqCst);
            }
            fn wake_by_ref(self: &Arc<Self>) {
                self.wakes.fetch_add(1, Ordering::SeqCst);
            }
        }

        let slot = Arc::new(crate::mailbox::queue_backend::SingleConsumerWaker::new());
        let w1_inner = Arc::new(CountWaker {
            wakes: AtomicUsize::new(0),
        });
        // Under Miri (without LLVM ICF), `std::task::Waker::from(Arc)` and its
        // internal `clone_waker` helper can yield two distinct promoted
        // `RawWakerVTable` statics, making `w.clone().will_wake(&w)` false on
        // the uncloned `Waker::from` instance. Normalizing via `.clone()` puts
        // `w1` on the single `clone_waker` vtable (matching Tokio's static vtable).
        let w1 = Waker::from(Arc::clone(&w1_inner)).clone();
        let mut cx1 = Context::from_waker(&w1);

        // 1. Wake-before-poll stores binary permit.
        slot.wake();
        slot.wake(); // idempotent while already NOTIFIED
        {
            let mut fut = pin!(slot.notified());
            assert_eq!(fut.as_mut().poll(&mut cx1), Poll::Ready(()));
        }

        // 2. Repeated park -> wake reuses cached Waker with wake_by_ref() (Arc strong count stays 2).
        for round in 1..=5 {
            let mut fut = pin!(slot.notified());
            assert_eq!(fut.as_mut().poll(&mut cx1), Poll::Pending);
            // Spurious poll while still parked returns Pending without re-cloning.
            assert_eq!(fut.as_mut().poll(&mut cx1), Poll::Pending);
            assert_eq!(Arc::strong_count(&w1_inner), 3); // w1_inner + w1 + cached in slot
            slot.wake();
            assert_eq!(w1_inner.wakes.load(Ordering::SeqCst), round);
            assert_eq!(fut.as_mut().poll(&mut cx1), Poll::Ready(()));
        }

        // 3. Waker swap while parked + drop cancellation preserves permit when woken before drop.
        let w2_inner = Arc::new(CountWaker {
            wakes: AtomicUsize::new(0),
        });
        let w2 = Waker::from(Arc::clone(&w2_inner));
        let mut cx2 = Context::from_waker(&w2);
        {
            let mut fut = pin!(slot.notified());
            assert_eq!(fut.as_mut().poll(&mut cx1), Poll::Pending);
            // Re-poll with a different Waker replaces cached waker cleanly.
            assert_eq!(fut.as_mut().poll(&mut cx2), Poll::Pending);
            slot.wake();
            assert_eq!(w2_inner.wakes.load(Ordering::SeqCst), 1);
            // Drop `fut` WITHOUT polling Ready -> Drop must preserve wake permit!
        }
        {
            let mut fut = pin!(slot.notified());
            assert_eq!(fut.as_mut().poll(&mut cx2), Poll::Ready(()));
        }

        // 4. Multi-threaded concurrent wake() vs park/re-poll (Miri-friendly stress).
        let slot_mt = Arc::clone(&slot);
        let prod = thread::spawn(move || {
            for _ in 0..32 {
                slot_mt.wake();
                thread::yield_now();
            }
        });
        for _ in 0..16 {
            let mut fut = pin!(slot.notified());
            if fut.as_mut().poll(&mut cx2) == Poll::Pending {
                thread::yield_now();
            }
        }
        prod.join().unwrap();
    }

    #[test]
    fn strict_fifo_auto_upgrade_respects_4096_cap_and_512kib_byte_limits() {
        use crate::config::MailboxPolicy;
        use crate::lockfree::BoundedMpmcRing;
        use crate::mailbox::queue_backend::{
            AUTO_BOUNDED_RING_MAX_BYTES, AUTO_BOUNDED_RING_MAX_CAPACITY, QueueBackendKind,
        };

        assert_eq!(AUTO_BOUNDED_RING_MAX_CAPACITY, 4_096);
        assert_eq!(AUTO_BOUNDED_RING_MAX_BYTES, 512 * 1024);

        #[allow(dead_code)]
        struct Msg120([u8; 120]);
        #[allow(dead_code)]
        struct Msg128([u8; 128]);
        #[allow(dead_code)]
        struct Msg256([u8; 256]);
        #[allow(dead_code)]
        struct Msg512([u8; 512]);
        #[allow(dead_code)]
        struct Msg32768([u8; 32_768]);
        #[repr(C, align(64))]
        #[allow(dead_code)]
        struct Aligned64([u8; 64]);
        #[repr(C, align(64))]
        #[allow(dead_code)]
        struct Aligned128([u8; 128]);
        #[repr(C, align(64))]
        #[allow(dead_code)]
        struct Aligned256([u8; 256]);

        assert_eq!(BoundedMpmcRing::<u64>::slot_size(), 16);
        assert_eq!(BoundedMpmcRing::<Msg120>::slot_size(), 128);
        assert_eq!(BoundedMpmcRing::<Msg128>::slot_size(), 136);
        assert_eq!(BoundedMpmcRing::<Msg512>::slot_size(), 520);
        assert_eq!(BoundedMpmcRing::<Aligned64>::slot_size(), 128);
        assert_eq!(BoundedMpmcRing::<Aligned128>::slot_size(), 192);
        assert_eq!(BoundedMpmcRing::<Aligned256>::slot_size(), 320);

        // 1. Capacity boundary: 4_096 upgrades for compact T, 4_097 stays UnboundedStrict even for u64.
        assert_eq!(
            PriorityQueueBackend::<u64>::new(Some(4_096)).backend_kind(),
            QueueBackendKind::BoundedRing
        );
        assert_eq!(
            PriorityQueueBackend::<u64>::new(Some(4_097)).backend_kind(),
            QueueBackendKind::UnboundedStrict
        );

        // 2. Exact 512 KiB boundary at cap = 4_096:
        //    - 120 B payload -> 128 B slot -> 4_096 * 128 = 512 KiB (upgrades)
        //    - 128 B payload -> 136 B slot -> 4_096 * 136 = 544 KiB > 512 KiB (stays UnboundedStrict)
        assert_eq!(
            PriorityQueueBackend::<Msg120>::new(Some(4_096)).backend_kind(),
            QueueBackendKind::BoundedRing
        );
        assert_eq!(
            PriorityQueueBackend::<Msg128>::new(Some(4_096)).backend_kind(),
            QueueBackendKind::UnboundedStrict
        );

        // 3. Large payloads at smaller capacities:
        //    - 256 B payload @ 1_024 -> 264 KiB <= 512 KiB (upgrades)
        //    - 512 B payload @ 1_024 -> 520 KiB > 512 KiB (stays UnboundedStrict)
        assert_eq!(
            PriorityQueueBackend::<Msg256>::new(Some(1_024)).backend_kind(),
            QueueBackendKind::BoundedRing
        );
        assert_eq!(
            PriorityQueueBackend::<Msg512>::new(Some(1_024)).backend_kind(),
            QueueBackendKind::UnboundedStrict
        );

        // 4. Over-aligned types account for Slot<T> alignment padding:
        //    - Aligned64 (align 64, 64 B) -> slot_size = 128 B -> 4_096 * 128 = 512 KiB (upgrades)
        //    - Aligned128 (align 64, 128 B) -> slot_size = 192 B -> 2_048 * 192 = 384 KiB (upgrades),
        //      4_096 * 192 = 768 KiB (stays UnboundedStrict)
        //    - Aligned256 (align 64, 256 B) -> slot_size = 320 B -> 2_048 * 320 = 640 KiB (stays UnboundedStrict)
        assert_eq!(
            PriorityQueueBackend::<Aligned64>::new(Some(4_096)).backend_kind(),
            QueueBackendKind::BoundedRing
        );
        assert_eq!(
            PriorityQueueBackend::<Aligned128>::new(Some(2_048)).backend_kind(),
            QueueBackendKind::BoundedRing
        );
        assert_eq!(
            PriorityQueueBackend::<Aligned128>::new(Some(4_096)).backend_kind(),
            QueueBackendKind::UnboundedStrict
        );
        assert_eq!(
            PriorityQueueBackend::<Aligned256>::new(Some(2_048)).backend_kind(),
            QueueBackendKind::UnboundedStrict
        );

        // 5. Power-of-two rounding and minimum 16-slot floor are included in byte check:
        //    - cap = 3_000 rounds up to 4_096 slots -> 4_096 * 136 = 544 KiB > 512 KiB
        //    - cap = 4 rounds up to 16 slots -> 16 * 32_776 = 524_416 B > 512 KiB
        assert_eq!(
            PriorityQueueBackend::<Msg128>::new(Some(3_000)).backend_kind(),
            QueueBackendKind::UnboundedStrict
        );
        assert_eq!(
            PriorityQueueBackend::<Msg32768>::new(Some(4)).backend_kind(),
            QueueBackendKind::UnboundedStrict
        );

        // 6. Explicit MailboxPolicy::BoundedRing(cap) remains unconditional regardless of cap or size_of::<T>().
        assert_eq!(
            PriorityQueueBackend::<u64>::with_policy(None, MailboxPolicy::BoundedRing(8_192))
                .backend_kind(),
            QueueBackendKind::BoundedRing
        );
        assert_eq!(
            PriorityQueueBackend::<u64>::with_policy(None, MailboxPolicy::BoundedRing(65_536))
                .backend_kind(),
            QueueBackendKind::BoundedRing
        );
        assert_eq!(
            PriorityQueueBackend::<Msg512>::with_policy(
                Some(8_192),
                MailboxPolicy::BoundedRing(8_192),
            )
            .backend_kind(),
            QueueBackendKind::BoundedRing
        );
    }

    #[test]
    fn stack_batch_fill_normal_high_preemption_capacity_and_drop_miri_check() {
        for policy in [
            MailboxPolicy::BoundedRing(32),
            MailboxPolicy::UnorderedSharded,
        ] {
            let mb = ActorMailbox::<TestProto>::with_policy(
                make_addr(77),
                Some(8),
                policy,
                WakeSlot::new_async(),
            );
            assert!(mb.supports_batch_pop());

            // Push 6 normal business envelopes + 2 system-bypass Down envelopes
            for i in 0..6u32 {
                mb.push_envelope(Envelope::one_way(
                    None,
                    Priority::Normal,
                    MessageOrigin::Direct,
                    Payload::Owned(TestProto::Val(i)),
                ))
                .unwrap();
            }
            for i in 0..2u64 {
                mb.push_system_for_control_block(Envelope::ordered_down(
                    Down {
                        source: make_addr(100 + i),
                        reason: ExitReason::Normal,
                        monitor_id: MonitorId::new(i + 1),
                    },
                    Priority::Normal,
                ))
                .unwrap();
            }

            // Fill 4 items into StackBatch and verify remaining capacity tracking
            let mut batch = StackBatch::<Envelope<TestProto>, 32>::new();
            let n1 = mb.fill_normal_batch(&mut batch, 4);
            assert_eq!(n1, 4);
            assert!(!batch.is_empty());

            // Mid-batch High arrival must preempt via `pop_high_envelope` without touching Normal
            mb.push_envelope(Envelope::one_way(
                None,
                Priority::High,
                MessageOrigin::Direct,
                Payload::Owned(TestProto::Val(999)),
            ))
            .unwrap();
            assert!(mb.has_high_pending());
            let hi = mb
                .pop_high_envelope()
                .expect("high envelope must pop first");
            assert_eq!(hi.priority, Priority::High);
            assert!(!mb.has_high_pending());

            // Drain first 2 from batch, then drop remaining 2 via `drain_remaining` (Request bounce test!)
            let e0 = batch.pop_front().unwrap();
            let e1 = batch.pop_front().unwrap();
            drop((e0, e1));
            let mut drained = 0usize;
            batch.drain_remaining(|_| drained += 1);
            assert_eq!(drained, 2);
            assert!(batch.is_empty());

            // Drain remaining 4 items in mailbox (including system-bypass Downs) and verify
            // bounded capacity returned cleanly to full availability (8 slots free!).
            let n2 = mb.fill_normal_batch(&mut batch, 16);
            assert_eq!(n2, 4);
            batch.drain_remaining(|_| {});
            for i in 0..8u32 {
                mb.push_envelope(Envelope::one_way(
                    None,
                    Priority::Normal,
                    MessageOrigin::Direct,
                    Payload::Owned(TestProto::Val(100 + i)),
                ))
                .expect("all 8 bounded capacity slots must be reclaimed cleanly");
            }
            assert!(matches!(
                mb.push_envelope(Envelope::one_way(
                    None,
                    Priority::Normal,
                    MessageOrigin::Direct,
                    Payload::Owned(TestProto::Val(999)),
                )),
                Err((SendError::MailboxFull, _))
            ));

            // Verify StackBatch Drop cleanly drops unpopped items without double-free or leak
            let mut drop_batch = StackBatch::<Envelope<TestProto>, 8>::new();
            assert_eq!(mb.fill_normal_batch(&mut drop_batch, 5), 5);
            drop(drop_batch);
            let _ = mb.close_and_drain();
        }
    }
}
