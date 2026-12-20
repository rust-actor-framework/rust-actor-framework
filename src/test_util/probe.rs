//! Generic test probe actor [`Probe<P>`] for asserting message order,
//! quiescence, and `Down` notifications in deterministic tests.

use std::collections::VecDeque;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::sync::Notify;

use crate::actor::lifecycle::{demonitor_local_actor, monitor_local_actor};
use crate::actor::{ActorRef, Down};
use crate::error::{ActorError, ErrorCode, ExitReason};
use crate::id::{ActorAddr, MonitorId};
use crate::mailbox::{ControlSignal, EnvelopeBody, Priority, WakeSlot};
use crate::protocol::{Payload, Protocol};
use crate::runtime::ActorSystem;
use crate::runtime::control_block::{ActorPhase, HostAnchor, LocalWeakHeader, ParkDecision};
use crate::runtime::system::{ActiveActorEntry, ActorKind};

/// Observed business message captured by a [`Probe<P>`].
pub struct ObservedMessage<P: Protocol> {
    /// Delivered payload (`Owned` or `Shared`).
    pub payload: Payload<P>,
    /// Sender address attached to the envelope.
    pub sender: Option<ActorAddr>,
    /// Broadcaster address if delivered via multicast fan-out.
    pub broadcaster: Option<ActorAddr>,
    /// Envelope priority (`High` or `Normal`).
    pub priority: Priority,
}

struct ProbeState<P: Protocol> {
    messages: Mutex<VecDeque<ObservedMessage<P>>>,
    downs: Mutex<VecDeque<Down>>,
    msg_notify: Notify,
    down_notify: Notify,
}

/// Generic test probe actor accepting any static [`Protocol`] `P`.
///
/// Runs on the real `ActorControlBlock` and four-channel `ActorMailbox<P>`,
/// preserving exact termination-barrier ordering between business messages and
/// `Down` notifications.
pub struct Probe<P: Protocol> {
    actor_ref: ActorRef<P>,
    weak_header: LocalWeakHeader,
    state: Arc<ProbeState<P>>,
}

impl<P: Protocol> Probe<P> {
    /// Spawns a new `Probe<P>` actor on `system`.
    pub fn spawn(system: &ActorSystem) -> Result<Self, ActorError> {
        if system.is_shutting_down() {
            return Err(ActorError::new(ErrorCode::ActorSystemShutdown));
        }
        system.register_protocol::<P>()?;

        let addr = system.allocate_actor_addr();
        let (local_strong, anchor) = HostAnchor::<P, ()>::allocate_for_system(
            addr,
            system.config().default_mailbox_capacity,
            WakeSlot::new_async(),
            (),
            system,
        );
        anchor.header().disable_responses();
        let weak_header = local_strong.weak_header();
        let actor_ref = ActorRef::from_local(local_strong);

        system.register_active_actor(
            addr,
            ActiveActorEntry::local(actor_ref.local_weak_header(), ActorKind::Event, false),
        )?;

        let state = Arc::new(ProbeState {
            messages: Mutex::new(VecDeque::new()),
            downs: Mutex::new(VecDeque::new()),
            msg_notify: Notify::new(),
            down_notify: Notify::new(),
        });

        system
            .endpoint_dir()
            .register_actor(addr.actor_id, actor_ref.local_weak_header());

        let task_state = Arc::clone(&state);
        let sys_view = system.internal_view();
        system.handle().spawn(async move {
            run_probe_task(addr, sys_view, anchor, task_state).await;
        });

        Ok(Self {
            actor_ref,
            weak_header,
            state,
        })
    }

    /// Returns the probe's [`ActorRef<P>`] so actors under test can send to it.
    #[inline]
    pub fn actor_ref(&self) -> &ActorRef<P> {
        &self.actor_ref
    }

    /// Returns the probe's [`ActorAddr`].
    #[inline]
    pub fn addr(&self) -> ActorAddr {
        self.actor_ref.addr()
    }

    /// Registers a default ordered (`Priority::Normal`) monitor from this probe
    /// onto `target`.
    pub fn monitor<Q: Protocol>(&self, target: &ActorRef<Q>) -> MonitorId {
        monitor_local_actor(&self.weak_header, target, Priority::Normal)
    }

    /// Synonym for [`Self::monitor`].
    #[inline(always)]
    pub fn watch<Q: Protocol>(&self, target: &ActorRef<Q>) -> MonitorId {
        self.monitor(target)
    }

    /// Registers an urgent (`Priority::High`) monitor from this probe onto `target`.
    pub fn monitor_urgent<Q: Protocol>(&self, target: &ActorRef<Q>) -> MonitorId {
        monitor_local_actor(&self.weak_header, target, Priority::High)
    }

    /// Synonym for [`Self::monitor_urgent`].
    #[inline(always)]
    pub fn watch_urgent<Q: Protocol>(&self, target: &ActorRef<Q>) -> MonitorId {
        self.monitor_urgent(target)
    }

    /// Cancels a previously registered monitor on this probe.
    pub fn demonitor(&self, id: MonitorId) {
        demonitor_local_actor(&self.weak_header, id);
    }

    /// Synonym for [`Self::demonitor`].
    #[inline(always)]
    pub fn unwatch(&self, id: MonitorId) {
        self.demonitor(id);
    }

    /// Pops the next buffered message if one has already been received.
    pub fn try_next_message(&self) -> Option<ObservedMessage<P>> {
        self.state
            .messages
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .pop_front()
    }

    /// Waits up to `timeout` for the next business message delivered to this probe.
    ///
    /// If `Instant::now() + timeout` overflows, waits unbounded rather than panicking.
    pub async fn next_message(&self, timeout: Duration) -> Option<ObservedMessage<P>> {
        let deadline = tokio::time::Instant::now().checked_add(timeout);
        loop {
            let notified = self.state.msg_notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if let Some(msg) = self.try_next_message() {
                return Some(msg);
            }
            match deadline {
                None => {
                    notified.await;
                }
                Some(dl) => {
                    let now = tokio::time::Instant::now();
                    if now >= dl {
                        return None;
                    }
                    if tokio::time::timeout(dl.saturating_duration_since(now), notified)
                        .await
                        .is_err()
                    {
                        return self.try_next_message();
                    }
                }
            }
        }
    }

    /// Waits up to `timeout` for the next message and asserts that `predicate`
    /// holds on the protocol payload.
    ///
    /// # Panics
    ///
    /// Panics if no message arrives before `timeout` or if `predicate` returns `false`.
    pub async fn assert_next<F>(&self, timeout: Duration, predicate: F) -> ObservedMessage<P>
    where
        F: FnOnce(&P) -> bool,
    {
        let msg = self
            .next_message(timeout)
            .await
            .expect("Probe::assert_next timed out waiting for message");
        assert!(
            predicate(msg.payload.as_ref()),
            "Probe::assert_next predicate returned false"
        );
        msg
    }

    /// Yields `settle_rounds` scheduler turns and asserts that no buffered
    /// messages are sitting in the probe.
    ///
    /// # Panics
    ///
    /// Panics if one or more messages arrived unexpectedly.
    pub async fn assert_quiescent(&self, settle_rounds: usize) {
        for _ in 0..settle_rounds {
            tokio::task::yield_now().await;
        }
        let count = self.buffered_message_count();
        assert_eq!(
            count, 0,
            "Probe::assert_quiescent expected 0 messages, found {count}"
        );
    }

    /// Waits up to `timeout` for the next [`Down`] notification observed by this probe.
    ///
    /// # Panics
    ///
    /// Panics if no `Down` notification arrives within `timeout`.
    pub async fn wait_down(&self, timeout: Duration) -> Down {
        let deadline = tokio::time::Instant::now().checked_add(timeout);
        loop {
            let notified = self.state.down_notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if let Some(down) = self
                .state
                .downs
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .pop_front()
            {
                return down;
            }
            match deadline {
                None => {
                    notified.await;
                }
                Some(dl) => {
                    let now = tokio::time::Instant::now();
                    if now >= dl {
                        panic!("Probe::wait_down timed out after {timeout:?}");
                    }
                    if tokio::time::timeout(dl.saturating_duration_since(now), notified)
                        .await
                        .is_err()
                    {
                        if let Some(down) = self
                            .state
                            .downs
                            .lock()
                            .unwrap_or_else(|p| p.into_inner())
                            .pop_front()
                        {
                            return down;
                        }
                        panic!("Probe::wait_down timed out after {timeout:?}");
                    }
                }
            }
        }
    }

    /// Returns the number of currently buffered (unconsumed) messages in this probe.
    pub fn buffered_message_count(&self) -> usize {
        self.state
            .messages
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .len()
    }
}

async fn run_probe_task<P: Protocol>(
    addr: ActorAddr,
    system: ActorSystem,
    mut anchor: HostAnchor<P, ()>,
    state: Arc<ProbeState<P>>,
) {
    anchor.header().set_phase(ActorPhase::Running);
    let mut draining = false;
    let mut unreachable_shutdown = false;
    let exit_reason = 'run: loop {
        while let Some(sig) = anchor.mailbox().pop_control() {
            match sig {
                ControlSignal::Kill => break 'run ExitReason::Kill,
                ControlSignal::Unreachable => unreachable_shutdown = true,
                ControlSignal::Quit(r) => break 'run r,
                ControlSignal::UserShutdown => draining = true,
                ControlSignal::LinkedExit(exit) => {
                    let _ = anchor.header().accept_linked_exit(exit.source);
                }
                ControlSignal::NodeDown(_, _) => {}
            }
        }

        if let Some(env) = anchor.mailbox().pop_envelope() {
            let sender = env.sender();
            let broadcaster = env.broadcaster();
            let priority = env.priority;
            match env.body {
                EnvelopeBody::Message(payload) | EnvelopeBody::Multicast { payload, .. } => {
                    state
                        .messages
                        .lock()
                        .unwrap_or_else(|p| p.into_inner())
                        .push_back(ObservedMessage {
                            payload,
                            sender,
                            broadcaster,
                            priority,
                        });
                    state.msg_notify.notify_waiters();
                }
                EnvelopeBody::Request {
                    payload, reply_to, ..
                } => {
                    drop(reply_to);
                    state
                        .messages
                        .lock()
                        .unwrap_or_else(|p| p.into_inner())
                        .push_back(ObservedMessage {
                            payload: crate::protocol::Payload::Owned(payload),
                            sender,
                            broadcaster,
                            priority,
                        });
                    state.msg_notify.notify_waiters();
                }
                EnvelopeBody::Down(down) => {
                    let down = *down;
                    if !anchor.header().clear_fired_monitor(down.monitor_id) {
                        continue;
                    }
                    state
                        .downs
                        .lock()
                        .unwrap_or_else(|p| p.into_inner())
                        .push_back(down);
                    state.down_notify.notify_waiters();
                }
                EnvelopeBody::Action(_) => {}
            }
            continue;
        }

        if unreachable_shutdown {
            break 'run ExitReason::Unreachable;
        }
        if draining {
            break 'run ExitReason::UserShutdown;
        }

        match anchor.try_park_or_unreachable_after_drain() {
            ParkDecision::Continue => continue,
            ParkDecision::Unreachable => break 'run ExitReason::Unreachable,
            ParkDecision::AlreadyClosed => {
                while let Some(sig) = anchor.mailbox().pop_control() {
                    match sig {
                        ControlSignal::Kill => break 'run ExitReason::Kill,
                        ControlSignal::Unreachable => {}
                        ControlSignal::Quit(r) => break 'run r,
                        ControlSignal::UserShutdown => draining = true,
                        ControlSignal::LinkedExit(exit) => {
                            let _ = anchor.header().accept_linked_exit(exit.source);
                        }
                        ControlSignal::NodeDown(_, _) => {}
                    }
                }
                if anchor.mailbox().has_envelopes() {
                    unreachable_shutdown = true;
                    continue;
                }
                break 'run ExitReason::Unreachable;
            }
            ParkDecision::Park => {
                anchor.mailbox().wake_slot().notified().await;
                anchor.header().ensure_active_on_wake();
            }
        }
    };

    anchor.header().mark_closed();
    anchor.header().set_phase(ActorPhase::Exiting);
    let _ = anchor.mailbox().close_and_drain();
    anchor.header().notify_terminated(&exit_reason);
    anchor.drop_actor_in_place();
    system.unregister_active_actor(addr);
    drop(anchor);
}
