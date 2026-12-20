//! Mailbox envelopes, priority levels, message origins, control signals, and
//! response envelopes.

use std::any::Any;
use std::fmt;

use crate::actor::{Down, Exit, NodeDown};
use crate::error::{ExitReason, RequestError};
use crate::id::{ActorAddr, NodeMonitorId};
use crate::protocol::{Payload, Protocol};
use crate::request::message_id::MessageId;
use crate::request::promise::RawReplyRoute;

/// Two-level strict mailbox priority (`High` is always drained before `Normal`,
/// FIFO within each level).
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug, Default)]
#[cfg_attr(feature = "remote", derive(serde::Serialize, serde::Deserialize))]
#[repr(u8)]
pub enum Priority {
    /// Default priority for ordinary business messages and default `monitor`.
    #[default]
    Normal = 0,
    /// Urgent priority (`mail(msg).urgent()` / `monitor_urgent`).
    High = 1,
}

impl Priority {
    /// Returns `true` if this priority is [`Priority::High`].
    #[inline]
    pub const fn is_high(self) -> bool {
        matches!(self, Self::High)
    }
}

/// Logical classification of a mailbox envelope.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
#[repr(u8)]
pub enum MessageKind {
    /// One-way (`tell`) message.
    OneWay = 0,
    /// Request (`ask`) message expecting a response.
    Request = 1,
    /// Response envelope (travels on the dedicated response channel).
    Response = 2,
    /// Ordered system event (such as termination-barrier `Down` or delayed action).
    System = 3,
}

/// Delivery origin distinguishing direct unicast from multicast fan-out.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Default)]
pub enum MessageOrigin {
    /// Direct point-to-point send (or standalone `Multicaster::push` outside an actor).
    #[default]
    Direct,
    /// Multicast fan-out originating from a `BroadcastActor` or `Multicaster::push_from`.
    Multicast {
        /// Address of the broadcaster actor performing the fan-out.
        broadcaster: ActorAddr,
    },
}

impl MessageOrigin {
    /// Returns the broadcaster address if this envelope arrived via multicast fan-out.
    #[inline]
    pub const fn broadcaster(self) -> Option<ActorAddr> {
        match self {
            Self::Direct => None,
            Self::Multicast { broadcaster } => Some(broadcaster),
        }
    }
}

/// Inner payload and mutually-exclusive routing carried inside a business
/// mailbox [`Envelope<P>`].
///
/// Packing `Multicast { broadcaster }` and `Request { reply_to, message_id }`
/// as distinct enum variants keeps `Envelope<P>` to a single 64-byte cache line
/// for compact protocols (`size_of::<P>() <= 8`) with zero extra allocations.
pub(crate) enum EnvelopeBody<P: Protocol> {
    /// Direct one-way static protocol message.
    Message(Payload<P>),
    /// Multicast fan-out protocol message carrying the broadcaster address.
    Multicast {
        payload: Payload<P>,
        broadcaster: ActorAddr,
    },
    /// Request (`ask`) protocol message carrying its reply route and correlation ID.
    Request {
        payload: P,
        reply_to: RawReplyRoute,
        message_id: MessageId,
    },
    /// Ordered `Down` notification travelling through the mailbox termination
    /// barrier so prior messages from the dying actor are delivered before `Down`.
    /// Boxed to keep hot `Envelope<P>` compact for small business protocols.
    Down(Box<Down>),
    /// Deferred actor-context closure scheduled via `ctx.run_delayed(_weak)`.
    #[allow(dead_code)]
    Action(Box<dyn Any + Send>),
}

impl<P: Protocol> fmt::Debug for EnvelopeBody<P> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Message(_) => f.write_str("EnvelopeBody::Message(..)"),
            Self::Multicast { broadcaster, .. } => f
                .debug_struct("EnvelopeBody::Multicast")
                .field("broadcaster", broadcaster)
                .finish(),
            Self::Request { message_id, .. } => f
                .debug_struct("EnvelopeBody::Request")
                .field("message_id", message_id)
                .finish(),
            Self::Down(down) => f.debug_tuple("EnvelopeBody::Down").field(down).finish(),
            Self::Action(_) => f.write_str("EnvelopeBody::Action(..)"),
        }
    }
}

/// Complete mailbox envelope travelling through an actor's `High`/`Normal` channels.
#[derive(Debug)]
pub(crate) struct Envelope<P: Protocol> {
    /// Typed message payload, routing metadata, ordered `Down` barrier node, or deferred action.
    pub(crate) body: EnvelopeBody<P>,
    /// Logical sender identity visible via `ctx.sender()` (`ActorAddr::INVALID` encodes `None`).
    sender: ActorAddr,
    /// Strict scheduling priority (`High` > `Normal`).
    pub(crate) priority: Priority,
}

impl<P: Protocol> Envelope<P> {
    /// Constructs a one-way protocol message envelope.
    #[inline]
    pub(crate) fn one_way(
        sender: Option<ActorAddr>,
        priority: Priority,
        origin: MessageOrigin,
        payload: Payload<P>,
    ) -> Self {
        let body = match origin {
            MessageOrigin::Direct => EnvelopeBody::Message(payload),
            MessageOrigin::Multicast { broadcaster } => EnvelopeBody::Multicast {
                payload,
                broadcaster,
            },
        };
        Self {
            body,
            sender: sender.unwrap_or(ActorAddr::INVALID),
            priority,
        }
    }

    /// Constructs a request protocol message envelope carrying a reply route.
    #[inline]
    pub(crate) fn request(
        sender: Option<ActorAddr>,
        reply_to: RawReplyRoute,
        message_id: MessageId,
        priority: Priority,
        payload: P,
    ) -> Self {
        Self {
            body: EnvelopeBody::Request {
                payload,
                reply_to,
                message_id,
            },
            sender: sender.unwrap_or(ActorAddr::INVALID),
            priority,
        }
    }

    /// Constructs an ordered `Down` termination-barrier envelope.
    #[inline]
    pub(crate) fn ordered_down(down: Down, priority: Priority) -> Self {
        let source = down.source;
        Self {
            body: EnvelopeBody::Down(Box::new(down)),
            sender: source,
            priority,
        }
    }

    /// Constructs a deferred `run_delayed` closure envelope.
    #[allow(dead_code)]
    #[inline]
    pub(crate) fn action(action: Box<dyn Any + Send>) -> Self {
        Self {
            body: EnvelopeBody::Action(action),
            sender: ActorAddr::INVALID,
            priority: Priority::Normal,
        }
    }

    /// Returns the logical sender address (`None` for anonymous / system envelopes).
    #[inline]
    pub(crate) const fn sender(&self) -> Option<ActorAddr> {
        if self.sender.is_invalid() {
            None
        } else {
            Some(self.sender)
        }
    }

    /// Returns the broadcaster address if this envelope arrived via multicast fan-out.
    #[inline]
    pub(crate) const fn broadcaster(&self) -> Option<ActorAddr> {
        match &self.body {
            EnvelopeBody::Multicast { broadcaster, .. } => Some(*broadcaster),
            _ => None,
        }
    }

    /// Returns the request correlation ID (`MessageId::NONE` for non-requests).
    #[allow(dead_code)]
    #[inline]
    pub(crate) const fn message_id(&self) -> MessageId {
        match &self.body {
            EnvelopeBody::Request { message_id, .. } => *message_id,
            _ => MessageId::NONE,
        }
    }

    /// Returns `true` if this envelope carries a `Request`.
    #[allow(dead_code)]
    #[inline]
    pub(crate) const fn is_request(&self) -> bool {
        matches!(self.body, EnvelopeBody::Request { .. })
    }

    /// Returns `true` if this envelope counts toward bounded business mailbox capacity
    /// (system-internal `Down` barriers and `run_delayed` actions bypass capacity).
    #[inline]
    pub(crate) const fn counts_toward_capacity(&self) -> bool {
        !matches!(self.body, EnvelopeBody::Down(_) | EnvelopeBody::Action(_))
    }

    /// Takes the active [`RawReplyRoute`] from a `Request` envelope, if present.
    #[inline]
    pub(crate) fn take_reply_route(&mut self) -> Option<RawReplyRoute> {
        if let EnvelopeBody::Request { reply_to, .. } = &mut self.body {
            reply_to.take_active()
        } else {
            None
        }
    }

    /// Disarms any attached reply route before dropping an unsent envelope
    /// (used when synchronous enqueue failed and the requester already rolled back).
    #[inline]
    pub(crate) fn defuse_reply_route(&mut self) {
        if let EnvelopeBody::Request { reply_to, .. } = &mut self.body {
            reply_to.defuse();
        }
    }

    /// Disposes an undelivered envelope during mailbox shutdown/drain:
    /// - Requests bounce `RequestError::ReceiverDown` to `reply_to`.
    /// - One-way tells emit a structured `log::trace!` dead-letter entry.
    pub(crate) fn discard_on_close(self, target: ActorAddr) {
        let sender = self.sender();
        let priority = self.priority;
        match self.body {
            EnvelopeBody::Request { reply_to, .. } => {
                reply_to.fail_request(RequestError::ReceiverDown);
            }
            EnvelopeBody::Message(_) | EnvelopeBody::Multicast { .. } => {
                if log::log_enabled!(log::Level::Trace) {
                    log::trace!(
                        "dead-letter tell discarded on closed mailbox: target={target}, sender={sender:?}, protocol={}, priority={priority:?}",
                        P::WIRE_NAME,
                    );
                }
            }
            EnvelopeBody::Down(_) | EnvelopeBody::Action(_) => {}
        }
    }
}

/// Preemptive / control-channel signals that bypass business mailbox capacity limits.
#[derive(Debug)]
#[allow(dead_code)]
pub(crate) enum ControlSignal {
    /// Immediate forceful termination (cancels suspended `.await` futures in event actors).
    Kill,
    /// Graceful system shutdown draining signal.
    UserShutdown,
    /// Automatic exit triggered when `strong_keepalive` reaches 0.
    Unreachable,
    /// Voluntary termination requested internally with a specific reason.
    Quit(ExitReason),
    /// Link exit propagation from a linked peer.
    LinkedExit(Exit),
    /// Remote node disconnect / unreachable notification paired with its
    /// registration handle so `demonitor_node` / `unwatch_node` can suppress
    /// already-queued notifications cleanly.
    NodeDown(NodeMonitorId, NodeDown),
}

/// Response envelope delivered over an endpoint's dedicated unbounded response channel.
#[allow(dead_code)]
pub(crate) struct ResponseEnvelope {
    /// Correlation ID matching the requester's `PendingTable` slot.
    pub(crate) message_id: MessageId,
    /// Actual responder address (may differ from original target after `delegate`).
    pub(crate) sender: Option<ActorAddr>,
    /// Authenticated `InstanceNonce` of the remote connection that delivered
    /// this response (`None` for local / timeout / local-bounce envelopes, `R2-BUG-02`).
    #[cfg(feature = "remote")]
    pub(crate) source_nonce: Option<crate::id::InstanceNonce>,
    /// Inherited request priority (`High` responses drain before `Normal` responses).
    pub(crate) priority: Priority,
    /// Either a boxed typed reply `Box<R>` or a terminal [`RequestError`].
    pub(crate) outcome: Result<Box<dyn Any + Send>, RequestError>,
}

impl ResponseEnvelope {
    #[inline]
    pub(crate) fn new(
        message_id: MessageId,
        sender: Option<ActorAddr>,
        priority: Priority,
        outcome: Result<Box<dyn Any + Send>, RequestError>,
    ) -> Self {
        Self {
            message_id,
            sender,
            #[cfg(feature = "remote")]
            source_nonce: None,
            priority,
            outcome,
        }
    }

    #[cfg(feature = "remote")]
    #[inline]
    pub(crate) fn with_source_nonce(mut self, nonce: crate::id::InstanceNonce) -> Self {
        self.source_nonce = Some(nonce);
        self
    }
}

impl fmt::Debug for ResponseEnvelope {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ResponseEnvelope")
            .field("message_id", &self.message_id)
            .field("sender", &self.sender)
            .field("priority", &self.priority)
            .field("is_ok", &self.outcome.is_ok())
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::id::{CodecId, ProtocolId, ProtocolVersion};
    use crate::protocol::stable_protocol_id;

    struct CompactProto(u64);

    impl Protocol for CompactProto {
        const WIRE_NAME: &'static str = "raf.test.compact_proto";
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

    #[test]
    fn compact_protocol_envelope_fits_single_cache_line() {
        let sz = std::mem::size_of::<Envelope<CompactProto>>();
        assert!(
            sz <= 64,
            "Envelope<CompactProto> regressed past a single 64-byte cache line: {sz} bytes"
        );
        assert!(Priority::High.is_high());
        assert!(!Priority::Normal.is_high());
    }
}
