//! Actor-backed broadcast hub [`BroadcastActor<P>`], static protocol
//! [`BroadcastMessage<P>`], and convenience alias [`GroupRef<P>`].

use std::fmt;
use std::future::Future;
use std::sync::Arc;

use crate::actor::{Actor, ActorRef, Context, ProtocolDispatch};
use crate::id::{ActorAddr, CodecId, ProtocolId, ProtocolVersion};
use crate::mailbox::MessageOrigin;
use crate::multicast::Multicaster;
use crate::protocol::{BroadcastPayload, OneWayMessage, Payload, Protocol, const_mix64};
use crate::request::promise::RawReplyRoute;

/// Fixed domain-separation magic constant for deriving `BroadcastMessage<P>::PROTOCOL_ID`
/// deterministically across nodes without `std::any::type_name()` (SPEC §11.3 / Q79).
pub const RAF_BROADCAST_MAGIC: u64 = 0x5241_465F_4243_4153;

/// Convenience handle alias for a spawned [`BroadcastActor<P>`].
pub type GroupRef<P> = ActorRef<BroadcastMessage<P>>;

/// Static control & publish protocol accepted by [`BroadcastActor<P>`].
pub enum BroadcastMessage<P: Protocol> {
    /// Adds a strong subscriber handle to this broadcast group.
    Subscribe(ActorRef<P>),
    /// Removes a subscriber by its global [`ActorAddr`] from this broadcast
    /// group without cloning a strong handle or instantiating a remote proxy
    /// on the receiver (`G6`).
    Unsubscribe(ActorAddr),
    /// Fans out a shared `Arc<P>` payload to all current subscribers,
    /// preserving the original publisher's `ctx.sender()` and `.urgent()`
    /// priority while setting `ctx.broadcaster()` to the [`BroadcastActor`]'s
    /// address.
    Publish(Arc<P>),
}

impl<P: Protocol> BroadcastMessage<P> {
    /// Constructs [`BroadcastMessage::Unsubscribe`] from a subscriber handle
    /// without cloning its strong reference (`G6`).
    #[inline]
    pub fn unsubscribe(member: &ActorRef<P>) -> Self {
        Self::Unsubscribe(member.addr())
    }

    /// Constructs [`BroadcastMessage::Publish`] from any `#[broadcast]`-marked
    /// payload type `B: BroadcastPayload<P>`, enforcing at compile time that
    /// non-broadcast / `#[request]` variants cannot be published.
    #[inline]
    pub fn publish_msg<B: BroadcastPayload<P>>(msg: B) -> Self {
        Self::Publish(msg.into_shared_protocol())
    }
}

impl<P: Protocol> fmt::Debug for BroadcastMessage<P> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Subscribe(r) => f
                .debug_tuple("BroadcastMessage::Subscribe")
                .field(r)
                .finish(),
            Self::Unsubscribe(addr) => f
                .debug_tuple("BroadcastMessage::Unsubscribe")
                .field(addr)
                .finish(),
            Self::Publish(_) => f.write_str("BroadcastMessage::Publish(..)"),
        }
    }
}

impl<P: Protocol> Protocol for BroadcastMessage<P> {
    const WIRE_NAME: &'static str = "raf.multicast.broadcast";
    const INNER_WIRE_NAME: Option<&'static str> = Some(P::WIRE_NAME);
    const PROTOCOL_ID: ProtocolId =
        ProtocolId::new(const_mix64(RAF_BROADCAST_MAGIC, P::PROTOCOL_ID.as_u64()));
    const PROTOCOL_VERSION: ProtocolVersion = P::PROTOCOL_VERSION;
    const MIN_COMPATIBLE_VERSION: ProtocolVersion = P::MIN_COMPATIBLE_VERSION;
    const CODEC_ID: CodecId = P::CODEC_ID;
    type BlockingMessage = Self;

    fn into_blocking_message(
        payload: Payload<Self>,
        _reply_route: Option<RawReplyRoute>,
    ) -> Self::BlockingMessage {
        match payload {
            Payload::Owned(msg) => msg,
            Payload::Shared(_) => {
                unreachable!("BroadcastMessage<P> is a unicast control protocol, never broadcast")
            }
        }
    }

    #[inline]
    fn is_broadcast_variant(&self) -> bool {
        false
    }

    #[inline]
    fn is_request_variant(&self) -> Option<bool> {
        Some(false)
    }

    #[cfg(feature = "remote")]
    #[inline]
    fn remote_wire_encode_plan(&self) -> crate::codec::WireEncodePlan {
        match self {
            Self::Unsubscribe(_) => crate::codec::WireEncodePlan::new(Some(16), None),
            Self::Subscribe(_) => crate::codec::WireEncodePlan::default(),
            Self::Publish(shared) => {
                let mut plan = shared.remote_wire_encode_plan();
                if let Some(hint) = plan.contiguous_hint {
                    plan.contiguous_hint = Some(hint.saturating_add(4));
                }
                if let Some((off, m)) = plan.align_target {
                    plan.align_target = Some((off.saturating_add(4), m));
                }
                plan
            }
        }
    }

    #[cfg(feature = "remote")]
    fn encode_remote_variant(
        &self,
        dst: &mut bytes::BytesMut,
        ctx: &mut crate::codec::EncodeCtx<'_>,
    ) -> Result<crate::id::VariantId, crate::error::ActorError> {
        use crate::codec::WireEncode;
        use crate::codec::wire_buf::{backpatch_header, skip_header};
        use crate::error::{ActorError, ErrorCode};
        use crate::id::VariantId;

        match self {
            Self::Subscribe(member) => {
                member.wire_encode(dst, ctx)?;
                Ok(VariantId::new(0))
            }
            Self::Unsubscribe(addr) => {
                addr.wire_encode(dst, ctx)?;
                Ok(VariantId::new(1))
            }
            Self::Publish(shared) => {
                if !shared.is_broadcast_variant() {
                    return Err(ActorError::with_message(
                        ErrorCode::ProtocolMismatch,
                        format!(
                            "BroadcastMessage::Publish rejected non-#[broadcast] variant on `{}`",
                            P::WIRE_NAME
                        ),
                    ));
                }
                ctx.check_additional_budget(dst, 4)?;
                let hdr = skip_header(dst, 4);
                let inner_vid = shared.encode_remote_variant(dst, ctx)?;
                backpatch_header(dst, hdr, &inner_vid.as_u32().to_le_bytes());
                Ok(VariantId::new(2))
            }
        }
    }
}

#[cfg(feature = "remote")]
impl<P: crate::codec::RemoteProtocol> BroadcastMessage<P> {
    fn decode_variant_inner(
        peer_version: Option<ProtocolVersion>,
        variant_id: crate::id::VariantId,
        src: &mut &[u8],
        ctx: &mut crate::codec::DecodeCtx<'_>,
    ) -> Result<Self, crate::error::ActorError> {
        use crate::codec::WireDecode;
        use crate::codec::wire_buf::get_u32_le;
        use crate::error::{ActorError, ErrorCode};
        use crate::id::VariantId;

        match variant_id.as_u32() {
            0 => Ok(Self::Subscribe(ActorRef::<P>::wire_decode(src, ctx)?)),
            1 => Ok(Self::Unsubscribe(ActorAddr::wire_decode(src, ctx)?)),
            2 => {
                let inner_vid = VariantId::new(get_u32_le(src)?);
                let inner = match peer_version {
                    Some(v) => P::decode_variant_for_version(v, inner_vid, src, ctx)?,
                    None => P::decode_variant(inner_vid, src, ctx)?,
                };
                if !inner.is_broadcast_variant() {
                    return Err(ActorError::with_message(
                        ErrorCode::ProtocolMismatch,
                        format!(
                            "inbound BroadcastMessage::Publish rejected non-#[broadcast] variant on `{}`",
                            P::WIRE_NAME
                        ),
                    ));
                }
                Ok(Self::Publish(Arc::new(inner)))
            }
            other => Err(ActorError::with_message(
                ErrorCode::ProtocolMismatch,
                format!("unknown BroadcastMessage variant id {other}"),
            )),
        }
    }
}

#[cfg(feature = "remote")]
impl<P: crate::codec::RemoteProtocol> crate::codec::RemoteProtocol for BroadcastMessage<P> {
    #[inline]
    fn encode_plan(msg: &Self) -> crate::codec::WireEncodePlan {
        <Self as Protocol>::remote_wire_encode_plan(msg)
    }

    fn encode_variant(
        msg: &Self,
        dst: &mut bytes::BytesMut,
        ctx: &mut crate::codec::EncodeCtx<'_>,
    ) -> Result<crate::id::VariantId, crate::error::ActorError> {
        <Self as Protocol>::encode_remote_variant(msg, dst, ctx)
    }

    fn decode_variant(
        variant_id: crate::id::VariantId,
        src: &mut &[u8],
        ctx: &mut crate::codec::DecodeCtx<'_>,
    ) -> Result<Self, crate::error::ActorError> {
        Self::decode_variant_inner(None, variant_id, src, ctx)
    }

    fn decode_variant_for_version(
        peer_version: ProtocolVersion,
        variant_id: crate::id::VariantId,
        src: &mut &[u8],
        ctx: &mut crate::codec::DecodeCtx<'_>,
    ) -> Result<Self, crate::error::ActorError> {
        Self::decode_variant_inner(Some(peer_version), variant_id, src, ctx)
    }

    fn encode_reply_for_variant(
        _variant_id: crate::id::VariantId,
        _reply: &dyn std::any::Any,
        _dst: &mut bytes::BytesMut,
        _ctx: &mut crate::codec::EncodeCtx<'_>,
    ) -> Result<(), crate::error::ActorError> {
        Err(crate::error::ActorError::with_message(
            crate::error::ErrorCode::ProtocolMismatch,
            "BroadcastMessage has no request variants",
        ))
    }
}

impl<P: Protocol> OneWayMessage<BroadcastMessage<P>> for BroadcastMessage<P> {
    #[inline]
    fn into_protocol(self) -> BroadcastMessage<P> {
        self
    }
}

/// Ready-to-spawn event-based broadcast actor wrapping [`Multicaster<P>`].
///
/// Runs on the zero-Future synchronous 64-message batch fast path (`IS_SYNC = true`).
pub struct BroadcastActor<P: Protocol> {
    multicaster: Multicaster<P>,
}

impl<P: Protocol> BroadcastActor<P> {
    /// Creates a new empty `BroadcastActor<P>`.
    #[inline]
    pub const fn new() -> Self {
        Self {
            multicaster: Multicaster::new(),
        }
    }
}

impl<P: Protocol> Default for BroadcastActor<P> {
    #[inline]
    fn default() -> Self {
        Self::new()
    }
}

impl<P: Protocol> Actor for BroadcastActor<P> {
    type Protocol = BroadcastMessage<P>;
}

impl<P: Protocol> ProtocolDispatch<BroadcastActor<P>> for BroadcastMessage<P> {
    const IS_SYNC: bool = true;

    #[inline]
    fn dispatch_sync(
        actor: &mut BroadcastActor<P>,
        ctx: &mut Context<BroadcastActor<P>>,
        payload: Payload<Self>,
        _reply_route: Option<RawReplyRoute>,
    ) {
        let msg = match payload {
            Payload::Owned(m) => m,
            Payload::Shared(_) => return,
        };
        match msg {
            BroadcastMessage::Subscribe(member) => {
                let _ = actor.multicaster.subscribe(member);
            }
            BroadcastMessage::Unsubscribe(addr) => {
                let _ = actor.multicaster.unsubscribe(addr);
            }
            BroadcastMessage::Publish(shared) => {
                // Preserve original publisher's `sender` and `.urgent()` priority
                // while recording THIS BroadcastActor as `broadcaster` (`G2`, SPEC §3.3 / Q79)!
                let _ = actor.multicaster.push_internal(
                    shared,
                    ctx.sender(),
                    MessageOrigin::Multicast {
                        broadcaster: ctx.self_addr(),
                    },
                    ctx.current_priority(),
                );
            }
        }
    }

    fn dispatch_async(
        actor: &mut BroadcastActor<P>,
        ctx: &mut Context<BroadcastActor<P>>,
        payload: Payload<Self>,
        reply_route: Option<RawReplyRoute>,
    ) -> impl Future<Output = ()> + Send {
        Self::dispatch_sync(actor, ctx, payload, reply_route);
        async {}
    }
}
