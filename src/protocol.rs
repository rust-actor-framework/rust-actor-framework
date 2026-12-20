//! Static actor protocol traits, zero-copy payloads, read-only broadcast views,
//! deterministic compile-time ID hashing, and `SpawnArgs`.
//!
//! Every trait in this module works identically with `--no-default-features`
//! (without `raf-macros`), allowing hand-written static protocols with full
//! feature parity.

use std::borrow::Borrow;
use std::fmt;
use std::ops::Deref;
use std::sync::Arc;

use crate::config::MailboxPolicy;
use crate::id::{CodecId, ProtocolId, ProtocolVersion, VariantId};
use crate::request::promise::RawReplyRoute;

// ── Deterministic Compile-Time Hashing ───────────────────────────────────────

const FNV_OFFSET_BASIS_64: u64 = 0xcbf2_9ce4_8422_2325;
const FNV_PRIME_64: u64 = 0x0000_0100_0000_01b3;
const TUPLE_ARGS_DOMAIN: u64 = 0x5241_465f_5455_504c; // "RAF_TUPL"

/// Deterministic SplitMix64 mixing primitive used for deriving composite
/// compile-time protocol IDs (such as `BroadcastActor<M>` and tuple `SpawnArgs`).
#[inline]
pub const fn const_mix64(a: u64, b: u64) -> u64 {
    let mut x = a ^ b.wrapping_mul(0x9e37_79b9_7f4a_7c15);
    x ^= x >> 30;
    x = x.wrapping_mul(0xbf58_476d_1ce4_e5b9);
    x ^= x >> 27;
    x = x.wrapping_mul(0x94d0_49bb_1331_11eb);
    x ^ (x >> 31)
}

/// Computes a deterministic 64-bit hash over raw bytes using FNV-1a followed by
/// a SplitMix64 avalanche finalizer.
#[inline]
pub const fn stable_hash64(bytes: &[u8]) -> u64 {
    let mut h = FNV_OFFSET_BASIS_64;
    let mut i = 0;
    while i < bytes.len() {
        h ^= bytes[i] as u64;
        h = h.wrapping_mul(FNV_PRIME_64);
        i += 1;
    }
    const_mix64(h, bytes.len() as u64)
}

/// Computes a deterministic 64-bit [`ProtocolId`] from an explicit wire name.
#[inline]
pub const fn stable_protocol_id(wire_name: &str) -> ProtocolId {
    ProtocolId::new(stable_hash64(wire_name.as_bytes()))
}

/// Computes a deterministic 32-bit [`VariantId`] from `protocol_name` and
/// `variant_name` (equivalent to hashing `"{protocol_name}::{variant_name}"`).
#[inline]
pub const fn stable_variant_id(protocol_name: &str, variant_name: &str) -> VariantId {
    let mut h = FNV_OFFSET_BASIS_64;
    let p = protocol_name.as_bytes();
    let v = variant_name.as_bytes();
    let mut i = 0;
    while i < p.len() {
        h ^= p[i] as u64;
        h = h.wrapping_mul(FNV_PRIME_64);
        i += 1;
    }
    // Separator "::"
    h ^= b':' as u64;
    h = h.wrapping_mul(FNV_PRIME_64);
    h ^= b':' as u64;
    h = h.wrapping_mul(FNV_PRIME_64);
    let mut j = 0;
    while j < v.len() {
        h ^= v[j] as u64;
        h = h.wrapping_mul(FNV_PRIME_64);
        j += 1;
    }
    let mixed = const_mix64(h, (p.len() + 2 + v.len()) as u64);
    VariantId::new((mixed ^ (mixed >> 32)) as u32)
}

/// Computes a deterministic, order-sensitive, non-flattening `ProtocolId` for a
/// tuple of `SpawnArgs` elements.
#[inline]
pub const fn tuple_spawn_args_id<const N: usize>(elements: [ProtocolId; N]) -> ProtocolId {
    let mut acc = const_mix64(TUPLE_ARGS_DOMAIN, N as u64);
    let mut i = 0;
    while i < N {
        // Mix both position index and element ID so (A, B) != (B, A) and
        // nested tuples ((A, B), C) != (A, (B, C)) != (A, B, C).
        let tagged = const_mix64(elements[i].as_u64(), (i as u64).wrapping_add(1));
        acc = const_mix64(acc, tagged);
        i += 1;
    }
    ProtocolId::new(acc)
}

// ── Payload<M> ───────────────────────────────────────────────────────────────

/// Dual-mode mailbox payload supporting zero-overhead unicast ownership and
/// zero-copy shared multicast fan-out.
///
/// Does **not** require `M: Clone`.
#[derive(Debug)]
pub enum Payload<M> {
    /// Exclusively owned message (used by unicast tell/request — zero `Arc` allocation).
    Owned(M),
    /// Reference-counted shared message (created once per multicast fan-out).
    Shared(Arc<M>),
}

impl<M> Payload<M> {
    /// Returns a shared reference to the underlying message regardless of storage mode.
    #[allow(clippy::should_implement_trait)]
    #[inline]
    pub fn as_ref(&self) -> &M {
        match self {
            Self::Owned(msg) => msg,
            Self::Shared(arc) => arc.as_ref(),
        }
    }

    /// Returns `true` if this payload is exclusively [`Payload::Owned`].
    #[inline]
    pub const fn is_owned(&self) -> bool {
        matches!(self, Self::Owned(_))
    }

    /// Returns `true` if this payload is [`Payload::Shared`].
    #[inline]
    pub const fn is_shared(&self) -> bool {
        matches!(self, Self::Shared(_))
    }

    /// Attempts to extract an owned `M` without cloning.
    ///
    /// Succeeds for [`Payload::Owned`] and for [`Payload::Shared`] when the
    /// strong reference count is 1; otherwise returns `Err(arc)`.
    #[inline]
    pub fn try_into_owned(self) -> Result<M, Arc<M>> {
        match self {
            Self::Owned(msg) => Ok(msg),
            Self::Shared(arc) => Arc::try_unwrap(arc),
        }
    }
}

impl<M> AsRef<M> for Payload<M> {
    #[inline]
    fn as_ref(&self) -> &M {
        Payload::as_ref(self)
    }
}

impl<M> Deref for Payload<M> {
    type Target = M;

    #[inline]
    fn deref(&self) -> &Self::Target {
        Payload::as_ref(self)
    }
}

impl<M> From<M> for Payload<M> {
    #[inline]
    fn from(msg: M) -> Self {
        Self::Owned(msg)
    }
}

impl<M> From<Arc<M>> for Payload<M> {
    #[inline]
    fn from(arc: Arc<M>) -> Self {
        Self::Shared(arc)
    }
}

// ── Shared<T> Zero-Copy Read-Only View ───────────────────────────────────────

trait SharedProjection<T: ?Sized>: Send + Sync {
    fn project(&self) -> &T;
}

struct ArcProjection<P, T: ?Sized> {
    owner: Arc<P>,
    project_fn: fn(&P) -> &T,
}

impl<P: Send + Sync + 'static, T: ?Sized> SharedProjection<T> for ArcProjection<P, T> {
    #[inline]
    fn project(&self) -> &T {
        (self.project_fn)(self.owner.as_ref())
    }
}

/// Compile-time field projector used by `#[derive(Protocol)]` to project a
/// `#[broadcast]` variant payload out of `Arc<P>` with **zero heap allocation**
/// and **zero `unsafe` code** (`S3P-09`).
#[doc(hidden)]
pub trait StaticArcProjector<P, T: ?Sized>: 'static {
    /// Extracts `&T` from the shared protocol enum `owner`.
    fn project(owner: &P) -> &T;
}

enum SharedRepr<T> {
    Owned(T),
    Arc(Arc<T>),
    ProjectedInline {
        owner: Arc<dyn std::any::Any + Send + Sync>,
        extract: fn(&(dyn std::any::Any + Send + Sync)) -> &T,
    },
    Projected(Box<dyn SharedProjection<T>>),
}

/// Zero-copy read-only view delivered to `BlockingActor` for `#[broadcast]`
/// protocol variants.
///
/// Can hold either an exclusively owned `T` (zero heap allocation), an `Arc<T>`,
/// or a safe zero-clone, zero-`Box` projection into an outer `Arc<P>` without
/// requiring `T: Clone`.
pub struct Shared<T>(SharedRepr<T>);

impl<T> Shared<T> {
    /// Wraps an exclusively owned `T` with zero heap allocation.
    #[inline]
    pub const fn from_owned(value: T) -> Self {
        Self(SharedRepr::Owned(value))
    }

    /// Wraps an `Arc<T>` directly.
    #[inline]
    pub const fn from_arc(arc: Arc<T>) -> Self {
        Self(SharedRepr::Arc(arc))
    }

    /// Zero-allocation static projection used by `#[derive(Protocol)]` (`S3P-09`):
    /// coerces `Arc<P>` in-place to `Arc<dyn Any + Send + Sync>` with a static
    /// monomorphized extractor function pointer (0 `Box` allocations, 0 `unsafe`).
    #[doc(hidden)]
    #[inline]
    pub fn project_arc_static<P, Proj>(owner: Arc<P>) -> Self
    where
        P: Send + Sync + 'static,
        T: 'static,
        Proj: StaticArcProjector<P, T>,
    {
        fn extract_erased<P, T, Proj>(any: &(dyn std::any::Any + Send + Sync)) -> &T
        where
            P: Send + Sync + 'static,
            T: 'static,
            Proj: StaticArcProjector<P, T>,
        {
            let p = any
                .downcast_ref::<P>()
                .expect("StaticArcProjector owner type guaranteed by construction");
            Proj::project(p)
        }
        let owner_any: Arc<dyn std::any::Any + Send + Sync> = owner;
        Self(SharedRepr::ProjectedInline {
            owner: owner_any,
            extract: extract_erased::<P, T, Proj>,
        })
    }

    /// Projects a subfield `&T` out of an `Arc<P>` without cloning `T` and
    /// without `unsafe` code.
    #[inline]
    pub fn project_arc<P>(owner: Arc<P>, project_fn: fn(&P) -> &T) -> Self
    where
        P: Send + Sync + 'static,
        T: 'static,
    {
        Self(SharedRepr::Projected(Box::new(ArcProjection {
            owner,
            project_fn,
        })))
    }

    /// Consumes this view and returns an owned `T`, cloning only when backed by
    /// a shared `Arc` with multiple references.
    #[inline]
    pub fn into_owned(self) -> T
    where
        T: Clone,
    {
        match self.0 {
            SharedRepr::Owned(val) => val,
            SharedRepr::Arc(arc) => Arc::unwrap_or_clone(arc),
            SharedRepr::ProjectedInline { owner, extract } => extract(owner.as_ref()).clone(),
            SharedRepr::Projected(proj) => proj.project().clone(),
        }
    }
}

impl<T> Deref for Shared<T> {
    type Target = T;

    #[inline]
    fn deref(&self) -> &Self::Target {
        match &self.0 {
            SharedRepr::Owned(val) => val,
            SharedRepr::Arc(arc) => arc.as_ref(),
            SharedRepr::ProjectedInline { owner, extract } => extract(owner.as_ref()),
            SharedRepr::Projected(proj) => proj.project(),
        }
    }
}

impl<T> AsRef<T> for Shared<T> {
    #[inline]
    fn as_ref(&self) -> &T {
        self.deref()
    }
}

impl<T> Borrow<T> for Shared<T> {
    #[inline]
    fn borrow(&self) -> &T {
        self.deref()
    }
}

impl<T: fmt::Debug> fmt::Debug for Shared<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(self.deref(), f)
    }
}

impl<T: fmt::Display> fmt::Display for Shared<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self.deref(), f)
    }
}

impl<T: PartialEq> PartialEq for Shared<T> {
    #[inline]
    fn eq(&self, other: &Self) -> bool {
        self.deref() == other.deref()
    }
}

impl<T: PartialEq> PartialEq<T> for Shared<T> {
    #[inline]
    fn eq(&self, other: &T) -> bool {
        self.deref() == other
    }
}

impl<T: Eq> Eq for Shared<T> {}

// ── Core Static Protocol Traits ──────────────────────────────────────────────

/// Root static protocol trait bound to every actor (`Actor<Protocol = P>`).
///
/// Protocol enums require `Send + Sync + 'static` so [`Payload::Shared`]
/// (`Arc<Self>`) can travel safely across threads during multicast fan-out;
/// actor state `A: Actor` itself only requires `Send + 'static` (`!Sync` actors
/// are fully supported).
///
/// Typically derived via `#[derive(Protocol)]`, or implemented manually when
/// building with `--no-default-features`.
pub trait Protocol: Send + Sync + Sized + 'static {
    /// Explicit wire name used to derive [`Protocol::PROTOCOL_ID`].
    const WIRE_NAME: &'static str;
    /// Optional inner protocol wire name for generic wrapper protocols (such as
    /// [`crate::BroadcastMessage<P>`]), allowing rolling-upgrade versions of the
    /// same inner protocol to coexist while still catching `ProtocolId` collisions
    /// across unrelated inner protocols.
    #[doc(hidden)]
    const INNER_WIRE_NAME: Option<&'static str> = None;
    /// Compile-time deterministic 64-bit protocol identifier.
    const PROTOCOL_ID: ProtocolId;
    /// Explicit schema version checked during remote lookup/spawn.
    const PROTOCOL_VERSION: ProtocolVersion;
    /// Lowest peer protocol version this node can still accept and decode during
    /// rolling cluster upgrades (`S60`).
    ///
    /// Defaults to [`Self::PROTOCOL_VERSION`] (strict exact match, 100% compatible
    /// with `v0.1` / `v0.2` protocols).
    const MIN_COMPATIBLE_VERSION: ProtocolVersion = Self::PROTOCOL_VERSION;
    /// Wire codec identifier negotiated for remote transport.
    const CODEC_ID: CodecId;
    /// Compile-time default mailbox backend strategy for actors implementing
    /// this protocol. Defaults to [`MailboxPolicy::StrictFifo`].
    const MAILBOX_POLICY: MailboxPolicy = MailboxPolicy::StrictFifo;

    /// Companion message enum consumed by pull-based `BlockingActor`s.
    ///
    /// Request variants carry `(ReqStruct, ResponsePromise<R>)` and
    /// `#[broadcast]` variants carry `Shared<Inner>`.
    type BlockingMessage: Send + 'static;

    /// Converts an incoming mailbox payload and optional reply route into this
    /// protocol's [`Protocol::BlockingMessage`].
    fn into_blocking_message(
        payload: Payload<Self>,
        reply_route: Option<RawReplyRoute>,
    ) -> Self::BlockingMessage;

    /// Returns `true` if `self` is a `#[broadcast]`-marked variant eligible for
    /// `Payload::Shared` fan-out via `Multicaster<P>` / `BroadcastActor<P>`.
    ///
    /// Defaults to `false` (fail-closed) so hand-written `Protocol`
    /// implementations cannot accidentally route non-broadcast or request
    /// variants through `Payload::Shared` fan-out. Automatically overridden by
    /// `#[derive(Protocol)]` for `#[broadcast]` variants; manual broadcast
    /// protocols should explicitly return `true` for broadcastable variants.
    #[inline]
    fn is_broadcast_variant(&self) -> bool {
        false
    }

    /// Returns `Some(true)` if `self` is a `#[request]` variant, `Some(false)`
    /// if `self` is a one-way / `#[broadcast]` variant, or `None` when a
    /// hand-written `Protocol` implementation does not distinguish them.
    ///
    /// Automatically overridden by `#[derive(Protocol)]` so remote `ExportEntry`
    /// dispatch strictly rejects `WireFrame::Request` carrying a one-way variant
    /// or `WireFrame::OneWay` carrying a `#[request]` variant with
    /// [`crate::ErrorCode::ProtocolMismatch`].
    #[inline]
    fn is_request_variant(&self) -> Option<bool> {
        None
    }

    /// Encodes a variant payload directly into `dst` when sending through a
    /// remote proxy `ActorRef<Self>`.
    ///
    /// Local-only protocols inherit this default which returns
    /// `SerializationFailed`; protocols implementing `RemoteProtocol` (or using
    /// `#[protocol(..., remote)]`) override this to forward directly to
    /// `RemoteProtocol::encode_variant`.
    #[cfg(feature = "remote")]
    fn encode_remote_variant(
        &self,
        _dst: &mut bytes::BytesMut,
        _ctx: &mut crate::codec::EncodeCtx<'_>,
    ) -> Result<VariantId, crate::error::ActorError> {
        Err(crate::error::ActorError::with_message(
            crate::error::ErrorCode::SerializationFailed,
            format!(
                "protocol `{}` is local-only and cannot be encoded for remote transport",
                Self::WIRE_NAME
            ),
        ))
    }

    /// Pre-sizing and bulk-alignment plan for encoding `self` into a remote
    /// frame (`0` contiguous hint falls back to the proxy's default capacity).
    #[cfg(feature = "remote")]
    #[doc(hidden)]
    #[inline]
    fn remote_wire_encode_plan(&self) -> crate::codec::WireEncodePlan {
        crate::codec::WireEncodePlan::default()
    }
}

/// Marker trait for messages allowed on the one-way (`tell` / `.send()`) path
/// of protocol `P`.
///
/// Implemented by `P` itself and by each unique non-`#[request]` single-struct
/// variant payload. `#[request]` structs intentionally do **not** implement
/// `OneWayMessage<P>`, making accidental `.send()` on a request a compile error.
pub trait OneWayMessage<P: Protocol>: Send + 'static {
    /// Wraps this message into the protocol enum `P`.
    fn into_protocol(self) -> P;
}

/// Marker trait for request (`ask` / `.request()`) structs targeting protocol `P`,
/// statically associating the concrete reply type `Reply`.
///
/// Request structs must **never** implement [`OneWayMessage<P>`].
pub trait RequestMessage<P: Protocol>: Send + 'static {
    /// Concrete reply type returned to the requester.
    type Reply: Send + 'static;

    /// Compile-time deterministic 32-bit wire variant tag within protocol `P`.
    const VARIANT_ID: VariantId;

    /// Wraps this request struct into the protocol enum `P`.
    fn into_protocol(self) -> P;

    /// Decodes a remote `ResponseOk` payload into `Self::Reply`.
    ///
    /// Local-only requests inherit this default which returns
    /// `SerializationFailed`; remote protocols override this to forward directly
    /// to `RemoteRequestMessage::decode_reply`.
    #[cfg(feature = "remote")]
    fn decode_remote_reply(
        _src: &mut &[u8],
        _ctx: &mut crate::codec::DecodeCtx<'_>,
    ) -> Result<Self::Reply, crate::error::ActorError> {
        Err(crate::error::ActorError::with_message(
            crate::error::ErrorCode::SerializationFailed,
            format!(
                "request on protocol `{}` does not implement remote reply decoding",
                P::WIRE_NAME
            ),
        ))
    }
}

/// Marker trait for `#[broadcast]` message payloads permitted in
/// `Multicaster<P>` and `BroadcastActor<P>`.
pub trait BroadcastPayload<P: Protocol>: Send + Sync + 'static {
    /// Wraps this broadcast payload into a shared `Arc<P>` allocated once per fan-out.
    fn into_shared_protocol(self) -> Arc<P>;
}

// ── SpawnArgs ────────────────────────────────────────────────────────────────

/// Static spawn argument contract for `remote_spawn` / `register_factory`.
///
/// Supports `()`, primitive types, concrete user structs (with an explicit
/// wire name), and static tuples up to arity 8.
///
/// When the `remote` feature is enabled, default implementations of
/// `encode_spawn_args` and `decode_spawn_args` bridge through
/// [`crate::codec::SerdeWincodeCodec`] (respecting `EncodeCtx`/`DecodeCtx` including
/// cross-node `ActorRef<P>` propagation and private actor isolation) and may be
/// overridden for custom codecs (e.g., `CodecId::RAF_BINARY`).
///
/// Invariants:
/// - `T::ARGS_PROTOCOL_ID != (T,)::ARGS_PROTOCOL_ID`
/// - Tuple order is preserved: `(A, B)` != `(B, A)`
/// - Nested tuples are never flattened: `((A, B), C)` != `(A, (B, C))` != `(A, B, C)`
#[cfg(feature = "remote")]
pub trait SpawnArgs:
    Send + Sized + 'static + serde::Serialize + serde::de::DeserializeOwned
{
    /// Compile-time deterministic 64-bit identifier of this argument schema.
    const ARGS_PROTOCOL_ID: ProtocolId;
    /// Schema version (defaults to `ProtocolVersion::V1`).
    const ARGS_PROTOCOL_VERSION: ProtocolVersion = ProtocolVersion::V1;
    /// Lowest peer argument schema version still accepted by this factory
    /// (defaults to `Self::ARGS_PROTOCOL_VERSION` for strict exact match, `S60`).
    const ARGS_MIN_COMPATIBLE_VERSION: ProtocolVersion = Self::ARGS_PROTOCOL_VERSION;
    /// Wire codec identifier (defaults to `CodecId::WINCODE_SERDE`).
    const ARGS_CODEC_ID: CodecId = CodecId::WINCODE_SERDE;

    /// Encodes `self` into `dst` using the active [`crate::codec::EncodeCtx`].
    fn encode_spawn_args(
        &self,
        dst: &mut bytes::BytesMut,
        ctx: &mut crate::codec::EncodeCtx<'_>,
    ) -> Result<(), crate::error::ActorError> {
        crate::codec::SerdeWincodeCodec::encode(self, dst, ctx)
    }

    /// Decodes `Self` from `src` using the active [`crate::codec::DecodeCtx`].
    fn decode_spawn_args(
        src: &mut &[u8],
        ctx: &mut crate::codec::DecodeCtx<'_>,
    ) -> Result<Self, crate::error::ActorError> {
        crate::codec::SerdeWincodeCodec::decode(src, ctx)
    }
}

/// Static spawn argument contract for `remote_spawn` / `register_factory`.
///
/// Supports `()`, primitive types, concrete user structs (with an explicit
/// wire name), and static tuples up to arity 8.
///
/// Invariants:
/// - `T::ARGS_PROTOCOL_ID != (T,)::ARGS_PROTOCOL_ID`
/// - Tuple order is preserved: `(A, B)` != `(B, A)`
/// - Nested tuples are never flattened: `((A, B), C)` != `(A, (B, C))` != `(A, B, C)`
#[cfg(not(feature = "remote"))]
pub trait SpawnArgs: Send + Sized + 'static {
    /// Compile-time deterministic 64-bit identifier of this argument schema.
    const ARGS_PROTOCOL_ID: ProtocolId;
    /// Schema version (defaults to `ProtocolVersion::V1`).
    const ARGS_PROTOCOL_VERSION: ProtocolVersion = ProtocolVersion::V1;
    /// Lowest peer argument schema version still accepted by this factory.
    const ARGS_MIN_COMPATIBLE_VERSION: ProtocolVersion = Self::ARGS_PROTOCOL_VERSION;
    /// Wire codec identifier (defaults to `CodecId::WINCODE_SERDE`).
    const ARGS_CODEC_ID: CodecId = CodecId::WINCODE_SERDE;
}

impl SpawnArgs for () {
    const ARGS_PROTOCOL_ID: ProtocolId = stable_protocol_id("raf.spawn_args.unit");
}

macro_rules! impl_primitive_spawn_args {
    ($($ty:ty => $name:literal),* $(,)?) => {
        $(
            impl SpawnArgs for $ty {
                const ARGS_PROTOCOL_ID: ProtocolId = stable_protocol_id($name);
            }
        )*
    };
}

impl_primitive_spawn_args!(
    bool => "raf.spawn_args.bool",
    u8 => "raf.spawn_args.u8",
    u16 => "raf.spawn_args.u16",
    u32 => "raf.spawn_args.u32",
    u64 => "raf.spawn_args.u64",
    u128 => "raf.spawn_args.u128",
    i8 => "raf.spawn_args.i8",
    i16 => "raf.spawn_args.i16",
    i32 => "raf.spawn_args.i32",
    i64 => "raf.spawn_args.i64",
    i128 => "raf.spawn_args.i128",
    f32 => "raf.spawn_args.f32",
    f64 => "raf.spawn_args.f64",
    String => "raf.spawn_args.string",
    Vec<u8> => "raf.spawn_args.bytes",
);

macro_rules! impl_tuple_spawn_args {
    ($($name:ident),+ $(,)?) => {
        impl<$($name: SpawnArgs),+> SpawnArgs for ($($name,)+) {
            const ARGS_PROTOCOL_ID: ProtocolId = tuple_spawn_args_id([$($name::ARGS_PROTOCOL_ID),+]);
        }
    };
}

impl_tuple_spawn_args!(T1);
impl_tuple_spawn_args!(T1, T2);
impl_tuple_spawn_args!(T1, T2, T3);
impl_tuple_spawn_args!(T1, T2, T3, T4);
impl_tuple_spawn_args!(T1, T2, T3, T4, T5);
impl_tuple_spawn_args!(T1, T2, T3, T4, T5, T6);
impl_tuple_spawn_args!(T1, T2, T3, T4, T5, T6, T7);
impl_tuple_spawn_args!(T1, T2, T3, T4, T5, T6, T7, T8);

/// Domain-separation magic for deriving `SpawnArgs` ID of `ActorRef<P>`.
const RAF_ACTOR_REF_SPAWN_ARG_MAGIC: u64 = 0x5241_465F_4152_4546;

impl<P: Protocol> SpawnArgs for crate::actor::ActorRef<P> {
    const ARGS_PROTOCOL_ID: ProtocolId = ProtocolId::new(const_mix64(
        RAF_ACTOR_REF_SPAWN_ARG_MAGIC,
        P::PROTOCOL_ID.as_u64(),
    ));
}

#[cfg(test)]
mod tests {
    use std::any::Any;
    use std::sync::mpsc;

    use super::*;
    use crate::error::{ActorError, RequestError};
    use crate::request::promise::{ReplySink, ResponsePromise};

    // ── Test ReplySink for verifying BlockingMessage + ResponsePromise ───────

    struct TestReplySink {
        tx: mpsc::Sender<Result<Box<dyn Any + Send>, RequestError>>,
    }

    impl ReplySink for TestReplySink {
        fn deliver_boxed(self: Box<Self>, value: Box<dyn Any + Send>) {
            let _ = self.tx.send(Ok(value));
        }

        fn fail_request(self: Box<Self>, error: RequestError) {
            let _ = self.tx.send(Err(error));
        }
    }

    type TestReplyRx = mpsc::Receiver<Result<Box<dyn Any + Send>, RequestError>>;

    fn test_route() -> (RawReplyRoute, TestReplyRx) {
        let (tx, rx) = mpsc::channel();
        (RawReplyRoute::new(TestReplySink { tx }), rx)
    }

    // ── Hand-written macro-free Protocol (works with --no-default-features) ──

    /// Deliberately NOT `Clone` to prove zero-clone Owned & Shared projection.
    #[derive(Debug, PartialEq, Eq)]
    struct NonCloneConfig {
        label: String,
        threshold: u32,
    }

    #[derive(Debug, PartialEq, Eq)]
    struct AddReq {
        a: i64,
        b: i64,
    }

    enum ManualProto {
        Add(AddReq),
        Reload(NonCloneConfig),
        Reset,
    }

    enum ManualProtoBlocking {
        Add(AddReq, ResponsePromise<i64>),
        Reload(Shared<NonCloneConfig>),
        Reset,
    }

    impl Protocol for ManualProto {
        const WIRE_NAME: &'static str = "raf.test.manual_proto";
        const PROTOCOL_ID: ProtocolId = stable_protocol_id(Self::WIRE_NAME);
        const PROTOCOL_VERSION: ProtocolVersion = ProtocolVersion::V1;
        const CODEC_ID: CodecId = CodecId::WINCODE_SERDE;

        type BlockingMessage = ManualProtoBlocking;

        fn into_blocking_message(
            payload: Payload<Self>,
            reply_route: Option<RawReplyRoute>,
        ) -> Self::BlockingMessage {
            match payload {
                Payload::Owned(msg) => match msg {
                    ManualProto::Add(req) => {
                        ManualProtoBlocking::Add(req, ResponsePromise::from_raw_route(reply_route))
                    }
                    ManualProto::Reload(cfg) => {
                        ManualProtoBlocking::Reload(Shared::from_owned(cfg))
                    }
                    ManualProto::Reset => ManualProtoBlocking::Reset,
                },
                Payload::Shared(arc) => match arc.as_ref() {
                    ManualProto::Reload(_) => {
                        ManualProtoBlocking::Reload(Shared::project_arc(arc, |p| match p {
                            ManualProto::Reload(cfg) => cfg,
                            _ => unreachable!("variant matched"),
                        }))
                    }
                    ManualProto::Reset => ManualProtoBlocking::Reset,
                    ManualProto::Add(_) => {
                        unreachable!("request variants are never sent via Payload::Shared")
                    }
                },
            }
        }
    }

    impl OneWayMessage<ManualProto> for ManualProto {
        fn into_protocol(self) -> ManualProto {
            self
        }
    }

    impl OneWayMessage<ManualProto> for NonCloneConfig {
        fn into_protocol(self) -> ManualProto {
            ManualProto::Reload(self)
        }
    }

    impl BroadcastPayload<ManualProto> for NonCloneConfig {
        fn into_shared_protocol(self) -> Arc<ManualProto> {
            Arc::new(ManualProto::Reload(self))
        }
    }

    impl RequestMessage<ManualProto> for AddReq {
        type Reply = i64;
        const VARIANT_ID: VariantId = stable_variant_id(ManualProto::WIRE_NAME, "Add");

        fn into_protocol(self) -> ManualProto {
            ManualProto::Add(self)
        }
    }

    #[test]
    fn manual_protocol_works_without_macros_for_owned_shared_and_request() {
        // 1. OneWay & BroadcastPayload on non-Clone struct
        let cfg = NonCloneConfig {
            label: "prod".to_owned(),
            threshold: 42,
        };
        let shared_proto: Arc<ManualProto> = cfg.into_shared_protocol();
        // Hold an extra Arc clone to guarantee refcount == 2 (true shared fan-out)
        let keep_alive = Arc::clone(&shared_proto);
        assert_eq!(Arc::strong_count(&keep_alive), 2);

        let blocking_shared =
            ManualProto::into_blocking_message(Payload::Shared(shared_proto), None);
        match blocking_shared {
            ManualProtoBlocking::Reload(view) => {
                assert_eq!(view.label, "prod");
                assert_eq!(view.threshold, 42);
                assert_eq!(
                    *view,
                    NonCloneConfig {
                        label: "prod".to_owned(),
                        threshold: 42,
                    }
                );
            }
            _ => panic!("expected Reload variant"),
        }
        drop(keep_alive);

        // 2. Owned broadcast variant uses zero heap allocation path
        let owned_payload = Payload::Owned(
            NonCloneConfig {
                label: "local".to_owned(),
                threshold: 7,
            }
            .into_protocol(),
        );
        assert!(owned_payload.is_owned());
        match ManualProto::into_blocking_message(owned_payload, None) {
            ManualProtoBlocking::Reload(view) => {
                assert_eq!(view.label, "local");
                assert_eq!(view.threshold, 7);
            }
            _ => panic!("expected Reload variant"),
        }

        // 3. Request variant delivers reply via ResponsePromise
        let (route, rx) = test_route();
        let req_payload = Payload::Owned(AddReq { a: 19, b: 23 }.into_protocol());
        match ManualProto::into_blocking_message(req_payload, Some(route)) {
            ManualProtoBlocking::Add(req, promise) => {
                assert!(promise.has_route());
                promise.deliver(req.a + req.b);
            }
            _ => panic!("expected Add variant"),
        }
        let reply = rx
            .recv()
            .expect("reply received")
            .expect("reply ok")
            .downcast::<i64>()
            .expect("reply type i64");
        assert_eq!(*reply, 42);

        // 4. Dropped promise reports BrokenPromise; failed promise reports Failed(ActorError)
        let (route_drop, rx_drop) = test_route();
        drop(ResponsePromise::<i64>::from_raw_route(Some(route_drop)));
        assert_eq!(
            rx_drop.recv().unwrap().unwrap_err(),
            RequestError::BrokenPromise
        );

        let (route_fail, rx_fail) = test_route();
        let err = ActorError::custom_with_message(3, 9, "bad input");
        ResponsePromise::<i64>::from_raw_route(Some(route_fail)).fail(err.clone());
        assert_eq!(
            rx_fail.recv().unwrap().unwrap_err(),
            RequestError::Failed(err)
        );

        // 5. Unit variant via Owned and Shared
        assert!(matches!(
            ManualProto::into_blocking_message(
                Payload::Owned(ManualProto::Reset.into_protocol()),
                None
            ),
            ManualProtoBlocking::Reset
        ));
        assert!(matches!(
            ManualProto::into_blocking_message(Payload::Shared(Arc::new(ManualProto::Reset)), None),
            ManualProtoBlocking::Reset
        ));

        // 6. No-op promise (reply_route == None) never panics on drop/deliver/fail
        let noop = ResponsePromise::<i64>::from_raw_route(None);
        assert!(!noop.has_route());
        drop(noop);
    }

    #[test]
    fn shared_view_is_send_and_sync_for_send_sync_types() {
        fn assert_send_sync<T: Send + Sync + 'static>() {}
        assert_send_sync::<Shared<NonCloneConfig>>();
        assert_send_sync::<Shared<String>>();

        let owned = Shared::from_owned("hello".to_owned());
        assert_eq!(owned.as_str(), "hello");
        assert_eq!(owned.into_owned(), "hello");

        let arc_view = Shared::from_arc(Arc::new(123u32));
        assert_eq!(*arc_view, 123);
        assert_eq!(arc_view.into_owned(), 123);
    }

    #[test]
    fn spawn_args_distinguish_single_tuples_order_and_nesting() {
        #[cfg_attr(feature = "remote", derive(serde::Serialize, serde::Deserialize))]
        struct CustomArgs;
        impl SpawnArgs for CustomArgs {
            const ARGS_PROTOCOL_ID: ProtocolId = stable_protocol_id("raf.test.custom_args");
        }

        // T != (T,)
        assert_ne!(
            <u32 as SpawnArgs>::ARGS_PROTOCOL_ID,
            <(u32,) as SpawnArgs>::ARGS_PROTOCOL_ID
        );
        assert_ne!(
            <CustomArgs as SpawnArgs>::ARGS_PROTOCOL_ID,
            <(CustomArgs,) as SpawnArgs>::ARGS_PROTOCOL_ID
        );
        assert_ne!(
            <() as SpawnArgs>::ARGS_PROTOCOL_ID,
            <((),) as SpawnArgs>::ARGS_PROTOCOL_ID
        );

        // Order matters: (u32, String) != (String, u32)
        assert_ne!(
            <(u32, String) as SpawnArgs>::ARGS_PROTOCOL_ID,
            <(String, u32) as SpawnArgs>::ARGS_PROTOCOL_ID
        );

        // Nested tuples are never flattened: ((u32, u64), bool) != (u32, (u64, bool)) != (u32, u64, bool)
        let left_nested = <((u32, u64), bool) as SpawnArgs>::ARGS_PROTOCOL_ID;
        let right_nested = <(u32, (u64, bool)) as SpawnArgs>::ARGS_PROTOCOL_ID;
        let flat = <(u32, u64, bool) as SpawnArgs>::ARGS_PROTOCOL_ID;
        assert_ne!(left_nested, right_nested);
        assert_ne!(left_nested, flat);
        assert_ne!(right_nested, flat);
    }

    #[test]
    fn stable_hashing_is_deterministic_and_distinct() {
        assert_eq!(
            stable_protocol_id("demo.calculator"),
            stable_protocol_id("demo.calculator")
        );
        assert_ne!(
            stable_protocol_id("demo.calculator"),
            stable_protocol_id("demo.calculator2")
        );
        assert_eq!(
            stable_variant_id("demo.calculator", "Add"),
            stable_variant_id("demo.calculator", "Add")
        );
        assert_ne!(
            stable_variant_id("demo.calculator", "Add"),
            stable_variant_id("demo.calculator", "Sub")
        );
        // Separator prevents prefix collision: ("a::b", "c") vs ("a", "b::c") still hash
        // identically only if raw concatenation — let's check normal variant names differ:
        assert_ne!(
            stable_variant_id("demo.calc", "Add"),
            stable_variant_id("demo.calc2", "Add")
        );
        assert_eq!(stable_hash64(b"raf-proto"), stable_hash64(b"raf-proto"));
        assert_ne!(stable_hash64(b"raf-proto"), stable_hash64(b"raf-proto-2"));
        assert_ne!(
            tuple_spawn_args_id([ProtocolId::new(1), ProtocolId::new(2)]),
            tuple_spawn_args_id([ProtocolId::new(2), ProtocolId::new(1)])
        );

        // Payload::is_shared and Payload::try_into_owned
        let p_owned: Payload<String> = Payload::Owned("solo".to_owned());
        assert!(!p_owned.is_shared());
        assert_eq!(p_owned.try_into_owned().unwrap(), "solo");

        let shared_arc = Arc::new("broadcast".to_owned());
        let p_shared_unique = Payload::Shared(Arc::clone(&shared_arc));
        assert!(p_shared_unique.is_shared());
        // With another strong Arc alive, try_into_owned returns Err(Arc)
        let returned_arc = p_shared_unique.try_into_owned().unwrap_err();
        assert_eq!(*returned_arc, "broadcast");
        drop(returned_arc);
        // Once unique, try_into_owned unwraps without cloning
        let p_shared_last = Payload::Shared(shared_arc);
        assert_eq!(p_shared_last.try_into_owned().unwrap(), "broadcast");
    }
}
