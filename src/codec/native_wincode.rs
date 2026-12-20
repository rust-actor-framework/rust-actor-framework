#![forbid(unsafe_code)]
//! Native, schema-specific wincode adapter for typed RAF protocols.
//!
//! A payload is a complete request or reply body. Its variant ID lives in the
//! RAF header. No other codec or wire version is implicitly accepted.

use crate::{ActorError, DecodeCtx, EncodeCtx, ErrorCode};
use bytes::{Bytes, BytesMut};
use wincode::{SchemaRead, SchemaWrite, config::DefaultConfig};

/// Validation for one reviewed, finite wincode schema.
///
/// Implementations must charge every variable length to the supplied RAF context
/// and check the available bytes before allowing wincode to allocate. The
/// maximum depth must include all containers and their nested fields. Recursive
/// types, actor handles, and containers of zero-width elements are outside this
/// schema profile. A wincode derive alone cannot establish these properties.
pub trait WincodePayload: SchemaWrite<DefaultConfig, Src = Self> + Sized {
    /// Inbound schema. Its layout must match the outbound schema exactly.
    type View<'de>: SchemaRead<'de, DefaultConfig, Dst = Self::View<'de>>;

    /// Turn a decoded view into an owned message, optionally sharing frame storage.
    fn from_view(view: Self::View<'_>, ctx: &DecodeCtx<'_>) -> Self;

    /// Maximum nesting depth of this schema.
    const DEPTH: u8;

    /// `true` when this schema may end with a trailing [`Bytes`] payload eligible
    /// for zero-copy segmented unicast framing (`>= 16 KiB`).
    ///
    /// Compile-time constant so schemas without trailing `Bytes` pay zero
    /// runtime instructions on the segmented check.
    const MAY_DETACH_TAIL: bool = false;

    /// `true` when this schema may contain a fixed-offset copied bulk
    /// little-endian primitive slice (`>= 8 KiB`) eligible for 32-byte relative
    /// frame alignment.
    const MAY_HAVE_BULK_ALIGN: bool = false;

    /// Validate outbound collection sizes before reserving frame space.
    fn check_encode(&self, ctx: &mut EncodeCtx<'_>) -> Result<(), ActorError>;

    /// Validate inbound length prefixes and their byte ranges before decoding.
    fn check_decode(body: &[u8], ctx: &mut DecodeCtx<'_>) -> Result<(), ActorError>;

    /// Returns the byte length of any trailing [`Bytes`] payload that will be
    /// detached into a separate frame segment when segmented framing is active.
    #[inline]
    fn detached_tail_len(&self) -> usize {
        0
    }

    /// Returns `(body_offset, src_ptr_mod_32)` when this value contains a copied
    /// bulk little-endian slice (`>= 8 KiB`) starting at `body_offset` inside the
    /// encoded body.
    #[inline]
    fn bulk_align_hint(&self) -> Option<(usize, u8)> {
        None
    }

    /// Optional tail-position encoder used when [`Self::MAY_DETACH_TAIL`] is
    /// `true` and the outbound frame supports a detached trailing segment.
    ///
    /// Implementations that detach a trailing [`Bytes`] must emit the exact
    /// same wire bytes (prefix fields plus the 8-byte little-endian byte length)
    /// into `dst` (typically via [`WincodeCodec::encode_detached_tail`]) and
    /// return `Ok(true)`. Returning `Ok(false)` falls back to standard
    /// contiguous encoding.
    #[inline]
    fn encode_detached_prefix(
        &self,
        _dst: &mut BytesMut,
        _ctx: &mut EncodeCtx<'_>,
    ) -> Result<bool, ActorError> {
        Ok(false)
    }
}

macro_rules! scalar_payload {
    ($($ty:ty),+) => {$(
        impl WincodePayload for $ty {
            type View<'de> = Self;
            const DEPTH: u8 = 0;
            #[inline]
            fn from_view(view: Self, _: &DecodeCtx<'_>) -> Self { view }
            #[inline]
            fn check_encode(&self, _: &mut EncodeCtx<'_>) -> Result<(), ActorError> { Ok(()) }
            #[inline]
            fn check_decode(_: &[u8], _: &mut DecodeCtx<'_>) -> Result<(), ActorError> { Ok(()) }
        }
    )+};
}

scalar_payload!(
    (),
    bool,
    char,
    u8,
    u16,
    u32,
    u64,
    u128,
    i8,
    i16,
    i32,
    i64,
    i128,
    f32,
    f64
);

impl WincodePayload for String {
    type View<'de> = Self;
    const DEPTH: u8 = 1;
    const MAY_HAVE_BULK_ALIGN: bool = cfg!(target_endian = "little");
    #[inline]
    fn from_view(view: Self, _: &DecodeCtx<'_>) -> Self {
        view
    }
    #[inline]
    fn check_encode(&self, ctx: &mut EncodeCtx<'_>) -> Result<(), ActorError> {
        ctx.consume_collection_elements(self.len())
    }
    #[inline]
    fn check_decode(mut body: &[u8], ctx: &mut DecodeCtx<'_>) -> Result<(), ActorError> {
        WincodeCodec::check_collection(&mut body, 1, ctx)
    }
    #[inline]
    fn bulk_align_hint(&self) -> Option<(usize, u8)> {
        WincodeCodec::bulk_align_hint(8, self.as_bytes())
    }
}

macro_rules! vec_payload {
    ($($ty:ty => $width:expr),+) => {$(
        impl WincodePayload for Vec<$ty> {
            type View<'de> = Self;
            const DEPTH: u8 = 1;
            const MAY_HAVE_BULK_ALIGN: bool = cfg!(target_endian = "little");
            #[inline]
            fn from_view(view: Self, _: &DecodeCtx<'_>) -> Self { view }
            #[inline]
            fn check_encode(&self, ctx: &mut EncodeCtx<'_>) -> Result<(), ActorError> {
                ctx.consume_collection_elements(self.len())
            }
            #[inline]
            fn check_decode(mut body: &[u8], ctx: &mut DecodeCtx<'_>) -> Result<(), ActorError> {
                WincodeCodec::check_collection(&mut body, $width, ctx)
            }
            #[inline]
            fn bulk_align_hint(&self) -> Option<(usize, u8)> {
                WincodeCodec::bulk_align_hint(8, self.as_slice())
            }
        }
    )+};
}

vec_payload!(
    u8 => 1, u16 => 2, u32 => 4, u64 => 8, u128 => 16,
    i8 => 1, i16 => 2, i32 => 4, i64 => 8, i128 => 16,
    f32 => 4, f64 => 8
);

impl WincodePayload for Bytes {
    type View<'de> = &'de [u8];
    const DEPTH: u8 = 1;
    const MAY_DETACH_TAIL: bool = true;
    const MAY_HAVE_BULK_ALIGN: bool = cfg!(target_endian = "little");
    #[inline]
    fn from_view(view: &[u8], ctx: &DecodeCtx<'_>) -> Self {
        ctx.slice_or_copy(view)
    }
    #[inline]
    fn check_encode(&self, ctx: &mut EncodeCtx<'_>) -> Result<(), ActorError> {
        ctx.consume_collection_elements(self.len())
    }
    #[inline]
    fn check_decode(mut body: &[u8], ctx: &mut DecodeCtx<'_>) -> Result<(), ActorError> {
        WincodeCodec::check_collection(&mut body, 1, ctx)
    }
    #[inline]
    fn detached_tail_len(&self) -> usize {
        WincodeCodec::detached_tail_len(self)
    }
    #[inline]
    fn bulk_align_hint(&self) -> Option<(usize, u8)> {
        WincodeCodec::bulk_align_hint(8, self.as_ref())
    }
    #[inline]
    fn encode_detached_prefix(
        &self,
        dst: &mut BytesMut,
        ctx: &mut EncodeCtx<'_>,
    ) -> Result<bool, ActorError> {
        WincodeCodec::encode_detached_tail(&(), self, dst, ctx)
    }
}

/// Direct frame adapter for a native `codec = "wincode"` protocol.
pub struct WincodeCodec;

impl WincodeCodec {
    /// Returns the detached byte length for a trailing [`Bytes`] field when it
    /// meets RAF's zero-copy segmented unicast framing threshold (`16 KiB`), or
    /// `0` otherwise.
    #[inline]
    pub fn detached_tail_len(tail: &Bytes) -> usize {
        if tail.len() >= super::UNICAST_SEGMENTED_BYTES_THRESHOLD {
            tail.len()
        } else {
            0
        }
    }

    /// Returns `(body_offset, src_ptr_mod_32)` when `slice` is a copied bulk
    /// little-endian slice of at least `8 KiB` eligible for 32-byte relative
    /// outbound frame alignment.
    #[inline]
    pub fn bulk_align_hint<T>(body_offset: usize, slice: &[T]) -> Option<(usize, u8)> {
        if cfg!(target_endian = "little")
            && std::mem::size_of_val(slice) >= super::ALIGN_BULK_MIN_BYTES
        {
            Some((body_offset, (slice.as_ptr().addr() & 31) as u8))
        } else {
            None
        }
    }

    /// Computes the outbound frame pre-sizing and alignment plan for `value`.
    #[doc(hidden)]
    #[inline]
    pub fn encode_plan<T: WincodePayload>(value: &T) -> super::WireEncodePlan {
        let Ok(size) = wincode::serialized_size(value) else {
            return super::WireEncodePlan::default();
        };
        let Ok(total) = usize::try_from(size) else {
            return super::WireEncodePlan::default();
        };
        let detached = if T::MAY_DETACH_TAIL {
            value.detached_tail_len().min(total)
        } else {
            0
        };
        let contiguous_hint = total.saturating_sub(detached);
        let align_target = if T::MAY_HAVE_BULK_ALIGN && detached == 0 {
            value.bulk_align_hint()
        } else {
            None
        };
        super::WireEncodePlan {
            contiguous_hint: Some(contiguous_hint),
            align_target,
            exact_wincode_size: Some(total),
            detached_tail_len: detached,
        }
    }

    /// Encodes `prefix` followed by the 8-byte little-endian byte length of
    /// `tail` into `dst` and detaches `tail` as the outbound frame's zero-copy
    /// trailing segment when `tail.len() >= 16 KiB` and the current frame
    /// supports segmented delivery.
    ///
    /// Emitted wire bytes are byte-for-byte identical to contiguous wincode
    /// encoding of `(prefix, tail)`. Returns `Ok(true)` when detached, or
    /// `Ok(false)` (leaving `dst` untouched) so the caller falls back to
    /// standard contiguous encoding.
    #[inline]
    pub fn encode_detached_tail<P>(
        prefix: &P,
        tail: &Bytes,
        dst: &mut BytesMut,
        ctx: &mut EncodeCtx<'_>,
    ) -> Result<bool, ActorError>
    where
        P: SchemaWrite<DefaultConfig, Src = P> + ?Sized,
    {
        if tail.len() < super::UNICAST_SEGMENTED_BYTES_THRESHOLD || !ctx.can_detach_tail() {
            return Ok(false);
        }
        let prefix_size = wincode::serialized_size(prefix).map_err(codec_error)?;
        let prefix_size =
            usize::try_from(prefix_size).map_err(|_| ActorError::new(ErrorCode::FrameTooLarge))?;
        let contiguous_bytes = prefix_size
            .checked_add(8)
            .ok_or_else(|| ActorError::new(ErrorCode::FrameTooLarge))?;
        let total_bytes = contiguous_bytes
            .checked_add(tail.len())
            .ok_or_else(|| ActorError::new(ErrorCode::FrameTooLarge))?;
        ctx.check_additional_budget(dst, total_bytes)?;
        let start = dst.len();
        dst.reserve(contiguous_bytes);
        match super::wire_buf::write_wincode_exact(dst, prefix_size, prefix) {
            Ok(true) => {}
            Ok(false) => return Err(ActorError::new(ErrorCode::SerializationFailed)),
            Err(error) => return Err(codec_error(error)),
        }
        super::wire_buf::put_u64_le(dst, tail.len() as u64);
        if let Err(err) = ctx.set_detached_tail(tail.clone(), dst.len()) {
            dst.truncate(start);
            return Err(err);
        }
        Ok(true)
    }

    /// Validate and skip a default-format length-prefixed collection of fixed-width
    /// elements during schema preflight. Width is the wire width, excluding padding.
    #[inline]
    pub fn check_collection(
        src: &mut &[u8],
        width: usize,
        ctx: &mut DecodeCtx<'_>,
    ) -> Result<(), ActorError> {
        let mut rest = *src;
        let count = usize::try_from(super::wire_buf::get_u64_le(&mut rest)?)
            .map_err(|_| ActorError::new(ErrorCode::CollectionTooLarge))?;
        ctx.check_collection_len(count, rest.len(), width)?;
        let bytes = count
            .checked_mul(width)
            .ok_or_else(|| ActorError::new(ErrorCode::CollectionTooLarge))?;
        super::wire_buf::take_slice(&mut rest, bytes)?;
        *src = rest;
        Ok(())
    }

    /// Append one body directly into `dst`'s uninitialized spare capacity (using
    /// `wincode`'s trusted slice writer) and commit `dst.len()` only on success.
    ///
    /// When `T::MAY_DETACH_TAIL` is `true` and the active frame supports
    /// segmented delivery, a qualifying trailing [`Bytes`] payload (`>= 16 KiB`)
    /// is detached without copying it into `dst`.
    #[inline]
    pub fn encode<T: WincodePayload>(
        value: &T,
        dst: &mut BytesMut,
        ctx: &mut EncodeCtx<'_>,
    ) -> Result<(), ActorError> {
        ctx.check_fixed_depth(T::DEPTH)?;
        value.check_encode(ctx)?;
        if T::MAY_DETACH_TAIL && ctx.can_detach_tail() && value.encode_detached_prefix(dst, ctx)? {
            return Ok(());
        }
        let size = if let Some(planned) = ctx.take_planned_wincode_size() {
            planned
        } else {
            let size = wincode::serialized_size(value).map_err(codec_error)?;
            usize::try_from(size).map_err(|_| ActorError::new(ErrorCode::FrameTooLarge))?
        };
        ctx.check_and_reserve(dst, size)?;
        match super::wire_buf::write_wincode_exact(dst, size, value) {
            Ok(true) => Ok(()),
            Ok(false) => Err(ActorError::new(ErrorCode::SerializationFailed)),
            Err(error) => Err(codec_error(error)),
        }
    }

    /// Consume exactly one complete body. On failure the input cursor stays put.
    #[inline]
    pub fn decode<T: WincodePayload>(
        src: &mut &[u8],
        ctx: &mut DecodeCtx<'_>,
    ) -> Result<T, ActorError> {
        if src.len() > ctx.max_frame_bytes() {
            return Err(ActorError::new(ErrorCode::FrameTooLarge));
        }
        ctx.check_fixed_depth(T::DEPTH)?;
        T::check_decode(src, ctx)?;
        let view = wincode::deserialize_exact::<T::View<'_>>(src).map_err(codec_error)?;
        let value = T::from_view(view, ctx);
        *src = &[];
        Ok(value)
    }
}

#[cold]
fn codec_error(error: impl std::fmt::Display) -> ActorError {
    ActorError::with_message(ErrorCode::SerializationFailed, error.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{ActorSystem, ActorSystemConfig};

    fn test_system(max_frame_size: usize) -> ActorSystem {
        ActorSystem::new(ActorSystemConfig {
            worker_threads: Some(1),
            max_frame_size,
            ..Default::default()
        })
        .unwrap()
    }

    #[test]
    fn top_level_bytes_plan_and_detached_tail_match_contiguous_wire_bytes() {
        let sys = test_system(2 * 1024 * 1024);

        // Below 8 KiB: contiguous hint only, no align target, no detach.
        let small = Bytes::from(vec![0xAA; 1024]);
        let small_plan = WincodeCodec::encode_plan(&small);
        assert_eq!(small_plan.contiguous_hint, Some(8 + 1024));
        assert_eq!(small_plan.align_target, None);

        // 8 KiB..16 KiB: contiguous hint + 32B relative alignment at body offset 8.
        let mid = Bytes::from(vec![0xBB; 12 * 1024]);
        let mid_plan = WincodeCodec::encode_plan(&mid);
        assert_eq!(mid_plan.contiguous_hint, Some(8 + 12 * 1024));
        if cfg!(target_endian = "little") {
            assert_eq!(
                mid_plan.align_target,
                Some((8, (mid.as_ptr().addr() & 31) as u8))
            );
        }

        // >= 16 KiB: detaches tail so contiguous_hint is only the 8-byte length prefix.
        let large = Bytes::from(vec![0xCC; 32 * 1024]);
        let large_plan = WincodeCodec::encode_plan(&large);
        assert_eq!(large_plan.contiguous_hint, Some(8));
        assert_eq!(large_plan.align_target, None);

        let mut dst = BytesMut::from(&b"hdr"[..]);
        let mut tail_slot = None;
        let mut parent = EncodeCtx::new(&sys);
        let mut ctx = parent.for_frame(0, Some(&mut tail_slot));
        WincodeCodec::encode(&large, &mut dst, &mut ctx).unwrap();
        assert_eq!(&dst[..3], b"hdr");
        assert_eq!(dst.len(), 3 + 8);
        let (tail, prefix_end) = tail_slot.expect("expected detached Bytes tail");
        assert_eq!(prefix_end, 3 + 8);
        assert_eq!(tail.as_ptr(), large.as_ptr());

        let mut reassembled = Vec::with_capacity(8 + large.len());
        reassembled.extend_from_slice(&dst[3..]);
        reassembled.extend_from_slice(&tail);
        assert_eq!(reassembled, wincode::serialize(&large).unwrap());

        // Small Bytes inside segmented frame falls back to contiguous without double-charging.
        let mut small_dst = BytesMut::new();
        let mut small_tail = None;
        let mut small_ctx = parent.for_frame(0, Some(&mut small_tail));
        WincodeCodec::encode(&small, &mut small_dst, &mut small_ctx).unwrap();
        assert!(small_tail.is_none());
        assert_eq!(&small_dst[..], wincode::serialize(&small).unwrap());

        sys.shutdown_blocking().unwrap();
    }

    #[test]
    fn detached_tail_enforces_frame_budget_before_mutating_dst() {
        let sys = test_system(1024);
        let large = Bytes::from(vec![0xDD; 32 * 1024]);
        let mut dst = BytesMut::from(&b"prefix"[..]);
        let cap_before = dst.capacity();
        let mut tail_slot = None;
        let mut parent = EncodeCtx::new(&sys);
        let mut ctx = parent.for_frame(0, Some(&mut tail_slot));
        let err = WincodeCodec::encode(&large, &mut dst, &mut ctx).unwrap_err();
        assert_eq!(err.code, ErrorCode::FrameTooLarge);
        assert!(tail_slot.is_none());
        assert_eq!(&dst[..], b"prefix");
        assert_eq!(dst.capacity(), cap_before);
        sys.shutdown_blocking().unwrap();
    }

    #[test]
    fn vec_encode_plan_applies_8kib_alignment_threshold() {
        let v4k: Vec<u32> = vec![1; 1024];
        let p4k = WincodeCodec::encode_plan(&v4k);
        assert_eq!(p4k.contiguous_hint, Some(8 + 4096));
        assert_eq!(p4k.align_target, None);

        let v8k: Vec<u32> = vec![2; 2048];
        let p8k = WincodeCodec::encode_plan(&v8k);
        assert_eq!(p8k.contiguous_hint, Some(8 + 8192));
        if cfg!(target_endian = "little") {
            assert_eq!(
                p8k.align_target,
                Some((8, (v8k.as_ptr().addr() & 31) as u8))
            );
        }
    }

    #[test]
    fn c1_planned_wincode_size_is_forwarded_and_consumed_once() {
        let sys = test_system(256 * 1024);
        let value: String = "planned-wincode-size-payload-".repeat(64);

        let plan = WincodeCodec::encode_plan(&value);
        let expected_size = wincode::serialized_size(&value).unwrap() as usize;
        assert_eq!(plan.exact_wincode_size, Some(expected_size));
        assert_eq!(plan.contiguous_hint, Some(expected_size));

        // 1. Passing the planned exact size through `for_frame` succeeds and
        //    consumes the one-shot planned size (proving `encode` reads it
        //    instead of silently ignoring it).
        let mut dst = BytesMut::with_capacity(expected_size);
        let mut parent = EncodeCtx::new(&sys).with_planned_wincode_size(plan.exact_wincode_size);
        let mut frame_ctx = parent.for_frame(0, None);
        WincodeCodec::encode(&value, &mut dst, &mut frame_ctx).unwrap();
        assert_eq!(frame_ctx.take_planned_wincode_size(), None);
        assert_eq!(&dst[..], wincode::serialize(&value).unwrap());

        // 2. Deliberately under-sizing `planned_wincode_size` MUST cause
        //    `WincodeCodec::encode` to fail with `SerializationFailed` (proving
        //    it bypassed a redundant `wincode::serialized_size` pass).
        let mut short_dst = BytesMut::with_capacity(expected_size);
        let mut bad_parent =
            EncodeCtx::new(&sys).with_planned_wincode_size(Some(expected_size - 1));
        let mut bad_frame_ctx = bad_parent.for_frame(0, None);
        let err = WincodeCodec::encode(&value, &mut short_dst, &mut bad_frame_ctx).unwrap_err();
        assert_eq!(err.code, ErrorCode::SerializationFailed);
        assert!(short_dst.is_empty());

        // 3. Subsequent encode on the consumed `frame_ctx` falls back to
        //    computing `serialized_size` fresh.
        let mut dst2 = BytesMut::with_capacity(expected_size);
        WincodeCodec::encode(&value, &mut dst2, &mut frame_ctx).unwrap();
        assert_eq!(&dst2[..], &dst[..]);

        sys.shutdown_blocking().unwrap();
    }

    #[test]
    fn c2_encode_detached_tail_supports_zero_size_prefix_and_enforces_exact_write() {
        let sys = test_system(1024 * 1024);
        let large = Bytes::from(vec![0x5A; 32 * 1024]);

        // Legitimate zero-size prefix `&()` invokes `write_wincode_exact` and detaches cleanly.
        let mut dst = BytesMut::from(&b"hdr"[..]);
        let mut tail_slot = None;
        let mut parent = EncodeCtx::new(&sys);
        let mut ctx = parent.for_frame(0, Some(&mut tail_slot));
        assert!(WincodeCodec::encode_detached_tail(&(), &large, &mut dst, &mut ctx).unwrap());
        assert_eq!(&dst[..3], b"hdr");
        assert_eq!(dst.len(), 3 + 8);
        assert_eq!(tail_slot.expect("detached tail").0.as_ptr(), large.as_ptr());

        // `write_wincode_exact` with size == 0 rejects any non-zero writer output without mutating `dst`.
        let mut bad_dst = BytesMut::from(&b"hdr"[..]);
        let res = crate::codec::wire_buf::write_wincode_exact(&mut bad_dst, 0, &42u8);
        assert!(res.is_err());
        assert_eq!(&bad_dst[..], b"hdr");

        sys.shutdown_blocking().unwrap();
    }
}
