//! First-class handwritten binary [`WireEncode`] and [`WireDecode`] traits and
//! core standard / RAF type implementations.
//!
//! Writes directly into `&mut BytesMut` via [`crate::codec::wire_buf`] with zero
//! Serde Visitor overhead, zero thread-local lookups, and strict untrusted-input
//! enforcement via [`EncodeCtx`] / [`DecodeCtx`].

use std::collections::{BTreeMap, HashMap};
use std::hash::{BuildHasher, Hash};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;

use bytes::{Bytes, BytesMut};

use crate::actor::{ActorRef, Down, Exit, NodeDown};
use crate::codec::{
    ALIGN_BULK_MIN_BYTES, DecodeCtx, EncodeCtx, UNICAST_SEGMENTED_BYTES_THRESHOLD, WireEncodePlan,
    wire_buf,
};
use crate::error::{ActorError, ErrorCode, ExitReason, PanicError, RequestError, SendError};
use crate::id::{
    ActorAddr, ActorId, ApplicationId, CodecId, ExportGeneration, InstanceNonce, MonitorId, NodeId,
    ProtocolId, ProtocolVersion, VariantId,
};
use crate::protocol::Protocol;
use crate::remote::{AdvertisedEndpoint, TransportKind};
use crate::request::MessageId;

/// Maximum initial heap pre-allocation bytes for a fallible decoded collection
/// (`Vec<T>`, `HashMap<K, V>`) before element decoding proves input validity.
///
/// Caps pre-allocation amplification for large or over-aligned Rust types
/// (`size_of::<T>() >> MIN_WIRE_BYTES`) while still growing normally as valid
/// elements are decoded.
const MAX_FALLIBLE_PREALLOC_BYTES: usize = 64 * 1024;

#[inline]
fn bounded_prealloc_cap<T>(len: usize) -> usize {
    let elem_mem = std::mem::size_of::<T>().max(1);
    len.min(MAX_FALLIBLE_PREALLOC_BYTES / elem_mem)
}

/// Use the same estimate for outer reservations and the actual slice write.
/// Include the tail of large variable-width collections without a second full walk.
#[inline]
fn slice_size_hint<T: WireEncode>(slice: &[T]) -> usize {
    if let Some(fixed) = T::FIXED_WIRE_SIZE {
        return slice.len().saturating_mul(fixed);
    }
    if slice.len() <= 64 {
        return slice.iter().fold(0usize, |total, item| {
            total.saturating_add(item.wire_size_hint())
        });
    }
    const SAMPLES: usize = 32;
    let mut sum = 0usize;
    // Compute floor(i * span / intervals) without overflowing usize or
    // paying for a wide division for every sampled element.
    let span = slice.len() - 1;
    let intervals = SAMPLES - 1;
    let step = span / intervals;
    let remainder = span % intervals;
    for i in 0..SAMPLES {
        let index = i * step + i * remainder / intervals;
        sum = sum.saturating_add(slice[index].wire_size_hint());
    }
    sum.saturating_mul(slice.len()).div_ceil(SAMPLES)
}

/// First-class handwritten binary encoder writing directly into a connection
/// frame [`BytesMut`] without intermediate allocation or Serde overhead.
pub trait WireEncode: Send + 'static {
    /// Lower bound on wire bytes emitted by a single value of `Self`
    /// (mirrors [`WireDecode::MIN_WIRE_BYTES`] without colliding on inherent-style
    /// `T::MIN_WIRE_BYTES` lookups, so generic `WireEncode` impls never need a
    /// `WireDecode` bound).
    #[doc(hidden)]
    const ENCODE_MIN_WIRE_BYTES: usize = 1;

    /// Exact constant wire byte length when every value of `Self` encodes to
    /// the same fixed number of bytes via [`Self::wire_encode_fixed`].
    #[doc(hidden)]
    const FIXED_WIRE_SIZE: Option<usize> = None;

    /// Static nesting depth contributed by encoding a fixed-layout value of
    /// `Self` (mirrors [`WireDecode::FIXED_WIRE_DEPTH`]).
    #[doc(hidden)]
    const ENCODE_FIXED_WIRE_DEPTH: u8 = 0;

    /// Exact static nesting depth reached by encoding ANY value of `Self`
    /// without mutating `ctx.depth`. `None` for recursive types or containers
    /// whose depth depends on runtime length/discriminant.
    #[doc(hidden)]
    const EXACT_ENCODE_DEPTH: Option<u8> = if Self::FIXED_WIRE_SIZE.is_some() {
        Some(Self::ENCODE_FIXED_WIRE_DEPTH)
    } else {
        None
    };

    /// Exact number of zero-byte structural iterations performed when encoding
    /// a `FIXED_WIRE_SIZE == Some(0)` value (mirrors [`WireDecode::ZST_WORK_UNITS`]).
    #[doc(hidden)]
    const ENCODE_ZST_WORK_UNITS: usize = 0;

    /// `true` for fixed-width numeric primitives encoded via single-`memcpy`
    /// little-endian bulk transfer (`u8..=f64`).
    #[doc(hidden)]
    const IS_BULK_LE_PRIMITIVE: bool = false;

    /// `true` when this type may end with a trailing [`Bytes`] field eligible
    /// for zero-copy segmented unicast framing (`>= 16 KiB`).
    ///
    /// Compile-time constant so types without trailing `Bytes` pay zero
    /// runtime instructions on the segmented check.
    #[doc(hidden)]
    const MAY_DETACH_TAIL: bool = false;

    /// `true` when this type may contain a fixed-offset bulk little-endian
    /// primitive slice eligible for `8 KiB..=16 KiB` relative frame alignment.
    #[doc(hidden)]
    const MAY_HAVE_BULK_ALIGN: bool = false;

    /// Conservative encoded byte-size hint allowing single upfront `dst.reserve`
    /// without intermediate reallocations.
    #[inline]
    fn wire_size_hint(&self) -> usize {
        Self::FIXED_WIRE_SIZE.unwrap_or(0)
    }

    /// Returns the byte length of any trailing [`Bytes`] field that will be
    /// detached into `OutboundFrame::Segmented` when segmented encoding is active.
    #[doc(hidden)]
    #[inline]
    fn wire_detached_tail_len(&self) -> usize {
        0
    }

    /// Returns `(body_offset, src_ptr_mod_32)` when this value contains a bulk
    /// little-endian slice in the `8 KiB..=16 KiB` relative-alignment window.
    #[doc(hidden)]
    #[inline]
    fn wire_bulk_align_hint(&self) -> Option<(usize, u8)> {
        None
    }

    /// Computes the outbound frame pre-sizing and alignment plan for `self`.
    #[doc(hidden)]
    #[inline]
    fn wire_encode_plan(&self) -> WireEncodePlan {
        let detached = if Self::MAY_DETACH_TAIL {
            self.wire_detached_tail_len()
        } else {
            0
        };
        let contiguous_hint = self.wire_size_hint().saturating_sub(detached);
        let align_target = if Self::MAY_HAVE_BULK_ALIGN && detached == 0 {
            self.wire_bulk_align_hint()
        } else {
            None
        };
        WireEncodePlan {
            contiguous_hint: Some(contiguous_hint),
            align_target,
        }
    }

    /// Appends the compact binary encoding of `self` to `dst`.
    fn wire_encode(&self, dst: &mut BytesMut, ctx: &mut EncodeCtx<'_>) -> Result<(), ActorError>;

    /// Tail-position encoder invoked for the final field of a frame payload.
    ///
    /// Identical to [`Self::wire_encode`] unless `Self::MAY_DETACH_TAIL` is
    /// `true` and `ctx.can_detach_tail()` is enabled by a segmented frame builder.
    #[doc(hidden)]
    #[inline]
    fn wire_encode_tail(
        &self,
        dst: &mut BytesMut,
        ctx: &mut EncodeCtx<'_>,
    ) -> Result<(), ActorError> {
        self.wire_encode(dst, ctx)
    }

    /// Fast-path direct encoder into a pre-reserved [`wire_buf::FixedBufWriter`].
    ///
    /// Only invoked when [`Self::FIXED_WIRE_SIZE`] is `Some(N)`, and MUST write
    /// exact `N` bytes.
    #[doc(hidden)]
    #[inline]
    fn wire_encode_fixed(&self, _w: &mut wire_buf::FixedBufWriter<'_>) {
        unreachable!("wire_encode_fixed called on type with FIXED_WIRE_SIZE == None");
    }

    /// Write fixed-width array elements into an existing cursor without a length prefix.
    #[doc(hidden)]
    #[inline]
    fn wire_encode_fixed_slice(slice: &[Self], w: &mut wire_buf::FixedBufWriter<'_>)
    where
        Self: Sized,
    {
        for item in slice {
            item.wire_encode_fixed(w);
        }
    }

    /// Bulk slice encoding hook specialized by primitive types for single-`memcpy`
    /// encoding on little-endian targets and by fixed-layout structs for
    /// single-reserve direct cursor writes (zero `unsafe` in callers).
    #[doc(hidden)]
    #[inline]
    fn wire_encode_slice(
        slice: &[Self],
        dst: &mut BytesMut,
        ctx: &mut EncodeCtx<'_>,
    ) -> Result<(), ActorError>
    where
        Self: Sized,
    {
        if let Some(elem_size) = Self::FIXED_WIRE_SIZE {
            if slice.is_empty() {
                return Ok(());
            }
            ctx.check_fixed_depth(Self::ENCODE_FIXED_WIRE_DEPTH)?;
            if elem_size == 0 {
                let per_elem = Self::ENCODE_ZST_WORK_UNITS.max(1);
                ctx.consume_zst_budget(slice.len().saturating_mul(per_elem))?;
                return Ok(());
            }
            let total_bytes = slice.len().checked_mul(elem_size).ok_or_else(|| {
                ActorError::with_message(
                    ErrorCode::FrameTooLarge,
                    "fixed slice wire length overflow",
                )
            })?;
            ctx.check_additional_budget(dst, total_bytes)?;
            wire_buf::write_fixed_slice(dst, slice, elem_size, |item, w| {
                item.wire_encode_fixed(w);
            });
            return Ok(());
        }
        ctx.reserve_unplanned(dst, || slice_size_hint(slice));
        for item in slice {
            let before_len = dst.len();
            let before_zst = ctx.remaining_zst_elements();
            item.wire_encode(dst, ctx)?;
            if dst.len() == before_len && ctx.remaining_zst_elements() == before_zst {
                ctx.consume_zst_budget(1)?;
            }
            ctx.check_frame_budget(dst)?;
        }
        Ok(())
    }

    /// Encodes a 4-byte length prefix followed by `slice` in a single budget
    /// check, single `reserve`, and single `set_len` when `Self` has a fixed
    /// wire representation. Caller must have verified nesting depth and
    /// `ctx.consume_collection_elements(slice.len())`.
    #[doc(hidden)]
    #[inline]
    fn wire_encode_len_and_slice(
        slice: &[Self],
        dst: &mut BytesMut,
        ctx: &mut EncodeCtx<'_>,
    ) -> Result<(), ActorError>
    where
        Self: Sized,
    {
        if let Some(elem_size) = Self::FIXED_WIRE_SIZE {
            const { assert!(crate::constants::MAX_COLLECTION_LEN <= u32::MAX as usize) }
            if elem_size == 0 {
                ctx.check_additional_budget(dst, 4)?;
                wire_buf::put_u32_le(dst, slice.len() as u32);
                if !slice.is_empty() {
                    let per_elem = Self::ENCODE_ZST_WORK_UNITS.max(1);
                    ctx.consume_zst_budget(slice.len().saturating_mul(per_elem))?;
                }
                return Ok(());
            }
            let payload_bytes = slice.len().checked_mul(elem_size).ok_or_else(|| {
                ActorError::with_message(
                    ErrorCode::FrameTooLarge,
                    "fixed slice wire length overflow",
                )
            })?;
            let total_bytes = 4usize.checked_add(payload_bytes).ok_or_else(|| {
                ActorError::with_message(
                    ErrorCode::FrameTooLarge,
                    "fixed slice wire length overflow",
                )
            })?;
            ctx.check_additional_budget(dst, total_bytes)?;
            wire_buf::write_fixed_len_and_slice(dst, slice, elem_size, |item, w| {
                item.wire_encode_fixed(w);
            });
            return Ok(());
        }
        ctx.check_additional_budget(dst, 4)?;
        const { assert!(crate::constants::MAX_COLLECTION_LEN <= u32::MAX as usize) }
        wire_buf::put_u32_le(dst, slice.len() as u32);
        Self::wire_encode_slice(slice, dst, ctx)
    }
}

/// First-class handwritten binary decoder reading zero-copy from a frame byte
/// slice under [`DecodeCtx`] security bounds (depth <= 32, collection <= 1M,
/// remaining-bytes budget).
pub trait WireDecode: Sized + Send + 'static {
    /// Lower bound on wire bytes consumed by a single value of `Self`
    /// (used to reject forged collection lengths before allocating).
    #[doc(hidden)]
    const MIN_WIRE_BYTES: usize = 1;

    /// Exact constant wire byte length when every value of `Self` consumes the
    /// same fixed number of bytes via [`Self::wire_decode_fixed`].
    #[doc(hidden)]
    const FIXED_WIRE_SIZE: Option<usize> = None;

    /// Size for direct, single-field protocol decoding. Specialized decoders
    /// can opt out without giving up their fixed width inside other values.
    #[doc(hidden)]
    const DIRECT_VARIANT_SIZE: Option<usize> = Self::FIXED_WIRE_SIZE;

    /// Static nesting depth contributed by decoding a fixed-layout value of
    /// `Self` (used for single upfront `MAX_NESTING_DEPTH` validation).
    #[doc(hidden)]
    const FIXED_WIRE_DEPTH: u8 = 0;

    /// Exact static nesting depth reached by decoding ANY value of `Self`
    /// without mutating `ctx.depth`. `None` for recursive types or containers
    /// whose depth depends on runtime length/discriminant.
    #[doc(hidden)]
    const EXACT_DECODE_DEPTH: Option<u8> = if Self::FIXED_WIRE_SIZE.is_some() {
        Some(Self::FIXED_WIRE_DEPTH)
    } else {
        None
    };

    /// Exact number of zero-byte structural iterations performed when decoding
    /// a `FIXED_WIRE_SIZE == Some(0)` value (e.g. `1` for `()`, `N * T` for
    /// `[T; N]`), or `0` for any type consuming `>= 1` wire byte (`R2-BUG-08`).
    #[doc(hidden)]
    const ZST_WORK_UNITS: usize = 0;

    /// Decodes a value of `Self` from the front of `src` and advances `src`.
    fn wire_decode(src: &mut &[u8], ctx: &mut DecodeCtx<'_>) -> Result<Self, ActorError>;

    /// Fast-path decoder from a pre-bounds-checked [`wire_buf::FixedBufReader`]
    /// holding exact `Self::FIXED_WIRE_SIZE.unwrap()` bytes.
    #[doc(hidden)]
    #[inline]
    fn wire_decode_fixed(_r: &mut wire_buf::FixedBufReader<'_>) -> Result<Self, ActorError> {
        unreachable!("wire_decode_fixed called on type with FIXED_WIRE_SIZE == None");
    }

    /// Bulk `Vec<Self>` decoding hook specialized by primitive types for
    /// single-allocation / single-`memcpy` decoding on little-endian targets
    /// and by fixed-layout structs for single-bounds-check chunk decoding.
    #[doc(hidden)]
    #[inline]
    fn wire_decode_vec(
        len: usize,
        src: &mut &[u8],
        ctx: &mut DecodeCtx<'_>,
    ) -> Result<Vec<Self>, ActorError> {
        if let Some(elem_size) = Self::FIXED_WIRE_SIZE {
            ctx.check_collection_len(len, src.len(), elem_size)?;
            if len == 0 {
                return Ok(Vec::new());
            }
            ctx.check_fixed_depth(Self::FIXED_WIRE_DEPTH)?;
            if elem_size == 0 {
                let extra_units = Self::ZST_WORK_UNITS.saturating_sub(1);
                if extra_units > 0 {
                    ctx.consume_zst_budget(len.saturating_mul(extra_units))?;
                }
                let mut out = Vec::with_capacity(bounded_prealloc_cap::<Self>(len));
                for _ in 0..len {
                    let mut reader = wire_buf::FixedBufReader::from_slice(&[]);
                    out.push(Self::wire_decode_fixed(&mut reader)?);
                }
                return Ok(out);
            }
            let total_bytes = len.checked_mul(elem_size).ok_or_else(|| {
                ActorError::with_message(
                    ErrorCode::CollectionTooLarge,
                    "bulk fixed decode byte length overflow",
                )
            })?;
            let raw = wire_buf::take_slice(src, total_bytes)?;
            // `take_slice` already verified `len * elem_size <= src.len()`.
            // Allocate in one shot whenever `size_of::<Self>() <= elem_size` (`GLM-PERF-07`),
            // and bound upfront preallocation when `size_of::<Self>() > elem_size` so
            // over-aligned fallible types (e.g. `#[repr(align(4096))] struct Flag(bool)`)
            // cannot amplify a 1 MiB forged frame into multi-GiB OOM before failing on elem 0.
            let init_cap = if std::mem::size_of::<Self>() <= elem_size {
                len
            } else {
                let byte_cap = total_bytes
                    .saturating_mul(2)
                    .max(MAX_FALLIBLE_PREALLOC_BYTES);
                len.min((byte_cap / std::mem::size_of::<Self>().max(1)).max(1))
            };
            if init_cap == len {
                return wire_buf::read_fixed_vec(raw, len, elem_size, Self::wire_decode_fixed);
            }
            let mut out = Vec::with_capacity(init_cap);
            for chunk in raw.chunks_exact(elem_size) {
                let mut reader = wire_buf::FixedBufReader::from_slice(chunk);
                out.push(Self::wire_decode_fixed(&mut reader)?);
            }
            return Ok(out);
        }
        if Self::MIN_WIRE_BYTES == 0 {
            ctx.consume_collection_elements(len)?;
            let mut out = Vec::with_capacity(bounded_prealloc_cap::<Self>(len));
            for _ in 0..len {
                let before_bytes = src.len();
                let before_zst = ctx.remaining_zst_elements();
                let item = Self::wire_decode(src, ctx)?;
                if src.len() == before_bytes && ctx.remaining_zst_elements() == before_zst {
                    ctx.consume_zst_budget(1)?;
                }
                out.push(item);
            }
            return Ok(out);
        }
        ctx.check_collection_len(len, src.len(), Self::MIN_WIRE_BYTES)?;
        let mut out = Vec::with_capacity(bounded_prealloc_cap::<Self>(len));
        for _ in 0..len {
            out.push(Self::wire_decode(src, ctx)?);
        }
        Ok(out)
    }

    /// Bulk fixed-size `[Self; N]` array decoding hook specialized by
    /// little-endian numeric primitives for single-`memcpy` array decoding.
    #[doc(hidden)]
    #[inline]
    fn wire_decode_fixed_array<const N: usize>(
        src: &mut &[u8],
        fixed_bytes: usize,
    ) -> Result<[Self; N], ActorError> {
        let mut reader = wire_buf::FixedBufReader::take(src, fixed_bytes)?;
        wire_buf::try_build_array(|_| Self::wire_decode_fixed(&mut reader))
    }
}

// ── Primitives ───────────────────────────────────────────────────────────────

impl WireEncode for () {
    const ENCODE_MIN_WIRE_BYTES: usize = 0;
    const FIXED_WIRE_SIZE: Option<usize> = Some(0);
    const ENCODE_FIXED_WIRE_DEPTH: u8 = 0;
    const ENCODE_ZST_WORK_UNITS: usize = 1;

    #[inline]
    fn wire_size_hint(&self) -> usize {
        0
    }

    #[inline]
    fn wire_encode(&self, _dst: &mut BytesMut, ctx: &mut EncodeCtx<'_>) -> Result<(), ActorError> {
        ctx.consume_zst_budget(1)
    }

    #[inline(always)]
    fn wire_encode_fixed(&self, _w: &mut wire_buf::FixedBufWriter<'_>) {}
}

impl WireDecode for () {
    const MIN_WIRE_BYTES: usize = 0;
    const FIXED_WIRE_SIZE: Option<usize> = Some(0);
    const FIXED_WIRE_DEPTH: u8 = 0;
    const ZST_WORK_UNITS: usize = 1;

    #[inline]
    fn wire_decode(_src: &mut &[u8], ctx: &mut DecodeCtx<'_>) -> Result<Self, ActorError> {
        ctx.consume_zst_budget(1)?;
        Ok(())
    }

    #[inline(always)]
    fn wire_decode_fixed(_r: &mut wire_buf::FixedBufReader<'_>) -> Result<Self, ActorError> {
        Ok(())
    }
}

impl<T: Send + 'static> WireEncode for std::marker::PhantomData<T> {
    const ENCODE_MIN_WIRE_BYTES: usize = 0;
    const FIXED_WIRE_SIZE: Option<usize> = Some(0);
    const ENCODE_FIXED_WIRE_DEPTH: u8 = 0;
    const ENCODE_ZST_WORK_UNITS: usize = 1;

    #[inline]
    fn wire_size_hint(&self) -> usize {
        0
    }

    #[inline]
    fn wire_encode(&self, _dst: &mut BytesMut, ctx: &mut EncodeCtx<'_>) -> Result<(), ActorError> {
        ctx.consume_zst_budget(1)
    }

    #[inline(always)]
    fn wire_encode_fixed(&self, _w: &mut wire_buf::FixedBufWriter<'_>) {}
}

impl<T: Send + 'static> WireDecode for std::marker::PhantomData<T> {
    const MIN_WIRE_BYTES: usize = 0;
    const FIXED_WIRE_SIZE: Option<usize> = Some(0);
    const FIXED_WIRE_DEPTH: u8 = 0;
    const ZST_WORK_UNITS: usize = 1;

    #[inline]
    fn wire_decode(_src: &mut &[u8], ctx: &mut DecodeCtx<'_>) -> Result<Self, ActorError> {
        ctx.consume_zst_budget(1)?;
        Ok(Self)
    }

    #[inline(always)]
    fn wire_decode_fixed(_r: &mut wire_buf::FixedBufReader<'_>) -> Result<Self, ActorError> {
        Ok(Self)
    }
}

impl WireEncode for bool {
    const FIXED_WIRE_SIZE: Option<usize> = Some(1);

    #[inline]
    fn wire_size_hint(&self) -> usize {
        1
    }

    #[inline]
    fn wire_encode(&self, dst: &mut BytesMut, ctx: &mut EncodeCtx<'_>) -> Result<(), ActorError> {
        ctx.check_additional_budget(dst, 1)?;
        wire_buf::put_u8(dst, u8::from(*self));
        Ok(())
    }

    #[inline(always)]
    fn wire_encode_fixed(&self, w: &mut wire_buf::FixedBufWriter<'_>) {
        w.put_u8(u8::from(*self));
    }
}

impl WireDecode for bool {
    const MIN_WIRE_BYTES: usize = 1;
    const FIXED_WIRE_SIZE: Option<usize> = Some(1);
    const FIXED_WIRE_DEPTH: u8 = 0;

    #[inline]
    fn wire_decode(src: &mut &[u8], _ctx: &mut DecodeCtx<'_>) -> Result<Self, ActorError> {
        match wire_buf::get_u8(src)? {
            0 => Ok(false),
            1 => Ok(true),
            other => Err(ActorError::with_message(
                ErrorCode::SerializationFailed,
                format!("invalid boolean wire byte: {other}"),
            )),
        }
    }

    #[inline(always)]
    fn wire_decode_fixed(r: &mut wire_buf::FixedBufReader<'_>) -> Result<Self, ActorError> {
        match r.get_u8() {
            0 => Ok(false),
            1 => Ok(true),
            other => Err(ActorError::with_message(
                ErrorCode::SerializationFailed,
                format!("invalid boolean wire byte: {other}"),
            )),
        }
    }
}

macro_rules! impl_wire_numeric {
    ($($ty:ty => ($put:ident, $get:ident)),* $(,)?) => {
        $(
            impl WireEncode for $ty {
                const FIXED_WIRE_SIZE: Option<usize> = Some(std::mem::size_of::<$ty>());
                const IS_BULK_LE_PRIMITIVE: bool = true;

                #[inline]
                fn wire_size_hint(&self) -> usize {
                    std::mem::size_of::<$ty>()
                }

                #[inline]
                fn wire_encode(
                    &self,
                    dst: &mut BytesMut,
                    ctx: &mut EncodeCtx<'_>,
                ) -> Result<(), ActorError> {
                    ctx.check_additional_budget(dst, std::mem::size_of::<$ty>())?;
                    wire_buf::$put(dst, *self);
                    Ok(())
                }

                #[inline(always)]
                fn wire_encode_fixed(&self, w: &mut wire_buf::FixedBufWriter<'_>) {
                    w.$put(*self);
                }

                #[cfg(target_endian = "little")]
                #[inline]
                fn wire_encode_fixed_slice(slice: &[Self], w: &mut wire_buf::FixedBufWriter<'_>) {
                    w.put_native_slice(slice);
                }

                #[inline]
                fn wire_encode_slice(
                    slice: &[Self],
                    dst: &mut BytesMut,
                    ctx: &mut EncodeCtx<'_>,
                ) -> Result<(), ActorError> {
                    ctx.check_additional_budget(dst, std::mem::size_of_val(slice))?;
                    #[cfg(target_endian = "little")]
                    {
                        wire_buf::put_le_slice(dst, slice);
                        Ok(())
                    }
                    #[cfg(not(target_endian = "little"))]
                    {
                        wire_buf::write_fixed_slice(dst, slice, std::mem::size_of::<$ty>(), |item, w| {
                            w.$put(*item);
                        });
                        Ok(())
                    }
                }

                #[inline]
                fn wire_encode_len_and_slice(
                    slice: &[Self],
                    dst: &mut BytesMut,
                    ctx: &mut EncodeCtx<'_>,
                ) -> Result<(), ActorError> {
                    let total_bytes = 4usize.saturating_add(std::mem::size_of_val(slice));
                    ctx.check_additional_budget(dst, total_bytes)?;
                    #[cfg(target_endian = "little")]
                    {
                        wire_buf::put_le_len_and_slice(dst, slice);
                        Ok(())
                    }
                    #[cfg(not(target_endian = "little"))]
                    {
                        wire_buf::write_fixed_len_and_slice(
                            dst,
                            slice,
                            std::mem::size_of::<$ty>(),
                            |item, w| w.$put(*item),
                        );
                        Ok(())
                    }
                }
            }

            impl WireDecode for $ty {
                const MIN_WIRE_BYTES: usize = std::mem::size_of::<$ty>();
                const FIXED_WIRE_SIZE: Option<usize> = Some(std::mem::size_of::<$ty>());
                const FIXED_WIRE_DEPTH: u8 = 0;

                #[inline]
                fn wire_decode(
                    src: &mut &[u8],
                    _ctx: &mut DecodeCtx<'_>,
                ) -> Result<Self, ActorError> {
                    wire_buf::$get(src)
                }

                #[inline(always)]
                fn wire_decode_fixed(r: &mut wire_buf::FixedBufReader<'_>) -> Result<Self, ActorError> {
                    Ok(r.$get())
                }

                #[inline]
                fn wire_decode_vec(
                    len: usize,
                    src: &mut &[u8],
                    ctx: &mut DecodeCtx<'_>,
                ) -> Result<Vec<Self>, ActorError> {
                    ctx.check_collection_len(len, src.len(), std::mem::size_of::<$ty>())?;
                    #[cfg(target_endian = "little")]
                    {
                        wire_buf::get_le_vec(src, len)
                    }
                    #[cfg(not(target_endian = "little"))]
                    {
                        let mut out = Vec::with_capacity(len);
                        for _ in 0..len {
                            out.push(wire_buf::$get(src)?);
                        }
                        Ok(out)
                    }
                }

                #[inline]
                fn wire_decode_fixed_array<const N: usize>(
                    src: &mut &[u8],
                    fixed_bytes: usize,
                ) -> Result<[Self; N], ActorError> {
                    #[cfg(target_endian = "little")]
                    {
                        let _ = fixed_bytes;
                        wire_buf::get_le_array::<Self, N>(src)
                    }
                    #[cfg(not(target_endian = "little"))]
                    {
                        let mut reader = wire_buf::FixedBufReader::take(src, fixed_bytes)?;
                        wire_buf::try_build_array(|_| Self::wire_decode_fixed(&mut reader))
                    }
                }
            }
        )*
    };
}

impl_wire_numeric! {
    u8 => (put_u8, get_u8),
    u16 => (put_u16_le, get_u16_le),
    u32 => (put_u32_le, get_u32_le),
    u64 => (put_u64_le, get_u64_le),
    u128 => (put_u128_le, get_u128_le),
    i8 => (put_i8, get_i8),
    i16 => (put_i16_le, get_i16_le),
    i32 => (put_i32_le, get_i32_le),
    i64 => (put_i64_le, get_i64_le),
    i128 => (put_i128_le, get_i128_le),
    f32 => (put_f32_le, get_f32_le),
    f64 => (put_f64_le, get_f64_le),
}

// ── Strings, Byte Buffers & Collections ──────────────────────────────────────

fn encode_len(len: usize, dst: &mut BytesMut) -> Result<(), ActorError> {
    if len > crate::constants::MAX_COLLECTION_LEN {
        return Err(ActorError::with_message(
            ErrorCode::CollectionTooLarge,
            format!(
                "collection length {len} exceeds MAX_COLLECTION_LEN ({})",
                crate::constants::MAX_COLLECTION_LEN
            ),
        ));
    }
    let len_u32 = u32::try_from(len).map_err(|_| ActorError::new(ErrorCode::CollectionTooLarge))?;
    wire_buf::put_u32_le(dst, len_u32);
    Ok(())
}

// Reserve and commit a contiguous length prefix and payload together.
// The collection limit bounds both the u32 conversion and the addition.
#[inline]
fn encode_bytes(
    value: &[u8],
    dst: &mut BytesMut,
    ctx: &mut EncodeCtx<'_>,
) -> Result<(), ActorError> {
    const { assert!(crate::constants::MAX_COLLECTION_LEN <= u32::MAX as usize - 4) }
    ctx.consume_collection_elements(value.len())?;
    let len = 4 + value.len();
    ctx.check_additional_budget(dst, len)?;
    wire_buf::write_fixed_with(dst, len, |writer| {
        writer.put_u32_le(value.len() as u32);
        writer.put_bytes(value);
    });
    Ok(())
}

impl WireEncode for String {
    const EXACT_ENCODE_DEPTH: Option<u8> = Some(0);

    #[inline]
    fn wire_size_hint(&self) -> usize {
        4 + self.len()
    }

    #[inline]
    fn wire_encode(&self, dst: &mut BytesMut, ctx: &mut EncodeCtx<'_>) -> Result<(), ActorError> {
        encode_bytes(self.as_bytes(), dst, ctx)
    }
}

#[cold]
#[inline(never)]
fn invalid_utf8_string_error(err: std::str::Utf8Error) -> ActorError {
    ActorError::with_message(
        ErrorCode::SerializationFailed,
        format!("invalid UTF-8 string in wire payload: {err}"),
    )
}

#[cold]
#[inline(never)]
fn invalid_utf8_arc_str_error(err: std::str::Utf8Error) -> ActorError {
    ActorError::with_message(
        ErrorCode::SerializationFailed,
        format!("invalid UTF-8 Arc<str> in wire payload: {err}"),
    )
}

impl WireDecode for String {
    const MIN_WIRE_BYTES: usize = 4;
    const EXACT_DECODE_DEPTH: Option<u8> = Some(0);

    #[inline]
    fn wire_decode(src: &mut &[u8], ctx: &mut DecodeCtx<'_>) -> Result<Self, ActorError> {
        let len = wire_buf::get_u32_le(src)? as usize;
        ctx.check_collection_len(len, src.len(), 1)?;
        let raw = wire_buf::take_slice(src, len)?;
        wire_buf::validate_utf8(raw)
            .map(str::to_owned)
            .map_err(invalid_utf8_string_error)
    }
}

impl WireEncode for Arc<str> {
    const EXACT_ENCODE_DEPTH: Option<u8> = Some(0);

    #[inline]
    fn wire_size_hint(&self) -> usize {
        4 + self.len()
    }

    #[inline]
    fn wire_encode(&self, dst: &mut BytesMut, ctx: &mut EncodeCtx<'_>) -> Result<(), ActorError> {
        encode_bytes(self.as_bytes(), dst, ctx)
    }
}

impl WireDecode for Arc<str> {
    const MIN_WIRE_BYTES: usize = 4;
    const EXACT_DECODE_DEPTH: Option<u8> = Some(0);

    #[inline]
    fn wire_decode(src: &mut &[u8], ctx: &mut DecodeCtx<'_>) -> Result<Self, ActorError> {
        let len = wire_buf::get_u32_le(src)? as usize;
        ctx.check_collection_len(len, src.len(), 1)?;
        let raw = wire_buf::take_slice(src, len)?;
        wire_buf::validate_utf8(raw)
            .map(Arc::<str>::from)
            .map_err(invalid_utf8_arc_str_error)
    }
}

impl WireEncode for Bytes {
    const EXACT_ENCODE_DEPTH: Option<u8> = Some(0);
    const MAY_DETACH_TAIL: bool = true;
    const MAY_HAVE_BULK_ALIGN: bool = true;

    #[inline]
    fn wire_size_hint(&self) -> usize {
        4 + self.len()
    }

    #[inline]
    fn wire_detached_tail_len(&self) -> usize {
        if self.len() >= UNICAST_SEGMENTED_BYTES_THRESHOLD {
            self.len()
        } else {
            0
        }
    }

    #[inline]
    fn wire_bulk_align_hint(&self) -> Option<(usize, u8)> {
        let byte_len = self.len();
        if (ALIGN_BULK_MIN_BYTES..UNICAST_SEGMENTED_BYTES_THRESHOLD).contains(&byte_len) {
            return Some((4, (self.as_ptr().addr() & 31) as u8));
        }
        None
    }

    #[inline]
    fn wire_encode(&self, dst: &mut BytesMut, ctx: &mut EncodeCtx<'_>) -> Result<(), ActorError> {
        encode_bytes(self.as_ref(), dst, ctx)
    }

    #[inline]
    fn wire_encode_tail(
        &self,
        dst: &mut BytesMut,
        ctx: &mut EncodeCtx<'_>,
    ) -> Result<(), ActorError> {
        if self.len() >= UNICAST_SEGMENTED_BYTES_THRESHOLD && ctx.can_detach_tail() {
            ctx.consume_collection_elements(self.len())?;
            ctx.check_additional_budget(dst, 4usize.saturating_add(self.len()))?;
            const { assert!(crate::constants::MAX_COLLECTION_LEN <= u32::MAX as usize) }
            wire_buf::put_u32_le(dst, self.len() as u32);
            return ctx.set_detached_tail(self.clone(), dst.len());
        }
        self.wire_encode(dst, ctx)
    }
}

impl WireDecode for Bytes {
    const MIN_WIRE_BYTES: usize = 4;
    const EXACT_DECODE_DEPTH: Option<u8> = Some(0);

    #[inline]
    fn wire_decode(src: &mut &[u8], ctx: &mut DecodeCtx<'_>) -> Result<Self, ActorError> {
        let len = wire_buf::get_u32_le(src)? as usize;
        ctx.check_collection_len(len, src.len(), 1)?;
        let raw = wire_buf::take_slice(src, len)?;
        Ok(ctx.slice_or_copy(raw))
    }
}

impl<T: WireEncode> WireEncode for Vec<T> {
    const EXACT_ENCODE_DEPTH: Option<u8> =
        if T::FIXED_WIRE_SIZE.is_some() && T::ENCODE_FIXED_WIRE_DEPTH == 0 {
            Some(1)
        } else {
            None
        };
    const MAY_HAVE_BULK_ALIGN: bool = cfg!(target_endian = "little") && T::IS_BULK_LE_PRIMITIVE;

    #[inline]
    fn wire_size_hint(&self) -> usize {
        4usize.saturating_add(slice_size_hint(self))
    }

    #[inline]
    fn wire_bulk_align_hint(&self) -> Option<(usize, u8)> {
        if Self::MAY_HAVE_BULK_ALIGN {
            let byte_len = std::mem::size_of_val(self.as_slice());
            if byte_len >= ALIGN_BULK_MIN_BYTES {
                return Some((4, (self.as_ptr().addr() & 31) as u8));
            }
        }
        None
    }

    #[inline]
    fn wire_encode(&self, dst: &mut BytesMut, ctx: &mut EncodeCtx<'_>) -> Result<(), ActorError> {
        if T::FIXED_WIRE_SIZE.is_some() {
            let req_depth = if T::ENCODE_FIXED_WIRE_DEPTH == 0 || self.is_empty() {
                1u8
            } else {
                wire_buf::inc_depth(T::ENCODE_FIXED_WIRE_DEPTH)
            };
            ctx.check_fixed_depth(req_depth)?;
            ctx.consume_collection_elements(self.len())?;
            return T::wire_encode_len_and_slice(self.as_slice(), dst, ctx);
        }
        ctx.enter_nested(|ctx| {
            ctx.consume_collection_elements(self.len())?;
            T::wire_encode_len_and_slice(self.as_slice(), dst, ctx)
        })
    }
}

impl<T: WireDecode> WireDecode for Vec<T> {
    const MIN_WIRE_BYTES: usize = 4;
    const EXACT_DECODE_DEPTH: Option<u8> =
        if T::FIXED_WIRE_SIZE.is_some() && T::FIXED_WIRE_DEPTH == 0 {
            Some(1)
        } else {
            None
        };

    #[inline]
    fn wire_decode(src: &mut &[u8], ctx: &mut DecodeCtx<'_>) -> Result<Self, ActorError> {
        if T::FIXED_WIRE_SIZE.is_some()
            && usize::from(ctx.depth()) + usize::from(wire_buf::inc_depth(T::FIXED_WIRE_DEPTH))
                <= crate::constants::MAX_NESTING_DEPTH
        {
            let len = wire_buf::get_u32_le(src)? as usize;
            return T::wire_decode_vec(len, src, ctx);
        }
        ctx.enter_nested(|ctx| {
            let len = wire_buf::get_u32_le(src)? as usize;
            T::wire_decode_vec(len, src, ctx)
        })
    }
}

#[inline]
fn map_size_hint<'a, K: WireEncode + 'a, V: WireEncode + 'a>(
    len: usize,
    iter: impl Iterator<Item = (&'a K, &'a V)>,
) -> usize {
    if let (Some(kf), Some(vf)) = (K::FIXED_WIRE_SIZE, V::FIXED_WIRE_SIZE) {
        return 4usize.saturating_add(len.saturating_mul(kf.saturating_add(vf)));
    }
    if len == 0 {
        return 4;
    }
    const SAMPLE_LIMIT: usize = 16;
    let mut sampled = 0usize;
    let mut sum = 0usize;
    for (k, v) in iter.take(SAMPLE_LIMIT) {
        sum = sum.saturating_add(k.wire_size_hint().saturating_add(v.wire_size_hint()));
        sampled += 1;
    }
    if sampled == 0 {
        return 4;
    }
    4usize.saturating_add(sum.saturating_mul(len).div_ceil(sampled))
}

impl<K: WireEncode, V: WireEncode, S: BuildHasher + Send + 'static> WireEncode
    for HashMap<K, V, S>
{
    #[inline]
    fn wire_size_hint(&self) -> usize {
        map_size_hint(self.len(), self.iter())
    }

    fn wire_encode(&self, dst: &mut BytesMut, ctx: &mut EncodeCtx<'_>) -> Result<(), ActorError> {
        if let (Some(kf), Some(vf)) = (K::FIXED_WIRE_SIZE, V::FIXED_WIRE_SIZE)
            && let Some(entry_bytes) = kf.checked_add(vf)
            && kf > 0
            && vf > 0
        {
            let elem_depth =
                wire_buf::max_depth(K::ENCODE_FIXED_WIRE_DEPTH, V::ENCODE_FIXED_WIRE_DEPTH);
            let req_depth = if elem_depth == 0 || self.is_empty() {
                1u8
            } else {
                wire_buf::inc_depth(elem_depth)
            };
            ctx.check_fixed_depth(req_depth)?;
            ctx.consume_collection_elements(self.len())?;
            const { assert!(crate::constants::MAX_COLLECTION_LEN <= u32::MAX as usize) }
            let total_bytes = self
                .len()
                .checked_mul(entry_bytes)
                .and_then(|n| n.checked_add(4))
                .ok_or_else(|| {
                    ActorError::with_message(
                        ErrorCode::FrameTooLarge,
                        "fixed map wire length overflow",
                    )
                })?;
            ctx.check_additional_budget(dst, total_bytes)?;
            wire_buf::write_fixed_with(dst, total_bytes, |w| {
                w.put_u32_le(self.len() as u32);
                for (k, v) in self {
                    k.wire_encode_fixed(w);
                    v.wire_encode_fixed(w);
                }
            });
            return Ok(());
        }
        ctx.enter_nested(|ctx| {
            ctx.consume_collection_elements(self.len())?;
            ctx.check_additional_budget(dst, 4)?;
            ctx.reserve_unplanned(dst, || self.wire_size_hint());
            encode_len(self.len(), dst)?;
            for (k, v) in self {
                let before_len = dst.len();
                let before_zst = ctx.remaining_zst_elements();
                k.wire_encode(dst, ctx)?;
                v.wire_encode(dst, ctx)?;
                if dst.len() == before_len && ctx.remaining_zst_elements() == before_zst {
                    ctx.consume_zst_budget(1)?;
                }
                ctx.check_frame_budget(dst)?;
            }
            ctx.check_frame_budget(dst)
        })
    }
}

impl<K: WireDecode + Eq + Hash, V: WireDecode, S: BuildHasher + Default + Send + 'static> WireDecode
    for HashMap<K, V, S>
{
    const MIN_WIRE_BYTES: usize = 4;

    fn wire_decode(src: &mut &[u8], ctx: &mut DecodeCtx<'_>) -> Result<Self, ActorError> {
        if let (Some(kf), Some(vf)) = (K::FIXED_WIRE_SIZE, V::FIXED_WIRE_SIZE)
            && let Some(entry_bytes) = kf.checked_add(vf)
            && kf > 0
            && vf > 0
        {
            ctx.check_fixed_depth(1)?;
            let len = wire_buf::get_u32_le(src)? as usize;
            ctx.check_collection_len(len, src.len(), entry_bytes)?;
            if len == 0 {
                return Ok(HashMap::with_hasher(S::default()));
            }
            let elem_depth = wire_buf::max_depth(K::FIXED_WIRE_DEPTH, V::FIXED_WIRE_DEPTH);
            if elem_depth > 0 {
                ctx.check_fixed_depth(wire_buf::inc_depth(elem_depth))?;
            }
            let total_bytes = len.checked_mul(entry_bytes).ok_or_else(|| {
                ActorError::with_message(
                    ErrorCode::CollectionTooLarge,
                    "fixed map decode byte length overflow",
                )
            })?;
            let mut reader = wire_buf::FixedBufReader::take(src, total_bytes)?;
            let init_cap = if std::mem::size_of::<(K, V)>() <= entry_bytes {
                len
            } else {
                let byte_cap = total_bytes
                    .saturating_mul(2)
                    .max(MAX_FALLIBLE_PREALLOC_BYTES);
                len.min((byte_cap / std::mem::size_of::<(K, V)>().max(1)).max(1))
            };
            let mut out = HashMap::with_capacity_and_hasher(init_cap, S::default());
            for _ in 0..len {
                let k = K::wire_decode_fixed(&mut reader)?;
                let v = V::wire_decode_fixed(&mut reader)?;
                out.insert(k, v);
            }
            return Ok(out);
        }
        ctx.enter_nested(|ctx| {
            let len = wire_buf::get_u32_le(src)? as usize;
            let min_entry = K::MIN_WIRE_BYTES.saturating_add(V::MIN_WIRE_BYTES);
            let both_fixed_zst = K::FIXED_WIRE_SIZE == Some(0) && V::FIXED_WIRE_SIZE == Some(0);
            if both_fixed_zst {
                ctx.check_collection_len(len, src.len(), 0)?;
                ctx.check_fixed_depth(wire_buf::max_depth(
                    K::FIXED_WIRE_DEPTH,
                    V::FIXED_WIRE_DEPTH,
                ))?;
                let extra = K::ZST_WORK_UNITS
                    .max(1)
                    .saturating_add(V::ZST_WORK_UNITS.max(1))
                    .saturating_sub(1);
                if extra > 0 {
                    ctx.consume_zst_budget(len.saturating_mul(extra))?;
                }
                let mut out = HashMap::with_capacity_and_hasher(
                    bounded_prealloc_cap::<(K, V)>(len),
                    S::default(),
                );
                for _ in 0..len {
                    let mut rk = wire_buf::FixedBufReader::from_slice(&[]);
                    let mut rv = wire_buf::FixedBufReader::from_slice(&[]);
                    out.insert(
                        K::wire_decode_fixed(&mut rk)?,
                        V::wire_decode_fixed(&mut rv)?,
                    );
                }
                return Ok(out);
            }
            if min_entry == 0 {
                ctx.consume_collection_elements(len)?;
                let mut out = HashMap::with_capacity_and_hasher(
                    bounded_prealloc_cap::<(K, V)>(len),
                    S::default(),
                );
                for _ in 0..len {
                    let before_bytes = src.len();
                    let before_zst = ctx.remaining_zst_elements();
                    let k = K::wire_decode(src, ctx)?;
                    let v = V::wire_decode(src, ctx)?;
                    if src.len() == before_bytes && ctx.remaining_zst_elements() == before_zst {
                        ctx.consume_zst_budget(1)?;
                    }
                    out.insert(k, v);
                }
                return Ok(out);
            }
            ctx.check_collection_len(len, src.len(), min_entry)?;
            let mut out = HashMap::with_capacity_and_hasher(
                bounded_prealloc_cap::<(K, V)>(len),
                S::default(),
            );
            for _ in 0..len {
                let k = K::wire_decode(src, ctx)?;
                let v = V::wire_decode(src, ctx)?;
                out.insert(k, v);
            }
            Ok(out)
        })
    }
}

impl<K: WireEncode, V: WireEncode> WireEncode for BTreeMap<K, V> {
    #[inline]
    fn wire_size_hint(&self) -> usize {
        map_size_hint(self.len(), self.iter())
    }

    fn wire_encode(&self, dst: &mut BytesMut, ctx: &mut EncodeCtx<'_>) -> Result<(), ActorError> {
        if let (Some(kf), Some(vf)) = (K::FIXED_WIRE_SIZE, V::FIXED_WIRE_SIZE)
            && let Some(entry_bytes) = kf.checked_add(vf)
            && kf > 0
            && vf > 0
        {
            let elem_depth =
                wire_buf::max_depth(K::ENCODE_FIXED_WIRE_DEPTH, V::ENCODE_FIXED_WIRE_DEPTH);
            let req_depth = if elem_depth == 0 || self.is_empty() {
                1u8
            } else {
                wire_buf::inc_depth(elem_depth)
            };
            ctx.check_fixed_depth(req_depth)?;
            ctx.consume_collection_elements(self.len())?;
            const { assert!(crate::constants::MAX_COLLECTION_LEN <= u32::MAX as usize) }
            let total_bytes = self
                .len()
                .checked_mul(entry_bytes)
                .and_then(|n| n.checked_add(4))
                .ok_or_else(|| {
                    ActorError::with_message(
                        ErrorCode::FrameTooLarge,
                        "fixed map wire length overflow",
                    )
                })?;
            ctx.check_additional_budget(dst, total_bytes)?;
            wire_buf::write_fixed_with(dst, total_bytes, |w| {
                w.put_u32_le(self.len() as u32);
                for (k, v) in self {
                    k.wire_encode_fixed(w);
                    v.wire_encode_fixed(w);
                }
            });
            return Ok(());
        }
        ctx.enter_nested(|ctx| {
            ctx.consume_collection_elements(self.len())?;
            ctx.check_additional_budget(dst, 4)?;
            ctx.reserve_unplanned(dst, || self.wire_size_hint());
            encode_len(self.len(), dst)?;
            for (k, v) in self {
                let before_len = dst.len();
                let before_zst = ctx.remaining_zst_elements();
                k.wire_encode(dst, ctx)?;
                v.wire_encode(dst, ctx)?;
                if dst.len() == before_len && ctx.remaining_zst_elements() == before_zst {
                    ctx.consume_zst_budget(1)?;
                }
                ctx.check_frame_budget(dst)?;
            }
            ctx.check_frame_budget(dst)
        })
    }
}

impl<K: WireDecode + Ord, V: WireDecode> WireDecode for BTreeMap<K, V> {
    const MIN_WIRE_BYTES: usize = 4;

    fn wire_decode(src: &mut &[u8], ctx: &mut DecodeCtx<'_>) -> Result<Self, ActorError> {
        if let (Some(kf), Some(vf)) = (K::FIXED_WIRE_SIZE, V::FIXED_WIRE_SIZE)
            && let Some(entry_bytes) = kf.checked_add(vf)
            && kf > 0
            && vf > 0
        {
            ctx.check_fixed_depth(1)?;
            let len = wire_buf::get_u32_le(src)? as usize;
            ctx.check_collection_len(len, src.len(), entry_bytes)?;
            if len == 0 {
                return Ok(BTreeMap::new());
            }
            let elem_depth = wire_buf::max_depth(K::FIXED_WIRE_DEPTH, V::FIXED_WIRE_DEPTH);
            if elem_depth > 0 {
                ctx.check_fixed_depth(wire_buf::inc_depth(elem_depth))?;
            }
            let total_bytes = len.checked_mul(entry_bytes).ok_or_else(|| {
                ActorError::with_message(
                    ErrorCode::CollectionTooLarge,
                    "fixed map decode byte length overflow",
                )
            })?;
            let mut reader = wire_buf::FixedBufReader::take(src, total_bytes)?;
            let mut out = BTreeMap::new();
            for _ in 0..len {
                let k = K::wire_decode_fixed(&mut reader)?;
                let v = V::wire_decode_fixed(&mut reader)?;
                out.insert(k, v);
            }
            return Ok(out);
        }
        ctx.enter_nested(|ctx| {
            let len = wire_buf::get_u32_le(src)? as usize;
            let min_entry = K::MIN_WIRE_BYTES.saturating_add(V::MIN_WIRE_BYTES);
            let both_fixed_zst = K::FIXED_WIRE_SIZE == Some(0) && V::FIXED_WIRE_SIZE == Some(0);
            if both_fixed_zst {
                ctx.check_collection_len(len, src.len(), 0)?;
                ctx.check_fixed_depth(wire_buf::max_depth(
                    K::FIXED_WIRE_DEPTH,
                    V::FIXED_WIRE_DEPTH,
                ))?;
                let extra = K::ZST_WORK_UNITS
                    .max(1)
                    .saturating_add(V::ZST_WORK_UNITS.max(1))
                    .saturating_sub(1);
                if extra > 0 {
                    ctx.consume_zst_budget(len.saturating_mul(extra))?;
                }
                let mut out = BTreeMap::new();
                for _ in 0..len {
                    let mut rk = wire_buf::FixedBufReader::from_slice(&[]);
                    let mut rv = wire_buf::FixedBufReader::from_slice(&[]);
                    out.insert(
                        K::wire_decode_fixed(&mut rk)?,
                        V::wire_decode_fixed(&mut rv)?,
                    );
                }
                return Ok(out);
            }
            if min_entry == 0 {
                ctx.consume_collection_elements(len)?;
                let mut out = BTreeMap::new();
                for _ in 0..len {
                    let before_bytes = src.len();
                    let before_zst = ctx.remaining_zst_elements();
                    let k = K::wire_decode(src, ctx)?;
                    let v = V::wire_decode(src, ctx)?;
                    if src.len() == before_bytes && ctx.remaining_zst_elements() == before_zst {
                        ctx.consume_zst_budget(1)?;
                    }
                    out.insert(k, v);
                }
                return Ok(out);
            }
            ctx.check_collection_len(len, src.len(), min_entry)?;
            let mut out = BTreeMap::new();
            for _ in 0..len {
                let k = K::wire_decode(src, ctx)?;
                let v = V::wire_decode(src, ctx)?;
                out.insert(k, v);
            }
            Ok(out)
        })
    }
}

impl<T: WireEncode, const N: usize> WireEncode for [T; N] {
    const ENCODE_MIN_WIRE_BYTES: usize = N.saturating_mul(T::ENCODE_MIN_WIRE_BYTES);
    const FIXED_WIRE_SIZE: Option<usize> =
        if N.saturating_mul(std::mem::size_of::<T>()) > wire_buf::MAX_INLINE_ARRAY_STACK_BYTES {
            None
        } else {
            wire_buf::mul_fixed_size(T::FIXED_WIRE_SIZE, N)
        };
    const ENCODE_FIXED_WIRE_DEPTH: u8 = wire_buf::inc_depth(T::ENCODE_FIXED_WIRE_DEPTH);
    const ENCODE_ZST_WORK_UNITS: usize = if matches!(Self::FIXED_WIRE_SIZE, Some(0)) {
        let per_elem = if T::ENCODE_ZST_WORK_UNITS == 0 {
            1
        } else {
            T::ENCODE_ZST_WORK_UNITS
        };
        let units = N.saturating_mul(per_elem);
        if units == 0 { 1 } else { units }
    } else {
        0
    };

    #[inline]
    fn wire_size_hint(&self) -> usize {
        slice_size_hint(self)
    }

    #[inline]
    fn wire_encode(&self, dst: &mut BytesMut, ctx: &mut EncodeCtx<'_>) -> Result<(), ActorError> {
        wire_buf::check_inline_array_stack_bytes::<T, N>()?;
        if let Some(fixed) = Self::FIXED_WIRE_SIZE {
            ctx.check_fixed_depth(Self::ENCODE_FIXED_WIRE_DEPTH)?;
            if fixed == 0 {
                ctx.consume_zst_budget(Self::ENCODE_ZST_WORK_UNITS.max(1))?;
                return Ok(());
            }
            return T::wire_encode_slice(self.as_slice(), dst, ctx);
        }
        ctx.enter_nested(|ctx| {
            if T::ENCODE_MIN_WIRE_BYTES == 0 && N > 0 {
                ctx.consume_collection_elements(N)?;
            }
            T::wire_encode_slice(self.as_slice(), dst, ctx)
        })
    }

    #[inline]
    fn wire_encode_fixed(&self, w: &mut wire_buf::FixedBufWriter<'_>) {
        T::wire_encode_fixed_slice(self, w);
    }
}

impl<T: WireDecode, const N: usize> WireDecode for [T; N] {
    // Preserve wire_decode_fixed_array and avoid materializing an intermediate
    // fixed-reader result when the whole message is a primitive array.
    const DIRECT_VARIANT_SIZE: Option<usize> = None;
    const MIN_WIRE_BYTES: usize = N.saturating_mul(T::MIN_WIRE_BYTES);
    const FIXED_WIRE_SIZE: Option<usize> =
        if N.saturating_mul(std::mem::size_of::<T>()) > wire_buf::MAX_INLINE_ARRAY_STACK_BYTES {
            None
        } else {
            wire_buf::mul_fixed_size(T::FIXED_WIRE_SIZE, N)
        };
    const FIXED_WIRE_DEPTH: u8 = wire_buf::inc_depth(T::FIXED_WIRE_DEPTH);
    const ZST_WORK_UNITS: usize = if matches!(Self::FIXED_WIRE_SIZE, Some(0)) {
        let per_elem = if T::ZST_WORK_UNITS == 0 {
            1
        } else {
            T::ZST_WORK_UNITS
        };
        let units = N.saturating_mul(per_elem);
        if units == 0 { 1 } else { units }
    } else {
        0
    };

    #[inline]
    fn wire_decode(src: &mut &[u8], ctx: &mut DecodeCtx<'_>) -> Result<Self, ActorError> {
        wire_buf::check_inline_array_stack_bytes::<T, N>()?;
        if let Some(fixed) = Self::FIXED_WIRE_SIZE {
            if fixed == 0 {
                ctx.consume_zst_budget(Self::ZST_WORK_UNITS)?;
                ctx.check_fixed_depth(Self::FIXED_WIRE_DEPTH)?;
                let mut reader = wire_buf::FixedBufReader::take(src, 0)?;
                return Self::wire_decode_fixed(&mut reader);
            }
            ctx.check_fixed_depth(Self::FIXED_WIRE_DEPTH)?;
            return T::wire_decode_fixed_array::<N>(src, fixed);
        }
        ctx.enter_nested(|ctx| {
            if T::MIN_WIRE_BYTES == 0 {
                ctx.consume_collection_elements(N)?;
                return wire_buf::try_build_array(|_| {
                    let before_bytes = src.len();
                    let before_zst = ctx.remaining_zst_elements();
                    let item = T::wire_decode(src, ctx)?;
                    if src.len() == before_bytes && ctx.remaining_zst_elements() == before_zst {
                        ctx.consume_zst_budget(1)?;
                    }
                    Ok(item)
                });
            }
            let min_required = N.saturating_mul(T::MIN_WIRE_BYTES);
            if min_required > src.len() {
                return Err(ActorError::with_message(
                    ErrorCode::SerializationFailed,
                    format!(
                        "fixed array length {N} requires at least {min_required} bytes, only {} remaining",
                        src.len()
                    ),
                ));
            }
            wire_buf::try_build_array(|_| T::wire_decode(src, ctx))
        })
    }

    #[inline]
    fn wire_decode_fixed(r: &mut wire_buf::FixedBufReader<'_>) -> Result<Self, ActorError> {
        wire_buf::check_inline_array_stack_bytes::<T, N>()?;
        if let Some(fixed) = Self::FIXED_WIRE_SIZE {
            let mut src = r.take_bytes(fixed)?;
            return T::wire_decode_fixed_array::<N>(&mut src, fixed);
        }
        wire_buf::try_build_array(|_| T::wire_decode_fixed(r))
    }
}

impl<T: WireEncode> WireEncode for Option<T> {
    const EXACT_ENCODE_DEPTH: Option<u8> = if matches!(T::EXACT_ENCODE_DEPTH, Some(0)) {
        Some(1)
    } else {
        None
    };
    const MAY_DETACH_TAIL: bool = T::MAY_DETACH_TAIL;
    const MAY_HAVE_BULK_ALIGN: bool = T::MAY_HAVE_BULK_ALIGN;

    #[inline]
    fn wire_size_hint(&self) -> usize {
        match self {
            None => 1,
            Some(v) => 1usize.saturating_add(v.wire_size_hint()),
        }
    }

    #[inline]
    fn wire_detached_tail_len(&self) -> usize {
        if Self::MAY_DETACH_TAIL {
            match self {
                None => 0,
                Some(v) => v.wire_detached_tail_len(),
            }
        } else {
            0
        }
    }

    #[inline]
    fn wire_bulk_align_hint(&self) -> Option<(usize, u8)> {
        if Self::MAY_HAVE_BULK_ALIGN
            && let Some(v) = self
        {
            return v
                .wire_bulk_align_hint()
                .map(|(off, m)| (1usize.saturating_add(off), m));
        }
        None
    }

    #[inline]
    fn wire_encode(&self, dst: &mut BytesMut, ctx: &mut EncodeCtx<'_>) -> Result<(), ActorError> {
        if Self::EXACT_ENCODE_DEPTH.is_some() {
            ctx.check_fixed_depth(1)?;
            ctx.check_additional_budget(dst, 1)?;
            return match self {
                None => {
                    wire_buf::put_u8(dst, 0);
                    Ok(())
                }
                Some(v) => {
                    wire_buf::put_u8(dst, 1);
                    v.wire_encode(dst, ctx)
                }
            };
        }
        match self {
            None => {
                ctx.check_fixed_depth(1)?;
                ctx.check_additional_budget(dst, 1)?;
                wire_buf::put_u8(dst, 0);
                Ok(())
            }
            Some(v) => ctx.enter_nested(|ctx| {
                ctx.check_additional_budget(dst, 1)?;
                wire_buf::put_u8(dst, 1);
                v.wire_encode(dst, ctx)
            }),
        }
    }

    #[inline]
    fn wire_encode_tail(
        &self,
        dst: &mut BytesMut,
        ctx: &mut EncodeCtx<'_>,
    ) -> Result<(), ActorError> {
        if !Self::MAY_DETACH_TAIL {
            return self.wire_encode(dst, ctx);
        }
        if Self::EXACT_ENCODE_DEPTH.is_some() {
            ctx.check_fixed_depth(1)?;
            ctx.check_additional_budget(dst, 1)?;
            return match self {
                None => {
                    wire_buf::put_u8(dst, 0);
                    Ok(())
                }
                Some(v) => {
                    wire_buf::put_u8(dst, 1);
                    v.wire_encode_tail(dst, ctx)
                }
            };
        }
        ctx.enter_nested(|ctx| {
            ctx.check_additional_budget(dst, 1)?;
            match self {
                None => {
                    wire_buf::put_u8(dst, 0);
                    Ok(())
                }
                Some(v) => {
                    wire_buf::put_u8(dst, 1);
                    v.wire_encode_tail(dst, ctx)
                }
            }
        })
    }
}

impl<T: WireDecode> WireDecode for Option<T> {
    const EXACT_DECODE_DEPTH: Option<u8> = if matches!(T::EXACT_DECODE_DEPTH, Some(0)) {
        Some(1)
    } else {
        None
    };

    #[inline]
    fn wire_decode(src: &mut &[u8], ctx: &mut DecodeCtx<'_>) -> Result<Self, ActorError> {
        if Self::EXACT_DECODE_DEPTH.is_some() {
            ctx.check_fixed_depth(1)?;
            return match wire_buf::get_u8(src)? {
                0 => Ok(None),
                1 => Ok(Some(T::wire_decode(src, ctx)?)),
                other => Err(ActorError::with_message(
                    ErrorCode::SerializationFailed,
                    format!("invalid Option discriminant: {other}"),
                )),
            };
        }
        ctx.enter_nested(|ctx| match wire_buf::get_u8(src)? {
            0 => Ok(None),
            1 => Ok(Some(T::wire_decode(src, ctx)?)),
            other => Err(ActorError::with_message(
                ErrorCode::SerializationFailed,
                format!("invalid Option discriminant: {other}"),
            )),
        })
    }
}

impl<T: WireEncode, E: WireEncode> WireEncode for Result<T, E> {
    const MAY_DETACH_TAIL: bool = T::MAY_DETACH_TAIL || E::MAY_DETACH_TAIL;
    const MAY_HAVE_BULK_ALIGN: bool = T::MAY_HAVE_BULK_ALIGN || E::MAY_HAVE_BULK_ALIGN;

    #[inline]
    fn wire_size_hint(&self) -> usize {
        match self {
            Ok(v) => 1usize.saturating_add(v.wire_size_hint()),
            Err(e) => 1usize.saturating_add(e.wire_size_hint()),
        }
    }

    #[inline]
    fn wire_detached_tail_len(&self) -> usize {
        if Self::MAY_DETACH_TAIL {
            match self {
                Ok(v) => v.wire_detached_tail_len(),
                Err(e) => e.wire_detached_tail_len(),
            }
        } else {
            0
        }
    }

    #[inline]
    fn wire_bulk_align_hint(&self) -> Option<(usize, u8)> {
        if Self::MAY_HAVE_BULK_ALIGN {
            let inner = match self {
                Ok(v) => v.wire_bulk_align_hint(),
                Err(e) => e.wire_bulk_align_hint(),
            };
            return inner.map(|(off, m)| (1usize.saturating_add(off), m));
        }
        None
    }

    fn wire_encode(&self, dst: &mut BytesMut, ctx: &mut EncodeCtx<'_>) -> Result<(), ActorError> {
        ctx.enter_nested(|ctx| {
            ctx.check_additional_budget(dst, 1)?;
            match self {
                Ok(v) => {
                    wire_buf::put_u8(dst, 0);
                    v.wire_encode(dst, ctx)
                }
                Err(e) => {
                    wire_buf::put_u8(dst, 1);
                    e.wire_encode(dst, ctx)
                }
            }
        })
    }

    #[inline]
    fn wire_encode_tail(
        &self,
        dst: &mut BytesMut,
        ctx: &mut EncodeCtx<'_>,
    ) -> Result<(), ActorError> {
        if !Self::MAY_DETACH_TAIL {
            return self.wire_encode(dst, ctx);
        }
        ctx.enter_nested(|ctx| {
            ctx.check_additional_budget(dst, 1)?;
            match self {
                Ok(v) => {
                    wire_buf::put_u8(dst, 0);
                    v.wire_encode_tail(dst, ctx)
                }
                Err(e) => {
                    wire_buf::put_u8(dst, 1);
                    e.wire_encode_tail(dst, ctx)
                }
            }
        })
    }
}

impl<T: WireDecode, E: WireDecode> WireDecode for Result<T, E> {
    fn wire_decode(src: &mut &[u8], ctx: &mut DecodeCtx<'_>) -> Result<Self, ActorError> {
        ctx.enter_nested(|ctx| match wire_buf::get_u8(src)? {
            0 => Ok(Ok(T::wire_decode(src, ctx)?)),
            1 => Ok(Err(E::wire_decode(src, ctx)?)),
            other => Err(ActorError::with_message(
                ErrorCode::SerializationFailed,
                format!("invalid Result discriminant: {other}"),
            )),
        })
    }
}

impl<T: WireEncode> WireEncode for Box<T> {
    const ENCODE_MIN_WIRE_BYTES: usize = T::ENCODE_MIN_WIRE_BYTES;
    const FIXED_WIRE_SIZE: Option<usize> = T::FIXED_WIRE_SIZE;
    const ENCODE_FIXED_WIRE_DEPTH: u8 = wire_buf::inc_depth(T::ENCODE_FIXED_WIRE_DEPTH);
    const ENCODE_ZST_WORK_UNITS: usize = T::ENCODE_ZST_WORK_UNITS;
    const MAY_DETACH_TAIL: bool = T::MAY_DETACH_TAIL;
    const MAY_HAVE_BULK_ALIGN: bool = T::MAY_HAVE_BULK_ALIGN;

    #[inline]
    fn wire_size_hint(&self) -> usize {
        (**self).wire_size_hint()
    }

    #[inline]
    fn wire_detached_tail_len(&self) -> usize {
        if Self::MAY_DETACH_TAIL {
            (**self).wire_detached_tail_len()
        } else {
            0
        }
    }

    #[inline]
    fn wire_bulk_align_hint(&self) -> Option<(usize, u8)> {
        if Self::MAY_HAVE_BULK_ALIGN {
            (**self).wire_bulk_align_hint()
        } else {
            None
        }
    }

    #[inline]
    fn wire_encode(&self, dst: &mut BytesMut, ctx: &mut EncodeCtx<'_>) -> Result<(), ActorError> {
        if let Some(fixed) = Self::FIXED_WIRE_SIZE {
            ctx.check_fixed_depth(Self::ENCODE_FIXED_WIRE_DEPTH)?;
            if fixed == 0 {
                ctx.consume_zst_budget(Self::ENCODE_ZST_WORK_UNITS.max(1))?;
                return Ok(());
            }
            ctx.check_additional_budget(dst, fixed)?;
            wire_buf::write_fixed_with(dst, fixed, |w| {
                self.wire_encode_fixed(w);
            });
            return Ok(());
        }
        ctx.enter_nested(|ctx| (**self).wire_encode(dst, ctx))
    }

    #[inline]
    fn wire_encode_tail(
        &self,
        dst: &mut BytesMut,
        ctx: &mut EncodeCtx<'_>,
    ) -> Result<(), ActorError> {
        if !Self::MAY_DETACH_TAIL {
            return self.wire_encode(dst, ctx);
        }
        ctx.enter_nested(|ctx| (**self).wire_encode_tail(dst, ctx))
    }

    #[inline]
    fn wire_encode_fixed(&self, w: &mut wire_buf::FixedBufWriter<'_>) {
        (**self).wire_encode_fixed(w);
    }
}

impl<T: WireDecode> WireDecode for Box<T> {
    const MIN_WIRE_BYTES: usize = T::MIN_WIRE_BYTES;
    const FIXED_WIRE_SIZE: Option<usize> = T::FIXED_WIRE_SIZE;
    const FIXED_WIRE_DEPTH: u8 = wire_buf::inc_depth(T::FIXED_WIRE_DEPTH);
    const ZST_WORK_UNITS: usize = T::ZST_WORK_UNITS;

    #[inline]
    fn wire_decode(src: &mut &[u8], ctx: &mut DecodeCtx<'_>) -> Result<Self, ActorError> {
        if let Some(fixed) = Self::FIXED_WIRE_SIZE {
            ctx.check_fixed_depth(Self::FIXED_WIRE_DEPTH)?;
            if fixed == 0 {
                ctx.consume_zst_budget(Self::ZST_WORK_UNITS)?;
            }
            let mut reader = wire_buf::FixedBufReader::take(src, fixed)?;
            return Self::wire_decode_fixed(&mut reader);
        }
        ctx.enter_nested(|ctx| Ok(Box::new(T::wire_decode(src, ctx)?)))
    }

    #[inline]
    fn wire_decode_fixed(r: &mut wire_buf::FixedBufReader<'_>) -> Result<Self, ActorError> {
        Ok(Box::new(T::wire_decode_fixed(r)?))
    }
}

// ── Tuples (1..=8) ───────────────────────────────────────────────────────────

macro_rules! impl_wire_tuple {
    ($(($idx:tt, $ty:ident)),* ; ($last_idx:tt, $last_ty:ident)) => {
        impl<$($ty: WireEncode,)* $last_ty: WireEncode> WireEncode for ($($ty,)* $last_ty,) {
            const ENCODE_MIN_WIRE_BYTES: usize = 0usize
                $(.saturating_add($ty::ENCODE_MIN_WIRE_BYTES))*
                .saturating_add($last_ty::ENCODE_MIN_WIRE_BYTES);
            const FIXED_WIRE_SIZE: Option<usize> = {
                #[allow(unused_mut)]
                let mut acc = Some(0usize);
                $(acc = wire_buf::sum_fixed_size(acc, $ty::FIXED_WIRE_SIZE);)*
                wire_buf::sum_fixed_size(acc, $last_ty::FIXED_WIRE_SIZE)
            };
            const ENCODE_FIXED_WIRE_DEPTH: u8 = {
                let mut d = 0u8;
                $(d = wire_buf::max_depth(d, $ty::ENCODE_FIXED_WIRE_DEPTH);)*
                d = wire_buf::max_depth(d, $last_ty::ENCODE_FIXED_WIRE_DEPTH);
                wire_buf::inc_depth(d)
            };
            const ENCODE_ZST_WORK_UNITS: usize = if matches!(Self::FIXED_WIRE_SIZE, Some(0)) {
                #[allow(unused_mut)]
                let mut u = 0usize;
                $(u = u.saturating_add(if $ty::ENCODE_ZST_WORK_UNITS == 0 { 1 } else { $ty::ENCODE_ZST_WORK_UNITS });)*
                u.saturating_add(if $last_ty::ENCODE_ZST_WORK_UNITS == 0 { 1 } else { $last_ty::ENCODE_ZST_WORK_UNITS })
            } else {
                0
            };
            const MAY_DETACH_TAIL: bool = $last_ty::MAY_DETACH_TAIL;

            #[inline]
            fn wire_size_hint(&self) -> usize {
                if let Some(fixed) = Self::FIXED_WIRE_SIZE {
                    return fixed;
                }
                0usize
                    $(.saturating_add(self.$idx.wire_size_hint()))*
                    .saturating_add(self.$last_idx.wire_size_hint())
            }

            #[inline]
            fn wire_detached_tail_len(&self) -> usize {
                if Self::MAY_DETACH_TAIL {
                    self.$last_idx.wire_detached_tail_len()
                } else {
                    0
                }
            }

            #[inline]
            fn wire_encode(
                &self,
                dst: &mut BytesMut,
                ctx: &mut EncodeCtx<'_>,
            ) -> Result<(), ActorError> {
                if let Some(fixed) = Self::FIXED_WIRE_SIZE {
                    if fixed == 0 {
                        ctx.consume_zst_budget(Self::ENCODE_ZST_WORK_UNITS.max(1))?;
                    }
                    ctx.check_fixed_depth(Self::ENCODE_FIXED_WIRE_DEPTH)?;
                    ctx.check_additional_budget(dst, fixed)?;
                    wire_buf::write_fixed_with(dst, fixed, |w| {
                        self.wire_encode_fixed(w);
                    });
                    return Ok(());
                }
                ctx.enter_nested(|ctx| {
                    $(self.$idx.wire_encode(dst, ctx)?;)*
                    self.$last_idx.wire_encode(dst, ctx)?;
                    Ok(())
                })
            }

            #[inline]
            fn wire_encode_tail(
                &self,
                dst: &mut BytesMut,
                ctx: &mut EncodeCtx<'_>,
            ) -> Result<(), ActorError> {
                if !Self::MAY_DETACH_TAIL {
                    return self.wire_encode(dst, ctx);
                }
                ctx.enter_nested(|ctx| {
                    $(self.$idx.wire_encode(dst, ctx)?;)*
                    self.$last_idx.wire_encode_tail(dst, ctx)?;
                    Ok(())
                })
            }

            #[inline]
            fn wire_encode_fixed(&self, w: &mut wire_buf::FixedBufWriter<'_>) {
                $(self.$idx.wire_encode_fixed(w);)*
                self.$last_idx.wire_encode_fixed(w);
            }
        }

        impl<$($ty: WireDecode,)* $last_ty: WireDecode> WireDecode for ($($ty,)* $last_ty,) {
            const MIN_WIRE_BYTES: usize = 0usize
                $(.saturating_add($ty::MIN_WIRE_BYTES))*
                .saturating_add($last_ty::MIN_WIRE_BYTES);
            const FIXED_WIRE_SIZE: Option<usize> = {
                #[allow(unused_mut)]
                let mut acc = Some(0usize);
                $(acc = wire_buf::sum_fixed_size(acc, $ty::FIXED_WIRE_SIZE);)*
                wire_buf::sum_fixed_size(acc, $last_ty::FIXED_WIRE_SIZE)
            };
            const FIXED_WIRE_DEPTH: u8 = {
                let mut d = 0u8;
                $(d = wire_buf::max_depth(d, $ty::FIXED_WIRE_DEPTH);)*
                d = wire_buf::max_depth(d, $last_ty::FIXED_WIRE_DEPTH);
                wire_buf::inc_depth(d)
            };
            const ZST_WORK_UNITS: usize = if matches!(Self::FIXED_WIRE_SIZE, Some(0)) {
                #[allow(unused_mut)]
                let mut u = 0usize;
                $(u = u.saturating_add(if $ty::ZST_WORK_UNITS == 0 { 1 } else { $ty::ZST_WORK_UNITS });)*
                u.saturating_add(if $last_ty::ZST_WORK_UNITS == 0 { 1 } else { $last_ty::ZST_WORK_UNITS })
            } else {
                0
            };

            #[inline]
            fn wire_decode(
                src: &mut &[u8],
                ctx: &mut DecodeCtx<'_>,
            ) -> Result<Self, ActorError> {
                if let Some(fixed) = Self::FIXED_WIRE_SIZE {
                    if fixed == 0 {
                        ctx.consume_zst_budget(Self::ZST_WORK_UNITS.max(1))?;
                    }
                    ctx.check_fixed_depth(Self::FIXED_WIRE_DEPTH)?;
                    let mut reader = wire_buf::FixedBufReader::take(src, fixed)?;
                    return Self::wire_decode_fixed(&mut reader);
                }
                ctx.enter_nested(|ctx| {
                    Ok(($($ty::wire_decode(src, ctx)?,)* $last_ty::wire_decode(src, ctx)?,))
                })
            }

            #[inline]
            fn wire_decode_fixed(r: &mut wire_buf::FixedBufReader<'_>) -> Result<Self, ActorError> {
                Ok(($($ty::wire_decode_fixed(r)?,)* $last_ty::wire_decode_fixed(r)?,))
            }
        }
    };
}

impl_wire_tuple!(; (0, T0));
impl_wire_tuple!((0, T0); (1, T1));
impl_wire_tuple!((0, T0), (1, T1); (2, T2));
impl_wire_tuple!((0, T0), (1, T1), (2, T2); (3, T3));
impl_wire_tuple!((0, T0), (1, T1), (2, T2), (3, T3); (4, T4));
impl_wire_tuple!((0, T0), (1, T1), (2, T2), (3, T3), (4, T4); (5, T5));
impl_wire_tuple!((0, T0), (1, T1), (2, T2), (3, T3), (4, T4), (5, T5); (6, T6));
impl_wire_tuple!((0, T0), (1, T1), (2, T2), (3, T3), (4, T4), (5, T5), (6, T6); (7, T7));

// ── RAF Identity, Endpoint, Error & Lifecycle Types ──────────────────────────

impl WireEncode for NodeId {
    const FIXED_WIRE_SIZE: Option<usize> = Some(8);

    #[inline]
    fn wire_encode(&self, dst: &mut BytesMut, ctx: &mut EncodeCtx<'_>) -> Result<(), ActorError> {
        self.as_u64().wire_encode(dst, ctx)
    }

    #[inline(always)]
    fn wire_encode_fixed(&self, w: &mut wire_buf::FixedBufWriter<'_>) {
        w.put_u64_le(self.as_u64());
    }
}
impl WireDecode for NodeId {
    const MIN_WIRE_BYTES: usize = 8;
    const FIXED_WIRE_SIZE: Option<usize> = Some(8);

    #[inline]
    fn wire_decode(src: &mut &[u8], ctx: &mut DecodeCtx<'_>) -> Result<Self, ActorError> {
        Ok(Self::new(u64::wire_decode(src, ctx)?))
    }

    #[inline(always)]
    fn wire_decode_fixed(r: &mut wire_buf::FixedBufReader<'_>) -> Result<Self, ActorError> {
        Ok(Self::new(r.get_u64_le()))
    }
}

impl WireEncode for ActorId {
    const FIXED_WIRE_SIZE: Option<usize> = Some(8);

    #[inline]
    fn wire_encode(&self, dst: &mut BytesMut, ctx: &mut EncodeCtx<'_>) -> Result<(), ActorError> {
        self.as_u64().wire_encode(dst, ctx)
    }

    #[inline(always)]
    fn wire_encode_fixed(&self, w: &mut wire_buf::FixedBufWriter<'_>) {
        w.put_u64_le(self.as_u64());
    }
}
impl WireDecode for ActorId {
    const MIN_WIRE_BYTES: usize = 8;
    const FIXED_WIRE_SIZE: Option<usize> = Some(8);

    #[inline]
    fn wire_decode(src: &mut &[u8], ctx: &mut DecodeCtx<'_>) -> Result<Self, ActorError> {
        Ok(Self::new(u64::wire_decode(src, ctx)?))
    }

    #[inline(always)]
    fn wire_decode_fixed(r: &mut wire_buf::FixedBufReader<'_>) -> Result<Self, ActorError> {
        Ok(Self::new(r.get_u64_le()))
    }
}

impl WireEncode for ActorAddr {
    const FIXED_WIRE_SIZE: Option<usize> = Some(16);

    #[inline]
    fn wire_encode(&self, dst: &mut BytesMut, ctx: &mut EncodeCtx<'_>) -> Result<(), ActorError> {
        ctx.check_additional_budget(dst, 16)?;
        wire_buf::write_fixed_with(dst, 16, |w| self.wire_encode_fixed(w));
        Ok(())
    }

    #[inline(always)]
    fn wire_encode_fixed(&self, w: &mut wire_buf::FixedBufWriter<'_>) {
        w.put_u64_le(self.node_id.as_u64());
        w.put_u64_le(self.actor_id.as_u64());
    }
}
impl WireDecode for ActorAddr {
    const MIN_WIRE_BYTES: usize = 16;
    const FIXED_WIRE_SIZE: Option<usize> = Some(16);

    #[inline]
    fn wire_decode(src: &mut &[u8], _ctx: &mut DecodeCtx<'_>) -> Result<Self, ActorError> {
        let mut r = wire_buf::FixedBufReader::take(src, 16)?;
        Self::wire_decode_fixed(&mut r)
    }

    #[inline(always)]
    fn wire_decode_fixed(r: &mut wire_buf::FixedBufReader<'_>) -> Result<Self, ActorError> {
        let node_id = NodeId::new(r.get_u64_le());
        let actor_id = ActorId::new(r.get_u64_le());
        Ok(Self::new(node_id, actor_id))
    }
}

macro_rules! impl_wire_newtype_u64 {
    ($($ty:ty),* $(,)?) => {
        $(
            impl WireEncode for $ty {
                const FIXED_WIRE_SIZE: Option<usize> = Some(8);

                #[inline]
                fn wire_encode(&self, dst: &mut BytesMut, ctx: &mut EncodeCtx<'_>) -> Result<(), ActorError> {
                    self.as_u64().wire_encode(dst, ctx)
                }

                #[inline(always)]
                fn wire_encode_fixed(&self, w: &mut wire_buf::FixedBufWriter<'_>) {
                    w.put_u64_le(self.as_u64());
                }
            }
            impl WireDecode for $ty {
                const MIN_WIRE_BYTES: usize = 8;
                const FIXED_WIRE_SIZE: Option<usize> = Some(8);

                #[inline]
                fn wire_decode(src: &mut &[u8], ctx: &mut DecodeCtx<'_>) -> Result<Self, ActorError> {
                    Ok(Self::new(u64::wire_decode(src, ctx)?))
                }

                #[inline(always)]
                fn wire_decode_fixed(r: &mut wire_buf::FixedBufReader<'_>) -> Result<Self, ActorError> {
                    Ok(Self::new(r.get_u64_le()))
                }
            }
        )*
    };
}

impl_wire_newtype_u64!(ApplicationId, ProtocolId, InstanceNonce);

impl WireEncode for ProtocolVersion {
    const FIXED_WIRE_SIZE: Option<usize> = Some(4);

    #[inline]
    fn wire_encode(&self, dst: &mut BytesMut, ctx: &mut EncodeCtx<'_>) -> Result<(), ActorError> {
        self.as_u32().wire_encode(dst, ctx)
    }

    #[inline(always)]
    fn wire_encode_fixed(&self, w: &mut wire_buf::FixedBufWriter<'_>) {
        w.put_u32_le(self.as_u32());
    }
}
impl WireDecode for ProtocolVersion {
    const MIN_WIRE_BYTES: usize = 4;
    const FIXED_WIRE_SIZE: Option<usize> = Some(4);

    #[inline]
    fn wire_decode(src: &mut &[u8], ctx: &mut DecodeCtx<'_>) -> Result<Self, ActorError> {
        Ok(Self::new(u32::wire_decode(src, ctx)?))
    }

    #[inline(always)]
    fn wire_decode_fixed(r: &mut wire_buf::FixedBufReader<'_>) -> Result<Self, ActorError> {
        Ok(Self::new(r.get_u32_le()))
    }
}

impl WireEncode for VariantId {
    const FIXED_WIRE_SIZE: Option<usize> = Some(4);

    #[inline]
    fn wire_encode(&self, dst: &mut BytesMut, ctx: &mut EncodeCtx<'_>) -> Result<(), ActorError> {
        self.as_u32().wire_encode(dst, ctx)
    }

    #[inline(always)]
    fn wire_encode_fixed(&self, w: &mut wire_buf::FixedBufWriter<'_>) {
        w.put_u32_le(self.as_u32());
    }
}
impl WireDecode for VariantId {
    const MIN_WIRE_BYTES: usize = 4;
    const FIXED_WIRE_SIZE: Option<usize> = Some(4);

    #[inline]
    fn wire_decode(src: &mut &[u8], ctx: &mut DecodeCtx<'_>) -> Result<Self, ActorError> {
        Ok(Self::new(u32::wire_decode(src, ctx)?))
    }

    #[inline(always)]
    fn wire_decode_fixed(r: &mut wire_buf::FixedBufReader<'_>) -> Result<Self, ActorError> {
        Ok(Self::new(r.get_u32_le()))
    }
}

impl WireEncode for CodecId {
    const FIXED_WIRE_SIZE: Option<usize> = Some(2);

    #[inline]
    fn wire_encode(&self, dst: &mut BytesMut, ctx: &mut EncodeCtx<'_>) -> Result<(), ActorError> {
        self.as_u16().wire_encode(dst, ctx)
    }

    #[inline(always)]
    fn wire_encode_fixed(&self, w: &mut wire_buf::FixedBufWriter<'_>) {
        w.put_u16_le(self.as_u16());
    }
}
impl WireDecode for CodecId {
    const MIN_WIRE_BYTES: usize = 2;
    const FIXED_WIRE_SIZE: Option<usize> = Some(2);

    #[inline]
    fn wire_decode(src: &mut &[u8], ctx: &mut DecodeCtx<'_>) -> Result<Self, ActorError> {
        Ok(Self::new(u16::wire_decode(src, ctx)?))
    }

    #[inline(always)]
    fn wire_decode_fixed(r: &mut wire_buf::FixedBufReader<'_>) -> Result<Self, ActorError> {
        Ok(Self::new(r.get_u16_le()))
    }
}

impl WireEncode for ExportGeneration {
    const FIXED_WIRE_SIZE: Option<usize> = Some(4);

    #[inline]
    fn wire_encode(&self, dst: &mut BytesMut, ctx: &mut EncodeCtx<'_>) -> Result<(), ActorError> {
        self.as_u32().wire_encode(dst, ctx)
    }

    #[inline(always)]
    fn wire_encode_fixed(&self, w: &mut wire_buf::FixedBufWriter<'_>) {
        w.put_u32_le(self.as_u32());
    }
}
impl WireDecode for ExportGeneration {
    const MIN_WIRE_BYTES: usize = 4;
    const FIXED_WIRE_SIZE: Option<usize> = Some(4);

    #[inline]
    fn wire_decode(src: &mut &[u8], ctx: &mut DecodeCtx<'_>) -> Result<Self, ActorError> {
        Ok(Self::new(u32::wire_decode(src, ctx)?))
    }

    #[inline(always)]
    fn wire_decode_fixed(r: &mut wire_buf::FixedBufReader<'_>) -> Result<Self, ActorError> {
        Ok(Self::new(r.get_u32_le()))
    }
}

impl WireEncode for MessageId {
    const FIXED_WIRE_SIZE: Option<usize> = Some(8);

    #[inline]
    fn wire_encode(&self, dst: &mut BytesMut, ctx: &mut EncodeCtx<'_>) -> Result<(), ActorError> {
        self.as_raw().wire_encode(dst, ctx)
    }

    #[inline(always)]
    fn wire_encode_fixed(&self, w: &mut wire_buf::FixedBufWriter<'_>) {
        w.put_u64_le(self.as_raw());
    }
}
impl WireDecode for MessageId {
    const MIN_WIRE_BYTES: usize = 8;
    const FIXED_WIRE_SIZE: Option<usize> = Some(8);

    #[inline]
    fn wire_decode(src: &mut &[u8], ctx: &mut DecodeCtx<'_>) -> Result<Self, ActorError> {
        Ok(Self::from_raw(u64::wire_decode(src, ctx)?))
    }

    #[inline(always)]
    fn wire_decode_fixed(r: &mut wire_buf::FixedBufReader<'_>) -> Result<Self, ActorError> {
        Ok(Self::from_raw(r.get_u64_le()))
    }
}

impl WireEncode for TransportKind {
    const FIXED_WIRE_SIZE: Option<usize> = Some(1);

    #[inline]
    fn wire_encode(&self, dst: &mut BytesMut, ctx: &mut EncodeCtx<'_>) -> Result<(), ActorError> {
        let tag = match self {
            Self::Tcp => 0u8,
            Self::Tls => 1u8,
        };
        tag.wire_encode(dst, ctx)
    }

    #[inline(always)]
    fn wire_encode_fixed(&self, w: &mut wire_buf::FixedBufWriter<'_>) {
        let tag = match self {
            Self::Tcp => 0u8,
            Self::Tls => 1u8,
        };
        w.put_u8(tag);
    }
}

impl WireDecode for TransportKind {
    const MIN_WIRE_BYTES: usize = 1;
    const FIXED_WIRE_SIZE: Option<usize> = Some(1);

    #[inline]
    fn wire_decode(src: &mut &[u8], _ctx: &mut DecodeCtx<'_>) -> Result<Self, ActorError> {
        match wire_buf::get_u8(src)? {
            0 => Ok(Self::Tcp),
            1 => Ok(Self::Tls),
            other => Err(ActorError::with_message(
                ErrorCode::SerializationFailed,
                format!("invalid TransportKind tag: {other}"),
            )),
        }
    }

    #[inline(always)]
    fn wire_decode_fixed(r: &mut wire_buf::FixedBufReader<'_>) -> Result<Self, ActorError> {
        match r.get_u8() {
            0 => Ok(Self::Tcp),
            1 => Ok(Self::Tls),
            other => Err(ActorError::with_message(
                ErrorCode::SerializationFailed,
                format!("invalid TransportKind tag: {other}"),
            )),
        }
    }
}

impl WireEncode for AdvertisedEndpoint {
    #[inline]
    fn wire_size_hint(&self) -> usize {
        match self.addr.ip() {
            IpAddr::V4(_) => 1 + 1 + 4 + 2,
            IpAddr::V6(_) => 1 + 1 + 16 + 2,
        }
    }

    fn wire_encode(&self, dst: &mut BytesMut, ctx: &mut EncodeCtx<'_>) -> Result<(), ActorError> {
        let extra = match self.addr.ip() {
            IpAddr::V4(_) => 8,
            IpAddr::V6(_) => 20,
        };
        ctx.check_and_reserve(dst, extra)?;
        self.transport.wire_encode(dst, ctx)?;
        match self.addr.ip() {
            IpAddr::V4(v4) => {
                wire_buf::put_u8(dst, 4);
                wire_buf::put_fixed(dst, &v4.octets());
            }
            IpAddr::V6(v6) => {
                wire_buf::put_u8(dst, 6);
                wire_buf::put_fixed(dst, &v6.octets());
            }
        }
        wire_buf::put_u16_le(dst, self.addr.port());
        Ok(())
    }
}

impl WireDecode for AdvertisedEndpoint {
    // 1 (transport) + 1 (ip_tag) + 4 (IPv4) + 2 (port) = 8 bytes minimum.
    const MIN_WIRE_BYTES: usize = 8;

    fn wire_decode(src: &mut &[u8], ctx: &mut DecodeCtx<'_>) -> Result<Self, ActorError> {
        let transport = TransportKind::wire_decode(src, ctx)?;
        let ip = match wire_buf::get_u8(src)? {
            4 => IpAddr::V4(Ipv4Addr::from(wire_buf::take_fixed::<4>(src)?)),
            6 => IpAddr::V6(Ipv6Addr::from(wire_buf::take_fixed::<16>(src)?)),
            other => {
                return Err(ActorError::with_message(
                    ErrorCode::SerializationFailed,
                    format!("invalid IP tag: {other}"),
                ));
            }
        };
        let port = wire_buf::get_u16_le(src)?;
        Ok(Self {
            addr: SocketAddr::new(ip, port),
            transport,
        })
    }
}

impl WireEncode for ErrorCode {
    #[inline]
    fn wire_size_hint(&self) -> usize {
        if matches!(self, Self::Custom { .. }) {
            5
        } else {
            1
        }
    }

    fn wire_encode(&self, dst: &mut BytesMut, ctx: &mut EncodeCtx<'_>) -> Result<(), ActorError> {
        let tag: u8 = match self {
            Self::InvalidArgument => 0,
            Self::RequestTimeout => 1,
            Self::RequestReceiverDown => 2,
            Self::BrokenPromise => 3,
            Self::TooManyPendingRequests => 4,
            Self::MailboxFull => 5,
            Self::WriteQueueFull => 6,
            Self::UnknownActor => 7,
            Self::AlreadyRegistered => 8,
            Self::AlreadyPublished => 9,
            Self::ActorNotExported => 10,
            Self::ActorUnpublished => 11,
            Self::NoActorPublishedAtEndpoint => 12,
            Self::NoRouteToReceivingNode => 13,
            Self::RemoteLinkUnreachable => 14,
            Self::ConnectionTimeout => 15,
            Self::ProtocolMismatch => 16,
            Self::ApplicationIdMismatch => 17,
            Self::NodeIdCollision => 18,
            Self::FrameTooLarge => 19,
            Self::CollectionTooLarge => 20,
            Self::NestingTooDeep => 21,
            Self::SerializationFailed => 22,
            Self::SpawnCapacityExceeded => 23,
            Self::ActorSystemShutdown => 24,
            Self::Custom { domain, code } => {
                ctx.check_additional_budget(dst, 5)?;
                wire_buf::put_u8(dst, 25);
                wire_buf::put_u16_le(dst, *domain);
                wire_buf::put_u16_le(dst, *code);
                return Ok(());
            }
        };
        ctx.check_additional_budget(dst, 1)?;
        wire_buf::put_u8(dst, tag);
        Ok(())
    }
}

impl WireDecode for ErrorCode {
    fn wire_decode(src: &mut &[u8], _ctx: &mut DecodeCtx<'_>) -> Result<Self, ActorError> {
        Ok(match wire_buf::get_u8(src)? {
            0 => Self::InvalidArgument,
            1 => Self::RequestTimeout,
            2 => Self::RequestReceiverDown,
            3 => Self::BrokenPromise,
            4 => Self::TooManyPendingRequests,
            5 => Self::MailboxFull,
            6 => Self::WriteQueueFull,
            7 => Self::UnknownActor,
            8 => Self::AlreadyRegistered,
            9 => Self::AlreadyPublished,
            10 => Self::ActorNotExported,
            11 => Self::ActorUnpublished,
            12 => Self::NoActorPublishedAtEndpoint,
            13 => Self::NoRouteToReceivingNode,
            14 => Self::RemoteLinkUnreachable,
            15 => Self::ConnectionTimeout,
            16 => Self::ProtocolMismatch,
            17 => Self::ApplicationIdMismatch,
            18 => Self::NodeIdCollision,
            19 => Self::FrameTooLarge,
            20 => Self::CollectionTooLarge,
            21 => Self::NestingTooDeep,
            22 => Self::SerializationFailed,
            23 => Self::SpawnCapacityExceeded,
            24 => Self::ActorSystemShutdown,
            25 => {
                let domain = wire_buf::get_u16_le(src)?;
                let code = wire_buf::get_u16_le(src)?;
                Self::Custom { domain, code }
            }
            other => {
                return Err(ActorError::with_message(
                    ErrorCode::SerializationFailed,
                    format!("unknown ErrorCode wire tag: {other}"),
                ));
            }
        })
    }
}

impl WireEncode for ActorError {
    const ENCODE_MIN_WIRE_BYTES: usize = 2;

    #[inline]
    fn wire_size_hint(&self) -> usize {
        let code_len = self.code.wire_size_hint();
        match &self.message {
            None => code_len + 1,
            Some(msg) => (code_len + 5).saturating_add(msg.len()),
        }
    }

    fn wire_encode(&self, dst: &mut BytesMut, ctx: &mut EncodeCtx<'_>) -> Result<(), ActorError> {
        let code_len = if matches!(self.code, ErrorCode::Custom { .. }) {
            5usize
        } else {
            1usize
        };
        if let Some(msg) = &self.message {
            ctx.consume_collection_elements(msg.len())?;
        }
        let extra = match &self.message {
            None => code_len + 1usize,
            Some(msg) => (code_len + 5usize).saturating_add(msg.len()),
        };
        ctx.check_and_reserve(dst, extra)?;
        self.code.wire_encode(dst, ctx)?;
        match &self.message {
            None => wire_buf::put_u8(dst, 0),
            Some(msg) => {
                wire_buf::put_u8(dst, 1);
                encode_len(msg.len(), dst)?;
                wire_buf::put_bytes(dst, msg.as_bytes());
            }
        }
        ctx.check_frame_budget(dst)
    }
}

impl WireDecode for ActorError {
    // 1 (ErrorCode tag) + 1 (message Option tag) = 2 bytes minimum.
    const MIN_WIRE_BYTES: usize = 2;

    fn wire_decode(src: &mut &[u8], ctx: &mut DecodeCtx<'_>) -> Result<Self, ActorError> {
        let code = ErrorCode::wire_decode(src, ctx)?;
        let message = match wire_buf::get_u8(src)? {
            0 => None,
            1 => Some(Arc::<str>::wire_decode(src, ctx)?),
            other => {
                return Err(ActorError::with_message(
                    ErrorCode::SerializationFailed,
                    format!("invalid ActorError message tag: {other}"),
                ));
            }
        };
        Ok(Self { code, message })
    }
}

impl WireEncode for PanicError {
    #[inline]
    fn wire_size_hint(&self) -> usize {
        match &self.summary {
            None => 1,
            Some(msg) => 5usize.saturating_add(msg.len()),
        }
    }

    fn wire_encode(&self, dst: &mut BytesMut, ctx: &mut EncodeCtx<'_>) -> Result<(), ActorError> {
        if let Some(msg) = &self.summary {
            ctx.consume_collection_elements(msg.len())?;
        }
        let extra = match &self.summary {
            None => 1usize,
            Some(msg) => 5usize.saturating_add(msg.len()),
        };
        ctx.check_and_reserve(dst, extra)?;
        match &self.summary {
            None => wire_buf::put_u8(dst, 0),
            Some(msg) => {
                wire_buf::put_u8(dst, 1);
                encode_len(msg.len(), dst)?;
                wire_buf::put_bytes(dst, msg.as_bytes());
            }
        }
        ctx.check_frame_budget(dst)
    }
}

impl WireDecode for PanicError {
    fn wire_decode(src: &mut &[u8], ctx: &mut DecodeCtx<'_>) -> Result<Self, ActorError> {
        let summary = match wire_buf::get_u8(src)? {
            0 => None,
            1 => Some(Arc::<str>::wire_decode(src, ctx)?),
            other => {
                return Err(ActorError::with_message(
                    ErrorCode::SerializationFailed,
                    format!("invalid PanicError summary tag: {other}"),
                ));
            }
        };
        Ok(Self { summary })
    }
}

impl WireEncode for ExitReason {
    #[inline]
    fn wire_size_hint(&self) -> usize {
        match self {
            Self::Panic(p) => 1usize.saturating_add(p.wire_size_hint()),
            Self::Failed(err) => 1usize.saturating_add(err.wire_size_hint()),
            _ => 1,
        }
    }

    fn wire_encode(&self, dst: &mut BytesMut, ctx: &mut EncodeCtx<'_>) -> Result<(), ActorError> {
        ctx.check_additional_budget(dst, 1)?;
        match self {
            Self::Normal => wire_buf::put_u8(dst, 0),
            Self::Unknown => wire_buf::put_u8(dst, 1),
            Self::UserShutdown => wire_buf::put_u8(dst, 2),
            Self::Kill => wire_buf::put_u8(dst, 3),
            Self::Unreachable => wire_buf::put_u8(dst, 4),
            Self::RemoteLinkUnreachable => wire_buf::put_u8(dst, 5),
            Self::Panic(p) => {
                wire_buf::put_u8(dst, 6);
                p.wire_encode(dst, ctx)?;
            }
            Self::Failed(err) => {
                wire_buf::put_u8(dst, 7);
                err.wire_encode(dst, ctx)?;
            }
        }
        Ok(())
    }
}

impl WireDecode for ExitReason {
    fn wire_decode(src: &mut &[u8], ctx: &mut DecodeCtx<'_>) -> Result<Self, ActorError> {
        Ok(match wire_buf::get_u8(src)? {
            0 => Self::Normal,
            1 => Self::Unknown,
            2 => Self::UserShutdown,
            3 => Self::Kill,
            4 => Self::Unreachable,
            5 => Self::RemoteLinkUnreachable,
            6 => Self::Panic(PanicError::wire_decode(src, ctx)?),
            7 => Self::Failed(ActorError::wire_decode(src, ctx)?),
            other => {
                return Err(ActorError::with_message(
                    ErrorCode::SerializationFailed,
                    format!("unknown ExitReason wire tag: {other}"),
                ));
            }
        })
    }
}

impl WireEncode for SendError {
    const FIXED_WIRE_SIZE: Option<usize> = Some(1);

    #[inline]
    fn wire_encode(&self, dst: &mut BytesMut, ctx: &mut EncodeCtx<'_>) -> Result<(), ActorError> {
        let tag = match self {
            Self::ActorStopped => 0u8,
            Self::MailboxFull => 1,
            Self::WriteQueueFull => 2,
            Self::ProxyUnreachable => 3,
            Self::ActorUnpublished => 4,
            Self::NoRouteToReceivingNode => 5,
            Self::SystemShutdown => 6,
        };
        tag.wire_encode(dst, ctx)
    }

    #[inline(always)]
    fn wire_encode_fixed(&self, w: &mut wire_buf::FixedBufWriter<'_>) {
        let tag = match self {
            Self::ActorStopped => 0u8,
            Self::MailboxFull => 1,
            Self::WriteQueueFull => 2,
            Self::ProxyUnreachable => 3,
            Self::ActorUnpublished => 4,
            Self::NoRouteToReceivingNode => 5,
            Self::SystemShutdown => 6,
        };
        w.put_u8(tag);
    }
}

impl WireDecode for SendError {
    const MIN_WIRE_BYTES: usize = 1;
    const FIXED_WIRE_SIZE: Option<usize> = Some(1);

    #[inline]
    fn wire_decode(src: &mut &[u8], _ctx: &mut DecodeCtx<'_>) -> Result<Self, ActorError> {
        let mut r = wire_buf::FixedBufReader::take(src, 1)?;
        Self::wire_decode_fixed(&mut r)
    }

    #[inline(always)]
    fn wire_decode_fixed(r: &mut wire_buf::FixedBufReader<'_>) -> Result<Self, ActorError> {
        Ok(match r.get_u8() {
            0 => Self::ActorStopped,
            1 => Self::MailboxFull,
            2 => Self::WriteQueueFull,
            3 => Self::ProxyUnreachable,
            4 => Self::ActorUnpublished,
            5 => Self::NoRouteToReceivingNode,
            6 => Self::SystemShutdown,
            other => {
                return Err(ActorError::with_message(
                    ErrorCode::SerializationFailed,
                    format!("unknown SendError wire tag: {other}"),
                ));
            }
        })
    }
}

impl WireEncode for RequestError {
    #[inline]
    fn wire_size_hint(&self) -> usize {
        match self {
            Self::Failed(err) => 1usize.saturating_add(err.wire_size_hint()),
            _ => 1,
        }
    }

    fn wire_encode(&self, dst: &mut BytesMut, ctx: &mut EncodeCtx<'_>) -> Result<(), ActorError> {
        ctx.check_additional_budget(dst, 1)?;
        match self {
            Self::Timeout => wire_buf::put_u8(dst, 0),
            Self::ReceiverDown => wire_buf::put_u8(dst, 1),
            Self::BrokenPromise => wire_buf::put_u8(dst, 2),
            Self::TooManyPendingRequests => wire_buf::put_u8(dst, 3),
            Self::MailboxFull => wire_buf::put_u8(dst, 4),
            Self::WriteQueueFull => wire_buf::put_u8(dst, 5),
            Self::RemoteLinkUnreachable => wire_buf::put_u8(dst, 6),
            Self::ActorUnpublished => wire_buf::put_u8(dst, 7),
            Self::NoRouteToReceivingNode => wire_buf::put_u8(dst, 8),
            Self::SystemShutdown => wire_buf::put_u8(dst, 9),
            Self::Failed(err) => {
                wire_buf::put_u8(dst, 10);
                err.wire_encode(dst, ctx)?;
            }
        }
        Ok(())
    }
}

impl WireDecode for RequestError {
    fn wire_decode(src: &mut &[u8], ctx: &mut DecodeCtx<'_>) -> Result<Self, ActorError> {
        Ok(match wire_buf::get_u8(src)? {
            0 => Self::Timeout,
            1 => Self::ReceiverDown,
            2 => Self::BrokenPromise,
            3 => Self::TooManyPendingRequests,
            4 => Self::MailboxFull,
            5 => Self::WriteQueueFull,
            6 => Self::RemoteLinkUnreachable,
            7 => Self::ActorUnpublished,
            8 => Self::NoRouteToReceivingNode,
            9 => Self::SystemShutdown,
            10 => Self::Failed(ActorError::wire_decode(src, ctx)?),
            other => {
                return Err(ActorError::with_message(
                    ErrorCode::SerializationFailed,
                    format!("unknown RequestError wire tag: {other}"),
                ));
            }
        })
    }
}

impl WireEncode for Down {
    #[inline]
    fn wire_size_hint(&self) -> usize {
        24usize.saturating_add(self.reason.wire_size_hint())
    }

    fn wire_encode(&self, dst: &mut BytesMut, ctx: &mut EncodeCtx<'_>) -> Result<(), ActorError> {
        self.source.wire_encode(dst, ctx)?;
        self.reason.wire_encode(dst, ctx)?;
        self.monitor_id.as_u64().wire_encode(dst, ctx)
    }
}

impl WireDecode for Down {
    // 16 (ActorAddr) + 1 (ExitReason tag) + 8 (MonitorId) = 25 bytes minimum.
    const MIN_WIRE_BYTES: usize = 25;

    fn wire_decode(src: &mut &[u8], ctx: &mut DecodeCtx<'_>) -> Result<Self, ActorError> {
        let source = ActorAddr::wire_decode(src, ctx)?;
        let reason = ExitReason::wire_decode(src, ctx)?;
        let monitor_id = MonitorId::new(wire_buf::get_u64_le(src)?);
        Ok(Self {
            source,
            reason,
            monitor_id,
        })
    }
}

impl WireEncode for Exit {
    #[inline]
    fn wire_size_hint(&self) -> usize {
        16usize.saturating_add(self.reason.wire_size_hint())
    }

    fn wire_encode(&self, dst: &mut BytesMut, ctx: &mut EncodeCtx<'_>) -> Result<(), ActorError> {
        self.source.wire_encode(dst, ctx)?;
        self.reason.wire_encode(dst, ctx)
    }
}

impl WireDecode for Exit {
    // 16 (ActorAddr) + 1 (ExitReason tag) = 17 bytes minimum.
    const MIN_WIRE_BYTES: usize = 17;

    fn wire_decode(src: &mut &[u8], ctx: &mut DecodeCtx<'_>) -> Result<Self, ActorError> {
        let source = ActorAddr::wire_decode(src, ctx)?;
        let reason = ExitReason::wire_decode(src, ctx)?;
        Ok(Self { source, reason })
    }
}

impl WireEncode for NodeDown {
    #[inline]
    fn wire_size_hint(&self) -> usize {
        8usize.saturating_add(self.error.wire_size_hint())
    }

    fn wire_encode(&self, dst: &mut BytesMut, ctx: &mut EncodeCtx<'_>) -> Result<(), ActorError> {
        self.node_id.wire_encode(dst, ctx)?;
        self.error.wire_encode(dst, ctx)
    }
}

impl WireDecode for NodeDown {
    // 8 (NodeId) + 2 (ActorError) = 10 bytes minimum.
    const MIN_WIRE_BYTES: usize = 10;

    fn wire_decode(src: &mut &[u8], ctx: &mut DecodeCtx<'_>) -> Result<Self, ActorError> {
        let node_id = NodeId::wire_decode(src, ctx)?;
        let error = ActorError::wire_decode(src, ctx)?;
        Ok(Self { node_id, error })
    }
}

impl<P: Protocol> WireEncode for ActorRef<P> {
    #[inline]
    fn wire_size_hint(&self) -> usize {
        36
    }

    #[inline]
    fn wire_encode(&self, dst: &mut BytesMut, ctx: &mut EncodeCtx<'_>) -> Result<(), ActorError> {
        ctx.encode_actor_ref(dst, self)
    }
}

impl<P: Protocol> WireDecode for ActorRef<P> {
    // 29 (fixed header) + 1 (ip_tag) + 4 (IPv4) + 2 (port) = 36 bytes minimum.
    const MIN_WIRE_BYTES: usize = 36;

    #[inline]
    fn wire_decode(src: &mut &[u8], ctx: &mut DecodeCtx<'_>) -> Result<Self, ActorError> {
        ctx.decode_actor_ref(src)
    }
}
