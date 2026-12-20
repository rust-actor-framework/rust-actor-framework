//! Default [`SerdeWincodeCodec`] bridge adapter (`CodecId::WINCODE_SERDE`) with safe RAII
//! thread-local scope guards (`CURRENT_ENCODE_SCOPE` / `CURRENT_DECODE_SCOPE`)
//! allowing `serde`-serialized messages containing embedded [`ActorRef<P>`]
//! handles to reuse the exact same export verification and proxy resolution as
//! handwritten [`crate::codec::WireEncode`] / [`crate::codec::WireDecode`].

use std::cell::RefCell;
use std::fmt;
use std::sync::Arc;

use bytes::BytesMut;
use serde::Serialize;
use serde::de::DeserializeOwned;
use serde::{de, ser};
use wincode::{SchemaRead, config::DefaultConfig};

use crate::actor::ActorRef;
use crate::codec::{ActorRefWireResolver, DecodeCtx, EncodeCtx, WireActorRef};
use crate::error::{ActorError, ErrorCode};
use crate::protocol::Protocol;
use crate::runtime::ActorSystem;

struct ActiveEncodeScope {
    sys: ActorSystem,
    resolver: Option<Arc<dyn ActorRefWireResolver>>,
    remaining_actor_refs: usize,
    recorded_error: Option<ActorError>,
}

struct ActiveDecodeScope {
    sys: ActorSystem,
    resolver: Option<Arc<dyn ActorRefWireResolver>>,
    remaining_actor_refs: usize,
    recorded_error: Option<ActorError>,
}

thread_local! {
    static CURRENT_ENCODE_SCOPE: RefCell<Option<ActiveEncodeScope>> = const { RefCell::new(None) };
    static CURRENT_DECODE_SCOPE: RefCell<Option<ActiveDecodeScope>> = const { RefCell::new(None) };
}

struct EncodeScopeGuard {
    prev: Option<ActiveEncodeScope>,
}

impl EncodeScopeGuard {
    #[inline]
    fn enter(ctx: &EncodeCtx<'_>) -> Self {
        let scope = ActiveEncodeScope {
            sys: ctx.system().internal_view(),
            resolver: ctx.resolver_arc(),
            remaining_actor_refs: ctx.remaining_actor_refs(),
            recorded_error: None,
        };
        let prev = CURRENT_ENCODE_SCOPE.with(|slot| slot.borrow_mut().replace(scope));
        Self { prev }
    }
}

impl Drop for EncodeScopeGuard {
    #[inline]
    fn drop(&mut self) {
        let prev = self.prev.take();
        CURRENT_ENCODE_SCOPE.with(|slot| {
            *slot.borrow_mut() = prev;
        });
    }
}

struct DecodeScopeGuard {
    prev: Option<ActiveDecodeScope>,
}

impl DecodeScopeGuard {
    #[inline]
    fn enter(ctx: &DecodeCtx<'_>) -> Self {
        let scope = ActiveDecodeScope {
            sys: ctx.system().internal_view(),
            resolver: ctx.resolver_arc(),
            remaining_actor_refs: ctx.remaining_actor_refs(),
            recorded_error: None,
        };
        let prev = CURRENT_DECODE_SCOPE.with(|slot| slot.borrow_mut().replace(scope));
        Self { prev }
    }
}

impl Drop for DecodeScopeGuard {
    #[inline]
    fn drop(&mut self) {
        let prev = self.prev.take();
        CURRENT_DECODE_SCOPE.with(|slot| {
            *slot.borrow_mut() = prev;
        });
    }
}

/// Invoked by `serde::Serialize for ActorRef<P>` inside a synchronous
/// [`SerdeWincodeCodec::encode`] scope. Rejects bare serialization outside RAF
/// `RemoteCodec` context and private unexported local actors.
pub(crate) fn serde_encode_actor_ref<P: Protocol>(
    actor: &ActorRef<P>,
) -> Result<WireActorRef, ActorError> {
    // Decrement quota and drop the thread-local `RefCell` borrow BEFORE
    // invoking resolver callbacks so nested/re-entrant codec calls cannot panic.
    let (sys, resolver) = CURRENT_ENCODE_SCOPE.with(|slot| {
        let mut borrow = slot.borrow_mut();
        let Some(scope) = borrow.as_mut() else {
            return Err(ActorError::with_message(
                ErrorCode::SerializationFailed,
                "ActorRef<P> cannot be serialized outside RAF RemoteCodec context",
            ));
        };
        if scope.remaining_actor_refs == 0 {
            let err = ActorError::with_message(
                ErrorCode::CollectionTooLarge,
                format!(
                    "frame exceeded max embedded ActorRef encode quota ({})",
                    crate::codec::MAX_ACTOR_REFS_PER_DECODE
                ),
            );
            if scope.recorded_error.is_none() {
                scope.recorded_error = Some(err.clone());
            }
            return Err(err);
        }
        scope.remaining_actor_refs -= 1;
        Ok((scope.sys.internal_view(), scope.resolver.clone()))
    })?;

    let mut ctx = EncodeCtx::new(&sys);
    if let Some(resolver) = resolver {
        ctx = ctx.with_resolver(resolver);
    }
    match ctx.resolve_wire_actor_ref(actor) {
        Ok(wire) => Ok(wire),
        Err(err) => {
            CURRENT_ENCODE_SCOPE.with(|slot| {
                if let Some(scope) = slot.borrow_mut().as_mut()
                    && scope.recorded_error.is_none()
                {
                    scope.recorded_error = Some(err.clone());
                }
            });
            Err(err)
        }
    }
}

/// Invoked by `serde::Deserialize for ActorRef<P>` inside a synchronous
/// [`SerdeWincodeCodec::decode`] scope. Rejects bare deserialization outside RAF
/// `RemoteCodec` context.
pub(crate) fn serde_decode_actor_ref<P: Protocol>(
    wire: WireActorRef,
) -> Result<ActorRef<P>, ActorError> {
    let (sys, resolver) = CURRENT_DECODE_SCOPE.with(|slot| {
        let mut borrow = slot.borrow_mut();
        let Some(scope) = borrow.as_mut() else {
            return Err(ActorError::with_message(
                ErrorCode::SerializationFailed,
                "ActorRef<P> cannot be deserialized outside RAF RemoteCodec context",
            ));
        };
        if scope.remaining_actor_refs == 0 {
            let err = ActorError::with_message(
                ErrorCode::CollectionTooLarge,
                format!(
                    "frame exceeded max embedded ActorRef decode quota ({})",
                    crate::codec::MAX_ACTOR_REFS_PER_DECODE
                ),
            );
            if scope.recorded_error.is_none() {
                scope.recorded_error = Some(err.clone());
            }
            return Err(err);
        }
        scope.remaining_actor_refs -= 1;
        Ok((scope.sys.internal_view(), scope.resolver.clone()))
    })?;

    let mut ctx = DecodeCtx::new(&sys);
    if let Some(resolver) = resolver {
        ctx = ctx.with_resolver(resolver);
    }
    match ctx.resolve_decoded_actor_ref::<P>(wire) {
        Ok(actor) => Ok(actor),
        Err(err) => {
            CURRENT_DECODE_SCOPE.with(|slot| {
                if let Some(scope) = slot.borrow_mut().as_mut()
                    && scope.recorded_error.is_none()
                {
                    scope.recorded_error = Some(err.clone());
                }
            });
            Err(err)
        }
    }
}

/// Serde traversal backed by wincode's default scalar and slice schemas.
///
/// RAF owns container traversal so it can account for depth, total collection
/// work, and zero-byte elements before exposing lengths to a Serde visitor.
pub struct SerdeWincodeCodec;

#[derive(Debug)]
struct Error(ActorError);
type ResultOf<T> = Result<T, Error>;

impl From<ActorError> for Error {
    fn from(e: ActorError) -> Self {
        Self(e)
    }
}
impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}
impl std::error::Error for Error {}
impl ser::Error for Error {
    fn custom<T: fmt::Display>(msg: T) -> Self {
        invalid(msg)
    }
}
impl de::Error for Error {
    fn custom<T: fmt::Display>(msg: T) -> Self {
        invalid(msg)
    }
}

#[cold]
fn invalid(msg: impl fmt::Display) -> Error {
    Error(ActorError::with_message(
        ErrorCode::SerializationFailed,
        msg.to_string(),
    ))
}

struct Encoder<'a, 'sys> {
    dst: &'a mut BytesMut,
    ctx: &'a mut EncodeCtx<'sys>,
    remaining_budget: usize,
    overflow: bool,
}

impl Encoder<'_, '_> {
    #[cold]
    #[inline(never)]
    fn fail_overflow(&mut self) -> Error {
        self.overflow = true;
        Error(ActorError::new(ErrorCode::FrameTooLarge))
    }

    #[inline(always)]
    fn reserve_budget(&mut self, bytes: usize) -> ResultOf<()> {
        if bytes > self.remaining_budget {
            return Err(self.fail_overflow());
        }
        self.remaining_budget -= bytes;
        Ok(())
    }

    #[inline(always)]
    fn write_fixed<const N: usize>(&mut self, bytes: &[u8; N]) -> ResultOf<()> {
        self.reserve_budget(N)?;
        super::wire_buf::put_fixed(self.dst, bytes);
        Ok(())
    }

    #[inline]
    fn write_slice(&mut self, bytes: &[u8]) -> ResultOf<()> {
        self.reserve_budget(bytes.len())?;
        super::wire_buf::put_bytes(self.dst, bytes);
        Ok(())
    }

    #[inline]
    fn write_len_and_bytes(&mut self, bytes: &[u8]) -> ResultOf<()> {
        let total = 8usize
            .checked_add(bytes.len())
            .ok_or_else(|| self.fail_overflow())?;
        self.reserve_budget(total)?;
        self.dst.reserve(total);
        super::wire_buf::put_u64_le(self.dst, bytes.len() as u64);
        super::wire_buf::put_bytes(self.dst, bytes);
        Ok(())
    }
}

// Fixed-size aggregates charge empty fields only when the entire aggregate
// is empty. Include enum tags, and keep the result independent of field order.
#[derive(Default)]
struct EmptyFields(usize);

impl EmptyFields {
    fn add(&mut self, still_empty: bool) -> ResultOf<()> {
        self.0 = self.0.saturating_add(1);
        if still_empty && self.0 > super::MAX_ZST_ELEMENTS_PER_DECODE {
            return Err(ActorError::new(ErrorCode::CollectionTooLarge).into());
        }
        Ok(())
    }
}

struct Compound<'a, 'b, 'sys> {
    encoder: &'a mut Encoder<'b, 'sys>,
    start: usize,
    empty: EmptyFields,
    remaining: Option<usize>,
    key_start: Option<usize>,
    need_prealloc: bool,
}

impl Drop for Compound<'_, '_, '_> {
    #[inline]
    fn drop(&mut self) {
        self.encoder.ctx.pop_depth();
    }
}

impl Compound<'_, '_, '_> {
    #[inline]
    fn prealloc_remaining(&mut self, sample_bytes: usize) {
        self.need_prealloc = false;
        if let Some(left) = self.remaining
            && left > 0
            && sample_bytes > 0
        {
            let est = left.saturating_mul(sample_bytes);
            // A short first item does not imply a fixed-width sequence. Bound
            // speculative growth even for options and small enum variants.
            let reserve = est.min(256 * 1024).min(self.encoder.remaining_budget);
            if reserve > 0 {
                self.encoder.dst.reserve(reserve);
            }
        }
    }

    #[inline]
    fn element<T: ?Sized + Serialize>(&mut self, value: &T) -> ResultOf<()> {
        let start = self.encoder.dst.len();
        if let Some(left) = &mut self.remaining {
            *left = left
                .checked_sub(1)
                .ok_or_else(|| invalid("too many sequence elements"))?;
        }
        value.serialize(&mut *self.encoder)?;
        let wrote = self.encoder.dst.len() - start;
        if wrote == 0 {
            if self.remaining.is_some() {
                self.encoder.ctx.consume_zst_budget(1)?;
            } else {
                self.empty.add(start == self.start)?;
            }
        } else if self.need_prealloc {
            self.prealloc_remaining(wrote);
        }
        Ok(())
    }

    #[inline]
    fn finish(self) -> ResultOf<()> {
        if self.remaining.is_some_and(|n| n != 0) || self.key_start.is_some() {
            return Err(invalid("incomplete collection"));
        }
        if self.empty.0 != 0 && self.encoder.dst.len() == self.start {
            self.encoder.ctx.consume_zst_budget(self.empty.0)?;
        }
        Ok(())
    }
}

impl<'b, 'sys> Encoder<'b, 'sys> {
    #[inline]
    fn group(
        &mut self,
        tag: Option<u32>,
        count: Option<usize>,
    ) -> ResultOf<Compound<'_, 'b, 'sys>> {
        let start = self.dst.len();
        self.ctx.push_depth()?;
        let group = Compound {
            encoder: self,
            start,
            empty: EmptyFields::default(),
            remaining: count,
            key_start: None,
            need_prealloc: count.is_some_and(|n| n > 1),
        };
        if let Some(id) = tag {
            group.encoder.write_fixed(&id.to_le_bytes())?;
        }
        if let Some(n) = count {
            group.encoder.ctx.consume_collection_elements(n)?;
            group.encoder.write_fixed(&(n as u64).to_le_bytes())?;
        }
        Ok(group)
    }
}

macro_rules! encode_le_scalars {
    ($($method:ident: $t:ty),+ $(,)?) => {$(
        #[inline]
        fn $method(self, value: $t) -> ResultOf<()> {
            self.write_fixed(&value.to_le_bytes())
        }
    )+};
}

impl<'a, 'b, 'sys> ser::Serializer for &'a mut Encoder<'b, 'sys> {
    type Ok = ();
    type Error = Error;
    type SerializeSeq = Compound<'a, 'b, 'sys>;
    type SerializeTuple = Self::SerializeSeq;
    type SerializeTupleStruct = Self::SerializeSeq;
    type SerializeTupleVariant = Self::SerializeSeq;
    type SerializeMap = Self::SerializeSeq;
    type SerializeStruct = Self::SerializeSeq;
    type SerializeStructVariant = Self::SerializeSeq;

    #[inline]
    fn is_human_readable(&self) -> bool {
        false
    }

    #[inline]
    fn serialize_bool(self, value: bool) -> ResultOf<()> {
        self.write_fixed(&[u8::from(value)])
    }

    #[inline]
    fn serialize_char(self, value: char) -> ResultOf<()> {
        let mut buf = [0u8; 4];
        let encoded = value.encode_utf8(&mut buf);
        self.write_slice(encoded.as_bytes())
    }

    encode_le_scalars! {
        serialize_u8: u8, serialize_u16: u16, serialize_u32: u32, serialize_u64: u64, serialize_u128: u128,
        serialize_i8: i8, serialize_i16: i16, serialize_i32: i32, serialize_i64: i64, serialize_i128: i128,
        serialize_f32: f32, serialize_f64: f64,
    }

    #[inline]
    fn serialize_str(self, value: &str) -> ResultOf<()> {
        self.ctx.consume_collection_elements(value.len())?;
        self.write_len_and_bytes(value.as_bytes())
    }
    #[inline]
    fn serialize_bytes(self, value: &[u8]) -> ResultOf<()> {
        self.ctx.consume_collection_elements(value.len())?;
        self.write_len_and_bytes(value)
    }
    #[inline]
    fn serialize_unit(self) -> ResultOf<()> {
        Ok(())
    }
    #[inline]
    fn serialize_unit_struct(self, _: &'static str) -> ResultOf<()> {
        Ok(())
    }
    #[inline]
    fn serialize_none(self) -> ResultOf<()> {
        self.ctx.check_fixed_depth(1)?;
        self.write_fixed(&[0u8])
    }
    #[inline]
    fn serialize_some<T: Serialize + ?Sized>(self, v: &T) -> ResultOf<()> {
        let g = self.group(None, None)?;
        g.encoder.write_fixed(&[1u8])?;
        v.serialize(&mut *g.encoder)
    }
    #[inline]
    fn serialize_newtype_struct<T: Serialize + ?Sized>(
        self,
        _: &'static str,
        v: &T,
    ) -> ResultOf<()> {
        let g = self.group(None, None)?;
        v.serialize(&mut *g.encoder)
    }
    #[inline]
    fn serialize_unit_variant(self, _: &'static str, id: u32, _: &'static str) -> ResultOf<()> {
        self.ctx.check_fixed_depth(1)?;
        self.write_fixed(&id.to_le_bytes())
    }
    #[inline]
    fn serialize_newtype_variant<T: Serialize + ?Sized>(
        self,
        _: &'static str,
        id: u32,
        _: &'static str,
        v: &T,
    ) -> ResultOf<()> {
        let g = self.group(Some(id), None)?;
        v.serialize(&mut *g.encoder)
    }
    #[inline]
    fn serialize_seq(self, len: Option<usize>) -> ResultOf<Self::SerializeSeq> {
        self.group(
            None,
            Some(len.ok_or_else(|| invalid("a sequence must have a length"))?),
        )
    }
    #[inline]
    fn serialize_map(self, len: Option<usize>) -> ResultOf<Self::SerializeMap> {
        self.serialize_seq(len)
    }
    #[inline]
    fn serialize_tuple(self, _: usize) -> ResultOf<Self::SerializeTuple> {
        self.group(None, None)
    }
    #[inline]
    fn serialize_tuple_struct(
        self,
        _: &'static str,
        _: usize,
    ) -> ResultOf<Self::SerializeTupleStruct> {
        self.group(None, None)
    }
    #[inline]
    fn serialize_tuple_variant(
        self,
        _: &'static str,
        id: u32,
        _: &'static str,
        _: usize,
    ) -> ResultOf<Self::SerializeTupleVariant> {
        self.group(Some(id), None)
    }
    #[inline]
    fn serialize_struct(self, _: &'static str, _: usize) -> ResultOf<Self::SerializeStruct> {
        self.group(None, None)
    }
    #[inline]
    fn serialize_struct_variant(
        self,
        _: &'static str,
        id: u32,
        _: &'static str,
        _: usize,
    ) -> ResultOf<Self::SerializeStructVariant> {
        self.group(Some(id), None)
    }
}

macro_rules! encode_compound {
    ($kind:ident, $method:ident $(, $field:ty)?) => {
        impl ser::$kind for Compound<'_, '_, '_> {
            type Ok = ();
            type Error = Error;
            #[inline]
            fn $method<T: Serialize + ?Sized>(&mut self, $(_: $field,)? value: &T) -> ResultOf<()> {
                self.element(value)
            }
            #[inline]
            fn end(self) -> ResultOf<()> { self.finish() }
        }
    };
}
encode_compound!(SerializeSeq, serialize_element);
encode_compound!(SerializeTuple, serialize_element);
encode_compound!(SerializeTupleStruct, serialize_field);
encode_compound!(SerializeTupleVariant, serialize_field);
encode_compound!(SerializeStruct, serialize_field, &'static str);
encode_compound!(SerializeStructVariant, serialize_field, &'static str);

impl ser::SerializeMap for Compound<'_, '_, '_> {
    type Ok = ();
    type Error = Error;
    #[inline]
    fn serialize_key<T: Serialize + ?Sized>(&mut self, key: &T) -> ResultOf<()> {
        if self.key_start.is_some() {
            return Err(invalid("missing map value"));
        }
        let left = self
            .remaining
            .as_mut()
            .ok_or_else(|| invalid("missing map length"))?;
        *left = left
            .checked_sub(1)
            .ok_or_else(|| invalid("too many map keys"))?;
        self.key_start = Some(self.encoder.dst.len());
        key.serialize(&mut *self.encoder)
    }
    #[inline]
    fn serialize_value<T: Serialize + ?Sized>(&mut self, value: &T) -> ResultOf<()> {
        let start = self
            .key_start
            .take()
            .ok_or_else(|| invalid("missing map key"))?;
        value.serialize(&mut *self.encoder)?;
        let wrote = self.encoder.dst.len() - start;
        if wrote == 0 {
            self.encoder.ctx.consume_zst_budget(1)?;
        } else if self.need_prealloc {
            self.prealloc_remaining(wrote);
        }
        Ok(())
    }
    #[inline]
    fn end(self) -> ResultOf<()> {
        self.finish()
    }
}
struct Decoder<'a, 'de, 'sys> {
    src: &'a mut &'de [u8],
    ctx: &'a mut DecodeCtx<'sys>,
}

impl<'de, 'sys> Decoder<'_, 'de, 'sys> {
    #[inline]
    fn get<T: SchemaRead<'de, DefaultConfig, Dst = T>>(&mut self) -> ResultOf<T> {
        T::get(&mut *self.src).map_err(invalid)
    }

    #[inline]
    fn count(&mut self) -> ResultOf<usize> {
        usize::try_from(super::wire_buf::get_u64_le(self.src)?)
            .map_err(|_| ActorError::new(ErrorCode::CollectionTooLarge).into())
    }

    #[inline]
    fn bytes(&mut self) -> ResultOf<&'de [u8]> {
        let count = self.count()?;
        self.ctx.check_collection_len(count, self.src.len(), 1)?;
        Ok(super::wire_buf::take_slice(self.src, count)?)
    }

    fn nested<T>(
        &mut self,
        f: impl FnOnce(&mut Decoder<'_, 'de, 'sys>) -> ResultOf<T>,
    ) -> ResultOf<T> {
        let src = &mut *self.src;
        self.ctx
            .enter_nested(|ctx| Ok(f(&mut Decoder { src, ctx })))?
    }

    fn sequence<V: de::Visitor<'de>>(
        &mut self,
        n: usize,
        start: Option<usize>,
        visitor: V,
    ) -> ResultOf<V::Value> {
        let mut items = Items {
            decoder: self,
            left: n,
            start,
            empty: EmptyFields::default(),
            key_start: None,
        };
        let result = visitor.visit_seq(&mut items)?;
        if items.left != 0 {
            return Err(invalid("incomplete sequence"));
        }
        if items.empty.0 != 0 && start == Some(items.decoder.src.len()) {
            items.decoder.ctx.consume_zst_budget(items.empty.0)?;
        }
        Ok(result)
    }
}

struct Items<'a, 'b, 'de, 'sys> {
    decoder: &'a mut Decoder<'b, 'de, 'sys>,
    left: usize,
    // Fixed aggregates include the enum tag when testing for zero-byte work.
    start: Option<usize>,
    empty: EmptyFields,
    key_start: Option<usize>,
}

impl<'de> de::SeqAccess<'de> for Items<'_, '_, 'de, '_> {
    type Error = Error;
    #[inline]
    fn next_element_seed<T: de::DeserializeSeed<'de>>(
        &mut self,
        seed: T,
    ) -> ResultOf<Option<T::Value>> {
        if self.left == 0 {
            return Ok(None);
        }
        self.left -= 1;
        let before = self.decoder.src.len();
        let item = seed.deserialize(&mut *self.decoder)?;
        if self.decoder.src.len() == before {
            if let Some(start) = self.start {
                self.empty.add(start == before)?;
            } else {
                self.decoder.ctx.consume_zst_budget(1)?;
            }
        }
        Ok(Some(item))
    }
    #[inline]
    fn size_hint(&self) -> Option<usize> {
        Some(self.left.min(self.decoder.src.len()))
    }
}

impl<'de> de::MapAccess<'de> for Items<'_, '_, 'de, '_> {
    type Error = Error;
    fn next_key_seed<K: de::DeserializeSeed<'de>>(
        &mut self,
        seed: K,
    ) -> ResultOf<Option<K::Value>> {
        if self.key_start.is_some() {
            return Err(invalid("missing map value"));
        }
        if self.left == 0 {
            return Ok(None);
        }
        self.left -= 1;
        self.key_start = Some(self.decoder.src.len());
        seed.deserialize(&mut *self.decoder).map(Some)
    }
    fn next_value_seed<V: de::DeserializeSeed<'de>>(&mut self, seed: V) -> ResultOf<V::Value> {
        let start = self
            .key_start
            .take()
            .ok_or_else(|| invalid("missing map key"))?;
        let value = seed.deserialize(&mut *self.decoder)?;
        if self.decoder.src.len() == start {
            self.decoder.ctx.consume_zst_budget(1)?;
        }
        Ok(value)
    }
    fn size_hint(&self) -> Option<usize> {
        Some(self.left.min(self.decoder.src.len()))
    }
}

struct Variant<'a, 'b, 'de, 'sys> {
    decoder: &'a mut Decoder<'b, 'de, 'sys>,
    start: usize,
}

impl<'de> de::EnumAccess<'de> for Variant<'_, '_, 'de, '_> {
    type Error = Error;
    type Variant = Self;
    #[inline]
    fn variant_seed<V: de::DeserializeSeed<'de>>(self, seed: V) -> ResultOf<(V::Value, Self)> {
        let id = super::wire_buf::get_u32_le(self.decoder.src)?;
        let tag = seed.deserialize(de::value::U32Deserializer::<Error>::new(id))?;
        Ok((tag, self))
    }
}

impl<'de> de::VariantAccess<'de> for Variant<'_, '_, 'de, '_> {
    type Error = Error;
    fn unit_variant(self) -> ResultOf<()> {
        Ok(())
    }
    fn newtype_variant_seed<T: de::DeserializeSeed<'de>>(self, seed: T) -> ResultOf<T::Value> {
        seed.deserialize(self.decoder)
    }
    fn tuple_variant<V: de::Visitor<'de>>(self, len: usize, visitor: V) -> ResultOf<V::Value> {
        self.decoder.sequence(len, Some(self.start), visitor)
    }
    fn struct_variant<V: de::Visitor<'de>>(
        self,
        fields: &'static [&'static str],
        visitor: V,
    ) -> ResultOf<V::Value> {
        self.tuple_variant(fields.len(), visitor)
    }
}

macro_rules! decode_wire_scalars {
    ($($method:ident => $visit:ident, $reader:ident),+ $(,)?) => {$(
        #[inline]
        fn $method<V: de::Visitor<'de>>(self, visitor: V) -> ResultOf<V::Value> {
            visitor.$visit(super::wire_buf::$reader(self.src)?)
        }
    )+};
}

impl<'de> de::Deserializer<'de> for &mut Decoder<'_, 'de, '_> {
    type Error = Error;
    #[inline]
    fn is_human_readable(&self) -> bool {
        false
    }
    fn deserialize_any<V: de::Visitor<'de>>(self, _: V) -> ResultOf<V::Value> {
        Err(invalid("wincode requires a concrete type"))
    }
    serde::forward_to_deserialize_any! {identifier ignored_any}
    #[inline]
    fn deserialize_bool<V: de::Visitor<'de>>(self, visitor: V) -> ResultOf<V::Value> {
        visitor.visit_bool(self.get()?)
    }
    #[inline]
    fn deserialize_char<V: de::Visitor<'de>>(self, visitor: V) -> ResultOf<V::Value> {
        visitor.visit_char(self.get()?)
    }
    decode_wire_scalars! {
        deserialize_i8 => visit_i8, get_i8,
        deserialize_i16 => visit_i16, get_i16_le,
        deserialize_i32 => visit_i32, get_i32_le,
        deserialize_i64 => visit_i64, get_i64_le,
        deserialize_i128 => visit_i128, get_i128_le,
        deserialize_u8 => visit_u8, get_u8,
        deserialize_u16 => visit_u16, get_u16_le,
        deserialize_u32 => visit_u32, get_u32_le,
        deserialize_u64 => visit_u64, get_u64_le,
        deserialize_u128 => visit_u128, get_u128_le,
        deserialize_f32 => visit_f32, get_f32_le,
        deserialize_f64 => visit_f64, get_f64_le,
    }

    #[inline]
    fn deserialize_bytes<V: de::Visitor<'de>>(self, v: V) -> ResultOf<V::Value> {
        v.visit_borrowed_bytes(self.bytes()?)
    }
    #[inline]
    fn deserialize_byte_buf<V: de::Visitor<'de>>(self, v: V) -> ResultOf<V::Value> {
        v.visit_byte_buf(self.bytes()?.to_vec())
    }
    #[inline]
    fn deserialize_str<V: de::Visitor<'de>>(self, v: V) -> ResultOf<V::Value> {
        v.visit_borrowed_str(super::wire_buf::validate_utf8(self.bytes()?).map_err(invalid)?)
    }
    #[inline]
    fn deserialize_string<V: de::Visitor<'de>>(self, v: V) -> ResultOf<V::Value> {
        v.visit_string(
            super::wire_buf::validate_utf8(self.bytes()?)
                .map_err(invalid)?
                .to_owned(),
        )
    }
    fn deserialize_unit<V: de::Visitor<'de>>(self, v: V) -> ResultOf<V::Value> {
        v.visit_unit()
    }
    fn deserialize_unit_struct<V: de::Visitor<'de>>(
        self,
        _: &'static str,
        v: V,
    ) -> ResultOf<V::Value> {
        v.visit_unit()
    }
    fn deserialize_option<V: de::Visitor<'de>>(self, v: V) -> ResultOf<V::Value> {
        self.nested(|d| match d.get::<u8>()? {
            0 => v.visit_none(),
            1 => v.visit_some(d),
            _ => Err(invalid("invalid option tag")),
        })
    }
    fn deserialize_newtype_struct<V: de::Visitor<'de>>(
        self,
        _: &'static str,
        v: V,
    ) -> ResultOf<V::Value> {
        self.nested(|d| v.visit_newtype_struct(d))
    }
    fn deserialize_seq<V: de::Visitor<'de>>(self, v: V) -> ResultOf<V::Value> {
        self.nested(|d| {
            let count = d.count()?;
            d.ctx.consume_collection_elements(count)?;
            d.sequence(count, None, v)
        })
    }
    fn deserialize_map<V: de::Visitor<'de>>(self, v: V) -> ResultOf<V::Value> {
        self.nested(|d| {
            let count = d.count()?;
            d.ctx.consume_collection_elements(count)?;
            let mut items = Items {
                decoder: d,
                left: count,
                start: None,
                empty: EmptyFields::default(),
                key_start: None,
            };
            let result = v.visit_map(&mut items)?;
            if items.left != 0 || items.key_start.is_some() {
                return Err(invalid("incomplete map"));
            }
            Ok(result)
        })
    }
    fn deserialize_tuple<V: de::Visitor<'de>>(self, n: usize, v: V) -> ResultOf<V::Value> {
        self.nested(|d| d.sequence(n, Some(d.src.len()), v))
    }
    fn deserialize_tuple_struct<V: de::Visitor<'de>>(
        self,
        _: &'static str,
        n: usize,
        v: V,
    ) -> ResultOf<V::Value> {
        self.deserialize_tuple(n, v)
    }
    fn deserialize_struct<V: de::Visitor<'de>>(
        self,
        _: &'static str,
        fields: &'static [&'static str],
        v: V,
    ) -> ResultOf<V::Value> {
        self.deserialize_tuple(fields.len(), v)
    }
    fn deserialize_enum<V: de::Visitor<'de>>(
        self,
        _: &'static str,
        _: &'static [&'static str],
        v: V,
    ) -> ResultOf<V::Value> {
        self.nested(|d| {
            v.visit_enum(Variant {
                start: d.src.len(),
                decoder: d,
            })
        })
    }
}

// Synchronize actor-reference budgets even when a custom Serde impl unwinds.
// Declared AFTER `EncodeScopeGuard`/`DecodeScopeGuard` so `Drop` reads from the
// active scope before the outer guard restores `prev`.
struct Encoding<'a, 'sys> {
    encoder: Encoder<'a, 'sys>,
    start: usize,
    committed: bool,
}
impl Drop for Encoding<'_, '_> {
    #[inline]
    fn drop(&mut self) {
        CURRENT_ENCODE_SCOPE.with(|slot| {
            if let Some(scope) = slot.borrow().as_ref() {
                self.encoder
                    .ctx
                    .set_remaining_actor_refs(scope.remaining_actor_refs);
            }
        });
        if !self.committed {
            self.encoder.dst.truncate(self.start);
        }
    }
}
struct Decoding<'a, 'sys> {
    ctx: &'a mut DecodeCtx<'sys>,
}
impl Drop for Decoding<'_, '_> {
    #[inline]
    fn drop(&mut self) {
        CURRENT_DECODE_SCOPE.with(|slot| {
            if let Some(scope) = slot.borrow().as_ref() {
                self.ctx
                    .set_remaining_actor_refs(scope.remaining_actor_refs);
            }
        });
    }
}

impl SerdeWincodeCodec {
    /// Encode an existing Serde value directly into the current frame.
    pub fn encode<T: Serialize + ?Sized>(
        value: &T,
        dst: &mut BytesMut,
        ctx: &mut EncodeCtx<'_>,
    ) -> Result<(), ActorError> {
        let _scope = EncodeScopeGuard::enter(ctx);
        let remaining_budget = ctx.remaining_frame_budget(dst);
        let mut run = Encoding {
            start: dst.len(),
            encoder: Encoder {
                dst,
                ctx,
                remaining_budget,
                overflow: false,
            },
            committed: false,
        };
        let result = value.serialize(&mut run.encoder);
        if run.encoder.overflow {
            return Err(ActorError::new(ErrorCode::FrameTooLarge));
        }
        let recorded = CURRENT_ENCODE_SCOPE.with(|slot| {
            slot.borrow_mut()
                .as_mut()
                .and_then(|s| s.recorded_error.take())
        });
        if let Some(e) = recorded {
            return Err(e);
        }
        result.map_err(|e| e.0)?;
        run.encoder.ctx.check_frame_budget(run.encoder.dst)?;
        run.committed = true;
        Ok(())
    }

    /// Decode one owned Serde value, advancing the input only on success.
    pub fn decode<T: DeserializeOwned>(
        src: &mut &[u8],
        ctx: &mut DecodeCtx<'_>,
    ) -> Result<T, ActorError> {
        if src.len() > ctx.max_frame_bytes() {
            return Err(ActorError::new(ErrorCode::FrameTooLarge));
        }
        let _scope = DecodeScopeGuard::enter(ctx);
        let run = Decoding { ctx };
        let mut remaining = *src;
        let result = T::deserialize(&mut Decoder {
            src: &mut remaining,
            ctx: run.ctx,
        });
        let recorded = CURRENT_DECODE_SCOPE.with(|slot| {
            slot.borrow_mut()
                .as_mut()
                .and_then(|s| s.recorded_error.take())
        });
        if let Some(e) = recorded {
            return Err(e);
        }
        let value = result.map_err(|e| e.0)?;
        *src = remaining;
        Ok(value)
    }
}

#[cfg(test)]
pub(super) fn encode_without_scope<T: Serialize>(
    value: &T,
    sys: &ActorSystem,
) -> Result<(), ActorError> {
    let mut dst = BytesMut::new();
    let mut ctx = EncodeCtx::new(sys);
    let remaining_budget = ctx.remaining_frame_budget(&dst);
    value
        .serialize(&mut Encoder {
            dst: &mut dst,
            ctx: &mut ctx,
            remaining_budget,
            overflow: false,
        })
        .map_err(|e| e.0)
}

#[cfg(test)]
mod tests {
    use serde::{Deserialize, Serialize};

    use super::*;
    use crate::config::ActorSystemConfig;

    #[derive(Debug, PartialEq, Serialize, Deserialize)]
    enum SampleEnum {
        Unit,
        Newtype(u64),
        Tuple(u32, String),
        Struct { flag: bool, count: i32 },
    }

    #[test]
    fn c3_serde_wincode_enum_variant_tag_roundtrip_and_truncated_rejection() {
        let sys = ActorSystem::new(ActorSystemConfig::default()).unwrap();
        let samples = [
            SampleEnum::Unit,
            SampleEnum::Newtype(0xDEAD_BEEF_CAFE_BABE),
            SampleEnum::Tuple(42, "hello".to_owned()),
            SampleEnum::Struct {
                flag: true,
                count: -7,
            },
        ];
        for sample in &samples {
            let mut buf = BytesMut::new();
            let mut enc = EncodeCtx::new(&sys);
            SerdeWincodeCodec::encode(sample, &mut buf, &mut enc).unwrap();
            let mut src = &buf[..];
            let mut dec = DecodeCtx::new(&sys);
            let decoded: SampleEnum = SerdeWincodeCodec::decode(&mut src, &mut dec).unwrap();
            assert!(src.is_empty());
            assert_eq!(&decoded, sample);
        }

        // Truncated 0..3 byte enum tags must cleanly fail with SerializationFailed.
        for truncated in [&[][..], &[0][..], &[0, 0][..], &[0, 0, 0][..]] {
            let mut src = truncated;
            let mut dec = DecodeCtx::new(&sys);
            let err = SerdeWincodeCodec::decode::<SampleEnum>(&mut src, &mut dec).unwrap_err();
            assert_eq!(err.code, ErrorCode::SerializationFailed);
        }

        sys.shutdown_blocking().unwrap();
    }
}
