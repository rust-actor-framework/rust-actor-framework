# 05. Serialization and Codecs

[← Previous: 04. Messaging and requests](04-messaging-and-requests.md) · [Documentation index](README.md) · [Next: 06. Distributed clusters, I/O brokers, and TLS security →](06-distributed-and-tls.md)

## 1. Selecting a remote codec

Enable `remote` and `macros` to generate the protocol bridge. Both peers must agree on the numeric codec ID. All three paths write into RAF frames using `EncodeCtx` and read through `DecodeCtx`.

| Protocol setting | ID | Payload contract | Use case |
|---|---:|---|---|
| `codec = "raf_binary"` | 1 | `WireEncode` and `WireDecode`, usually via `#[derive(WireCodec)]` | Recommended for new protocols, shared `Bytes` and actor handles |
| `codec = "wincode"` | 2 | `WincodePayload` with a native wincode schema and explicit validation | Reviewed, finite payloads and bulk numeric collections |
| `codec = "wincode_serde"` (default) | 3 | `serde::Serialize` and `serde::Deserialize` | Serde message types, embedded actor handles and default spawn arguments |

ID 0 remains unallocated; custom user-defined codecs can pick IDs outside the built-in `1..=3` range via `CodecId::new(...)`.

### Upgrading from 0.3.0

The original Serde codec, its macro selector, and the unused `CodecId::JSON` constant have been removed, and built-in codec IDs have been renumbered sequentially (`raf_binary = 1`, `wincode = 2`, `wincode_serde = 3`). For Serde-derived messages, omit the selector or use `codec = "wincode_serde"`. Rebuild and upgrade both endpoints together, including `raf_binary` peers and factories using the default `SpawnArgs` codec, because `0.3.0` peers used different numeric IDs (`1` for legacy Serde, `2` for `raf_binary`, `3` for `JSON`). Changing `min_compatible_version` cannot bridge a codec ID mismatch. Check any application-defined custom codec IDs against the built-in `1..=3` range.

### Native wincode

`WincodeCodec` writes the payload schema directly. RAF carries the variant ID in the frame header. Use unit variants or variants with one payload. Wrap named or multiple fields in a payload struct. For example, this protocol uses the built-in vector and scalar implementations.

```rust
use raf::prelude::*;

#[derive(Protocol)]
#[protocol(name = "example.stats", codec = "wincode", remote)]
enum Stats {
    #[request(reply = u64)]
    Sum(Vec<u32>),
    Flush,
}
```

For a custom schema, use wincode 0.6.3 with its `derive` feature. Implement `WincodePayload` with a matching input `View` and output schema. Check the maximum nesting depth, every length prefix, cumulative element quotas and available wire bytes **before** allocation. `WincodeCodec::check_collection` handles a default-format count and fixed-width elements. The default wincode configuration also limits individual preallocations to 4 MiB. See the [tested schemas](../../benches/support/codec_cases.rs) for nested structures, `>= 8 KiB` relative alignment hints (`WincodeCodec::bulk_align_hint`), and a zero-copy `Bytes` payload combining a borrowed receive view (`DecodeCtx::slice_or_copy`) with segmented trailing send (`WincodeCodec::encode_detached_tail`).

`WincodeCodec::encode` serializes directly into `BytesMut` spare capacity using wincode's trusted slice writer (committing `dst.len()` only after an exact full write) while keeping `native_wincode` `#![forbid(unsafe_code)]`. Protocols using `codec = "wincode"` also generate exact `encode_plan` / `reply_plan_for_variant` hints so outbound frames pre-size in one allocation, apply 32-byte relative alignment for eligible `>= 8 KiB` copied numeric slices, and detach trailing `>= 16 KiB` `Bytes` payloads on direct unicast connections (built-in for top-level `Bytes` and opt-in via `WincodePayload::MAY_DETACH_TAIL` for custom structs).

Native schemas require application review. Use `raf_binary` or `wincode_serde` for recursive data, collections of zero-width elements and embedded `ActorRef<P>`. The Serde bridge encodes the complete enum, checks its tag against the RAF header and manages resource limits during traversal. Its layout can differ from a native schema even for the same Rust type.

See the [public comparison benchmarks](../../performance/codecs.md) for measurement commands and limitations.

### `raf_binary` with Zero-Copy `Bytes`

```rust
use bytes::Bytes;
use raf::prelude::*;

/// Fixed-size fields can use direct fixed-layout encoding, while `Bytes`
/// can be decoded as a slice of the backing frame when retention rules allow it.
/// A trailing `Bytes` field of at least 16 KiB can also be sent as a
/// separate segment on a direct unicast connection.
#[derive(Clone, Debug, PartialEq, Eq, WireCodec)]
pub struct BlobUpload {
    pub object_id: u64,
    pub checksum: u32,
    pub payload: Bytes,
}

#[derive(Clone, Debug, PartialEq, Eq, WireCodec)]
pub struct UploadAck {
    pub accepted: bool,
}

#[derive(Protocol, Clone, Debug)]
#[protocol(
    name = "storage.blob_ingest",
    version = 1,
    codec = "raf_binary",
    remote
)]
pub enum IngestProto {
    #[request(reply = UploadAck)]
    Upload(BlobUpload),
}
```

#### `raf_binary` Framing and Fast-Path Characteristics

`raf_binary` uses codec ID 1 and keeps the same binary body wire layout for contiguous and segmented frames.

- **Capacity planning.** Derived protocols estimate the contiguous bytes needed for each outgoing frame. Variable-width collections can use sampled estimates. A short estimate allows the buffer to grow, and an oversized estimate falls back to a small initial allocation. The encoder checks actual frame and collection limits independently.
- **Relative alignment.** For eligible copied bulk numeric slices of at least 8 KiB with a known offset (`>= 8 KiB` for numeric `Vec` payloads and `8–16 KiB` for copied `Bytes`), the proxy adjusts the frame start so the source and destination addresses share the same remainder modulo 32. The adjustment adds no padding to the wire and avoids Broadwell 4K-aliasing on aligned 32-byte response frames.
- **Trailing bytes.** On direct unicast paths, an eligible final `Bytes` field of at least 16 KiB can share its storage with the outgoing frame. The encoder writes the length prefix into the header buffer. Plain TCP supports vectored writes. TLS may coalesce or encrypt the data into another buffer, and indirect routes or pre-connect queues may need contiguous frames.
- **Coalesced encoding and decoding.** Contiguous strings, `Bytes`, numeric `Vec<T>`, fixed-layout `Vec<Fixed>`, and fixed-KV `HashMap<K, V>` / `BTreeMap<K, V>` write their 4-byte length prefix and payload under one reservation; derived structs coalesce contiguous fixed-size prefix fields and use static nesting-depth checks where exact depth is known at compile time. Fixed-layout protocol variants and fixed-width vectors decode directly through `FixedBufReader` without redundant stack bounces, little-endian primitive arrays decode in one bulk copy, and UTF-8 validation skips validated ASCII chunks while preserving field-relative error offsets.

## 2. Handwritten `WireEncode` / `WireDecode` and Untrusted-Input Defense

Hostile network frames may declare enormous collection lengths or excessive recursion to trigger memory exhaustion or stack exhaustion. `WireCodec` and its explicit contexts enforce complementary limits:

1. **Frame byte budget**: The default `max_frame_size` is 16 MiB, with a 64 MiB hard ceiling and a separate 64 KiB handshake limit. Encoding checks reject oversized output, and frame decoding validates lengths before buffering an entire declared body.
2. **Bounded collection allocation**: `DecodeCtx::check_collection_len` enforces `MAX_COLLECTION_LEN = 1_000_000`, checks whether remaining bytes can satisfy `len * T::MIN_WIRE_BYTES`, and bounds speculative allocation before valid elements have been decoded.
3. **Zero-byte work budget**: Zero-wire-byte values such as `Vec<()>` consume a separate ZST budget, preventing tiny inputs from forcing very large decode loops.
4. **Nesting limit**: `DecodeCtx::enter_nested` and static fixed-layout depth checks enforce `MAX_NESTING_DEPTH = 32`.
5. **Embedded actor-reference quota**: A frame may contain only a bounded number of actor handles, limiting lazy-connection and proxy-allocation amplification.

For custom compact formats, implement `WireEncode` and `WireDecode` directly in safe Rust:

```rust
use bytes::BytesMut;
use raf::prelude::*;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CompactPoint {
    pub x: i32,
    pub y: i32,
}

impl WireEncode for CompactPoint {
    fn wire_size_hint(&self) -> usize {
        8
    }

    fn wire_encode(&self, dst: &mut BytesMut, ctx: &mut EncodeCtx<'_>) -> Result<(), ActorError> {
        ctx.check_additional_budget(dst, 8)?;
        self.x.wire_encode(dst, ctx)?;
        self.y.wire_encode(dst, ctx)?;
        Ok(())
    }
}

impl WireDecode for CompactPoint {
    fn wire_decode(src: &mut &[u8], ctx: &mut DecodeCtx<'_>) -> Result<Self, ActorError> {
        ctx.enter_nested(|ctx| {
            let x = i32::wire_decode(src, ctx)?;
            let y = i32::wire_decode(src, ctx)?;
            Ok(Self { x, y })
        })
    }
}
```

## 3. Custom Application Codecs

To integrate Protobuf (`prost`), MessagePack, JSON, or another application format:

- Keep the protocol on `codec = "raf_binary"` and carry the externally encoded payload in a `bytes::Bytes` field, or implement a custom remote codec integration.
- The `Bytes` approach retains RAF's frame validation, connection reuse, request correlation, timeout handling, and TLS/mTLS channel without introducing global type reflection.
- Protobuf and other schema libraries remain application-selected dependencies rather than mandatory RAF dependencies.

## 4. Cross-Node `ActorRef<P>` Serialization

With `raf_binary` or `wincode_serde`, `ActorRef<P>` can be carried in request parameters, one-way messages, and replies just like other supported values.

Encoding a local actor reference enforces these rules:

1. **Explicit export**: A newly spawned local actor is private by default. It must be exported through `sys.publish(...)` or `sys.publish_named(...)`, with a valid advertised listener, before its reference can be serialized for remote use. Otherwise encoding fails instead of fabricating an unreachable address.
2. **Identity and generation checks**: `WireActorRef` carries the actor address, protocol identity, export generation, advertised endpoint, and optional hostname. The connection handshake separately verifies the peer's `InstanceNonce`, preventing frames from an older process incarnation from being accepted as the current peer.
3. **Proxy resolution**: `DecodeCtx::decode_actor_ref` finds or creates the corresponding remote proxy. If the referenced third-party node is not connected yet, RAF initiates a coalesced background connection without blocking the current reader loop.

## 5. `ProtocolId`, `VariantId`, and Collision Detection

- **`ProtocolId` (`u64`)**: Generated deterministically from `#[protocol(name = "namespace.service")]` using `stable_protocol_id`. Each actor system maintains a protocol registry. Registering different protocol types with the same name or colliding identity produces a conflict error instead of silently combining them.
- **`VariantId` (`u32`)**: Generated from the variant identifier through `stable_variant_id`. `#[derive(Protocol)]` checks for collisions within the enum at compile time. To rename a variant while preserving its wire identity, pin the previous ID explicitly:

  ```rust,ignore
  #[variant(id = 0x1234_5678)]
  RenamedVariant(Payload)
  ```

Stable protocol names and explicit version boundaries are part of the distributed compatibility contract. Changing a name, variant ID, or field layout without considering existing peers can make old and new nodes incompatible.
