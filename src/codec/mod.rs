//! First-class wire codec pipeline: [`EncodeCtx`], [`DecodeCtx`],
//! [`WireEncode`], [`WireDecode`], [`RemoteProtocol`], [`RemoteRequestMessage`],
//! and [`SerdeWincodeCodec`].

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;

use bytes::{Bytes, BytesMut};

use crate::actor::ActorRef;
use crate::constants::{MAX_COLLECTION_LEN, MAX_NESTING_DEPTH};
use crate::error::{ActorError, ErrorCode, ExitReason};
use crate::id::{ActorAddr, ActorId, ExportGeneration, NodeId, ProtocolId, VariantId};
use crate::protocol::{Protocol, RequestMessage};
use crate::remote::{AdvertisedEndpoint, EndpointAddr, TransportKind};
use crate::runtime::ActorSystem;

pub(crate) mod binary;
mod native_wincode;
pub(crate) mod serde_wincode;
pub mod wire_buf;

pub use binary::{WireDecode, WireEncode};
pub use native_wincode::{WincodeCodec, WincodePayload};
pub use serde_wincode::SerdeWincodeCodec;

/// Minimum trailing [`Bytes`] payload length (`16 KiB`) at which unicast
/// `raf_binary` frames detach the trailing `Bytes` into an
/// `OutboundFrame::Segmented { header, payload }` for zero-copy `write_vectored`
/// / TLS streaming without incurring scatter-gather overhead on smaller frames.
pub(crate) const UNICAST_SEGMENTED_BYTES_THRESHOLD: usize = 16 * 1024;

/// Lower byte-length bound (`8 KiB`) for 32-byte relative source/destination
/// frame-start alignment on copied bulk primitive slices.
///
/// Full-frame outbound benchmarks confirm `4 KiB` regresses slightly due to
/// extra allocator/padding work, whereas `8 KiB` through `1 MiB` achieve
/// `+7%` to `+50%` gains on 32 B response frames (avoiding Broadwell
/// 4K-aliasing) and `+1%` to `+40%` on 54 B request frames with zero regressions.
pub(crate) const ALIGN_BULK_MIN_BYTES: usize = 8 * 1024;

/// Internal pre-sizing and alignment plan returned by `raf_binary` encoders so
/// outbound frame builders allocate the exact contiguous header + payload size
/// in one shot and apply 32-byte relative alignment for copied bulk primitive
/// slices of at least `8 KiB`.
#[doc(hidden)]
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct WireEncodePlan {
    /// Conservative contiguous byte length written into `dst` (excluding any
    /// trailing `Bytes` segment eligible for zero-copy detachment). `None` means
    /// unknown and falls back to the caller's default initial capacity.
    pub contiguous_hint: Option<usize>,
    /// Optional `(body_offset, src_ptr_mod_32)` alignment target when the
    /// payload contains a copied bulk little-endian primitive slice `>= 8 KiB`.
    pub align_target: Option<(usize, u8)>,
    /// Exact total `wincode::serialized_size` already computed by
    /// `WincodeCodec::encode_plan`, carried through the top-level outbound
    /// `EncodeCtx` so `WincodeCodec::encode` avoids a second O(N) walk on
    /// variable-width collections (such as `Vec<String>`).
    pub exact_wincode_size: Option<usize>,
    /// Length in bytes of an eligible trailing `>= 16 KiB` `Bytes` tail that was
    /// subtracted from `contiguous_hint` for segmented unicast framing. Non-segmented
    /// encoders (such as single-encode remote broadcast body caching) add this back
    /// via [`Self::full_contiguous_hint`] so they allocate once without reallocating (`GP2`).
    pub detached_tail_len: usize,
}

impl WireEncodePlan {
    #[inline]
    pub const fn new(contiguous_hint: Option<usize>, align_target: Option<(usize, u8)>) -> Self {
        Self {
            contiguous_hint,
            align_target,
            exact_wincode_size: None,
            detached_tail_len: 0,
        }
    }

    #[inline]
    pub const fn with_detached_tail(mut self, detached_tail_len: usize) -> Self {
        self.detached_tail_len = detached_tail_len;
        self
    }

    /// Returns the total contiguous body byte hint when tail detachment is
    /// disabled (e.g. `encode_broadcast_body`).
    #[inline]
    pub const fn full_contiguous_hint(&self) -> Option<usize> {
        match (self.exact_wincode_size, self.contiguous_hint) {
            (Some(exact), _) => Some(exact),
            (None, Some(hint)) => Some(hint.saturating_add(self.detached_tail_len)),
            (None, None) => None,
        }
    }
}

/// High flag bit (`0x80`) in [`WireActorRef`]'s transport byte indicating an
/// appended UTF-8 DNS hostname + port extension (backward-compatible with
/// `v0.1.x`, where only `0 = Tcp` and `1 = Tls` were emitted).
pub(crate) const WIRE_ACTOR_REF_FLAG_HOST_ADDR: u8 = 0x80;

/// Maximum canonical encoded wire length of a valid [`WireActorRef`] in bytes:
/// 29B fixed header + 2B host length + 253B max RFC 1123 hostname + 2B host port
/// + 1B IP tag + 16B IPv6 + 2B socket port = 305 bytes.
pub(crate) const MAX_WIRE_ACTOR_REF_BYTES: usize =
    29 + 2 + crate::remote::dns::MAX_HOSTNAME_LEN + 2 + 19;

/// Canonical wire representation of an exported [`ActorRef<P>`] (SPEC §12.3).
///
/// Pure IP endpoints (`advertised_host == None`) serialize identically
/// byte-for-byte with `v0.1.x`. Hostname-annotated endpoints set
/// [`WIRE_ACTOR_REF_FLAG_HOST_ADDR`] (`0x80`) in the transport byte and carry
/// a length-prefixed RFC 1123 hostname (`<= 253` bytes) + port alongside the
/// fallback `SocketAddr` so `AdvertisedEndpoint: Copy` stays 100% preserved.
#[derive(Clone, PartialEq, Eq, Debug)]
pub(crate) struct WireActorRef {
    pub(crate) addr: ActorAddr,
    pub(crate) protocol_id: ProtocolId,
    pub(crate) export_gen: ExportGeneration,
    pub(crate) endpoint: AdvertisedEndpoint,
    pub(crate) advertised_host: Option<(Arc<str>, u16)>,
}

impl WireActorRef {
    /// Returns the advertised DNS hostname and port if present.
    #[allow(dead_code)]
    #[inline]
    pub(crate) fn host(&self) -> Option<(&str, u16)> {
        self.advertised_host
            .as_ref()
            .map(|(h, port)| (h.as_ref(), *port))
    }

    /// Returns the preferred dial target (`EndpointAddr::Host` when an
    /// advertised hostname is attached, otherwise `EndpointAddr::Socket`).
    #[allow(dead_code)]
    #[inline]
    pub(crate) fn target_addr(&self) -> EndpointAddr {
        match &self.advertised_host {
            Some((host, port)) => EndpointAddr::Host {
                host: Arc::clone(host),
                port: *port,
            },
            None => EndpointAddr::Socket(self.endpoint.addr),
        }
    }

    /// Returns the exact canonical binary wire length of `self` in bytes.
    #[inline]
    pub(crate) fn encoded_len(&self) -> usize {
        let ip_tail_len = match self.endpoint.addr.ip() {
            IpAddr::V4(_) => 1 + 4 + 2,
            IpAddr::V6(_) => 1 + 16 + 2,
        };
        match &self.advertised_host {
            Some((host, _)) => 29 + 2 + host.len() + 2 + ip_tail_len,
            None => 29 + ip_tail_len,
        }
    }

    /// Encodes `self` into a caller-provided stack buffer without heap
    /// allocation (`G17-PERF-09`), returning the exact byte count written.
    ///
    /// Caller must ensure `out.len() >= self.encoded_len()`.
    pub(crate) fn encode_wire_slice(&self, out: &mut [u8]) -> usize {
        let base_transport = match self.endpoint.transport {
            TransportKind::Tcp => 0u8,
            TransportKind::Tls => 1u8,
        };
        let mut pos = 0usize;
        let mut write = |bytes: &[u8]| {
            out[pos..pos + bytes.len()].copy_from_slice(bytes);
            pos += bytes.len();
        };
        write(&self.addr.node_id.as_u64().to_le_bytes());
        write(&self.addr.actor_id.as_u64().to_le_bytes());
        write(&self.protocol_id.as_u64().to_le_bytes());
        write(&self.export_gen.as_u32().to_le_bytes());
        if let Some((ref host, host_port)) = self.advertised_host {
            let host_bytes = host.as_bytes();
            write(&[WIRE_ACTOR_REF_FLAG_HOST_ADDR | base_transport]);
            write(&(host_bytes.len() as u16).to_le_bytes());
            write(host_bytes);
            write(&host_port.to_le_bytes());
        } else {
            write(&[base_transport]);
        }
        match self.endpoint.addr.ip() {
            IpAddr::V4(v4) => {
                write(&[4u8]);
                write(&v4.octets());
            }
            IpAddr::V6(v6) => {
                write(&[6u8]);
                write(&v6.octets());
            }
        }
        write(&self.endpoint.addr.port().to_le_bytes());
        pos
    }

    /// Encodes `self` in compact little-endian binary layout directly into `dst`.
    ///
    /// When `self.advertised_host` is `None`, the emitted bytes are
    /// byte-for-byte identical to `v0.1.x` (36 B for IPv4, 48 B for IPv6).
    pub(crate) fn encode_wire(&self, dst: &mut BytesMut) {
        let base_transport = match self.endpoint.transport {
            TransportKind::Tcp => 0u8,
            TransportKind::Tls => 1u8,
        };
        let ip_tail_len = match self.endpoint.addr.ip() {
            IpAddr::V4(_) => 1 + 4 + 2,
            IpAddr::V6(_) => 1 + 16 + 2,
        };

        if let Some((ref host, host_port)) = self.advertised_host {
            let host_bytes = host.as_bytes();
            debug_assert!(
                !host_bytes.is_empty()
                    && host_bytes.len() <= crate::remote::dns::MAX_HOSTNAME_LEN
                    && host_port != 0
            );
            let total = 29 + 2 + host_bytes.len() + 2 + ip_tail_len;
            dst.reserve(total);
            wire_buf::write_fixed_with(dst, 31, |w| {
                w.put_u64_le(self.addr.node_id.as_u64());
                w.put_u64_le(self.addr.actor_id.as_u64());
                w.put_u64_le(self.protocol_id.as_u64());
                w.put_u32_le(self.export_gen.as_u32());
                w.put_u8(WIRE_ACTOR_REF_FLAG_HOST_ADDR | base_transport);
                w.put_u16_le(host_bytes.len() as u16);
            });
            dst.extend_from_slice(host_bytes);
            wire_buf::write_fixed_with(dst, 2 + ip_tail_len, |w| {
                w.put_u16_le(host_port);
                match self.endpoint.addr.ip() {
                    IpAddr::V4(v4) => {
                        w.put_u8(4u8);
                        w.put_fixed(&v4.octets());
                    }
                    IpAddr::V6(v6) => {
                        w.put_u8(6u8);
                        w.put_fixed(&v6.octets());
                    }
                }
                w.put_u16_le(self.endpoint.addr.port());
            });
            return;
        }

        let total = 29 + ip_tail_len;
        wire_buf::write_fixed_with(dst, total, |w| {
            w.put_u64_le(self.addr.node_id.as_u64());
            w.put_u64_le(self.addr.actor_id.as_u64());
            w.put_u64_le(self.protocol_id.as_u64());
            w.put_u32_le(self.export_gen.as_u32());
            w.put_u8(base_transport);
            match self.endpoint.addr.ip() {
                IpAddr::V4(v4) => {
                    w.put_u8(4u8);
                    w.put_fixed(&v4.octets());
                }
                IpAddr::V6(v6) => {
                    w.put_u8(6u8);
                    w.put_fixed(&v6.octets());
                }
            }
            w.put_u16_le(self.endpoint.addr.port());
        });
    }

    /// Decodes a `WireActorRef` from `src`, strictly validating reserved flag
    /// bits, hostname length (`1..=253`), UTF-8/RFC 1123 hostname charset, and
    /// non-zero host port when `FLAG_HOST_ADDR` (`0x80`) is set.
    pub(crate) fn decode_wire(src: &mut &[u8]) -> Result<Self, ActorError> {
        let mut hdr = wire_buf::FixedBufReader::take(src, 29)?;
        let node_id = NodeId::new(hdr.get_u64_le());
        let actor_id = ActorId::new(hdr.get_u64_le());
        let protocol_id = ProtocolId::new(hdr.get_u64_le());
        let export_gen = ExportGeneration::new(hdr.get_u32_le());
        let raw_transport = hdr.get_u8();

        if node_id == NodeId::INVALID {
            return Err(ActorError::with_message(
                ErrorCode::SerializationFailed,
                "invalid WireActorRef: NodeId::INVALID (0) is forbidden on wire",
            ));
        }
        if actor_id == ActorId::INVALID || actor_id.is_reserved_system() {
            return Err(ActorError::with_message(
                ErrorCode::SerializationFailed,
                format!(
                    "invalid WireActorRef: ActorId {} is invalid or reserved for system services",
                    actor_id.as_u64()
                ),
            ));
        }

        if raw_transport & !(WIRE_ACTOR_REF_FLAG_HOST_ADDR | 0x01) != 0 {
            return Err(ActorError::with_message(
                ErrorCode::SerializationFailed,
                format!("invalid WireActorRef transport/flags tag: 0x{raw_transport:02x}"),
            ));
        }
        let transport = if (raw_transport & 0x01) == 0 {
            TransportKind::Tcp
        } else {
            TransportKind::Tls
        };

        let advertised_host = if (raw_transport & WIRE_ACTOR_REF_FLAG_HOST_ADDR) != 0 {
            let host_len = usize::from(wire_buf::get_u16_le(src)?);
            if host_len == 0 || host_len > crate::remote::dns::MAX_HOSTNAME_LEN {
                return Err(ActorError::with_message(
                    ErrorCode::SerializationFailed,
                    format!(
                        "invalid WireActorRef hostname length {host_len}: must be in 1..={}",
                        crate::remote::dns::MAX_HOSTNAME_LEN
                    ),
                ));
            }
            let host_bytes = wire_buf::take_slice(src, host_len)?;
            let host_str = std::str::from_utf8(host_bytes).map_err(|_| {
                ActorError::with_message(
                    ErrorCode::SerializationFailed,
                    "invalid UTF-8 in WireActorRef hostname",
                )
            })?;
            crate::remote::dns::validate_wire_hostname(host_str)?;
            let host_port = wire_buf::get_u16_le(src)?;
            if host_port == 0 {
                return Err(ActorError::with_message(
                    ErrorCode::SerializationFailed,
                    "invalid WireActorRef advertised host port 0",
                ));
            }
            Some((Arc::<str>::from(host_str), host_port))
        } else {
            None
        };

        let ip_tag = wire_buf::get_u8(src)?;
        let ip = match ip_tag {
            4 => IpAddr::V4(Ipv4Addr::from(wire_buf::take_fixed::<4>(src)?)),
            6 => IpAddr::V6(Ipv6Addr::from(wire_buf::take_fixed::<16>(src)?)),
            other => {
                return Err(ActorError::with_message(
                    ErrorCode::SerializationFailed,
                    format!("invalid WireActorRef IP tag: {other}"),
                ));
            }
        };
        let port = wire_buf::get_u16_le(src)?;
        // Canonicalize IPv4-mapped IPv6 (`::ffff:a.b.c.d`) before security
        // validation so `::ffff:0.0.0.0`, `::ffff:224.0.0.1`, and
        // `::ffff:255.255.255.255` cannot bypass IPv4 checks (`R2-BUG-08`).
        let check_ip = match ip {
            IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(ip, IpAddr::V4),
            v4 => v4,
        };
        let is_broadcast = matches!(check_ip, IpAddr::V4(v4) if v4.is_broadcast());
        if check_ip.is_multicast() || is_broadcast {
            return Err(ActorError::with_message(
                ErrorCode::SerializationFailed,
                format!("invalid WireActorRef IP address: {ip} (multicast/broadcast forbidden)"),
            ));
        }
        if advertised_host.is_none() && (port == 0 || check_ip.is_unspecified()) {
            return Err(ActorError::with_message(
                ErrorCode::SerializationFailed,
                format!(
                    "invalid WireActorRef socket endpoint {ip}:{port} (unspecified IP or port 0 without advertised_host)"
                ),
            ));
        }
        Ok(Self {
            addr: ActorAddr::new(node_id, actor_id),
            protocol_id,
            export_gen,
            endpoint: AdvertisedEndpoint {
                addr: SocketAddr::new(ip, port),
                transport,
            },
            advertised_host,
        })
    }
}

impl serde::Serialize for WireActorRef {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let total = self.encoded_len();
        if total <= MAX_WIRE_ACTOR_REF_BYTES {
            let mut stack_buf = [0u8; MAX_WIRE_ACTOR_REF_BYTES];
            let len = self.encode_wire_slice(&mut stack_buf);
            debug_assert_eq!(len, total);
            return serializer.serialize_bytes(&stack_buf[..len]);
        }
        let mut buf = BytesMut::with_capacity(total);
        self.encode_wire(&mut buf);
        serializer.serialize_bytes(&buf)
    }
}

impl<'de> serde::Deserialize<'de> for WireActorRef {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct WireActorRefVisitor;

        impl<'de> serde::de::Visitor<'de> for WireActorRefVisitor {
            type Value = WireActorRef;

            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("canonical WireActorRef byte slice")
            }

            fn visit_bytes<E: serde::de::Error>(self, v: &[u8]) -> Result<Self::Value, E> {
                let mut rd = v;
                let wire = WireActorRef::decode_wire(&mut rd).map_err(E::custom)?;
                if !rd.is_empty() {
                    return Err(E::custom("trailing bytes in WireActorRef"));
                }
                Ok(wire)
            }

            fn visit_seq<A: serde::de::SeqAccess<'de>>(
                self,
                mut seq: A,
            ) -> Result<Self::Value, A::Error> {
                let mut buf =
                    Vec::with_capacity(seq.size_hint().unwrap_or(48).min(MAX_WIRE_ACTOR_REF_BYTES));
                while let Some(b) = seq.next_element::<u8>()? {
                    if buf.len() >= MAX_WIRE_ACTOR_REF_BYTES {
                        return Err(serde::de::Error::custom(
                            "WireActorRef exceeds maximum encoded length",
                        ));
                    }
                    buf.push(b);
                }
                let mut rd: &[u8] = &buf;
                let wire = WireActorRef::decode_wire(&mut rd).map_err(serde::de::Error::custom)?;
                if !rd.is_empty() {
                    return Err(serde::de::Error::custom("trailing bytes in WireActorRef"));
                }
                Ok(wire)
            }
        }

        deserializer.deserialize_bytes(WireActorRefVisitor)
    }
}

/// Validates and parses raw untrusted `WireActorRef` bytes (including
/// `FLAG_HOST_ADDR` hostname extension checks) without triggering outbound
/// network dials — intended for fuzz targets and corpus tests.
#[doc(hidden)]
pub fn validate_wire_actor_ref_bytes(src: &mut &[u8]) -> Result<(), ActorError> {
    WireActorRef::decode_wire(src).map(|_| ())
}

/// Internal pluggable resolver translating between live `ActorRef<P>` handles
/// and canonical [`WireActorRef`] metadata.
///
/// Wired to `ExportTable` in S22 and `ProxyRegistry` (`Ready` / non-blocking
/// `Connecting` third-node proxies) in S23/S25.
pub(crate) trait ActorRefWireResolver: Send + Sync + 'static {
    /// Looks up export metadata for `addr` (`protocol_id`).
    ///
    /// Returns `Err(ErrorCode::SerializationFailed)` when `addr` is a private
    /// unexported local actor (SPEC §12.3).
    fn resolve_for_encode(
        &self,
        addr: ActorAddr,
        protocol_id: ProtocolId,
    ) -> Result<WireActorRef, ActorError>;

    /// Validates whether a local actor `wire.addr` is currently exported at
    /// `wire.export_gen`. Returns `true` if live & matching export generation,
    /// `false` if already stopped or unpublished (causing `DecodeCtx` to return
    /// a stopped handle instead of failing the outer message!).
    fn verify_local_export(&self, wire: &WireActorRef) -> bool;
}

/// First-class encoding context passed directly to [`WireEncode`],
/// [`RemoteProtocol`], and [`SerdeWincodeCodec`] (zero-copy `BytesMut` pipeline).
pub struct EncodeCtx<'a> {
    sys: &'a ActorSystem,
    max_frame_bytes: usize,
    frame_start: usize,
    depth: u8,
    // Only the current frame owns a tail. A borrowed slot follows a scoped
    // encoder onto another thread without growing the standalone context.
    detached_tail: Option<&'a mut Option<(Bytes, usize)>>,
    planned_wincode_size: Option<usize>,
    remaining_elements: usize,
    remaining_zst_elements: u16,
    remaining_actor_refs: u16,
    resolver: Option<Arc<dyn ActorRefWireResolver>>,
}

const _: () = {
    assert!(MAX_ZST_ELEMENTS_PER_DECODE <= u16::MAX as usize);
    assert!(MAX_ACTOR_REFS_PER_DECODE <= u16::MAX as usize);
};

// Keep formatting and allocation off the inlined encode/decode paths.
#[cold]
#[inline(never)]
fn frame_too_large(size: usize, max: usize) -> ActorError {
    ActorError::with_message(
        ErrorCode::FrameTooLarge,
        format!("encoded frame length {size} exceeds max_frame_size {max}"),
    )
}

#[cold]
#[inline(never)]
fn nesting_too_deep() -> ActorError {
    ActorError::with_message(
        ErrorCode::NestingTooDeep,
        format!("wire payload exceeded max nesting depth ({MAX_NESTING_DEPTH})"),
    )
}

#[cold]
#[inline(never)]
fn decode_collection_too_large(len: usize, remaining: usize) -> ActorError {
    ActorError::with_message(
        ErrorCode::CollectionTooLarge,
        format!(
            "declared collection length {len} exceeds limit (max={MAX_COLLECTION_LEN}, remaining_budget={remaining})"
        ),
    )
}

#[cold]
#[inline(never)]
fn decode_collection_truncated(
    len: usize,
    min_required: usize,
    remaining_bytes: usize,
) -> ActorError {
    ActorError::with_message(
        ErrorCode::SerializationFailed,
        format!(
            "declared collection length {len} requires at least {min_required} bytes, only {remaining_bytes} remaining"
        ),
    )
}

#[cold]
#[inline(never)]
fn decode_zst_cap_exceeded(count: usize, remaining: usize) -> ActorError {
    ActorError::with_message(
        ErrorCode::CollectionTooLarge,
        format!(
            "zero-byte element count {count} exceeds remaining decode-wide ZST cap ({remaining})"
        ),
    )
}

#[cold]
#[inline(never)]
fn encode_zst_cap_exceeded(count: usize, remaining: usize) -> ActorError {
    ActorError::with_message(
        ErrorCode::CollectionTooLarge,
        format!(
            "zero-byte element count {count} exceeds remaining encode-wide ZST cap ({remaining})"
        ),
    )
}

impl<'a> EncodeCtx<'a> {
    /// Creates an `EncodeCtx` bound to `sys` using `sys.config().max_frame_size`
    /// and symmetrical security quotas matching [`DecodeCtx`] (`GLM-BUG-13`).
    #[inline]
    pub fn new(sys: &'a ActorSystem) -> Self {
        Self {
            sys,
            max_frame_bytes: sys.config().max_frame_size,
            frame_start: 0,
            depth: 0,
            detached_tail: None,
            planned_wincode_size: None,
            remaining_elements: MAX_COLLECTION_LEN,
            remaining_zst_elements: MAX_ZST_ELEMENTS_PER_DECODE as u16,
            remaining_actor_refs: MAX_ACTOR_REFS_PER_DECODE as u16,
            resolver: None,
        }
    }

    /// Attaches an exact precomputed `wincode::serialized_size` from the
    /// outbound frame plan so top-level `WincodeCodec::encode` avoids walking
    /// variable-width collections twice.
    #[inline]
    pub(crate) const fn with_planned_wincode_size(mut self, size: Option<usize>) -> Self {
        self.planned_wincode_size = size;
        self
    }

    /// Consumes the precomputed top-level wincode size, if present.
    #[inline]
    pub(crate) fn take_planned_wincode_size(&mut self) -> Option<usize> {
        self.planned_wincode_size.take()
    }

    /// Start a fresh accounting scope. Nested encoding, error and unwind
    /// cannot alter the parent context or consume another frame's tail.
    #[inline]
    pub(crate) fn for_frame<'frame>(
        &'frame mut self,
        start: usize,
        tail: Option<&'frame mut Option<(Bytes, usize)>>,
    ) -> EncodeCtx<'frame> {
        EncodeCtx {
            sys: self.sys,
            max_frame_bytes: self.max_frame_bytes,
            frame_start: start,
            depth: 0,
            detached_tail: tail,
            planned_wincode_size: self.planned_wincode_size.take(),
            remaining_elements: MAX_COLLECTION_LEN,
            remaining_zst_elements: MAX_ZST_ELEMENTS_PER_DECODE as u16,
            remaining_actor_refs: MAX_ACTOR_REFS_PER_DECODE as u16,
            resolver: self.resolver.clone(),
        }
    }

    /// Whether the current frame can accept one trailing segment.
    #[doc(hidden)]
    #[inline]
    pub const fn can_detach_tail(&self) -> bool {
        self.detached_tail.is_some()
    }

    /// Record a trailing payload and charge it against the frame byte limit.
    #[doc(hidden)]
    #[inline]
    pub fn set_detached_tail(
        &mut self,
        tail: Bytes,
        dst_len_after_prefix: usize,
    ) -> Result<(), ActorError> {
        let slot = self
            .detached_tail
            .take()
            .ok_or_else(|| ActorError::new(ErrorCode::SerializationFailed))?;
        let used = dst_len_after_prefix.saturating_sub(self.frame_start);
        let total = used.saturating_add(tail.len());
        if total > self.max_frame_bytes {
            return Err(frame_too_large(total, self.max_frame_bytes));
        }
        self.max_frame_bytes -= tail.len();
        *slot = Some((tail, dst_len_after_prefix));
        Ok(())
    }

    #[inline]
    pub(crate) fn remaining_actor_refs(&self) -> usize {
        usize::from(self.remaining_actor_refs)
    }

    #[inline]
    pub(crate) fn set_remaining_actor_refs(&mut self, rem: usize) {
        debug_assert!(rem <= MAX_ACTOR_REFS_PER_DECODE);
        self.remaining_actor_refs = rem as u16;
    }

    /// Consumes one embedded [`ActorRef<P>`] encode slot (`<= 256` per frame,
    /// matching [`DecodeCtx`] so an encoded frame can never trip receiver quota).
    #[inline]
    pub(crate) fn consume_actor_ref_budget(&mut self) -> Result<(), ActorError> {
        if self.remaining_actor_refs == 0 {
            return Err(ActorError::with_message(
                ErrorCode::CollectionTooLarge,
                format!(
                    "frame exceeded max embedded ActorRef encode quota ({MAX_ACTOR_REFS_PER_DECODE})"
                ),
            ));
        }
        self.remaining_actor_refs -= 1;
        Ok(())
    }

    /// Verifies that entering `additional_depth` static fixed-layout nesting
    /// levels stays within `MAX_NESTING_DEPTH` (`32`), symmetrical with [`DecodeCtx::check_fixed_depth`].
    #[inline]
    pub fn check_fixed_depth(&self, additional_depth: u8) -> Result<(), ActorError> {
        if usize::from(self.depth) + usize::from(additional_depth) > MAX_NESTING_DEPTH {
            return Err(nesting_too_deep());
        }
        Ok(())
    }

    #[inline]
    pub(crate) fn push_depth(&mut self) -> Result<(), ActorError> {
        if usize::from(self.depth) >= MAX_NESTING_DEPTH {
            return Err(nesting_too_deep());
        }
        self.depth += 1;
        Ok(())
    }

    #[inline]
    pub(crate) fn pop_depth(&mut self) {
        self.depth = self.depth.saturating_sub(1);
    }

    /// Enters one nested encoding level (`<= MAX_NESTING_DEPTH = 32`), returning
    /// [`ErrorCode::NestingTooDeep`] if the nesting ceiling is exceeded.
    #[inline]
    pub fn enter_nested<T>(
        &mut self,
        f: impl FnOnce(&mut Self) -> Result<T, ActorError>,
    ) -> Result<T, ActorError> {
        self.push_depth()?;
        struct EncodeDepthGuard<'a, 'b>(&'a mut EncodeCtx<'b>);
        impl Drop for EncodeDepthGuard<'_, '_> {
            #[inline]
            fn drop(&mut self) {
                self.0.pop_depth();
            }
        }
        let guard = EncodeDepthGuard(self);
        f(guard.0)
    }

    /// Enforces `MAX_COLLECTION_LEN` and decrements the frame-wide
    /// `remaining_elements` budget symmetrically with [`DecodeCtx`].
    #[doc(hidden)]
    #[inline]
    pub fn consume_collection_elements(&mut self, len: usize) -> Result<(), ActorError> {
        if len > MAX_COLLECTION_LEN || len > self.remaining_elements {
            #[cold]
            fn limit_exceeded(len: usize, remaining: usize) -> ActorError {
                ActorError::with_message(
                    ErrorCode::CollectionTooLarge,
                    format!(
                        "collection length {len} exceeds encode limit (max={MAX_COLLECTION_LEN}, remaining_budget={})",
                        remaining
                    ),
                )
            }
            return Err(limit_exceeded(len, self.remaining_elements));
        }
        self.remaining_elements -= len;
        Ok(())
    }

    /// Consumes `count` zero-byte elements from the frame-wide ZST cap (`4,096`),
    /// symmetrical with [`DecodeCtx::consume_zst_budget`].
    #[doc(hidden)]
    #[inline]
    pub fn consume_zst_budget(&mut self, count: usize) -> Result<(), ActorError> {
        if count > self.remaining_zst_elements() {
            return Err(encode_zst_cap_exceeded(
                count,
                self.remaining_zst_elements(),
            ));
        }
        self.remaining_zst_elements -= count as u16;
        Ok(())
    }

    #[inline]
    pub(crate) const fn remaining_zst_elements(&self) -> usize {
        self.remaining_zst_elements as usize
    }

    /// Attaches a custom [`ActorRefWireResolver`] (used by M4 `ExportTable` and
    /// codec unit tests).
    #[allow(dead_code)]
    #[inline]
    pub(crate) fn with_resolver(mut self, resolver: Arc<dyn ActorRefWireResolver>) -> Self {
        self.resolver = Some(resolver);
        self
    }

    /// Returns the owning [`ActorSystem`].
    #[inline]
    pub fn system(&self) -> &'a ActorSystem {
        self.sys
    }

    /// Returns the maximum permitted frame size in bytes.
    #[inline]
    pub const fn max_frame_bytes(&self) -> usize {
        self.max_frame_bytes
    }

    /// Returns the remaining byte budget available in the current frame.
    #[inline]
    pub fn remaining_frame_budget(&self, dst: &BytesMut) -> usize {
        self.max_frame_bytes
            .saturating_sub(dst.len().saturating_sub(self.frame_start))
    }

    /// Reserves `additional` bytes in `dst` strictly capped to the remaining
    /// frame budget, rejecting oversized exact writes BEFORE allocating memory.
    #[inline]
    pub fn check_and_reserve(
        &self,
        dst: &mut BytesMut,
        exact_additional: usize,
    ) -> Result<(), ActorError> {
        let projected = dst
            .len()
            .saturating_sub(self.frame_start)
            .saturating_add(exact_additional);
        if projected > self.max_frame_bytes {
            return Err(frame_too_large(projected, self.max_frame_bytes));
        }
        if exact_additional > 0 {
            dst.reserve(exact_additional);
        }
        Ok(())
    }

    /// Skip repeated size estimation in segmented unicast frames. The proxy
    /// has already reserved from the payload plan before opening the tail slot.
    /// Estimates are optional: each actual write still checks its byte budget
    /// and grows the buffer if a variable-width estimate was too small.
    #[doc(hidden)]
    #[inline]
    pub fn reserve_unplanned(&self, dst: &mut BytesMut, estimate: impl FnOnce() -> usize) {
        if self.detached_tail.is_none() {
            self.reserve_bounded(dst, estimate());
        }
    }

    /// Reserves up to `hint` bytes in `dst`, clamped to the remaining frame
    /// budget so an oversized size hint can never trigger unbounded allocation.
    #[inline]
    pub fn reserve_bounded(&self, dst: &mut BytesMut, hint: usize) {
        let capped = hint.min(self.remaining_frame_budget(dst));
        if capped > 0 {
            dst.reserve(capped);
        }
    }

    /// Returns the attached resolver (if any).
    #[inline]
    pub(crate) fn resolver_arc(&self) -> Option<Arc<dyn ActorRefWireResolver>> {
        self.resolver.clone()
    }

    /// Verifies that the current frame length (`dst.len() - frame_start`)
    /// has not exceeded `max_frame_bytes`.
    #[inline]
    pub fn check_frame_budget(&self, dst: &BytesMut) -> Result<(), ActorError> {
        let frame_len = dst.len().saturating_sub(self.frame_start);
        if frame_len > self.max_frame_bytes {
            return Err(frame_too_large(frame_len, self.max_frame_bytes));
        }
        Ok(())
    }

    /// Resolves export metadata for `actor` (failing with `SerializationFailed`
    /// for private unexported local actors).
    pub(crate) fn resolve_wire_actor_ref<P: Protocol>(
        &self,
        actor: &ActorRef<P>,
    ) -> Result<WireActorRef, ActorError> {
        if let Some(ref resolver) = self.resolver {
            return resolver.resolve_for_encode(actor.addr(), P::PROTOCOL_ID);
        }
        let addr = actor.addr();
        if addr.node_id == self.sys.node_id() {
            if !self.sys.is_owned_local_actor(actor) {
                return Err(ActorError::with_message(
                    ErrorCode::SerializationFailed,
                    format!(
                        "cannot serialize local ActorRef {addr} owned by a different ActorSystem"
                    ),
                ));
            }
            self.sys
                .remote_manager()
                .export_table()
                .resolve_for_encode(addr, P::PROTOCOL_ID)
        } else if let Some(wire) = actor.remote_wire_actor_ref() {
            Ok(wire)
        } else {
            self.sys
                .remote_manager()
                .proxy_registry()
                .resolve_for_encode(addr, P::PROTOCOL_ID)
        }
    }

    /// Rejects an upcoming `additional` write if the current frame length plus
    /// `additional` would exceed `self.max_frame_bytes`, preventing oversized
    /// upfront allocations.
    #[inline]
    pub fn check_additional_budget(
        &self,
        dst: &BytesMut,
        additional: usize,
    ) -> Result<(), ActorError> {
        let total = dst
            .len()
            .saturating_sub(self.frame_start)
            .saturating_add(additional);
        if total > self.max_frame_bytes {
            return Err(frame_too_large(total, self.max_frame_bytes));
        }
        Ok(())
    }

    /// Natively encodes an exported [`ActorRef<P>`] into `dst` (zero thread-local
    /// overhead on handwritten binary codecs).
    ///
    /// Rejects private unexported local actors immediately with
    /// [`ErrorCode::SerializationFailed`].
    pub fn encode_actor_ref<P: Protocol>(
        &mut self,
        dst: &mut BytesMut,
        actor: &ActorRef<P>,
    ) -> Result<(), ActorError> {
        self.consume_actor_ref_budget()?;
        let wire = self.resolve_wire_actor_ref(actor)?;
        self.check_additional_budget(dst, wire.encoded_len())?;
        wire.encode_wire(dst);
        self.check_frame_budget(dst)
    }
}

/// Decode-wide cumulative ceiling on zero-byte wire elements (`()`, `Vec<()>`,
/// nested `Vec<Vec<()>>`, etc.) preventing tiny-frame CPU amplification DoS.
const MAX_ZST_ELEMENTS_PER_DECODE: usize = 4_096;

/// Decode-wide cumulative ceiling on embedded [`ActorRef<P>`] handles per frame
/// preventing single-frame SSRF / lazy-dial amplification DoS.
pub(crate) const MAX_ACTOR_REFS_PER_DECODE: usize = 256;

/// First-class decoding context enforcing hard untrusted-input security limits
/// (32-level nesting depth, 1,000,000 collection element cap, 4,096 decode-wide
/// ZST element cap, 256 embedded `ActorRef` cap, remaining-byte pre-allocation
/// guard) and native [`ActorRef<P>`] resolution.
pub struct DecodeCtx<'a> {
    sys: &'a ActorSystem,
    max_frame_bytes: usize,
    depth: u8,
    remaining_elements: usize,
    remaining_zst_elements: usize,
    remaining_actor_refs: usize,
    backing_bytes: Option<Bytes>,
    resolver: Option<Arc<dyn ActorRefWireResolver>>,
}

impl<'a> DecodeCtx<'a> {
    /// Creates a fresh `DecodeCtx` anchored at depth `0` with full element budget.
    #[inline]
    pub fn new(sys: &'a ActorSystem) -> Self {
        Self {
            sys,
            max_frame_bytes: sys.config().max_frame_size,
            depth: 0,
            remaining_elements: MAX_COLLECTION_LEN,
            remaining_zst_elements: MAX_ZST_ELEMENTS_PER_DECODE,
            remaining_actor_refs: MAX_ACTOR_REFS_PER_DECODE,
            backing_bytes: None,
            resolver: None,
        }
    }

    #[inline]
    pub(crate) fn remaining_actor_refs(&self) -> usize {
        self.remaining_actor_refs
    }

    #[inline]
    pub(crate) fn set_remaining_actor_refs(&mut self, rem: usize) {
        self.remaining_actor_refs = rem;
    }

    #[inline]
    pub(crate) fn consume_actor_ref_budget(&mut self) -> Result<(), ActorError> {
        if self.remaining_actor_refs == 0 {
            return Err(ActorError::with_message(
                ErrorCode::CollectionTooLarge,
                format!(
                    "frame exceeded max embedded ActorRef decode quota ({MAX_ACTOR_REFS_PER_DECODE})"
                ),
            ));
        }
        self.remaining_actor_refs -= 1;
        Ok(())
    }

    /// Attaches the backing [`Bytes`] buffer of the current inbound frame so
    /// [`WireDecode`] for [`Bytes`] can return zero-copy sub-slices instead of
    /// allocating and copying payload bytes.
    #[inline]
    pub fn with_backing_bytes(mut self, bytes: Bytes) -> Self {
        self.backing_bytes = Some(bytes);
        self
    }

    /// Returns a zero-copy sub-slice of the attached backing [`Bytes`] when
    /// `subslice` lies strictly inside it (avoiding retaining huge backing
    /// frames for tiny sub-slices); otherwise copies `subslice` into a fresh
    /// [`Bytes`].
    #[inline]
    pub fn slice_or_copy(&self, subslice: &[u8]) -> Bytes {
        if subslice.is_empty() {
            return Bytes::new();
        }
        if let Some(ref backing) = self.backing_bytes {
            let backing_len = backing.len();
            // Bound slack memory retention: zero-copy slice ONLY when the
            // retained slack is <= 4 KiB OR the slice itself accounts for at
            // least 25% of the backing buffer (and is >= 256 B). Prevents a
            // cached 256 B field from pinning an entire 64 MiB inbound frame.
            let slack = backing_len.saturating_sub(subslice.len());
            let should_slice = slack <= 4096
                || (subslice.len() >= 256 && subslice.len().saturating_mul(4) >= backing_len);
            if should_slice {
                let base = backing.as_ptr().addr();
                let end = base.saturating_add(backing_len);
                let sub_start = subslice.as_ptr().addr();
                let sub_end = sub_start.saturating_add(subslice.len());
                if sub_start >= base && sub_end <= end {
                    let offset = sub_start - base;
                    return backing.slice(offset..offset + subslice.len());
                }
            }
        }
        Bytes::copy_from_slice(subslice)
    }

    /// Verifies that entering `additional_depth` static fixed-layout nesting
    /// levels stays within `MAX_NESTING_DEPTH` (`32`), without per-field depth
    /// counter mutation.
    #[inline]
    pub fn check_fixed_depth(&self, additional_depth: u8) -> Result<(), ActorError> {
        if usize::from(self.depth) + usize::from(additional_depth) > MAX_NESTING_DEPTH {
            return Err(nesting_too_deep());
        }
        Ok(())
    }

    /// Attaches a custom [`ActorRefWireResolver`] (used by M4 `ExportTable` /
    /// `ProxyRegistry` and codec unit tests).
    #[allow(dead_code)]
    #[inline]
    pub(crate) fn with_resolver(mut self, resolver: Arc<dyn ActorRefWireResolver>) -> Self {
        self.resolver = Some(resolver);
        self
    }

    /// Returns the owning [`ActorSystem`].
    #[inline]
    pub fn system(&self) -> &'a ActorSystem {
        self.sys
    }

    /// Returns the maximum frame size limit configured for this context.
    #[inline]
    pub const fn max_frame_bytes(&self) -> usize {
        self.max_frame_bytes
    }

    /// Returns the current structural nesting depth (`0..=MAX_NESTING_DEPTH`).
    #[inline]
    pub const fn depth(&self) -> u8 {
        self.depth
    }

    /// Returns the attached resolver (if any).
    #[inline]
    pub(crate) fn resolver_arc(&self) -> Option<Arc<dyn ActorRefWireResolver>> {
        self.resolver.clone()
    }

    /// Enters one nested decoding level (`<= MAX_NESTING_DEPTH = 32`), returning
    /// [`ErrorCode::NestingTooDeep`] if the nesting ceiling is exceeded.
    #[inline]
    pub fn enter_nested<T>(
        &mut self,
        f: impl FnOnce(&mut Self) -> Result<T, ActorError>,
    ) -> Result<T, ActorError> {
        if usize::from(self.depth) >= MAX_NESTING_DEPTH {
            return Err(nesting_too_deep());
        }
        struct DecodeDepthGuard<'a, 'b>(&'a mut DecodeCtx<'b>);
        impl Drop for DecodeDepthGuard<'_, '_> {
            #[inline]
            fn drop(&mut self) {
                self.0.depth -= 1;
            }
        }
        self.depth += 1;
        let guard = DecodeDepthGuard(self);
        f(guard.0)
    }

    /// Enforces BOTH the hard `MAX_COLLECTION_LEN` (`1,000,000`) element limit
    /// AND the remaining-bytes wire budget before any `Vec`/`String`/`HashMap`
    /// allocation occurs.
    ///
    /// For zero-sized wire elements (`min_elem_wire_bytes == 0`, e.g. `Vec<()>`),
    /// enforces a tighter `4,096`-element cap per collection so a 4-byte frame
    /// cannot force 1,000,000 empty decode iterations.
    #[inline]
    pub fn check_collection_len(
        &mut self,
        len: usize,
        remaining_bytes: usize,
        min_elem_wire_bytes: usize,
    ) -> Result<(), ActorError> {
        if len > MAX_COLLECTION_LEN || len > self.remaining_elements {
            return Err(decode_collection_too_large(len, self.remaining_elements));
        }
        if min_elem_wire_bytes == 0 {
            self.consume_zst_budget(len)?;
        } else {
            let min_required = len.saturating_mul(min_elem_wire_bytes);
            if min_required > remaining_bytes {
                return Err(decode_collection_truncated(
                    len,
                    min_required,
                    remaining_bytes,
                ));
            }
        }
        self.remaining_elements -= len;
        Ok(())
    }

    /// Enforces `MAX_COLLECTION_LEN` and decrements the decode-wide
    /// `remaining_elements` budget for variable-length elements whose static
    /// `MIN_WIRE_BYTES` is `0` (e.g., recursive `Box` structs or mixed
    /// ZST/non-ZST enums) without pre-charging the 4,096 ZST cap upfront (`R4-BUG-04`).
    #[doc(hidden)]
    #[inline]
    pub fn consume_collection_elements(&mut self, len: usize) -> Result<(), ActorError> {
        if len > MAX_COLLECTION_LEN || len > self.remaining_elements {
            return Err(decode_collection_too_large(len, self.remaining_elements));
        }
        self.remaining_elements -= len;
        Ok(())
    }

    /// Consumes `count` zero-byte elements from the decode-wide ZST cap
    /// (`MAX_ZST_ELEMENTS_PER_DECODE = 4_096`), preventing both flat `Vec<()>`
    /// and nested `Vec<Vec<()>>` CPU amplification attacks.
    #[doc(hidden)]
    #[inline]
    pub fn consume_zst_budget(&mut self, count: usize) -> Result<(), ActorError> {
        if count > self.remaining_zst_elements {
            return Err(decode_zst_cap_exceeded(count, self.remaining_zst_elements));
        }
        self.remaining_zst_elements -= count;
        Ok(())
    }

    /// Returns the remaining decode-wide zero-byte element budget.
    #[inline]
    pub(crate) const fn remaining_zst_elements(&self) -> usize {
        self.remaining_zst_elements
    }

    /// Resolves a decoded [`WireActorRef`] into an [`ActorRef<P>`] per SPEC §12.3:
    /// - Validates `wire.protocol_id == P::PROTOCOL_ID` (`ProtocolMismatch` on mismatch).
    /// - For local `ActorAddr.node_id == sys.node_id()`: verifies export generation
    ///   and looks up via weak `EndpointDirectory`. If already exited or unpublished,
    ///   recovers a **stopped handle** instead of failing the outer business message!
    /// - For remote nodes: wired to `ProxyRegistry` (`Ready` or non-blocking
    ///   `Connecting` proxy) in S23/S25.
    pub(crate) fn resolve_decoded_actor_ref<P: Protocol>(
        &mut self,
        wire: WireActorRef,
    ) -> Result<ActorRef<P>, ActorError> {
        self.consume_actor_ref_budget()?;
        if wire.protocol_id != P::PROTOCOL_ID {
            return Err(ActorError::with_message(
                ErrorCode::ProtocolMismatch,
                format!(
                    "decoded ActorRef protocol id {} does not match expected {} ({})",
                    wire.protocol_id,
                    P::PROTOCOL_ID,
                    P::WIRE_NAME
                ),
            ));
        }

        if wire.addr.node_id == self.sys.node_id() {
            let export_valid = match self.resolver.as_ref() {
                Some(r) => r.verify_local_export(&wire),
                None => self
                    .sys
                    .remote_manager()
                    .export_table()
                    .verify_local_export(&wire),
            };
            if export_valid && let Some(live) = self.sys.find::<P>(wire.addr) {
                return Ok(live);
            }
            // SPEC §12.3 / CAF `load_actor`: dead or unpublished local target
            // MUST recover as a stopped handle rather than failing the outer message!
            return Ok(ActorRef::stopped_local(
                wire.addr,
                ExitReason::Unknown,
                self.sys,
            ));
        }

        // Remote node: returns Ready proxy if connected, or synchronously
        // creates/reuses a non-blocking `Connecting` proxy + coalesced background
        // dial with post-handshake `NodeId` verification (SPEC §13 / Q75)!
        self.sys
            .remote_manager()
            .resolve_or_lazy_connect_proxy::<P>(self.sys, wire, P::encode_remote_variant)
    }

    /// Natively decodes an [`ActorRef<P>`] from `src` (zero thread-local overhead).
    pub fn decode_actor_ref<P: Protocol>(
        &mut self,
        src: &mut &[u8],
    ) -> Result<ActorRef<P>, ActorError> {
        let wire = WireActorRef::decode_wire(src)?;
        self.resolve_decoded_actor_ref::<P>(wire)
    }
}

/// Protocol-level static remote wire codec abstraction.
///
/// Shared identically by both `SerdeWincodeCodec` (`CodecId::WINCODE_SERDE`) and handwritten
/// high-performance binary codecs (`CodecId::RAF_BINARY`) over the same
/// zero-intermediate-copy `&mut BytesMut` frame pipeline.
pub trait RemoteProtocol: Protocol {
    /// Encodes `msg`'s variant payload directly into `dst` and returns its
    /// stable [`VariantId`].
    fn encode_variant(
        msg: &Self,
        dst: &mut BytesMut,
        ctx: &mut EncodeCtx<'_>,
    ) -> Result<VariantId, ActorError>;

    /// Decodes a protocol message variant identified by `variant_id` from `src`.
    fn decode_variant(
        variant_id: VariantId,
        src: &mut &[u8],
        ctx: &mut DecodeCtx<'_>,
    ) -> Result<Self, ActorError>;

    /// Version-aware variant decoder invoked when an inbound frame carries a peer
    /// `version` within `[Self::MIN_COMPATIBLE_VERSION, Self::PROTOCOL_VERSION]` (`S60`).
    ///
    /// Defaults to [`Self::decode_variant`] (zero boilerplate when newer protocol
    /// versions only append new variants); override for custom wire-format
    /// migrations across compatible versions.
    #[inline]
    fn decode_variant_for_version(
        version: crate::id::ProtocolVersion,
        variant_id: VariantId,
        src: &mut &[u8],
        ctx: &mut DecodeCtx<'_>,
    ) -> Result<Self, ActorError> {
        let _ = version;
        Self::decode_variant(variant_id, src, ctx)
    }

    /// Encodes a type-erased reply value (`&R`) produced for request variant
    /// `variant_id` directly into `dst`.
    ///
    /// Used by server-side `RemoteReplySink` so direct handler returns, deferred
    /// `ResponsePromise::deliver`, and cross-protocol `ResponsePromise::delegate`
    /// all encode replies with zero extra per-request trait bounds.
    fn encode_reply_for_variant(
        variant_id: VariantId,
        _reply: &dyn std::any::Any,
        _dst: &mut BytesMut,
        _ctx: &mut EncodeCtx<'_>,
    ) -> Result<(), ActorError> {
        Err(ActorError::with_message(
            ErrorCode::SerializationFailed,
            format!(
                "protocol `{}` has no remote reply encoder for variant {variant_id}",
                Self::WIRE_NAME
            ),
        ))
    }

    /// Pre-sizing and bulk-alignment plan for encoding `msg` into a remote
    /// frame (`None` falls back to the proxy's default initial capacity).
    #[doc(hidden)]
    #[inline]
    fn encode_plan(_msg: &Self) -> WireEncodePlan {
        WireEncodePlan::default()
    }

    /// Pre-sizing and bulk-alignment plan for encoding a type-erased reply
    /// produced for `variant_id` inside `RemoteReplySink`.
    #[doc(hidden)]
    #[inline]
    fn reply_plan_for_variant(
        _variant_id: VariantId,
        _reply: &dyn std::any::Any,
    ) -> WireEncodePlan {
        WireEncodePlan::default()
    }
}

/// Reply-type-scoped remote codec contract for `#[request(reply = R)]` messages.
///
/// Decoupled from the originating protocol `P`'s `VariantId` so cross-node,
/// cross-protocol `ResponsePromise::delegate` works transparently whenever `R`
/// matches (SPEC §5.3 & §12.3).
pub trait RemoteRequestMessage<P: RemoteProtocol>: RequestMessage<P> {
    /// Encodes the reply value directly into `dst`.
    fn encode_reply(
        reply: &Self::Reply,
        dst: &mut BytesMut,
        ctx: &mut EncodeCtx<'_>,
    ) -> Result<(), ActorError>;

    /// Decodes the reply value from `src`.
    fn decode_reply(src: &mut &[u8], ctx: &mut DecodeCtx<'_>) -> Result<Self::Reply, ActorError>;
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};
    use std::sync::{Arc, Mutex};

    use bytes::{Bytes, BytesMut};

    use super::*;
    use crate::actor::{Actor, Context, HandlerDispatch, ProtocolDispatch};
    use crate::config::ActorSystemConfig;
    use crate::error::{PanicError, RequestError, SendError};
    use crate::id::{CodecId, ProtocolVersion};
    use crate::protocol::{OneWayMessage, Payload, stable_protocol_id};
    use crate::request::anon_mail;
    use crate::request::promise::RawReplyRoute;

    #[derive(Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
    enum SampleProto {
        Ping(u32),
    }

    impl Protocol for SampleProto {
        const WIRE_NAME: &'static str = "raf.test.codec.sample";
        const PROTOCOL_ID: ProtocolId = stable_protocol_id(Self::WIRE_NAME);
        const PROTOCOL_VERSION: ProtocolVersion = ProtocolVersion::V1;
        const CODEC_ID: CodecId = CodecId::RAF_BINARY;
        type BlockingMessage = Self;
        fn into_blocking_message(payload: Payload<Self>, _: Option<RawReplyRoute>) -> Self {
            match payload {
                Payload::Owned(v) => v,
                Payload::Shared(_) => Self::Ping(0),
            }
        }
    }

    impl OneWayMessage<SampleProto> for SampleProto {
        fn into_protocol(self) -> SampleProto {
            self
        }
    }

    struct SampleActor;
    impl Actor for SampleActor {
        type Protocol = SampleProto;
    }
    impl ProtocolDispatch<SampleActor> for SampleProto {
        const IS_SYNC: bool = true;
        fn dispatch_sync(
            _: &mut SampleActor,
            _: &mut Context<SampleActor>,
            _: Payload<Self>,
            _: Option<RawReplyRoute>,
        ) {
        }
        async fn dispatch_async(
            _: &mut SampleActor,
            _: &mut Context<SampleActor>,
            _: Payload<Self>,
            _: Option<RawReplyRoute>,
        ) {
        }
    }
    // Compile check that SampleActor satisfies HandlerDispatch!
    const _: fn() = || {
        fn assert_hd<T: HandlerDispatch>() {}
        assert_hd::<SampleActor>();
    };

    #[derive(Debug)]
    enum WrongProto {
        Nope,
    }
    impl Protocol for WrongProto {
        const WIRE_NAME: &'static str = "raf.test.codec.wrong";
        const PROTOCOL_ID: ProtocolId = stable_protocol_id(Self::WIRE_NAME);
        const PROTOCOL_VERSION: ProtocolVersion = ProtocolVersion::V1;
        const CODEC_ID: CodecId = CodecId::RAF_BINARY;
        type BlockingMessage = Self;
        fn into_blocking_message(payload: Payload<Self>, _: Option<RawReplyRoute>) -> Self {
            match payload {
                Payload::Owned(v) => v,
                Payload::Shared(_) => Self::Nope,
            }
        }
    }

    struct MockExportResolver {
        exports: Mutex<HashMap<ActorAddr, WireActorRef>>,
    }

    impl MockExportResolver {
        fn new() -> Arc<Self> {
            Arc::new(Self {
                exports: Mutex::new(HashMap::new()),
            })
        }
        fn export(&self, wire: WireActorRef) {
            self.exports.lock().unwrap().insert(wire.addr, wire);
        }
        fn unexport(&self, addr: ActorAddr) {
            self.exports.lock().unwrap().remove(&addr);
        }
    }

    impl ActorRefWireResolver for MockExportResolver {
        fn resolve_for_encode(
            &self,
            addr: ActorAddr,
            protocol_id: ProtocolId,
        ) -> Result<WireActorRef, ActorError> {
            let guard = self.exports.lock().unwrap();
            let Some(wire) = guard.get(&addr) else {
                return Err(ActorError::with_message(
                    ErrorCode::SerializationFailed,
                    "actor is not exported",
                ));
            };
            if wire.protocol_id != protocol_id {
                return Err(ActorError::new(ErrorCode::ProtocolMismatch));
            }
            Ok(wire.clone())
        }

        fn verify_local_export(&self, wire: &WireActorRef) -> bool {
            self.exports
                .lock()
                .unwrap()
                .get(&wire.addr)
                .is_some_and(|cur| cur.export_gen == wire.export_gen)
        }
    }

    #[test]
    fn wire_buf_skip_and_backpatch_header_in_place() {
        let mut buf = BytesMut::new();
        let res = wire_buf::skip_header(&mut buf, 8);
        assert_eq!(buf.len(), 8);
        assert_eq!(res.payload_len(&buf), 0);

        wire_buf::put_u32_le(&mut buf, 0xCAFE_BABE);
        wire_buf::put_bytes(&mut buf, b"hello-raf");
        let plen = res.payload_len(&buf);
        assert_eq!(plen, 13);

        let mut hdr = [0u8; 8];
        hdr[0..4].copy_from_slice(&0x5241_4631u32.to_le_bytes());
        hdr[4..8].copy_from_slice(&(plen as u32).to_le_bytes());
        wire_buf::backpatch_header(&mut buf, res, &hdr);

        let mut rd: &[u8] = &buf;
        assert_eq!(wire_buf::get_u32_le(&mut rd).unwrap(), 0x5241_4631);
        assert_eq!(wire_buf::get_u32_le(&mut rd).unwrap(), 13);
        assert_eq!(wire_buf::get_u32_le(&mut rd).unwrap(), 0xCAFE_BABE);
        assert_eq!(wire_buf::take_slice(&mut rd, 9).unwrap(), b"hello-raf");
        assert!(rd.is_empty());

        // Truncated input returns clean SerializationFailed (zero panic)
        assert_eq!(
            wire_buf::get_u32_le(&mut rd).unwrap_err().code,
            ErrorCode::SerializationFailed
        );
    }

    #[tokio::test]
    async fn handwritten_wire_codec_roundtrips_core_types_and_enforces_security_limits() {
        let sys = ActorSystem::new(ActorSystemConfig::default()).unwrap();
        let mut buf = BytesMut::new();
        let mut enc = EncodeCtx::new(&sys);

        let tuple_val = (
            42u64,
            -7i32,
            true,
            "raf-binary".to_owned(),
            vec![1u16, 2, 3, 4],
            Some(Bytes::from_static(b"raw-slice")),
            Result::<u8, ActorError>::Err(ActorError::with_message(
                ErrorCode::Custom { domain: 3, code: 9 },
                "diag",
            )),
            ExitReason::Panic(PanicError::new("boom")),
        );
        tuple_val.wire_encode(&mut buf, &mut enc).unwrap();
        SendError::MailboxFull
            .wire_encode(&mut buf, &mut enc)
            .unwrap();
        RequestError::ActorUnpublished
            .wire_encode(&mut buf, &mut enc)
            .unwrap();

        let mut rd: &[u8] = &buf;
        let mut dec = DecodeCtx::new(&sys);
        let decoded = <(
            u64,
            i32,
            bool,
            String,
            Vec<u16>,
            Option<Bytes>,
            Result<u8, ActorError>,
            ExitReason,
        )>::wire_decode(&mut rd, &mut dec)
        .unwrap();
        assert_eq!(decoded, tuple_val);
        assert_eq!(
            SendError::wire_decode(&mut rd, &mut dec).unwrap(),
            SendError::MailboxFull
        );
        assert_eq!(
            RequestError::wire_decode(&mut rd, &mut dec).unwrap(),
            RequestError::ActorUnpublished
        );
        assert!(rd.is_empty());

        // 1. Nesting depth limit (32 levels max)
        let mut dec_depth = DecodeCtx::new(&sys);
        fn recurse(ctx: &mut DecodeCtx<'_>, n: usize) -> Result<(), ActorError> {
            if n == 0 {
                return Ok(());
            }
            ctx.enter_nested(|c| recurse(c, n - 1))
        }
        assert!(recurse(&mut dec_depth, MAX_NESTING_DEPTH).is_ok());
        assert_eq!(dec_depth.depth(), 0);
        assert_eq!(
            recurse(&mut dec_depth, MAX_NESTING_DEPTH + 1)
                .unwrap_err()
                .code,
            ErrorCode::NestingTooDeep
        );

        // 2. Collection length limit (> 1_000_000 -> CollectionTooLarge)
        let mut hostile_huge = BytesMut::new();
        wire_buf::put_u32_le(&mut hostile_huge, (MAX_COLLECTION_LEN as u32) + 1);
        let mut rd_huge: &[u8] = &hostile_huge;
        let mut dec_huge = DecodeCtx::new(&sys);
        assert_eq!(
            Vec::<u8>::wire_decode(&mut rd_huge, &mut dec_huge)
                .unwrap_err()
                .code,
            ErrorCode::CollectionTooLarge
        );

        // 3. Remaining-bytes guard: 4-byte buffer claiming 500,000 u64s MUST fail without OOM!
        let mut hostile_oom = BytesMut::new();
        wire_buf::put_u32_le(&mut hostile_oom, 500_000);
        let mut rd_oom: &[u8] = &hostile_oom;
        let mut dec_oom = DecodeCtx::new(&sys);
        assert_eq!(
            Vec::<u64>::wire_decode(&mut rd_oom, &mut dec_oom)
                .unwrap_err()
                .code,
            ErrorCode::SerializationFailed
        );

        sys.shutdown().await.unwrap();
    }

    #[tokio::test]
    async fn actor_ref_wire_and_wincode_serde_enforce_export_guard_and_dead_local_recovery() {
        #[derive(Debug, serde::Serialize, serde::Deserialize)]
        struct EnvelopeMsg {
            tag: u32,
            callback: ActorRef<SampleProto>,
        }

        let sys = ActorSystem::new(ActorSystemConfig::default()).unwrap();
        let actor = sys.spawn_ready(SampleActor).await.unwrap();

        // 1. Bare serde serialization outside RAF SerdeWincodeCodec MUST fail immediately!
        assert!(serde_wincode::encode_without_scope(&actor, &sys).is_err());

        // 2. Private unexported ActorRef MUST fail both WireEncode and SerdeWincodeCodec with SerializationFailed!
        let mut buf = BytesMut::new();
        let mut enc_priv = EncodeCtx::new(&sys);
        assert_eq!(
            actor.wire_encode(&mut buf, &mut enc_priv).unwrap_err().code,
            ErrorCode::SerializationFailed
        );
        assert_eq!(
            SerdeWincodeCodec::encode(&actor, &mut buf, &mut enc_priv)
                .unwrap_err()
                .code,
            ErrorCode::SerializationFailed
        );

        // 3. Exported ActorRef succeeds in BOTH handwritten WireCodec and SerdeWincodeCodec!
        let resolver = MockExportResolver::new();
        let ep = AdvertisedEndpoint::tcp(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 9000));
        resolver.export(WireActorRef {
            addr: actor.addr(),
            protocol_id: SampleProto::PROTOCOL_ID,
            export_gen: ExportGeneration::INITIAL,
            endpoint: ep,
            advertised_host: None,
        });

        // 3a. Handwritten WireEncode / WireDecode
        buf.clear();
        let mut enc_exp = EncodeCtx::new(&sys).with_resolver(resolver.clone());
        actor.wire_encode(&mut buf, &mut enc_exp).unwrap();

        // Wrong protocol decode -> ProtocolMismatch!
        let mut rd_wrong: &[u8] = &buf;
        let mut dec_wrong = DecodeCtx::new(&sys).with_resolver(resolver.clone());
        assert_eq!(
            ActorRef::<WrongProto>::wire_decode(&mut rd_wrong, &mut dec_wrong)
                .unwrap_err()
                .code,
            ErrorCode::ProtocolMismatch
        );

        // Correct protocol decode -> live ActorRef!
        let mut rd_ok: &[u8] = &buf;
        let mut dec_ok = DecodeCtx::new(&sys).with_resolver(resolver.clone());
        let decoded_live = ActorRef::<SampleProto>::wire_decode(&mut rd_ok, &mut dec_ok).unwrap();
        assert_eq!(decoded_live, actor);
        anon_mail(SampleProto::Ping(1)).send(&decoded_live).unwrap();

        // 3b. SerdeWincodeCodec transparent nested `ActorRef<P>` via RAII thread-local scope!
        let mut bc_buf = BytesMut::new();
        let msg = EnvelopeMsg {
            tag: 99,
            callback: actor.clone(),
        };
        SerdeWincodeCodec::encode(&msg, &mut bc_buf, &mut enc_exp).unwrap();

        let mut bc_rd: &[u8] = &bc_buf;
        let decoded_msg: EnvelopeMsg = SerdeWincodeCodec::decode(&mut bc_rd, &mut dec_ok).unwrap();
        assert_eq!(decoded_msg.tag, 99);
        assert_eq!(decoded_msg.callback, actor);
        assert!(bc_rd.is_empty());

        // Verify RAII guard cleaned up thread-local (bare serialize fails again!)
        assert!(serde_wincode::encode_without_scope(&actor, &sys).is_err());

        // 4. Unpublished / dead local ActorRef MUST recover as stopped handle (NOT fail outer msg!)
        resolver.unexport(actor.addr());
        let mut bc_rd2: &[u8] = &bc_buf;
        let recovered_msg: EnvelopeMsg =
            SerdeWincodeCodec::decode(&mut bc_rd2, &mut dec_ok).unwrap();
        assert_eq!(recovered_msg.tag, 99);
        assert_eq!(recovered_msg.callback.addr(), actor.addr());
        assert_eq!(
            anon_mail(SampleProto::Ping(2)).send(&recovered_msg.callback),
            Err(SendError::ActorStopped)
        );
        assert!(recovered_msg.callback.downgrade().upgrade().is_none());

        sys.shutdown().await.unwrap();
    }

    #[tokio::test]
    async fn bulk_le_slice_unaligned_roundtrip_and_bounds_miri_safe() {
        let sys = ActorSystem::new(ActorSystemConfig::default()).unwrap();
        let mut buf = BytesMut::new();
        let mut enc = EncodeCtx::new(&sys);

        // Deliberately write 1 leading byte so every subsequent multi-byte Vec
        // starts at an unaligned byte offset (offset 1 / 5 / ...)!
        0xAAu8.wire_encode(&mut buf, &mut enc).unwrap();
        let u16s: Vec<u16> = vec![1, 0x1234, u16::MAX, 42];
        let u64s: Vec<u64> = vec![0, 1, 0x0123_4567_89AB_CDEF, u64::MAX];
        let f64s: Vec<f64> = vec![0.0, -1.5, std::f64::consts::PI, 1e100];
        let bytes_vec: Vec<u8> = (0u8..=255).collect();

        u16s.wire_encode(&mut buf, &mut enc).unwrap();
        u64s.wire_encode(&mut buf, &mut enc).unwrap();
        f64s.wire_encode(&mut buf, &mut enc).unwrap();
        bytes_vec.wire_encode(&mut buf, &mut enc).unwrap();

        let mut rd: &[u8] = &buf;
        let mut dec = DecodeCtx::new(&sys);
        assert_eq!(u8::wire_decode(&mut rd, &mut dec).unwrap(), 0xAA);
        assert_eq!(Vec::<u16>::wire_decode(&mut rd, &mut dec).unwrap(), u16s);
        assert_eq!(Vec::<u64>::wire_decode(&mut rd, &mut dec).unwrap(), u64s);
        assert_eq!(Vec::<f64>::wire_decode(&mut rd, &mut dec).unwrap(), f64s);
        assert_eq!(
            Vec::<u8>::wire_decode(&mut rd, &mut dec).unwrap(),
            bytes_vec
        );
        assert!(rd.is_empty());

        // Truncated bulk u64 payload (claims 100 elements but only 8 bytes left) -> rejected before alloc!
        let mut forged = BytesMut::new();
        wire_buf::put_u32_le(&mut forged, 100);
        wire_buf::put_u64_le(&mut forged, 7);
        let mut forged_rd: &[u8] = &forged;
        assert_eq!(
            Vec::<u64>::wire_decode(&mut forged_rd, &mut dec)
                .unwrap_err()
                .code,
            ErrorCode::SerializationFailed
        );

        sys.shutdown().await.unwrap();
    }

    #[cfg(feature = "macros")]
    #[tokio::test]
    async fn derive_wire_codec_and_raf_binary_remote_protocol_without_serde() {
        use std::collections::BTreeMap;

        // Deliberately NO `serde::Serialize` / `serde::Deserialize` derives anywhere!
        #[derive(Clone, Debug, PartialEq, crate::WireCodec)]
        enum Side {
            Bid,
            Ask(u64),
            Custom { px: i64, qty: u32 },
        }

        #[derive(Clone, Debug, PartialEq, crate::WireCodec)]
        struct Level(f64, u32);

        #[derive(Clone, Debug, PartialEq, crate::WireCodec)]
        struct OrderUpdate {
            seq: u64,
            side: Side,
            note: Option<String>,
            levels: Vec<Level>,
            tags: BTreeMap<u32, String>,
        }

        #[derive(Clone, Debug, PartialEq, crate::WireCodec)]
        struct EchoOrderReq(OrderUpdate);

        #[derive(Clone, Debug, PartialEq, crate::WireCodec)]
        struct UnitMarker;

        #[derive(crate::Protocol, Clone, Debug, PartialEq)]
        #[protocol(
            name = "raf.test.s28.binary_proto",
            version = 1,
            codec = "raf_binary",
            remote
        )]
        enum BinaryOrderProto {
            #[request(reply = OrderUpdate)]
            EchoOrder(EchoOrderReq),
            Mark(UnitMarker),
            Flush,
            Pair(u64, String),
            Named {
                id: u32,
                ok: bool,
            },
        }

        let sys = ActorSystem::new(ActorSystemConfig::default()).unwrap();
        assert_eq!(BinaryOrderProto::CODEC_ID, CodecId::RAF_BINARY);

        let mut tags = BTreeMap::new();
        tags.insert(1, "alpha".to_owned());
        tags.insert(2, "beta".to_owned());
        let order = OrderUpdate {
            seq: 987_654_321,
            side: Side::Custom { px: -4200, qty: 15 },
            note: Some("zero-serde".to_owned()),
            levels: vec![Level(100.25, 10), Level(100.5, 25)],
            tags,
        };

        let mut buf = BytesMut::new();
        let mut enc = EncodeCtx::new(&sys);
        let vid = BinaryOrderProto::encode_variant(
            &BinaryOrderProto::EchoOrder(EchoOrderReq(order.clone())),
            &mut buf,
            &mut enc,
        )
        .unwrap();

        let mut rd: &[u8] = &buf;
        let mut dec = DecodeCtx::new(&sys);
        let decoded = BinaryOrderProto::decode_variant(vid, &mut rd, &mut dec).unwrap();
        assert_eq!(
            decoded,
            BinaryOrderProto::EchoOrder(EchoOrderReq(order.clone()))
        );
        assert!(rd.is_empty());

        // Reply encode/decode via RemoteRequestMessage + encode_reply_for_variant
        buf.clear();
        BinaryOrderProto::encode_reply_for_variant(vid, &order, &mut buf, &mut enc).unwrap();
        let mut rep_rd: &[u8] = &buf;
        let decoded_reply = <EchoOrderReq as RemoteRequestMessage<BinaryOrderProto>>::decode_reply(
            &mut rep_rd,
            &mut dec,
        )
        .unwrap();
        assert_eq!(decoded_reply, order);
        assert!(rep_rd.is_empty());

        // Unit, multi-tuple, and named one-way variants roundtrip cleanly
        for sample in [
            BinaryOrderProto::Mark(UnitMarker),
            BinaryOrderProto::Flush,
            BinaryOrderProto::Pair(77, "hi".to_owned()),
            BinaryOrderProto::Named { id: 9, ok: true },
        ] {
            buf.clear();
            let v = BinaryOrderProto::encode_variant(&sample, &mut buf, &mut enc).unwrap();
            let mut r: &[u8] = &buf;
            let got = BinaryOrderProto::decode_variant(v, &mut r, &mut dec).unwrap();
            assert_eq!(got, sample);
            assert!(r.is_empty());
        }

        // Invalid enum tag -> SerializationFailed (zero panic)
        let bad_tag = [99u8];
        let mut bad_rd: &[u8] = &bad_tag;
        assert_eq!(
            Side::wire_decode(&mut bad_rd, &mut dec).unwrap_err().code,
            ErrorCode::SerializationFailed
        );

        // Deeply nested recursive enum (> MAX_NESTING_DEPTH = 32) -> NestingTooDeep!
        #[derive(Debug, crate::WireCodec)]
        enum DeepNode {
            Leaf,
            Next(Box<DeepNode>),
        }
        let mut deep_bytes = vec![1u8; crate::constants::MAX_NESTING_DEPTH + 4];
        deep_bytes.push(0u8);
        let mut deep_rd: &[u8] = &deep_bytes;
        assert_eq!(
            DeepNode::wire_decode(&mut deep_rd, &mut dec)
                .unwrap_err()
                .code,
            ErrorCode::NestingTooDeep
        );

        sys.shutdown().await.unwrap();
    }

    #[tokio::test]
    async fn encode_decode_ctx_budgets_actor_ref_helpers_and_full_manual_type_matrix() {
        use std::collections::BTreeMap;
        use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
        use std::sync::Arc;

        let sys_small = ActorSystem::new(ActorSystemConfig {
            max_frame_size: 1024,
            ..Default::default()
        })
        .unwrap();

        // 1. EncodeCtx / DecodeCtx budget & helper API coverage
        let mut buf = BytesMut::new();
        let enc_small = EncodeCtx::new(&sys_small);
        assert_eq!(enc_small.max_frame_bytes(), 1024);
        assert_eq!(enc_small.remaining_frame_budget(&buf), 1024);
        enc_small.check_and_reserve(&mut buf, 32).unwrap();
        enc_small.reserve_bounded(&mut buf, 64);
        enc_small.check_frame_budget(&buf).unwrap();
        assert_eq!(
            enc_small
                .check_and_reserve(&mut buf, 2048)
                .unwrap_err()
                .code,
            ErrorCode::FrameTooLarge
        );

        let mut dec_small = DecodeCtx::new(&sys_small);
        assert_eq!(dec_small.max_frame_bytes(), 1024);
        dec_small.check_collection_len(10, 40, 4).unwrap();
        assert_eq!(
            dec_small
                .check_collection_len(MAX_COLLECTION_LEN + 1, 10, 1)
                .unwrap_err()
                .code,
            ErrorCode::CollectionTooLarge
        );
        assert_eq!(
            dec_small.check_collection_len(10, 16, 8).unwrap_err().code,
            ErrorCode::SerializationFailed
        );
        sys_small.shutdown().await.unwrap();

        let sys = ActorSystem::new(ActorSystemConfig::default()).unwrap();

        // Private actor fails `encode_actor_ref`, exported actor roundtrips via `decode_actor_ref`
        let private_actor = sys.spawn(SampleActor).unwrap();
        let mut ref_buf = BytesMut::new();
        let mut enc_full = EncodeCtx::new(&sys);
        assert_eq!(
            enc_full
                .encode_actor_ref(&mut ref_buf, &private_actor)
                .unwrap_err()
                .code,
            ErrorCode::SerializationFailed
        );
        private_actor.kill();

        let exported = sys.spawn(SampleActor).unwrap();
        let resolver = MockExportResolver::new();
        resolver.export(WireActorRef {
            addr: exported.addr(),
            export_gen: ExportGeneration::INITIAL,
            protocol_id: SampleProto::PROTOCOL_ID,
            endpoint: AdvertisedEndpoint::tcp(SocketAddr::new(
                IpAddr::V4(Ipv4Addr::LOCALHOST),
                7777,
            )),
            advertised_host: None,
        });
        let mut ar_buf = BytesMut::new();
        let mut ar_enc = EncodeCtx::new(&sys).with_resolver(Arc::clone(&resolver) as _);
        ar_enc.encode_actor_ref(&mut ar_buf, &exported).unwrap();
        let mut ar_rd: &[u8] = &ar_buf;
        let mut ar_dec = DecodeCtx::new(&sys).with_resolver(resolver as _);
        let decoded_ref: ActorRef<SampleProto> = ar_dec.decode_actor_ref(&mut ar_rd).unwrap();
        assert_eq!(decoded_ref.addr(), exported.addr());
        assert!(ar_rd.is_empty());

        // 2. Full `binary.rs` primitive, collection, and RAF domain type roundtrip matrix
        let mut mbuf = BytesMut::new();
        let mut menc = EncodeCtx::new(&sys);

        let v_unit = ();
        let v_i8 = -42i8;
        let v_i16 = -12_345i16;
        let v_i64 = -9_876_543_210i64;
        let v_i128 = -123_456_789_012_345_678_901i128;
        let v_u128 = 987_654_321_098_765_432_109u128;
        let v_f32 = 3.25f32;
        let v_f64 = -2.5f64;
        let v_arc_str: Arc<str> = Arc::from("arc-str-payload");
        let v_box = Box::new(99u32);
        let v_arr = [10u32, 20, 30, 40];
        let v_bmap: BTreeMap<String, u32> = [("a".to_owned(), 1), ("b".to_owned(), 2)].into();
        let v_t1 = (55u16,);
        let v_t2 = (1u8, 2u16);
        let v_t3 = (1u8, 2u16, 3u32);
        let v_t4 = (1u8, 2u16, 3u32, 4u64);
        let v_sock = SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 8443);
        let v_adv = crate::AdvertisedEndpoint::tls(v_sock);
        let v_down = crate::Down {
            source: exported.addr(),
            reason: ExitReason::Kill,
            monitor_id: crate::MonitorId::new(77),
        };
        let v_exit = crate::Exit {
            source: exported.addr(),
            reason: ExitReason::Normal,
        };
        let v_node_down = crate::NodeDown {
            node_id: sys.node_id(),
            error: ActorError::new(ErrorCode::RemoteLinkUnreachable),
        };

        v_unit.wire_encode(&mut mbuf, &mut menc).unwrap();
        v_i8.wire_encode(&mut mbuf, &mut menc).unwrap();
        v_i16.wire_encode(&mut mbuf, &mut menc).unwrap();
        v_i64.wire_encode(&mut mbuf, &mut menc).unwrap();
        v_i128.wire_encode(&mut mbuf, &mut menc).unwrap();
        v_u128.wire_encode(&mut mbuf, &mut menc).unwrap();
        v_f32.wire_encode(&mut mbuf, &mut menc).unwrap();
        v_f64.wire_encode(&mut mbuf, &mut menc).unwrap();
        v_arc_str.wire_encode(&mut mbuf, &mut menc).unwrap();
        v_box.wire_encode(&mut mbuf, &mut menc).unwrap();
        v_arr.wire_encode(&mut mbuf, &mut menc).unwrap();
        v_bmap.wire_encode(&mut mbuf, &mut menc).unwrap();
        v_t1.wire_encode(&mut mbuf, &mut menc).unwrap();
        v_t2.wire_encode(&mut mbuf, &mut menc).unwrap();
        v_t3.wire_encode(&mut mbuf, &mut menc).unwrap();
        v_t4.wire_encode(&mut mbuf, &mut menc).unwrap();
        v_adv.wire_encode(&mut mbuf, &mut menc).unwrap();
        v_down.wire_encode(&mut mbuf, &mut menc).unwrap();
        v_exit.wire_encode(&mut mbuf, &mut menc).unwrap();
        v_node_down.wire_encode(&mut mbuf, &mut menc).unwrap();

        let mut mrd: &[u8] = &mbuf;
        let mut mdec = DecodeCtx::new(&sys);
        <()>::wire_decode(&mut mrd, &mut mdec).unwrap();
        assert_eq!(i8::wire_decode(&mut mrd, &mut mdec).unwrap(), v_i8);
        assert_eq!(i16::wire_decode(&mut mrd, &mut mdec).unwrap(), v_i16);
        assert_eq!(i64::wire_decode(&mut mrd, &mut mdec).unwrap(), v_i64);
        assert_eq!(i128::wire_decode(&mut mrd, &mut mdec).unwrap(), v_i128);
        assert_eq!(u128::wire_decode(&mut mrd, &mut mdec).unwrap(), v_u128);
        assert_eq!(f32::wire_decode(&mut mrd, &mut mdec).unwrap(), v_f32);
        assert_eq!(f64::wire_decode(&mut mrd, &mut mdec).unwrap(), v_f64);
        assert_eq!(
            Arc::<str>::wire_decode(&mut mrd, &mut mdec).unwrap(),
            v_arc_str
        );
        assert_eq!(Box::<u32>::wire_decode(&mut mrd, &mut mdec).unwrap(), v_box);
        assert_eq!(<[u32; 4]>::wire_decode(&mut mrd, &mut mdec).unwrap(), v_arr);
        assert_eq!(
            BTreeMap::<String, u32>::wire_decode(&mut mrd, &mut mdec).unwrap(),
            v_bmap
        );
        assert_eq!(<(u16,)>::wire_decode(&mut mrd, &mut mdec).unwrap(), v_t1);
        assert_eq!(<(u8, u16)>::wire_decode(&mut mrd, &mut mdec).unwrap(), v_t2);
        assert_eq!(
            <(u8, u16, u32)>::wire_decode(&mut mrd, &mut mdec).unwrap(),
            v_t3
        );
        assert_eq!(
            <(u8, u16, u32, u64)>::wire_decode(&mut mrd, &mut mdec).unwrap(),
            v_t4
        );
        assert_eq!(
            crate::AdvertisedEndpoint::wire_decode(&mut mrd, &mut mdec).unwrap(),
            v_adv
        );
        assert_eq!(
            crate::Down::wire_decode(&mut mrd, &mut mdec).unwrap(),
            v_down
        );
        assert_eq!(
            crate::Exit::wire_decode(&mut mrd, &mut mdec).unwrap(),
            v_exit
        );
        assert_eq!(
            crate::NodeDown::wire_decode(&mut mrd, &mut mdec).unwrap(),
            v_node_down
        );
        assert!(mrd.is_empty());

        sys.shutdown().await.unwrap();
    }

    #[tokio::test]
    async fn zero_copy_bytes_decode_slices_backing_buffer_and_avoids_tiny_pin() {
        let sys = ActorSystem::with_handle(
            tokio::runtime::Handle::current(),
            ActorSystemConfig {
                max_frame_size: 2 * 1024 * 1024,
                ..Default::default()
            },
        )
        .unwrap();

        // 1. Large `Bytes` payload: decoded `Bytes` shares exact pointer inside frozen frame!
        let large_src = Bytes::from(vec![0x5Au8; 16 * 1024]);
        let mut buf = BytesMut::new();
        let mut enc = EncodeCtx::new(&sys);
        large_src.wire_encode(&mut buf, &mut enc).unwrap();
        let frame = buf.freeze();
        let expected_ptr = frame.as_ptr().wrapping_add(4);

        let mut rd: &[u8] = &frame;
        let mut dec = DecodeCtx::new(&sys).with_backing_bytes(frame.clone());
        let decoded = Bytes::wire_decode(&mut rd, &mut dec).unwrap();
        assert!(rd.is_empty());
        assert_eq!(decoded, large_src);
        assert_eq!(
            decoded.as_ptr().addr(),
            expected_ptr.addr(),
            "large Bytes must decode via zero-copy slice of backing buffer"
        );

        // 2. Small `Bytes` inside a small frame (<= 4 KiB): also zero-copy sliced.
        let small_src = Bytes::from_static(b"hello-zero-copy");
        let mut sbuf = BytesMut::new();
        let mut senc = EncodeCtx::new(&sys);
        small_src.wire_encode(&mut sbuf, &mut senc).unwrap();
        let sframe = sbuf.freeze();
        let mut srd: &[u8] = &sframe;
        let mut sdec = DecodeCtx::new(&sys).with_backing_bytes(sframe.clone());
        let sdecoded = Bytes::wire_decode(&mut srd, &mut sdec).unwrap();
        assert_eq!(sdecoded, small_src);
        assert_eq!(
            sdecoded.as_ptr().addr(),
            sframe.as_ptr().wrapping_add(4).addr()
        );

        // 3. Tiny 8-byte token inside a large 8 KiB frame: copies instead of pinning 8 KiB.
        let mut mixed_buf = BytesMut::new();
        let mut menc = EncodeCtx::new(&sys);
        Bytes::from_static(b"trace-01")
            .wire_encode(&mut mixed_buf, &mut menc)
            .unwrap();
        Bytes::from(vec![0xABu8; 8 * 1024])
            .wire_encode(&mut mixed_buf, &mut menc)
            .unwrap();
        let mixed_frame = mixed_buf.freeze();
        let mut mrd: &[u8] = &mixed_frame;
        let mut mdec = DecodeCtx::new(&sys).with_backing_bytes(mixed_frame.clone());
        let trace_id = Bytes::wire_decode(&mut mrd, &mut mdec).unwrap();
        let big_blob = Bytes::wire_decode(&mut mrd, &mut mdec).unwrap();
        assert_eq!(trace_id.as_ref(), b"trace-01");
        assert_ne!(
            trace_id.as_ptr().addr(),
            mixed_frame.as_ptr().wrapping_add(4).addr(),
            "tiny Bytes inside >4KiB frame should copy to avoid pinning large frame"
        );
        assert_eq!(
            big_blob.as_ptr().addr(),
            mixed_frame.as_ptr().wrapping_add(4 + 8 + 4).addr(),
            "large Bytes inside mixed frame must still zero-copy slice"
        );

        // 4. Without backing buffer: falls back cleanly to copy.
        let mut nrd: &[u8] = &sframe;
        let mut ndec = DecodeCtx::new(&sys);
        let ndecoded = Bytes::wire_decode(&mut nrd, &mut ndec).unwrap();
        assert_eq!(ndecoded, small_src);
        assert_ne!(
            ndecoded.as_ptr().addr(),
            sframe.as_ptr().wrapping_add(4).addr()
        );

        sys.shutdown().await.unwrap();
    }

    #[cfg(feature = "macros")]
    #[tokio::test]
    async fn fixed_layout_wire_codec_fast_path_and_bounds() {
        #[derive(Clone, Copy, PartialEq, Debug, crate::WireCodec)]
        #[wire_codec(crate = crate)]
        enum Side {
            Bid,
            Ask,
        }

        #[derive(Clone, Copy, PartialEq, Debug, crate::WireCodec)]
        #[wire_codec(crate = crate)]
        struct FixedLevel {
            price: f64,
            qty: u64,
            orders: u32,
            side: Side,
            active: bool,
        }

        #[derive(Clone, Copy, PartialEq, Debug, crate::WireCodec)]
        #[wire_codec(crate = crate)]
        struct FixedTuple(u64, u32, Side);

        #[derive(Clone, Copy, PartialEq, Debug, crate::WireCodec)]
        #[wire_codec(crate = crate)]
        struct EmptyNamed {}

        assert_eq!(<Side as WireEncode>::FIXED_WIRE_SIZE, Some(1));
        assert_eq!(<FixedLevel as WireEncode>::FIXED_WIRE_SIZE, Some(22));
        assert_eq!(<FixedLevel as WireDecode>::FIXED_WIRE_SIZE, Some(22));
        assert_eq!(<FixedTuple as WireEncode>::FIXED_WIRE_SIZE, Some(13));
        assert_eq!(<EmptyNamed as WireEncode>::FIXED_WIRE_SIZE, Some(0));

        let sys = ActorSystem::with_handle(
            tokio::runtime::Handle::current(),
            ActorSystemConfig::default(),
        )
        .unwrap();

        let levels = vec![
            FixedLevel {
                price: 101.5,
                qty: 500,
                orders: 7,
                side: Side::Bid,
                active: true,
            },
            FixedLevel {
                price: 102.25,
                qty: 900,
                orders: 11,
                side: Side::Ask,
                active: false,
            },
        ];
        let tuple = FixedTuple(99, 77, Side::Ask);
        let empty = EmptyNamed {};

        let mut buf = BytesMut::new();
        let mut enc = EncodeCtx::new(&sys);
        levels.wire_encode(&mut buf, &mut enc).unwrap();
        tuple.wire_encode(&mut buf, &mut enc).unwrap();
        empty.wire_encode(&mut buf, &mut enc).unwrap();
        assert_eq!(buf.len(), 4 + 2 * 22 + 13);

        let mut rd: &[u8] = &buf;
        let mut dec = DecodeCtx::new(&sys);
        assert_eq!(
            Vec::<FixedLevel>::wire_decode(&mut rd, &mut dec).unwrap(),
            levels
        );
        assert_eq!(FixedTuple::wire_decode(&mut rd, &mut dec).unwrap(), tuple);
        assert_eq!(EmptyNamed::wire_decode(&mut rd, &mut dec).unwrap(), empty);
        assert!(rd.is_empty());

        // Truncated input must return SerializationFailed without panic
        let mut short: &[u8] = &buf[4..4 + 21];
        let mut sdec = DecodeCtx::new(&sys);
        assert_eq!(
            FixedLevel::wire_decode(&mut short, &mut sdec)
                .unwrap_err()
                .code,
            ErrorCode::SerializationFailed
        );

        // Invalid boolean inside fixed struct must still be rejected
        let mut bad_bool = buf[4..4 + 22].to_vec();
        bad_bool[21] = 2;
        let mut brd: &[u8] = &bad_bool;
        let mut bdec = DecodeCtx::new(&sys);
        assert_eq!(
            FixedLevel::wire_decode(&mut brd, &mut bdec)
                .unwrap_err()
                .code,
            ErrorCode::SerializationFailed
        );

        // Nesting depth enforcement still triggers on fixed structs when depth >= 32
        let mut deep_dec = DecodeCtx::new(&sys);
        deep_dec.depth = crate::constants::MAX_NESTING_DEPTH as u8;
        let mut drd: &[u8] = &buf[4..4 + 22];
        assert_eq!(
            FixedLevel::wire_decode(&mut drd, &mut deep_dec)
                .unwrap_err()
                .code,
            ErrorCode::NestingTooDeep
        );

        sys.shutdown().await.unwrap();
    }

    #[test]
    fn v02_h05_wire_actor_ref_decode_wire_rejects_invalid_and_reserved_fields() {
        let valid_wire = WireActorRef {
            addr: ActorAddr::new(NodeId::new(10), ActorId::new(100)),
            protocol_id: crate::protocol::stable_protocol_id("raf.test.v02_h05"),
            export_gen: ExportGeneration::INITIAL,
            endpoint: AdvertisedEndpoint::tcp(SocketAddr::new(
                IpAddr::V4(Ipv4Addr::LOCALHOST),
                9000,
            )),
            advertised_host: None,
        };
        let mut buf = BytesMut::new();
        valid_wire.encode_wire(&mut buf);
        let mut rd: &[u8] = &buf;
        assert_eq!(WireActorRef::decode_wire(&mut rd).unwrap(), valid_wire);

        let bad_cases = [
            WireActorRef {
                addr: ActorAddr::new(NodeId::INVALID, ActorId::new(100)),
                ..valid_wire.clone()
            },
            WireActorRef {
                addr: ActorAddr::new(NodeId::new(10), ActorId::INVALID),
                ..valid_wire.clone()
            },
            WireActorRef {
                addr: ActorAddr::new(NodeId::new(10), ActorId::REGISTRY_SERV),
                ..valid_wire.clone()
            },
            WireActorRef {
                addr: ActorAddr::new(NodeId::new(10), ActorId::SPAWN_SERV),
                ..valid_wire.clone()
            },
            WireActorRef {
                addr: ActorAddr::new(NodeId::new(10), ActorId::new(3)),
                ..valid_wire.clone()
            },
            WireActorRef {
                endpoint: AdvertisedEndpoint::tcp(SocketAddr::new(
                    IpAddr::V4(Ipv4Addr::UNSPECIFIED),
                    9000,
                )),
                ..valid_wire.clone()
            },
            WireActorRef {
                endpoint: AdvertisedEndpoint::tcp(SocketAddr::new(
                    IpAddr::V4(Ipv4Addr::new(224, 0, 0, 1)),
                    9000,
                )),
                ..valid_wire.clone()
            },
            WireActorRef {
                endpoint: AdvertisedEndpoint::tcp(SocketAddr::new(
                    IpAddr::V4(Ipv4Addr::BROADCAST),
                    9000,
                )),
                ..valid_wire.clone()
            },
            WireActorRef {
                endpoint: AdvertisedEndpoint::tcp(SocketAddr::new(
                    IpAddr::V4(Ipv4Addr::LOCALHOST),
                    0,
                )),
                ..valid_wire.clone()
            },
        ];
        for bad in bad_cases {
            buf.clear();
            bad.encode_wire(&mut buf);
            let mut s: &[u8] = &buf;
            assert!(
                WireActorRef::decode_wire(&mut s).is_err(),
                "expected WireActorRef::decode_wire to reject {bad:?}"
            );
        }

        // Unspecified IP WITH advertised_host IS allowed (DNS target carries real host).
        let dns_wire = WireActorRef {
            endpoint: AdvertisedEndpoint::tcp(SocketAddr::new(
                IpAddr::V4(Ipv4Addr::UNSPECIFIED),
                0,
            )),
            advertised_host: Some((Arc::<str>::from("node.example.com"), 9000)),
            ..valid_wire
        };
        buf.clear();
        dns_wire.encode_wire(&mut buf);
        let mut s: &[u8] = &buf;
        assert_eq!(WireActorRef::decode_wire(&mut s).unwrap(), dns_wire);
    }

    #[cfg(feature = "macros")]
    #[tokio::test]
    async fn raf_binary_segmented_tail_alignment_plan_and_fast_decode_invariants() {
        use crate::mailbox::Priority;
        use crate::remote::frame::{FrameDecoder, WireFrame};
        use crate::request::MessageId;

        #[derive(Clone, Debug, PartialEq, crate::WireCodec)]
        struct TailBytesMsg {
            tag: u64,
            data: Bytes,
        }

        #[derive(Clone, Debug, PartialEq, crate::WireCodec)]
        struct MiddleBytesMsg {
            data: Bytes,
            trailer: u32,
        }

        #[derive(Clone, Debug, PartialEq, crate::WireCodec)]
        struct BulkNums {
            tag: u64,
            values: Vec<u32>,
        }

        #[derive(Clone, Debug, PartialEq, crate::WireCodec)]
        struct FixedRec {
            price: f64,
            qty: u64,
            orders: u32,
        }

        #[derive(crate::Protocol, Clone, Debug, PartialEq)]
        #[protocol(name = "raf.test.opt.segmented", codec = "raf_binary", remote)]
        enum OptProto {
            #[request(reply = TailBytesMsg)]
            Tail(TailBytesMsg),
            #[request(reply = MiddleBytesMsg)]
            Mid(MiddleBytesMsg),
            #[request(reply = BulkNums)]
            Nums(BulkNums),
        }

        let sys = ActorSystem::new(ActorSystemConfig {
            max_frame_size: 256 * 1024,
            ..Default::default()
        })
        .unwrap();

        // 1. Compile-time type classification checks
        const {
            assert!(TailBytesMsg::MAY_DETACH_TAIL);
            assert!(!MiddleBytesMsg::MAY_DETACH_TAIL);
            assert!(!BulkNums::MAY_DETACH_TAIL);
            assert!(BulkNums::MAY_HAVE_BULK_ALIGN);
            assert!(!FixedRec::MAY_HAVE_BULK_ALIGN);
        }

        // 2. Trailing Bytes below 16 KiB stays contiguous; >= 16 KiB detaches zero-copy
        //    and produces bit-for-bit identical wire bytes to contiguous framing.
        let small_msg = OptProto::Tail(TailBytesMsg {
            tag: 11,
            data: Bytes::from(vec![0x5Au8; UNICAST_SEGMENTED_BYTES_THRESHOLD - 1]),
        });
        let small_plan = small_msg.remote_wire_encode_plan();
        assert_eq!(
            small_plan.contiguous_hint,
            Some(8 + 4 + UNICAST_SEGMENTED_BYTES_THRESHOLD - 1)
        );
        // 16 KiB - 1 is inside [8 KiB, 16 KiB) copied Bytes window -> alignment active
        assert!(small_plan.align_target.is_some());

        let mut small_buf = BytesMut::new();
        let mut enc = EncodeCtx::new(&sys);
        let small_tail = WireFrame::encode_request_segmented_in_place(
            &mut small_buf,
            &mut enc,
            Some(ActorId::new(1)),
            ActorId::new(2),
            ExportGeneration::INITIAL,
            OptProto::PROTOCOL_ID,
            OptProto::PROTOCOL_VERSION,
            OptProto::CODEC_ID,
            MessageId::from_raw(7),
            Priority::Normal,
            |dst, ctx| OptProto::encode_variant(&small_msg, dst, ctx),
        )
        .unwrap();
        assert!(small_tail.is_none());

        let large_bytes = Bytes::from(
            (0..32_768usize)
                .map(|i| (i % 251) as u8)
                .collect::<Vec<_>>(),
        );
        let large_msg = OptProto::Tail(TailBytesMsg {
            tag: 99,
            data: large_bytes.clone(),
        });
        let large_plan = large_msg.remote_wire_encode_plan();
        assert_eq!(large_plan.contiguous_hint, Some(12));
        assert!(large_plan.align_target.is_none());

        let mut seg_hdr = BytesMut::with_capacity(54 + 12);
        let seg_tail = WireFrame::encode_request_segmented_in_place(
            &mut seg_hdr,
            &mut enc,
            Some(ActorId::new(1)),
            ActorId::new(2),
            ExportGeneration::INITIAL,
            OptProto::PROTOCOL_ID,
            OptProto::PROTOCOL_VERSION,
            OptProto::CODEC_ID,
            MessageId::from_raw(8),
            Priority::Normal,
            |dst, ctx| OptProto::encode_variant(&large_msg, dst, ctx),
        )
        .unwrap()
        .expect("trailing >= 16 KiB Bytes must detach");
        assert_eq!(seg_hdr.len(), 54 + 12);
        assert_eq!(seg_tail.as_ptr(), large_bytes.as_ptr());

        let mut contig_buf = BytesMut::new();
        WireFrame::encode_request_in_place(
            &mut contig_buf,
            &mut enc,
            Some(ActorId::new(1)),
            ActorId::new(2),
            ExportGeneration::INITIAL,
            OptProto::PROTOCOL_ID,
            OptProto::PROTOCOL_VERSION,
            OptProto::CODEC_ID,
            MessageId::from_raw(8),
            Priority::Normal,
            |dst, ctx| OptProto::encode_variant(&large_msg, dst, ctx),
        )
        .unwrap();

        let mut reassembled = Vec::with_capacity(seg_hdr.len() + seg_tail.len());
        reassembled.extend_from_slice(&seg_hdr);
        reassembled.extend_from_slice(&seg_tail);
        assert_eq!(reassembled, &contig_buf[..]);

        // Decode reassembled segmented frame through FrameDecoder + WireDecode
        let mut decoder = FrameDecoder::new(256 * 1024);
        decoder.push_bytes(&reassembled);
        let raw = decoder.try_decode_next().unwrap().unwrap();
        let mut dec = DecodeCtx::new(&sys);
        let WireFrame::Request(req) = WireFrame::decode_raw(raw, &mut dec).unwrap() else {
            panic!("expected Request frame");
        };
        let mut body_rd: &[u8] = &req.payload;
        let mut body_dec = DecodeCtx::new(&sys).with_backing_bytes(req.payload.clone());
        let decoded =
            OptProto::decode_variant(req.variant_id, &mut body_rd, &mut body_dec).unwrap();
        assert_eq!(decoded, large_msg);
        assert!(body_rd.is_empty());

        // 3. Middle Bytes (followed by trailer) MUST NOT detach
        let mid_msg = OptProto::Mid(MiddleBytesMsg {
            data: large_bytes.clone(),
            trailer: 0xDEAD_BEEF,
        });
        let mut mid_buf = BytesMut::new();
        let mid_tail = WireFrame::encode_request_segmented_in_place(
            &mut mid_buf,
            &mut enc,
            Some(ActorId::new(1)),
            ActorId::new(2),
            ExportGeneration::INITIAL,
            OptProto::PROTOCOL_ID,
            OptProto::PROTOCOL_VERSION,
            OptProto::CODEC_ID,
            MessageId::from_raw(9),
            Priority::Normal,
            |dst, ctx| OptProto::encode_variant(&mid_msg, dst, ctx),
        )
        .unwrap();
        assert!(mid_tail.is_none());

        // 4. Oversized detached tail enforces max_frame_size and rolls back dst cleanly
        let huge_msg = OptProto::Tail(TailBytesMsg {
            tag: 1,
            data: Bytes::from(vec![0u8; 300 * 1024]),
        });
        let mut err_buf = BytesMut::from(&b"keep"[..]);
        let err = WireFrame::encode_request_segmented_in_place(
            &mut err_buf,
            &mut enc,
            Some(ActorId::new(1)),
            ActorId::new(2),
            ExportGeneration::INITIAL,
            OptProto::PROTOCOL_ID,
            OptProto::PROTOCOL_VERSION,
            OptProto::CODEC_ID,
            MessageId::from_raw(10),
            Priority::Normal,
            |dst, ctx| OptProto::encode_variant(&huge_msg, dst, ctx),
        )
        .unwrap_err();
        assert_eq!(err.code, ErrorCode::FrameTooLarge);
        assert_eq!(&err_buf[..], b"keep");
        assert!(!enc.can_detach_tail());
        assert!(matches!(&huge_msg, OptProto::Tail(msg) if msg.data.is_unique()));

        // Verify unwind safety when a segmented body panics after detaching a tail
        drop((seg_tail, large_bytes, mid_msg));
        let mut panic_buf = BytesMut::from(&b"stay"[..]);
        let panic_res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _ = WireFrame::encode_request_segmented_in_place(
                &mut panic_buf,
                &mut enc,
                Some(ActorId::new(1)),
                ActorId::new(2),
                ExportGeneration::INITIAL,
                OptProto::PROTOCOL_ID,
                OptProto::PROTOCOL_VERSION,
                OptProto::CODEC_ID,
                MessageId::from_raw(11),
                Priority::Normal,
                |dst, ctx| {
                    let _ = OptProto::encode_variant(&large_msg, dst, ctx)?;
                    panic!("simulated post-detach unwind");
                },
            );
        }));
        assert!(panic_res.is_err());
        assert_eq!(&panic_buf[..], b"stay");
        assert!(!enc.can_detach_tail());
        assert!(matches!(&large_msg, OptProto::Tail(msg) if msg.data.is_unique()));
        assert_eq!(enc.max_frame_bytes(), 256 * 1024);

        // 5. Bulk alignment window covers copied bulk slices >= 8 KiB
        let nums_4k = BulkNums {
            tag: 1,
            values: vec![1u32; 1024],
        };
        let nums_8k = BulkNums {
            tag: 2,
            values: vec![2u32; 2048],
        };
        let nums_16k = BulkNums {
            tag: 3,
            values: vec![3u32; 4096],
        };
        let nums_64k = BulkNums {
            tag: 4,
            values: vec![4u32; 16384],
        };
        let nums_1m = BulkNums {
            tag: 5,
            values: vec![5u32; 262_144],
        };
        assert!(nums_4k.wire_encode_plan().align_target.is_none());
        assert_eq!(
            nums_8k.wire_encode_plan().align_target,
            Some((12, (nums_8k.values.as_ptr().addr() & 31) as u8))
        );
        assert_eq!(
            nums_16k.wire_encode_plan().align_target,
            Some((12, (nums_16k.values.as_ptr().addr() & 31) as u8))
        );
        assert_eq!(
            nums_64k.wire_encode_plan().align_target,
            Some((12, (nums_64k.values.as_ptr().addr() & 31) as u8))
        );
        assert_eq!(
            nums_1m.wire_encode_plan().align_target,
            Some((12, (nums_1m.values.as_ptr().addr() & 31) as u8))
        );

        // 6. Fast Vec<FixedStruct>, [u32; N], and UTF-8 String/Arc<str> roundtrips
        let recs: Vec<FixedRec> = (0..64)
            .map(|i| FixedRec {
                price: 100.0 + f64::from(i) * 0.25,
                qty: 1000 + u64::from(i),
                orders: i,
            })
            .collect();
        let arr: [u32; 32] = std::array::from_fn(|i| (i as u32).wrapping_mul(2654435761));
        let ascii_s = "A".repeat(140);
        let utf8_tail_s = format!("{}\u{4E2D}\u{6587}\u{1F680}", "x".repeat(130));
        let arc_s: Arc<str> = Arc::from(utf8_tail_s.as_str());

        let mut payload_buf = BytesMut::new();
        let mut enc2 = EncodeCtx::new(&sys);
        recs.wire_encode(&mut payload_buf, &mut enc2).unwrap();
        arr.wire_encode(&mut payload_buf, &mut enc2).unwrap();
        ascii_s.wire_encode(&mut payload_buf, &mut enc2).unwrap();
        utf8_tail_s
            .wire_encode(&mut payload_buf, &mut enc2)
            .unwrap();
        arc_s.wire_encode(&mut payload_buf, &mut enc2).unwrap();

        let mut rd: &[u8] = &payload_buf;
        let mut dec2 = DecodeCtx::new(&sys);
        assert_eq!(
            Vec::<FixedRec>::wire_decode(&mut rd, &mut dec2).unwrap(),
            recs
        );
        assert_eq!(<[u32; 32]>::wire_decode(&mut rd, &mut dec2).unwrap(), arr);
        assert_eq!(String::wire_decode(&mut rd, &mut dec2).unwrap(), ascii_s);
        assert_eq!(
            String::wire_decode(&mut rd, &mut dec2).unwrap(),
            utf8_tail_s
        );
        assert_eq!(Arc::<str>::wire_decode(&mut rd, &mut dec2).unwrap(), arc_s);
        assert!(rd.is_empty());

        sys.shutdown().await.unwrap();
    }

    #[cfg(feature = "macros")]
    #[tokio::test]
    async fn fixed_prefix_static_depth_and_fixed_kv_map_invariants() {
        use std::collections::{BTreeMap, HashMap};

        #[derive(Clone, Debug, PartialEq, crate::WireCodec)]
        enum LeafEnum {
            A,
            B(u64),
            C { x: i64 },
        }

        #[derive(Clone, Debug, PartialEq, crate::WireCodec)]
        struct PrefixStruct {
            a: u64,
            b: u32,
            flag: bool,
            tag: LeafEnum,
            vals: Vec<u32>,
        }

        #[derive(Clone, Debug, PartialEq, crate::WireCodec)]
        struct GenericPrefix<T>(u64, u32, T);

        #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, crate::WireCodec)]
        struct FixedKey {
            shard: u16,
            id: u64,
        }

        const {
            assert!(matches!(LeafEnum::EXACT_ENCODE_DEPTH, Some(1)));
            assert!(matches!(LeafEnum::EXACT_DECODE_DEPTH, Some(1)));
            assert!(matches!(PrefixStruct::EXACT_ENCODE_DEPTH, Some(2)));
            assert!(matches!(PrefixStruct::EXACT_DECODE_DEPTH, Some(2)));
            assert!(matches!(
                <GenericPrefix<Vec<u32>> as WireEncode>::EXACT_ENCODE_DEPTH,
                Some(2)
            ));
            assert!(matches!(
                <Option<String> as WireEncode>::EXACT_ENCODE_DEPTH,
                Some(1)
            ));
        }

        let sys = ActorSystem::new(ActorSystemConfig::default()).unwrap();

        // 1. Named & generic tuple fixed-prefix coalescing roundtrip + malformed prefix rejection
        let sample = PrefixStruct {
            a: 0x0102_0304_0506_0708,
            b: 42,
            flag: true,
            tag: LeafEnum::C { x: -99 },
            vals: vec![1, 2, 3, 4],
        };
        let gen_sample = GenericPrefix(99, 77, vec![10u32, 20, 30]);
        let mut buf = BytesMut::new();
        let mut enc = EncodeCtx::new(&sys);
        sample.wire_encode(&mut buf, &mut enc).unwrap();
        gen_sample.wire_encode(&mut buf, &mut enc).unwrap();
        assert_eq!(buf.len(), (8 + 4 + 1 + 9 + 4 + 16) + (8 + 4 + 4 + 12));

        let mut rd: &[u8] = &buf;
        let mut dec = DecodeCtx::new(&sys);
        assert_eq!(
            PrefixStruct::wire_decode(&mut rd, &mut dec).unwrap(),
            sample
        );
        assert_eq!(
            GenericPrefix::<Vec<u32>>::wire_decode(&mut rd, &mut dec).unwrap(),
            gen_sample
        );
        assert!(rd.is_empty());

        // Invalid boolean inside coalesced fixed prefix must still fail cleanly
        let mut bad_prefix = buf[..42].to_vec();
        bad_prefix[12] = 2; // invalid bool
        let mut bad_rd: &[u8] = &bad_prefix;
        assert_eq!(
            PrefixStruct::wire_decode(&mut bad_rd, &mut DecodeCtx::new(&sys))
                .unwrap_err()
                .code,
            ErrorCode::SerializationFailed
        );

        // 2. Exact MAX_NESTING_DEPTH boundary preserved (depth 30 ok, 31 rejected for depth-2 struct)
        let mut enc_ok = EncodeCtx::new(&sys);
        enc_ok.depth = (crate::constants::MAX_NESTING_DEPTH - 2) as u8;
        let mut dbuf = BytesMut::new();
        sample.wire_encode(&mut dbuf, &mut enc_ok).unwrap();

        let mut enc_too_deep = EncodeCtx::new(&sys);
        enc_too_deep.depth = (crate::constants::MAX_NESTING_DEPTH - 1) as u8;
        assert_eq!(
            sample
                .wire_encode(&mut BytesMut::new(), &mut enc_too_deep)
                .unwrap_err()
                .code,
            ErrorCode::NestingTooDeep
        );

        let mut dec_ok = DecodeCtx::new(&sys);
        dec_ok.depth = (crate::constants::MAX_NESTING_DEPTH - 2) as u8;
        let mut drd: &[u8] = &dbuf;
        assert_eq!(
            PrefixStruct::wire_decode(&mut drd, &mut dec_ok).unwrap(),
            sample
        );

        let mut dec_too_deep = DecodeCtx::new(&sys);
        dec_too_deep.depth = (crate::constants::MAX_NESTING_DEPTH - 1) as u8;
        let mut drd2: &[u8] = &dbuf;
        assert_eq!(
            PrefixStruct::wire_decode(&mut drd2, &mut dec_too_deep)
                .unwrap_err()
                .code,
            ErrorCode::NestingTooDeep
        );

        // 3. Fixed-KV HashMap & BTreeMap fast path (primitives, structs, empty, truncated, depth)
        let hm: HashMap<FixedKey, u64> = (0..64u64)
            .map(|i| {
                (
                    FixedKey {
                        shard: i as u16,
                        id: i * 17,
                    },
                    i * 100,
                )
            })
            .collect();
        let bm: BTreeMap<u64, FixedKey> = (0..64u64)
            .map(|i| {
                (
                    i * 13,
                    FixedKey {
                        shard: i as u16,
                        id: i + 1,
                    },
                )
            })
            .collect();
        let empty_hm: HashMap<u64, u64> = HashMap::new();
        let empty_bm: BTreeMap<u64, u64> = BTreeMap::new();

        let mut mbuf = BytesMut::new();
        let mut menc = EncodeCtx::new(&sys);
        hm.wire_encode(&mut mbuf, &mut menc).unwrap();
        bm.wire_encode(&mut mbuf, &mut menc).unwrap();
        empty_hm.wire_encode(&mut mbuf, &mut menc).unwrap();
        empty_bm.wire_encode(&mut mbuf, &mut menc).unwrap();

        let mut mrd: &[u8] = &mbuf;
        let mut mdec = DecodeCtx::new(&sys);
        assert_eq!(
            HashMap::<FixedKey, u64>::wire_decode(&mut mrd, &mut mdec).unwrap(),
            hm
        );
        assert_eq!(
            BTreeMap::<u64, FixedKey>::wire_decode(&mut mrd, &mut mdec).unwrap(),
            bm
        );
        assert!(
            HashMap::<u64, u64>::wire_decode(&mut mrd, &mut mdec)
                .unwrap()
                .is_empty()
        );
        assert!(
            BTreeMap::<u64, u64>::wire_decode(&mut mrd, &mut mdec)
                .unwrap()
                .is_empty()
        );
        assert!(mrd.is_empty());

        // Truncated fixed-KV map must fail before allocating
        let mut forged = BytesMut::new();
        wire_buf::put_u32_le(&mut forged, 100);
        wire_buf::put_u64_le(&mut forged, 1);
        let mut frd: &[u8] = &forged;
        assert_eq!(
            HashMap::<u64, u64>::wire_decode(&mut frd, &mut DecodeCtx::new(&sys))
                .unwrap_err()
                .code,
            ErrorCode::SerializationFailed
        );

        // Fixed-KV map with depth-1 struct key: empty ok at depth 31, non-empty rejected at 31
        let mut em_buf = BytesMut::new();
        let mut em_enc = EncodeCtx::new(&sys);
        em_enc.depth = (crate::constants::MAX_NESTING_DEPTH - 1) as u8;
        HashMap::<FixedKey, u64>::new()
            .wire_encode(&mut em_buf, &mut em_enc)
            .unwrap();
        assert_eq!(
            hm.wire_encode(&mut BytesMut::new(), &mut em_enc)
                .unwrap_err()
                .code,
            ErrorCode::NestingTooDeep
        );

        sys.shutdown().await.unwrap();
    }
}
