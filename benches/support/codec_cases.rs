//! Shared, finite message schemas used by both codecs and the integration tests.

use std::net::{Ipv4Addr, SocketAddr};

use bytes::{Bytes, BytesMut};
use raf::codec::wire_buf::{get_u8, get_u32_le, take_slice};
use raf::prelude::*;
use wincode::{SchemaRead, SchemaWrite};

macro_rules! owned_view {
    () => {
        type View<'de> = Self;

        #[inline]
        fn from_view(value: Self, _: &DecodeCtx<'_>) -> Self {
            value
        }
    };
}

#[derive(Clone, Debug, PartialEq, WireCodec, SchemaRead, SchemaWrite)]
pub struct Tick {
    pub id: u64,
    pub timestamp: u64,
    pub price: f64,
    pub volume: u32,
    pub flags: u32,
}

impl WincodePayload for Tick {
    owned_view!();
    const DEPTH: u8 = 1;

    #[inline]
    fn check_encode(&self, _: &mut EncodeCtx<'_>) -> Result<(), ActorError> {
        Ok(())
    }

    #[inline]
    fn check_decode(_: &[u8], _: &mut DecodeCtx<'_>) -> Result<(), ActorError> {
        // No variable-length fields. The exact decoder checks the fixed body.
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, WireCodec, SchemaRead, SchemaWrite)]
pub enum Side {
    Bid,
    Ask,
    Cross { imbalance: i64 },
}

#[derive(Clone, Debug, PartialEq, WireCodec, SchemaRead, SchemaWrite)]
pub struct Header {
    pub venue: u32,
    pub symbol: u64,
    pub sequence: u64,
    pub side: Side,
}

#[derive(Clone, Debug, PartialEq, WireCodec, SchemaRead, SchemaWrite)]
pub struct Level {
    pub price: f64,
    pub volume: u64,
    pub orders: u32,
}

#[derive(Clone, Debug, PartialEq, WireCodec, SchemaRead, SchemaWrite)]
pub struct Book {
    pub header: Header,
    pub description: Option<String>,
    pub levels: Vec<Level>,
}

impl Book {
    pub fn sample() -> Self {
        Self {
            header: Header {
                venue: 7,
                symbol: 9001,
                sequence: 123456,
                side: Side::Cross { imbalance: -1250 },
            },
            description: Some("NASDAQ-ITCH-01".to_owned()),
            levels: (0..16)
                .map(|i| Level {
                    price: 100.0 + f64::from(i) * 0.05,
                    volume: 1000 + u64::from(i) * 50,
                    orders: 3 + i,
                })
                .collect(),
        }
    }
}

impl WincodePayload for Book {
    owned_view!();
    const DEPTH: u8 = 3; // Book / Header / Side or Book / Vec / Level

    #[inline]
    fn check_encode(&self, ctx: &mut EncodeCtx<'_>) -> Result<(), ActorError> {
        if let Some(tag) = &self.description {
            ctx.consume_collection_elements(tag.len())?;
        }
        ctx.consume_collection_elements(self.levels.len())
    }

    #[inline]
    fn check_decode(mut src: &[u8], ctx: &mut DecodeCtx<'_>) -> Result<(), ActorError> {
        take_slice(&mut src, 4 + 8 + 8)?;
        match get_u32_le(&mut src)? {
            0 | 1 => {}
            2 => {
                take_slice(&mut src, 8)?;
            }
            _ => return Err(ActorError::new(ErrorCode::SerializationFailed)),
        }
        match get_u8(&mut src)? {
            0 => {}
            1 => WincodeCodec::check_collection(&mut src, 1, ctx)?,
            _ => return Err(ActorError::new(ErrorCode::SerializationFailed)),
        }
        WincodeCodec::check_collection(&mut src, 8 + 8 + 4, ctx)
    }
}

macro_rules! bulk {
    ($name:ident, $ty:ty, $width:literal, $view:ident) => {
        #[derive(Clone, Debug, PartialEq, WireCodec, SchemaRead, SchemaWrite)]
        pub struct $name {
            pub tag: u64,
            pub data: $ty,
        }

        impl WincodePayload for $name {
            $view!();
            const DEPTH: u8 = 2;
            const MAY_HAVE_BULK_ALIGN: bool = cfg!(target_endian = "little");

            #[inline]
            fn check_encode(&self, ctx: &mut EncodeCtx<'_>) -> Result<(), ActorError> {
                ctx.consume_collection_elements(self.data.len())
            }

            #[inline]
            fn check_decode(mut src: &[u8], ctx: &mut DecodeCtx<'_>) -> Result<(), ActorError> {
                take_slice(&mut src, 8)?;
                WincodeCodec::check_collection(&mut src, $width, ctx)
            }

            #[inline]
            fn bulk_align_hint(&self) -> Option<(usize, u8)> {
                WincodeCodec::bulk_align_hint(16, self.data.as_ref())
            }
        }
    };
}

bulk!(Numbers, Vec<u32>, 4, owned_view);
bulk!(Words, Vec<u64>, 8, owned_view);
bulk!(Blob, Vec<u8>, 1, owned_view);
bulk!(SharedBlob, Bytes, 1, owned_view);

/// Twelve-byte fixed prefix (`u64` + `u32`) before a 4 KiB `Vec<u32>`.
///
/// With a 4-byte length prefix (`raf_binary`), the vector payload starts at
/// byte offset `16`; with an 8-byte length prefix (`wincode`), it starts at
/// byte offset `20`, reversing the relative alignment of `Numbers`.
#[derive(Clone, Debug, PartialEq, WireCodec, SchemaRead, SchemaWrite)]
pub struct Numbers12B {
    pub a: u64,
    pub b: u32,
    pub data: Vec<u32>,
}

impl WincodePayload for Numbers12B {
    owned_view!();
    const DEPTH: u8 = 2;
    const MAY_HAVE_BULK_ALIGN: bool = cfg!(target_endian = "little");

    #[inline]
    fn check_encode(&self, ctx: &mut EncodeCtx<'_>) -> Result<(), ActorError> {
        ctx.consume_collection_elements(self.data.len())
    }

    #[inline]
    fn check_decode(mut src: &[u8], ctx: &mut DecodeCtx<'_>) -> Result<(), ActorError> {
        take_slice(&mut src, 12)?;
        WincodeCodec::check_collection(&mut src, 4, ctx)
    }

    #[inline]
    fn bulk_align_hint(&self) -> Option<(usize, u8)> {
        WincodeCodec::bulk_align_hint(20, &self.data)
    }
}

// Same wire layout as SharedBlob. Opts into both RAF's zero-copy receive view
// (`DecodeCtx::slice_or_copy`) and segmented trailing `Bytes` send
// (`WincodeCodec::encode_detached_tail`) when the payload is >= 16 KiB.
#[derive(Clone, Debug, PartialEq, WireCodec, SchemaRead, SchemaWrite)]
pub struct BorrowedBlob {
    pub tag: u64,
    pub data: Bytes,
}

impl WincodePayload for BorrowedBlob {
    type View<'de> = (u64, &'de [u8]);
    const DEPTH: u8 = 2;
    const MAY_DETACH_TAIL: bool = true;
    const MAY_HAVE_BULK_ALIGN: bool = cfg!(target_endian = "little");

    #[inline]
    fn from_view((tag, bytes): Self::View<'_>, ctx: &DecodeCtx<'_>) -> Self {
        Self {
            tag,
            data: ctx.slice_or_copy(bytes),
        }
    }

    #[inline]
    fn check_encode(&self, ctx: &mut EncodeCtx<'_>) -> Result<(), ActorError> {
        ctx.consume_collection_elements(self.data.len())
    }

    #[inline]
    fn check_decode(mut src: &[u8], ctx: &mut DecodeCtx<'_>) -> Result<(), ActorError> {
        take_slice(&mut src, 8)?;
        WincodeCodec::check_collection(&mut src, 1, ctx)
    }

    #[inline]
    fn detached_tail_len(&self) -> usize {
        WincodeCodec::detached_tail_len(&self.data)
    }

    #[inline]
    fn bulk_align_hint(&self) -> Option<(usize, u8)> {
        WincodeCodec::bulk_align_hint(16, self.data.as_ref())
    }

    #[inline]
    fn encode_detached_prefix(
        &self,
        dst: &mut BytesMut,
        ctx: &mut EncodeCtx<'_>,
    ) -> Result<bool, ActorError> {
        WincodeCodec::encode_detached_tail(&self.tag, &self.data, dst, ctx)
    }
}

// Keep request IDs, types, replies and handler bodies identical across peers.
macro_rules! echo_protocols {
    ($($id:literal => $name:ident($ty:ty), $handler:ident);+ $(;)?) => {
        #[derive(Protocol, Debug, PartialEq)]
        #[protocol(name = "bench.wire.binary", codec = "raf_binary", remote)]
        pub enum Binary {
            $(#[variant(id = $id)] #[request(reply = $ty)] $name($ty),)+
        }

        #[derive(Protocol, Debug, PartialEq)]
        #[protocol(name = "bench.wire.wincode", codec = "wincode", remote)]
        pub enum Candidate {
            $(#[variant(id = $id)] #[request(reply = $ty)] $name($ty),)+
        }

        struct BinaryEcho;
        impl Actor for BinaryEcho { type Protocol = Binary; }
        impl BinaryHandler for BinaryEcho {
            $(fn $handler(&mut self, _: &mut Context<Self>, value: $ty) -> $ty { value })+
        }

        struct CandidateEcho;
        impl Actor for CandidateEcho { type Protocol = Candidate; }
        impl CandidateHandler for CandidateEcho {
            $(fn $handler(&mut self, _: &mut Context<Self>, value: $ty) -> $ty { value })+
        }
    };
}

echo_protocols! {
    1 => Tick(Tick), handle_tick;
    2 => Book(Book), handle_book;
    3 => Numbers(Numbers), handle_numbers;
    4 => Words(Words), handle_words;
    5 => Blob(Blob), handle_blob;
    6 => SharedBlob(SharedBlob), handle_shared_blob;
    7 => BorrowedBlob(BorrowedBlob), handle_borrowed_blob;
    8 => Numbers12B(Numbers12B), handle_numbers12_b;
    9 => BareNumbers(Vec<u32>), handle_bare_numbers;
}

fn credentials() -> (TlsServerConfig, TlsClientConfig) {
    use rcgen::{BasicConstraints, CertificateParams, IsCa, KeyPair};
    let mut params = CertificateParams::default();
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let ca_key = KeyPair::generate().unwrap();
    let ca = params.self_signed(&ca_key).unwrap();
    let roots = TlsCaBundle::from_pem(ca.pem().as_bytes()).unwrap();
    let identity = |name: &str| {
        let mut params = CertificateParams::new(vec!["127.0.0.1".to_owned()]).unwrap();
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, name);
        let key = KeyPair::generate().unwrap();
        let cert = params.signed_by(&key, &ca, &ca_key).unwrap();
        TlsIdentity::from_pem(cert.pem().as_bytes(), key.serialize_pem().as_bytes()).unwrap()
    };
    (
        TlsServerConfig::new(identity("server")).with_client_ca(roots.clone()),
        TlsClientConfig::new(roots).with_identity(identity("client")),
    )
}

/// Two independent RAF nodes and one shared connection for both protocols.
pub struct Pair {
    pub client: ActorSystem,
    server: ActorSystem,
    pub binary: ActorRef<Binary>,
    pub candidate: ActorRef<Candidate>,
}

impl Pair {
    pub fn open(mtls: bool) -> Self {
        let system = || {
            ActorSystem::new(ActorSystemConfig {
                worker_threads: Some(2),
                ..Default::default()
            })
            .unwrap()
        };
        let server = system();
        let client = system();
        let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, 0));
        let (listen, tls) = if mtls {
            let (server, client) = credentials();
            (ListenConfig::tls(addr, server), Some(client))
        } else {
            (ListenConfig::tcp(addr), None)
        };
        let ep = server.block_on(async {
            let ep = server.open(listen).await.unwrap();
            let binary = server.spawn_ready(BinaryEcho).await.unwrap();
            let candidate = server.spawn_ready(CandidateEcho).await.unwrap();
            server.publish_named("binary", binary, ep).await.unwrap();
            server
                .publish_named("candidate", candidate, ep)
                .await
                .unwrap();
            ep
        });
        let (binary, candidate) = client.block_on(async {
            let config = match tls {
                Some(tls) => ConnectConfig::tls(ep.addr, tls),
                None => ConnectConfig::tcp(ep.addr),
            };
            let peer = client.connect(config).await.unwrap();
            let binary = client
                .remote_lookup::<Binary>(peer, "binary")
                .await
                .unwrap();
            let candidate = client
                .remote_lookup::<Candidate>(peer, "candidate")
                .await
                .unwrap();
            (binary, candidate)
        });
        Self {
            client,
            server,
            binary,
            candidate,
        }
    }

    pub fn close(self) {
        drop((self.binary, self.candidate));
        self.client.shutdown_blocking().unwrap();
        self.server.shutdown_blocking().unwrap();
    }
}
