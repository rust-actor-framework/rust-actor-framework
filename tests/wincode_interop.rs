#![cfg(all(feature = "macros", feature = "tls"))]
#![forbid(unsafe_code)]

#[path = "../benches/support/codec_cases.rs"]
mod support;

use std::time::Duration;

use bytes::{Bytes, BytesMut};
use raf::prelude::*;
use support::*;

fn system() -> ActorSystem {
    ActorSystem::new(ActorSystemConfig {
        worker_threads: Some(1),
        ..Default::default()
    })
    .unwrap()
}

#[test]
fn both_protocols_echo_over_tcp_and_mutual_tls() {
    assert_eq!(Candidate::CODEC_ID, CodecId::WINCODE);
    assert_ne!(Binary::CODEC_ID, Candidate::CODEC_ID);
    assert_ne!(Candidate::CODEC_ID, CodecId::WINCODE_SERDE);
    for mtls in [false, true] {
        let pair = Pair::open(mtls);
        pair.client.block_on(async {
            let client = pair.client.async_client();
            let timeout = Duration::from_secs(5);
            macro_rules! echo {
                ($value:expr) => {{
                    let value = $value;
                    assert_eq!(
                        value,
                        client
                            .mail(value.clone())
                            .request(&pair.binary, timeout)
                            .await
                            .unwrap()
                    );
                    assert_eq!(
                        value,
                        client
                            .mail(value.clone())
                            .request(&pair.candidate, timeout)
                            .await
                            .unwrap()
                    );
                }};
            }
            echo!(Tick {
                id: 42,
                timestamp: 123,
                price: 9.5,
                volume: 8,
                flags: 1
            });
            echo!(Book::sample());
            echo!(Numbers {
                tag: 1,
                data: (0..1024).collect()
            });
            echo!(Numbers12B {
                a: 1,
                b: 2,
                data: (0..1024).collect()
            });
            echo!((0..1024_u32).collect::<Vec<u32>>());
            echo!(Words {
                tag: 2,
                data: (0..131072).collect()
            });
            echo!(Blob {
                tag: 3,
                data: vec![171; 1_000_000]
            });
            echo!(SharedBlob {
                tag: 4,
                data: Bytes::from_static(b"test bytes")
            });
            echo!(BorrowedBlob {
                tag: 4,
                data: Bytes::from(vec![42; 1_000_000])
            });
        });
        pair.close();
    }
}

#[test]
fn candidate_preserves_prefix_and_rejects_truncation_trailing_bytes_and_unknown_variants() {
    let sys = system();
    for side in [Side::Bid, Side::Ask, Side::Cross { imbalance: -7 }] {
        for tag in [None, Some(String::new()), Some("RAF".to_owned())] {
            let mut value = Book::sample();
            value.header.side = side.clone();
            value.description = tag;
            let mut dst = BytesMut::from(&b"prefix"[..]);
            WincodeCodec::encode(&value, &mut dst, &mut EncodeCtx::new(&sys)).unwrap();
            assert_eq!(&dst[..6], b"prefix");
            let body = &dst[6..];
            assert_eq!(body, wincode::serialize(&value).unwrap());
            let mut src = body;
            assert_eq!(
                WincodeCodec::decode::<Book>(&mut src, &mut DecodeCtx::new(&sys)).unwrap(),
                value
            );
            assert!(src.is_empty());
            for end in 0..body.len() {
                let mut src = &body[..end];
                assert!(WincodeCodec::decode::<Book>(&mut src, &mut DecodeCtx::new(&sys)).is_err());
                assert_eq!(src.len(), end);
            }
            dst.extend_from_slice(&[0]);
            let mut src = &dst[6..];
            assert!(WincodeCodec::decode::<Book>(&mut src, &mut DecodeCtx::new(&sys)).is_err());
            assert_eq!(src, &dst[6..]);
        }
    }
    let mut src = &b"unknown"[..];
    let err = Candidate::decode_variant(VariantId::new(99), &mut src, &mut DecodeCtx::new(&sys))
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::ProtocolMismatch);
    assert_eq!(src, b"unknown");
    let mut dst = BytesMut::new();
    let err = Candidate::encode_reply_for_variant(
        VariantId::new(1),
        &42u64,
        &mut dst,
        &mut EncodeCtx::new(&sys),
    )
    .unwrap_err();
    assert_eq!(err.code, ErrorCode::ProtocolMismatch);
    assert!(dst.is_empty());
    sys.shutdown_blocking().unwrap();
}

#[test]
fn length_preflight_checks_bytes_and_cumulative_quotas() {
    let sys = system();
    for (length, code) in [
        (u64::MAX, ErrorCode::CollectionTooLarge),
        (1_000_001, ErrorCode::CollectionTooLarge),
        (1_000_000, ErrorCode::SerializationFailed),
    ] {
        let mut body = vec![0; 8];
        body.extend_from_slice(&length.to_le_bytes());
        let mut src = &body[..];
        assert_eq!(
            WincodeCodec::decode::<Words>(&mut src, &mut DecodeCtx::new(&sys))
                .unwrap_err()
                .code,
            code
        );
        assert_eq!(src, body);
    }
    let book = Book::sample();
    let bytes = wincode::serialize(&book).unwrap();
    let mut ctx = DecodeCtx::new(&sys);
    ctx.consume_collection_elements(1_000_000 - book.levels.len())
        .unwrap();
    assert_eq!(
        WincodeCodec::decode::<Book>(&mut bytes.as_slice(), &mut ctx)
            .unwrap_err()
            .code,
        ErrorCode::CollectionTooLarge
    );
    let mut dst = BytesMut::new();
    let mut ctx = EncodeCtx::new(&sys);
    ctx.consume_collection_elements(1_000_000 - book.levels.len())
        .unwrap();
    assert_eq!(
        WincodeCodec::encode(&book, &mut dst, &mut ctx)
            .unwrap_err()
            .code,
        ErrorCode::CollectionTooLarge
    );
    assert!(dst.is_empty());
    sys.shutdown_blocking().unwrap();
}

#[test]
fn frame_budget_is_enforced_before_destination_growth() {
    let sys = ActorSystem::new(ActorSystemConfig {
        max_frame_size: 128,
        worker_threads: Some(1),
        ..Default::default()
    })
    .unwrap();
    let mut dst = BytesMut::from(&b"header"[..]);
    let capacity = dst.capacity();
    let blob = Blob {
        tag: 1,
        data: vec![0; 110],
    };
    assert_eq!(
        WincodeCodec::encode(&blob, &mut dst, &mut EncodeCtx::new(&sys))
            .unwrap_err()
            .code,
        ErrorCode::FrameTooLarge
    );
    assert_eq!(dst.capacity(), capacity);
    assert_eq!(&dst[..], b"header");
    let mut src = &[0; 129][..];
    assert_eq!(
        WincodeCodec::decode::<Blob>(&mut src, &mut DecodeCtx::new(&sys))
            .unwrap_err()
            .code,
        ErrorCode::FrameTooLarge
    );
    assert_eq!(src.len(), 129);
    sys.shutdown_blocking().unwrap();
}

#[test]
fn borrowed_view_reuses_large_frames_but_does_not_pin_tiny_fields() {
    let sys = system();
    for (len, slack, should_share) in [(8192, 0, true), (8, 16384, false)] {
        let data = Bytes::from(vec![17; len]);
        let value = BorrowedBlob {
            tag: 7,
            data: data.clone(),
        };
        let mut body = wincode::serialize(&value).unwrap();
        assert_eq!(
            body,
            wincode::serialize(&SharedBlob { tag: 7, data }).unwrap()
        );
        let end = body.len();
        body.resize(end + slack, 0);
        let frame = Bytes::from(body);
        let mut src = &frame[..end];
        let decoded = WincodeCodec::decode::<BorrowedBlob>(
            &mut src,
            &mut DecodeCtx::new(&sys).with_backing_bytes(frame.clone()),
        )
        .unwrap();
        assert!(src.is_empty());
        assert_eq!(decoded, value);
        assert_eq!(decoded.data.as_ptr() == frame[16..].as_ptr(), should_share);

        let mut src = &frame[..end];
        let fallback =
            WincodeCodec::decode::<BorrowedBlob>(&mut src, &mut DecodeCtx::new(&sys)).unwrap();
        assert_eq!(fallback, value);
        assert_ne!(fallback.data.as_ptr(), frame[16..].as_ptr());
    }
    sys.shutdown_blocking().unwrap();
}

#[test]
fn schema_depth_counts_against_the_enclosing_frame() {
    fn encode(depth: usize, ctx: &mut EncodeCtx<'_>) -> Result<(), ActorError> {
        if depth > 0 {
            return ctx.enter_nested(|ctx| encode(depth - 1, ctx));
        }
        WincodeCodec::encode(&Book::sample(), &mut BytesMut::new(), ctx)
    }
    fn decode(depth: usize, mut bytes: &[u8], ctx: &mut DecodeCtx<'_>) -> Result<Book, ActorError> {
        if depth > 0 {
            return ctx.enter_nested(|ctx| decode(depth - 1, bytes, ctx));
        }
        WincodeCodec::decode(&mut bytes, ctx)
    }
    let sys = system();
    let body = wincode::serialize(&Book::sample()).unwrap();
    let mut enc = EncodeCtx::new(&sys);
    let mut dec = DecodeCtx::new(&sys);
    assert_eq!(
        encode(30, &mut enc).unwrap_err().code,
        ErrorCode::NestingTooDeep
    );
    assert_eq!(
        decode(30, &body, &mut dec).unwrap_err().code,
        ErrorCode::NestingTooDeep
    );
    encode(29, &mut enc).unwrap();
    assert_eq!(decode(29, &body, &mut dec).unwrap(), Book::sample());
    sys.shutdown_blocking().unwrap();
}

#[test]
fn wincode_protocol_emits_exact_encode_and_reply_plans_and_segmented_tail() {
    let tick = Tick {
        id: 1,
        timestamp: 2,
        price: 3.5,
        volume: 4,
        flags: 5,
    };
    let tick_msg = Candidate::Tick(tick.clone());
    let tick_plan = Candidate::encode_plan(&tick_msg);
    assert_eq!(tick_plan.contiguous_hint, Some(32));
    assert_eq!(tick_plan.align_target, None);
    let tick_reply_plan = Candidate::reply_plan_for_variant(tick_msg.variant_id(), &tick);
    assert_eq!(tick_reply_plan, tick_plan);

    let nums_4k = Numbers {
        tag: 7,
        data: (0..1024).collect(),
    };
    let nums_plan = Candidate::encode_plan(&Candidate::Numbers(nums_4k));
    assert_eq!(nums_plan.contiguous_hint, Some(8 + 8 + 4096));
    assert_eq!(nums_plan.align_target, None);

    let words_1m = Words {
        tag: 8,
        data: (0..131072).collect(),
    };
    let expected_mod = (words_1m.data.as_ptr().addr() & 31) as u8;
    let words_plan = Candidate::encode_plan(&Candidate::Words(words_1m));
    assert_eq!(words_plan.contiguous_hint, Some(8 + 8 + 1_048_576));
    if cfg!(target_endian = "little") {
        assert_eq!(words_plan.align_target, Some((16, expected_mod)));
    }

    // BorrowedBlob >= 16 KiB plans only the 16-byte contiguous prefix (tag + u64 len)
    // and detaches the Bytes tail without copying on both request and reply paths.
    let large_borrowed = BorrowedBlob {
        tag: 99,
        data: Bytes::from(vec![0x5A; 64 * 1024]),
    };
    let borrowed_msg = Candidate::BorrowedBlob(large_borrowed.clone());
    let borrowed_plan = Candidate::encode_plan(&borrowed_msg);
    assert_eq!(borrowed_plan.contiguous_hint, Some(16));
    assert_eq!(borrowed_plan.align_target, None);
    let borrowed_reply_plan =
        Candidate::reply_plan_for_variant(borrowed_msg.variant_id(), &large_borrowed);
    assert_eq!(borrowed_reply_plan, borrowed_plan);

    // Below 16 KiB: BorrowedBlob falls back to contiguous planning and encoding.
    let small_borrowed = BorrowedBlob {
        tag: 99,
        data: Bytes::from(vec![0x5A; 4096]),
    };
    let small_plan = Candidate::encode_plan(&Candidate::BorrowedBlob(small_borrowed.clone()));
    assert_eq!(small_plan.contiguous_hint, Some(16 + 4096));
    assert_eq!(small_plan.align_target, None);

    // Verify full TCP & mTLS round-trip with small (non-detached), mid (8-16 KiB aligned),
    // and large (>= 16 KiB detached) BorrowedBlob payloads.
    let pair = Pair::open(false);
    pair.client.block_on(async {
        let client = pair.client.async_client();
        let timeout = Duration::from_secs(5);
        for len in [0usize, 128, 12 * 1024, 16 * 1024, 64 * 1024] {
            let msg = BorrowedBlob {
                tag: len as u64,
                data: Bytes::from(vec![(len & 0xFF) as u8; len]),
            };
            let reply = client
                .mail(msg.clone())
                .request(&pair.candidate, timeout)
                .await
                .unwrap();
            assert_eq!(reply, msg);
        }
    });
    pair.close();
}
