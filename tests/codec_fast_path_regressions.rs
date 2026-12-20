#![cfg(feature = "remote")]
use bytes::BytesMut;
use raf::{
    ActorSystem, ActorSystemConfig, DecodeCtx, EncodeCtx, ErrorCode, SerdeWincodeCodec, WireDecode,
    WireEncode,
};
use std::collections::{BTreeMap, HashMap};

fn system() -> ActorSystem {
    ActorSystem::new(ActorSystemConfig {
        worker_threads: Some(1),
        ..Default::default()
    })
    .unwrap()
}

#[test]
fn mixed_fixed_maps_charge_zero_width_work() {
    type Eight = ((), (), (), (), (), (), (), ());
    type SixtyFour = (Eight, Eight, Eight, Eight, Eight, Eight, Eight, Eight);
    let sys = system();
    fn check<T: WireEncode + WireDecode>(sys: &ActorSystem, map: T, wire: &[u8], ok: bool) {
        let mut dst = BytesMut::new();
        let enc = map.wire_encode(&mut dst, &mut EncodeCtx::new(sys));
        let mut src = wire;
        let dec = T::wire_decode(&mut src, &mut DecodeCtx::new(sys)).map(|_| ());
        if ok {
            enc.unwrap();
            dec.unwrap();
            assert!(src.is_empty());
        } else {
            assert_eq!(enc.unwrap_err().code, ErrorCode::CollectionTooLarge);
            assert_eq!(dec.unwrap_err().code, ErrorCode::CollectionTooLarge);
        }
    }
    for n in [64u8, 65] {
        let mut wire = u32::from(n).to_le_bytes().to_vec();
        wire.extend(0..n);
        let entries = (0..n).map(|k| (k, SixtyFour::default()));
        check(
            &sys,
            entries.clone().collect::<HashMap<_, _>>(),
            &wire,
            n == 64,
        );
        check(&sys, entries.collect::<BTreeMap<_, _>>(), &wire, n == 64);
    }
    sys.block_on(sys.shutdown()).unwrap();
}

#[test]
fn serde_sparse_options_bound_speculative_capacity() {
    let sys = system();
    let mut values = vec![None; 300_000];
    values[0] = Some(([1u8; 32], [2u8; 31]));
    let mut dst = BytesMut::new();
    SerdeWincodeCodec::encode(&values, &mut dst, &mut EncodeCtx::new(&sys)).unwrap();
    assert_eq!(dst.len(), 300_071);
    assert!(dst.capacity() <= 1024 * 1024, "capacity {}", dst.capacity());
    sys.block_on(sys.shutdown()).unwrap();
}

#[test]
fn fixed_array_consumes_only_its_subwindow() {
    let sys = system();
    type Data = (u8, [u32; 1024], u16);
    let data: Data = (1, [0x12345678; 1024], 65535);
    let mut dst = BytesMut::new();
    data.wire_encode(&mut dst, &mut EncodeCtx::new(&sys))
        .unwrap();
    let mut src = &dst[..];
    assert_eq!(
        Data::wire_decode(&mut src, &mut DecodeCtx::new(&sys)).unwrap(),
        data
    );
    assert!(src.is_empty());
    sys.block_on(sys.shutdown()).unwrap();
}
