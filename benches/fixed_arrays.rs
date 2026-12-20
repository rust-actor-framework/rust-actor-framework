//! Compare raw array writes with fixed-layout protocol encoding at matched addresses.
#![forbid(unsafe_code)]

use std::hint::black_box;
use std::time::Instant;

use bytes::BytesMut;
use raf::codec::wire_buf::{FixedBufWriter, write_fixed_with};
use raf::prelude::*;

// Model a fixed field written by a separately compiled codec. The caller's
// remaining capacity is unknown inside this function.
#[inline(never)]
fn write_field<A: WireEncode>(array: &A, writer: &mut FixedBufWriter<'_>) {
    array.wire_encode_fixed(writer);
}

fn time(n: usize, mut once: impl FnMut()) -> f64 {
    for _ in 0..(n / 10).max(1) {
        once();
    }
    let start = Instant::now();
    for _ in 0..n {
        once();
    }
    start.elapsed().as_nanos() as f64 / n as f64
}

fn measure<P: RemoteProtocol, A: WireEncode>(sys: &ActorSystem, msg: &P, array: &A, smoke: bool) {
    let size = size_of::<A>();
    let mut dst = BytesMut::with_capacity(size + 4095);
    let src = std::ptr::from_ref(array).addr();
    let n = if smoke { 3 } else { 32 * 1024 * 1024 / size };
    for delta in [0, 16] {
        // Vary the copy alignment without changing the payload or reallocating.
        let pad = src.wrapping_sub(dst.as_ptr().addr()).wrapping_add(delta) & 4095;
        dst.resize(pad, 0);
        array
            .wire_encode(&mut dst, &mut EncodeCtx::new(sys))
            .unwrap();
        assert_eq!(dst.len(), pad + size);
        let expected = dst[pad..].to_vec();
        dst.truncate(pad);
        let id = P::encode_variant(msg, &mut dst, &mut EncodeCtx::new(sys)).unwrap();
        assert_eq!(&dst[pad..], expected);
        assert_eq!(dst[pad..].as_ptr().addr().wrapping_sub(src) & 4095, delta);

        let paths = ["direct", "protocol", "cursor"];
        for trial in 1..=if smoke { 1 } else { 6 } {
            for i in 0..paths.len() {
                let path = paths[(i + trial - 1) % paths.len()];
                let ns = match path {
                    "direct" => time(n, || {
                        dst.truncate(pad);
                        black_box(array)
                            .wire_encode(&mut dst, &mut EncodeCtx::new(sys))
                            .unwrap();
                        black_box((id, &dst[pad..]));
                    }),
                    "protocol" => time(n, || {
                        dst.truncate(pad);
                        let tag =
                            P::encode_variant(black_box(msg), &mut dst, &mut EncodeCtx::new(sys))
                                .unwrap();
                        black_box((tag, &dst[pad..]));
                    }),
                    "cursor" => time(n, || {
                        dst.truncate(pad);
                        write_fixed_with(&mut dst, size, |w| write_field(black_box(array), w));
                        black_box((id, &dst[pad..]));
                    }),
                    _ => unreachable!(),
                };
                assert_eq!(&dst[pad..], expected);
                println!("{},{size},{delta},{path},{trial},{n},{ns:.2}", P::WIRE_NAME);
            }
        }
    }
}

fn main() {
    let smoke = std::env::args().any(|arg| arg == "--test");
    let sys = ActorSystem::new(ActorSystemConfig {
        worker_threads: Some(1),
        ..Default::default()
    })
    .unwrap();
    println!("protocol,data_bytes,dst_minus_src_mod4096,path,trial,iterations,ns_per_encode");
    macro_rules! case {
        ($wire:literal, $ty:ty, $n:literal) => {{
            #[derive(Protocol)]
            #[protocol(name = $wire, codec = "raf_binary", remote)]
            enum ArrayProtocol {
                #[variant(id = 1)]
                #[request(reply = u32)]
                Echo([$ty; $n]),
            }
            let msg = ArrayProtocol::Echo(std::array::from_fn(|i| i as $ty));
            let ArrayProtocol::Echo(array) = &msg;
            measure(&sys, &msg, array, smoke);
        }};
    }
    case!("bench.fixed.u8", u8, 4096);
    case!("bench.fixed.u32", u32, 1024);
    case!("bench.fixed.u32", u32, 8192);
    sys.shutdown_blocking().unwrap();
}
