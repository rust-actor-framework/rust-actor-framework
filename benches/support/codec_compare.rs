//! Paired codec timings. Redirect stdout to capture one CSV row per measurement.

#[path = "codec_cases.rs"]
mod support;

use std::fmt::Debug;
use std::hint::black_box;
use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::{Bytes, BytesMut};
use raf::prelude::*;
use support::*;
use tokio::sync::Barrier;

use super::{INSTRUMENTED, allocations};

struct Run {
    case: &'static str,
    codec: &'static str,
    trial: usize,
    bytes: usize,
}

impl Run {
    fn report(&self, phase: &str, n: usize, elapsed: Duration, count: usize, samples: &mut [u64]) {
        samples.sort_unstable();
        let percentile = |p: usize| {
            if samples.is_empty() {
                return String::new();
            }
            samples[(samples.len() * p).div_ceil(100) - 1].to_string()
        };
        let allocs = if INSTRUMENTED {
            format!("{:.4}", count as f64 / n as f64)
        } else {
            String::new()
        };
        println!(
            "{},{phase},{},{},{n},{},{:.2},{:.2},{},{},{allocs}",
            self.case,
            self.codec,
            self.trial,
            self.bytes,
            elapsed.as_nanos() as f64 / n as f64,
            n as f64 / elapsed.as_secs_f64(),
            percentile(50),
            percentile(99)
        );
    }

    fn measure(&self, phase: &str, n: usize, mut operation: impl FnMut()) {
        for _ in 0..(n / 10).clamp(2, 1000) {
            operation();
        }
        let before = allocations();
        let start = Instant::now();
        for _ in 0..n {
            operation();
        }
        let elapsed = start.elapsed();
        self.report(phase, n, elapsed, allocations() - before, &mut []);
    }

    fn micro<P: RemoteProtocol>(
        &self,
        sys: &ActorSystem,
        msg: &P,
        id: VariantId,
        body: Bytes,
        n: usize,
    ) {
        let mut dst = BytesMut::with_capacity(body.len());
        self.measure("encode", n, || {
            dst.clear();
            let tag =
                P::encode_variant(black_box(msg), &mut dst, &mut EncodeCtx::new(sys)).unwrap();
            black_box((tag, &dst[..]));
        });
        assert_eq!(dst, body);
        self.measure("decode", n, || {
            let mut src = black_box(&body[..]);
            let mut ctx = DecodeCtx::new(sys).with_backing_bytes(body.clone());
            black_box(P::decode_variant(id, &mut src, &mut ctx).unwrap());
        });
    }

    async fn rpc<P, M>(
        &self,
        phase: &str,
        client: &Arc<AsyncClient>,
        target: &ActorRef<P>,
        value: &M,
        n: usize,
        inflight: usize,
    ) where
        P: RemoteProtocol,
        M: RequestMessage<P, Reply = M> + Clone + PartialEq + Debug,
    {
        let timeout = Duration::from_secs(10);
        if inflight <= 1 {
            let mut samples = Vec::with_capacity(n);
            // Recycle each reply as the next request so a local Vec clone is never timed.
            let mut msg = value.clone();
            for _ in 0..(n / 10).clamp(2, 128) {
                msg = client.mail(msg).request(target, timeout).await.unwrap();
            }
            assert_eq!(&msg, value);
            let before = allocations();
            let start = Instant::now();
            for _ in 0..n {
                let at = Instant::now();
                msg = client.mail(msg).request(target, timeout).await.unwrap();
                samples.push(at.elapsed().as_nanos() as u64);
            }
            let elapsed = start.elapsed();
            let count = allocations() - before;
            assert_eq!(&msg, value);
            self.report(phase, n, elapsed, count, &mut samples);
            return;
        }

        let lanes = inflight.min(n.max(1));
        let warmup_each = ((n / 10).clamp(2, 128) / lanes).max(1);
        let ready = Arc::new(Barrier::new(lanes + 1));
        let done = Arc::new(Barrier::new(lanes + 1));
        let mut handles = Vec::with_capacity(lanes);
        for lane in 0..lanes {
            let lane_n = n / lanes + usize::from(lane < n % lanes);
            let client = Arc::clone(client);
            let target = target.clone();
            let mut msg = value.clone();
            let ready = Arc::clone(&ready);
            let done = Arc::clone(&done);
            handles.push(tokio::spawn(async move {
                for _ in 0..warmup_each {
                    msg = client.mail(msg).request(&target, timeout).await.unwrap();
                }
                let mut lane_samples = Vec::with_capacity(lane_n);
                ready.wait().await;
                for _ in 0..lane_n {
                    let at = Instant::now();
                    msg = client.mail(msg).request(&target, timeout).await.unwrap();
                    lane_samples.push(at.elapsed().as_nanos() as u64);
                }
                done.wait().await;
                (lane_samples, msg)
            }));
        }

        let before = allocations();
        ready.wait().await;
        let start = Instant::now();
        done.wait().await;
        let elapsed = start.elapsed();
        let count = allocations() - before;

        let mut samples = Vec::with_capacity(n);
        for handle in handles {
            let (lane_samples, msg) = handle.await.unwrap();
            assert_eq!(&msg, value);
            samples.extend_from_slice(&lane_samples);
        }
        self.report(phase, n, elapsed, count, &mut samples);
    }
}

enum Mode<'a> {
    Micro(&'a ActorSystem),
    Network(&'static str, &'a Pair, &'a Arc<AsyncClient>, usize),
}

impl Mode<'_> {
    fn run<P, M>(
        &self,
        case: &'static str,
        trial: usize,
        codec: &'static str,
        value: &M,
        n: usize,
        target: impl Fn(&Pair) -> &ActorRef<P>,
    ) where
        P: RemoteProtocol + Debug + PartialEq,
        M: RequestMessage<P, Reply = M> + Clone + PartialEq + Debug,
    {
        let sys = match self {
            Self::Micro(sys) => *sys,
            Self::Network(_, pair, _, _) => &pair.client,
        };
        let msg: P = value.clone().into_protocol();
        let mut dst = BytesMut::new();
        let id = P::encode_variant(&msg, &mut dst, &mut EncodeCtx::new(sys)).unwrap();
        let body = dst.freeze();
        let mut src = &body[..];
        let mut ctx = DecodeCtx::new(sys).with_backing_bytes(body.clone());
        assert_eq!(P::decode_variant(id, &mut src, &mut ctx).unwrap(), msg);
        assert!(src.is_empty());
        let run = Run {
            case,
            codec,
            trial,
            bytes: body.len(),
        };
        match self {
            Self::Micro(_) => run.micro(sys, &msg, id, body, n),
            Self::Network(phase, pair, client, inflight) => {
                sys.block_on(run.rpc(phase, client, target(pair), value, n, *inflight))
            }
        }
    }

    fn compare<M>(&self, case: &'static str, value: M, micro: usize, rpc: usize, smoke: bool)
    where
        M: RequestMessage<Binary, Reply = M>
            + RequestMessage<Candidate, Reply = M>
            + Clone
            + Debug
            + PartialEq,
    {
        let n = if smoke {
            3
        } else if matches!(self, Self::Micro(_)) {
            micro
        } else {
            rpc
        };
        let trials = if smoke || INSTRUMENTED { 2 } else { 6 };
        for trial in 1..=trials {
            let binary = || self.run(case, trial, "raf_binary", &value, n, |p| &p.binary);
            let candidate = || self.run(case, trial, "wincode", &value, n, |p| &p.candidate);
            if trial % 2 == 1 {
                binary();
                candidate();
            } else {
                candidate();
                binary();
            }
        }
    }

    fn all(&self, smoke: bool) {
        self.compare(
            "tick",
            Tick {
                id: 42,
                timestamp: 1_700_000_000_123_456,
                price: 192.75,
                volume: 500,
                flags: 5,
            },
            500_000,
            2000,
            smoke,
        );
        self.compare("book", Book::sample(), 100_000, 2000, smoke);
        self.compare(
            "numbers",
            Numbers {
                tag: 1,
                data: (0..1024).collect(),
            },
            50_000,
            1000,
            smoke,
        );
        self.compare(
            "numbers_12b",
            Numbers12B {
                a: 1,
                b: 2,
                data: (0..1024).collect(),
            },
            50_000,
            1000,
            smoke,
        );
        self.compare(
            "numbers_bare",
            (0..1024_u32).collect::<Vec<u32>>(),
            50_000,
            1000,
            smoke,
        );
        self.compare(
            "words",
            Words {
                tag: 2,
                data: (0..131_072_u64)
                    .map(|i| i.wrapping_mul(2654435761))
                    .collect(),
            },
            512,
            256,
            smoke,
        );
        let data: Vec<_> = (0..1_000_000).map(|i| i as u8).collect();
        self.compare(
            "blob",
            Blob {
                tag: 3,
                data: data.clone(),
            },
            512,
            256,
            smoke,
        );
        let data = Bytes::from(data);
        self.compare(
            "shared",
            SharedBlob {
                tag: 4,
                data: data.clone(),
            },
            512,
            256,
            smoke,
        );
        self.compare("borrowed", BorrowedBlob { tag: 4, data }, 512, 256, smoke);
    }
}

fn parse_inflight() -> usize {
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        if let Some(raw) = arg.strip_prefix("--inflight=") {
            return raw
                .parse::<usize>()
                .ok()
                .filter(|&v| v >= 1)
                .expect("--inflight must be a positive integer");
        }
        if arg == "--inflight" {
            let raw = args.next().expect("--inflight requires a positive integer");
            return raw
                .parse::<usize>()
                .ok()
                .filter(|&v| v >= 1)
                .expect("--inflight must be a positive integer");
        }
    }
    1
}

pub fn run() {
    let smoke = std::env::args().any(|arg| arg == "--test");
    let inflight = parse_inflight();
    println!(
        "case,phase,codec,trial,iterations,body_bytes,ns_per_op,ops_per_sec,p50_ns,p99_ns,allocs_per_op"
    );
    let sys = ActorSystem::new(ActorSystemConfig {
        worker_threads: Some(1),
        ..Default::default()
    })
    .unwrap();
    Mode::Micro(&sys).all(smoke);
    sys.shutdown_blocking().unwrap();
    for (phase, mtls) in [("tcp", false), ("mtls", true)] {
        let pair = Pair::open(mtls);
        let client = Arc::new(pair.client.async_client());
        Mode::Network(phase, &pair, &client, inflight).all(smoke);
        drop(client);
        pair.close();
    }
}
