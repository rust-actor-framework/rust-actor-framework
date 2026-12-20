# Comparing RAF codecs

The [paired benchmark](../benches/codec_comparison.rs) compares [native wincode](https://docs.rs/wincode/0.6.3/wincode/) with `raf_binary` through the same public `#[derive(Protocol)]` API, using identical Rust payloads. The [allocation benchmark](../benches/codec_allocations.rs) runs the same cases with a counting allocator. The [Serde bridge benchmark](../benches/codec_tournament.rs) separately measures `wincode_serde` against `raf_binary` and maintains the existing CI metrics.

## Run from the repository root

```bash
cargo test --locked --all-features --test wincode_interop --test core_codec
cargo bench --locked --all-features --bench codec_comparison -- --test
cargo bench --locked --all-features --bench codec_tournament -- --test
```

For measurements, choose five available physical cores on one NUMA node, leave other workloads idle and save stdout outside the checkout. For example, on a Linux host with physical cores 0 through 4 available together, run

```bash
output="$(mktemp -d)"
taskset -c 0 cargo bench --locked --features remote --bench integer_vectors > "$output/vectors.csv"
taskset -c 0 cargo bench --locked --features remote --bench fixed_arrays > "$output/arrays.csv"
taskset -c 0-4 cargo bench --locked --all-features --bench codec_comparison > "$output/run-1.csv"
taskset -c 0-4 cargo bench --locked --all-features --bench codec_comparison > "$output/run-2.csv"
taskset -c 0-4 cargo bench --locked --all-features --bench codec_allocations > "$output/allocations.csv"
python3 scripts/summarize_codecs.py "$output/run-1.csv" "$output/run-2.csv" "$output/allocations.csv"
```

## What is measured

Both protocols have the same variant IDs, handler bodies and typed replies. The codec IDs are 1 for `raf_binary` and 2 for `wincode`. Each payload gets its own preflight checks and a round-trip equality check before measurement.

| Case | Contents |
|---|---|
| `tick` | 32 bytes of fixed-width numeric fields |
| `book` | Nested order book with a data-carrying enum, optional string and 16 price levels |
| `numbers` | 8-byte tag (`u64`) and 1,024 `u32` values (`raf_binary` offset 12, `wincode` offset 16) |
| `numbers_12b` | 12-byte prefix (`u64` + `u32`) and 1,024 `u32` values (`raf_binary` offset 16, `wincode` offset 20; reverses alignment) |
| `numbers_bare` | Bare `Vec<u32>` of 1,024 values with no struct prefix (`raf_binary` offset 4, `wincode` offset 8; neither is 16-byte aligned) |
| `words` | Tag and 131,072 `u64` values (1 MiB of data) |
| `blob` | Tag and a 1,000,000-element `Vec<u8>` |
| `shared` | Tag and 1,000,000 bytes using the minimal default `WincodePayload` (owned `Bytes` decode and contiguous send) vs `raf_binary` |
| `borrowed` | Same bytes, with `WincodePayload` opting into both a borrowed receive view (`DecodeCtx::slice_or_copy`) and segmented trailing send (`WincodeCodec::encode_detached_tail`) |

- The encode loop reuses a preallocated `BytesMut`. The decode loop supplies a reference-counted frame and drops each decoded result. Both construct a new RAF context per operation. Body sizes exclude RAF headers.
- The network runs use two actor systems with two Tokio workers each in one process, connected over real loopback TCP or mutually authenticated TLS. Both protocols use the same connection. Setup, certificate generation, handshake and warmup occur outside timed loops. By default one request is outstanding at a time, and each reply becomes the next request to avoid an extra client-side copy. Pass `--inflight N` (for example `-- --inflight 16`) to measure concurrent in-flight requests across `N` tasks and reduce single-in-flight scheduler ping-pong variance.
- Six trials alternate which codec runs first. Network p50 and p99 are nearest-rank quantiles for each trial. The summary uses medians of trial results. Sequential runs (`--inflight 1`) measure uncontended round trips rather than saturation throughput.
- `codec_allocations` enables separate process-wide allocation plus reallocation counting for two trials. Network counts include runtime activity and may vary. Keep the instrumented run separate from latency measurements.
- `--test` is a smoke check with three iterations per trial. Its timings are unsuitable for comparison.
- Only the network cases exercise proxy pre-sizing, `>= 8 KiB` relative bulk alignment (`words`, `blob`, and copied `8–16 KiB` slices for both `raf_binary` and `wincode`), and segmented transmission of trailing `Bytes` (`shared` and `borrowed` for `raf_binary`; `borrowed` and top-level `Bytes` for `wincode`). Heap counts cover both nodes and may depend on frame shape and transport. The 4 KiB numeric cases remain below the proxy's 8 KiB alignment threshold.

## Boundaries

[The native adapter](../src/codec/native_wincode.rs) writes directly into RAF frames and consumes one complete request or reply body. [The protocol definitions](../benches/support/codec_cases.rs) show how to supply a finite schema, static depth bound and validation of dynamic lengths against the remaining input and RAF's cumulative element quota. The `borrowed` case maps an inbound `(u64, &[u8])` view to owned `Bytes` via `DecodeCtx::slice_or_copy`, preserving the small-field retention limit.

Adding a schema requires reviewing its size, depth, tags, allocation bounds and borrowed layout. A derive alone cannot enforce RAF's structural limits. The native path does not handle recursive schemas, collections of zero-width elements, embedded actor references, or arbitrary Serde representations. The two protocols have distinct identities and never negotiate a silent format change.

The [integer-vector sweep](../benches/integer_vectors.rs) isolates `raf_binary` encoding for tagged `u16`, `u32`, and `u64` collections, including 4,080, 4,096, and 4,112 bytes. Check the data size and protocol columns when comparing revisions. Each body also includes an eight-byte tag and a four-byte length. The sweep checks the encoded size and a round trip before timing. It reuses a buffer and calls `encode_variant` directly. It does not measure proxy allocation, frame-start alignment or socket writes. Use complete frame construction with and without an alignment target to isolate those costs.

The [fixed-array benchmark](../benches/fixed_arrays.rs) compares `WireEncode::wire_encode` (`direct`), a derived protocol's `encode_variant` (`protocol`), and a non-inlined field writer (`cursor`). The last case isolates writes when the compiler cannot see the cursor's remaining capacity. It omits protocol framing and context checks. Each path reads the same array and reuses the same destination. Compare rows with matching data type, byte count and `dst_minus_src_mod4096` (0 or 16). The padding used to position the destination stays outside the encoded body.
