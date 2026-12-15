# Store performance and concurrency review · 14 December 2026

## Decision

Keep a single writer at a time per swarm shard. The measured opportunity is
to do less work inside that critical section. Adding workers alone helped a
population spread across shards but hurt the single-swarm case. Maintain the
one-shard rule for announces, keep network output and durable accounting
outside that lock, and retain the separate principal accounting lock for
private quotas.

The baseline is Zig tree `d9ff63d`. The original project notes live in
`opentracker/docs/design` beside the original checkout. The most relevant
sections are **02 Requirements and decisions** (S-10 and Performance),
**03 Architecture** (§§3–5), and **11 IPv6 logical peer identity** (§§2, 6).
The older working note `implementation/logical-session-migration.md` still
describes the key value as part of the identity. Design 11 and the actual
tests take precedence. [BEP 7](https://www.bittorrent.org/beps/bep_0007.html)
recommends a stable client key across addresses. This tracker tolerates a
different key per socket. A present key enables correlation by peer ID,
torrent and principal where applicable. Missing HTTP keys select the
endpoint-bound fallback. Correlation is independent of authorization.

## Changes applied

* `Store.announceWithTransition` derives the session tag and sampling seed
  before acquiring the shard mutex. Both use immutable store state and the
  request. Stop and zero-peer requests skip the sampling hashes. This trades
  a little extra precomputation on store rejections for a shorter critical
  section on successful announces. Authorization and mutation stay locked.
* `SessionSet.inspectUpsertWithLimits` obtains the record and its preview in
  one lookup. It carries the current visibility so unchanged sessions skip
  a separate visibility lookup. A new record starts visible internally and
  is hidden if requested before any reader can acquire the shard.
* `sampleCompact` fills the caller's result arrays directly. This removes a
  stack array of 200 rich samples and the second pass over it. Rich and
  compact APIs use the same traversal. The coprime stride still visits each
  session at most once. A conditional subtraction replaces division on
  each advance. Empty-visible sets return immediately and single-address
  sessions skip the multi-address preference loop. Both paths apply scope
  and family checks. No ISA-specific code or CPU feature flag is required.

## Evidence before the sparse-family change

These measurements isolate the first round of optimizations. A separate
[matched comparison](core-implementation.md#8-measured-results) tests the
subsequent same-family bound and reports current memory and test results.

Linux x86-64, Ryzen 7 9700X (8 cores, 16 hardware threads), Zig 0.17.1,
ReleaseFast, default host target. Each pair ran both binaries one at a time,
alternating the order across seven pairs. Each phase issued one million
established public announces with numwant 50. Rates below are median
announces per second. Ranges are minima and maxima in millions per second.
The comparison uses the previous Zig implementation on the same compiler.

| Workload | Original | Revised | Change | Original range | Revised range |
|---|---:|---:|---:|---:|---:|
| 1 swarm × 65,536 peers, sequential | 2,039,489 | 2,639,333 | +29.4% | 1.366–2.075 | 2.059–2.670 |
| Same, 16 workers | 1,047,391 | 1,214,072 | +15.9% | 0.692–1.113 | 0.944–1.241 |
| 4,096 swarms × 32 peers, sequential | 2,747,745 | 3,506,878 | +27.6% | 2.691–2.851 | 3.422–3.585 |
| Same, 16 workers | 19,796,264 | 24,072,415 | +21.6% | 19.151–20.496 | 23.381–24.830 |

The host was shared during measurement. Single-swarm ranges overlap,
especially with 16 workers. Random process secrets change sampling and
shard placement on each run. These tests exclude sockets, TLS, the durable store,
private policy, queue backpressure, churn and tail latency. They cannot
establish a capacity guarantee or superiority over the original C tracker.

For each checkout, compile directly to avoid depending on the legacy build
script. Give each checkout distinct output paths. Run the compiled binaries
in alternating pairs with the same arguments.

```sh
for name in hot_swarm_bench store_bench; do
  zig build-exe -OReleaseFast --dep zopentracker \
    -Mroot=bench/${name}.zig -OReleaseFast -Mzopentracker=src/root.zig \
    -femit-bin=./${name}
done
./hot_swarm_bench --operations 1000000
./store_bench --operations 1000000
```

The focused Zig test root importing `core/store.zig` and
`core/session_set.zig` passed all 46 tests including its import test.
The added cases compare compact and rich outputs for mixed, same-family,
hidden, excluded and unreachable sessions over several strides and verify
hidden inserts and visibility toggles through both scrape and announce.
Use `zig build test` for the repository suite.

## Remaining work in priority order

1. **Bound sparse sampling cost.** The original O(query bytes + numwant)
   target still fails when few records qualify. The implemented endpoint
   counter skips absent families and can exclude requester-only families.
   Hidden or unreachable candidates can still force a full scan. Measure
   visits per peer and p99 lock hold time for 0%, 1%, 50% and 100%
   eligible sessions, then test dense
   per-family lists of session indices for large sparse sets. Maintain the
   index on swap removal, expiry, replacement and visibility changes.
   Recheck address scope at selection and keep one result per logical
   session. A hard scan cap alone could starve rare eligible peers.
2. **Measure the contention curve.** Sweep 1, 2, 4, 8 and 16 workers and
   256, 1,024 and 4,096 shards for uniform and skewed mixes. Include
   private traffic concentrated on one principal. The fixed 64 principal
   locks in `principal_activity.Manager` can serialize independent swarms.
   Preserve the shard-to-principal lock order. If a hot swarm dominates,
   benchmark a bounded per-owner queue against direct locking including
   handoff latency, shutdown and backpressure. More shards alone cannot
   divide one info hash.
3. **Measure cache traffic before padding.** Profile shard mutexes and
   global capacity atomics during churn. The
   [Linux false-sharing guide](https://docs.kernel.org/kernel-hacking/false-sharing.html)
   describes the coherence tradeoff and measurement tools. Where supported,
   use `perf c2c`, then compare target-aware `std.atomic.cache_line`
   alignment against the current layout and report memory per shard.
   Keep hard capacity reservations exact. Per-worker counters suit
   telemetry better than admission decisions. Test physical cores versus
   SMT siblings before recommending affinity changes.
4. **Validate the real hot data.** Benchmark the logical SessionSet around
   its 48/24 upgrade and downgrade thresholds with mixed IPv4/IPv6,
   visibility churn and multiple addresses. The legacy PeerSet crossover
   alone cannot determine those thresholds. Compare a dense sampling view
   against the extra memory and mutation cost before adopting SIMD or
   software prefetch. Finish with matched HTTP and UDP tests against the
   C baseline under the same protocol mix and loss budget.
