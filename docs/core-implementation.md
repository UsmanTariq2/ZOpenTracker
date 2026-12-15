# Implementing and testing the tracker core

**Implemented and measured, 14 December 2026.** Sections 1–2 describe the
core. Sections 3–7 record the original design, implementation decisions and
validation plan. [Section 8](#8-measured-results) distinguishes completed
measurements from follow-up work.
The [architecture](architecture.md) defines the runtime boundaries and
[core review](core-review.md) records pre-proposal performance evidence.

## 1. Where a change belongs

| Task | Entry point | Invariant to preserve |
|---|---|---|
| Add a peer attribute | [types.zig](../src/types.zig), [session_set.zig](../src/core/session_set.zig) | Decide whether it belongs to an endpoint, a session or a principal before choosing storage |
| Extend a wire request | [protocol](../src/protocol/), [server.zig](../src/server.zig), [embedded.zig](../src/embedded.zig) | Both adapters must preserve present versus absent fields and reject malformed requests before mutation |
| Change swarm admission | [policy.zig](../src/core/policy.zig), [store.zig](../src/core/store.zig) | Keep credential decisions outside the store. Always check the current swarm class inside its lock |
| Change private quotas | [principal_activity.zig](../src/core/principal_activity.zig) | Inspect, reserve, mutate, then commit. Apply inverse changes on stop, expiry and eviction |
| Change durable credit | [accounting](../src/accounting/) | Preserve reservation, cancellation, session incarnation, sequence and observation ID semantics |
| Change peer selection | SessionSet.sampleInto and chooseEndpoint | Use the same traversal for rich and compact outputs. Never hand out an internal record pointer |

Use the [embedded module](embedding.md) when a program needs to host peer
state. Use the [management API](web-api.md) to administer a separately
running instance. Importing the raw Store bypasses listener admission and
host authentication policy.

## 2. Current mutation sequence

Within a swarm lock, the store asks `inspectUpsertWithLimits` for a preview
and prior visibility. Quarantine and minimum-interval decisions use the
preview. A session insert reserves both a session and an endpoint. A new
address on an existing session reserves only an endpoint. A replacement
keeps capacity unchanged. Global reservations are atomic across shards and
roll back on error. A private operation also reserves activity and rate
capacity under its principal guard. The committed update must match the
preview. A visibility transition adjusts visible and seed counts. The store
returns copied compact peers and, where requested, a transition.

The sampler starts at a seeded cursor. Its stride is coprime with the record
count. Visiting at most that count prevents duplicate sessions even with
filtered records. One conditional subtraction wraps each advance. A
single-address session takes the same scope and family checks as a session
with overflow. Multi-address selection prefers the requester family, then
the freshest eligible address, and rotates equivalent choices. A zero count
or no visible sessions already exits early.

**Why sparse families matter.** With 65,535 IPv6 records, a new IPv4 UDP
announcer normally becomes record 65,536 before sampling. A same-family
response must exclude that requester's entire session. The previous sampler
may therefore inspect all 65,536 records to return zero peers. During this
search every other operation on the shard waits. A check for globally zero
IPv4 addresses alone misses this common case.

## 3. An upper bound from retained endpoint families

Keep a single additional `usize` counter in SessionSet for retained IPv6
endpoints. Infer IPv4 by subtracting it from the existing endpoint count.
Both include hidden and non-publishable addresses. Existing SessionSet
mutation is already protected by the owning shard. No atomics, new
allocator, persisted field or wire change is necessary.

For family-restricted sampling let **F** be the number of retained endpoints
of that family and **R** the number belonging to the excluded session, or
zero if absent. Each returned peer must consume a distinct endpoint outside
the excluded session. Therefore

```text
0 ≤ number of eligible logical sessions ≤ F − R ≤ F ≤ endpoint_count
effective_limit = min(requested_limit, F − R)
```

An upper bound is sufficient. Two same-family addresses in one session,
hidden sessions and unreachable scopes can overestimate availability.
Overestimation only costs visits. An underestimate could incorrectly
suppress an eligible peer. Keep all existing scope, visibility, tag and
family checks. This optimization cannot guarantee O(numwant) for arbitrary
sparse filters.

The implementation in `SessionSet.familyLimit` uses this rule when it can
determine R cheaply. It uses the looser bound F when it skips that lookup.

1. Mixed-family requests keep their original traversal. Empty visible sets,
   zero requested counts and an absent required family return immediately.
2. When F exceeds the requested count by at least four, even removing a
   full session cannot tighten the limit. Saturating subtraction handles
   small unsigned counts without overflow. The compiled maximum of four
   is conservative for lower configured caps.
3. Otherwise look up the requester when an index exists. On an unindexed
   set, look up the requester only if F ≤ 4 and there are fewer than 48
   records. This avoids an extra linear lookup on most small swarms and
   after failed index allocation in a large swarm. The bound F still
   preserves correctness in those cases.
4. When the tag exists, count matching addresses on that record and clamp
   the request to F − R. An absent or unknown exclusion tag leaves F as
   the upper bound. If the resulting limit is zero, skip the walk.
5. All traversals preserve the original seed, cursor, stride and output
   order. Compact lengths reset even when a reused buffer exits early.

The new state costs one machine word per SessionSet. Two million allocated
swarms on a 64-bit target add roughly 15.3 MiB of raw fields. Section 8
records the layout and allocator measurements.

## 4. Mutation checklist

Implement the aggregate in [session_set.zig](../src/core/session_set.zig).
Prefer small insert/remove helpers shared by mutation branches. Keep all
changes adjacent to actual endpoint ownership changes.

| Path | Counter action and ordering |
|---|---|
| New session | Increment after record append and any fallible index insertion have succeeded. An index construction fallback can retain a valid record |
| New overflow endpoint | Increment only after overflow allocation succeeds and the endpoint is initialized |
| Same-address renewal, port refresh, completion or visibility toggle | No change to the retained family population |
| Stale replacement | Read old family before overwriting the selected slot. Apply only the net family delta. Keep total count constant |
| Session-only renewal or unretained stop | No physical endpoint changed |
| Stop or incremental expiry | Decrement for the removed endpoint **before** swap removal overwrites it. Moving the last endpoint into the hole adds no endpoint |
| Final session removal | Today's stop and expiry paths arrive with zero endpoints. Assert this precondition or account for any remaining endpoints exactly once |
| Clear, policy eviction, teardown and reuse | Reset through the same SessionSet initialization as the total count. Never transfer counts from an evicted trust class |

A debug-only invariant can recompute counts from retained slots in tests.
Do not place a full scan in production mutations. Keep this adjustment
independent of principal counts, seed counts, expiration cursors and the
session index.

## 5. Correctness gates

* Build a reference sampler in tests using the original walk without the
  shortcut. Compare ordered endpoint bytes, lengths and rich tags for many
  seeds. Comparing only compact and rich paths is insufficient because
  they share the same traversal.
* Include all-IPv4, all-IPv6, no matching family, the requesting session
  alone, two matching addresses on the requester, a hidden or unreachable
  requester, missing exclusion tags and one eligible sibling. Validate both
  required families and unrestricted mixed mode. Cover requested counts
  0, 1, 50 and 200 and both reused and fresh output buffers.
* Add insertion, renewal, failed allocation, same-family replacement,
  cross-family replacement with a full set, expiry of an inline address,
  overflow collapse, session swap removal, policy eviction and reinsert.
  Compare a full test-only count with the maintained aggregate after every
  mutation of the existing randomized model. Include transitions across
  the 48-record index construction and below-24 downgrade thresholds.
* Exercise the actual Store announce path with the lone same-family
  requester already inserted, later add an eligible sibling, stop it and
  repeat. Confirm public/private isolation and zero hidden leakage.
* Run `zig fmt --check src/core`, `zig build test`,
  `zig test src/embedded.zig` and `zig build check` with Zig 0.17.1.
  Run the standalone UDP integration on a disposable instance. Always
  distinguish tested platforms from cross-compiled artifacts.

## 6. Measurement plan and decision rule

Use a frozen copy of the current optimized code as baseline. The historical
`d9ff63d` comparison includes other changes and cannot isolate this one.
Build both benchmark binaries with the same Zig 0.17.1 compiler, target
and fast optimization. Keep any retained benchmark source inside this
checkout. Exclude population from the timed section.

| Scenario | Required evidence |
|---|---|
| 65,536 logical sessions, only the requester matches | Zero returned peers and zero traversal visits after the shortcut, plus measured time per request |
| Same family completely absent | No lookup or traversal required, both family directions |
| One other matching session, then 1%, 50% and 100% same family | Ordered result parity, visits and time. Identify where a full scan remains necessary |
| Mixed HTTP and dense same-family UDP | Check for overhead from the new branch on established renewals |
| Churn, expiry, visibility changes and memory pressure | Correct counters, allocation failures, bytes per swarm and rollback behavior |
| 16 workers with a single hot hash and with dispersed hashes | Throughput, variance, contention and preferably p99 hold or wait time |

Use fixed independent request sequences and consume checksums to prevent
dead-code elimination. For a zero-result benchmark vary the request or
seed and inspect the generated path to guard against loop hoisting. Report
sample size, signed percentage change or speedup, min/median/max and
whether other workloads were active. Use repeated alternating runs.
Separate instrumented visit counts from uninstrumented timings. A bounded
number of iterations is appropriate for the linear baseline.

Proceed only with exact response parity, correct accounting and capacity,
and a reproducible improvement for the identified case. Investigate any
repeatable dense or mixed regression before adoption. If the positive-bound
variant adds noticeable cost, retain just the proof of zero peers. Avoid
a universal scan cap, which could repeatedly hide rare eligible sessions.

## 7. Rollout and follow-up

Ship the change independently of UDP batching. Keep receive size 1 while
evaluating. The new counter is volatile and requires no durable migration. Use a staged instance, compare
response sizes by family and monitor announce latency, errors, memory and
expiry progress. On mismatched peer selection or counter drift, drain and
return to the prior compatible binary. Restarting repopulates volatile peers
as clients reannounce.

For workloads still dominated by rare eligible sessions, measure a dense
per-family session index with back-pointers for swap removal. Compare memory,
visibility churn and replacement costs before accepting added state. Distinct
scope indexes need their own privacy analysis. The [BEP 7 multihoming
guidance](https://www.bittorrent.org/beps/bep_0007.html) and
[BEP 15 wire layouts](https://www.bittorrent.org/beps/bep_0015.html)
motivate the family distinction. The upper bound is an internal optimization. Both protocols are unchanged.


## 8. Measured results

The [sparse-family benchmark](../bench/sparse_family_bench.zig) issues typed
Store announces on Linux x86-64 with Zig 0.17.1, fast optimization and a
Ryzen 7 9700X. A single worker renews one IPv4 requester among 65,536 peers,
asking for 50 peers. Source addresses and process secrets are fixed in the
benchmark only. Each iteration changes the sampling seed through the request
time. Population happens outside the timer. Seven pairs alternate binary
order on a shared host. Times are **nanoseconds per announce**, showing
minimum / median / maximum of the seven run averages. Lower is better.

| IPv4 population including requester | Mode | Operations per run | Before | Final |
|---:|---|---:|---:|---:|
| 1 | Same family | 256 | 139369.9 / 140282.0 / 149013.3 | 99.0 / 100.8 / 114.5 |
| 2 | Same family | 256 | 137116.1 / 144637.8 / 157460.3 | 74185.3 / 74858.9 / 79982.7 |
| 656 | Same family | 2048 | 11125.1 / 11192.4 / 11959.6 | 11098.1 / 11272.0 / 11971.7 |
| 32768 | Same family | 200000 | 503.8 / 516.1 / 547.4 | 501.3 / 516.4 / 550.4 |
| 65536 | Same family | 200000 | 354.8 / 368.9 / 373.9 | 342.2 / 360.8 / 374.4 |
| 32768 | Mixed | 200000 | 393.3 / 408.9 / 500.5 | 389.6 / 401.1 / 405.2 |

The largest gain occurs when only the requester matches. The bound proves
the result empty before the first cursor visit. With one other matching
peer the walk can stop as soon as it finds that peer. Median time fell
48.2% in that case. The other four ranges overlap, including a 0.7%
increase at 656 IPv4 endpoints. No general throughput improvement follows
from the empty-response result. Checksums matched across all six workloads.
These are warm in-memory operations, with no network, parsing, persistent
storage or end-to-end latency measurements.

### Baseline and reproduction

The before tree already included the first optimization round. SHA-256 of
the baseline `src/core/session_set.zig` was
`20faa58b68298352b624f1a71a9776a15d776eb1a0c074953083cece29a364b6`
and `src/core/store.zig` was
`99772bed292065420608c44fbe24a079e09aae01696a2e4ada10d3d59dbe4f6d`.
The earlier Git revision alone therefore yields a different comparison.
To benchmark the current implementation run `zig build bench-sparse-family`.
For a matched comparison use the same benchmark source against each module
root, changing the output name between builds.

```sh
zig build-exe -OReleaseFast --dep zopentracker \
  -Mroot=bench/sparse_family_bench.zig -OReleaseFast \
  -Mzopentracker=src/root.zig -femit-bin=./sparse-current
./sparse-current
```

Each output row gives mode, IPv4 count, operations, mean ns/announce and a
checksum. The benchmark fails if the returned count or population differs
from expectation. Correctness tests separately compare ordered output.

### Small swarms and memory

The first version looked up the requester linearly whenever a small swarm
could not fill the requested count. A preliminary 4,096-swarm run suggested
a slowdown, so the final guard limits this scan to cases where the requester
could own all endpoints of the requested family.

For the final check, use the same [store workload](../bench/store_bench.zig)
with `response_mode = .same_family`, 32 IPv4 peers per swarm, seed 42 for
the shard hash and a 16-byte session secret filled with 55. One million
operations per phase in seven alternating pairs produced these rates in
millions of announces per second. The before and final checksums matched.

| Phase | Before min / median / max | Final min / median / max |
|---|---:|---:|
| Sequential | 1.297 / 3.053 / 3.277 | 0.951 / 3.097 / 3.275 |
| 16 workers | 5.451 / 21.125 / 23.395 | 4.119 / 21.762 / 22.350 |

Large variance prevents a precise overhead claim. The final medians show
no clear regression. Repeat on a controlled host before tuning thresholds.
SessionSet grew from 96 to 104 bytes and Swarm from 136 to 144 bytes.
With 64 shards and shard seed 42, registering 4,096 empty public swarms
increased live DebugAllocator requests by 965,952 bytes before and 998,720
bytes after, exactly eight more bytes per swarm. Resident memory and
allocator size-class overhead were outside this measurement.

### Verification status

The focused core test root passed 49/49 tests and `zig test src/embedded.zig`
passed 81/81 tests, with two fuzz targets discovered. The tests include an
unbounded reference walk for ordered rich samples and compact bytes, both
family directions, index upgrades and downgrades, hidden sessions, unknown
exclusions, multiple requester addresses, replacement, overflow collapse,
expiry, stop, eviction and a 10,000-operation independent counter model.
The benchmark uses a checksum and count check. It does not instrument visits,
p99 lock waits or packet loss. Those remain separate experiments.

## 9. Request path and scaling measurements (December 2026)

The UDP transport work that followed these measurements (optional
per-worker `SO_REUSEPORT` sockets, `sendmmsg`, io_uring, SipHash connection IDs,
zero-copy parsing and the connect limiter) is described and measured in
[UDP architecture](udp-architecture.md).

**Setup.**
- Host: Linux x86-64, Ryzen 7 9700X (8 cores, 16 threads; logical CPUs
  `n` and `n+8` are SMT siblings).
- Toolchain: Zig 0.17.1, `-Doptimize=fast`, unstripped.
- Other builds were running on the host, so every run was pinned with
  `taskset`. Comparisons alternated the two binaries, five or six repeats
  each. Figures are the median, with min–max in parentheses.

### Store scaling across workers

Run `bench/store_scaling.zig`, which now takes worker counts as arguments:

```sh
zig build-exe -OReleaseFast --dep zopentracker -Mroot=bench/store_scaling.zig \
  -OReleaseFast -Mzopentracker=src/root.zig -femit-bin=./store-scaling
./store-scaling 1 2 4 8 16
```

Each workload is 262,144 established renewals over 1,024 swarms and 1,024
shards. Rates are in millions of renewals per second.

| Workload | 1 | 2 | 4 | 8 | 16 |
|---|---:|---:|---:|---:|---:|
| public | 12.6 | 22.1 | 40.0 | 72.2 (66.6–75.0) | 99.2 (88.3–100.8) |
| shared (one private principal, no limits) | 12.1 | 20.6 | 37.9 | 63.6 | 80.8 (79.7–107.7) |
| spread (one principal per swarm) | 12.5 | 21.4 | 40.2 | 66.5 | 85.1 (76.7–108.7) |
| limited (one principal with a rate limit) | 10.2 | 8.4 | 8.1 | 6.7 | 5.9 |

**Shard locks.**
- They are not the bottleneck. Public traffic scales 5.7× on 8 physical
  cores and 7.9× with SMT.
- The single-shard rule from the [core review](core-review.md) holds up.

**Rate-limited principals.**
- A principal with rate limits serializes on its `principal_activity`
  stripe, because the limit is checked and charged exactly around the store
  mutation. Several workers announcing for that one principal therefore
  run slower than one worker does: the mutex hands off between cores.
- This is intentional for exact quotas. A real principal sends nowhere near
  10 M announces/s.
- If this ever matters, the place to work on is a bounded per-principal
  admission token taken outside the shard lock, not more stripes.

### UDP end to end

Run `zig build bench-udp-scaling -Doptimize=fast`. It starts the harness on pinned server CPUs and
runs `zopentracker-loadgen` clients on other CPUs (window 16, rate limits
off). The results below are aggregate announces per second.

| UDP workers (server CPUs) | Clients (CPUs) | Median (min–max) |
|---|---|---:|
| 1 (0) | 8 (8–15) | 428,853 (402,534–444,093) |
| 2 (0–1) | 8 (8–15) | 770,433 (766,270–786,821) |
| 4 (0–3) | 8 (8–15) | 1,171,703 (1,157,722–1,173,163) |
| 6 (0–5) | 8 (8–15) | 1,581,685 (1,572,826–1,587,555) |
| 8 (0–7) | 8 (8–15) | 1,955,127 (1,834,107–1,977,441) |
| 4 (0–3) | 4 (4–7, separate cores) | 1,504,164 (1,425,466–1,525,075) |

**Throughput.**
- Going from 1 to 8 workers gives 4.6×. With 8 workers the clients share
  physical cores with the server.
- On separate cores, 4 workers reach 3.45×.

**Profile at 4 workers** (`perf record -e cpu-clock:u`, user space only):

| Share of user samples | Where |
|---:|---|
| 50% | syscall entry/exit (`recvfrom`/`sendto`) |
| 9% | `Store.announceWithTransition` |
| 8% | SHA-256 rounds (HMAC connection-ID check: two compressions per announce) |
| 7% | `memcpy` |
| 5% | `processDatagram` |
| 3% | SipHash shard routing |
| 3% | `SessionSet.findIndex` |
| 2% | Policy decision |

The policy `RwLock` shared-lock pair was under 1%. No allocation occurs per
request:
- UDP and HTTP responses are encoded into stack buffers.
- HTTP allocates one `transport.Stream` per connection.

**Experiments, both rejected because they did not clear the noise:**

- **In-place UDP parsing.** `udp.Request` is about 1.5 KB because of the
  scrape hashes and the 512-byte URL buffer, and it was returned and copied
  by value. That copy accounted for most of the `memcpy`. Parsing in place
  and capturing by pointer gave:
  - 1 worker: 437,615 vs 435,652.
  - 4 workers: 1,514,196 vs 1,504,164.
  - Both within the spread, so the change was reverted.
- **`udp.receive_batch_size = 16`** (recvmmsg), as a configuration change:
  - +14% at 1 worker: 482,179 (480,241–497,699) vs 423,702.
  - −9% at 4 workers sharing the socket: 1,303,633 (1,114,644–1,373,803)
    vs 1,425,911.
  - The default stayed at 1 after this measurement. It is now automatic (16,
    or 4 on 1–2 CPU hosts), because `sendmmsg` was added and measured later;
    see [UDP architecture](udp-architecture.md).

**Conclusions.**
- The UDP path is bound by syscalls, and one socket is shared by every
  worker.
- The next measurable gains are in the transport, not the core:
  - per-worker `SO_REUSEPORT` sockets, which remove contention on the
    socket queue and make batching useful with several workers;
  - `sendmmsg` paired with `recvmmsg`.
- A cheaper connection-ID MAC (keyed SipHash instead of HMAC-SHA-256) would
  remove the second-largest user-space cost. It should only be considered
  after the syscall cost drops, and it needs its own security review.

### Tooling fixes

`tools/loadgen.zig` now sets `SO_RCVTIMEO`. On Linux,
`UdpSocket.receiveTimeout` relies on the socket option rather than its
argument. Before this fix, one dropped datagram (for example, from default
rate limits) blocked the generator forever instead of reporting
`ResponseTimeout`.
