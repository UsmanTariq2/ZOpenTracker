# Phase 7 qualification

Toolchain: `E:\zig\zig\zig.exe`, Zig `0.17.0-dev.877`.

## Correctness and live regression

- Windows source gate: 174 tests and both bounded parser fuzz targets pass.
- The principal-activity qualification test compares 10,000 deterministic
  mixed insert, renew, category-transition, canonical-prefix replacement, and
  stopped-cleanup operations with an independent reference model after every
  operation.
- Fixed reachability queue/prefix saturation, prohibited target scope,
  canonical IPv4 `/24` and IPv6 `/64`, address-free failure coalescing, and
  default-policy false-positive fixtures pass.
- `zig build windows-integration` passes the real dual-stack/IPv6-only
  HTTP/UDP lifecycle, authenticated management, TLS rotation, private
  accounting/reconciliation, storage interruption/recovery, enforcement, and
  clean shutdown suites.
- Linux x86_64 production, benchmark, test, and tool targets cross-compile
  successfully from Windows.
- The exact current 79,311,850-byte Linux test artifact ran natively in WSL
  Ubuntu: all 174 tests and both bounded fuzz targets passed.
- The current Linux production executable passed the live POSIX suite:
  one-socket dual-stack and IPv6-only HTTP/UDP, loopback-only operational
  endpoints, partial-startup unwind, restart, authenticated shutdown, and
  SIGTERM.

## In-memory store sample

One ReleaseFast run at 4,096 swarms and 131,072 peers:

- sequential: 2,704,019 announces/s, 369.8 ns/announce;
- 16 workers: 23,420,959 announces/s, 42.7 ns/announce.

This is a smoke sample, not a median comparison. Reachability is disabled and
therefore has no queue or socket work in this benchmark.

## Reachability admission saturation

Five ReleaseFast runs used the default 16 announce-worker queues, 64 slots per
queue, 16,384 fixed prefix slots, and 5,000,000 operations per case.

| Run | Prefix-limited admission (ns/op) | Full-queue admission (ns/op) |
|---:|---:|---:|
| 1 | 18.32 | 0.73 |
| 2 | 18.16 | 0.73 |
| 3 | 18.68 | 0.75 |
| 4 | 18.51 | 0.73 |
| 5 | 18.84 | 0.74 |
| Median | 18.51 | 0.73 |

The default manager requested 443,280 initialization bytes, or 27,705 bytes
per announce worker when the fixed prefix table is apportioned across all 16
workers. Queue depth remained one during repeated prefix rejection and 64
during repeated full-queue rejection.

These values measure only the bounded `Manager.enqueue` admission call. They
are not end-to-end announce latency, TCP probe latency, or process RSS.

## Durable accounting

Five ReleaseFast runs, each 100,000 observations across 1,024 persistent
sessions:

| Run | Admission observations/s | Durable observations/s |
|---:|---:|---:|
| 1 | 30,585 | 28,877 |
| 2 | 30,115 | 28,464 |
| 3 | 30,673 | 28,822 |
| 4 | 30,772 | 29,066 |
| 5 | 30,607 | 28,923 |
| Median | 30,607 | 28,877 |

Every run committed 25 batches of 4,000 observations, reported p50 at or below
131,072 microseconds and p95/p99 at or below 262,144 microseconds, completed
two checkpoints with no checkpoint failure, and shut down with a zero-byte
WAL. Queue saturation retries ranged from 212 to 219.

The Phase 6 final durable sample was 29,485 observations/s. The current
five-run median is 2.1% lower; that difference is small enough to be ordinary
single-machine SQLite timing variation and is not presented as either a
regression or an improvement without a matched interleaved baseline.

## Remaining Phase 7 evidence

- Add a reachability-enabled network-namespace test with assigned GUA/ULA
  source addresses, one listening port, one closed port, and a nonpublishable
  destination matrix. This live socket fixture is explicitly deferred; the
  current qualification instead covers target scope, queue/prefix saturation,
  and evidence behavior through deterministic tests.
- Measure end-to-end announce latency and process RSS while all reachability
  producer queues and prefix slots are saturated. The admission benchmark
  above establishes bounded allocation and call cost, but not those two
  whole-process measurements.
