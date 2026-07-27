# Durable accounting pipeline benchmark — 2026-07-27

## Scope

This benchmark measures the private accounting subsystem from bounded SPSC
queue admission through cumulative reduction, SQLite ledger and aggregate
writes, WAL maintenance, and final durable drain. It does not include tracker
network parsing, TLS, authorization-cache lookup, or in-memory swarm mutation.
It is therefore an accounting capacity ceiling, not a claim about complete
HTTP or UDP announce throughput.

Workload:

- 100,000 observations;
- 1,024 persistent logical accounting sessions;
- one producer queue and one SQLite writer;
- 4,096-observation queue and maximum batch;
- 100 ms commit interval;
- 16 MiB explicit WAL checkpoint threshold for the qualification workload;
- `ReleaseFast`, SQLite WAL, exact integer accounting.

Command:

```text
zig build bench-accounting -- --operations 100000 --sessions 1024
```

Toolchain: Zig `0.17.0-dev.877+a3ae499dc`. The source working tree was based
on Git `b2ce1627eac6` and included the uncommitted Phase 5 accounting/WAL work
described in the implementation notes.

## Windows x86_64

Environment:

- Windows NT `10.0.26200.0`;
- AMD64 Family 26 Model 68, 16 logical processors;
- Balanced power scheme;
- workspace filesystem;
- five consecutive runs, no affinity pinning.

| Measure | Run 1 | Run 2 | Run 3 | Run 4 | Run 5 | Median |
|---|---:|---:|---:|---:|---:|---:|
| admission observations/s | 30,186 | 28,260 | 28,554 | 29,963 | 29,935 | 29,935 |
| durable observations/s | 27,932 | 26,679 | 27,101 | 28,363 | 28,324 | 27,932 |
| durable ns/observation | 35,800.7 | 37,482.5 | 36,899.6 | 35,257.8 | 35,305.5 | 35,800.7 |
| queue-full producer retries | 216 | 230 | 228 | 217 | 218 | 218 |

Every run committed exactly 100,000 observations in 25 batches averaging
4,000 observations. The median logarithmic batch-commit histogram reported a
p50 upper bound of 131,072 microseconds and p95/p99 upper bounds of 262,144
microseconds. Every run completed two truncate checkpoints, recorded zero
checkpoint failures, finished with a zero-byte WAL, produced an 11,448,320
byte database, and left no benchmark database artifacts.

## Linux x86_64 under WSL2

The exact Windows Zig revision cross-compiled the Linux executable, which ran
from WSL Ubuntu's native `/tmp` filesystem on kernel
`6.18.33.2-microsoft-standard-WSL2` with 16 logical processors.

One cross-platform qualification run measured:

- 32,718 admitted observations/s;
- 30,842 durable observations/s;
- 32,422.9 ns per durable observation;
- 25 batches averaging 4,000 observations;
- p50/p95 commit bucket upper bound 131,072 microseconds;
- p99 commit bucket upper bound 262,144 microseconds;
- two successful checkpoints and zero checkpoint failures;
- zero-byte WAL after shutdown;
- no surviving benchmark artifact.

The same Linux artifact passed all 137 unit/property tests and both fuzz
targets before the benchmark. This single Linux run is cross-platform
qualification evidence, not a stable comparative performance median.

## Interpretation

The current single accounting writer sustains roughly 28,000 durable
observations/s on this Windows host for the deliberately SQL-heavy workload.
Normal tracker requests are not all private accounting writes, and most
clients announce only every tens of minutes, so this rate corresponds to a
much larger steady peer population than 29,000 peers. Conversely, this number
must not be presented as full tracker request throughput.

Queue saturation retries show that the producer can briefly outrun durable
SQLite throughput. Production announces do not spin as this benchmark does:
the bounded reservation is fail-closed. The benchmark retries only to measure
the durable writer's saturation ceiling while preserving an exact requested
operation count.
