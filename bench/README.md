# Benchmark method

Run these in-process benchmarks from the source root.

```text
zig build bench-store
zig build bench-store -- --operations 5000000
zig build bench-peer-set
zig build bench-hot-swarm
zig build bench-hot-swarm -- --peers 65536 --operations 5000000
zig build bench-accounting
zig build bench-accounting -- --bonus
zig build bench-accounting -- --best-case
zig build bench-reachability
zig build bench-sparse-family
```

The benchmark executable is always compiled in `ReleaseFast`. It preloads
4,096 swarms with 32 peers each, then measures established announce mutation
and a 50-peer sample. It reports sequential and up-to-16-worker rates.

Record results with:

- exact Zig revision and ZOpenTracker source revision;
- OS/kernel, CPU model, logical/physical CPU count, and power profile;
- process affinity, operation count, population, and build mode;
- median of at least five runs plus p5/p95;
- allocator and runtime backend.

This microbenchmark isolates the store and is not evidence of network
throughput. The release comparison against the supplied C Opentracker must
also use a separate loopback HTTP/UDP load harness with matched features,
peer populations, response sizes, process affinity, and compiler modes.

`bench-hot-swarm` isolates the opposite extreme: all workers renew and sample
one indexed swarm under one shard lock. It reports this contended ceiling
separately because aggregate sharding cannot parallelize mutation of one info
hash.

`bench-accounting` exercises the bounded announce-to-accounting queue,
reducer, libmdbx ledger and aggregate writes, batched transactions, periodic
durable syncs, and the final durable drain. By default it models a private
tracker: 100,000 sessions of 5,000 users on 10,000 torrents, 80 percent of them
seeding, announcing in scattered order. All sessions exist before the clock
starts. `--bonus` turns a bonus policy on, which keeps a history row for each
seeding announce. `--sessions`, `--users`, `--torrents`, `--seeder-percent` and
`--operations` change the size; more sessions mean fewer updates per second.
`--best-case` is the workload used until 0.3.1, 1,024 sessions of one user on one
torrent. It rewrites the same few pages, so it shows the cost of the code and
not the speed of a tracker. The database is created in `.zig-cache` in the
current directory, and the result depends mostly on that drive and file system:
name both with every figure. The run reports admission and durable throughput, batch-commit latency percentiles, queue saturation, and unsynced
bytes. It intentionally excludes network parsing, TLS, and in-memory swarm
lookup, so it is an accounting subsystem ceiling rather than a live tracker
request benchmark.

`bench-reachability` measures the fixed initialization allocation and the
admission cost when the canonical source-prefix gate or an announce worker's
SPSC queue is saturated. It does not open sockets and is not evidence of
end-to-end announce latency, probe latency, or process RSS.

The live benchmarks in `bench/live.zig` build the tracker, the fixture driver
and the load generator, then start them in a temporary directory. Use
`-Doptimize=fast`. For the complete private UDP request path, run:

```text
zig build bench-private-accounting -Doptimize=fast
```

The harness creates an isolated database, private user/passkey/group
and torrent, performs a stable-peer warm-up, then reports accepted and
durably-drained rates plus announce latency buckets. It fails if any tracker
error, timeout, accounting loss incident, or incomplete durable drain occurs.

For remote-management TLS and memory qualification on Linux:

```text
zig build bench-remote-management -Doptimize=fast -- --requests 500 --connections 32
```

This harness measures TLS handshake and authenticated health-request latency
inside one client process, excluding process startup. It also records
median idle RSS and the process-level upper-bound RSS increase while every
configured remote-management connection slot is occupied by a fully
negotiated TLS session. The local authenticated management listener must
remain responsive during saturation.

The other live benchmarks are:

```text
zig build bench-udp-batch -Doptimize=fast
zig build bench-udp-scaling -Doptimize=fast -- \
  --server-cpus 0-3 --client-cpus 8-15 --clients 8 --workers 4
zig build bench-compare-udp -Doptimize=fast -- --c /path/to/opentracker
zig build bench-compare-http -Doptimize=fast -- --c /path/to/opentracker
```

`bench-udp-scaling` pins the server and the clients to the given CPUs (Linux)
and reports the summed announce rate. `--mode`, `--backend`, `--batch`,
`--sockets` and `--sources` select the UDP path and the number of flows. The
comparisons need a C opentracker you built yourself; the HTTP one also needs
`wrk`.

Reports under `results/` before 2026-12 name the Python and PowerShell scripts
they were made with. [docs/testing.md](../docs/testing.md) maps each one to its
replacement.
