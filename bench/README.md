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
zig build bench-accounting -- --merging
zig build bench-accounting -- --sessions 1000000 --rate 556 --operations 22240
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

`bench-accounting` exercises the shared queues, the reducer, the database writes and
the final drain. It models a private tracker: 100,000 sessions of 5,000 users on
10,000 torrents, 80 percent of them seeding, announcing in scattered order. All
sessions exist before the clock starts, and each announces once per commit, so no
two announces share a write.

- `--bonus` turns a bonus policy on and settles the points as well.
- `--rate N` sends N announces per second and commits every 5 seconds, as a tracker
  does. Use it to see how much memory and writing a site of some size needs.
- `--merging` sends as fast as possible with commits every 5 seconds, so a session
  announces many times per commit. That shows the cost of the code, not the speed
  of a tracker.
- `--sessions`, `--users`, `--torrents`, `--seeder-percent` and `--operations` change
  the size.

The database is created in `.zig-cache` in the current directory, and the result
depends mostly on that drive and file system: name both with every figure. Network
parsing, TLS and the swarms are not included.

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
