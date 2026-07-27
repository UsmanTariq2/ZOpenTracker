# Benchmark method

Run the in-process hot-path benchmark with an explicit workspace cache:

```text
zig build --global-cache-dir ..\.zig-global-cache bench-store
zig build --global-cache-dir ..\.zig-global-cache bench-store -- --operations 5000000
zig build --global-cache-dir ..\.zig-global-cache bench-peer-set
zig build --global-cache-dir ..\.zig-global-cache bench-hot-swarm
zig build --global-cache-dir ..\.zig-global-cache bench-hot-swarm -- --peers 65536 --operations 5000000
zig build --global-cache-dir ..\.zig-global-cache bench-accounting -- --operations 100000 --sessions 1024
zig build --global-cache-dir ..\.zig-global-cache bench-reachability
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
reducer, SQLite ledger and aggregate writes, batched transactions, WAL
checkpointing, and the final durable drain. It reports admission and durable
throughput, batch-commit latency percentiles, queue saturation, and WAL
health. It intentionally excludes network parsing, TLS, and in-memory swarm
lookup, so it is an accounting subsystem ceiling rather than a live tracker
request benchmark.

`bench-reachability` measures the fixed initialization allocation and the
admission cost when the canonical source-prefix gate or an announce worker's
SPSC queue is saturated. It does not open sockets and is not evidence of
end-to-end announce latency, probe latency, or process RSS.

For a complete live private UDP request path, build the tracker and load
generator in `ReleaseFast`, then run:

```text
python bench/private_accounting_udp.py \
  --tracker zig-out/bin/zopentracker \
  --loadgen zig-out/bin/zopentracker-loadgen
```

The harness creates an isolated schema-v5 database, private user/passkey/group
and torrent, performs a stable-peer warm-up, then reports accepted and
durably-drained rates plus announce latency buckets. It fails if any tracker
error, timeout, accounting loss incident, or incomplete durable drain occurs.

For remote-management TLS and memory qualification on Linux, use a native
`ReleaseFast` executable:

```text
python3 bench/remote_management.py \
  --tracker zig-out/bin/zopentracker \
  --requests 500 \
  --connections 32
```

This harness measures TLS handshake and authenticated health-request latency
inside one client process, excluding CLI process startup. It also records
median idle RSS and the process-level upper-bound RSS increase while every
configured remote-management connection slot is occupied by a fully
negotiated TLS session. The local authenticated management listener must
remain responsive during saturation.
