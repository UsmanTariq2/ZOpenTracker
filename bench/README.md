# Benchmark method

Run the in-process hot-path benchmark with an explicit workspace cache:

```text
zig build --global-cache-dir ..\.zig-global-cache bench-store
zig build --global-cache-dir ..\.zig-global-cache bench-store -- --operations 5000000
zig build --global-cache-dir ..\.zig-global-cache bench-peer-set
zig build --global-cache-dir ..\.zig-global-cache bench-hot-swarm
zig build --global-cache-dir ..\.zig-global-cache bench-hot-swarm -- --peers 65536 --operations 5000000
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
